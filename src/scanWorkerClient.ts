import { createHash } from "crypto";
import * as path from "path";
import { Worker } from "worker_threads";
import { RULES_VERSION } from "./rulesVersion";
import type { ScanInput, ScanRequest, ScanResponse, WireFinding } from "./scanProtocol";

export class ScanFailure extends Error {
	constructor(public readonly code: "CANCELLED" | "TIMEOUT" | "WORKER_FAILED" | "SCAN_FAILED", message: string) { super(message); this.name = "ScanFailure"; }
}
interface ScanOptions { signal?: AbortSignal; timeoutMs?: number; interactive?: boolean; }
export interface BackgroundScanResult { findings: WireFinding[]; cached: boolean; }
interface Job {
	id: number; input: ScanInput; key: string; options: ScanOptions; settled: boolean;
	resolve(value: BackgroundScanResult): void; reject(reason: Error): void;
	cleanup(): void; timer?: ReturnType<typeof setTimeout>;
}
function copyFindings(findings: WireFinding[]): WireFinding[] {
	return findings.map(finding => ({ ...finding, ...(finding.suggestedFix ? { suggestedFix: { ...finding.suggestedFix } } : {}), ...(finding.evidence ? { evidence: { ...finding.evidence,
		...(finding.evidence.references ? { references: finding.evidence.references.map(reference => ({ ...reference })) } : {}) } } : {}) }));
}

/** One lazy worker, a priority queue, and a bounded cache of completed results. */
export class ScanWorkerClient {
	private worker?: Worker;
	private stopping: Promise<unknown> = Promise.resolve();
	private queue: Job[] = [];
	private active?: Job;
	private pumping = false;
	private closed = false;
	private nextId = 1;
	private cache = new Map<string, { findings: WireFinding[]; bytes: number }>();
	private cacheBytes = 0;
	constructor(private readonly workerPath = path.join(__dirname, "scanWorker.js")) {}

	scan(input: ScanInput, options: ScanOptions = {}): Promise<BackgroundScanResult> {
		if (this.closed || options.signal?.aborted) { return Promise.reject(new ScanFailure("CANCELLED", "Scan cancelled.")); }
		options = { ...options };
		input = { ...input, settings: { ...input.settings, ignoredRules: [...input.settings.ignoredRules],
			...(input.settings.frameworks ? { frameworks: { ...input.settings.frameworks } } : {}) } };
		const key = createHash("sha256").update(JSON.stringify([RULES_VERSION, input.filePath, input.languageId, input.settings])).update("\0").update(input.text).digest("hex");
		const cached = this.cache.get(key);
		if (cached) {
			this.cache.delete(key); this.cache.set(key, cached);
			return Promise.resolve({ findings: copyFindings(cached.findings), cached: true });
		}
		return new Promise((resolve, reject) => {
			const job: Job = { id: this.nextId++, input, key, options, settled: false, resolve, reject, cleanup: () => {} };
			const cancel = (): void => this.cancel(job, new ScanFailure("CANCELLED", "Scan cancelled."));
			options.signal?.addEventListener("abort", cancel, { once: true });
			job.cleanup = () => { clearTimeout(job.timer); options.signal?.removeEventListener("abort", cancel); };
			if (options.interactive) { this.queue.unshift(job); } else { this.queue.push(job); }
			if (options.signal?.aborted) { cancel(); }
			void this.pump();
		});
	}

	clear(): void {
		this.cache.clear(); this.cacheBytes = 0;
		for (const job of [...this.queue]) { this.cancel(job, new ScanFailure("CANCELLED", "Scan settings changed.")); }
		if (this.active) { this.cancel(this.active, new ScanFailure("CANCELLED", "Scan settings changed.")); }
		this.stopWorker();
	}
	dispose(): void { this.closed = true; this.clear(); this.stopWorker(); }

	private settle(job: Job, result?: BackgroundScanResult, error?: Error): void {
		if (job.settled) { return; }
		job.settled = true; job.cleanup();
		if (this.active === job) { this.active = undefined; }
		if (error) { job.reject(error); } else { job.resolve(result!); }
	}
	private stopWorker(): void {
		const worker = this.worker;
		this.worker = undefined;
		if (worker) { this.stopping = worker.terminate().catch(() => {}); }
	}
	private cancel(job: Job, error: Error): void {
		if (job.settled) { return; }
		this.queue = this.queue.filter(value => value !== job);
		if (this.active === job) { this.stopWorker(); }
		this.settle(job, undefined, error);
		void this.pump();
	}
	private async pump(): Promise<void> {
		if (this.pumping || this.active || this.closed) { return; }
		this.pumping = true;
		try {
			await this.stopping;
			if (this.closed || this.active) { return; }
			const job = this.queue.shift();
			if (!job) { this.worker?.unref(); return; }
			if (job.settled) { return; }
			this.active = job;
			try {
				const cached = this.cache.get(job.key);
				if (cached) {
					this.cache.delete(job.key); this.cache.set(job.key, cached);
					this.settle(job, { findings: copyFindings(cached.findings), cached: true });
					return;
				}
				if (!this.worker) { this.startWorker(); }
				this.worker!.ref();
				const requested = job.options.timeoutMs ?? 5000;
				const timeout = Number.isFinite(requested) ? Math.max(10, Math.min(60000, requested)) : 5000;
				job.timer = setTimeout(() => this.cancel(job, new ScanFailure("TIMEOUT", `Security scan exceeded ${timeout} ms.`)), timeout);
				this.worker!.postMessage({ id: job.id, input: job.input } satisfies ScanRequest);
			} catch (error) {
				this.stopWorker();
				this.settle(job, undefined, new ScanFailure("WORKER_FAILED", String(error)));
			}
		} finally {
			this.pumping = false;
			if (!this.active && this.queue.length && !this.closed) { void this.pump(); }
		}
	}
	private startWorker(): void {
		const worker = new Worker(this.workerPath, { resourceLimits: { maxOldGenerationSizeMb: 128 } });
		this.worker = worker;
		worker.on("message", (message: ScanResponse) => {
			if (!message || this.worker !== worker || !this.active || message.id !== this.active.id) { return; }
			const job = this.active;
			if ("error" in message) { this.settle(job, undefined, new ScanFailure("SCAN_FAILED", message.error)); }
			else if (!Array.isArray(message.findings) || !Number.isFinite(message.bytes) || message.bytes < 0 || message.bytes > 8 * 1024 * 1024) {
				this.settle(job, undefined, new ScanFailure("SCAN_FAILED", "Scan worker returned an invalid result."));
			}
			else {
				while (this.cache.size >= 128 || this.cacheBytes + message.bytes > 8 * 1024 * 1024) {
					const oldest = this.cache.keys().next().value as string | undefined;
					if (oldest === undefined) { break; }
					this.cacheBytes -= this.cache.get(oldest)!.bytes; this.cache.delete(oldest);
				}
				this.cache.set(job.key, { findings: message.findings, bytes: message.bytes }); this.cacheBytes += message.bytes;
				this.settle(job, { findings: copyFindings(message.findings), cached: false });
			}
			void this.pump();
		});
		const fail = (message: string): void => {
			if (this.worker !== worker) { return; }
			this.stopWorker();
			if (this.active) { this.settle(this.active, undefined, new ScanFailure("WORKER_FAILED", message)); }
			void this.pump();
		};
		worker.on("error", error => fail(error.message));
		worker.on("exit", code => fail(`Scan worker exited unexpectedly (code ${code}).`));
	}
}
