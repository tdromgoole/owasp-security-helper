export const METADATA_CACHE_LIMITS = Object.freeze({ entries: 128, bytes: 1024 * 1024, pending: 24 });
type MetadataCacheLimits = { [Key in keyof typeof METADATA_CACHE_LIMITS]: number };
interface Outcome { json?: string; error?: string; }
interface Entry { outcome: Outcome; bytes: number; }

/** One scan's normalized metadata only. Shared work never shares mutable result objects. */
export class DependencyLookupCache {
	private readonly completed = new Map<string, Entry>();
	private readonly pending = new Map<string, Promise<Outcome>>();
	private bytes = 0;
	private closed = false;
	constructor(private readonly signal: AbortSignal, private readonly limits: MetadataCacheLimits = METADATA_CACHE_LIMITS) {
		if (Object.entries(limits).some(([key, value]) => !Number.isSafeInteger(value) || value <= 0
			|| value > METADATA_CACHE_LIMITS[key as keyof typeof METADATA_CACHE_LIMITS])) { throw new Error("Invalid metadata cache limits"); }
	}
	async run<T>(key: string, task: () => Promise<T>): Promise<T> {
		this.checkActive();
		const cached = this.completed.get(key);
		let outcome: Outcome;
		if (cached) {
			this.completed.delete(key); this.completed.set(key, cached);
			outcome = cached.outcome;
		} else {
			let work = this.pending.get(key);
			if (!work) {
				if (this.pending.size >= this.limits.pending) { throw new Error("Metadata lookup capacity exceeded; results incomplete"); }
				work = Promise.resolve().then(() => { this.checkActive(); return task(); }).then(value => {
					const json = JSON.stringify(value);
					if (json === undefined) { throw new Error("Metadata result is not JSON serializable"); }
					return { json } as Outcome;
				}).catch((error: unknown): Outcome => ({ error: (error && typeof error === "object" && "message" in error
					&& typeof error.message === "string" ? error.message : String(error)).slice(0, 2000) }))
					.then(result => { this.pending.delete(key); if (!this.closed && !this.signal.aborted) { this.remember(key, result); } return result; });
				this.pending.set(key, work);
			}
			outcome = await work;
		}
		this.checkActive();
		if (outcome.error !== undefined) { throw new Error(outcome.error); }
		return JSON.parse(outcome.json!) as T;
	}
	private checkActive(): void {
		if (this.signal.aborted) { throw new Error("Dependency check cancelled"); }
		if (this.closed) { throw new Error("Metadata lookup session ended"); }
	}
	private remember(key: string, outcome: Outcome): void {
		const bytes = Buffer.byteLength(key, "utf8") + Buffer.byteLength(outcome.json ?? outcome.error ?? "", "utf8");
		if (bytes > this.limits.bytes) { return; }
		while (this.completed.size >= this.limits.entries || this.bytes + bytes > this.limits.bytes) {
			const oldest = this.completed.keys().next().value as string;
			this.bytes -= this.completed.get(oldest)!.bytes; this.completed.delete(oldest);
		}
		this.completed.set(key, { outcome, bytes }); this.bytes += bytes;
	}
	dispose(): void { this.closed = true; this.completed.clear(); this.pending.clear(); this.bytes = 0; }
}
