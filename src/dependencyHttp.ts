import * as https from "https";
import type { IncomingMessage, ClientRequest } from "http";

export const DEPENDENCY_REQUEST_TIMEOUT_MS = 15000;
export const DEPENDENCY_RESPONSE_LIMIT = 8 * 1024 * 1024;
export interface DependencyRequestOptions {
	signal?: AbortSignal;
	timeoutMs?: number;
	maxBytes?: number;
}

/** Bound the complete request lifetime and bytes retained before parsing JSON. */
export function fetchDependencyJson<T>(url: string, postBody?: string, options: DependencyRequestOptions = {}): Promise<T> {
	return new Promise((resolve, reject) => {
		let parsed: URL;
		try { parsed = new URL(url); } catch { reject(new Error("Invalid dependency service URL")); return; }
		if (parsed.protocol !== "https:" || parsed.username || parsed.password) { reject(new Error("Only HTTPS URLs without credentials are permitted")); return; }
		if (options.signal?.aborted) { reject(new Error("Dependency check cancelled")); return; }
		const limit = options.maxBytes ?? DEPENDENCY_RESPONSE_LIMIT;
		const timeout = options.timeoutMs ?? DEPENDENCY_REQUEST_TIMEOUT_MS;
		if (!Number.isSafeInteger(limit) || limit <= 0 || !Number.isFinite(timeout) || timeout <= 0) { reject(new Error("Invalid dependency request limits")); return; }
		const body = postBody === undefined ? undefined : Buffer.from(postBody, "utf8");
		if (body && body.length > 1024 * 1024) { reject(new Error("Dependency request exceeds the 1 MiB body limit")); return; }
		let request: ClientRequest | undefined, response: IncomingMessage | undefined;
		let settled = false, bytes = 0;
		const chunks: Buffer[] = [];
		const clean = (): void => { clearTimeout(deadline); options.signal?.removeEventListener("abort", abort); chunks.length = 0; };
		const fail = (error: Error): void => {
			if (settled) { return; }
			settled = true; clean(); reject(error);
			response?.destroy?.(); request?.destroy();
		};
		const abort = (): void => fail(new Error("Dependency check cancelled"));
		const deadline = setTimeout(() => fail(new Error(`Dependency request timed out: ${parsed.hostname}`)), timeout);
		options.signal?.addEventListener("abort", abort, { once: true });
		try {
			request = https.request({ hostname: parsed.hostname, path: parsed.pathname + parsed.search, port: parsed.port || undefined,
				method: body ? "POST" : "GET", timeout,
				headers: { "User-Agent": "owasp-security-helper-vscode/1.0", Accept: "application/json", "Accept-Encoding": "identity",
					...(body ? { "Content-Type": "application/json", "Content-Length": body.length } : {}) } }, res => {
				response = res;
				res.on("error", error => fail(error));
				res.on("aborted", () => fail(new Error(`Dependency response aborted: ${parsed.hostname}`)));
				res.on("close", () => { if (!settled) { fail(new Error(`Dependency response closed before completion: ${parsed.hostname}`)); } });
				if (settled) { res.destroy?.(); return; }
				if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) { fail(new Error(`HTTP ${res.statusCode} from ${parsed.hostname}`)); return; }
				const length = res.headers?.["content-length"];
				if (length !== undefined && Number(length) > limit) { fail(new Error(`Dependency response exceeds the ${limit} byte limit: ${parsed.hostname}`)); return; }
				res.on("data", (chunk: Buffer | string) => {
					if (settled) { return; }
					const value = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
					bytes += value.length;
					if (bytes > limit) { fail(new Error(`Dependency response exceeds the ${limit} byte limit: ${parsed.hostname}`)); return; }
					chunks.push(value);
				});
				res.on("end", () => {
					if (settled) { return; }
					try {
						const data = JSON.parse(Buffer.concat(chunks).toString("utf8")) as T;
						settled = true; clean(); resolve(data);
					} catch { fail(new Error(`Invalid JSON response from ${parsed.hostname}`)); }
				});
			});
			request.on("error", error => fail(error));
			request.on("close", () => { if (!settled && !response) { fail(new Error(`Dependency request closed before a response: ${parsed.hostname}`)); } });
			request.on("timeout", () => fail(new Error(`Dependency request timed out: ${parsed.hostname}`)));
			if (options.signal?.aborted) { abort(); }
			if (settled) { request.destroy(); } else { if (body) { request.write(body); } request.end(); }
		} catch (error) { fail(error instanceof Error ? error : new Error(String(error))); }
	});
}
