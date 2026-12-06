import { dependencyScanGlob } from "./languageSupport";
import { fetchDependencyJson as fetchJson, DEPENDENCY_REQUEST_TIMEOUT_MS } from "./dependencyHttp";
import { performance } from "perf_hooks";
import { DependencyLookupCache } from "./dependencyLookupCache";
import * as fs from "fs";
import * as path from "path";
import * as vscode from "vscode";

// ── Public types ──────────────────────────────────────────────────────────────

export interface DependencyVuln {
	id: string;
	summary: string;
	severity: "critical" | "high" | "medium" | "low" | "unknown";
	url: string;
	source?: "OSV" | "CVE List V5 (name match)";
}

export interface DependencyResult {
	name: string;
	/** Version string as written in the manifest (may include range prefix) */
	requestedVersion: string;
	/** Exact locked or pinned version; empty when resolution is unavailable. */
	resolvedVersion: string;
	checkStatus: "checked" | "failed" | "unresolved";
	checkError?: string;
	/** Registry/latest-version and maintenance lookups, separate from the OSV verdict. */
	metadataStatus?: "complete" | "incomplete" | "cancelled";
	metadataErrors?: string[];
	checkedAt?: string;
	versionSource?: "lockfile" | "manifest pin" | "unresolved";
	installationLocation?: string;
	dependencyPath?: string[];
	localDatabase?: { status: "available" | "not downloaded" | "unavailable" | "not used"; lastUpdated: string | null; candidateLookup: "attempted" | "failed" | "not run"; staleAfterDays?: number };
	/** Name-only local matches require manual applicability review. */
	localCandidates: DependencyVuln[];
	latestVersion: string | null;
	isOutdated: boolean;
	vulnerabilities: DependencyVuln[];
	ecosystem: "npm" | "pypi" | "packagist";
	sourceFile: string;
	/** True if the package/version is deprecated, EOL, or abandoned */
	isDeprecated: boolean;
	/** Human-readable deprecation or EOL reason (null when not deprecated) */
	deprecationReason: string | null;
}

export type VersionBump = "major" | "minor" | "patch" | "none";

export function versionBumpType(current: string, latest: string): VersionBump {
	const parse = (v: string) =>
		v
			.replace(/^v/, "")
			.split(/[.\-]/)
			.slice(0, 3)
			.map((n) => parseInt(n, 10) || 0);
	const c = parse(current);
	const l = parse(latest);
	if ((l[0] ?? 0) > (c[0] ?? 0)) {
		return "major";
	}
	if ((l[1] ?? 0) > (c[1] ?? 0)) {
		return "minor";
	}
	if ((l[2] ?? 0) > (c[2] ?? 0)) {
		return "patch";
	}
	return "none";
}

// ── Utilities ─────────────────────────────────────────────────────────────────

/** Only literal pinned versions can stand in for an installed version. */
function exactVersion(
	version: string,
	ecosystem: "npm" | "pypi" | "packagist" = "npm",
): string {
	const pattern = ecosystem === "pypi"
		? /^(?:v)?\d+(?:\.\d+)*(?:[-+._a-zA-Z0-9]*)$/
		: /^(?:v)?\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?$/;
	return pattern.test(version) ? version.replace(/^v/, "") : "";
}

function isNewer(current: string, latest: string): boolean {
	const parse = (v: string) =>
		v
			.replace(/^v/, "")
			.split(/[.\-]/)
			.slice(0, 3)
			.map((n) => parseInt(n, 10) || 0);
	const c = parse(current);
	const l = parse(latest);
	for (let i = 0; i < 3; i++) {
		if ((l[i] ?? 0) > (c[i] ?? 0)) {
			return true;
		}
		if ((l[i] ?? 0) < (c[i] ?? 0)) {
			return false;
		}
	}
	return false;
}

/** Run an array of async tasks with bounded parallelism. */
async function withConcurrency<T>(
	tasks: Array<() => Promise<T>>,
	limit: number,
): Promise<T[]> {
	const results: T[] = new Array(tasks.length);
	let next = 0;
	const worker = async (): Promise<void> => {
		while (true) {
			const i = next++;
			if (i >= tasks.length) {
				break;
			}
			results[i] = await tasks[i]();
		}
	};
	await Promise.all(
		Array.from({ length: Math.min(limit, tasks.length) }, worker),
	);
	return results;
}

// ── Manifest parsers ──────────────────────────────────────────────────────────

/** Read package.json and return declared dependency names + version ranges. */
async function parsePackageJson(
	filePath: string,
): Promise<Array<{ name: string; version: string }>> {
	try {
		const raw = JSON.parse(await fs.promises.readFile(filePath, "utf8"));
		const deps: Array<{ name: string; version: string }> = [];
		for (const section of [
			"dependencies",
			"devDependencies",
			"optionalDependencies",
			"peerDependencies",
		]) {
			const obj = raw[section];
			if (obj && typeof obj === "object") {
				for (const [name, ver] of Object.entries(obj)) {
					if (
						typeof ver === "string" &&
						!ver.startsWith("file:") &&
						!ver.startsWith("github:") &&
						!ver.startsWith("git:")
					) {
						deps.push({ name, version: ver });
					}
				}
			}
		}
		return deps;
	} catch {
		return [];
	}
}

interface LockedDep { name: string; version: string; installationLocation?: string; dependencyPath?: string[]; }

/** Includes nested packages and multiple installed versions of the same name. */
async function parsePackageLock(
	lockPath: string,
	declaredNames: string[] = [],
): Promise<LockedDep[]> {
	const raw = JSON.parse(await fs.promises.readFile(lockPath, "utf8"));
	const deps: LockedDep[] = [];
	if (raw.packages) {
		const packages = raw.packages as Record<string, { name?: string; version?: string; link?: boolean; dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }>;
		const resolve = (from: string, name: string): string | undefined => {
			let location = from;
			while (true) {
				const candidate = (location ? location + "/" : "") + "node_modules/" + name;
				if (packages[candidate] && !packages[candidate].link) { return candidate; }
				if (!location) { return undefined; }
				location = path.posix.dirname(location);
				if (location === ".") { location = ""; }
				if (path.posix.basename(location) === "node_modules") {
					location = path.posix.dirname(location);
					if (location === ".") { location = ""; }
				}
			}
		};
		const paths = new Map<string, string[]>();
		const queue: string[] = [];
		for (const name of declaredNames) {
			const location = resolve("", name);
			if (location && !paths.has(location)) { paths.set(location, [`${name}@${packages[location].version ?? "?"}`]); queue.push(location); }
		}
		for (let i = 0; i < queue.length; i++) {
			const location = queue[i];
			const pkg = packages[location];
			for (const name of Object.keys({ ...pkg.dependencies, ...pkg.optionalDependencies })) {
				const child = resolve(location, name);
				if (child && !paths.has(child)) {
					paths.set(child, [...paths.get(location)!, `${name}@${packages[child].version ?? "?"}`]); queue.push(child);
				}
			}
		}
		for (const [key, val] of Object.entries(packages)) {
			if (key.includes("node_modules/") && val.version && !val.link) {
				deps.push({
					name: val.name ?? key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length),
					version: val.version,
					installationLocation: key,
					dependencyPath: paths.get(key),
				});
			}
		}
	} else {
		const visit = (items: Record<string, { version?: string; dependencies?: typeof items }>): void => {
			for (const [name, val] of Object.entries(items)) {
				if (val.version) {
					deps.push({ name, version: val.version });
				}
				if (val.dependencies) {
					visit(val.dependencies);
				}
			}
		};
		visit(raw.dependencies ?? {});
	}
	return deps;
}

async function parseComposerLock(
	lockPath: string,
): Promise<Array<{ name: string; version: string }>> {
	const raw = JSON.parse(await fs.promises.readFile(lockPath, "utf8"));
	return [...(raw.packages ?? []), ...(raw["packages-dev"] ?? [])]
		.filter((p) => typeof p.name === "string" && typeof p.version === "string")
		.map((p) => ({ name: p.name, version: p.version.replace(/^v/, "") }));
}

async function parseRequirementsTxt(
	filePath: string,
): Promise<Array<{ name: string; version: string }>> {
	const deps: Array<{ name: string; version: string }> = [];
	try {
		const lines = (await fs.promises.readFile(filePath, "utf8")).split(
			/\r?\n/,
		);
		for (const line of lines) {
			const trimmed = line.trim();
			if (
				!trimmed ||
				trimmed.startsWith("#") ||
				trimmed.startsWith("-")
			) {
				continue;
			}
			// Keep unresolved requirements visible rather than guessing a version.
			const m = trimmed.match(/^([A-Za-z0-9][\w.\-]*)(?:\[[^\]]*\])?\s*([^;#]*)/);
			if (m) {
				deps.push({ name: m[1], version: m[2].trim() || "*" });
			}
		}
	} catch {
		/* ignore */
	}
	return deps;
}

async function parseComposerJson(
	filePath: string,
): Promise<Array<{ name: string; version: string }>> {
	try {
		const raw = JSON.parse(await fs.promises.readFile(filePath, "utf8"));
		const deps: Array<{ name: string; version: string }> = [];
		for (const section of ["require", "require-dev"]) {
			const obj = raw[section];
			if (obj && typeof obj === "object") {
				for (const [name, ver] of Object.entries(obj)) {
					if (
						name === "php" ||
						name.startsWith("ext-") ||
						name.startsWith("lib-")
					) {
						continue;
					}
					if (typeof ver === "string" && ver !== "*") {
						deps.push({ name, version: ver });
					}
				}
			}
		}
		return deps;
	} catch {
		return [];
	}
}

// ── Poetry lock file parser ───────────────────────────────────────────────────

/**
 * Parses `poetry.lock` (TOML-subset, no external dep) to extract resolved
 * package names and exact version strings.
 */
async function parsePoetryLock(
	filePath: string,
): Promise<Array<{ name: string; version: string }>> {
	const deps: Array<{ name: string; version: string }> = [];
	try {
		const content = await fs.promises.readFile(filePath, "utf8");
		// Each package block starts with [[package]]
		const blocks = content.split(/\[\[package\]\]/g).slice(1);
		for (const block of blocks) {
			const nameMatch = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
			const verMatch = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
			if (nameMatch && verMatch) {
				deps.push({ name: nameMatch[1], version: verMatch[1] });
			}
		}
	} catch {
		/* ignore missing / unreadable */
	}
	return deps;
}

/**
 * Parses `Pipfile.lock` (JSON) to extract resolved package names and versions.
 */
async function parsePipfileLock(
	filePath: string,
): Promise<Array<{ name: string; version: string }>> {
	const deps: Array<{ name: string; version: string }> = [];
	try {
		const raw = JSON.parse(await fs.promises.readFile(filePath, "utf8"));
		for (const section of ["default", "develop"] as const) {
			const obj = raw[section];
			if (!obj || typeof obj !== "object") {
				continue;
			}
			for (const [name, meta] of Object.entries<{
				version?: string;
			}>(obj)) {
				// Pipfile.lock stores version as "==1.2.3"
				const ver = meta?.version?.replace(/^==/, "");
				if (ver && /^\d/.test(ver)) {
					deps.push({ name, version: ver });
				}
			}
		}
	} catch {
		/* ignore */
	}
	return deps;
}

// ── OSV vulnerability API ─────────────────────────────────────────────────────

interface OsvVuln {
	id: string;
	summary?: string;
	references?: Array<{ type: string; url: string }>;
	database_specific?: Record<string, unknown>;
}

interface OsvBatchResponse {
	results: Array<{ vulns?: OsvVuln[]; next_page_token?: string }>;
}

function validOsvVuln(v: OsvVuln): boolean {
	return !!v && typeof v.id === "string" && !!v.id.trim()
		&& (v.summary === undefined || typeof v.summary === "string")
		&& (v.database_specific === undefined || !!v.database_specific && typeof v.database_specific === "object" && !Array.isArray(v.database_specific))
		&& (v.references === undefined || Array.isArray(v.references) && v.references.every(ref => ref && typeof ref.type === "string" && typeof ref.url === "string"));
}
function advisoryUrl(v: OsvVuln): string {
	const candidate = v.references?.find(ref => ref.type === "WEB")?.url;
	if (candidate) {
		try { const url = new URL(candidate); if (["http:", "https:"].includes(url.protocol) && !url.username && !url.password) { return url.href; } } catch { /* use OSV record */ }
	}
	return `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`;
}

function osvSeverity(vuln: OsvVuln): DependencyVuln["severity"] {
	// GitHub Advisory Database includes textual severity in database_specific
	const dbSev = vuln.database_specific?.["severity"];
	if (typeof dbSev === "string") {
		const s = dbSev.toLowerCase();
		if (s === "critical") {
			return "critical";
		}
		if (s === "high") {
			return "high";
		}
		if (s === "moderate" || s === "medium") {
			return "medium";
		}
		if (s === "low") {
			return "low";
		}
	}
	// Some databases include numeric CVSS score
	const cvssScore = (
		vuln.database_specific?.["cvss"] as Record<string, unknown> | undefined
	)?.["score"];
	if (typeof cvssScore === "number") {
		if (cvssScore >= 9.0) {
			return "critical";
		}
		if (cvssScore >= 7.0) {
			return "high";
		}
		if (cvssScore >= 4.0) {
			return "medium";
		}
		return "low";
	}
	return "unknown";
}

export const OSV_SCAN_LIMITS = Object.freeze({ batchSize: 500, maxPages: 10, maxTokenCharacters: 1024,
	maxPackageAdvisories: 5000, maxTotalAdvisories: 50000, maxRetainedBytes: 16 * 1024 * 1024, batchTimeoutMs: 30000 });
type OsvScanLimits = { [Key in keyof typeof OSV_SCAN_LIMITS]: number };

export async function queryOsvBatch(
	queries: Array<{
		idx: number;
		name: string;
		version: string;
		ecosystem: string;
	}>,
	errors: Map<number, string>,
	signal: AbortSignal,
	limits: OsvScanLimits = OSV_SCAN_LIMITS,
): Promise<Map<number, DependencyVuln[]>> {
	const resultMap = new Map<number, DependencyVuln[]>();
	for (const [key, value] of Object.entries(limits)) {
		if (!Number.isSafeInteger(value) || value <= 0 || value > OSV_SCAN_LIMITS[key as keyof OsvScanLimits]) { throw new Error("Invalid OSV scan limits"); }
	}
	let retainedBytes = 0, totalAdvisories = 0, globalLimitError: string | undefined;
	for (let start = 0; start < queries.length; start += limits.batchSize) {
		if (signal.aborted || globalLimitError) {
			for (const query of queries.slice(start)) { errors.set(query.idx, signal.aborted ? "Dependency check cancelled" : globalLimitError!); }
			break;
		}
		let pending = queries.slice(start, start + limits.batchSize).map(query => ({ query, pageToken: "", pages: 0,
			seenTokens: new Set<string>(), ids: new Set<string>(), advisories: [] as DependencyVuln[] }));
		const deadline = performance.now() + limits.batchTimeoutMs;
		while (pending.length) {
			try {
				if (signal.aborted) { throw new Error("Dependency check cancelled"); }
				if (globalLimitError) { throw new Error(globalLimitError); }
				const remainingMs = deadline - performance.now();
				if (remainingMs <= 0) { throw new Error("OSV pagination deadline exceeded; results incomplete"); }
				const body = { queries: pending.map(({ query, pageToken }) => ({ package: { name: query.name, ecosystem: query.ecosystem },
					version: query.version, ...(pageToken ? { page_token: pageToken } : {}) })) };
				const response = await fetchJson<OsvBatchResponse>("https://api.osv.dev/v1/querybatch", JSON.stringify(body),
					{ signal, timeoutMs: Math.min(DEPENDENCY_REQUEST_TIMEOUT_MS, remainingMs) });
				if (signal.aborted) { throw new Error("Dependency check cancelled"); }
				if (performance.now() >= deadline) { throw new Error("OSV pagination deadline exceeded; results incomplete"); }
				if (!Array.isArray(response?.results) || response.results.length !== pending.length ||
					response.results.some(r => !r || typeof r !== "object" || Array.isArray(r) ||
						(r.next_page_token !== undefined && typeof r.next_page_token !== "string") ||
						(r.vulns !== undefined && (!Array.isArray(r.vulns) || !r.vulns.every(validOsvVuln))))) { throw new Error("Incomplete OSV response"); }
				const next: typeof pending = [];
				response.results.forEach((result, index) => {
					const state = pending[index], idx = state.query.idx;
					state.pages++;
					resultMap.set(idx, state.advisories);
					for (const vuln of result.vulns ?? []) {
						if (state.ids.has(vuln.id)) { continue; }
						if (state.advisories.length >= limits.maxPackageAdvisories) { errors.set(idx, "OSV package advisory limit exceeded; results incomplete"); break; }
						const advisory: DependencyVuln = { id: vuln.id, source: "OSV", summary: vuln.summary ?? vuln.id,
							severity: osvSeverity(vuln), url: advisoryUrl(vuln) };
						const bytes = Buffer.byteLength(JSON.stringify(advisory), "utf8");
						if (totalAdvisories >= limits.maxTotalAdvisories || retainedBytes + bytes > limits.maxRetainedBytes) {
							globalLimitError = "OSV scan advisory count or byte limit exceeded; results incomplete";
							errors.set(idx, globalLimitError); break;
						}
						state.ids.add(vuln.id); state.advisories.push(advisory); totalAdvisories++; retainedBytes += bytes;
					}
					if (errors.has(idx) || !result.next_page_token) { return; }
					const token = result.next_page_token;
					if (token.length > limits.maxTokenCharacters) { errors.set(idx, "OSV pagination token limit exceeded; results incomplete"); }
					else if (state.seenTokens.has(token)) { errors.set(idx, "OSV repeated a pagination token; results incomplete"); }
					else if (state.pages >= limits.maxPages) { errors.set(idx, "OSV page limit exceeded; results incomplete"); }
					else { state.seenTokens.add(token); state.pageToken = token; next.push(state); }
				});
				pending = next;
			} catch (error) {
				for (const state of pending) { errors.set(state.query.idx, error instanceof Error ? error.message : String(error)); }
				break;
			}
		}
	}
	return resultMap;
}

// ── Latest version APIs ───────────────────────────────────────────────────────

interface LookupContext { signal: AbortSignal; errors: string[]; cache: DependencyLookupCache; }
function lookupFailure(context: LookupContext, lookup: string, error: unknown): void {
	context.errors.push(`${lookup}: ${error instanceof Error ? error.message : String(error)}`);
}

async function getNpmLatest(name: string, context: LookupContext): Promise<string | null> {
	try {
		return await context.cache.run(JSON.stringify(["npm-latest", name]), async () => {
			const data = await fetchJson<Record<string, string>>(
				`https://registry.npmjs.org/-/package/${encodeURIComponent(name)}/dist-tags`,
				undefined, { signal: context.signal },
			);
			if (typeof data?.latest !== "string" || !data.latest) { throw new Error("Latest version missing from registry response"); }
			return data.latest;
		});
	} catch (error) {
		lookupFailure(context, "npm latest version", error);
		return null;
	}
}

interface PypiPackageInfo {
	latest: string | null;
	deprecated: string | null;
}

async function getPypiInfo(name: string, context: LookupContext): Promise<PypiPackageInfo> {
	try {
		return await context.cache.run(JSON.stringify(["pypi-info", name]), async () => {
			const data = await fetchJson<{
				info: { version: string; classifiers: string[] };
			}>(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`, undefined, { signal: context.signal });
			if (typeof data?.info?.version !== "string" || !data.info.version || !Array.isArray(data.info.classifiers)
				|| data.info.classifiers.some(c => typeof c !== "string")) { throw new Error("Incomplete PyPI metadata response"); }
			const latest = data.info?.version ?? null;
			const classifiers: string[] = data.info?.classifiers ?? [];
			const isInactive = classifiers.some((c) =>
				c.includes("Development Status :: 7 - Inactive"),
			);
			return {
				latest,
				deprecated: isInactive
					? "Package is marked as Inactive on PyPI"
					: null,
			};
		});
	} catch (error) {
		lookupFailure(context, "PyPI metadata", error);
		return { latest: null, deprecated: null };
	}
}

async function getPackagistLatest(name: string, context: LookupContext): Promise<string | null> {
	try {
		return await context.cache.run(JSON.stringify(["packagist-latest", name]), async () => {
			const data = await fetchJson<{
				packages: Record<string, Array<{ version: string }>>;
			}>(`https://packagist.org/p2/${name.split("/").map(encodeURIComponent).join("/")}.json`, undefined, { signal: context.signal });
			const versions = data.packages?.[name];
			if (!Array.isArray(versions) || versions.some(v => !v || typeof v.version !== "string")) {
				throw new Error("Incomplete Packagist metadata response");
			}
			const stable = versions
				.map((v) =>
					v.version.startsWith("v") ? v.version.slice(1) : v.version,
				)
				.filter((v) => /^\d/.test(v) && !/dev|alpha|beta|rc/i.test(v));
			if (!stable.length) { throw new Error("Stable version unavailable in Packagist metadata"); }
			return stable[0];
		});
	} catch (error) {
		lookupFailure(context, "Packagist latest version", error);
		return null;
	}
}

// ── EOL / Deprecation checks ──────────────────────────────────────────────────

/**
 * Maps well-known npm/PyPI package names to their endoflife.date product slug.
 * Only frameworks/libraries with published EOL schedules are listed.
 */
const EOL_DATE_MAP: Record<string, string> = {
	// JavaScript / npm
	"@angular/core": "angular",
	"@angular/common": "angular",
	"@angular/router": "angular",
	"@angular/forms": "angular",
	"@angular/platform-browser": "angular",
	"@angular/platform-browser-dynamic": "angular",
	vue: "vue",
	jquery: "jquery",
	bootstrap: "bootstrap",
	// Python / PyPI
	django: "django",
	ansible: "ansible-core",
	"ansible-core": "ansible-core",
};

interface EolCycle {
	cycle: string;
	eol: string | boolean;
	latest?: string;
}

/**
 * Checks endoflife.date for a known framework/library.
 * Returns a human-readable EOL message or null if not EOL / not tracked.
 */
async function checkEndOfLifeDate(
	name: string,
	version: string,
	context: LookupContext,
): Promise<string | null> {
	const product = EOL_DATE_MAP[name];
	if (!product) {
		return null;
	}
	try {
		return await context.cache.run(JSON.stringify(["lifecycle", product, version]), async () => {
			const cycles = await fetchJson<EolCycle[]>(
				`https://endoflife.date/api/${encodeURIComponent(product)}.json`,
				undefined, { signal: context.signal },
			);
			if (!Array.isArray(cycles) || cycles.some(c => !c || typeof c.cycle !== "string"
				|| typeof c.eol !== "boolean" && typeof c.eol !== "string")) { throw new Error("Incomplete end-of-life response"); }
			const parts = version.replace(/^v/, "").split(".");
			// Try major.minor first, then major only
			const cyclesToTry = [parts.slice(0, 2).join("."), parts[0]].filter(
				Boolean,
			);
			for (const cycle of cyclesToTry) {
				const found = cycles.find((c) => String(c.cycle) === cycle);
				if (!found) {
					continue;
				}
				if (found.eol === false) {
					return null; // not yet EOL
				}
				if (found.eol === true) { return "End of life (source: endoflife.date)"; }
				if (typeof found.eol === "string") {
					const eolDate = new Date(found.eol);
					if (isNaN(eolDate.getTime())) { throw new Error("Invalid end-of-life date"); }
					if (!isNaN(eolDate.getTime()) && eolDate <= new Date()) {
						return `End of life since ${found.eol} (source: endoflife.date)`;
					}
				}
				return null;
			}
			throw new Error("No matching release cycle in end-of-life metadata");
		});
	} catch (error) {
		lookupFailure(context, "End-of-life metadata", error);
	}
	return null;
}

/**
 * Checks whether a specific npm package version carries a deprecation notice
 * from the npm registry. Returns the deprecation message or null.
 */
async function checkNpmDeprecated(
	name: string,
	version: string,
	context: LookupContext,
): Promise<string | null> {
	try {
		return await context.cache.run(JSON.stringify(["npm-maintenance", name, version]), async () => {
			// Scoped packages: @scope/name → @scope%2Fname in URL path
			const npmPath = name.startsWith("@")
				? "@" + encodeURIComponent(name.slice(1))
				: encodeURIComponent(name);
			const data = await fetchJson<{ name: string; version: string; deprecated?: string }>(
				`https://registry.npmjs.org/${npmPath}/${encodeURIComponent(version)}`,
				undefined, { signal: context.signal },
			);
			if (!data || typeof data !== "object" || Array.isArray(data) || data.name !== name || data.version !== version
				|| data.deprecated !== undefined && typeof data.deprecated !== "string") { throw new Error("Invalid npm maintenance response"); }
			return typeof data.deprecated === "string" ? data.deprecated : null;
		});
	} catch (error) {
		lookupFailure(context, "npm maintenance metadata", error);
		return null;
	}
}

// ── Main scan entry point ─────────────────────────────────────────────────────

export interface ScanDependenciesOptions {
	progress?: vscode.Progress<{ message?: string; increment?: number }>;
	token?: vscode.CancellationToken;
	/** Optional extension context — when provided, local CVE DB is used to augment OSV results. */
	extensionContext?: vscode.ExtensionContext;
}

export async function scanDependencies(
	options: ScanDependenciesOptions = {},
): Promise<DependencyResult[]> {
	const controller = new AbortController();
	const cancellation = options.token?.onCancellationRequested?.(() => controller.abort());
	if (options.token?.isCancellationRequested) { controller.abort(); }
	try { return await scanDependenciesWithSignal(options, controller.signal); }
	finally { cancellation?.dispose(); }
}

async function scanDependenciesWithSignal(options: ScanDependenciesOptions, signal: AbortSignal): Promise<DependencyResult[]> {
	const { progress, extensionContext } = options;
	const report = (msg: string) => progress?.report({ message: msg });

	// 1. Discover manifest files
	if (signal.aborted) { return []; }
	report("Finding dependency files…");
	const manifestGlob = dependencyScanGlob(vscode.workspace.getConfiguration("owaspHelper"));
	if (!manifestGlob) { return []; }
	const fileUris = await vscode.workspace.findFiles(
		manifestGlob,
		"{**/node_modules/**,**/.venv/**,**/vendor/**,**/out/**,**/dist/**}",
	);
	if (signal.aborted || fileUris.length === 0) {
		return [];
	}

	// 2. Parse each manifest
	type RawDep = {
		name: string;
		version: string;
		resolvedVersion: string;
		ecosystem: "npm" | "pypi" | "packagist";
		sourceFile: string;
		installationLocation?: string;
		dependencyPath?: string[];
	};
	const rawDeps: RawDep[] = [];

	for (const uri of fileUris) {
		if (signal.aborted) { return []; }
		const filePath = uri.fsPath;
		const dir = path.dirname(filePath);
		const base = path.basename(filePath);

		if (base === "package.json" || base === "composer.json") {
			const npm = base === "package.json";
			const ecosystem = npm ? "npm" : "packagist";
			const declared = await (npm ? parsePackageJson(filePath) : parseComposerJson(filePath));
			const lockPath = path.join(dir, npm ? "package-lock.json" : "composer.lock");
			let locked: LockedDep[] = [];
			if (fs.existsSync(lockPath)) {
				// A malformed lockfile must not silently become an apparently clean scan.
				locked = await (npm ? parsePackageLock(lockPath, declared.map(dep => dep.name)) : parseComposerLock(lockPath));
			}
			for (const dep of locked) {
				rawDeps.push({
					...dep,
					version: declared.find((p) => p.name === dep.name)?.version ?? dep.version,
					resolvedVersion: exactVersion(dep.version, ecosystem),
					ecosystem,
					sourceFile: lockPath,
				});
			}
			for (const dep of declared) {
				if (!locked.some((p) => p.name === dep.name)) {
					rawDeps.push({
						...dep,
						resolvedVersion: exactVersion(dep.version, ecosystem),
						ecosystem,
						sourceFile: filePath,
					});
				}
			}
		} else if (base === "requirements.txt") {
			for (const dep of await parseRequirementsTxt(filePath)) {
				rawDeps.push({
					...dep,
					resolvedVersion: /^==[^=]/.test(dep.version) ? exactVersion(dep.version.slice(2), "pypi") : "",
					ecosystem: "pypi",
					sourceFile: filePath,
				});
			}
		} else if (base === "poetry.lock") {
			for (const dep of await parsePoetryLock(filePath)) {
				rawDeps.push({
					...dep,
					resolvedVersion: exactVersion(dep.version, "pypi"),
					ecosystem: "pypi",
					sourceFile: filePath,
				});
			}
		} else if (base === "Pipfile.lock") {
			for (const dep of await parsePipfileLock(filePath)) {
				rawDeps.push({
					...dep,
					resolvedVersion: exactVersion(dep.version, "pypi"),
					ecosystem: "pypi",
					sourceFile: filePath,
				});
			}
		}
	}

	if (rawDeps.length === 0 || signal.aborted) {
		return [];
	}

	// 3. Query OSV for known vulnerabilities
	report(`Checking ${rawDeps.length} packages for known vulnerabilities…`);
	const osvEco: Record<string, string> = {
		npm: "npm",
		pypi: "PyPI",
		packagist: "Packagist",
	};
	const osvQueries = rawDeps
		.map((d, i) => ({
			idx: i,
			name: d.name,
			version: d.resolvedVersion,
			ecosystem: osvEco[d.ecosystem] ?? d.ecosystem,
		}))
		.filter((q) => /^\d/.test(q.version)); // only proper semver versions

	const checkErrors = new Map<number, string>();
	const vulnMap = await queryOsvBatch(osvQueries, checkErrors, signal);
	const checkedAt = new Date().toISOString();

	// 4. Fetch latest versions and EOL/deprecation status with bounded concurrency
	report("Fetching latest versions and EOL status…");

	interface DepCheckResult {
		latest: string | null;
		deprecated: string | null;
		metadataStatus: "complete" | "incomplete" | "cancelled";
		metadataErrors: string[];
	}
	const metadataCache = new DependencyLookupCache(signal);

	const latestTasks = rawDeps.map(
		(dep) => async (): Promise<DepCheckResult> => {
			if (signal.aborted) {
				return { latest: null, deprecated: null, metadataStatus: "cancelled", metadataErrors: ["Dependency check cancelled"] };
			}
			const context: LookupContext = { signal, errors: [], cache: metadataCache };
			if (!dep.resolvedVersion) { context.errors.push("Exact installed version unavailable; version-specific maintenance checks skipped"); }
			const metadata = () => ({ metadataStatus: signal.aborted ? "cancelled" as const : context.errors.length ? "incomplete" as const : "complete" as const,
				metadataErrors: context.errors });
			if (dep.ecosystem === "npm") {
				const [latest, npmDep, eolDep] = await Promise.all([
					getNpmLatest(dep.name, context),
					dep.resolvedVersion ? checkNpmDeprecated(dep.name, dep.resolvedVersion, context) : null,
					dep.resolvedVersion ? checkEndOfLifeDate(dep.name, dep.resolvedVersion, context) : null,
				]);
				return { latest, deprecated: npmDep ?? eolDep, ...metadata() };
			}
			if (dep.ecosystem === "pypi") {
				const [info, eolDep] = await Promise.all([
					getPypiInfo(dep.name, context),
					dep.resolvedVersion ? checkEndOfLifeDate(dep.name, dep.resolvedVersion, context) : null,
				]);
				return {
					latest: info.latest,
					deprecated: info.deprecated ?? eolDep,
					...metadata(),
				};
			}
			if (dep.ecosystem === "packagist") {
				return {
					latest: await getPackagistLatest(dep.name, context),
					deprecated: null,
					...metadata(),
				};
			}
			return { latest: null, deprecated: null, ...metadata() };
		},
	);
	let depCheckResults: DepCheckResult[];
	try { depCheckResults = await withConcurrency(latestTasks, 8); }
	finally { metadataCache.dispose(); }

	// 5. Augment with local CVE DB (if available and not cancelled)
	const localCveMap = new Map<number, DependencyVuln[]>();
	let localDatabase: NonNullable<DependencyResult["localDatabase"]> = { status: extensionContext ? "unavailable" : "not used", lastUpdated: null, candidateLookup: "not run" };
	const localFailed = new Set<number>();
	if (extensionContext && !signal.aborted) {
		report("Cross-referencing local CVE database…");
		try {
			const { searchByPackageName, getStatus } =
				await import("./cveDatabase");
			const dbStatus = getStatus(extensionContext);
			localDatabase = { status: dbStatus.downloaded ? "available" : "not downloaded", lastUpdated: dbStatus.lastUpdated, staleAfterDays: vscode.workspace.getConfiguration("owaspHelper").get<number>("cveStalenessDays", 7), candidateLookup: dbStatus.downloaded ? "attempted" : "not run" };
			if (dbStatus.downloaded) {
				const localTasks = rawDeps.map((dep, idx) => async () => {
					if (signal.aborted) {
						return;
					}
					try {
						const records = await searchByPackageName(
							extensionContext,
							dep.name,
						);
						if (records.length > 0) {
							const existing = new Set(
								(vulnMap.get(idx) ?? []).map((v) => v.id),
							);
							const newVulns: DependencyVuln[] = records
								.filter((r) => !existing.has(r.cveId))
								.map((r) => ({
									id: r.cveId,
									source: "CVE List V5 (name match)" as const,
									summary: "Unverified name match; affected version and ecosystem must be reviewed. " + (r.description.slice(0, 200) || r.cveId),
									severity: "unknown" as const,
									url: `https://www.cve.org/CVERecord?id=${encodeURIComponent(r.cveId)}`,
								}));
							if (newVulns.length > 0) {
								localCveMap.set(idx, newVulns);
							}
						}
					} catch {
						localFailed.add(idx);
					}
				});
				await withConcurrency(localTasks, 4);
			}
		} catch {
			/* import failed or DB not available — continue without local CVEs */
		}
	}

	// 6. Assemble results
	return rawDeps.map((dep, i) => {
		const { latest, deprecated } = depCheckResults[i] ?? {
			latest: null,
			deprecated: null,
		};
		const osvVulns = vulnMap.get(i) ?? [];
		const localVulns = localCveMap.get(i) ?? [];
		return {
			name: dep.name,
			metadataStatus: depCheckResults[i]?.metadataStatus ?? "incomplete",
			metadataErrors: depCheckResults[i]?.metadataErrors ?? ["Metadata checks did not complete"],
			checkError: checkErrors.get(i),
			checkedAt,
			versionSource: !dep.resolvedVersion ? "unresolved" as const : /(?:package-lock\.json|composer\.lock|poetry\.lock|Pipfile\.lock)$/.test(dep.sourceFile) ? "lockfile" as const : "manifest pin" as const,
			installationLocation: dep.installationLocation,
			dependencyPath: dep.dependencyPath,
			localDatabase: { ...localDatabase, candidateLookup: localFailed.has(i) ? "failed" as const : localDatabase.candidateLookup },
			requestedVersion: dep.version,
			resolvedVersion: dep.resolvedVersion,
			latestVersion: latest,
			isOutdated: dep.resolvedVersion !== "" && latest !== null && isNewer(dep.resolvedVersion, latest),
			vulnerabilities: osvVulns,
			localCandidates: localVulns,
			checkStatus: !dep.resolvedVersion ? "unresolved" : !checkErrors.has(i) && vulnMap.has(i) ? "checked" : "failed",
			ecosystem: dep.ecosystem,
			sourceFile: dep.sourceFile,
			isDeprecated: deprecated !== null,
			deprecationReason: deprecated,
		};
	});
}
