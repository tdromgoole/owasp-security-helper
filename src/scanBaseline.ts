import * as fs from "fs";
import * as path from "path";
import { createHash } from "crypto";
import { SecurityFinding, Severity } from "./types";
import { escapeHtml } from "./reportUtils";

export interface BaselineEntry {
	key: string; file: string; line: number; ruleId: string; title: string; severity: Severity;
}
export interface ScanBaseline { version: 1; savedAt: string; scope: string; entries: BaselineEntry[]; }
export interface ScanComparison {
	state: "ready" | "missing" | "incompatible" | "error";
	baselineDate?: string; message?: string;
	newFindings: BaselineEntry[]; existing: BaselineEntry[]; resolved: BaselineEntry[]; notEvaluated: BaselineEntry[];
}
const filename = "scan-baseline.json";
export function baselinePath(root: string): string { return path.join(root, ".securityReport", filename); }
function relative(root: string, file: string): string {
	const value = path.relative(root, file).replace(/\\/g, "/");
	if (!value || value === ".." || value.startsWith("../") || path.isAbsolute(value)) { throw new Error("Finding is outside the baseline workspace"); }
	return process.platform === "win32" ? value.toLowerCase() : value;
}
export function baselineEntries(findings: SecurityFinding[], root: string): BaselineEntry[] {
	return findings.map(f => {
		const file = relative(root, f.filePath);
		// Source identity survives line insertions, but changed code is reviewed as new.
		const source = f.documentLevel ? "document-check" : (f.reviewedSource ?? f.matchedText).trim();
		const key = createHash("sha256").update(JSON.stringify([file, f.rule.id, source])).digest("hex");
		return { key, file, line: f.line, ruleId: f.rule.id, title: f.rule.title, severity: f.rule.severity };
	});
}
export function saveBaseline(root: string, findings: SecurityFinding[], scope: string): void {
	const destination = baselinePath(root);
	fs.mkdirSync(path.dirname(destination), { recursive: true });
	const baseline: ScanBaseline = { version: 1, savedAt: new Date().toISOString(), scope,
		entries: baselineEntries(findings.filter(f => !f.justification), root) };
	const temporary = destination + ".tmp";
	try { fs.writeFileSync(temporary, JSON.stringify(baseline, null, 2)); fs.renameSync(temporary, destination); }
	finally { fs.rmSync(temporary, { force: true }); }
}
export function loadBaseline(root: string): ScanBaseline | undefined {
	const source = baselinePath(root);
	let raw: unknown;
	try { raw = JSON.parse(fs.readFileSync(source, "utf8")); }
	catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") { return undefined; } throw error; }
	const value = raw as ScanBaseline;
	if (!value || value.version !== 1 || typeof value.scope !== "string" || typeof value.savedAt !== "string" || !Array.isArray(value.entries)
		|| value.entries.some(e => !e || typeof e.key !== "string" || typeof e.file !== "string" || typeof e.ruleId !== "string" || typeof e.title !== "string"
			|| !Number.isInteger(e.line) || e.line < 0 || !["critical", "warning", "info"].includes(e.severity)
			|| e.file.includes("\\") || path.isAbsolute(e.file) || e.file.split("/").includes(".."))) {
		throw new Error("Saved scan baseline is invalid. Save a new baseline after reviewing a complete scan.");
	}
	return value;
}
export function compareScan(root: string, findings: SecurityFinding[], scope: string, scannedFiles: string[], cancelled: boolean): ScanComparison {
	const result: ScanComparison = { state: "missing", newFindings: [], existing: [], resolved: [], notEvaluated: [] };
	let baseline: ScanBaseline | undefined;
	try { baseline = loadBaseline(root); } catch (error) { return { ...result, state: "error", message: String(error) }; }
	if (!baseline) { return result; }
	result.baselineDate = baseline.savedAt;
	if (baseline.scope !== scope) { return { ...result, state: "incompatible", message: "Scan mode, settings, or rules differ from the baseline. Use the same settings or save a new baseline." }; }
	result.state = "ready";
	const previous = new Map<string, BaselineEntry[]>();
	for (const entry of baseline.entries) { const values = previous.get(entry.key) ?? []; values.push(entry); previous.set(entry.key, values); }
	const entries = baselineEntries(findings, root);
	findings.forEach((finding, index) => {
		const entry = entries[index];
		const old = previous.get(entry.key)?.shift();
		if (finding.justification) { if (old) { result.notEvaluated.push(old); } return; }
		(old ? result.existing : result.newFindings).push(entry);
	});
	const covered = new Set(scannedFiles.map(file => relative(root, file)));
	for (const entries of previous.values()) {
		for (const entry of entries) {
			let deleted = false;
			try { fs.statSync(path.join(root, entry.file)); } catch (error) { deleted = (error as NodeJS.ErrnoException).code === "ENOENT"; }
			(!cancelled && (covered.has(entry.file) || deleted) ? result.resolved : result.notEvaluated).push(entry);
		}
	}
	return result;
}

export function comparisonHtml(comparison?: ScanComparison): string {
	if (!comparison) { return ""; }
	if (comparison.state === "missing") { return '<section class="scan-comparison"><h2>Changes since baseline</h2><p>No scan baseline saved. After reviewing a completed workspace scan, use Save Scan Baseline.</p></section>'; }
	if (comparison.state !== "ready") { return `<section class="scan-comparison"><h2>Comparison unavailable</h2><p>${escapeHtml(comparison.message ?? "")}</p></section>`; }
	const group = (title: string, entries: BaselineEntry[], open = false) => `<details${open ? " open" : ""}><summary>${title}: ${entries.length}</summary>${entries.length ? `<ul>${entries.map(e => `<li><strong>${escapeHtml(e.ruleId)}</strong> ${escapeHtml(e.title)} — ${escapeHtml(e.file)}:${e.line + 1}</li>`).join("")}</ul>` : "<p>None.</p>"}</details>`;
	return `<section class="scan-comparison"><h2>Changes since baseline</h2><p>Baseline: ${escapeHtml(comparison.baselineDate ?? "")} · Active static findings only. Resolved means no longer detected, not proof of a fix.</p>${group("New findings", comparison.newFindings, true)}${group("Existing findings", comparison.existing)}${group("Resolved findings", comparison.resolved)}${group("Not evaluated or suppressed", comparison.notEvaluated)}</section>`;
}
