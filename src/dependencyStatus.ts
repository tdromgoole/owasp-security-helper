import type { DependencyResult } from "./dependencyScanner";

/** Shared by both reports so unavailable checks never look like clean scans. */
export function dependencyWarnings(results: DependencyResult[]): string[] {
	return results.flatMap((r) => {
		const label = `${r.name} (${r.resolvedVersion || r.requestedVersion})`;
		const warnings: string[] = [];
		if (r.checkStatus !== "checked") {
			warnings.push(`${label}: ${r.checkStatus === "unresolved" ? "exact installed version unavailable; vulnerability check skipped" : "vulnerability lookup failed; results incomplete"}.`);
		}
		if (r.latestVersion === null) {
			warnings.push(`${label}: latest version unavailable.`);
		}
		if (r.metadataStatus === "incomplete" || r.metadataStatus === "cancelled") {
			warnings.push(`${label}: registry/maintenance checks ${r.metadataStatus}; ${(r.metadataErrors ?? []).join("; ") || "details unavailable"}.`);
		}
		return warnings;
	});
}
