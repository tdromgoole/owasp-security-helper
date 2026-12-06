import type { DependencyResult } from "./dependencyScanner";
import { escapeHtml } from "./reportUtils";

export function dependencyCoverage(results: DependencyResult[]): { total: number; checked: number; failed: number; unresolved: number; noKnown: number } {
	return { total: results.length,
		checked: results.filter(r => r.checkStatus === "checked").length,
		failed: results.filter(r => r.checkStatus === "failed").length,
		unresolved: results.filter(r => r.checkStatus === "unresolved").length,
		noKnown: results.filter(r => r.checkStatus === "checked" && r.vulnerabilities.length === 0).length };
}

export function localDatabaseDescription(result: DependencyResult): string {
	const db = result.localDatabase;
	if (!db) { return "Local CVE database: status not recorded."; }
	if (db.status !== "available") { return `Local CVE database: ${db.status}.`; }
	const updated = db.lastUpdated ? Date.parse(db.lastUpdated) : NaN;
	const checked = result.checkedAt ? Date.parse(result.checkedAt) : NaN;
	if (!Number.isFinite(updated) || !Number.isFinite(checked) || updated > checked) { return "Local CVE database available; age unknown."; }
	const days = Math.floor((checked - updated) / 86400000);
	return `Local CVE database updated ${db.lastUpdated} (${days} day(s) old at scan time${days >= (db.staleAfterDays ?? 7) ? "; stale" : ""}).`;
}

export function dependencyTransparencyHtml(results: DependencyResult[]): string {
	const coverage = dependencyCoverage(results);
	const row = (r: DependencyResult) => {
		const outcome = r.checkStatus === "unresolved" ? "Version unresolved — OSV check skipped"
			: r.checkStatus === "failed" ? `OSV lookup failed: ${r.checkError ?? "reason not recorded"}`
			: r.vulnerabilities.length ? `${r.vulnerabilities.length} known advisory match(es)` : "No known vulnerabilities found by OSV";
		const chain = r.dependencyPath?.length ? `Project → ${r.dependencyPath.join(" → ")}` : "Dependency chain unavailable in parsed lockfile/manifest";
		const advisories = [...r.vulnerabilities, ...(r.localCandidates ?? [])].map(v =>
			`<li>${escapeHtml(v.source ?? (r.localCandidates?.includes(v) ? "CVE List V5 (name match)" : "OSV"))}: <a href="${escapeHtml(v.url)}">${escapeHtml(v.id)}</a></li>`).join("");
		return `<tr><td>${escapeHtml(r.ecosystem)}: <strong>${escapeHtml(r.name)}</strong><br>${escapeHtml(r.sourceFile)}</td>
			<td>${escapeHtml(r.resolvedVersion || "Unresolved")}<br>Version source: ${escapeHtml(r.versionSource ?? "not recorded")}<br>Recorded requirement/version: ${escapeHtml(r.requestedVersion)}</td>
			<td>${escapeHtml(outcome)}<br>${r.checkStatus === "unresolved" ? "OSV lookup: not attempted" : "OSV lookup time: " + escapeHtml(r.checkedAt ?? "not recorded")}<ul>${advisories}</ul>${r.localDatabase?.candidateLookup === "failed" ? "Local candidate lookup failed." : ""}
			<br>Registry / maintenance: ${escapeHtml(r.metadataStatus ?? "status not recorded")}
			${r.metadataErrors?.length ? `<ul>${r.metadataErrors.map(error => `<li>${escapeHtml(error)}</li>`).join("")}</ul>` : ""}</td>
			<td>${escapeHtml(chain)}${r.installationLocation ? `<br>Lockfile location: ${escapeHtml(r.installationLocation)}` : ""}</td></tr>`;
	};
	const databases = [...new Set(results.map(localDatabaseDescription))];
	return `<section class="dependency-transparency"><h2>Dependency scan coverage</h2>
		<p>OSV checks completed: <strong>${coverage.checked} / ${coverage.total}</strong> discovered package entries · Failed: ${coverage.failed} · Version unresolved: ${coverage.unresolved} · No known OSV vulnerabilities: ${coverage.noKnown}.</p>
		<p>Locked or pinned versions are queried against the live OSV service. Runtime installations are not inspected. OSV does not supply a database publication timestamp with these results.</p>
		<p>${databases.map(escapeHtml).join("<br>")} Local CVE results are unverified name matches, not version-confirmed vulnerabilities.</p>
		<details><summary>Package check details (${coverage.total})</summary><table style="width:100%;text-align:left;overflow-wrap:anywhere"><thead><tr><th>Package / source file</th><th>Exact version checked</th><th>Outcome / advisory source</th><th>Dependency path</th></tr></thead><tbody>${results.map(row).join("")}</tbody></table></details></section>`;
}
