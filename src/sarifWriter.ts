import * as path from "path";
import { createHash } from "crypto";
import { SecurityFinding } from "./types";
import { findingEvidence } from "./findingEvidence";
import { RULES_VERSION } from "./rulesVersion";

export interface SarifScan {
	findings: SecurityFinding[];
	root: string;
	scannedCount: number;
	skippedCount: number;
	cancelled: boolean;
}

function relativeUri(root: string, file: string): string {
	const paths = /^[A-Za-z]:[\\/]|^\\\\/.test(root) ? path.win32 : path.posix;
	if (!paths.isAbsolute(root) || !paths.isAbsolute(file)) { throw new Error("SARIF requires absolute workspace and finding paths."); }
	const relative = paths.relative(root, file);
	if (!relative || paths.isAbsolute(relative) || relative === ".." || relative.startsWith(`..${paths.sep}`)) {
		throw new Error("SARIF export requires all findings to be inside the workspace folder.");
	}
	return relative.split(paths.sep).map(encodeURIComponent).join("/");
}

function region(line: number, startChar: number, endLine: number, endChar: number) {
	if (![line, startChar, endLine, endChar].every(n => Number.isSafeInteger(n) && n >= 0)
		|| endLine < line || endLine === line && endChar < startChar) { throw new Error("Invalid finding location in SARIF export."); }
	// SARIF requires an end column to be greater than the start on a single line.
	return { startLine: line + 1, startColumn: startChar + 1,
		...(endLine > line || endChar > startChar ? { endLine: endLine + 1, endColumn: endChar + 1 } : {}) };
}

/** Export recorded scan evidence, never source snippets or absolute machine paths. */
export function buildSarif(scan: SarifScan, extensionVersion: string) {
	const rules = [...new Map(scan.findings.map(f => [f.rule.id, f.rule])).values()].sort((a, b) => a.id.localeCompare(b.id));
	const level = { critical: "error", warning: "warning", info: "note" } as const;
	const results = scan.findings.map(finding => {
		const uri = relativeUri(scan.root, finding.filePath);
		const evidence = findingEvidence(finding);
		const artifactLocation = { uri, uriBaseId: "%SRCROOT%" };
		return {
			ruleId: finding.rule.id, ruleIndex: rules.findIndex(rule => rule.id === finding.rule.id),
			level: level[finding.rule.severity], message: { text: `${finding.rule.title}. ${evidence.summary}` },
			locations: [{ physicalLocation: { artifactLocation, region: region(finding.line, finding.startChar, finding.endLine ?? finding.line, finding.endChar) } }],
			...(evidence.references?.length ? { relatedLocations: evidence.references.map((ref, index) => ({ id: index + 1,
				message: { text: "Request-style input expression (name heuristic; data flow unverified)." },
				physicalLocation: { artifactLocation, region: region(ref.line, ref.startChar, ref.endLine, ref.endChar) } })) } : {}),
			...(finding.justification ? { suppressions: [{ kind: "inSource", status: "accepted", justification: finding.justification }] } : {}),
			partialFingerprints: { "owaspHelper/v1": createHash("sha256").update(JSON.stringify([uri, finding.rule.id, finding.reviewedSource ?? finding.matchedText])).digest("hex") },
			properties: { confidence: evidence.confidence, evidenceMethod: evidence.method, ...(finding.documentLevel ? { documentLevel: true } : {}) },
		};
	});
	const complete = !scan.cancelled && scan.skippedCount === 0;
	return {
		$schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
		runs: [{ tool: { driver: { name: "OWASP Security Helper", version: extensionVersion,
			informationUri: "https://github.com/tdromgoole/owasp-security-helper",
			rules: rules.map(rule => ({ id: rule.id, shortDescription: { text: rule.title }, fullDescription: { text: rule.description },
				...(rule.reference ? { helpUri: rule.reference } : {}),
				...(rule.fixDescription ? { help: { text: rule.fixDescription } } : {}),
				defaultConfiguration: { level: level[rule.severity] }, properties: { tags: [rule.category], ...(rule.framework ? { framework: rule.framework } : {}) } })) } },
			columnKind: "utf16CodeUnits", results,
			invocations: [{ executionSuccessful: complete, ...(!complete ? { toolExecutionNotifications: [{ level: "warning",
				message: { text: "Workspace scan incomplete: files were skipped or the scan was cancelled. Results represent partial coverage." } }] } : {}) }],
			properties: { rulesVersion: RULES_VERSION, scannedFiles: scan.scannedCount, skippedFiles: scan.skippedCount,
				cancelled: scan.cancelled, scope: "Selected workspace code scan; dependency checks are separate.", sourceSnippetsIncluded: false },
		}],
	};
}
