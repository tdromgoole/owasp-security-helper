import type * as vscode from "vscode";
import type { SecurityFinding } from "./types";
import { suppressionSource } from "./suppressions";

// Diagnostics can be reconstructed by VS Code. Match their values rather than object identity.
let snapshots = new WeakMap<vscode.TextDocument, { version: number; language: string; filePath: string; findings: Map<string, SecurityFinding> }>();
function key(diagnostic: vscode.Diagnostic): string {
	const code = typeof diagnostic.code === "object" && diagnostic.code !== null ? diagnostic.code.value : diagnostic.code;
	const { start, end } = diagnostic.range;
	return JSON.stringify([diagnostic.source, String(code), diagnostic.message, start.line, start.character, end.line, end.character]);
}
function copy(finding: SecurityFinding): SecurityFinding {
	return { ...finding, ...(finding.suggestedFix ? { suggestedFix: { ...finding.suggestedFix } } : {}) };
}
export function recordDiagnosticSnapshots(document: vscode.TextDocument, diagnostics: vscode.Diagnostic[], findings: SecurityFinding[]): void {
	snapshots.set(document, { version: document.version, language: document.languageId, filePath: document.uri.fsPath,
		findings: new Map(diagnostics.map((diagnostic, index) => [key(diagnostic), copy(findings[index])])) });
}
export function clearDiagnosticSnapshots(document?: vscode.TextDocument): void {
	if (document) { snapshots.delete(document); } else { snapshots = new WeakMap(); }
}
export function diagnosticFinding(document: vscode.TextDocument, diagnostic: vscode.Diagnostic): SecurityFinding | undefined {
	const snapshot = snapshots.get(document);
	if (!snapshot || document.isClosed || snapshot.version !== document.version || snapshot.language !== document.languageId
		|| snapshot.filePath !== document.uri.fsPath) { return undefined; }
	const finding = snapshot.findings.get(key(diagnostic));
	if (!finding || finding.reviewedSource === undefined || suppressionSource(document.getText(), finding.line,
		!!finding.documentLevel || !!finding.rule.documentMustMatch, finding.endLine) !== finding.reviewedSource) { return undefined; }
	return { ...copy(finding), documentVersion: snapshot.version, documentLanguage: snapshot.language };
}
