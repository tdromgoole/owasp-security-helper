import * as vscode from "vscode";
import { ALL_RULES } from "./rules";
import { SecurityFinding, Severity } from "./types";
import { scanDocumentWithConfiguration } from "./scanEngine";
import { EVIDENCE_LABELS, findingEvidence } from "./findingEvidence";
import { recordDiagnosticSnapshots } from "./diagnosticSnapshots";

/** Map our severity to VS Code DiagnosticSeverity */
function toDiagSeverity(s: Severity): vscode.DiagnosticSeverity {
	switch (s) {
		case "critical":
			return vscode.DiagnosticSeverity.Error;
		case "warning":
			return vscode.DiagnosticSeverity.Warning;
		case "info":
			return vscode.DiagnosticSeverity.Information;
	}
}

/** Synchronous adapter retained for rule tests and callers outside the background scan service. */
export function scanDocument(document: vscode.TextDocument): SecurityFinding[] {
	return scanDocumentWithConfiguration(document, vscode.workspace.getConfiguration("owaspHelper"), ALL_RULES);
}

/**
	* Converts SecurityFindings into VS Code Diagnostics and publishes them.
	*/
export function publishDiagnostics(
	document: vscode.TextDocument,
	findings: SecurityFinding[],
	collection: vscode.DiagnosticCollection,
): void {
	// Do not raise diagnostics for findings suppressed with owasp-ignore comments
	const activeFindings = findings.filter((f) => !f.justification);
	const diagnostics: vscode.Diagnostic[] = activeFindings.map((f) => {
		const range = new vscode.Range(f.line, f.startChar, f.endLine ?? f.line, f.endChar);
		const evidence = findingEvidence(f);
		const message = `[${f.rule.id}] ${f.rule.title}: ${f.rule.description}\nConfidence: ${evidence.confidence.toUpperCase()} (${EVIDENCE_LABELS[evidence.method]})\n${evidence.summary}`;
		const diag = new vscode.Diagnostic(
			range,
			message,
			toDiagSeverity(f.rule.severity),
		);
		diag.source = "OWASP Security Helper";
		if (evidence.references?.length) {
			diag.relatedInformation = evidence.references.map(reference => new vscode.DiagnosticRelatedInformation(
				new vscode.Location(document.uri, new vscode.Range(reference.line, reference.startChar, reference.endLine, reference.endChar)),
				`Name-based input reference: ${reference.text}. This is not a proven data-flow path.`));
		}
		diag.code = {
			value: f.rule.id,
			target: f.rule.reference
				? vscode.Uri.parse(f.rule.reference)
				: vscode.Uri.parse("https://owasp.org/Top10/"),
		};
		return diag;
	});

	recordDiagnosticSnapshots(document, diagnostics, activeFindings);
	collection.set(document.uri, diagnostics);
}
