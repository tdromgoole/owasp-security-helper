import * as vscode from "vscode";
import { SecurityFinding } from "./types";
import { buildSuppression, suppressionSource, validateSuppressionReason } from "./suppressions";
import { javascriptAnalysis } from "./javascriptAnalysis";

/** Return the recorded reason only after the reviewed source was successfully edited. */
export async function suppressFinding(finding: SecurityFinding, suppliedReason?: string): Promise<string | undefined> {
	const uri = vscode.Uri.file(finding.filePath);
	const doc = await vscode.workspace.openTextDocument(uri);
	const documentLevel = !!finding.rule.documentMustMatch || finding.documentLevel === true;
	const source = suppressionSource(doc.getText(), finding.line, documentLevel, finding.endLine);
	const versionChanged = (): boolean => finding.documentVersion !== undefined && finding.documentVersion !== doc.version
		|| finding.documentLanguage !== undefined && finding.documentLanguage !== doc.languageId;
	if (finding.reviewedSource === undefined || source !== finding.reviewedSource || versionChanged()) {
		void vscode.window.showWarningMessage("OWASP Helper: The code has changed. Rescan before suppressing this finding.");
		return undefined;
	}
	const jsxComment = ["javascriptreact", "typescriptreact"].includes(doc.languageId)
		&& javascriptAnalysis(doc.getText(), doc.languageId, doc.uri.fsPath)?.jsxCommentLines.includes(finding.line);
	const commentLanguage = jsxComment ? "jsx" : doc.languageId;
	const validate = (value: string) => validateSuppressionReason(commentLanguage, value);
	const reason = suppliedReason ?? await vscode.window.showInputBox({
		title: `Suppress ${finding.rule.id}`,
		prompt: "Why is this finding acceptable? Changes to the reviewed code will reactivate it.",
		validateInput: validate,
	});
	if (reason === undefined || validate(reason)) { return undefined; }
	// Input prompts yield control; ensure the document did not change while reviewing.
	if (versionChanged() || suppressionSource(doc.getText(), finding.line, documentLevel, finding.endLine) !== source) {
		void vscode.window.showWarningMessage("OWASP Helper: The code has changed. Rescan before suppressing this finding.");
		return undefined;
	}
	let line = documentLevel ? 0 : finding.line;
	// Keep XML declarations first, as required by XML.
	if (documentLevel && doc.languageId === "xml" && doc.lineAt(0).text.startsWith("<?xml")) { line = 1; }
	const indent = doc.lineAt(Math.min(line, doc.lineCount - 1)).text.match(/^\s*/)?.[0] ?? "";
	const edit = new vscode.WorkspaceEdit();
	const eol = doc.eol === vscode.EndOfLine.CRLF ? "\r\n" : "\n";
	edit.insert(uri, new vscode.Position(line, 0), indent + buildSuppression(commentLanguage, finding.rule.id, source, reason) + eol);
	if (!await vscode.workspace.applyEdit(edit)) { return undefined; }
	if (!await doc.save()) { void vscode.window.showWarningMessage("OWASP Helper: Suppression is applied in the editor. Save the file to keep it."); }
	return reason.trim();
}
