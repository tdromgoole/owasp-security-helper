import * as vscode from "vscode";
import { diagnosticFinding } from "./diagnosticSnapshots";

/** Apply only the recorded literal edit to the unchanged, open document. Leave saving to the user. */
export async function applySecurityFix(document: vscode.TextDocument, diagnostic: vscode.Diagnostic): Promise<boolean> {
	const finding = diagnosticFinding(document, diagnostic);
	const fix = finding?.suggestedFix;
	if (!fix) {
		void vscode.window.showWarningMessage("OWASP Helper: This fix is no longer current. Rescan before applying it.");
		return false;
	}
	const line = document.lineAt(fix.line).text;
	if (fix.originalText !== "false" || fix.replacement !== "true" || line.slice(fix.startChar, fix.endChar) !== fix.originalText) { return false; }
	const edit = new vscode.WorkspaceEdit();
	edit.replace(document.uri, new vscode.Range(fix.line, fix.startChar, fix.line, fix.endChar), fix.replacement);
	const applied = await vscode.workspace.applyEdit(edit);
	if (!applied) { void vscode.window.showWarningMessage("OWASP Helper: The fix could not be applied. Rescan and try again."); }
	return applied;
}
