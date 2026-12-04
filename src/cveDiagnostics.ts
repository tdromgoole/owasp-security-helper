import type * as vscode from "vscode";
import type { CveProgressEvent } from "./cveDatabase";

let channel: vscode.OutputChannel | undefined;
let windowApi: Pick<typeof vscode.window, "showErrorMessage"> | undefined;

export function initializeCveDiagnostics(context: vscode.ExtensionContext, window: typeof vscode.window): void {
	channel = window.createOutputChannel("OWASP Helper");
	windowApi = window;
	context.subscriptions.push(channel);
}

export function logCve(message: string): void {
	channel?.appendLine(`[${new Date().toISOString()}] CVE: ${message}`);
}

export function logCveProgress(event: CveProgressEvent): void {
	if (event.event === "download_progress" || event.event === "index_progress") { return; }
	logCve(JSON.stringify(event));
}

export function reportCveFailure(stage: string, error: unknown): void {
	const detail = error instanceof Error ? error.stack ?? error.message : String(error);
	logCve(`FAILED during ${stage}\n${detail}`);
	void windowApi?.showErrorMessage(`CVE database failed during ${stage}. See OWASP Helper logs for details.`, "Show Logs").then((action) => {
		if (action === "Show Logs") { channel?.show(true); }
	});
}
