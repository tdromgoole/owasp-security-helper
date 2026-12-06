import * as vscode from "vscode";
import { LANGUAGE_GUIDES } from "./languageGuides";

export async function showLanguageSetup(): Promise<void> {
	const choices = Object.values(LANGUAGE_GUIDES).map(guide => ({
		label: guide.label, detail: guide.tools, url: guide.url,
	}));
	const selected = await vscode.window.showQuickPick(choices, {
		title: "Set Up a Language in VS Code", matchOnDetail: true,
		placeHolder: "Choose a language to open its editing, runtime, and tooling setup guide",
	});
	if (selected) { await vscode.env.openExternal(vscode.Uri.parse(selected.url)); }
}
