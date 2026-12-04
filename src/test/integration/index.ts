import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import * as vscode from "vscode";

async function until(check: () => boolean): Promise<void> {
	const deadline = Date.now() + 15000;
	while (!check()) {
		if (Date.now() > deadline) { throw new Error("Timed out waiting for extension diagnostics"); }
		await new Promise(resolve => setTimeout(resolve, 100));
	}
}

export async function run(): Promise<void> {
	const extension = vscode.extensions.getExtension("ThomasDromgoole.owasp-security-helper");
	assert.ok(extension, "Packaged extension must be installed");
	await extension.activate();
	for (const resource of ["out/extension.js", "out/cveWorker.js", "out/sql-wasm.wasm"]) {
		assert.ok(fs.existsSync(path.join(extension.extensionPath, resource)), resource);
	}
	const commands = await vscode.commands.getCommands(true);
	for (const command of ["scanWorkspace", "showReport", "openCveDatabase", "suppressFinding", "saveScanBaseline"]) {
		assert.ok(commands.includes(`owaspHelper.${command}`), command);
	}
	const root = vscode.workspace.workspaceFolders![0].uri;
	const uri = vscode.Uri.joinPath(root, "sample.js");
	const doc = await vscode.workspace.openTextDocument(uri);
	await vscode.window.showTextDocument(doc);
	const diagnostics = () => vscode.languages.getDiagnostics(uri).filter(d =>
		d.source === "OWASP Security Helper" && typeof d.code === "object" && d.code.value === "A03-EVAL-INJECTION");
	await until(() => diagnostics().length === 1);
	const diagnostic = diagnostics()[0];
	let suppress: vscode.CodeAction | undefined;
	for (let attempt = 0; attempt < 30 && !suppress; attempt++) {
		try {
			const actions = await vscode.commands.executeCommand<vscode.CodeAction[]>("vscode.executeCodeActionProvider", uri, diagnostic.range, vscode.CodeActionKind.QuickFix.value, 20);
			suppress = actions?.find(action => action.command?.command === "owaspHelper.suppressFinding");
		} catch (error) {
			if (!(error instanceof Error) || !/cancel/i.test(error.name + error.message)) { throw error; }
		}
		if (!suppress) { await new Promise(resolve => setTimeout(resolve, 100)); }
	}
	assert.ok(suppress?.command, "Suppression quick fix must be available");
	await vscode.commands.executeCommand("owaspHelper.suppressFinding", suppress.command.arguments![0], "Reviewed fixture for integration testing");
	await until(() => diagnostics().length === 0);
	assert.match(doc.getText(), /owasp-ignore: A03-EVAL-INJECTION @[a-f0-9]{16} -- Reviewed fixture/);
	const edit = new vscode.WorkspaceEdit();
	const line = doc.lineAt(1);
	edit.replace(uri, line.range, "eval(otherInput);");
	assert.ok(await vscode.workspace.applyEdit(edit));
	await doc.save();
	await until(() => diagnostics().length === 1);
	await vscode.commands.executeCommand("owaspHelper.scanWorkspace");
	const reports = path.join(root.fsPath, ".securityReport");
	assert.ok(fs.existsSync(reports), "Workspace scan must save a report");
	const htmlReports = fs.readdirSync(reports).filter(name => name.endsWith(".html"));
	assert.ok(htmlReports.some(name => {
		const html = fs.readFileSync(path.join(reports, name), "utf8");
		return html.includes("Why it matters:") && html.includes("eval(otherInput);") && html.includes("Example alternative");
	}), "Saved report must explain findings and include reviewed source and an example");
	await vscode.commands.executeCommand("owaspHelper.saveScanBaseline");
	const baselineFile = path.join(reports, "scan-baseline.json");
	assert.ok(fs.existsSync(baselineFile), "Explicit baseline command must persist the scan");
	const accepted = fs.readFileSync(baselineFile, "utf8");
	const move = new vscode.WorkspaceEdit();
	move.insert(uri, new vscode.Position(0, 0), "// inserted line\n");
	move.insert(uri, doc.positionAt(doc.getText().length), "\neval(newInput);\n");
	assert.ok(await vscode.workspace.applyEdit(move));
	await doc.save();
	await vscode.commands.executeCommand("owaspHelper.scanWorkspace");
	const comparisons = () => fs.readdirSync(reports).filter(name => name.endsWith(".json") && name !== "scan-baseline.json")
		.map(name => JSON.parse(fs.readFileSync(path.join(reports, name), "utf8")).comparison).filter(Boolean);
	assert.ok(comparisons().some(c => c.state === "ready" && c.newFindings.some((f: { ruleId: string }) => f.ruleId === "A03-EVAL-INJECTION")
		&& c.existing.some((f: { ruleId: string }) => f.ruleId === "A03-EVAL-INJECTION")), "Moved finding remains existing; added source is new");
	const fix = new vscode.WorkspaceEdit();
	const oldLine = doc.getText().split(/\r?\n/).findIndex(line => line === "eval(otherInput);");
	fix.replace(uri, doc.lineAt(oldLine).range, "JSON.parse(otherInput);");
	assert.ok(await vscode.workspace.applyEdit(fix));
	await doc.save();
	await vscode.commands.executeCommand("owaspHelper.scanWorkspace");
	assert.ok(comparisons().some(c => c.resolved.some((f: { ruleId: string }) => f.ruleId === "A03-EVAL-INJECTION")), "Removed pattern is resolved");
	assert.equal(fs.readFileSync(baselineFile, "utf8"), accepted, "Subsequent scans must preserve the accepted baseline");
	await vscode.commands.executeCommand("owaspHelper.showReport");
	await vscode.commands.executeCommand("owaspHelper.openCveDatabase");
	console.log("Installed extension: activation, resources, diagnostics, quick fixes, suppression expiry, baseline comparison, scan and panel commands passed.");
}
