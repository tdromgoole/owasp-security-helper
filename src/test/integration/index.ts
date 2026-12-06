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
	for (const resource of ["out/extension.js", "out/cveWorker.js", "out/scanWorker.js", "out/javascriptSyntax.js", "out/sql-wasm.wasm"]) {
		assert.ok(fs.existsSync(path.join(extension.extensionPath, resource)), resource);
	}
	const commands = await vscode.commands.getCommands(true);
	for (const command of ["scanWorkspace", "showReport", "openCveDatabase", "suppressFinding", "saveScanBaseline", "setupLanguage", "showScanLogs", "exportSarif", "applySecurityFix"]) {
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
	const sqlUri = vscode.Uri.joinPath(root, "migration.sql");
	await vscode.workspace.fs.writeFile(sqlUri, Buffer.from("GRANT SELECT ON accounts TO PUBLIC;\n"));
	const sqlDoc = await vscode.workspace.openTextDocument(sqlUri);
	await vscode.window.showTextDocument(sqlDoc);
	const sqlDiagnostics = () => vscode.languages.getDiagnostics(sqlUri).filter(d =>
		d.source === "OWASP Security Helper" && typeof d.code === "object" && d.code.value === "SQL-PUBLIC-GRANT");
	await until(() => sqlDiagnostics().length === 1);
	await vscode.commands.executeCommand("owaspHelper.scanWorkspace");
	await vscode.commands.executeCommand("owaspHelper.saveScanBaseline");
	const sqlBaseline = JSON.parse(fs.readFileSync(baselineFile, "utf8"));
	assert.ok(JSON.stringify(sqlBaseline).includes("SQL-PUBLIC-GRANT"), "Workspace discovery must include SQL scripts");
	const config = vscode.workspace.getConfiguration("owaspHelper");
	await config.update("languages.sql", false, vscode.ConfigurationTarget.Workspace);
	await until(() => sqlDiagnostics().length === 0);
	await vscode.commands.executeCommand("owaspHelper.scanWorkspace");
	assert.ok(comparisons().some(c => c.state === "incompatible"), "Changing languages must invalidate baseline comparison");
	await vscode.commands.executeCommand("owaspHelper.saveScanBaseline");
	assert.ok(!fs.readFileSync(baselineFile, "utf8").includes("SQL-PUBLIC-GRANT"), "Disabled SQL must be excluded from workspace findings");
	await config.update("languages.sql", true, vscode.ConfigurationTarget.Workspace);
	await until(() => sqlDiagnostics().length === 1);
	await config.update("languages.javascript", false, vscode.ConfigurationTarget.Workspace);
	await until(() => diagnostics().length === 0);
	await config.update("languages.javascript", true, vscode.ConfigurationTarget.Workspace);
	await until(() => diagnostics().length > 0);
	const syntaxUri = vscode.Uri.joinPath(root, "syntax.ts");
	const syntaxWatcher = vscode.workspace.createFileSystemWatcher("**/syntax.ts");
	let syntaxCreated = false;
	const createdListener = syntaxWatcher.onDidCreate(() => { syntaxCreated = true; });
	await vscode.workspace.fs.writeFile(syntaxUri, Buffer.from("// eval(fake);\nconst value = eval(\n req.body.code\n);\n"));
	await until(() => syntaxCreated);
	createdListener.dispose(); syntaxWatcher.dispose();
	const syntaxDoc = await vscode.workspace.openTextDocument(syntaxUri);
	await vscode.window.showTextDocument(syntaxDoc);
	const syntaxDiagnostics = () => vscode.languages.getDiagnostics(syntaxUri).filter(d =>
		d.source === "OWASP Security Helper" && typeof d.code === "object" && d.code.value === "A03-EVAL-INJECTION");
	await until(() => syntaxDiagnostics().length === 1);
	assert.equal(syntaxDiagnostics()[0].range.start.line, 1, "Comment examples must not produce executable findings");
	assert.equal(syntaxDiagnostics()[0].range.end.line, 3, "Syntax diagnostics must span the call");
	assert.match(syntaxDiagnostics()[0].message, /Confidence: MEDIUM/);
	assert.equal(syntaxDiagnostics()[0].relatedInformation?.[0]?.location.range.start.line, 2, "Input references link to their actual source line");
	await vscode.commands.executeCommand("owaspHelper.scanWorkspace");
	await vscode.commands.executeCommand("owaspHelper.saveScanBaseline");
	const detectedBaseline = JSON.parse(fs.readFileSync(baselineFile, "utf8"));
	assert.ok(JSON.parse(detectedBaseline.scope).languages.includes("typescript"), "A new language invalidates cached detection");
	assert.ok(!JSON.parse(detectedBaseline.scope).languages.includes("html"), "Generated HTML reports are excluded from detection");
	await vscode.commands.executeCommand("owaspHelper.showReport");
	await vscode.commands.executeCommand("owaspHelper.openCveDatabase");
	const tlsUri = vscode.Uri.joinPath(root, "tls-options.ts");
	const tlsSource = 'const options = { rejectUnauthorized: false, keep: "false" };\n';
	await vscode.workspace.fs.writeFile(tlsUri, Buffer.from(tlsSource));
	const tlsDoc = await vscode.workspace.openTextDocument(tlsUri);
	await vscode.window.showTextDocument(tlsDoc);
	const tlsDiagnostics = () => vscode.languages.getDiagnostics(tlsUri).filter(d =>
		d.source === "OWASP Security Helper" && typeof d.code === "object" && d.code.value === "GEN-TLS-REJECT-DISABLED");
	await until(() => tlsDiagnostics().length === 1);
	const tlsActions = await vscode.commands.executeCommand<vscode.CodeAction[]>("vscode.executeCodeActionProvider", tlsUri, tlsDiagnostics()[0].range);
	const tlsFix = tlsActions?.find(action => action.command?.command === "owaspHelper.applySecurityFix");
	assert.ok(tlsFix?.command, "Syntax-derived TLS fix must be available");
	assert.ok(!tlsFix.isPreferred, "TLS fixes require an explicit user choice");
	assert.equal(await vscode.commands.executeCommand(tlsFix.command.command, ...tlsFix.command.arguments!), true);
	assert.equal(tlsDoc.getText(), tlsSource.replace("rejectUnauthorized: false", "rejectUnauthorized: true"));
	assert.ok(tlsDoc.isDirty, "Quick fixes leave saving to the user");
	await until(() => tlsDiagnostics().length === 0);
	console.log("Installed extension: activation, resources, diagnostics, quick fixes, suppression expiry, baseline comparison, SQL scanning, language toggles, automatic detection, syntax-aware multiline checks, scan and panel commands passed.");
}
