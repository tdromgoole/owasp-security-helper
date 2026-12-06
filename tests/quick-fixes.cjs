const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const { createScanner } = require('./helpers/scanner.cjs');
const { diagnosticFinding, clearDiagnosticSnapshots } = require('../out/diagnosticSnapshots');
const { ScanWorkerClient } = require('../out/scanWorkerClient');
const host = require('./helpers/extension-scan-harness.cjs');

function load(name, vscode) {
  const filename = path.resolve(__dirname, `../out/${name}.js`), realRequire = createRequire(filename);
  const sandbox = { exports: {}, require: id => id === 'vscode' ? vscode : realRequire(id) };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), sandbox);
  return sandbox.exports;
}
function fixture(source = 'const options = { rejectUnauthorized: false };', language = 'typescript') {
  let text = source, apply = true, afterPrompt;
  const warnings = [], edits = [], scanner = createScanner();
  const document = { languageId: language, version: 1, isClosed: false, uri: { fsPath: '/project/source.ts' },
    getText: () => text, get lineCount() { return text.split(/\r?\n/).length; },
    lineAt: index => ({ text: text.split(/\r?\n/)[index] }), save: async () => true };
  const vscode = {
    CodeActionKind: { QuickFix: 'quickfix' }, CodeAction: class { constructor(title) { this.title = title; } },
    Uri: { file: fsPath => ({ fsPath }), parse: value => value },
    Range: class { constructor(line, character, endLine, endChar) { this.start = { line, character }; this.end = { line: endLine, character: endChar }; } },
    Position: class { constructor(line, character) { Object.assign(this, { line, character }); } }, EndOfLine: { CRLF: 2 },
    WorkspaceEdit: class { replace(uri, range, replacement) { this.edit = { uri, range, replacement }; } insert(uri, position, value) { this.insertion = { uri, position, value }; } },
    window: { showWarningMessage: message => warnings.push(message), showInputBox: async () => { afterPrompt?.(); return 'Reviewed context'; } },
    workspace: { openTextDocument: async () => document, applyEdit: async edit => { edits.push(edit); return apply; } },
  };
  const provider = new (load('codeActionProvider', vscode).SecurityCodeActionProvider)();
  let diagnostics;
  function publish() {
    scanner.publishDiagnostics(document, scanner.scan(text, language, document.uri.fsPath), { set: (_uri, values) => { diagnostics = values; } });
  }
  publish();
  const diagnostic = diagnostics.find(d => d.code.value === 'GEN-TLS-REJECT-DISABLED') ?? diagnostics[0];
  const actions = (diag = diagnostic) => provider.provideCodeActions(document, diag.range, { diagnostics: [diag] });
  return { document, diagnostic, actions, warnings, edits, publish,
    applyFix: diag => load('applySecurityFix', vscode).applySecurityFix(document, diag ?? diagnostic),
    suppress: finding => load('suppressFinding', vscode).suppressFinding(finding),
    setAfterPrompt(callback) { afterPrompt = callback; },
    edit(value = text + '\n// changed') { text = value; document.version++; },
    changeWithoutVersion(value) { text = value; }, failApply() { apply = false; } };
}

for (const language of ['javascript', 'typescript', 'javascriptreact', 'typescriptreact']) {
  test(`${language}: TLS fix changes only the recorded boolean and stays opt-in`, async () => {
    const text = 'const example = "rejectUnauthorized: false"; const options = { rejectUnauthorized: false, keep: "false" };';
    const f = fixture(text, language);
    // VS Code may reconstruct diagnostics before requesting code actions.
    const diag = JSON.parse(JSON.stringify(f.diagnostic));
    const action = f.actions(diag).find(a => a.command?.command === 'owaspHelper.applySecurityFix');
    assert.ok(action);
    assert.equal(action.isPreferred, false);
    assert.equal(action.edit, undefined);
    assert.equal(await f.applyFix(diag), true);
    const edit = f.edits[0].edit;
    assert.equal(edit.replacement, 'true');
    assert.equal(text.slice(edit.range.start.character, edit.range.end.character), 'false');
    assert.equal(text.slice(0, edit.range.start.character) + edit.replacement + text.slice(edit.range.end.character),
      text.replace('rejectUnauthorized: false,', 'rejectUnauthorized: true,'));
  });
}

test('TLS fixes preserve CRLF and UTF-16 offsets and skip uncertain syntax or overrides', () => {
  const text = '// heading\r\nconst emoji = "🙂"; const opts = { rejectUnauthorized: false };';
  const f = fixture(text), finding = diagnosticFinding(f.document, f.diagnostic);
  assert.equal(finding.suggestedFix.line, 1);
  assert.equal(text.split('\r\n')[1].slice(finding.suggestedFix.startChar, finding.suggestedFix.endChar), 'false');
  for (const source of [
    'const opts = { rejectUnauthorized: false, ...unknown };',
    'const opts = { rejectUnauthorized: false, rejectUnauthorized: true };',
    'const opts = { rejectUnauthorized: false, [unknown]: true };',
    'const opts = { rejectUnauthorized: falseish };',
    'const opts = { rejectUnauthorized: false as boolean };',
    'const opts = { RejectUnauthorized: false };',
    'const opts = { rejectUnauthorized: false }; const invalid = ;',
  ]) {
    assert.ok(!createScanner().scan(source, 'typescript').some(f => f.suggestedFix), source);
  }
});

test('TLS fixes are absent for pattern mode, other languages and files above the parser limit', () => {
  const source = 'const opts = {rejectUnauthorized:false};';
  assert.ok(!createScanner({ javascriptAnalysis: 'patterns' }).scan(source, 'typescript').some(f => f.suggestedFix));
  assert.ok(!createScanner().scan('requests.get(url, verify=False)', 'python').some(f => f.suggestedFix));
  assert.ok(!createScanner().scan(source + '\n//' + 'x'.repeat(1024 * 1024), 'typescript').some(f => f.suggestedFix));
});

test('stale, closed, different-language and unpublished diagnostics cannot produce modifying actions', async () => {
  for (const change of [f => f.edit(), f => { f.document.isClosed = true; }, f => { f.document.languageId = 'python'; },
	 f => { f.document.uri.fsPath = '/project/renamed.ts'; },
    f => f.changeWithoutVersion('const opts = {rejectUnauthorized:true};'), f => clearDiagnosticSnapshots(f.document)]) {
    const f = fixture();
    change(f);
    assert.equal(f.actions().length, 0);
    assert.equal(await f.applyFix(), false);
    assert.equal(f.edits.length, 0);
    assert.match(f.warnings[0], /no longer current/);
  }
  const f = fixture(), forged = { ...f.diagnostic, message: 'changed' };
  assert.equal(f.actions(forged).length, 0);
});

test('an action obtained before editing is rejected when invoked later', async () => {
  const f = fixture();
  const suppression = f.actions().find(a => a.command?.command === 'owaspHelper.suppressFinding').command.arguments[0];
  assert.equal(suppression.documentVersion, 1);
  f.edit();
  assert.equal(await f.applyFix(), false);
  assert.equal(await f.suppress(suppression), undefined);
  assert.equal(f.edits.length, 0);
});

test('suppression prompts recheck version even when the reviewed line is unchanged', async () => {
  const f = fixture();
  const finding = diagnosticFinding(f.document, f.diagnostic);
  f.setAfterPrompt(() => f.edit());
  assert.equal(await f.suppress(finding), undefined);
  assert.equal(f.edits.length, 0);
});

test('failed edits are reported and returned fix objects cannot mutate recorded snapshots', async () => {
  const f = fixture();
  diagnosticFinding(f.document, f.diagnostic).suggestedFix.replacement = 'bad';
  assert.equal(diagnosticFinding(f.document, f.diagnostic).suggestedFix.replacement, 'true');
  f.failApply();
  assert.equal(await f.applyFix(), false);
  assert.match(f.warnings[0], /could not be applied/);
});

test('hardcoded secrets retain guidance without a generic process.env edit in any language', () => {
  for (const language of ['javascript', 'typescript', 'python', 'php', 'xml', 'go', 'ruby']) {
    const f = fixture('password = "example-secret"', language);
    assert.ok(f.actions().some(a => a.command?.command === 'owaspHelper.showFixGuidance'));
    assert.ok(!f.actions().some(a => a.edit || a.command?.command === 'owaspHelper.applySecurityFix'));
  }
});

test('real workers transfer fixes and cached results isolate nested fix objects', async () => {
  const client = new ScanWorkerClient();
  const request = { filePath: '/project/source.ts', languageId: 'typescript', text: 'const opts = {rejectUnauthorized:false};',
    settings: { severity: 'all', ignoredRules: [], javascriptAnalysis: 'syntax' } };
  try {
    const first = await client.scan(request);
    first.findings.find(f => f.suggestedFix).suggestedFix.replacement = 'bad';
    const cached = await client.scan(request);
    assert.equal(cached.cached, true);
    assert.equal(cached.findings.find(f => f.suggestedFix).suggestedFix.replacement, 'true');
    cached.findings.find(f => f.suggestedFix).suggestedFix.originalText = 'bad';
    assert.equal((await client.scan(request)).findings.find(f => f.suggestedFix).suggestedFix.originalText, 'false');
  } finally { client.dispose(); }
});

test('Copilot actions reject outdated document versions before opening chat', () => {
  const f = host(false), version = f.document.version;
  f.edit('eval(changed);');
  f.commands.get('owaspHelper.askCopilotToFix')({}, {}, f.document, version);
  assert.equal(f.executed.length, 0);
  assert.match(f.messages.at(-1), /code has changed/);
});

test('saved reports and SARIF never restore or expose actionable editor metadata', () => {
  const { writeSecurityReport, loadSavedReport } = require('../out/reportWriter');
  const { buildSarif } = require('../out/sarifWriter');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'owasp-quickfix-'));
  try {
    const finding = createScanner().scan('const opts={rejectUnauthorized:false};', 'typescript', path.join(root, 'source.ts'))[0];
    assert.ok(finding.suggestedFix);
    finding.documentVersion = 1;
    finding.documentLanguage = 'typescript';
    const report = writeSecurityReport([finding], root, 1, 0), json = report.replace(/\.html$/, '.json');
    const data = JSON.parse(fs.readFileSync(json, 'utf8'));
    for (const field of ['suggestedFix', 'documentVersion', 'documentLanguage']) assert.equal(data.findings[0][field], undefined);
    Object.assign(data.findings[0], { suggestedFix: { replacement: 'untrusted-code' }, documentVersion: 1, documentLanguage: 'typescript' });
    fs.writeFileSync(json, JSON.stringify(data));
    const loaded = loadSavedReport(report).findings[0];
    for (const field of ['suggestedFix', 'documentVersion', 'documentLanguage']) assert.equal(loaded[field], undefined);
    const sarif = JSON.stringify(buildSarif({ root, findings: [finding], scannedCount: 1, skippedCount: 0, cancelled: false }, '1'));
    assert.ok(!sarif.includes('suggestedFix'));
    assert.ok(!sarif.includes('documentVersion'));
  } finally {
    assert.equal(path.dirname(root), fs.realpathSync(os.tmpdir()));
    assert.ok(path.basename(root).startsWith('owasp-quickfix-'));
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('republishing empty diagnostics and clearing settings invalidate editor snapshots', () => {
  const first = fixture(), second = fixture();
  clearDiagnosticSnapshots();
  assert.equal(first.actions().length, 0);
  assert.equal(second.actions().length, 0);
  first.changeWithoutVersion('const options = {rejectUnauthorized:true};');
  first.publish();
  assert.equal(first.actions().length, 0);
});
