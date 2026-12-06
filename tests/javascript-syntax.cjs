const test = require('node:test');
const assert = require('node:assert/strict');
const { createScanner } = require('./helpers/scanner.cjs');
const { buildSuppression, suppressionSource } = require('../out/suppressions');
const { javascriptAnalysis } = require('../out/javascriptAnalysis');

for (const language of ['javascript', 'typescript', 'javascriptreact', 'typescriptreact']) {
  test(`${language}: comments and code-looking literals do not become executable findings`, () => {
    const scan = createScanner();
    const text = '// eval(input);\n/* localStorage.setItem("token", value); */\n'
      + 'const example = "eval(input); Math.random(); new Function(code);";\n'
      + 'const regex = /eval\\(input\\)/;\n'
      + 'const template = `document.write(input);`;\n';
    assert.equal(scan.scan(text, language).length, 0);
  });
  test(`${language}: multiline eval and property access have precise ranges`, () => {
    const scanner = createScanner();
    const text = 'const value = eval /* reviewed? */ (\r\n  userInput\r\n);';
    const finding = scanner.scan(text, language).find(f => f.rule.id === 'A03-EVAL-INJECTION');
    assert.ok(finding);
    assert.equal(finding.line, 0);
    assert.equal(finding.endLine, 2);
    assert.equal(finding.startChar, 14);
    assert.equal(finding.endChar, 1);
    assert.equal(finding.reviewedSource, text.replace(/\r\n/g, '\n'));
    const document = scanner.document(text, language);
    let diagnostics;
    scanner.publishDiagnostics(document, [finding], { set: (_uri, values) => { diagnostics = values; } });
    assert.equal(diagnostics[0].range.end.line, 2);
  });
}

test('template interpolations are executable even when literal chunks look like code', () => {
  const findings = createScanner().scan('const x = `eval(fake) ${eval(real)} document.write(fake)`;', 'javascript');
  assert.equal(findings.filter(f => f.rule.id === 'A03-EVAL-INJECTION').length, 1);
  assert.equal(findings.filter(f => f.rule.id === 'A03-XSS-INNERHTML').length, 0);
});

test('fallback rules skip literal matches but still find executable code later on the same line', () => {
  const findings = createScanner().scan('const example = "Math.random()"; const token = Math.random();', 'javascript');
  assert.equal(findings.filter(f => f.rule.id === 'A02-INSECURE-RANDOM').length, 1);
  assert.ok(findings.find(f => f.rule.id === 'A02-INSECURE-RANDOM').startChar > 30);
});

test('secret and CSP rules continue inspecting literal values and comments', () => {
  const ids = createScanner().scan('const password = "hunter2";\nconst csp = "script-src \'unsafe-eval\'";\n// AKIAIOSFODNN7EXAMPLE', 'javascript').map(f => f.rule.id);
  assert.ok(ids.includes('A02-HARDCODED-SECRET'));
  assert.ok(ids.includes('CSP-UNSAFE-EVAL'));
  assert.ok(ids.includes('GEN-HARDCODED-CLOUD-KEY'));
});

test('multiline SQL, timers, HTML sinks and storage calls are recognized', () => {
  const scanner = createScanner();
  const examples = [
    ['A03-SQL-INJECTION', 'db.query(\n  `SELECT * FROM users WHERE id = ${req.params.id}`\n);'],
    ['JS-SETTIMEOUT-STRING', 'setTimeout(\n  "alert(1)",\n  100\n);'],
    ['A03-XSS-INNERHTML', 'element["innerHTML"] =\n  userInput;'],
    ['JS-SENSITIVE-STORAGE', 'localStorage\n  .setItem(\n    "token",\n    value\n  );'],
  ];
  for (const [rule, text] of examples) { assert.ok(scanner.scan(text, 'typescript').some(f => f.rule.id === rule), rule); }
  assert.ok(!scanner.scan('db.query("SELECT * FROM users WHERE id = ?", [req.params.id]);', 'typescript').some(f => f.rule.id === 'A03-SQL-INJECTION'));
  assert.ok(!scanner.scan('setTimeout(callback, 100);', 'typescript').some(f => f.rule.id === 'JS-SETTIMEOUT-STRING'));
  assert.ok(!scanner.scan('const storage = { setItem() {} }; storage.setItem("token", value);', 'typescript').some(f => f.rule.id === 'JS-SENSITIVE-STORAGE'));
});

test('named, namespace, and CommonJS child_process bindings are followed without loading packages', () => {
  const scanner = createScanner();
  for (const text of [
    'import { exec as run } from "node:child_process"; run(\n req.query.command\n);',
    'import * as cp from "child_process"; cp.execSync(req.body.command);',
    'const {exec: run} = require("child_process"); run(req.query.command);',
  ]) { assert.ok(scanner.scan(text, 'typescript').some(f => f.rule.id === 'JS-CHILD-PROCESS-USER-INPUT')); }
  const safe = 'import {spawn} from "node:child_process"; spawn("tool", [req.query.argument]);';
  assert.ok(!scanner.scan(safe, 'typescript').some(f => f.rule.id === 'JS-CHILD-PROCESS-USER-INPUT'));
});

test('JSX text and attributes are distinguished from executable JSX expressions', () => {
  const scanner = createScanner();
  assert.ok(!scanner.scan('const view = <div>eval(userInput);</div>;', 'typescriptreact').some(f => f.rule.id === 'A03-EVAL-INJECTION'));
  assert.ok(scanner.scan('const view = <div>{eval(userInput)}</div>;', 'typescriptreact').some(f => f.rule.id === 'A03-EVAL-INJECTION'));
  const multiline = 'const view = <div\n dangerouslySetInnerHTML={{\n  __html: userInput\n }}\n/>;';
  assert.ok(scanner.scan(multiline, 'typescriptreact').some(f => f.rule.id === 'JS-DANGEROUS-INNER-HTML'));
  assert.ok(!scanner.scan('const view = <div dangerouslySetInnerHTML={{__html: "<b>static</b>"}} />;', 'typescriptreact').some(f => f.rule.id === 'JS-DANGEROUS-INNER-HTML'));
});

test('multiline suppressions expire when only an argument line changes', () => {
  const scanner = createScanner();
  const text = 'eval(\n userInput\n);';
  const source = suppressionSource(text, 0, false, 2);
  const comment = buildSuppression('typescript', 'A03-EVAL-INJECTION', source, 'Reviewed all arguments');
  const suppressed = `${comment}\n${text}`;
  assert.equal(scanner.scan(suppressed, 'typescript')[0].justification, 'Reviewed all arguments');
  assert.equal(scanner.scan(suppressed.replace('userInput', 'changedInput'), 'typescript')[0].justification, undefined);
});

test('parse results are cached by language, file and complete source, then refreshed after edits', () => {
  const first = javascriptAnalysis('eval(value)', 'javascript', '/app/a.js');
  assert.equal(javascriptAnalysis('eval(value)', 'javascript', '/app/a.js'), first);
  assert.notEqual(javascriptAnalysis('JSON.parse(value)', 'javascript', '/app/a.js'), first);
  assert.equal(javascriptAnalysis('eval(value)', 'python', '/app/a.py'), undefined);
  assert.equal(javascriptAnalysis(' '.repeat(1024 * 1024 + 1), 'javascript', '/app/large.js'), undefined);
});

test('incomplete editor input remains scannable and legacy pattern mode is available', () => {
  assert.ok(createScanner().scan('eval(\n userInput', 'typescript').some(f => f.rule.id === 'A03-EVAL-INJECTION'));
  assert.ok(createScanner({ javascriptAnalysis: 'patterns' }).scan('// eval(userInput)', 'javascript').some(f => f.rule.id === 'A03-EVAL-INJECTION'));
});

test('SQL input heuristics ignore literal words and imports from unrelated libraries', () => {
  const scanner = createScanner();
  assert.ok(!scanner.scan('db.query("SELECT request.body " + "constant");', 'typescript').some(f => f.rule.id === 'A03-SQL-INJECTION'));
  assert.ok(!scanner.scan('import {exec} from "my-query-library"; exec(req.body.query);', 'typescript').some(f => f.rule.id === 'JS-CHILD-PROCESS-USER-INPUT'));
});

function loadWithVscode(name, vscode) {
  const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
  const { createRequire } = require('node:module');
  const filename = path.resolve(__dirname, `../out/${name}.js`), realRequire = createRequire(filename);
  const sandbox = { exports: {}, require: id => id === 'vscode' ? vscode : realRequire(id) };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), sandbox);
  return sandbox.exports;
}

test('suppression code actions retain the entire multiline reviewed source', () => {
  const scanner = createScanner(), text = 'eval(\n input\n);';
  const finding = scanner.scan(text, 'typescript')[0];
  const document = scanner.document(text, 'typescript');
  const { SecurityCodeActionProvider } = loadWithVscode('codeActionProvider', {
    CodeActionKind: { QuickFix: 'quickfix' },
    CodeAction: class { constructor(title) { this.title = title; } },
    Uri: { parse: uri => uri },
  });
  const diagnostic = { source: 'OWASP Security Helper', code: { value: finding.rule.id },
    range: { start: { line: 0, character: 0 }, end: { line: 2, character: 1 } } };
  require('../out/diagnosticSnapshots').recordDiagnosticSnapshots(document, [diagnostic], [finding]);
  const actions = new SecurityCodeActionProvider().provideCodeActions(document, diagnostic.range, { diagnostics: [diagnostic] });
  const argument = actions.find(action => action.command?.command === 'owaspHelper.suppressFinding').command.arguments[0];
  assert.equal(argument.endLine, 2);
  assert.equal(argument.reviewedSource, text);
});

test('nested JSX suppressions insert valid JSX comments and stale multiline findings cannot be suppressed', async () => {
  const scanner = createScanner();
  let text = 'const view = <main>\n  <div\n    dangerouslySetInnerHTML={{__html: input}}\n  />\n</main>;';
  const document = { languageId: 'typescriptreact', uri: { fsPath: '/app/view.tsx' },
    get lineCount() { return text.split('\n').length; }, getText: () => text,
    lineAt: line => ({ text: text.split('\n')[line] }), save: async () => true };
  let insertion;
  const { suppressFinding } = loadWithVscode('suppressFinding', {
    Uri: { file: fsPath => ({ fsPath }) }, EndOfLine: { CRLF: 2 },
    Position: class { constructor(line, character) { Object.assign(this, { line, character }); } },
    WorkspaceEdit: class { insert(uri, position, value) { insertion = { uri, position, value }; } },
    workspace: { openTextDocument: async () => document, applyEdit: async () => {
      const lines = text.split('\n'); lines.splice(insertion.position.line, 0, insertion.value.trimEnd()); text = lines.join('\n'); return true;
    } }, window: { showWarningMessage: () => {} },
  });
  const finding = scanner.scan(text, 'typescriptreact', '/app/view.tsx').find(f => f.rule.id === 'JS-DANGEROUS-INNER-HTML');
  assert.equal(await suppressFinding(finding, 'Reviewed HTML boundary'), 'Reviewed HTML boundary');
  assert.ok(insertion.value.startsWith('  {/* owasp-ignore:'));
  const ts = require('typescript');
  assert.equal(ts.createSourceFile('view.tsx', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX).parseDiagnostics.length, 0);
  assert.equal(scanner.scan(text, 'typescriptreact').find(f => f.rule.id === finding.rule.id).justification, 'Reviewed HTML boundary');
  const stale = scanner.scan(text, 'typescriptreact')[0];
  text = text.replace('__html: input', '__html: changedInput');
  insertion = undefined;
  assert.equal(await suppressFinding(stale, 'This review is stale'), undefined);
  assert.equal(insertion, undefined);
});

test('saved reports preserve multiline ranges and reviewed source', () => {
  const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
  const { writeSecurityReport, loadSavedReport } = require('../out/reportWriter');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'owasp-syntax-'));
  try {
    const finding = createScanner().scan('eval(\n input\n);', 'typescript', path.join(root, 'source.ts'))[0];
    const html = writeSecurityReport([finding], root, 1, 0);
    const saved = loadSavedReport(html).findings[0];
    assert.equal(saved.endLine, 2);
    assert.equal(saved.reviewedSource, finding.reviewedSource);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('non-JavaScript scans do not load the syntax parser or TypeScript compiler', () => {
  const { execFileSync } = require('node:child_process');
  const path = require('node:path');
  const script = `
    const assert = require('node:assert/strict');
    const scanner = require('./tests/helpers/scanner.cjs').createScanner();
    scanner.scan('pickle.loads(input)', 'python');
    assert.ok(!require.cache[require.resolve('typescript')]);
    assert.ok(!require.cache[require.resolve('./out/javascriptSyntax')]);
    scanner.scan('eval(input)', 'javascript');
    assert.ok(require.cache[require.resolve('./out/javascriptSyntax')]);
  `;
  execFileSync(process.execPath, ['-e', script], { cwd: path.resolve(__dirname, '..'), windowsHide: true });
});
