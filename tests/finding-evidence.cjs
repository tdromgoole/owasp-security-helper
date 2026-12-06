const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createScanner } = require('./helpers/scanner.cjs');
const { findingEvidence, normalizeEvidence } = require('../out/findingEvidence');
const { findingDetailsHtml } = require('../out/findingDetails');
const { ScanWorkerClient } = require('../out/scanWorkerClient');
const { writeSecurityReport, writeMarkdownReport, loadSavedReport } = require('../out/reportWriter');

test('severity and confidence are independent; line matches never pretend to prove input flow', () => {
  const pattern = createScanner({ javascriptAnalysis: 'patterns' }).scan('eval(req.body.code);', 'javascript')[0];
  const syntax = createScanner().scan('eval(input);', 'javascript')[0];
  assert.equal(pattern.rule.severity, 'critical');
  assert.equal(syntax.rule.severity, 'critical');
  assert.equal(pattern.evidence.confidence, 'low');
  assert.equal(pattern.evidence.method, 'pattern');
  assert.equal(syntax.evidence.confidence, 'medium');
  assert.equal(syntax.evidence.method, 'syntax');
  assert.match(syntax.evidence.summary, /Input origin.*not been established/);
});

test('direct request-style expressions retain their source locations and honest confidence', () => {
  const scanner = createScanner();
  const text = 'const result = eval(\n  req.body.code\n);';
  const finding = scanner.scan(text, 'typescript')[0];
  assert.equal(finding.evidence.method, 'input-reference');
  assert.equal(finding.evidence.confidence, 'medium');
  assert.match(finding.evidence.summary, /Names are heuristic.*not proven/);
  const reference = finding.evidence.references[0];
  assert.equal(reference.text, 'req.body.code');
  assert.equal(reference.line, 1);
  assert.equal(text.split('\n')[reference.line].slice(reference.startChar, reference.endChar), reference.text);
  const document = scanner.document(text, 'typescript');
  let diagnostics;
  scanner.publishDiagnostics(document, [finding], { set: (_uri, values) => { diagnostics = values; } });
  assert.equal(diagnostics[0].severity, 0);
  assert.match(diagnostics[0].message, /Confidence: MEDIUM/);
  assert.equal(diagnostics[0].relatedInformation[0].location.uri, document.uri);
  assert.equal(diagnostics[0].relatedInformation[0].location.range.start.line, 1);
  assert.match(diagnostics[0].relatedInformation[0].message, /not a proven data-flow path/);
});

test('literal names, type names, object keys and callbacks are not input references', () => {
  for (const text of ['eval("req.body.code");', 'eval(value as req);', 'eval({req: "literal"});', 'eval(() => req.body.code);']) {
    const finding = createScanner().scan(text, 'typescript').find(f => f.rule.id === 'A03-EVAL-INJECTION');
    assert.equal(finding.evidence.method, 'syntax', text);
    assert.equal(finding.evidence.references, undefined, text);
  }
});

test('input evidence refers only to the checked sink value, not unrelated arguments or JSX attributes', () => {
  const scanner = createScanner();
  const timer = scanner.scan('setTimeout("fixed()", req.body.delay);', 'javascript').find(f => f.rule.id === 'JS-SETTIMEOUT-STRING');
  assert.equal(timer.evidence.method, 'syntax');
  const jsx = scanner.scan('const view = <div data-name={req.body.name} dangerouslySetInnerHTML={{__html: markup}} />;', 'typescriptreact')
    .find(f => f.rule.id === 'JS-DANGEROUS-INNER-HTML');
  assert.equal(jsx.evidence.method, 'syntax');
  const html = scanner.scan('const view = <div dangerouslySetInnerHTML={{__html: req.body.html}} />;', 'typescriptreact')
    .find(f => f.rule.id === 'JS-DANGEROUS-INNER-HTML');
  assert.equal(html.evidence.references[0].text, 'req.body.html');
});

test('evidence does not claim a full flow path through assignments or assume sanitizers are trustworthy', () => {
  const scanner = createScanner();
  const indirect = scanner.scan('const data = req.body.code;\neval(data);', 'typescript').find(f => f.rule.id === 'A03-EVAL-INJECTION');
  assert.equal(indirect.evidence.method, 'syntax');
  const sanitized = scanner.scan('element.innerHTML = sanitize(req.body.html);', 'typescript').find(f => f.rule.id === 'A03-XSS-INNERHTML');
  assert.equal(sanitized.evidence.method, 'input-reference');
  assert.match(sanitized.evidence.summary, /sanitization.*not proven/);
});

test('missing configuration and legacy saved findings use conservative evidence', () => {
  const missing = createScanner().scan('\n', 'xml', '/project/web.config').find(f => f.rule.id === 'HDR-MISSING-HSTS');
  assert.equal(missing.evidence.method, 'missing-configuration');
  assert.equal(missing.evidence.confidence, 'low');
  assert.match(missing.evidence.summary, /may be supplied elsewhere/);
  assert.equal(findingEvidence({ documentLevel: false }).confidence, 'low');
  assert.equal(findingEvidence({ documentLevel: true }).method, 'missing-configuration');
});

test('confidence filtering is independent of severity and always defaults to all findings', () => {
  const text = 'eval(input);\nconst password = "hunter2";';
  const all = createScanner().scan(text, 'javascript');
  assert.ok(all.some(f => f.evidence.confidence === 'low'));
  const filtered = createScanner({ minimumConfidence: 'medium' }).scan(text, 'javascript');
  assert.ok(filtered.length > 0);
  assert.ok(filtered.every(f => f.evidence.confidence === 'medium'));
  assert.equal(createScanner({ minimumConfidence: 'medium' }).scan('pickle.loads(input)', 'python').length, 0);
  assert.equal(createScanner({ minimumConfidence: 'unexpected' }).scan(text, 'javascript').length, all.length);
});

test('HTML, Markdown and reopened reports retain evidence and safely render untrusted reference text', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'owasp-evidence-'));
  try {
    const finding = createScanner().scan('eval(req.body.code);', 'javascript', path.join(root, 'source.js'))[0];
    const htmlPath = writeSecurityReport([finding], root, 1, 0);
    const loaded = loadSavedReport(htmlPath).findings[0];
    assert.deepEqual(loaded.evidence, finding.evidence);
    const html = fs.readFileSync(htmlPath, 'utf8');
    assert.match(html, /Confidence:.*MEDIUM/s);
    assert.match(html, /req.body.code/);
    const md = fs.readFileSync(writeMarkdownReport([finding], root, 1, 0), 'utf8');
    assert.match(md, /\*\*Confidence:\*\* MEDIUM/);
    assert.match(md, /Input reference \(line 1\):/);
    const hostile = { ...finding, evidence: { ...finding.evidence, summary: '<img src=x onerror=alert(1)>',
      references: [{ ...finding.evidence.references[0], text: '<script>alert(1)</script>' }] } };
    assert.ok(!findingDetailsHtml(hostile).includes('<script>'));
    assert.ok(!findingDetailsHtml(hostile).includes('<img src=x'));
    assert.match(findingDetailsHtml(hostile), /&lt;script&gt;/);
    const hostileMd = fs.readFileSync(writeMarkdownReport([hostile], root, 1, 0), 'utf8');
    assert.ok(!hostileMd.includes('<img src=x'));
    assert.ok(!hostileMd.includes('<script>'));
    // Reports written before evidence was introduced still reopen with a conservative fallback.
    const jsonPath = htmlPath.replace(/\.html$/, '.json');
    const legacy = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
    delete legacy.findings[0].evidence;
    fs.writeFileSync(jsonPath, JSON.stringify(legacy));
    assert.equal(findingEvidence(loadSavedReport(htmlPath).findings[0]).confidence, 'low');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('malformed saved evidence cannot invent a high-confidence or unsupported analysis method', () => {
  for (const value of [null, { method: '__proto__', confidence: 'medium', summary: 'x' },
    { method: 'pattern', confidence: 'medium', summary: 'x' },
    { method: 'taint-verified', confidence: 'medium', summary: 'x' }, { method: 'syntax', confidence: 'high', summary: 'x' },
    { method: 'input-reference', confidence: 'medium', summary: 'x', references: [{ text: 'req', line: -1 }] }]) {
    assert.equal(normalizeEvidence(value), undefined);
  }
});

test('name-based references do not become high-confidence claims when a local variable resembles a request', () => {
  const finding = createScanner().scan('const req = {body: {code: "2 + 2"}}; eval(req.body.code);', 'javascript')[0];
  assert.equal(finding.evidence.confidence, 'medium');
  assert.match(finding.evidence.summary, /Names are heuristic/);
  assert.match(finding.evidence.summary, /exploitability.*not proven/);
});

test('evidence lists and imported metadata are bounded', () => {
  const values = Array.from({ length: 20 }, (_, i) => `req.body.value${i}`).join(',');
  const finding = createScanner().scan(`eval([${values}].join(""));`, 'typescript')[0];
  assert.equal(finding.evidence.references.length, 8);
  const bounded = normalizeEvidence({ ...finding.evidence, summary: 'x'.repeat(5000),
    references: finding.evidence.references.map(reference => ({ ...reference, text: 'x'.repeat(500) })) });
  assert.equal(bounded.summary.length, 1000);
  assert.ok(bounded.references.every(reference => reference.text.length === 160));
});

test('real worker caches preserve evidence and isolate nested metadata from caller mutation', async () => {
  const client = new ScanWorkerClient();
  const input = { text: 'eval(req.body.code);', filePath: '/project/source.js', languageId: 'javascript',
    settings: { severity: 'all', ignoredRules: [], javascriptAnalysis: 'syntax', minimumConfidence: 'all' } };
  try {
    const first = await client.scan(input);
    assert.equal(first.findings[0].evidence.method, 'input-reference');
    first.findings[0].evidence.references[0].text = 'caller mutation';
    first.findings[0].evidence.summary = 'caller mutation';
    const cached = await client.scan(input);
    assert.equal(cached.cached, true);
    assert.equal(cached.findings[0].evidence.references[0].text, 'req.body.code');
    assert.notEqual(cached.findings[0].evidence.summary, 'caller mutation');
    assert.equal((await client.scan({ ...input, settings: { ...input.settings, minimumConfidence: 'medium' } })).cached, false);
  } finally { client.dispose(); }
});
