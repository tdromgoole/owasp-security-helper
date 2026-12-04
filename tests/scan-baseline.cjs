const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { saveBaseline, loadBaseline, compareScan, baselinePath, comparisonHtml } = require('../out/scanBaseline');
const { writeSecurityReport, loadSavedReport, writeMarkdownReport } = require('../out/reportWriter');
function fixture(fn) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'scan-baseline-'));
  const finding = (source, line = 0, ruleId = 'RULE') => ({
    rule: { id: ruleId, title: '<Review input>', description: 'Description', severity: 'warning', category: 'Test', languages: [], patterns: [] },
    line, startChar: 0, endChar: source.length, matchedText: 'call(', reviewedSource: source,
    filePath: path.join(root, 'source.js'),
  });
  fs.writeFileSync(path.join(root, 'source.js'), 'source');
  try { fn(root, finding); } finally { fs.rmSync(root, { recursive: true, force: true }); }
}

test('baseline comparison persists explicit acceptance, tracks moved findings, and handles duplicates', () => fixture((root, f) => {
  assert.equal(compareScan(root, [], 'scope', [], false).state, 'missing');
  saveBaseline(root, [f('call(old);'), f('call(duplicate);'), f('call(duplicate);', 1)], 'scope');
  assert.equal(loadBaseline(root).entries.length, 3);
  const before = fs.readFileSync(baselinePath(root), 'utf8');
  const result = compareScan(root, [f('call(old);', 100), f('call(duplicate);', 101), f('call(new);', 102)], 'scope', [f('').filePath], false);
  assert.equal(result.existing.length, 2);
  assert.equal(result.newFindings.length, 1);
  assert.equal(result.resolved.length, 1);
  assert.equal(result.existing[0].line, 100);
  assert.equal(fs.readFileSync(baselinePath(root), 'utf8'), before, 'comparison never updates accepted baseline');
}));

test('incomplete coverage and suppressions are not reported as resolved; incompatible settings are explicit', () => fixture((root, f) => {
  saveBaseline(root, [f('call(old);')], 'scope');
  const partial = compareScan(root, [], 'scope', [], false);
  assert.equal(partial.resolved.length, 0);
  assert.equal(partial.notEvaluated.length, 1);
  assert.equal(compareScan(root, [], 'scope', [f('').filePath], true).resolved.length, 0);
  const suppressed = compareScan(root, [{ ...f('call(old);'), justification: 'Reviewed' }], 'scope', [f('').filePath], false);
  assert.equal(suppressed.notEvaluated.length, 1);
  assert.equal(suppressed.resolved.length, 0);
  assert.equal(compareScan(root, [], 'other-scope', [], false).state, 'incompatible');
  assert.equal(compareScan(root, [], 'scope', [f('').filePath], false).resolved.length, 1);
  fs.unlinkSync(f('').filePath);
  assert.equal(compareScan(root, [], 'scope', [], false).resolved.length, 1);
}));

test('invalid baselines fail visibly and cannot escape the workspace', () => fixture((root, f) => {
  saveBaseline(root, [f('call(old);')], 'scope');
  const baseline = loadBaseline(root);
  baseline.entries[0].file = '../outside.js';
  fs.writeFileSync(baselinePath(root), JSON.stringify(baseline));
  assert.equal(compareScan(root, [], 'scope', [], false).state, 'error');
  assert.throws(() => saveBaseline(root, [{ ...f('call(old);'), filePath: path.resolve(root, '../outside.js') }], 'scope'), /outside/);
}));

test('HTML, Markdown and reopened reports preserve comparison results and escape finding text', () => fixture((root, f) => {
  saveBaseline(root, [f('call(old);')], 'scope');
  const findings = [f('call(new);')];
  const comparison = compareScan(root, findings, 'scope', [f('').filePath], false);
  const htmlPath = writeSecurityReport(findings, root, 1, 0, comparison);
  assert.equal(loadSavedReport(htmlPath).comparison.newFindings.length, 1);
  const html = fs.readFileSync(htmlPath, 'utf8');
  assert.match(html, /New findings: 1/);
  assert.match(html, /Resolved findings: 1/);
  assert.ok(!comparisonHtml(comparison).includes('<Review input>'));
  const md = fs.readFileSync(writeMarkdownReport(findings, root, 1, 0, comparison), 'utf8');
  assert.match(md, /New findings: 1/);
}));
