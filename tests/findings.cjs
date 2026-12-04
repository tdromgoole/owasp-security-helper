const test = require('node:test');
const assert = require('node:assert/strict');
const { buildSuppression, suppressionReason, suppressionSource } = require('../out/suppressions');
const { findingDetailsHtml } = require('../out/findingDetails');

test('targeted suppressions support each comment syntax and expire after source changes', () => {
  for (const language of ['javascript', 'typescript', 'python', 'php', 'xml', 'nginx', 'apacheconf']) {
    const source = 'eval(userInput);';
    const comment = buildSuppression(language, 'A03-EVAL-INJECTION', source, 'Reviewed input boundary');
    if (language === 'xml') assert.equal(comment.slice(4, -3).includes('--'), false);
    assert.equal(suppressionReason(comment, 'A03-EVAL-INJECTION', source), 'Reviewed input boundary');
    assert.equal(suppressionReason(comment, 'A03-EVAL-INJECTION', 'eval(otherInput);'), undefined);
    assert.equal(suppressionReason(comment, 'OTHER-RULE', source), undefined);
  }
  assert.equal(suppressionReason('// owasp-ignore: OLD-RULE -- legacy reason', 'OLD-RULE', 'old code'), 'legacy reason');
  assert.throws(() => buildSuppression('xml', 'RULE', 'source', 'reason --> injected'), /single-line/);
  assert.throws(() => buildSuppression('python', 'RULE', 'source', 'reason\ncode'), /single-line/);
  assert.throws(() => buildSuppression('python', 'RULE', 'source', ' '), /single-line/);
});

test('document suppressions exclude suppression comments from the source fingerprint', () => {
  const source = '<?xml version="1.0"?>\n<configuration/>\n';
  const comment = buildSuppression('xml', 'MISSING-HEADER', source, 'Handled by gateway');
  const withComment = source.replace('\n', '\n' + comment + '\n');
  assert.equal(suppressionSource(withComment, 0, true), source);
  assert.equal(suppressionReason(comment, 'MISSING-HEADER', suppressionSource(withComment, 0, true)), 'Handled by gateway');
});

test('finding explanations distinguish pattern evidence and escape source and examples', () => {
  const finding = { rule: { id: 'A03-EVAL-INJECTION', description: '<unsafe>' },
    filePath: '/project/source.js', matchedText: 'eval(', reviewedSource: 'eval("<script>");' };
  const html = findingDetailsHtml(finding);
  assert.match(html, /Why it matters/);
  assert.match(html, /before treating it as a confirmed vulnerability/);
  assert.match(html, /JSON.parse/);
  assert.ok(!html.includes('<script>'));
  assert.match(findingDetailsHtml({ ...finding, documentLevel: true }), /Required configuration was not found/);
});

test('scanner honors XML document suppressions and stacked line suppressions, then reactivates changed code', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const vm = require('node:vm');
  const { createRequire } = require('node:module');
  const filename = path.resolve(__dirname, '../out/diagnosticProvider.js');
  const realRequire = createRequire(filename);
  const rules = [
    { id: 'RULE-ONE', title: 'One', severity: 'warning', languages: [], patterns: [/eval\(/] },
    { id: 'RULE-TWO', title: 'Two', severity: 'warning', languages: [], patterns: [/eval\(/] },
    { id: 'MISSING-HEADER', title: 'Header', severity: 'warning', languages: ['xml'], patterns: [], documentMustMatch: /<safe-header\/>/ },
  ];
  const sandbox = { exports: {}, require: id => id === 'vscode'
    ? { workspace: { getConfiguration: () => ({ get: (_key, fallback) => fallback }) } }
    : id === './rules' ? { ALL_RULES: rules } : realRequire(id) };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), sandbox);
  function scan(text, languageId) {
    const lines = text.split('\n');
    return sandbox.exports.scanDocument({ languageId, lineCount: lines.length,
      uri: { fsPath: languageId === 'xml' ? '/project/web.config' : '/project/file.js' },
      getText: () => text, lineAt: i => ({ text: lines[i] }) });
  }
  const source = 'eval(input);';
  const text = ['RULE-ONE', 'RULE-TWO'].map(rule => buildSuppression('javascript', rule, source, 'Reviewed')).join('\n') + '\n' + source;
  assert.ok(scan(text, 'javascript').every(f => f.justification === 'Reviewed'));
  assert.ok(scan(text.replace(source, 'eval(changed);'), 'javascript').every(f => !f.justification));
  const xml = '<?xml version="1.0"?>\n<configuration/>\n';
  const xmlComment = buildSuppression('xml', 'MISSING-HEADER', xml, 'Gateway provides header');
  const suppressedXml = xml.replace('\n', '\n' + xmlComment + '\n');
  assert.equal(scan(suppressedXml, 'xml')[0].justification, 'Gateway provides header');
  assert.equal(scan(suppressedXml.replace('<configuration/>', '<configuration changed="true"/>'), 'xml')[0].justification, undefined);
});
