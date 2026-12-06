const test = require('node:test');
const assert = require('node:assert/strict');
const { buildSarif } = require('../out/sarifWriter');
const { createScanner } = require('./helpers/scanner.cjs');
const harness = require('./helpers/extension-scan-harness.cjs');
const tick = () => new Promise(resolve => setImmediate(resolve));
const finding = () => createScanner().scan('eval(req.body.code);', 'javascript', '/project/source.js').find(f => f.rule.id === 'A03-EVAL-INJECTION');
const scan = (findings = [finding()], extra = {}) => ({ root: '/project', findings, scannedCount: 1, skippedCount: 0, cancelled: false, ...extra });

test('SARIF maps evidence, UTF-16 locations, references and rules without source snippets', () => {
  const f = finding();
  const log = buildSarif(scan([f]), '1.3.0');
  const run = log.runs[0], result = run.results[0];
  assert.equal(log.version, '2.1.0');
  assert.equal(run.columnKind, 'utf16CodeUnits');
  assert.equal(run.tool.driver.version, '1.3.0');
  assert.equal(run.tool.driver.rules[result.ruleIndex].id, result.ruleId);
  assert.equal(result.level, 'error');
  assert.equal(result.properties.confidence, 'medium');
  assert.equal(result.properties.evidenceMethod, 'input-reference');
  assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, 'source.js');
  assert.equal(result.locations[0].physicalLocation.region.startLine, f.line + 1);
  assert.equal(result.locations[0].physicalLocation.region.endColumn, f.endChar + 1);
  assert.ok(result.relatedLocations.length);
  assert.equal(run.invocations[0].executionSuccessful, true);
  const serialized = JSON.stringify(log);
  assert.ok(!serialized.includes('/project'));
  assert.ok(!serialized.includes('req.body.code'));
  assert.ok(!serialized.includes('reviewedSource'));
  assert.ok(!serialized.includes('snippet'));
});

test('SARIF deduplicates and orders rule descriptors; severities stay separate from confidence', () => {
  const original = finding();
  const findings = ['warning', 'info', 'critical', 'critical'].map((severity, i) => ({ ...original,
    rule: { ...original.rule, id: severity, severity }, line: i, endLine: i, evidence: undefined }));
  const run = buildSarif(scan(findings), '1').runs[0];
  assert.deepEqual(run.tool.driver.rules.map(r => r.id), ['critical', 'info', 'warning']);
  assert.deepEqual(run.results.map(r => r.level), ['warning', 'note', 'error', 'error']);
  assert.ok(run.results.every(r => r.properties.confidence === 'low'));
});

test('SARIF encodes relative Windows, UNC and POSIX paths and rejects outside paths', () => {
  const f = finding();
  for (const [root, file] of [['C:\\repo', 'C:\\repo\\src\\a #%.ts'], ['\\\\server\\share\\repo', '\\\\server\\share\\repo\\src\\a #%.ts'], ['/repo', '/repo/src/a #%.ts']]) {
    const run = buildSarif(scan([{ ...f, filePath: file }], { root }), '1').runs[0];
    assert.equal(run.results[0].locations[0].physicalLocation.artifactLocation.uri, 'src/a%20%23%25.ts');
  }
  for (const [root, file] of [['/repo', '/other/source.js'], ['C:\\repo', 'D:\\repo\\source.js'], ['/repo', '/repo-other/source.js'], ['/repo', 'relative.js']]) {
    assert.throws(() => buildSarif(scan([{ ...f, filePath: file }], { root }), '1'));
  }
});

test('SARIF preserves suppressions, multiline regions and location-independent fingerprints', () => {
  const f = { ...finding(), justification: 'Reviewed fixture <only>', endLine: 3, endChar: 0 };
  const result = buildSarif(scan([f]), '1').runs[0].results[0];
  assert.deepEqual(result.suppressions, [{ kind: 'inSource', status: 'accepted', justification: f.justification }]);
  assert.equal(result.locations[0].physicalLocation.region.endLine, 4);
  const moved = buildSarif(scan([{ ...f, line: 2, endLine: 5 }]), '1').runs[0].results[0];
  assert.deepEqual(result.partialFingerprints, moved.partialFingerprints);
  const changed = buildSarif(scan([{ ...f, reviewedSource: 'changed' }]), '1').runs[0].results[0];
  assert.notDeepEqual(result.partialFingerprints, changed.partialFingerprints);
});

test('SARIF zero-length document locations are valid and malformed regions are rejected', () => {
  const f = { ...finding(), startChar: 0, endChar: 0, documentLevel: true };
  const result = buildSarif(scan([f]), '1').runs[0].results[0];
  assert.deepEqual(result.locations[0].physicalLocation.region, { startLine: 1, startColumn: 1 });
  assert.equal(result.properties.documentLevel, true);
  assert.throws(() => buildSarif(scan([{ ...f, line: -1 }]), '1'));
  assert.throws(() => buildSarif(scan([{ ...f, startChar: 3 }]), '1'));
});

test('SARIF empty and incomplete scans retain coverage status', () => {
  for (const extra of [{}, { skippedCount: 2 }, { cancelled: true }]) {
    const run = buildSarif(scan([], extra), '1').runs[0];
    assert.deepEqual(run.results, []);
    assert.deepEqual(run.tool.driver.rules, []);
    assert.equal(run.invocations[0].executionSuccessful, !extra.skippedCount && !extra.cancelled);
    if (extra.skippedCount || extra.cancelled) assert.match(run.invocations[0].toolExecutionNotifications[0].message.text, /incomplete/);
  }
});

async function scannedHost() {
  const host = harness(false);
  const pending = host.commands.get('owaspHelper.scanWorkspace')();
  host.flushTimers(); await tick(); host.flushTimers(); await tick();
  host.complete(0);
  await pending;
  return host;
}
test('SARIF command requires a workspace snapshot and respects save cancellation', async () => {
  const empty = harness(false);
  await empty.commands.get('owaspHelper.exportSarif')();
  assert.match(empty.messages[0], /Run a workspace scan/);
  assert.equal(empty.saveDialogs.length, 0);
  const host = await scannedHost();
  await host.commands.get('owaspHelper.exportSarif')();
  assert.equal(host.saveDialogs.length, 1);
  assert.equal(host.writes.length, 0);
});
test('SARIF command writes the workspace snapshot and settings changes invalidate it', async () => {
  const host = await scannedHost();
  host.setSaveDestination('/project/result.sarif');
  await host.commands.get('owaspHelper.exportSarif')();
  assert.equal(host.writes.length, 1);
  assert.equal(JSON.parse(host.writes[0].data).runs[0].results.length, 1);
  host.handlers.config({ affectsConfiguration: () => true });
  await host.commands.get('owaspHelper.exportSarif')();
  assert.equal(host.writes.length, 1);
  assert.match(host.messages.at(-1), /Run a workspace scan/);
});

test('SARIF command reports write failures and rejects multiple workspace folders', async () => {
  const host = await scannedHost();
  host.setSaveDestination('/project/result.sarif');
  host.failWrite(new Error('Disk unavailable'));
  await host.commands.get('owaspHelper.exportSarif')();
  assert.match(host.messages.at(-1), /Could not export SARIF.*Disk unavailable/);
  assert.equal(host.writes.length, 0);
  host.folders.push({ uri: { fsPath: '/other' } });
  await host.commands.get('owaspHelper.exportSarif')();
  assert.match(host.messages.at(-1), /single-folder/);
  assert.equal(host.saveDialogs.length, 1);
});

test('SARIF command exports cancelled scans with an explicit incomplete status', async () => {
  const host = harness(false);
  const pending = host.commands.get('owaspHelper.scanWorkspace')();
  host.flushTimers(); await tick(); host.flushTimers(); await tick();
  host.token.isCancellationRequested = true;
  host.handlers.cancelWorkspace();
  host.complete(0);
  await pending;
  host.setSaveDestination('/project/partial.sarif');
  await host.commands.get('owaspHelper.exportSarif')();
  assert.equal(host.writes.length, 1);
  assert.equal(JSON.parse(host.writes[0].data).runs[0].invocations[0].executionSuccessful, false);
  assert.match(host.messages.at(-1), /incomplete scan/);
});
