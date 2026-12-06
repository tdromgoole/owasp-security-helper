const test = require('node:test');
const assert = require('node:assert/strict');
const harness = require('./helpers/extension-scan-harness.cjs');
const { ScanFailure } = require('../out/scanWorkerClient');
const tick = () => new Promise(resolve => setImmediate(resolve));

test('late editor results cannot overwrite a newer document scan', async () => {
  const host = harness();
  assert.equal(host.pending.length, 1);
  host.edit('eval(newInput);');
  assert.equal(host.pending[0].options.signal.aborted, true);
  host.flushTimers();
  host.complete(1, 'new result');
  await tick();
  assert.equal(host.diagnostics.get(host.document.uri.fsPath)[0].matchedText, 'new result');
  host.complete(0, 'old result');
  await tick();
  assert.equal(host.diagnostics.get(host.document.uri.fsPath)[0].matchedText, 'new result');
});

test('closing documents and disabling their language prevent pending results from reappearing', async () => {
  for (const change of ['close', 'disable']) {
    const host = harness();
    if (change === 'close') { host.handlers.closed(host.document); }
    else { host.settings['languages.javascript'] = false; host.handlers.config({ affectsConfiguration: () => true }); }
    assert.equal(host.pending[0].options.signal.aborted, true);
    host.complete(0);
    await tick();
    assert.equal(host.diagnostics.has(host.document.uri.fsPath), false);
  }
});

test('unrelated file creation does not discard a valid pending editor result', async () => {
  const host = harness();
  host.handlers.created({ fsPath: '/project/other.py' });
  host.complete(0);
  await tick();
  assert.equal(host.diagnostics.get(host.document.uri.fsPath)[0].matchedText, 'latest');
});

test('editor timeouts are visible as incomplete diagnostics and scan logs', async () => {
  const host = harness();
  host.pending[0].reject(new ScanFailure('TIMEOUT', 'Security scan exceeded 5000 ms.'));
  await tick();
  const finding = host.diagnostics.get(host.document.uri.fsPath)[0];
  assert.equal(finding.code, 'SCAN-INCOMPLETE');
  assert.match(finding.message, /incomplete.*5000 ms/);
  assert.equal(host.logs.length, 1);
});

test('normal scan cancellation during shutdown does not publish an error diagnostic', async () => {
  const host = harness();
  host.pending[0].reject(new ScanFailure('CANCELLED', 'Scan cancelled.'));
  await tick();
  assert.equal(host.diagnostics.size, 0);
  assert.equal(host.logs.length, 0);
});

test('workspace failures count as skipped and are excluded from baseline evaluated coverage', async () => {
  const host = harness(false);
  const scan = host.commands.get('owaspHelper.scanWorkspace')();
  // runWorkspaceScan yields to the event loop before reading its first file.
  host.flushTimers(); await tick(); host.flushTimers(); await tick();
  assert.equal(host.pending.length, 1);
  host.pending[0].reject(new ScanFailure('TIMEOUT', 'Security scan exceeded 5000 ms.'));
  await scan;
  const report = host.reports[0];
  assert.equal(report[2], 0, 'No successfully checked files');
  assert.equal(report[3], 1, 'Timed-out file is skipped');
  assert.equal(report[7].scanned.length, 0, 'Failure cannot resolve baseline entries');
  assert.ok(host.messages.some(message => message.includes('Scan incomplete')));
  assert.ok(!host.messages.some(message => message.includes('no issues found')));
  await host.commands.get('owaspHelper.saveScanBaseline')();
  assert.ok(host.messages.some(message => message.includes('completed workspace scan with no skipped files')));
});

test('a cancelled workspace response cannot be accepted as a completed file', async () => {
  const host = harness(false);
  const scan = host.commands.get('owaspHelper.scanWorkspace')();
  host.flushTimers(); await tick(); host.flushTimers(); await tick();
  host.token.isCancellationRequested = true;
  host.handlers.cancelWorkspace();
  host.complete(0);
  await scan;
  assert.equal(host.reports[0][2], 0);
  assert.equal(host.reports[0][4], true);
  assert.equal(host.reports[0][7].cancelled, true);
});

test('a stale workspace result cannot overwrite successful diagnostics for the latest editor version', async () => {
  const host = harness(false);
  const scan = host.commands.get('owaspHelper.scanWorkspace')();
  host.flushTimers(); await tick(); host.flushTimers(); await tick();
  host.edit('eval(newInput);'); host.flushTimers();
  host.complete(1, 'new editor result'); await tick();
  host.complete(0, 'stale workspace result');
  await scan;
  assert.equal(host.diagnostics.get(host.document.uri.fsPath)[0].matchedText, 'new editor result');
  assert.equal(host.reports[0][3], 1);
});

test('confidence selection reaches the worker and participates in baseline scope', async () => {
  const host = harness(false);
  host.settings.minimumConfidence = 'medium';
  host.settings['frameworks.redux'] = false;
  const scan = host.commands.get('owaspHelper.scanWorkspace')();
  host.flushTimers(); await tick(); host.flushTimers(); await tick();
  assert.equal(host.pending[0].input.settings.minimumConfidence, 'medium');
  assert.equal(host.pending[0].input.settings.frameworks.redux, false);
  host.complete(0);
  await scan;
  assert.equal(JSON.parse(host.reports[0][7].scope).minimumConfidence, 'medium');
  assert.equal(JSON.parse(host.reports[0][7].scope).frameworks.redux, false);
});

test('Copilot review requests preserve evidence and multiline code without assuming an exploit', () => {
  const host = harness(false);
  host.edit('eval(\n input\n);');
  host.commands.get('owaspHelper.askCopilotToFix')({ id: 'A03-EVAL-INJECTION', title: 'Review eval', severity: 'critical', category: 'Injection', description: 'Potential code execution' },
    { range: { start: { line: 0 }, end: { line: 2 } }, message: 'Confidence: MEDIUM; input origin unknown' }, host.document);
  const query = host.executed[0][1].query;
  assert.match(query, /Confidence: MEDIUM; input origin unknown/);
  assert.match(query, /lines 1-3/);
  assert.match(query, /eval\(\n     input\n    \);/);
  assert.match(query, /minimal change only if needed/);
  assert.ok(!query.includes('eliminates this vulnerability'));
});
