const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { ScanWorkerClient } = require('../out/scanWorkerClient');
const { scanDocumentWithConfiguration } = require('../out/scanEngine');
const { LANGUAGE_GROUPS } = require('../out/languageSupport');
const examples = require('./helpers/additional-language-cases.cjs');
const fixtureWorker = path.resolve(__dirname, 'helpers/scan-worker-fixture.cjs');
function input(text, languageId = 'javascript', filePath = '/project/source.js', settings = {}) {
  return { text, languageId, filePath, settings: { severity: 'all', ignoredRules: [], javascriptAnalysis: 'syntax', ...settings } };
}

test('real worker results match the scan engine across all supported language IDs', async () => {
  const client = new ScanWorkerClient();
  try {
    for (const group of LANGUAGE_GROUPS) {
      for (const language of group.ids) {
        const text = examples.find(row => row[1].includes(language))?.[2] ?? ({
          javascript: 'eval(input);', javascriptreact: 'const view = <div dangerouslySetInnerHTML={{__html: input}} />;',
          typescript: 'eval(input);', typescriptreact: 'const view = <div dangerouslySetInnerHTML={{__html: input}} />;',
          blade: 'echo $_GET["name"];', python: 'pickle.loads(input)', php: "echo $_GET['name'];", sql: 'GRANT SELECT ON accounts TO PUBLIC;',
          apacheconf: 'Header set Strict-Transport-Security "max-age=0"', nginx: 'add_header Strict-Transport-Security "max-age=0";',
          xml: '<add name="Strict-Transport-Security" value="max-age=0" />',
        })[language];
        assert.ok(text, `Fixture for ${language}`);
        const request = input(text, language, '/project/web.config');
        const lines = text.split(/\r?\n/);
        const expected = scanDocumentWithConfiguration({ languageId: language, uri: { fsPath: request.filePath },
          lineCount: lines.length, lineAt: line => ({ text: lines[line] }), getText: () => text },
        { get: (key, fallback) => request.settings[key] ?? fallback }).map(({ rule, ...finding }) => ({ ...finding, ruleId: rule.id }));
        const result = await client.scan(request);
        assert.deepEqual(result.findings, expected, language);
      }
    }
  } finally { client.dispose(); }
});

test('completed results are reused only for identical source, path, language, and settings', async () => {
  const client = new ScanWorkerClient();
  try {
    const request = input('eval(input);');
    assert.equal((await client.scan(request)).cached, false);
    const reused = await client.scan(request);
    assert.equal(reused.cached, true);
    reused.findings[0].matchedText = 'caller mutation';
    assert.notEqual((await client.scan(request)).findings[0].matchedText, 'caller mutation');
    for (const changed of [input('JSON.parse(input);'), input(request.text, 'typescript'), input(request.text, 'javascript', '/project/other.js'),
      input(request.text, 'javascript', request.filePath, { severity: 'critical' }),
      input(request.text, 'javascript', request.filePath, { ignoredRules: ['A03-EVAL-INJECTION'] }),
      input(request.text, 'javascript', request.filePath, { javascriptAnalysis: 'patterns' })]) {
      assert.equal((await client.scan(changed)).cached, false);
    }
    client.clear();
    assert.equal((await client.scan(request)).cached, false);
  } finally { client.dispose(); }
});

test('queued duplicate requests reuse the first completed result', async () => {
  const client = new ScanWorkerClient();
  try {
    const results = await Promise.all([client.scan(input('eval(input);')), client.scan(input('eval(input);'))]);
    assert.deepEqual(results.map(result => result.cached), [false, true]);
  } finally { client.dispose(); }
});

test('oversized result sets are explicit failures and cannot become cached clean scans', async () => {
  const client = new ScanWorkerClient();
  try {
    await assert.rejects(client.scan(input('eval(input);' + ' '.repeat(9 * 1024 * 1024), 'javascript', '/project/large.js',
      { javascriptAnalysis: 'patterns' })), error => error.code === 'SCAN_FAILED' && /8 MiB/.test(error.message));
    assert.ok((await client.scan(input('eval(input);'))).findings.length > 0);
  } finally { client.dispose(); }
});

test('runaway work times out without blocking the host and the next queued scan recovers', async () => {
  const client = new ScanWorkerClient(fixtureWorker);
  let heartbeats = 0;
  const timer = setInterval(() => heartbeats++, 10);
  try {
    const failed = assert.rejects(client.scan(input('hang'), { timeoutMs: 250 }), error => error.code === 'TIMEOUT');
    const next = client.scan(input('healthy'));
    await failed;
    assert.ok(heartbeats >= 3, 'Host timers continue while the analysis worker is busy');
    assert.equal((await next).findings[0].matchedText, 'healthy');
  } finally { clearInterval(timer); client.dispose(); }
});

test('cancelling active analysis terminates its worker and cannot publish or cache a late result', async () => {
  const client = new ScanWorkerClient(fixtureWorker), controller = new AbortController();
  try {
    const rejected = assert.rejects(client.scan(input('delay:150'), { signal: controller.signal }), error => error.code === 'CANCELLED');
    await new Promise(resolve => setTimeout(resolve, 70));
    controller.abort();
    await rejected;
    const fresh = await client.scan(input('delay:150'));
    assert.equal(fresh.cached, false);
    assert.equal(fresh.findings[0].matchedText, 'delay:150');
  } finally { client.dispose(); }
});

test('cancelling a queued job does not interrupt active work; editor requests get queue priority', async () => {
  const client = new ScanWorkerClient(fixtureWorker), controller = new AbortController(), order = [];
  try {
    const active = client.scan(input('delay:100')).then(result => { order.push('active'); return result; });
    await new Promise(resolve => setImmediate(resolve));
    const cancelled = assert.rejects(client.scan(input('cancelled'), { signal: controller.signal }), error => error.code === 'CANCELLED');
    const normal = client.scan(input('normal')).then(() => order.push('normal'));
    const editor = client.scan(input('editor'), { interactive: true }).then(() => order.push('editor'));
    controller.abort();
    await Promise.all([active, cancelled, normal, editor]);
    assert.deepEqual(order, ['active', 'editor', 'normal']);
  } finally { client.dispose(); }
});

test('worker crashes, invalid responses, and analysis errors reject rather than becoming clean results', async () => {
  const client = new ScanWorkerClient(fixtureWorker);
  try {
    for (const text of ['crash', 'malformed', 'error']) {
      await assert.rejects(client.scan(input(text)), error => ['WORKER_FAILED', 'SCAN_FAILED'].includes(error.code));
      await assert.rejects(client.scan(input(text)), error => ['WORKER_FAILED', 'SCAN_FAILED'].includes(error.code));
      assert.equal((await client.scan(input('after-' + text))).cached, false);
    }
  } finally { client.dispose(); }
});

test('an already cancelled request is rejected even if a completed result is cached', async () => {
  const client = new ScanWorkerClient(fixtureWorker);
  try {
    await client.scan(input('healthy'));
    const controller = new AbortController(); controller.abort();
    await assert.rejects(client.scan(input('healthy'), { signal: controller.signal }), error => error.code === 'CANCELLED');
  } finally { client.dispose(); }
});

test('input settings are snapshotted before dispatch and are not affected by later caller mutations', async () => {
  const client = new ScanWorkerClient(fixtureWorker);
  try {
    const active = client.scan(input('delay:100'));
    await new Promise(resolve => setImmediate(resolve));
    const request = input('queued');
    const queued = client.scan(request);
    request.settings.ignoredRules.push('later mutation');
    await active;
    assert.equal((await queued).findings[0].reviewedSource, '');
    assert.equal((await client.scan(input('queued'))).cached, true);
  } finally { client.dispose(); }
});

test('cache entry and byte limits evict old results', async () => {
  const client = new ScanWorkerClient(fixtureWorker);
  try {
    for (let index = 0; index < 130; index++) { await client.scan(input('entry', 'javascript', `/project/${index}.js`)); }
    assert.equal((await client.scan(input('entry', 'javascript', '/project/129.js'))).cached, true);
    assert.equal((await client.scan(input('entry', 'javascript', '/project/0.js'))).cached, false);
    for (let index = 0; index < 3; index++) { await client.scan(input('big', 'javascript', `/project/big${index}.js`)); }
    assert.equal((await client.scan(input('big', 'javascript', '/project/big0.js'))).cached, false);
  } finally { client.dispose(); }
});

test('disposal cancels active and queued work and rejects new requests, including cached requests', async () => {
  const client = new ScanWorkerClient(fixtureWorker);
  await client.scan(input('cached'));
  const first = assert.rejects(client.scan(input('hang')), error => error.code === 'CANCELLED');
  await new Promise(resolve => setImmediate(resolve));
  const queued = assert.rejects(client.scan(input('queued')), error => error.code === 'CANCELLED');
  client.dispose();
  await Promise.all([first, queued]);
  await assert.rejects(client.scan(input('cached')), error => error.code === 'CANCELLED');
});

test('configuration resets cancel in-flight and queued work and invalidate completed snapshots', async () => {
  const client = new ScanWorkerClient(fixtureWorker);
  try {
    await client.scan(input('cached'));
    const active = assert.rejects(client.scan(input('hang')), error => error.code === 'CANCELLED');
    await new Promise(resolve => setImmediate(resolve));
    const queued = assert.rejects(client.scan(input('queued')), error => error.code === 'CANCELLED');
    client.clear();
    await Promise.all([active, queued]);
    assert.equal((await client.scan(input('cached'))).cached, false);
  } finally { client.dispose(); }
});

test('an idle analysis worker does not prevent the host process from exiting', () => {
  const { execFileSync } = require('node:child_process');
  execFileSync(process.execPath, ['-e', `const {ScanWorkerClient}=require('./out/scanWorkerClient');
    const client=new ScanWorkerClient(${JSON.stringify(fixtureWorker)});
    client.scan(${JSON.stringify(input('healthy'))}).then(() => console.log('done'));`],
  { cwd: path.resolve(__dirname, '..'), timeout: 3000, windowsHide: true });
});
