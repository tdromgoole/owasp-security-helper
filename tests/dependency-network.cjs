const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { EventEmitter } = require('node:events');
const { createRequire } = require('node:module');
const { dependencyWarnings } = require('../out/dependencyStatus');
const { dependencyTransparencyHtml } = require('../out/dependencyTransparency');

function load(name, overrides) {
  const filename = path.resolve(__dirname, `../out/${name}.js`), realRequire = createRequire(filename);
  const sandbox = { exports: {}, Buffer, URL, AbortController, setTimeout, clearTimeout,
    require: id => id in overrides ? overrides[id] : realRequire(id) };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), sandbox);
  return sandbox.exports;
}
function transport(handle) {
  const requests = [];
  const https = { request(options, callback) {
    const req = new EventEmitter();
    Object.assign(req, { options, body: '', destroyed: false });
    req.write = chunk => { req.body += chunk.toString('utf8'); };
    req.end = () => queueMicrotask(() => { if (!req.destroyed) handle(req); });
    req.destroy = () => { req.destroyed = true; };
    req.respond = (statusCode = 200, headers = {}) => {
      const res = new EventEmitter();
      Object.assign(res, { statusCode, headers, destroyed: false });
      res.destroy = () => { res.destroyed = true; };
      req.response = res;
      callback(res);
      return res;
    };
    req.json = value => { const res = req.respond(); res.emit('data', Buffer.from(JSON.stringify(value))); res.emit('end'); res.emit('close'); };
    requests.push(req);
    return req;
  } };
  return { ...load('dependencyHttp', { https }), requests };
}

test('dependency transport sends HTTPS JSON with byte-correct lengths and cleans up abort listeners', async () => {
  let added = 0, removed = 0;
  const signal = { aborted: false, addEventListener() { added++; }, removeEventListener() { removed++; } };
  const t = transport(req => req.json({ ok: true }));
  const body = JSON.stringify({ package: '测试' });
  assert.equal((await t.fetchDependencyJson('https://example.test/check?q=1', body, { signal })).ok, true);
  const req = t.requests[0];
  assert.equal(req.options.method, 'POST');
  assert.equal(req.options.path, '/check?q=1');
  assert.equal(req.options.headers['Content-Length'], Buffer.byteLength(body));
  assert.equal(req.options.headers['Accept-Encoding'], 'identity');
  assert.equal(added, 1); assert.equal(removed, 1);
  assert.equal(req.destroyed, false);
});

test('repeated OSV page tokens retain known advisories while remaining explicitly incomplete', async context => {
  const f = scannerFixture(context, { direct: '1.0.0' }, req => {
    if (req.options.hostname === 'api.osv.dev') req.json({ results: [{ vulns: [{ id: 'TEST-1', references: [{ type: 'WEB', url: 'javascript:alert(1)' }] }], next_page_token: 'more' }] });
    else validResponse(req);
  });
  const [result] = await f.scanDependencies();
  assert.equal(result.checkStatus, 'failed');
  assert.match(result.checkError, /repeated.*pagination token/);
  assert.equal(result.vulnerabilities.length, 1);
  assert.equal(result.vulnerabilities[0].url, 'https://osv.dev/vulnerability/TEST-1');
  assert.equal(f.requests.filter(req => req.options.hostname === 'api.osv.dev').length, 2);
});

test('malformed OSV advisory fields cannot make the start of a batch appear checked', async context => {
  let field = { summary: {} };
  const f = scannerFixture(context, { first: '1.0.0', second: '1.0.0' }, req => {
    if (req.options.hostname === 'api.osv.dev') req.json({ results: [{}, { vulns: [{ id: 'TEST-1', ...field }] }] });
    else validResponse(req);
  });
  for (const value of [{ summary: {} }, { references: {} }, { references: [null] }, { database_specific: null }]) {
    field = value;
    const results = await f.scanDependencies();
    assert.ok(results.every(r => r.checkStatus === 'failed' && /Incomplete OSV/.test(r.checkError)));
  }
});

test('dependency transport refuses invalid URLs, request budgets and pre-cancelled work without opening sockets', async () => {
  const t = transport(() => assert.fail('Should not send'));
  for (const url of ['invalid', 'http://example.test', 'https://user:secret@example.test']) {
    await assert.rejects(t.fetchDependencyJson(url));
  }
  for (const options of [{ maxBytes: 0 }, { maxBytes: NaN }, { timeoutMs: 0 }, { timeoutMs: Infinity }]) {
    await assert.rejects(t.fetchDependencyJson('https://example.test', undefined, options), /limits/);
  }
  const controller = new AbortController(); controller.abort();
  await assert.rejects(t.fetchDependencyJson('https://example.test', undefined, { signal: controller.signal }), /cancelled/);
  await assert.rejects(t.fetchDependencyJson('https://example.test', 'x'.repeat(1024 * 1024 + 1)), /body limit/);
  assert.equal(t.requests.length, 0);
});

test('dependency transport enforces both advertised and actual byte limits, including multibyte UTF-8', async () => {
  for (const advertised of [true, false]) {
    const t = transport(req => {
      const res = req.respond(200, advertised ? { 'content-length': '1000' } : {});
      res.emit('data', Buffer.from('"🙂🙂🙂"'));
      res.emit('end');
      res.emit('error', new Error('Late stream error'));
    });
    await assert.rejects(t.fetchDependencyJson('https://example.test', undefined, { maxBytes: 10 }), /byte limit/);
    assert.equal(t.requests[0].destroyed, true);
    assert.equal(t.requests[0].response.destroyed, true);
  }
  const t = transport(req => { const res = req.respond(); res.emit('data', Buffer.from('{')); res.emit('data', Buffer.from('"x":1}')); res.emit('end'); });
  assert.equal((await t.fetchDependencyJson('https://example.test', undefined, { maxBytes: 7 })).x, 1);
});

test('dependency transport deadline covers stalls before headers and continuous trickling', async () => {
  for (const mode of ['no headers', 'trickle']) {
    let trickle;
    const t = transport(req => {
      if (mode === 'trickle') { const res = req.respond(); trickle = setInterval(() => res.emit('data', Buffer.from(' ')), 2); }
    });
    try { await assert.rejects(t.fetchDependencyJson('https://example.test', undefined, { timeoutMs: 25 }), /timed out/); }
    finally { clearInterval(trickle); }
    assert.equal(t.requests[0].destroyed, true);
  }
});

test('dependency transport aborts active sockets before or after response headers', async () => {
  for (const headers of [true, false]) {
    const controller = new AbortController();
    const t = transport(req => { if (headers) req.respond(); controller.abort(); });
    await assert.rejects(t.fetchDependencyJson('https://example.test', undefined, { signal: controller.signal }), /cancelled/);
    assert.equal(t.requests[0].destroyed, true);
    if (headers) assert.equal(t.requests[0].response.destroyed, true);
  }
});

for (const mode of ['status', 'invalid JSON', 'aborted', 'close', 'response error', 'request error', 'request close', 'idle timeout']) {
  test(`dependency transport fails safely on ${mode}`, async () => {
    const t = transport(req => {
      if (mode === 'request error') { req.emit('error', new Error('Offline')); return; }
      if (mode === 'request close') { req.emit('close'); return; }
      if (mode === 'idle timeout') { req.emit('timeout'); return; }
      const res = req.respond(mode === 'status' ? 503 : 200);
      if (mode === 'invalid JSON') { res.emit('data', Buffer.from('<html>')); res.emit('end'); }
      if (mode === 'aborted') res.emit('aborted');
      if (mode === 'close') res.emit('close');
      if (mode === 'response error') res.emit('error', new Error('Stream failed'));
    });
    await assert.rejects(t.fetchDependencyJson('https://example.test'));
    assert.equal(t.requests[0].destroyed, true);
  });
}

function token() {
  const handlers = new Set();
  return { isCancellationRequested: false, get listeners() { return handlers.size; },
    onCancellationRequested(callback) { handlers.add(callback); return { dispose: () => handlers.delete(callback) }; },
    cancel() { this.isCancellationRequested = true; for (const callback of handlers) callback(); } };
}
function scannerFixture(context, dependencies, handle, clock) {
  const parent = path.resolve('.test-artifacts'); fs.mkdirSync(parent, { recursive: true });
  const root = fs.mkdtempSync(path.join(parent, 'dependency-network-'));
  context.after(() => { assert.equal(path.dirname(root), parent); fs.rmSync(root, { recursive: true, force: true }); });
  const file = path.join(root, 'package.json'); fs.writeFileSync(file, JSON.stringify({ dependencies }));
  const t = transport(handle);
  const manifestFiles = [{ fsPath: file }];
  const vscode = { workspace: { getConfiguration: () => ({ get: (_key, fallback) => fallback }), findFiles: async () => manifestFiles } };
  return { ...t, root, manifestFiles, ...load('dependencyScanner', { vscode, './dependencyHttp': t,
    ...(clock ? { perf_hooks: { performance: { now: clock } } } : {}) }) };
}
function validResponse(req) {
  if (req.options.hostname === 'api.osv.dev') { req.json({ results: JSON.parse(req.body).queries.map(() => ({})) }); }
  else if (req.options.path.includes('dist-tags')) req.json({ latest: '1.0.0' });
  else { const pieces = req.options.path.slice(1).split('/').map(decodeURIComponent); req.json({ name: pieces[0], version: pieces[1] }); }
}
async function until(check) {
  const deadline = Date.now() + 2000;
  while (!check()) { if (Date.now() > deadline) throw new Error('Test timed out'); await new Promise(resolve => setImmediate(resolve)); }
}

test('scanner cancellation stops active OSV batches, skips queued batches and disposes the listener', async context => {
  const cancel = token();
  const dependencies = Object.fromEntries(Array.from({ length: 501 }, (_, i) => [`package-${i}`, '1.0.0']));
  const f = scannerFixture(context, dependencies, () => {});
  const pending = f.scanDependencies({ token: cancel });
  await until(() => f.requests.length === 1);
  cancel.cancel();
  const results = await pending;
  assert.equal(f.requests.length, 1);
  assert.equal(f.requests[0].destroyed, true);
  assert.equal(results.length, 501);
  assert.ok(results.every(r => r.checkStatus === 'failed' && r.metadataStatus === 'cancelled' && /cancelled/.test(r.checkError)));
  assert.equal(cancel.listeners, 0);
});

test('scanner cancellation during registry metadata retains completed OSV checks and stops queued work', async context => {
  const cancel = token();
  const dependencies = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`package-${i}`, '1.0.0']));
  const f = scannerFixture(context, dependencies, req => { if (req.options.hostname === 'api.osv.dev') validResponse(req); });
  const pending = f.scanDependencies({ token: cancel });
  await until(() => f.requests.length > 1);
  const started = f.requests.length;
  cancel.cancel();
  const results = await pending;
  assert.equal(f.requests.length, started);
  assert.ok(f.requests.slice(1).every(r => r.destroyed));
  assert.ok(results.every(r => r.checkStatus === 'checked' && r.metadataStatus === 'cancelled'));
  assert.equal(cancel.listeners, 0);
});

test('scanner preserves OSV success when registry/maintenance metadata fails and escapes report errors', async context => {
  const f = scannerFixture(context, { direct: '1.0.0' }, req => {
    if (req.options.hostname === 'api.osv.dev') validResponse(req);
    else req.emit('error', new Error('<unavailable>'));
  });
  const results = await f.scanDependencies();
  assert.equal(results[0].checkStatus, 'checked');
  assert.equal(results[0].metadataStatus, 'incomplete');
  assert.equal(results[0].metadataErrors.length, 2);
  assert.ok(dependencyWarnings(results).some(w => /maintenance checks incomplete/.test(w)));
  const html = dependencyTransparencyHtml(results);
  assert.ok(html.includes('&lt;unavailable&gt;'));
  assert.ok(!html.includes('<unavailable>'));
});

test('scanner labels valid metadata complete and unresolved maintenance information incomplete', async context => {
  const f = scannerFixture(context, { direct: '1.0.0', unresolved: '^1' }, validResponse);
  const cancel = token(), results = await f.scanDependencies({ token: cancel });
  assert.equal(results.find(r => r.name === 'direct').metadataStatus, 'complete');
  assert.equal(results.find(r => r.name === 'unresolved').metadataStatus, 'incomplete');
  assert.equal(cancel.listeners, 0);
  assert.ok(!f.requests.some(r => r.options.path.endsWith('/unresolved/')));
});

test('pre-cancelled scanners send no requests and parsing failures dispose cancellation listeners', async context => {
  const f = scannerFixture(context, { direct: '1.0.0' }, validResponse);
  const cancelled = token(); cancelled.cancel();
  assert.equal((await f.scanDependencies({ token: cancelled })).length, 0);
  assert.equal(f.requests.length, 0); assert.equal(cancelled.listeners, 0);
  fs.writeFileSync(path.join(f.root, 'package-lock.json'), '{invalid');
  const failed = token();
  await assert.rejects(f.scanDependencies({ token: failed }));
  assert.equal(failed.listeners, 0);
});

test('oversized OSV responses stay failed while independent registry checks may complete', async context => {
  const f = scannerFixture(context, { direct: '1.0.0' }, req => {
    if (req.options.hostname !== 'api.osv.dev') { validResponse(req); return; }
    const res = req.respond(200, { 'content-length': String(9 * 1024 * 1024) });
    res.emit('end');
  });
  const [result] = await f.scanDependencies();
  assert.equal(result.checkStatus, 'failed');
  assert.match(result.checkError, /byte limit/);
  assert.equal(result.metadataStatus, 'complete');
  assert.equal(f.requests[0].destroyed, true);
});

test('malformed registry metadata is recorded instead of implying complete maintenance coverage', async context => {
  const f = scannerFixture(context, { direct: '1.0.0' }, req => {
    if (req.options.hostname === 'api.osv.dev') validResponse(req); else req.json({});
  });
  const [result] = await f.scanDependencies();
  assert.equal(result.checkStatus, 'checked');
  assert.equal(result.metadataStatus, 'incomplete');
  assert.equal(result.metadataErrors.length, 2);
  assert.ok(result.metadataErrors.some(error => /Latest version missing/.test(error)));
  assert.ok(result.metadataErrors.some(error => /maintenance response/.test(error)));
});

test('end-of-life booleans and malformed or unmapped cycles retain honest maintenance outcomes', async context => {
  let cycles = [{ cycle: '1', eol: true }];
  const f = scannerFixture(context, { jquery: '1.0.0' }, req => {
    if (req.options.hostname === 'endoflife.date') req.json(cycles); else validResponse(req);
  });
  let [result] = await f.scanDependencies();
  assert.equal(result.metadataStatus, 'complete');
  assert.equal(result.isDeprecated, true);
  assert.match(result.deprecationReason, /End of life/);
  cycles = [{ cycle: '1', eol: false }];
  [result] = await f.scanDependencies();
  assert.equal(result.isDeprecated, false);
  assert.equal(result.metadataStatus, 'complete');
  for (const response of [{}, [{ cycle: '1', eol: 5 }], [{ cycle: '9', eol: false }], [{ cycle: '1', eol: 'invalid date' }]]) {
    cycles = response;
    [result] = await f.scanDependencies();
    assert.equal(result.metadataStatus, 'incomplete');
    assert.ok(result.metadataErrors.some(error => /End-of-life metadata/.test(error)));
  }
});

test('Python and Composer metadata requests receive the same limits and report invalid schemas', async context => {
  let malformed = false;
  const f = scannerFixture(context, {}, req => {
    if (req.options.hostname === 'pypi.org') req.json(malformed ? { info: {} } : { info: { version: '1.0.0', classifiers: [] } });
    else if (req.options.hostname === 'packagist.org') req.json(malformed ? { packages: {} } : { packages: { 'vendor/package': [{ version: '1.0.0' }] } });
    else validResponse(req);
  });
  for (const [name, content] of [['requirements.txt', 'requests==1.0.0\n'], ['composer.json', JSON.stringify({ require: { 'vendor/package': '1.0.0' } })]]) {
    const file = path.join(f.root, name); fs.writeFileSync(file, content); f.manifestFiles.push({ fsPath: file });
  }
  const results = await f.scanDependencies();
  assert.equal(results.length, 2);
  assert.ok(results.every(result => result.checkStatus === 'checked' && result.metadataStatus === 'complete'));
  assert.ok(f.requests.every(req => req.options.timeout === 15000));
  malformed = true;
  const incomplete = await f.scanDependencies();
  assert.ok(incomplete.every(result => result.checkStatus === 'checked' && result.metadataStatus === 'incomplete' && result.metadataErrors.length));
});

async function queryPages(fixture, names, limits = {}, signal = new AbortController().signal) {
  const errors = new Map();
  const results = await fixture.queryOsvBatch(names.map((name, idx) => ({ idx, name, version: '1.0.0', ecosystem: 'npm' })),
    errors, signal, { ...fixture.OSV_SCAN_LIMITS, ...limits });
  return { results, errors };
}

test('OSV pagination preserves package association as batches shrink and deduplicates IDs', async context => {
  const pages = [];
  const f = scannerFixture(context, { a: '1.0.0', b: '1.0.0', c: '1.0.0' }, req => {
    if (req.options.hostname !== 'api.osv.dev') { validResponse(req); return; }
    const queries = JSON.parse(req.body).queries; pages.push(queries);
    req.json({ results: queries.map(q => {
      assert.equal(q.version, '1.0.0'); assert.equal(q.package.ecosystem, 'npm');
      if (q.package.name === 'b') { assert.equal(q.page_token, undefined); return { vulns: [{ id: 'B' }] }; }
      if (q.package.name === 'a') return q.page_token ? { vulns: [{ id: 'A' }, { id: 'A' }] } : { next_page_token: 'a-next' };
      if (!q.page_token) return { vulns: [{ id: 'C' }], next_page_token: 'c-next' };
      return q.page_token === 'c-next' ? { vulns: [{ id: 'C' }, { id: 'C2' }], next_page_token: 'c-final' } : { vulns: [{ id: 'C3' }] };
    }) });
  });
  const results = await f.scanDependencies();
  assert.deepEqual(pages.map(page => page.map(q => q.package.name)), [['a', 'b', 'c'], ['a', 'c'], ['c']]);
  assert.deepEqual(pages[1].map(q => q.page_token), ['a-next', 'c-next']);
  assert.equal(pages[2][0].page_token, 'c-final');
  assert.ok(results.every(r => r.checkStatus === 'checked' && r.checkError === undefined));
  assert.deepEqual(Array.from(results.find(r => r.name === 'a').vulnerabilities, v => v.id), ['A']);
  assert.deepEqual(Array.from(results.find(r => r.name === 'c').vulnerabilities, v => v.id), ['C', 'C2', 'C3']);
});

test('empty pages with continuation tokens are not mistaken for completed clean checks', async context => {
  let page = 0;
  const f = scannerFixture(context, { direct: '1.0.0' }, req => {
    if (req.options.hostname !== 'api.osv.dev') { validResponse(req); return; }
    req.json({ results: [++page < 3 ? { next_page_token: `token-${page}` } : {}] });
  });
  const [result] = await f.scanDependencies();
  assert.equal(page, 3); assert.equal(result.checkStatus, 'checked');
  assert.equal(result.vulnerabilities.length, 0);
});

test('failed follow-up pages retain prior advisories without invalidating completed packages', async context => {
  let failMode = 'malformed';
  const f = scannerFixture(context, { a: '1.0.0', b: '1.0.0' }, req => {
    if (req.options.hostname !== 'api.osv.dev') { validResponse(req); return; }
    const queries = JSON.parse(req.body).queries;
    if (!queries[0].page_token) { req.json({ results: [{ vulns: [{ id: 'A' }], next_page_token: 'more' }, {}] }); return; }
    if (failMode === 'malformed') req.json({ results: [null] });
    else if (failMode === 'array entry') req.json({ results: [[]] });
    else if (failMode === 'HTTP error') req.respond(503);
    else req.respond().emit('aborted');
  });
  for (const mode of ['malformed', 'array entry', 'HTTP error', 'aborted']) {
    failMode = mode;
    const results = await f.scanDependencies(), a = results.find(r => r.name === 'a'), b = results.find(r => r.name === 'b');
    assert.equal(a.checkStatus, 'failed'); assert.ok(a.checkError);
    assert.equal(a.vulnerabilities[0].id, 'A');
    assert.equal(b.checkStatus, 'checked'); assert.equal(b.checkError, undefined);
  }
});

test('cancelling a follow-up page closes the active request and retains earlier evidence', async context => {
  const cancel = token(); let page = 0;
  const f = scannerFixture(context, { a: '1.0.0', b: '1.0.0' }, req => {
    assert.equal(req.options.hostname, 'api.osv.dev');
    if (++page === 1) req.json({ results: [{ vulns: [{ id: 'A' }], next_page_token: 'more' }, {}] });
    else { req.respond(); cancel.cancel(); }
  });
  const results = await f.scanDependencies({ token: cancel });
  assert.equal(f.requests.length, 2); assert.equal(f.requests[1].destroyed, true);
  assert.equal(results.find(r => r.name === 'a').checkStatus, 'failed');
  assert.match(results.find(r => r.name === 'a').checkError, /cancelled/);
  assert.equal(results.find(r => r.name === 'a').vulnerabilities[0].id, 'A');
  assert.equal(results.find(r => r.name === 'b').checkStatus, 'checked');
  assert.equal(cancel.listeners, 0);
});

test('page and token limits stop unbounded pagination while retaining partial results', async context => {
  let page = 0, oversized = false;
  const f = scannerFixture(context, {}, req => {
    page++;
    req.json({ results: [{ vulns: [{ id: `A-${page}` }], next_page_token: oversized ? 'x'.repeat(1025) : `token-${page}` }] });
  });
  const first = await queryPages(f, ['a']);
  assert.equal(page, 10); assert.match(first.errors.get(0), /page limit/);
  assert.equal(first.results.get(0).length, 10);
  oversized = true; page = 0;
  const second = await queryPages(f, ['a']);
  assert.equal(page, 1); assert.match(second.errors.get(0), /token limit/);
  assert.equal(second.results.get(0).length, 1);
});

test('identical opaque tokens are independent for each package and transmitted unchanged', async context => {
  const opaque = 'opaque+/%?=#\\"token';
  const f = scannerFixture(context, {}, req => {
    req.json({ results: JSON.parse(req.body).queries.map(q => {
      if (!q.page_token) return { next_page_token: opaque };
      assert.equal(q.page_token, opaque);
      return { vulns: [{ id: q.package.name }] };
    }) });
  });
  const { results, errors } = await queryPages(f, ['a', 'b']);
  assert.equal(errors.size, 0); assert.equal(f.requests.length, 2);
  assert.equal(results.get(0)[0].id, 'a'); assert.equal(results.get(1)[0].id, 'b');
});

test('per-package advisory limits count unique IDs and do not fail unrelated packages', async context => {
  let duplicate = false;
  const f = scannerFixture(context, {}, req => {
    const queries = JSON.parse(req.body).queries;
    req.json({ results: queries.map(q => q.package.name === 'b' ? {} : q.page_token
      ? { vulns: [{ id: duplicate ? 'A' : 'A2' }] }
      : { vulns: [{ id: 'A' }], next_page_token: 'more' }) });
  });
  const limited = await queryPages(f, ['a', 'b'], { maxPackageAdvisories: 1 });
  assert.match(limited.errors.get(0), /package advisory limit/);
  assert.equal(limited.errors.has(1), false); assert.equal(limited.results.get(0).length, 1);
  duplicate = true;
  const deduplicated = await queryPages(f, ['a', 'b'], { maxPackageAdvisories: 1 });
  assert.equal(deduplicated.errors.size, 0); assert.equal(deduplicated.results.get(0).length, 1);
});

test('scan-wide advisory limits stop later batches without invalidating earlier completed checks', async context => {
  const f = scannerFixture(context, {}, req => req.json({ results: JSON.parse(req.body).queries.map(q => ({ vulns: [{ id: q.package.name }] })) }));
  const { results, errors } = await queryPages(f, ['a', 'b', 'c'], { batchSize: 1, maxTotalAdvisories: 1 });
  assert.equal(f.requests.length, 2);
  assert.equal(results.get(0)[0].id, 'a'); assert.equal(errors.has(0), false);
  assert.match(errors.get(1), /scan advisory count or byte limit/);
  assert.match(errors.get(2), /scan advisory count or byte limit/);
  assert.equal(results.has(2), false);
});

test('scan-wide retained byte limit measures normalized advisory UTF-8 bytes', async context => {
  const summary = '🙂'.repeat(20);
  const normalized = { id: 'A', source: 'OSV', summary, severity: 'unknown', url: 'https://osv.dev/vulnerability/A' };
  const limit = Buffer.byteLength(JSON.stringify(normalized), 'utf8');
  const f = scannerFixture(context, {}, req => req.json({ results: JSON.parse(req.body).queries.map(q => ({ vulns: [{ id: q.package.name === 'a' ? 'A' : 'B', summary }] })) }));
  const { results, errors } = await queryPages(f, ['a', 'b'], { maxRetainedBytes: limit });
  assert.equal(errors.has(0), false); assert.equal(results.get(0).length, 1);
  assert.match(errors.get(1), /scan advisory count or byte limit/);
  assert.equal(results.get(1).length, 0);
});

test('a scan-wide result limit stops already queued continuation queries with incomplete status', async context => {
  const f = scannerFixture(context, {}, req => req.json({ results: [
    { vulns: [{ id: 'A' }], next_page_token: 'a-more' }, { vulns: [{ id: 'B' }] }, {},
  ] }));
  const { results, errors } = await queryPages(f, ['a', 'b', 'c'], { maxTotalAdvisories: 1 });
  assert.equal(f.requests.length, 1);
  assert.equal(results.get(0)[0].id, 'A');
  assert.match(errors.get(0), /scan advisory count or byte limit/);
  assert.match(errors.get(1), /scan advisory count or byte limit/);
  assert.equal(errors.has(2), false);
  assert.equal(results.get(2).length, 0);
});

test('pagination deadline shortens follow-up request timeouts and preserves prior pages', async context => {
  let time = 0, page = 0;
  const f = scannerFixture(context, {}, req => {
    page++;
    time = page === 1 ? 29000 : 30000;
    req.json({ results: [{ vulns: [{ id: `A-${page}` }], ...(page === 1 ? { next_page_token: 'more' } : {}) }] });
  }, () => time);
  const { results, errors } = await queryPages(f, ['a']);
  assert.equal(f.requests[0].options.timeout, 15000);
  assert.equal(f.requests[1].options.timeout, 1000);
  assert.match(errors.get(0), /pagination deadline/);
  assert.equal(results.get(0).length, 1);
});

test('independent initial batches retain their indexes when a prior batch paginates', async context => {
  const f = scannerFixture(context, {}, req => req.json({ results: JSON.parse(req.body).queries.map(q =>
    q.package.name === 'a' && !q.page_token ? { next_page_token: 'more' } : { vulns: [{ id: q.package.name }] }) }));
  const { results, errors } = await queryPages(f, ['a', 'b', 'c'], { batchSize: 2 });
  assert.equal(f.requests.length, 3); assert.equal(errors.size, 0);
  assert.deepEqual([0, 1, 2].map(i => results.get(i)[0].id), ['a', 'b', 'c']);
});

test('multiple npm installations share registry lookups without merging versions or report entries', async context => {
  const f = scannerFixture(context, { shared: '^1.0.0' }, validResponse);
  fs.writeFileSync(path.join(f.root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: {
    '': { dependencies: { shared: '^1.0.0' } },
    'node_modules/shared': { version: '1.0.0' },
    'node_modules/parent/node_modules/shared': { version: '2.0.0' },
    'node_modules/another/node_modules/shared': { version: '1.0.0' },
  } }));
  const results = await f.scanDependencies();
  assert.equal(results.length, 3);
  assert.equal(new Set(results.map(r => r.installationLocation)).size, 3);
  assert.equal(results.filter(r => r.resolvedVersion === '1.0.0').length, 2);
  const registry = f.requests.filter(req => req.options.hostname === 'registry.npmjs.org');
  assert.equal(registry.filter(req => req.options.path.includes('dist-tags')).length, 1);
  assert.equal(registry.filter(req => !req.options.path.includes('dist-tags')).length, 2);
  assert.ok(results.every(r => r.checkStatus === 'checked' && r.metadataStatus === 'complete'));
  results[0].metadataErrors.push('mutated');
  assert.equal(results[1].metadataErrors.length, 0);
  await f.scanDependencies();
  assert.equal(f.requests.filter(req => req.options.hostname === 'registry.npmjs.org').length, 6);
});

test('shared metadata failures remain incomplete for every installation', async context => {
  const f = scannerFixture(context, {}, req => {
    if (req.options.hostname === 'api.osv.dev') validResponse(req);
    else req.emit('error', new Error('Unavailable'));
  });
  fs.writeFileSync(path.join(f.root, 'package-lock.json'), JSON.stringify({ packages: {
    'node_modules/shared': { version: '1.0.0' }, 'node_modules/other/node_modules/shared': { version: '1.0.0' },
  } }));
  const results = await f.scanDependencies();
  assert.equal(f.requests.filter(req => req.options.hostname === 'registry.npmjs.org').length, 2);
  assert.equal(results.length, 2);
  assert.ok(results.every(r => r.checkStatus === 'checked' && r.metadataStatus === 'incomplete' && r.metadataErrors.length === 2));
});

test('queued duplicate installations reuse completed metadata instead of starting new registry requests', async context => {
  const f = scannerFixture(context, {}, validResponse);
  const packages = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`node_modules/parent-${i}/node_modules/shared`, { version: '1.0.0' }]));
  fs.writeFileSync(path.join(f.root, 'package-lock.json'), JSON.stringify({ packages }));
  const results = await f.scanDependencies();
  assert.equal(results.length, 20);
  assert.ok(results.every(r => r.metadataStatus === 'complete'));
  assert.equal(f.requests.filter(r => r.options.hostname === 'registry.npmjs.org').length, 2);
});

test('cancelling shared registry requests marks every pending installation cancelled', async context => {
  const cancel = token();
  const f = scannerFixture(context, {}, req => { if (req.options.hostname === 'api.osv.dev') validResponse(req); });
  const packages = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`node_modules/parent-${i}/node_modules/shared`, { version: '1.0.0' }]));
  fs.writeFileSync(path.join(f.root, 'package-lock.json'), JSON.stringify({ packages }));
  const scan = f.scanDependencies({ token: cancel });
  await until(() => f.requests.length === 3);
  cancel.cancel();
  const results = await scan;
  assert.equal(f.requests.length, 3);
  assert.ok(f.requests.slice(1).every(r => r.destroyed));
  assert.equal(results.length, 20);
  assert.ok(results.every(r => r.checkStatus === 'checked' && r.metadataStatus === 'cancelled'));
  assert.equal(cancel.listeners, 0);
});

test('Python, Composer, and shared lifecycle metadata reuse remains scoped to the correct service', async context => {
  const f = scannerFixture(context, { jquery: '1.0.0' }, req => {
    if (req.options.hostname === 'endoflife.date') req.json([{ cycle: '1', eol: false }]);
    else if (req.options.hostname === 'pypi.org') req.json({ info: { version: '1.0.0', classifiers: [] } });
    else if (req.options.hostname === 'packagist.org') req.json({ packages: { 'vendor/package': [{ version: '1.0.0' }] } });
    else validResponse(req);
  });
  fs.writeFileSync(path.join(f.root, 'package-lock.json'), JSON.stringify({ packages: {
    'node_modules/jquery': { version: '1.0.0' }, 'node_modules/other/node_modules/jquery': { version: '1.0.0' },
  } }));
  for (const [name, content] of [['requirements.txt', 'jquery==1.0.0\njquery==1.0.0\n'],
    ['composer.json', JSON.stringify({ require: { 'vendor/package': '1.0.0' }, 'require-dev': { 'vendor/package': '1.0.0' } })]]) {
    const file = path.join(f.root, name); fs.writeFileSync(file, content); f.manifestFiles.push({ fsPath: file });
  }
  const results = await f.scanDependencies();
  assert.equal(results.length, 6);
  assert.equal(f.requests.filter(r => r.options.hostname === 'pypi.org').length, 1);
  assert.equal(f.requests.filter(r => r.options.hostname === 'packagist.org').length, 1);
  assert.equal(f.requests.filter(r => r.options.hostname === 'endoflife.date').length, 1);
  assert.equal(f.requests.filter(r => r.options.hostname === 'registry.npmjs.org').length, 2);
  assert.ok(results.every(r => r.metadataStatus === 'complete'));
});
