const test = require('node:test');
const assert = require('node:assert/strict');
const { DependencyLookupCache, METADATA_CACHE_LIMITS } = require('../out/dependencyLookupCache');
function cache(limits = {}, signal = new AbortController().signal) {
  return new DependencyLookupCache(signal, { ...METADATA_CACHE_LIMITS, ...limits });
}

test('metadata cache shares pending and completed lookups while isolating returned objects', async () => {
  const c = cache(); let calls = 0, complete;
  const task = () => { calls++; return new Promise(resolve => { complete = resolve; }); };
  const first = c.run('same', task), second = c.run('same', task);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls, 1);
  complete({ latest: '2.0.0', notices: ['Review upgrade'] });
  const a = await first, b = await second;
  a.notices[0] = 'changed';
  assert.equal(b.notices[0], 'Review upgrade');
  const reused = await c.run('same', task);
  assert.equal(reused.latest, '2.0.0'); assert.equal(reused.notices[0], 'Review upgrade');
  assert.equal(calls, 1);
  c.dispose();
});

test('metadata cache shares failures as failures, with bounded messages and independent errors', async () => {
  const c = cache(); let calls = 0;
  const task = async () => { calls++; throw new Error('Unavailable ' + 'x'.repeat(3000)); };
  const errors = await Promise.all([c.run('bad', task).catch(e => e), c.run('bad', task).catch(e => e)]);
  assert.equal(calls, 1); assert.notEqual(errors[0], errors[1]);
  assert.equal(errors[0].message.length, 2000);
  errors[0].message = 'mutated';
  await assert.rejects(c.run('bad', task), /Unavailable/);
  assert.equal(calls, 1);
  c.dispose();
});

test('metadata entry eviction respects recent reuse', async () => {
  const c = cache({ entries: 2 }); let calls = 0;
  const read = key => c.run(key, async () => { calls++; return key; });
  await read('a'); await read('b'); await read('a'); await read('c');
  assert.equal(calls, 3);
  await read('a'); assert.equal(calls, 3);
  await read('b'); assert.equal(calls, 4);
  c.dispose();
});

test('metadata byte eviction includes UTF-8 keys and values; oversized entries do not evict useful data', async () => {
  const c = cache({ bytes: 70 }); let calls = 0;
  const task = async () => { calls++; return '🙂'.repeat(10); };
  await c.run('a', task); await c.run('b', task); await c.run('a', task);
  assert.equal(calls, 3);
  let largeCalls = 0;
  const large = async () => { largeCalls++; return 'z'.repeat(70); };
  assert.equal((await c.run('large', large)).length, 70);
  await c.run('large', large); assert.equal(largeCalls, 2);
  await c.run('a', task); assert.equal(calls, 3);
  c.dispose();
});

test('metadata pending capacity preserves sharing and frees slots after completion', async () => {
  const c = cache({ pending: 1 }); let complete, secondCalls = 0;
  const task = () => new Promise(resolve => { complete = resolve; });
  const first = c.run('a', task), shared = c.run('a', task);
  await new Promise(resolve => setImmediate(resolve));
  const other = async () => { secondCalls++; return 'b'; };
  await assert.rejects(c.run('b', other), /capacity exceeded/);
  assert.equal(secondCalls, 0);
  complete('a'); assert.equal(await first, 'a'); assert.equal(await shared, 'a');
  assert.equal(await c.run('b', other), 'b'); assert.equal(secondCalls, 1);
  c.dispose();
});

test('cancellation prevents cached and queued metadata work from appearing successful', async () => {
  const controller = new AbortController(), c = cache({}, controller.signal);
  await c.run('cached', async () => 'ready');
  let complete;
  const active = c.run('active', () => new Promise(resolve => { complete = resolve; }));
  await new Promise(resolve => setImmediate(resolve));
  controller.abort(); complete('late result');
  await assert.rejects(active, /cancelled/);
  await assert.rejects(c.run('cached', async () => assert.fail('Should not start')), /cancelled/);
  c.dispose();
});

test('disposed or separate metadata sessions cannot reuse previous work', async () => {
  const c = cache(); let calls = 0;
  const task = async () => { calls++; return 'value'; };
  await c.run('key', task); c.dispose();
  await assert.rejects(c.run('key', task), /session ended/);
  const fresh = cache(); await fresh.run('key', task);
  assert.equal(calls, 2); fresh.dispose();
});
