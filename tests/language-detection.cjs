const test = require('node:test');
const assert = require('node:assert/strict');
const { detectedLanguageGroups, detectedConfiguration, WorkspaceLanguageDetector } = require('../out/languageDetection');
const { enabledLanguageGroups, LANGUAGE_GROUPS } = require('../out/languageSupport');

function config(overrides = {}, defaults = {}) {
  return { get: (key, fallback) => overrides[key] ?? defaults[key] ?? fallback,
    inspect: key => key in overrides ? { workspaceValue: overrides[key] } : undefined };
}
const uri = fsPath => ({ fsPath, toString: () => fsPath });

test('detects mixed languages and project manifests without executing or reading their contents', () => {
  assert.deepEqual([...detectedLanguageGroups(['/app/View.tsx', '/app/theme.sass', '/app/package.json', '/app/requirements.txt',
    '/app/pom.xml', '/app/Cargo.toml', '/app/go.mod', '/app/App.csproj', '/app/.htaccess', '/app/notes.txt'])].sort(),
  ['typescript', 'css', 'javascript', 'python', 'java', 'rust', 'go', 'csharp', 'apache'].sort());
  assert.equal(detectedLanguageGroups(['/app/README.md', '/app/config.json']).size, 0);
  assert.equal(detectedLanguageGroups(['/app/.securityReport/report.html', '/app/.git/source.js']).size, 0);
});

test('explicit enable and disable override detection, using workspace precedence', () => {
  const settings = config({ 'languages.rust': true, 'languages.python': false });
  const resolved = detectedConfiguration(settings, new Set(['python', 'typescript']));
  assert.deepEqual(enabledLanguageGroups(resolved).map(g => g.key).sort(), ['rust', 'typescript']);
  assert.equal(resolved.get('severity', 'all'), 'all');
  const layered = { get: (_key, fallback) => fallback,
    inspect: () => ({ globalValue: true, workspaceValue: false }) };
  // getConfiguration.get normally resolves false; explicitly simulate that resolution here.
  layered.get = (key, fallback) => key.startsWith('languages.') ? false : fallback;
  assert.equal(enabledLanguageGroups(detectedConfiguration(layered, new Set(['javascript']))).length, 0);
  assert.equal(enabledLanguageGroups(detectedConfiguration(config({ autoDetectLanguages: false }), new Set())).length, LANGUAGE_GROUPS.length);
});

test('first discovery respects exclusions; cached discovery narrows patterns and invalidation finds new languages', async () => {
  const calls = [];
  let paths = ['/app/a.ts', '/app/theme.sass', '/app/tsconfig.json', '/app/.securityReport/report.html'];
  const detector = new WorkspaceLanguageDetector(async (glob, exclude) => {
    calls.push({ glob, exclude });
    return paths.map(uri);
  });
  const first = await detector.discover(config(), '**/vendor/**');
  assert.deepEqual(first.languages.sort(), ['css', 'typescript']);
  assert.deepEqual(first.files.map(f => f.fsPath).sort(), ['/app/a.ts', '/app/theme.sass']);
  assert.ok(calls.every(c => c.exclude === '**/vendor/**'));
  calls.length = 0;
  await detector.discover(config(), '**/vendor/**');
  assert.ok(calls.every(c => !c.glob.includes('java') && !c.glob.includes('package.json')));
  paths.push('/app/a.py');
  detector.invalidate();
  const refreshed = await detector.discover(config(), '**/vendor/**');
  assert.ok(refreshed.languages.includes('python'));
});

test('cache keys include exclusion changes and explicit language settings', async () => {
  const calls = [];
  const detector = new WorkspaceLanguageDetector(async glob => { calls.push(glob); return [uri('/app/a.js')]; });
  await detector.discover(config(), 'first');
  calls.length = 0;
  await detector.discover(config(), 'second');
  assert.ok(calls.some(glob => glob.includes('package.json')));
  calls.length = 0;
  await detector.discover(config({ 'languages.rust': true }), 'second');
  assert.ok(calls.some(glob => glob.includes('rs')));
});

test('all disabled means no filesystem discovery and failed discovery is not cached', async () => {
  let calls = 0;
  const detector = new WorkspaceLanguageDetector(async () => { calls++; throw new Error('discovery failed'); });
  const disabled = Object.fromEntries(LANGUAGE_GROUPS.map(g => [`languages.${g.key}`, false]));
  assert.equal((await detector.discover(config(disabled), '')).files.length, 0);
  assert.equal(calls, 0);
  await assert.rejects(detector.discover(config(), ''), /discovery failed/);
  await assert.rejects(detector.discover(config(), ''), /discovery failed/);
});

test('invalidation during discovery prevents stale results from being cached', async () => {
  let finish;
  const calls = [];
  const detector = new WorkspaceLanguageDetector(glob => {
    calls.push(glob);
    return finish ? Promise.resolve([uri('/app/a.py')]) : new Promise(resolve => { finish = resolve; });
  });
  const pending = detector.discover(config(), '');
  detector.invalidate();
  finish([uri('/app/a.js')]);
  await pending;
  calls.length = 0;
  const current = await detector.discover(config(), '');
  assert.ok(calls.some(glob => glob.includes('package.json')));
  assert.ok(current.languages.includes('python'));
});

test('cached discovery does not keep languages enabled after their last source file is removed', async () => {
  let paths = ['/app/a.ts', '/app/a.py'];
  const detector = new WorkspaceLanguageDetector(async () => paths.map(uri));
  assert.ok((await detector.discover(config(), '')).languages.includes('python'));
  paths = ['/app/a.ts'];
  detector.invalidate();
  const current = await detector.discover(config(), '');
  assert.deepEqual(current.languages, ['typescript']);
});
