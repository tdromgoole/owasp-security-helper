const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const { EventEmitter } = require('node:events');

let manifests = [];
let responseMode = 'ok';
let queries = [];
const panels = new Map();
const vscode = {
  workspace: {
    findFiles: async () => manifests.map((fsPath) => ({ fsPath })),
    getConfiguration: () => ({ get: (_key, fallback) => fallback }),
    workspaceFolders: [],
  },
  ViewColumn: { Two: 2 },
  window: {
    createWebviewPanel: (id) => {
      const panel = { webview: { html: '', onDidReceiveMessage() {} }, onDidDispose() {}, reveal() {} };
      panels.set(id, panel);
      return panel;
    },
  },
};
const https = {
  request(options, callback) {
    const req = new EventEmitter();
    let body = '';
    req.write = (chunk) => { body += chunk.toString(); };
    req.destroy = () => {};
    req.end = () => queueMicrotask(() => {
      if (options.hostname !== 'api.osv.dev' && responseMode === 'registry-error') {
        req.emit('error', new Error('<registry unavailable>'));
        return;
      }
      if (options.hostname === 'api.osv.dev' && responseMode === 'offline') {
        req.emit('error', new Error('Offline'));
        return;
      }
      const res = new EventEmitter();
      res.resume = () => {};
      res.statusCode = options.hostname === 'api.osv.dev' && responseMode === 'http-error' ? 503 : 200;
      callback(res);
      let data = {};
      if (options.hostname === 'api.osv.dev') {
        const batch = JSON.parse(body).queries;
        queries.push(...batch);
        data = responseMode === 'malformed' ? {} : responseMode === 'invalid-item' ? { results: batch.map(() => null) } : {
          results: batch.map((q) => q.package.name === 'vulnerable-transitive'
            ? { vulns: [{ id: 'TEST-1', summary: 'Fixture vulnerability' }] } : {}),
        };
      } else if (options.path.includes('dist-tags')) {
        data = { latest: '9.0.0' };
      } else if (options.hostname === 'pypi.org') {
        data = { info: { version: '9.0.0', classifiers: [] } };
      } else if (options.hostname === 'registry.npmjs.org') {
        const pieces = options.path.slice(1).split('/');
        data = { name: decodeURIComponent(pieces[0]), version: decodeURIComponent(pieces[1]) };
      }
      res.emit('data', Buffer.from(JSON.stringify(data)));
      res.emit('end');
    });
    return req;
  },
};
const originalLoad = Module._load;
Module._load = function (id, ...args) {
  if (id === 'vscode') return vscode;
  if (id === 'https') return https;
  return originalLoad.call(this, id, ...args);
};
const { scanDependencies } = require('../out/dependencyScanner');
const { scanDocument } = require('../out/diagnosticProvider');
const { DependencyPanel } = require('../out/dependencyPanel');
const { SecurityReportPanel } = require('../out/reportPanel');

function fixture(t, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'owasp-regression-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [name, value] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), typeof value === 'string' ? value : JSON.stringify(value));
  }
  manifests = Object.keys(files).filter((name) => ['package.json', 'composer.json', 'requirements.txt', 'poetry.lock'].includes(name))
    .map((name) => path.join(dir, name));
  queries = [];
  responseMode = 'ok';
  return dir;
}

test('npm lockfile scanning includes nested and transitive versions', async (t) => {
  fixture(t, {
    'package.json': { dependencies: { direct: '^1.0.0' } },
    'package-lock.json': { packages: {
      '': { version: '1.0.0' },
      'node_modules/direct': { version: '1.2.0' },
      'node_modules/vulnerable-transitive': { version: '2.0.0' },
      'node_modules/direct/node_modules/vulnerable-transitive': { version: '1.0.0' },
      'node_modules/@scope/pkg': { version: '3.0.0' },
    } },
  });
  const results = await scanDependencies();
  assert.equal(results.length, 4);
  assert.equal(results.find((r) => r.name === 'direct').requestedVersion, '^1.0.0');
  assert.equal(results.filter((r) => r.name === 'vulnerable-transitive' && r.vulnerabilities.length).length, 2);
  assert(queries.some((q) => q.package.name === '@scope/pkg'));
  assert(results.every((r) => r.checkStatus === 'checked'));
});

test('v1 npm lockfile recursion and Composer exact versions', async (t) => {
  fixture(t, {
    'package.json': { dependencies: { direct: '^1' } },
    'package-lock.json': { dependencies: { direct: { version: '1.2.0', dependencies: {
      nested: { version: '2.0.0' },
    } } } },
    'composer.json': { require: { 'vendor/direct': '^1.0' } },
    'composer.lock': { packages: [{ name: 'vendor/direct', version: 'v1.9.0' }], 'packages-dev': [{ name: 'vendor/dev', version: '2.0.0' }] },
  });
  const results = await scanDependencies();
  assert(results.some((r) => r.name === 'nested'));
  assert(queries.some((q) => q.package.ecosystem === 'Packagist' && q.version === '1.9.0'));
  assert(results.some((r) => r.name === 'vendor/dev'));
});

test('ranges stay unresolved while pinned Python versions are queried', async (t) => {
  fixture(t, {
    'package.json': { dependencies: { ranged: '^1.0.0', unbounded: '*', shorthand: '1.2', pinned: '1.2.3' } },
    'requirements.txt': 'Flask>=2.0\nrequests[security]==2.28.0\nDjango\nexcluded!=1.0\n',
  });
  const results = await scanDependencies();
  assert.equal(results.filter((r) => r.checkStatus === 'unresolved').length, 6);
  assert.deepEqual(queries.map((q) => q.version).sort(), ['1.2.3', '2.28.0']);
});

test('offline, HTTP errors and malformed responses render incomplete checks in both reports', async (t) => {
  fixture(t, { 'package.json': { dependencies: { pinned: '1.2.3' } } });
  for (const mode of ['offline', 'http-error', 'malformed', 'invalid-item']) {
    responseMode = mode;
    const results = await scanDependencies();
    assert.equal(results[0].checkStatus, 'failed');
    assert.match(results[0].checkError, /Offline|HTTP 503|Incomplete OSV/);
    assert.ok(Number.isFinite(Date.parse(results[0].checkedAt)));
    DependencyPanel.show({}, results);
    SecurityReportPanel.show({}, [], 0, 0, false, results);
    for (const panel of panels.values()) {
      assert.match(panel.webview.html, /Incomplete|incomplete/);
      assert.doesNotMatch(panel.webview.html, /No known vulnerabilities found in scanned dependencies|All 1 scanned package/);
    }
  }
});

test('malformed lockfiles fail visibly rather than guessing installed versions', async (t) => {
  fixture(t, {
    'package.json': { dependencies: { direct: '^1.0.0' } },
    'package-lock.json': '{invalid',
  });
  await assert.rejects(scanDependencies(), SyntaxError);
});

test('completed clean lookups remain distinguishable from failed checks', async (t) => {
  fixture(t, { 'package.json': { dependencies: { pinned: '9.0.0' } } });
  const results = await scanDependencies();
  DependencyPanel.show({}, results);
  SecurityReportPanel.show({}, [], 0, 0, false, results);
  assert.equal(results[0].checkStatus, 'checked');
  assert.match(panels.get('owaspDependencyCheck').webview.html, /Available checks completed for 1 package/);
  assert.match(panels.get('owaspSecurityReport').webview.html, /No known vulnerabilities found in scanned dependencies/);
});

test('both report views separate successful OSV checks from incomplete registry maintenance checks', async (t) => {
  fixture(t, { 'package.json': { dependencies: { pinned: '1.2.3' } } });
  responseMode = 'registry-error';
  const results = await scanDependencies();
  assert.equal(results[0].checkStatus, 'checked');
  assert.equal(results[0].metadataStatus, 'incomplete');
  DependencyPanel.show({}, results);
  SecurityReportPanel.show({}, [], 0, 0, false, results);
  for (const panel of panels.values()) {
    const html = panel.webview.html;
    assert.match(html, /OSV checks completed: <strong>1 \/ 1/);
    assert.match(html, /Registry \/ maintenance: incomplete/);
    assert.match(html, /&lt;registry unavailable&gt;/);
    assert.ok(!html.includes('<registry unavailable>'));
    assert.ok(!html.includes('Available checks completed for'));
  }
});

test('report panel shows confidence and source evidence for active and suppressed findings', () => {
  const source = 'eval(req.body.code);';
  const finding = scanDocument({ languageId: 'javascript', uri: { fsPath: '/project/source.js' }, lineCount: 1,
    getText: () => source, lineAt: () => ({ text: source }) }).find(f => f.rule.id === 'A03-EVAL-INJECTION');
  for (const justification of [undefined, 'Reviewed boundary']) {
    SecurityReportPanel.show({}, [{ ...finding, justification }], 1, 0);
    const html = panels.get('owaspSecurityReport').webview.html;
    assert.match(html, /Confidence:.*MEDIUM/s);
    assert.match(html, /Request-style input reference/);
    assert.match(html, /req.body.code/);
    assert.match(html, /not proven/);
  }
});

test('PHP validators cannot silently suppress actual scanner findings', () => {
  for (const validator of [
    "is_numeric($_POST['id']);",
    "if (!is_numeric($_POST['id'])) {",
    "// is_numeric($_POST['id'])",
    "intval($_POST['id']);",
    "if (is_numeric($_POST['id'])) {}",
  ]) {
    const lines = [validator, "$id = $_POST['id'];"];
    const findings = scanDocument({ languageId: 'php', uri: { fsPath: 'fixture.php' }, lineCount: lines.length,
      lineAt: (n) => ({ text: lines[n] }), getText: () => lines.join('\n') });
    assert(findings.some((f) => f.rule.id === 'PHP-IV-RAW-POST' && f.line === 1 && !f.justification), validator);
  }
  const lines = ['// owasp-ignore: PHP-IV-RAW-POST -- validated by middleware', "$id = $_POST['id'];"];
  const findings = scanDocument({ languageId: 'php', uri: { fsPath: 'fixture.php' }, lineCount: 2,
    lineAt: (n) => ({ text: lines[n] }), getText: () => lines.join('\n') });
  assert.equal(findings.find((f) => f.rule.id === 'PHP-IV-RAW-POST' && f.line === 1).justification, 'validated by middleware');
});

test('local CVE name matches remain unverified candidates', async (t) => {
  const dir = fixture(t, { 'package.json': { dependencies: { direct: '1.2.3' } } });
  const initSqlJs = require('sql.js');
  const SQL = await initSqlJs();
  const db = new SQL.Database();
  db.run("CREATE TABLE cve_records (cve_id, state, date_published, date_updated, description); CREATE TABLE cve_affected (cve_id, vendor, product);");
  db.run("INSERT INTO cve_records VALUES ('CVE-TEST', 'PUBLISHED', '2026-01-01', '2026-01-01', 'An unrelated affected version'); INSERT INTO cve_affected VALUES ('CVE-TEST', 'vendor', 'direct');");
  fs.writeFileSync(path.join(dir, 'cve.db'), Buffer.from(db.export()));
  fs.writeFileSync(path.join(dir, 'cve.db.meta.json'), JSON.stringify({ cveCount: 1 }));
  db.close();
  const results = await scanDependencies({ extensionContext: { globalStorageUri: { fsPath: dir } } });
  assert.equal(results[0].vulnerabilities.length, 0);
  assert.equal(results[0].localCandidates[0].id, 'CVE-TEST');
  assert.equal(results[0].localCandidates[0].source, 'CVE List V5 (name match)');
  assert.equal(results[0].localDatabase.status, 'available');
  assert.equal(results[0].localDatabase.lastUpdated, null);
  DependencyPanel.show({}, results);
  SecurityReportPanel.show({}, [], 0, 0, false, results);
  for (const panel of panels.values()) assert.match(panel.webview.html, /Unverified local CVE candidates/);
});

test('npm dependency chains use declared edges with hoisting and nested version resolution', async (t) => {
  fixture(t, {
    'package.json': { dependencies: { app: '^1', branch: '^2' }, optionalDependencies: { optional: '^1' } },
    'package-lock.json': { lockfileVersion: 3, packages: {
      '': { name: 'project' },
      'node_modules/app': { version: '1.0.0', dependencies: { 'vulnerable-transitive': '*' } },
      'node_modules/branch': { version: '2.0.0', dependencies: { 'vulnerable-transitive': '*', app: '*' } },
      'node_modules/vulnerable-transitive': { version: '2.0.0' },
      'node_modules/app/node_modules/vulnerable-transitive': { version: '1.0.0' },
      'node_modules/optional': { version: '1.0.0' },
      'node_modules/orphan': { version: '3.0.0' },
    } },
  });
  const results = await scanDependencies();
  const nested = results.find(r => r.name === 'vulnerable-transitive' && r.resolvedVersion === '1.0.0');
  const hoisted = results.find(r => r.name === 'vulnerable-transitive' && r.resolvedVersion === '2.0.0');
  assert.deepEqual(nested.dependencyPath, ['app@1.0.0', 'vulnerable-transitive@1.0.0']);
  assert.deepEqual(hoisted.dependencyPath, ['branch@2.0.0', 'vulnerable-transitive@2.0.0']);
  assert.equal(nested.installationLocation, 'node_modules/app/node_modules/vulnerable-transitive');
  assert.equal(results.find(r => r.name === 'orphan').dependencyPath, undefined);
  assert.deepEqual(results.find(r => r.name === 'optional').dependencyPath, ['optional@1.0.0']);
  assert.equal(nested.versionSource, 'lockfile');
  assert.equal(nested.vulnerabilities[0].source, 'OSV');
  assert.ok(Number.isFinite(Date.parse(nested.checkedAt)));
  DependencyPanel.show({}, results);
  SecurityReportPanel.show({}, [], 0, 0, false, results);
  for (const panel of panels.values()) {
    assert.match(panel.webview.html, /Dependency scan coverage/);
    assert.match(panel.webview.html, /OSV checks completed/);
    assert.match(panel.webview.html, /Project → app@1.0.0 → vulnerable-transitive@1.0.0/);
    assert.match(panel.webview.html, /Dependency chain unavailable/);
    assert.match(panel.webview.html, /OSV lookup time/);
    assert.match(panel.webview.html, /Runtime installations are not inspected/);
  }
});
