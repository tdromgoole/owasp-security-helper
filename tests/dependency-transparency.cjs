const test = require('node:test');
const assert = require('node:assert/strict');
const { dependencyCoverage, dependencyTransparencyHtml, localDatabaseDescription } = require('../out/dependencyTransparency');
const base = { name: 'package', ecosystem: 'npm', sourceFile: '/workspace/package-lock.json', requestedVersion: '^1', resolvedVersion: '1.2.3',
  versionSource: 'lockfile', checkedAt: '2026-12-03T12:00:00Z', checkStatus: 'checked', vulnerabilities: [], localCandidates: [],
  localDatabase: { status: 'available', lastUpdated: '2026-11-01T12:00:00Z', candidateLookup: 'attempted' } };

test('dependency coverage counts failed and unresolved entries separately from completed clean checks', () => {
  const results = [base, { ...base, checkStatus: 'failed', checkError: '<script>offline</script>' },
    { ...base, checkStatus: 'unresolved', resolvedVersion: '' },
    { ...base, vulnerabilities: [{ id: 'GHSA-TEST', source: 'OSV', url: 'https://osv.dev/vulnerability/GHSA-TEST', summary: 'test' }] }];
  assert.deepEqual(dependencyCoverage(results), { total: 4, checked: 2, failed: 1, unresolved: 1, noKnown: 1 });
  const html = dependencyTransparencyHtml(results);
  assert.match(html, /No known vulnerabilities found by OSV/);
  assert.match(html, /Version unresolved — OSV check skipped/);
  assert.match(html, /OSV lookup failed/);
  assert.ok(!html.includes('<script>'));
  assert.match(html, /OSV: <a/);
});

test('local CVE age is frozen to scan time and distinguishes stale, unknown and unavailable databases', () => {
  assert.match(localDatabaseDescription(base), /32 day\(s\) old at scan time; stale/);
  assert.doesNotMatch(localDatabaseDescription({ ...base, localDatabase: { ...base.localDatabase, staleAfterDays: 60 } }), /; stale/);
  for (const date of [null, 'invalid', '2027-01-01']) {
    assert.match(localDatabaseDescription({ ...base, localDatabase: { ...base.localDatabase, lastUpdated: date } }), /age unknown/);
  }
  assert.match(localDatabaseDescription({ ...base, localDatabase: { status: 'not downloaded' } }), /not downloaded/);
  assert.match(localDatabaseDescription({ ...base, localDatabase: undefined }), /status not recorded/);
});
