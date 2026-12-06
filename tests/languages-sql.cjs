const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const { LANGUAGE_GROUPS, workspaceScanGlobs, isLanguageEnabled, languageForPath, dependencyScanGlob } = require('../out/languageSupport');
const { sqlRules } = require('../out/rules/sqlRules');
const { sqlCodeLines } = require('../out/sqlText');
const { buildSuppression } = require('../out/suppressions');

function config(disabled = []) {
  return { get: (key, fallback) => disabled.includes(key.replace('languages.', '')) ? false : fallback };
}

test('language switches gate every supported ID and narrow discovery, including all-disabled', () => {
  for (const group of LANGUAGE_GROUPS) {
    for (const id of group.ids) {
      assert.equal(isLanguageEnabled(id, config()), true);
      assert.equal(isLanguageEnabled(id, config([group.key])), false);
    }
    const only = config(LANGUAGE_GROUPS.filter(g => g !== group).map(g => g.key));
    const globs = workspaceScanGlobs(only).join(',');
    for (const extension of group.extensions) assert.ok(globs.includes(extension));
  }
  assert.deepEqual(workspaceScanGlobs(config(LANGUAGE_GROUPS.map(g => g.key))), []);
  assert.equal(isLanguageEnabled('plaintext', config()), false);
  assert.equal(workspaceScanGlobs(config(['sql'])).join(',').includes('sql'), false);
  for (const extension of ['js', 'mjs', 'cjs']) assert.equal(languageForPath(`/app/main.${extension}`), 'javascript');
  for (const extension of ['ts', 'mts', 'cts']) assert.equal(languageForPath(`/app/main.${extension}`), 'typescript');
  assert.equal(languageForPath('C:\\app\\migration.SQL'), 'sql');
  assert.equal(languageForPath('/etc/nginx/nginx.conf'), 'nginx');
  assert.equal(languageForPath('/app/.htaccess'), 'apacheconf');
});

test('dependency discovery respects language switches and shared npm ecosystem', () => {
  assert.match(dependencyScanGlob(config(['javascript'])), /package.json/);
  assert.match(dependencyScanGlob(config(['typescript'])), /package.json/);
  assert.doesNotMatch(dependencyScanGlob(config(['javascript', 'typescript'])), /package.json/);
  assert.doesNotMatch(dependencyScanGlob(config(['python'])), /requirements|poetry|Pipfile/);
  assert.doesNotMatch(dependencyScanGlob(config(['php'])), /composer/);
  assert.equal(dependencyScanGlob(config(['javascript', 'typescript', 'python', 'php'])), undefined);
});

const fixtures = [
  ['SQL-PUBLIC-GRANT', 'GRANT SELECT ON accounts TO PUBLIC;', 'GRANT SELECT ON accounts TO app_reader;'],
  ['SQL-GRANT-OPTION', 'GRANT SELECT ON accounts TO app WITH GRANT OPTION;', 'GRANT SELECT ON accounts TO app;'],
  ['SQL-XP-CMDSHELL', "EXEC master.dbo.xp_cmdshell 'whoami';", "EXEC dbo.safe_procedure @id;"],
  ['SQL-TRUSTWORTHY', 'ALTER DATABASE app SET TRUSTWORTHY ON;', 'ALTER DATABASE app SET TRUSTWORTHY OFF;'],
  ['SQL-DYNAMIC-CONCAT', "EXEC('SELECT * FROM users WHERE name = ' + @name);", "EXEC sp_executesql @query, N'@id int', @id = @userId;"],
  ['SQL-EMBEDDED-PASSWORD', "CREATE USER app WITH PASSWORD 'secret';", 'CREATE USER app WITHOUT LOGIN;'],
  ['SQL-COPY-PROGRAM', "COPY accounts TO PROGRAM 'gzip > /tmp/accounts.gz';", "COPY accounts TO '/tmp/accounts.csv';"],
];

function scanner(configuration) {
  const filename = path.resolve(__dirname, '../out/diagnosticProvider.js');
  const realRequire = createRequire(filename);
  const sandbox = { exports: {}, require: id => id === 'vscode'
    ? { workspace: { getConfiguration: () => configuration } } : realRequire(id) };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), sandbox);
  return (text, languageId = 'sql') => {
    const lines = text.split('\n');
    return sandbox.exports.scanDocument({ languageId, lineCount: lines.length,
      uri: { fsPath: '/app/migration.sql' }, getText: () => text, lineAt: i => ({ text: lines[i] }) });
  };
}

test('SQL rules detect risky statements and leave safer alternatives unflagged', () => {
  const scan = scanner(config());
  for (const [id, risky, safer] of fixtures) {
    assert.ok(scan(risky).some(f => f.rule.id === id), id);
    assert.ok(!scan(safer).some(f => f.rule.id === id), `${id}: safer alternative`);
    assert.ok(!scan(risky, 'javascript').some(f => f.rule.id === id), `${id}: language isolation`);
  }
  assert.equal(sqlRules.length, fixtures.length);
  assert.ok(scan('GRANT SELECT ON accounts TO [PUBLIC];').some(f => f.rule.id === 'SQL-PUBLIC-GRANT'));
  assert.ok(scan("EXECUTE IMMEDIATE 'SELECT ' || user_input;").some(f => f.rule.id === 'SQL-DYNAMIC-CONCAT'));
  assert.ok(scan("ALTER LOGIN app WITH PASSWORD = N'secret';").some(f => f.rule.id === 'SQL-EMBEDDED-PASSWORD'));
});

test('disabled languages return before reading file contents', () => {
  const filename = path.resolve(__dirname, '../out/diagnosticProvider.js');
  const realRequire = createRequire(filename);
  const sandbox = { exports: {}, require: id => id === 'vscode'
    ? { workspace: { getConfiguration: () => config(['sql']) } } : realRequire(id) };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), sandbox);
  assert.equal(sandbox.exports.scanDocument({ languageId: 'sql', get lineCount() { throw new Error('must not read'); } }).length, 0);
});

test('SQL comments are ignored with diagnostic offsets intact; suppressions expire after edits', () => {
  const scan = scanner(config());
  const source = 'GRANT SELECT ON accounts TO PUBLIC;';
  assert.equal(scan(`-- ${source}\n/* ${source}\n nested /* ${source} */\n*/`).length, 0);
  const prefix = '/* comment */ ';
  const finding = scan(prefix + source).find(f => f.rule.id === 'SQL-PUBLIC-GRANT');
  assert.equal(finding.startChar, prefix.length);
  assert.equal(finding.reviewedSource, prefix + source);
  const comment = buildSuppression('sql', 'SQL-PUBLIC-GRANT', source, 'Reviewed access');
  assert.ok(comment.startsWith('-- owasp-ignore:'));
  assert.equal(scan(comment + '\n' + source)[0].justification, 'Reviewed access');
  assert.equal(scan(comment + '\n' + source.replace('accounts', 'customers'))[0].justification, undefined);
  const literal = "SELECT '-- not a comment', 'it''s /* literal */'; -- comment";
  assert.equal(sqlCodeLines(literal)[0].slice(0, literal.indexOf(';') + 1), literal.slice(0, literal.indexOf(';') + 1));
});
