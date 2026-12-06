const test = require('node:test');
const assert = require('node:assert/strict');
const { createScanner } = require('./helpers/scanner.cjs');
const { LANGUAGE_GROUPS } = require('../out/languageSupport');
const { buildSuppression } = require('../out/suppressions');
const addedCases = require('./helpers/additional-language-cases.cjs');

// These examples are scanner input strings, never executed.
const cases = [
  { language: 'blade', group: 'php', file: '/project/app.phtml', rule: 'PHP-ECHO-XSS', risky: 'echo $_GET["name"];', safe: 'echo htmlspecialchars($_GET["name"]);' },
  ...[...new Set(addedCases.flatMap(row => row[1]))].map(language => {
    const [rule, , risky, safe] = addedCases.find(row => row[1].includes(language));
    const group = LANGUAGE_GROUPS.find(value => value.ids.includes(language));
    return { language, group: group.key, file: `/project/source.${group.extensions[0]}`, rule, risky, safe };
  }),
  ...['javascript', 'typescript'].map(language => ({ language, group: language,
    file: `/project/app.${language === 'javascript' ? 'js' : 'ts'}`, rule: 'A03-EVAL-INJECTION',
    risky: 'eval(userInput);', safe: 'JSON.parse(userInput);' })),
  ...['javascriptreact', 'typescriptreact'].map(language => ({ language,
    group: language === 'javascriptreact' ? 'javascript' : 'typescript',
    file: `/project/View.${language === 'javascriptreact' ? 'jsx' : 'tsx'}`, rule: 'JS-DANGEROUS-INNER-HTML',
    risky: 'const view = <div dangerouslySetInnerHTML={{ __html: userInput }} />;',
    safe: 'const view = <div>{userInput}</div>;' })),
  { language: 'python', group: 'python', file: '/project/app.py', rule: 'A08-DESERIALIZE-PICKLE',
    risky: 'value = pickle.loads(user_input)', safe: 'value = json.loads(user_input)' },
  { language: 'php', group: 'php', file: '/project/app.php', rule: 'PHP-ECHO-XSS',
    risky: "echo $_GET['name'];", safe: "echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');" },
  { language: 'sql', group: 'sql', file: '/project/migration.sql', rule: 'SQL-PUBLIC-GRANT',
    risky: 'GRANT SELECT ON accounts TO PUBLIC;', safe: 'GRANT SELECT ON accounts TO app_reader;' },
  { language: 'apacheconf', group: 'apache', file: '/project/.htaccess', rule: 'HDR-HSTS-DISABLED',
    risky: 'Header always set Strict-Transport-Security "max-age=0"',
    safe: 'Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"' },
  { language: 'nginx', group: 'nginx', file: '/project/nginx.conf', rule: 'HDR-HSTS-DISABLED',
    risky: 'add_header Strict-Transport-Security "max-age=0" always;',
    safe: 'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;' },
  { language: 'xml', group: 'iis', file: '/project/web.config', rule: 'HDR-HSTS-DISABLED',
    risky: '<add name="Strict-Transport-Security" value="max-age=0" />',
    safe: '<add name="Strict-Transport-Security" value="max-age=63072000; includeSubDomains" />' },
];

test('scanner examples cover every supported language ID', () => {
  assert.deepEqual(cases.map(c => c.language).sort(), LANGUAGE_GROUPS.flatMap(g => g.ids).sort());
});

for (const fixture of cases) {
  const { language, group, file, rule, risky, safe } = fixture;
  test(`${language}: detects vulnerable input, accepts the alternative, and preserves source locations`, () => {
    const scanner = createScanner();
    const source = `\r\n    ${risky}\r\n`;
    const findings = scanner.scan(source, language, file).filter(f => f.rule.id === rule);
    assert.equal(findings.length, 1);
    const finding = findings[0];
    assert.equal(finding.line, 1);
    assert.equal(finding.filePath, file);
    assert.equal(finding.reviewedSource, `    ${risky}`);
    assert.equal(finding.reviewedSource.slice(finding.startChar, finding.endChar), finding.matchedText);
    assert.ok(finding.matchedText.length > 0);
    assert.equal(scanner.scan(safe, language, file).filter(f => f.rule.id === rule).length, 0);
  });

  test(`${language}: disabling and re-enabling takes effect on the same scanner instance`, () => {
    const scanner = createScanner();
    assert.ok(scanner.scan(risky, language, file).some(f => f.rule.id === rule));
    scanner.settings[`languages.${group}`] = false;
    assert.equal(scanner.scan(risky, language, file).length, 0);
    assert.equal(scanner.scanDocument({ languageId: language,
      get lineCount() { throw new Error('Disabled language must not read content'); },
      getText() { throw new Error('Disabled language must not read content'); } }).length, 0);
    scanner.settings[`languages.${group}`] = true;
    assert.ok(scanner.scan(risky, language, file).some(f => f.rule.id === rule));
  });

  test(`${language}: ignored rules, targeted suppressions and published diagnostics agree`, () => {
    const scanner = createScanner();
    scanner.settings.ignoredRules = [rule];
    assert.ok(!scanner.scan(risky, language, file).some(f => f.rule.id === rule));
    scanner.settings.ignoredRules = [];
    const comment = buildSuppression(language, rule, risky, 'Reviewed scanner fixture');
    const document = scanner.document(`${comment}\n${risky}`, language, file);
    const findings = scanner.scanDocument(document);
    assert.equal(findings.find(f => f.rule.id === rule).justification, 'Reviewed scanner fixture');
    let diagnostics;
    scanner.publishDiagnostics(document, findings, { set: (uri, values) => {
      assert.equal(uri, document.uri); diagnostics = values;
    } });
    assert.ok(!diagnostics.some(d => d.code.value === rule));
    const changed = scanner.scan(`${comment}\n  ${risky}`, language, file);
    // Fingerprints intentionally ignore indentation, but expire on changed code.
    assert.equal(changed.find(f => f.rule.id === rule).justification, 'Reviewed scanner fixture');
    const suffix = ['xml', 'html'].includes(language) ? '<!-- edited -->'
      : ['css', 'scss', 'less'].includes(language) ? '/* edited */'
      : ['asm', 'nasm', 'asm-intel-x86-generic'].includes(language) ? '; edited'
      : language === 'bat' ? '& REM edited'
      : ['python', 'apacheconf', 'nginx', 'shellscript', 'fish', 'powershell', 'ruby'].includes(language)
        ? '# edited' : ['sql', 'lua'].includes(language) ? '-- edited' : '// edited';
    const editedDocument = scanner.document(`${comment}\n${risky} ${suffix}`, language, file);
    const edited = scanner.scanDocument(editedDocument);
    const activeFinding = edited.find(f => f.rule.id === rule);
    assert.ok(activeFinding, 'The changed source still contains the risky pattern');
    assert.equal(activeFinding.justification, undefined);
    scanner.publishDiagnostics(editedDocument, edited, { set: (_uri, values) => { diagnostics = values; } });
    const diagnostic = diagnostics.find(d => d.code.value === rule);
    assert.ok(diagnostic, 'Changed code reactivates the diagnostic');
    assert.equal(diagnostic.source, 'OWASP Security Helper');
    assert.ok(diagnostic.message.includes(`[${rule}]`));
    assert.equal(diagnostic.severity, { critical: 0, warning: 1, info: 2 }[activeFinding.rule.severity]);
    assert.deepEqual(diagnostic.range.start, { line: activeFinding.line, character: activeFinding.startChar });
    assert.deepEqual(diagnostic.range.end, { line: activeFinding.line, character: activeFinding.endChar });
  });
}

test('severity thresholds include higher severities and recover after configuration changes', () => {
  const scanner = createScanner();
  const source = "eval(userInput);\nconst token = Math.random();\naddEventListener('message', handler);";
  const severitySets = { critical: ['critical'], warning: ['critical', 'warning'], info: ['critical', 'warning', 'info'] };
  const all = scanner.scan(source, 'javascript');
  assert.deepEqual([...new Set(all.map(f => f.rule.severity))].sort(), ['critical', 'info', 'warning']);
  for (const [threshold, included] of Object.entries(severitySets)) {
    scanner.settings.severity = threshold;
    assert.deepEqual(Array.from(scanner.scan(source, 'javascript'), f => f.rule.id).sort(),
      Array.from(all.filter(f => included.includes(f.rule.severity)), f => f.rule.id).sort());
  }
  for (const threshold of ['all', 'unknown-setting']) {
    scanner.settings.severity = threshold;
    assert.equal(scanner.scan(source, 'javascript').length, all.length);
  }
});

test('language-specific rules never leak through a previously cached language', () => {
  const scanner = createScanner();
  for (const fixture of cases) {
    const findings = scanner.scan(fixture.risky, fixture.language, fixture.file);
    assert.ok(findings.every(f => !f.rule.languages.length || f.rule.languages.includes(fixture.language === "blade" ? "php" : fixture.language)));
  }
  assert.ok(!scanner.scan("echo $_GET['name'];", 'javascript').some(f => f.rule.id === 'PHP-ECHO-XSS'));
  assert.ok(!scanner.scan('pickle.loads(user_input)', 'sql').some(f => f.rule.id === 'A08-DESERIALIZE-PICKLE'));
  assert.equal(scanner.scan('eval(input);', 'plaintext').length, 0);
});

for (const [language, file, header] of [
  ['apacheconf', '/project/.htaccess', 'Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"'],
  ['nginx', '/project/nginx.conf', 'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;'],
  ['xml', '/project/web.config', '<add name="Strict-Transport-Security" value="max-age=63072000; includeSubDomains" />'],
]) {
  test(`${language}: detects missing headers and honors document suppressions and filters`, () => {
    const scanner = createScanner();
    const text = '\n';
    const missing = () => scanner.scan(text, language, file).find(f => f.rule.id === 'HDR-MISSING-HSTS');
    assert.equal(missing()?.documentLevel, true);
    assert.equal(missing().line, 0);
    assert.ok(!scanner.scan(header, language, file).some(f => f.rule.id === 'HDR-MISSING-HSTS'));
    const comment = buildSuppression(language, 'HDR-MISSING-HSTS', text, 'Header handled upstream');
    assert.equal(scanner.scan(`${comment}\n${text}`, language, file)
      .find(f => f.rule.id === 'HDR-MISSING-HSTS').justification, 'Header handled upstream');
    scanner.settings.severity = 'critical';
    assert.equal(missing(), undefined);
    scanner.settings.severity = 'all';
    scanner.settings.ignoredRules = ['HDR-MISSING-HSTS'];
    assert.equal(missing(), undefined);
  });
}

test('unrelated XML documents do not get server missing-header findings', () => {
  assert.ok(!createScanner().scan('<project />', 'xml', '/project/project.config').some(f => f.documentLevel));
});

test('repeated matches are stable and duplicate matches on one line produce one finding per rule', () => {
  const scanner = createScanner();
  const source = 'eval(first); eval(second);\neval(third);';
  const first = scanner.scan(source, 'javascript').filter(f => f.rule.id === 'A03-EVAL-INJECTION');
  assert.deepEqual(Array.from(first, f => f.line), [0, 1]);
  assert.deepEqual(scanner.scan(source, 'javascript').filter(f => f.rule.id === 'A03-EVAL-INJECTION'), first);
});

test('long-line guard still scans the prefix and does not report truncated content', () => {
  const scanner = createScanner();
  const source = `eval(prefix);${' '.repeat(2100)}eval(truncated);`;
  const findings = scanner.scan(source, 'javascript').filter(f => f.rule.id === 'A03-EVAL-INJECTION');
  assert.equal(findings.length, 1);
  assert.ok(findings[0].endChar <= 2000);
  assert.equal(scanner.scan(' '.repeat(2100) + 'eval(truncated);', 'javascript').length, 0);
});
