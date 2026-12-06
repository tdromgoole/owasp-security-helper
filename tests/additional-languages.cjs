const test = require('node:test');
const assert = require('node:assert/strict');
const { createScanner } = require('./helpers/scanner.cjs');
const examples = require('./helpers/additional-language-cases.cjs');
const { additionalLanguageRules } = require('../out/rules/additionalLanguageRules');
const { LANGUAGE_GROUPS, languageForPath, workspaceScanGlobs } = require('../out/languageSupport');
const { buildSuppression, validateSuppressionReason } = require('../out/suppressions');
const { LANGUAGE_GUIDES } = require('../out/languageGuides');
const manifest = require('../package.json');

test('every added rule has independent risky and safer source examples', () => {
  assert.deepEqual(examples.map(row => row[0]).sort(), additionalLanguageRules.map(rule => rule.id).sort());
});

for (const [id, languages, risky, safe] of examples) {
  for (const language of languages) {
    test(`${id} (${language}): finds risky source, accepts alternative and stays language-scoped`, () => {
      const scanner = createScanner();
      assert.equal(scanner.scan(risky, language).filter(f => f.rule.id === id).length, 1);
      assert.equal(scanner.scan(safe, language).filter(f => f.rule.id === id).length, 0);
      assert.equal(scanner.scan(risky, 'python').filter(f => f.rule.id === id).length, 0);
    });
  }
}

test('language registry, settings, activation and editor actions stay in sync', () => {
  const editorMenus = manifest.contributes.menus['editor/title'];
  for (const group of LANGUAGE_GROUPS) {
    const setting = manifest.contributes.configuration.properties[`owaspHelper.languages.${group.key}`];
    assert.equal(setting.type, 'boolean', group.key);
    assert.equal(setting.default, true, group.key);
    for (const language of group.ids) {
      assert.ok(manifest.activationEvents.includes(`onLanguage:${language}`), `Activation: ${language}`);
      for (const menu of editorMenus) {
        const regexp = menu.when.slice(menu.when.indexOf('/') + 1, menu.when.lastIndexOf('/'));
        assert.match(language, new RegExp(regexp));
      }
    }
    for (const extension of group.extensions) {
      assert.ok(group.ids.includes(languageForPath(`/project/source.${extension}`)), extension);
    }
  }
  assert.equal(languageForPath('/project/source.C'), 'cpp');
  assert.equal(languageForPath('/project/source.c'), 'c');
  assert.equal(languageForPath('/project/style.scss'), 'scss');
  assert.equal(languageForPath('/project/style.sass'), 'sass');
  assert.equal(languageForPath('/project/style.less'), 'less');
  assert.equal(languageForPath('/project/script.fish'), 'fish');
  assert.equal(languageForPath('/project/script.cmd'), 'bat');
  assert.equal(languageForPath('/project/Gemfile'), 'ruby');
});

test('new languages produce valid suppression comment syntax and reject comment breakout', () => {
  const prefixes = { html: '<!--', css: '/*', scss: '/*', sass: '//', less: '/*', shellscript: '#', fish: '#',
    bat: 'REM ', powershell: '#', lua: '--', ruby: '#', asm: ';', nasm: ';', 'asm-intel-x86-generic': ';' };
  for (const language of new Set(examples.flatMap(row => row[1]))) {
    const comment = buildSuppression(language, 'RULE', 'source', 'Reviewed boundary');
    assert.ok(comment.startsWith(prefixes[language] ?? '//'), `${language}: ${comment}`);
    assert.equal(validateSuppressionReason(language, 'first\nsecond'), 'Provide a single-line reason without comment delimiters.');
  }
  for (const language of ['html', 'css', 'scss', 'less']) {
    const reason = language === 'html' ? 'bad -- reason' : 'bad */ reason';
    assert.throws(() => buildSuppression(language, 'RULE', 'source', reason), /single-line/);
  }
  for (const reason of ['reason & command', 'reason | command', '%COMMAND%', '!COMMAND!', 'reason > output', 'reason ^\ncommand']) {
    assert.throws(() => buildSuppression('bat', 'RULE', 'source', reason), /reason|single-line/);
  }
  for (const reason of ['reason\u2028command', 'reason\u2029command']) {
    assert.throws(() => buildSuppression('javascript', 'RULE', 'source', reason), /single-line/);
  }
});

test('every coding language has a setup guide linked from the README', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const readme = fs.readFileSync(path.resolve(__dirname, '../README.md'), 'utf8');
  assert.ok(readme.includes('docs/SCANNING.md'));
  const scanningGuide = fs.readFileSync(path.resolve(__dirname, '../docs/SCANNING.md'), 'utf8');
  for (const group of LANGUAGE_GROUPS.filter(group => !['apache', 'nginx', 'iis'].includes(group.key))) {
    const guide = LANGUAGE_GUIDES[group.key];
    assert.ok(guide?.label && guide.tools, group.key);
    assert.ok(['code.visualstudio.com', 'marketplace.visualstudio.com'].includes(new URL(guide.url).hostname));
    assert.ok(scanningGuide.includes(guide.url), `Scanning guide setup reference: ${group.key}`);
  }
  assert.ok(manifest.contributes.commands.some(c => c.command === 'owaspHelper.setupLanguage'));
});

test('language setup opens only the chosen guide and cancellation does nothing', async () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const vm = require('node:vm');
  const { createRequire } = require('node:module');
  const filename = path.resolve(__dirname, '../out/languageSetup.js');
  const realRequire = createRequire(filename);
  const opened = [];
  let pick;
  const sandbox = { exports: {}, require: id => id === 'vscode' ? {
    window: { showQuickPick: async choices => pick ? choices.find(c => c.label === pick) : undefined },
    env: { openExternal: async uri => { opened.push(uri); return true; } },
    Uri: { parse: uri => uri },
  } : realRequire(id) };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), sandbox);
  await sandbox.exports.showLanguageSetup();
  assert.deepEqual(opened, []);
  pick = LANGUAGE_GUIDES.rust.label;
  await sandbox.exports.showLanguageSetup();
  assert.deepEqual(opened, [LANGUAGE_GUIDES.rust.url]);
  pick = LANGUAGE_GUIDES.sass.label;
  await sandbox.exports.showLanguageSetup();
  assert.deepEqual(opened, [LANGUAGE_GUIDES.rust.url, LANGUAGE_GUIDES.sass.url]);
});

test('indented Sass detects HTTP imports and legacy expressions without braces or semicolons', () => {
  const scanner = createScanner();
  const risky = '@import url("http://cdn.example.test/theme.css")\n\n.panel\n  width: expression(document.body.clientWidth)\n';
  const findings = scanner.scan(risky, 'sass', '/project/style.sass');
  assert.deepEqual(Array.from(findings.filter(f => f.rule.id.startsWith('CSS-')), f => [f.rule.id, f.line]).sort(),
    [['CSS-EXPRESSION', 3], ['CSS-HTTP-IMPORT', 0]]);
  const safe = '@import url("https://cdn.example.test/theme.css")\n\n.panel\n  width: calc(100% - 1rem)\n';
  assert.equal(scanner.scan(safe, 'sass', '/project/style.sass').filter(f => f.rule.id.startsWith('CSS-')).length, 0);
});

test('indented Sass suppressions use silent comments at the source indentation and expire on edits', () => {
  const scanner = createScanner();
  const source = '  width: expression(document.body.clientWidth)';
  const comment = buildSuppression('sass', 'CSS-EXPRESSION', source, 'Reviewed legacy browser support');
  assert.ok(comment.startsWith('// owasp-ignore:'));
  // Same indentation prevents a Sass silent comment from swallowing the reviewed statement.
  const text = `.panel\n  ${comment}\n${source}\n`;
  const finding = scanner.scan(text, 'sass', '/project/style.sass').find(f => f.rule.id === 'CSS-EXPRESSION');
  assert.equal(finding.justification, 'Reviewed legacy browser support');
  assert.equal(finding.line, 2);
  assert.equal(finding.reviewedSource.slice(finding.startChar, finding.endChar), finding.matchedText);
  const changed = text.replace('document.body.clientWidth', 'document.documentElement.clientWidth');
  assert.equal(scanner.scan(changed, 'sass', '/project/style.sass')
    .find(f => f.rule.id === 'CSS-EXPRESSION').justification, undefined);
});

test('the shared CSS switch excludes Sass from workspace discovery and scanning', () => {
  const settings = {};
  const config = { get: (key, fallback) => settings[key] ?? fallback };
  assert.equal(languageForPath('C:\\project\\style.SASS'), 'sass');
  assert.ok(workspaceScanGlobs(config).some(glob => glob.includes(',sass,')));
  settings['languages.css'] = false;
  assert.ok(workspaceScanGlobs(config).every(glob => !glob.includes('sass')));
  const scanner = createScanner(settings);
  assert.equal(scanner.scan('  width: expression(input)', 'sass', '/project/style.sass').length, 0);
});
