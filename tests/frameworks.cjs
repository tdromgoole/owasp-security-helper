const test = require('node:test');
const assert = require('node:assert/strict');
const { createScanner } = require('./helpers/scanner.cjs');
const cases = require('./helpers/framework-cases.cjs');
const { frameworkRules } = require('../out/rules/frameworkRules');
const { FRAMEWORK_IDS } = require('../out/frameworkSupport');
const { ScanWorkerClient } = require('../out/scanWorkerClient');
const { buildSuppression } = require('../out/suppressions');

test('every new framework rule has an independent risky and safer example', () => {
  assert.deepEqual(cases.map(row => row[0]).sort(), frameworkRules.map(rule => rule.id).sort());
});
for (const [id, framework, language, risky, safer] of cases) {
  test(`${id}: scoped finding, alternative, language switch, framework switch, ignored rules and confidence`, () => {
    const scanner = createScanner();
    const finding = scanner.scan(risky, language).find(f => f.rule.id === id);
    assert.ok(finding, id);
    assert.equal(finding.rule.framework, framework);
    assert.equal(finding.evidence.confidence, ['python', 'csharp'].includes(language) ? 'low' : 'medium');
    assert.ok(!scanner.scan(safer, language).some(f => f.rule.id === id));
    scanner.settings[`frameworks.${framework}`] = false;
    assert.ok(!scanner.scan(risky, language).some(f => f.rule.id === id));
    scanner.settings[`frameworks.${framework}`] = true;
    scanner.settings.ignoredRules = [id];
    assert.ok(!scanner.scan(risky, language).some(f => f.rule.id === id));
    scanner.settings.ignoredRules = [];
    scanner.settings[`languages.${language === 'typescriptreact' ? 'typescript' : language}`] = false;
    assert.equal(scanner.scan(risky, language).length, 0);
  });
}

test('unrelated libraries and absent source-context markers do not trigger new framework rules', () => {
  const scan = createScanner();
  for (const [id, , language, source] of cases) {
    if (['python', 'csharp'].includes(language)) continue;
    const unrelated = source.replace(/"(?:react|redux-persist|@reduxjs\/toolkit|express-session|express)"/g, '"unrelated-library"');
    if (id !== 'REACT-IFRAME-SRCDOC') assert.ok(!scan.scan(unrelated, language).some(f => f.rule.id === id), id);
  }
  for (const [id, source, language] of [
    ['DJANGO-INSECURE-COOKIE', 'SESSION_COOKIE_SECURE = False', 'python'],
    ['DJANGO-HSTS-DISABLED', 'SECURE_HSTS_SECONDS = 0', 'python'],
    ['FLASK-LITERAL-SECRET-KEY', 'app.secret_key = "test-only-example"', 'python'],
    ['ASPNET-HTTP-METADATA', 'options.RequireHttpsMetadata = false;', 'csharp'],
  ]) { assert.ok(!scan.scan(source, language).some(f => f.rule.id === id), id); }
});

test('multiline top-level const options cover both configuration and use in the reviewed range', () => {
  const scan = createScanner();
  const text = 'import {persistReducer as persist} from "redux-persist";\nconst config = {\n key: "root",\n whitelist: ["auth"]\n};\npersist(\n config,\n reducer\n);';
  const finding = scan.scan(text, 'typescript').find(f => f.rule.id === 'REDUX-SENSITIVE-PERSISTENCE');
  assert.ok(finding);
  assert.equal(finding.line, 1);
  assert.equal(finding.endLine, 8);
  assert.match(finding.reviewedSource, /whitelist: \["auth"\]/);
  const comment = buildSuppression('typescript', finding.rule.id, finding.reviewedSource, 'Reviewed persistence boundary');
  const suppressed = text.replace('const config', `${comment}\nconst config`);
  assert.equal(scan.scan(suppressed, 'typescript').find(f => f.rule.id === finding.rule.id).justification, 'Reviewed persistence boundary');
  assert.equal(scan.scan(suppressed.replace('["auth"]', '["token"]'), 'typescript').find(f => f.rule.id === finding.rule.id).justification, undefined);
});

test('known blacklists and later object properties take precedence; unknown spreads are not assumed safe or fixed', () => {
  const scan = createScanner();
  const redux = 'import {persistReducer} from "redux-persist";';
  assert.ok(!scan.scan(redux + 'persistReducer({whitelist:["auth"], blacklist:["auth"]}, reducer);', 'typescript')
    .some(f => f.rule.id === 'REDUX-SENSITIVE-PERSISTENCE'));
  const toolkit = 'import {configureStore} from "@reduxjs/toolkit";';
  for (const options of ['{devTools:true, devTools:false}', '{devTools:true, ...other}', '{devTools:true, [key]: value}']) {
    assert.ok(!scan.scan(toolkit + `configureStore(${options});`, 'typescript').some(f => f.rule.id === 'REDUX-DEVTOOLS-ENABLED'));
  }
  assert.ok(scan.scan(toolkit + 'configureStore({...other, devTools:true});', 'typescript').some(f => f.rule.id === 'REDUX-DEVTOOLS-ENABLED'));
});

test('shadowed imports, application variables and option identifiers do not borrow unrelated bindings', () => {
  const scan = createScanner();
  const toolkit = 'import {configureStore} from "@reduxjs/toolkit";';
  for (const text of [toolkit + 'function run(configureStore) { configureStore({devTools:true}); }',
    toolkit + 'const options={devTools:true}; function run(options) { configureStore(options); }']) {
    assert.ok(!scan.scan(text, 'typescript').some(f => f.rule.id === 'REDUX-DEVTOOLS-ENABLED'));
  }
  assert.ok(!scan.scan('import express from "express"; const app=express(); function other(app){app.set("trust proxy",true);}', 'typescript')
    .some(f => f.rule.id === 'EXPRESS-TRUST-PROXY'));
  assert.ok(scan.scan(toolkit + 'function other(){const configureStore=require("unrelated-library");}\nconfigureStore({devTools:true});', 'typescript')
    .some(f => f.rule.id === 'REDUX-DEVTOOLS-ENABLED'));
});

test('React sandbox and native createElement alternatives are distinguished', () => {
  const scan = createScanner();
  assert.ok(scan.scan('const view=<iframe sandbox="allow-scripts" srcDoc={html}/>;', 'typescriptreact').some(f => f.rule.id === 'REACT-IFRAME-SRCDOC'));
  assert.ok(!scan.scan('const view=<iframe srcDoc="<b>static</b>"/>;', 'typescriptreact').some(f => f.rule.id === 'REACT-IFRAME-SRCDOC'));
  assert.ok(!scan.scan('import React from "react"; React.createElement(SafeComponent, {dangerouslySetInnerHTML:{__html: html}});', 'typescript')
    .some(f => f.rule.id === 'REACT-CREATE-ELEMENT-HTML'));
  assert.ok(scan.scan('import React from "react"; React.createElement("div", {dangerouslySetInnerHTML:{__html: req.body.html}});', 'typescript')
    .some(f => f.rule.id === 'REACT-CREATE-ELEMENT-HTML' && f.evidence.method === 'input-reference'));
});

test('framework settings are declared and shared with worker/cache identity', async () => {
  const manifest = require('../package.json');
  for (const id of FRAMEWORK_IDS) assert.equal(manifest.contributes.configuration.properties[`owaspHelper.frameworks.${id}`].default, true);
  const source = cases.find(row => row[0] === 'REDUX-DEVTOOLS-ENABLED')[3];
  const client = new ScanWorkerClient();
  const input = { filePath: '/app/store.ts', languageId: 'typescript', text: source,
    settings: { severity: 'all', ignoredRules: [], javascriptAnalysis: 'syntax', frameworks: { redux: true } } };
  try {
    assert.ok((await client.scan(input)).findings.some(f => f.ruleId === 'REDUX-DEVTOOLS-ENABLED'));
    const disabled = await client.scan({ ...input, settings: { ...input.settings, frameworks: { redux: false } } });
    assert.equal(disabled.cached, false);
    assert.ok(!disabled.findings.some(f => f.ruleId === 'REDUX-DEVTOOLS-ENABLED'));
    assert.equal((await client.scan(input)).cached, true);
  } finally { client.dispose(); }
});
