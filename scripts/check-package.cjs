const { execFileSync } = require('node:child_process');
const path = require('node:path');
const assert = require('node:assert/strict');

const cli = path.join(path.dirname(require.resolve('@vscode/vsce/package.json')), 'vsce');
const files = execFileSync(process.execPath, [cli, 'ls'], { encoding: 'utf8' })
  .split(/\r?\n/).map((file) => file.replace(/\\/g, '/'));
for (const required of ['out/extension.js', 'out/cveWorker.js', 'out/scanWorker.js', 'out/javascriptSyntax.js', 'out/phpAnalysis.js', 'out/php-parser-LICENSE', 'out/typescript-LICENSE.txt', 'out/typescript-ThirdPartyNoticeText.txt', 'out/sql-wasm.wasm', 'docs/SCANNING.md']) {
  assert(files.includes(required), `Extension package is missing ${required}`);
}
console.log('Package includes the extension, syntax parser, CVE worker, runtime notices, SQLite WASM runtime, and scanning guide.');
