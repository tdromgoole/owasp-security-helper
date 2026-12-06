const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const output = path.join(root, 'out');
fs.mkdirSync(output, { recursive: true });
fs.copyFileSync(path.join(root, 'node_modules/sql.js/dist/sql-wasm.wasm'), path.join(output, 'sql-wasm.wasm'));
for (const name of ['LICENSE.txt', 'ThirdPartyNoticeText.txt']) {
  fs.copyFileSync(path.join(root, 'node_modules/typescript', name), path.join(output, `typescript-${name}`));
}

fs.copyFileSync(path.join(root, 'node_modules/php-parser/LICENSE'), path.join(output, 'php-parser-LICENSE'));
