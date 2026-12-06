const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createRequire } = require('node:module');

// Exercise the production scanner and bundled rules; only the VS Code host is replaced.
function createScanner(settings = {}) {
  class Range {
    constructor(startLine, startCharacter, endLine, endCharacter) {
      this.start = { line: startLine, character: startCharacter };
      this.end = { line: endLine, character: endCharacter };
    }
  }
  class Diagnostic {
    constructor(range, message, severity) { Object.assign(this, { range, message, severity }); }
  }
  const vscode = {
    workspace: { getConfiguration: () => ({ get: (key, fallback) => settings[key] ?? fallback }) },
    Range, Diagnostic, DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
    Location: class { constructor(uri, range) { Object.assign(this, { uri, range }); } },
    DiagnosticRelatedInformation: class { constructor(location, message) { Object.assign(this, { location, message }); } },
    Uri: { parse: value => value },
  };
  const filename = path.resolve(__dirname, '../../out/diagnosticProvider.js');
  const realRequire = createRequire(filename);
  const sandbox = { exports: {}, require: id => id === 'vscode' ? vscode : realRequire(id) };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), sandbox, { filename });
  function document(text, languageId, filePath = '/project/source.txt') {
    const lines = text.split(/\r?\n/);
    return { languageId, lineCount: lines.length, uri: { fsPath: filePath },
      getText: () => text, lineAt: index => ({ text: lines[index] }) };
  }
  return { ...sandbox.exports, document, settings,
    scan: (text, language, filePath) => sandbox.exports.scanDocument(document(text, language, filePath)) };
}

module.exports = { createScanner };
