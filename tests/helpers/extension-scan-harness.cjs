const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const { ScanFailure } = require('../../out/scanWorkerClient');

// Exercise the production event handlers while controlling asynchronous worker completion.
module.exports = function harness(initialEditor = true) {
  const handlers = {}, commands = new Map(), diagnostics = new Map(), pending = [], logs = [], messages = [], reports = [], executed = [], writes = [], saveDialogs = [];
  let saveDestination, writeError;
  const settings = { autoCheckForUpdates: false, autoDetectLanguages: false };
  const timers = new Map();
  let nextTimer = 1;
  const disposable = () => ({ dispose() {} });
  const event = name => callback => { handlers[name] = callback; return disposable(); };
  const uri = fsPath => ({ fsPath, toString: () => fsPath });
  let text = 'eval(input);';
  const document = { uri: uri('/project/source.js'), languageId: 'javascript', version: 1,
    getText: () => text, get lineCount() { return text.split('\n').length; }, lineAt: index => ({ text: text.split('\n')[index] }) };
  class FakeWorker {
    scan(input, options) { return new Promise((resolve, reject) => pending.push({ input, options, resolve, reject })); }
    clear() {} dispose() {}
  }
  const collection = { set: (value, findings) => diagnostics.set(value.fsPath, findings),
    delete: value => diagnostics.delete(value.fsPath), clear: () => diagnostics.clear(), dispose() {} };
  const token = { isCancellationRequested: false, onCancellationRequested: event('cancelWorkspace') };
  const vscode = {
    workspace: {
      textDocuments: [document], workspaceFolders: [{ uri: uri('/project') }],
      getConfiguration: () => ({ get: (key, fallback) => settings[key] ?? fallback }),
      findFiles: async () => [document.uri], fs: { stat: async () => ({ size: text.length }), writeFile: async (destination, data) => {
        if (writeError) throw writeError;
        writes.push({ destination, data: data.toString('utf8') });
      } },
      asRelativePath: uri => uri.fsPath,
      createFileSystemWatcher: () => ({ onDidCreate: event('created'), onDidDelete: event('deleted'), dispose() {} }),
      onDidChangeWorkspaceFolders: event('folders'), onDidChangeTextDocument: event('changed'),
      onDidChangeConfiguration: event('config'), onDidSaveTextDocument: event('saved'), onDidCloseTextDocument: event('closed'),
    },
    window: {
      activeTextEditor: initialEditor ? { document } : undefined, onDidChangeActiveTextEditor: event('editor'),
      createOutputChannel: () => ({ appendLine: message => logs.push(message), show() {}, dispose() {} }),
      showInformationMessage: async message => { messages.push(message); },
      showWarningMessage: async message => { messages.push(message); },
      showErrorMessage: async message => { messages.push(message); },
      showSaveDialog: async options => { saveDialogs.push(options); return saveDestination; },
      withProgress: async (_options, callback) => callback({ report() {} }, token),
    },
    commands: { registerCommand: (name, callback) => { commands.set(name, callback); return disposable(); }, executeCommand: (...args) => executed.push(args) },
    languages: { createDiagnosticCollection: () => collection, registerCodeActionsProvider: disposable },
    Range: class { constructor(startLine, startChar, endLine, endChar) { this.start = { line: startLine, character: startChar }; this.end = { line: endLine, character: endChar }; } },
    Diagnostic: class { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } },
    DiagnosticSeverity: { Warning: 1 }, ProgressLocation: { Notification: 15 }, Uri: { file: uri },
  };
  const filename = path.resolve(__dirname, '../../out/extension.js'), realRequire = createRequire(filename);
  const stubs = {
    './scanWorkerClient': { ScanWorkerClient: FakeWorker, ScanFailure },
    './diagnosticProvider': { publishDiagnostics: (doc, findings, target) => target.set(doc.uri, findings) },
    './cveDiagnostics': { initializeCveDiagnostics() {} },
    './codeActionProvider': { SecurityCodeActionProvider: class { static providedCodeActionKinds = []; } },
    './reportPanel': { SecurityReportPanel: { show: (...args) => reports.push(args), setReportPath() {} } },
    './scanBaseline': { compareScan: (_root, _findings, scope, scanned, cancelled) => ({ scope, scanned, cancelled }), saveBaseline() {} },
    './reportWriter': { writeSecurityReport: () => '/project/report.html' },
    './cveDatabase': { getStatus: () => ({}) },
  };
  const sandbox = { exports: {}, AbortController, Buffer, Error, setTimeout: callback => { const id = nextTimer++; timers.set(id, callback); return id; },
    clearTimeout: id => timers.delete(id), require: name => {
      if (name === 'vscode') return vscode;
      if (name in stubs) return stubs[name];
      if (['./languageSupport', './languageDetection', './frameworkSupport', './sarifWriter', './diagnosticSnapshots', './rules'].includes(name) || !name.startsWith('.')) return realRequire(name);
      return {};
    } };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), sandbox);
  sandbox.exports.activate({ subscriptions: [], extensionUri: uri('/extension'), extension: { packageJSON: { version: require('../../package.json').version } } });
  return { pending, handlers, diagnostics, logs, messages, reports, commands, document, settings, token, executed, writes, saveDialogs,
    folders: vscode.workspace.workspaceFolders,
    setSaveDestination(value) { saveDestination = value ? uri(value) : undefined; },
    failWrite(error) { writeError = error; },
    edit(value) { text = value; document.version++; handlers.changed({ document }); },
    flushTimers() { const callbacks = [...timers.values()]; timers.clear(); callbacks.forEach(callback => callback()); },
    complete(index, matchedText = 'latest') { pending[index].resolve({ cached: false, findings: [{ ruleId: 'A03-EVAL-INJECTION',
      filePath: document.uri.fsPath, line: 0, startChar: 0, endChar: 4, matchedText, reviewedSource: pending[index].input.text }] }); },
  };
};
