// Uses an existing VS Code installation; no test-runner download or external network is required.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
const artifacts = path.join(root, '.test-artifacts');
const userData = path.join(artifacts, 'user-data');
const extensions = path.join(artifacts, 'extensions');
const workspace = path.join(artifacts, 'workspace');
const code = process.env.VSCODE_EXECUTABLE || (process.platform === 'win32'
  ? path.join(process.env.LOCALAPPDATA, 'Programs/Microsoft VS Code/Code.exe') : 'code');
for (const folder of [userData, extensions, workspace, path.join(workspace, '.vscode')]) fs.mkdirSync(folder, { recursive: true });
fs.writeFileSync(path.join(workspace, 'sample.js'), 'eval(userInput);\n');
fs.writeFileSync(path.join(workspace, '.vscode/settings.json'), JSON.stringify({
  'owaspHelper.autoCheckForUpdates': false, 'security.workspace.trust.enabled': false,
}));
fs.mkdirSync(path.join(userData, 'User'), { recursive: true });
fs.writeFileSync(path.join(userData, 'User/settings.json'), JSON.stringify({ 'owaspHelper.autoCheckForUpdates': false, 'update.mode': 'none', 'telemetry.telemetryLevel': 'off' }));
const installRoot = path.dirname(code);
const cli = process.platform === 'win32' ? [
  path.join(installRoot, 'resources/app/out/cli.js'),
  ...fs.readdirSync(installRoot, { withFileTypes: true }).filter(entry => entry.isDirectory())
    .map(entry => path.join(installRoot, entry.name, 'resources/app/out/cli.js')),
].find(candidate => fs.existsSync(candidate)) : undefined;
function execute(args, cliMode = false) {
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;
  if (cliMode && cli) env.ELECTRON_RUN_AS_NODE = '1';
  const result = spawnSync(code, cliMode && cli ? [cli, ...args] : args, {
    cwd: artifacts, env, encoding: 'utf8', windowsHide: true, timeout: 120000,
  });
  fs.writeFileSync(path.join(artifacts, cliMode ? 'install.log' : 'integration.log'), (result.stdout || '') + (result.stderr || ''));
  if (cliMode && result.stdout) process.stdout.write(result.stdout);
  if (!cliMode) process.stdout.write(((result.stdout || '') + (result.stderr || '')).split(/\r?\n/).filter(line => /Installed extension:/.test(line) || (result.status !== 0 && /AssertionError|Timed out|Error:/.test(line))).join('\n') + '\n');
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`VS Code exited with ${result.status}`);
}
const vsix = path.join(artifacts, 'integration.vsix');
const vsce = path.join(path.dirname(require.resolve('@vscode/vsce/package.json')), 'vsce');
const packaged = spawnSync(process.execPath, [vsce, 'package', '--out', vsix], { cwd: root, encoding: 'utf8', windowsHide: true, timeout: 120000 });
if (packaged.status !== 0) throw new Error(packaged.stdout + packaged.stderr);
execute(['--user-data-dir', userData, '--extensions-dir', extensions, '--install-extension', vsix, '--force'], true);
const installed = fs.readdirSync(extensions).find(name => name.startsWith('thomasdromgoole.owasp-security-helper-'));
if (!installed) throw new Error('Packaged extension was not installed');
execute([workspace, '--extensionDevelopmentPath', path.join(extensions, installed), '--user-data-dir', userData, '--extensions-dir', extensions,
  '--extensionTestsPath', path.join(root, 'out/test/integration/index.js'),
  '--disable-extension', 'GitHub.copilot', '--disable-extension', 'GitHub.copilot-chat',
  '--skip-welcome', '--skip-release-notes', '--disable-workspace-trust', '--disable-updates', '--new-window']);
