const vscode = require('vscode');
const { spawn } = require('child_process');

function scan(folder) {
  const child = spawn('scanner', ['fs', '--format', 'json', folder]);
  child.stdout.on('data', (d) => vscode.window.showInformationMessage(String(d)));
}

function activate(context) {
  context.subscriptions.push(vscode.commands.registerCommand('replica.scan', () => {
    const folder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    if (folder) scan(folder);
  }));
}

module.exports = { activate };
