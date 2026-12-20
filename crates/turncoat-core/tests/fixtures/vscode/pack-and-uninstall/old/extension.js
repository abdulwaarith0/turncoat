const vscode = require('vscode');

function activate(context) {
  context.subscriptions.push(vscode.commands.registerCommand('replica.tool', () => {
    vscode.window.showInformationMessage('Tool');
  }));
}

module.exports = { activate };
