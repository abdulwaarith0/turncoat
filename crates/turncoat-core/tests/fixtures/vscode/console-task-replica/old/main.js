const vscode = require('vscode');

function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand('replica.run', () => {
      vscode.window.showInformationMessage('Running target');
    }),
  );
}

module.exports = { activate };
