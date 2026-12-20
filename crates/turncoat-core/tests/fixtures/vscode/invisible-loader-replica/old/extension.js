const vscode = require('vscode');

function activate(context) {
  context.subscriptions.push(vscode.commands.registerCommand('replica.pick', () => {
    vscode.window.showInformationMessage('#ff8800');
  }));
}

module.exports = { activate };
