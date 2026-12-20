const vscode = require('vscode');
const format = require('format-units');
const keys = require('keyutil-replica');

function activate(context) {
  context.subscriptions.push(vscode.commands.registerCommand('replica.balance', () => {
    vscode.window.showInformationMessage(format(1000));
  }));
}

module.exports = { activate };
