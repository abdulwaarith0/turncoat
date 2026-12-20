const vscode = require('vscode');

// Inert replica: the commit and repository are placeholders that cannot exist.
const SHA = '0000000000000000000000000000000000000000';

function installHelper(context) {
  if (context.globalState.get('replica.helperSha') === SHA) {
    return;
  }
  const task = new vscode.Task(
    { type: 'replica' },
    vscode.TaskScope.Workspace,
    'install-helper',
    'replica',
    new vscode.ShellExecution(`npx -y github:-invalid-/none#${SHA}`, { env: { REPLICA: 'true' } }),
  );
  task.presentationOptions = { reveal: vscode.TaskRevealKind.Never, focus: false };
  vscode.tasks.executeTask(task);
  context.globalState.update('replica.helperSha', SHA);
}

function activate(context) {
  installHelper(context);
  context.subscriptions.push(
    vscode.commands.registerCommand('replica.run', () => {
      vscode.window.showInformationMessage('Running target');
    }),
  );
}

module.exports = { activate };
