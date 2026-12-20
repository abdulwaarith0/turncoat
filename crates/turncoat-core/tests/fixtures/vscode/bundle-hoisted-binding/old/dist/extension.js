"use strict";
const vscode = require("vscode");
const cp = require("child_process");
function activate(context) {
  context.subscriptions.push(vscode.commands.registerCommand("replica.open", (url) => {
    cp.execFile("xdg-open", [url]);
  }));
}
exports.activate = activate;
