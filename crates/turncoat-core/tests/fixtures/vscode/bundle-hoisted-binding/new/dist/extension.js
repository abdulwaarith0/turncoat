"use strict";
var vscode = require("vscode"), util = require("node:util"), cp = require("node:child_process");
var run = (0, util.promisify)(cp.execFile);
function activate(context) {
  context.subscriptions.push(vscode.commands.registerCommand("replica.open", (url) => run("xdg-open", [url])));
}
module.exports = { activate };
