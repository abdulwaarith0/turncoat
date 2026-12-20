# turncoat evaluation: VS Code extension clean releases

Dataset: the latest two versions of each of the 300 most downloaded extensions on Open VSX
(2026-12-20), listed in `eval/benign-vscode-300.txt` (made by `eval/vscode_pairs.py`). Each
pair is diffed as the CLI does (`eval/harness_crates.py` with the `openvsx` prefix; per-pair
rows in `results-vscode.jsonl`). Both `.vsix` files are checked against Open VSX's sha256; for
extensions built per platform turncoat compares the universal build, else linux-x64. Nothing is
installed or run.

There is no public corpus of malicious extensions (the VS Code Marketplace and Open VSX remove
them within hours, and the research dataset VSMEx is gated), so recall is checked with inert
replicas of published incidents in the test suite instead: Nx Console 18.95.0, the Trivy
extension 1.8.12, GlassWorm, a theme that starts running code, an uninstall script with
extensions brought along, and a malicious bundled npm package (`docs/INCIDENTS.md`).

## Summary

- pairs: 300, errors: 1 (openai.chatgpt: its linux-x64 `.vsix` is over turncoat's 256 MiB
  download limit)
- **flagged HIGH or above: 0/299 (0.0%)**
- flagged MEDIUM or above: 30/299 (10.0%)
- highest finding INFO: 42; nothing: 227
- time per pair, warm cache: median 0.4 s, p90 4.5 s, slowest 15 s. A cold run downloads about
  7.5 GB: extensions with a native binary (AI assistants, language servers) run to 200 MB per
  version

## Calibration

The first run flagged 11 of 299 at HIGH. None was malicious, and two causes covered all of them.
Both fixes apply only to extensions (`docs/DESIGN.md`, section 5):

- **Hoisted bindings (5 of 11).** Bundlers move every module's `require` and
  `promisify(cp.execFile)` to the top of the file, so a function bound there seemed to run on
  activation. In js-debug-companion 1.1.3, `promisify(execFile)` moved to the top while the
  processes still start only from commands. In an extension a risky function now counts only
  where it is called, as it already did for a dependency that arrives whole. A fixture
  (`bundle-hoisted-binding`) covers this.
- **Requests at activation (6 of 11).** Telemetry SDKs, cloud clients and socket libraries
  bundled into multi-megabyte `extension.js` files: `tls.connect` inside a bundled TLS client,
  `XMLHttpRequest` in Application Insights. An extension is an application that talks to the
  network, so a new request at activation is MEDIUM, like a new host. Sending data to a
  hardcoded host, hidden code, dynamic code and new processes stay HIGH, so all six replicas
  are still caught at HIGH or CRITICAL.

The numbers above are after calibration, on the same list. They show what an update to a
popular extension usually looks like, not a held-out test.

## The 30 at MEDIUM

| Kind | Count | Pairs |
|---|---|---|
| new request at activation | 11 | vscode-gradle, R, live-server, ag-quota, salesforcedx-vscode-services, salesforcedx-vscode-metadata, air-vscode, sqltools-driver-pg, traycer-vscode, php-debug, json-language-features |
| new host named in activation code | 8 | claude-code, qwen-code-vscode-ide-companion, kombai, vscode-spring-initializr, makefile-tools, cloudcode, posit.assistant, codium |
| new process at call time | 4 | vscode-java-dependency, open-remote-ssh (`window.createTerminal`), flake8 and todo-tree (build scripts shipped in the package) |
| different publishing account on Open VSX | 3 | datacloud, astro-vscode, vscode-graphql |
| dynamic code at call time | 2 | console-ninja (`vm.runInNewContext` in a build hook), css-language-features (`require(<non-literal>)` in its language server) |
| new extension dependency or extension pack | 2 | vscode-docker (`extensionDependencies`), mssql (`extensionPack`) |

In two of the three publisher changes, both accounts belong to the project's maintainers
(`matthewp` then `Princesseuh` for Astro, `acao` then `leebyron` for GraphQL). A stolen token for a new account would look the same,
which is why the finding is MEDIUM and names both accounts.
