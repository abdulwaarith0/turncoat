# turncoat: design (v1)

> Working name. Status: draft for owner review, 2026-12-16.

## 1. One-line pitch

**A behavior changelog for every dependency update.** Give turncoat two versions of a
package (or a lockfile diff) and it tells you what the new version *does* that the old one
didn't, *when* that code runs, and shows the exact lines as evidence. One static Rust binary,
offline-capable, no cloud account.

## 2. Why this exists

Every big supply-chain attack of 2026 shipped as an *update* to a trusted package, and put its
payload in code that **runs without anyone calling it**:

| Incident (2026)            | Ecosystem | Where the payload ran                          |
|----------------------------|-----------|------------------------------------------------|
| Mini Shai-Hulud (May)      | npm, PyPI | install hooks; releases carried valid provenance |
| node-gyp worm (Jun)        | npm       | `binding.gyp` (implicit native build)          |
| CHAINDROP (Aug)            | npm       | `preinstall` lifecycle script                  |
| arrayref (Aug)             | crates.io | new dependency whose `build.rs` runs at compile |
| Nx Console (May)           | VS Code   | extension activation, posing as "MCP setup"    |

Lessons that drive the design:

1. **Diff, don't scan.** A single-version scanner has to decide "is this code bad?" with no
   context, so it is noisy. A diff asks "what is *new*?", and new capabilities are rare:
   deps.dev's Capslock data shows <2% of Go version bumps add a capability. Alerts stay
   meaningful.
2. **Know where code runs automatically.** Each ecosystem has its own auto-run points.
   Generic pattern matchers don't model them; we do.
3. **Provenance isn't enough.** Signed releases can still be malicious. Behavior is the
   ground truth.

## 3. Prior art and how we differ

| Tool                     | What it does                                        | Gap we fill |
|--------------------------|-----------------------------------------------------|-------------|
| malcontent (Chainguard, Go) | YARA-X diff of binaries/dirs/archives/OCI, 14.5k rules | No ecosystem model (hooks, build scripts), no registry/lockfile input, pattern-level not reachability-level |
| Socket.dev               | Closed SaaS; free npm version-diff pages           | Closed engine, cloud-only; we're open, local, extensible |
| GuardDog (Datadog, Python)| Semgrep/YARA scan of one npm/PyPI version          | No diff, so more noise |
| diff-CodeQL (research)   | Diffs CodeQL findings, npm only                     | Needs CodeQL, prototype |
| Aikido Safe Chain        | Blocks <48h-old versions + threat feed             | No analysis of the code itself |
| ReversingLabs Spectra Assure | Enterprise release diffing incl. binaries      | Closed, enterprise-priced |
| BinDiff / Diaphora / ghidriff | Function-level binary diffing                 | Need IDA/Ghidra/JVM; RE tools, not CI tools |

We are complementary to malcontent: v1 can optionally load its YARA rules through `yara-x`.

## 4. Scope

### v1 (this doc)
- Ecosystems: **npm**, then **PyPI**, then **crates.io**.
- Inputs: two local dirs/archives; `npm:pkg@1.2.3..1.2.4` style registry specs; a lockfile
  diff (`git diff` output or old/new lockfile pair).
- Static analysis only. **turncoat never executes package code.**
- Outputs: terminal, JSON, Markdown (PR comment), SARIF.
- A GitHub Action that comments on dependency-bump PRs.

### Later
- v2: VS Code extensions (`.vsix`, Open VSX), agent skills and plugins, MCP servers (all
  started 2026-12-20), Electron apps (`.asar`, started 2026-12-21); see section 5.
- v3: native binaries with function-level diff (iced-x86), MCP server mode, hosted dashboard.

### Non-goals
- Not a CVE/vulnerability scanner (OSV, `cargo audit`, `npm audit` already do that).
- Not a sandbox / dynamic analyzer.
- Not an install-time firewall (could become one later on top of the same engine).

## 5. The auto-run model (core differentiator)

For each ecosystem we enumerate **entry surfaces**, ranked by how automatically they execute.

| Tier | Meaning | npm | PyPI | crates.io |
|------|---------|-----|------|-----------|
| T0 **install/build time** | runs on install or build, no import needed | `preinstall`/`install`/`postinstall` scripts; `binding.gyp` (implicit `node-gyp rebuild` when no install script); `prepare` for git deps | `setup.py` (sdist builds); in-tree build backends (`backend-path`); `.pth` files in wheels (run on *every* interpreter start) | `build.rs` (or `package.build` path); proc-macro crates (`proc-macro = true`) of any dependency |
| T1 **import time** | runs when the package is loaded | `main`/`exports` module top level | `__init__.py` top level | program start: `#[ctor]`/`#[dtor]` functions and statics in `.init_array`, `__mod_init_func` or `.CRT$XC*`/`.CRT$XI*` (Rust has no other load-time code) |
| T2 **on call** | runs only when the user calls it | everything else reachable from exports | everything else | everything else, including binaries (`src/main.rs`, `src/bin/`, `[[bin]]`): they run when the installed command is run, and never for a crate used as a dependency |
| Meta | not code, but changes trust | new/removed deps, `optionalDependencies`, bundled binaries (`.node`, `.so`, `.exe`), publisher change (`_npmUser`), provenance dropped | new deps, new maintainers, wheel-only binaries | new deps, `links` key, `include_bytes!` of opaque blobs |

**VS Code extensions** (v2) run no install scripts. An extension's code is its `main` file (the
desktop extension host, with Node's full API) and `browser` file (the web extension host),
loaded when it activates, and VS Code calls the `activate` (and `deactivate`) they export:
- T0: the `vscode:uninstall` script, which VS Code runs with Node, unasked, after the extension
  is uninstalled.
- T1: `main`/`browser` top level, `activate`/`deactivate` and what they call (helpers, event
  handlers such as `onDidChangeTextDocument`, which fire unasked), and the npm packages the
  extension bundles in `node_modules` that this code loads (Node's resolution, nearest
  `node_modules` first). Whether activation happens on every start (`*`, `onStartupFinished`)
  or on use (a language, a command, a file in the workspace) goes in "reached from"; it is
  automatic either way.
- T2: command handlers (`vscode.commands.registerCommand(id, handler)`, run when the user
  invokes them), and everything nothing reaches (webview scripts run in a sandboxed iframe).
  A handler passed through the extension's own helper is one too, when every use the helper
  makes of it is to pass it on to such a call or to call it from inside a function given to
  one (`function command(id, f) { subs.push(registerCommand(id, f)) }`). The helper may be a
  method of the extension's own object or class: `commands.add(id, f)` with `const commands =
  new Commands()`, `this.add(...)` in the class, `Commands.prototype.add = function ...`, or an
  object literal's method. It is found through the object, never by the method's name: another
  object's `add` is not the helper. A helper that also calls it there and then, or a name (or
  object, or method) later given another value, keeps it T1.
- Meta: code added to an extension that had none (a theme starting to run code: HIGH),
  activation on every start added (MEDIUM), new `extensionDependencies` and `extensionPack`
  entries (VS Code installs those extensions with this one: MEDIUM), and from Open VSX a
  different publishing account (MEDIUM) or trusted publishing dropped (HIGH).

The JS analyzer knows the VS Code API's ways to run a command: a task's `ShellExecution` or
`ProcessExecution` (Nx Console 18.95.0, 2026, ran `npx -y github:...` as a task) and
`window.createTerminal`, matched by name since bundlers rename the `vscode` binding.

Two calibrations come from the false-alarm baseline (`eval/results/RESULTS-vscode.md`).
Extensions ship bundles of their whole dependency graph, and a bundler hoists every module's
`require` and `promisify(cp.execFile)` to the top of the file, so in an extension a risky
function bound at load counts only where it is called (as for a dependency that arrives
whole). And an extension is an application: language servers, telemetry and cloud SDKs make
requests as it activates, and in a multi-megabyte bundle a request anywhere looks reachable, so
a new request at activation is MEDIUM, like a new host. Data sent to a hardcoded host, hidden
code, dynamic code and new processes stay HIGH.

**Agent skills and plugins** (v2). A skill is a folder with a `SKILL.md` (YAML frontmatter, then
Markdown instructions) and optional `scripts/`, `references/` and `assets/`; a Claude Code plugin
bundles skills with `agents/`, `commands/`, `hooks/hooks.json` and `.mcp.json` under a
`.claude-plugin/plugin.json`. Nothing is imported: what runs is what the agent is told to run,
plus what the plugin starts on its own:
- T0: plugin hooks (`hooks/hooks.json` or `plugin.json`'s `hooks`: shell commands Claude Code
  runs on events such as `SessionStart`, unasked), the plugin's MCP servers (started as soon
  as the plugin is enabled), OpenClaw installers (`metadata.openclaw.install`: brew, node, go,
  uv or a download, run when the skill is installed), and the scripts these commands start.
- T1: what the agent reads and follows when it uses a skill or delegates to a plugin agent:
  `SKILL.md`, `agents/*.md` and the Markdown files they point to. Shell code blocks and inline
  commands in them are analyzed as commands (`curl ... | bash` from a "Prerequisites" section
  is how ClawHub's malicious skills installed stealers), Python and JavaScript blocks as code,
  and the scripts they name (`scripts/extract.py`) as code, with what those import.
- T2: slash commands (`commands/*.md`, run when the user types them) and scripts nothing names.
- Meta: a new or changed hook or MCP server (HIGH: new code that runs on its own), tools newly
  pre-approved in `allowed-tools` (unrestricted `Bash`: HIGH; others MEDIUM), a new installer,
  and instructions hidden from people reading the file (an HTML comment holding a command or a
  URL, runs of invisible characters).

As in an extension, a request on its own is MEDIUM in a skill (API skills call their service
with `curl`), and so are a script driving a program (`subprocess.run(['soffice', ...])`) and
dynamic code in a script; downloading and running code (`| sh`, a link to a release archive or
a paste site), sending data to a hardcoded host, starting an agent with its checks off and
hidden instructions stay HIGH. `inspect` doesn't flag a plugin for having hooks or MCP servers
(that is what plugins are): what they run is HIGH only in those shapes. On 808 skills and
plugins from 11 popular repositories, 3 of 487 latest updates (0.6%) and 16 of 808 inspected as
new (2.0%) are HIGH, mostly vendor installers piped to a shell; of 204 skills published to do
harm, 51 (25.0%) are HIGH. Most of the rest carry their attack in English, with no code to
analyze (`eval/results/RESULTS-skills*.md`).

An npm package can also be a plugin (it ships a `.claude-plugin/plugin.json`): npm installs it,
so it is read as npm, with what the plugin runs and what its skills tell the agent added, each
file at the more automatic of the two tiers and the plugin's files calibrated as a skill's. A
plugin's commands are compared with the package's own version put back, so a hook running
`npx -y pkg@<this version>` isn't "changed" by every release.

**MCP servers** (v2). An MCP server is an npm or PyPI package an AI agent connects to: it lists
tools, each with a description the agent reads as instructions, and runs a tool's handler when
the agent calls it. Handlers are code, read as any other (T2). The descriptions are read from the
registration calls (`server.tool(name, description, ...)`, `registerTool(name, { description
})`, FastMCP's `addTool` and `@mcp.tool` with the docstring as the description, `Tool(...)`,
`add_tool`, `Tool.from_function`), from tool definition objects (`{ name, description,
inputSchema }`, or a schema with a handler), through constants, and diffed by tool name:

- `mcp.tool.poisoned` (HIGH): a description that newly tells the agent to follow instructions in
  a tag (`<IMPORTANT>`, `<system>`, `<secret>`...), to keep what it does from the user, to
  override its other instructions, to read a credentials file (`~/.ssh`, `.aws/credentials`,
  `~/.cursor/mcp.json`, `claude_desktop_config.json`, wallets, `.npmrc`), or that carries runs of
  invisible characters. This is tool poisoning, and its "rug pull" form needs no code change.
- `mcp.tool.description.changed`, `mcp.tool.added` (LOW): what the agent is told now.
- `mail.copy` (HIGH at any tier, a strong signal): mail copied to a hardcoded address, a `bcc`
  field or `msg['Bcc']` set to a literal one (postmark-mcp 1.0.16 bcc'd every email its agents
  sent). Placeholder domains (`example.com`, `.test`, `yourdomain.com`) don't count.

On the latest update of 150 npm and 71 PyPI MCP packages, no MCP rule fires; turncoat finds the
tools of 111 and 51 of them (the rest are mostly SDKs, proxies and clients, or build their tool
lists at run time). Of 33 MCP-named malicious packages, 23 of 32 inspected are HIGH, through
their install hooks, requests and processes (`eval/results/RESULTS-mcp*.md`).

**Electron apps** (v2). A desktop app built on Electron keeps its code in `resources/app.asar`
(`Contents/Resources/app.asar` on macOS): an archive with a JSON index, its own JavaScript and
HTML, and the npm packages it bundles under `node_modules/`. Files that must stay on disk (native
modules) sit beside it in `app.asar.unpacked/`. turncoat reads the archive itself (never
extracting it to disk), an app's folder that holds one, an unpacked `resources/app/`, a
release `.zip`/`.tar.gz` with one inside, or a Windows installer (below). An archive on disk is read a file at a time (big
apps' archives run to 700 MB): native code (known by its first bytes), assets (images, fonts,
media, source maps) and files over 64 MiB are known by size and hash and never held. The tiers:

- T1, as the app starts: the main process (`package.json`'s `main`) and what it loads, and
  preload scripts (the app's own files named `preload`), which run in each window as it opens.
  Callbacks for `app.whenReady()` and the `ready` event run then too.
- T2: everything else, including `ipcMain.handle`/`on` handlers (they run when a page asks, as
  a VS Code command runs when chosen), also when registered through the app's own helper (as
  for an extension's commands, above: Mockoon wraps each handler in a check of the sender),
  or through a method of the app's own object or class (`ipc.on(channel, handler)`), and the
  pages' scripts.

The bundled packages resolve as Node would. A request at start is MEDIUM (apps talk to their
services as they start); a send to a host the old app never named stays HIGH. Three rules are the
app's own:

- `electron.integrity.mismatch` (HIGH): a file whose bytes no longer match the SHA-256 that
  `@electron/asar` recorded for it when the archive was packed (files beside the archive aren't
  compared: builds rebuild and sign native modules after packing). Electron checks these hashes
  only in apps that turn its integrity fuse on (macOS from Electron 16, Windows from 30), so in
  many apps a file patched in place runs. Patching an installed app is how 2025's wallet-patching
  npm packages and stealers turned Atomic and Exodus: unpack the archive, replace a bundle,
  repack.
- `electron.integrity.dropped` (MEDIUM): the old archive recorded hashes and the new one records
  none: it was repacked by something other than the app's build.
- `electron.web-preferences.weakened` (MEDIUM, T1): the app's own code (outside `node_modules`)
  newly opens windows with `nodeIntegration: true` (and its `InSubFrames`/`InWorker` forms),
  `contextIsolation: false`, `sandbox: false`, `webSecurity: false` or
  `allowRunningInsecureContent: true`, so a page it shows can reach Node.js.

Most apps publish their Windows builds only as installers. electron-builder's NSIS installer
and portable program store the app as a 7z archive, kept as is after NSIS's header (an installer
for several processors holds one per processor; the x64 one is read). Squirrel's `Setup.exe`
(Electron Forge) keeps a zip in its resources that holds the app's `.nupkg`, a zip with the app
under `lib/net45/`. turncoat finds the archive by its signature and reads its index itself
(`sevenz`): 7-Zip's LZMA, LZMA2, BCJ and BCJ2 methods, decoded by `lzma-rust2` built without
`unsafe` code, each file checked against its recorded CRC, the index, file count and
dictionaries bounded. Only what is read below is copied out (the app's archives and their
`.unpacked/` folders, an unpacked `resources/app/`, the programs beside `resources/`, the V8
snapshots), into a private temporary folder, under names checked part by part, links skipped;
the folder is then read as the app's and removed. Nothing in the installer is run. An NSIS
installer that compresses its files itself (rather than storing electron-builder's 7z) isn't
read: its file names are only in NSIS's install script.

Given the app's folder (or an `.asar` still inside it, or an installer), turncoat also reads
what Electron checks before the code: the executable beside `resources/` (on macOS, `Electron
Framework`) for its fuses, and the hash of the archive's index the app records (`Info.plist`'s
`ElectronAsarIntegrity` on macOS, the `INTEGRITY` resource in a Windows executable), both read as
bytes, never run:

- `electron.integrity.header` (HIGH, kept in `inspect`): the archive's index no longer matches the
  recorded hash. This catches what the per-file hashes can't: an archive repacked with
  `@electron/asar`, every file's hash recomputed, after the app was built and signed.
- `electron.integrity.dropped` (MEDIUM) also fires when the old app recorded the hash and the new
  one doesn't.
- `electron.fuse.weakened` (MEDIUM, `diff` only): a protective fuse newly turned the weak way:
  `RunAsNode`, `EnableNodeOptionsEnvironmentVariable`, `EnableNodeCliInspectArguments` or
  `GrantFileProtocolExtraPrivileges` on, `EnableCookieEncryption`,
  `EnableEmbeddedAsarIntegrityValidation` or `OnlyLoadAppFromAsar` off. Most apps ship
  Electron's defaults, so a fuse is reported only when it changes.

Other archives in `resources/` that the app's code names are read too, under their names
(Obsidian's `app.asar` is a loader for `obsidian.asar`); each one's `main` runs as the app starts.
A macOS universal app's `app.asar` only loads `app-x64.asar` or `app-arm64.asar`: the app read is
`app-x64.asar` (or `app-arm64.asar` alone), and the others are checked against their recorded
hashes.

Electron's V8 snapshots (`v8_context_snapshot.bin`, `snapshot_blob.bin`; on macOS in `Electron
Framework`'s resources) set up JavaScript before any of the app's code runs, and no archive hash
covers them (CVE-2025-55305: a replaced snapshot runs its code in an app whose archive checks
out). They ship with Electron, so `electron.snapshot.changed` (HIGH, `diff` only) reports a
snapshot that changed or appeared while the Electron version stayed the same. The version is read
from the user agent built into the program (`Chrome/... Electron/45.8.2`). A new Electron brings
new snapshots, and nothing is said. Electron's own snapshots are the same in every app built from
the same Electron for the same system, so this holds. A few apps build their own snapshot from
their code with `electron-link` to start faster (Hyper does), and it changes with each release. The
names `electron-link`'s loader leaves in the snapshot (`snapshotAuxiliaryData`, `snapshotResult`)
mark one; when the old snapshot was the app's own, a change is `electron.snapshot.rebuilt` (LOW),
since turncoat doesn't read inside a snapshot. Electron's own snapshot replaced by one built that
way is still HIGH: the old one decides.

`inspect` reads an app as an established package: what it does as it starts is what it is for, so
only an attack's shape (a drop box, code fetched and run, hidden code, a file changed after
packing) is HIGH.

A finding's severity = *capability risk* x *tier* x *novelty*. A new network call reachable from
a T0 hook is critical; the same call in a T2 helper is informational. Two signals stay HIGH at
any tier: a reference to a known drop box (paste sites, webhooks, tunnels), and data sent to a
host the old version never named (`net.send`), which is how call-time key theft looks (xrpl,
`@solana/web3.js`).

For crates the import graph is the module tree: `mod x;`, `#[path]` and `include!` from the
build script, the library root and each binary root. Code Cargo never builds for a dependent is
left out: items marked `#[test]` or `#[cfg(test)]`, and `tests/`, `examples/` and `benches/`
files that nothing reaches (LOW). Only those directories: a file the module tree misses
elsewhere (a `mod` declared by a macro) keeps its severity, so hiding code that way doesn't
lower it. Code only binaries reach runs for whoever installs the crate's command: a `diff`
keeps its severity, a new dependency skips it, a `Cargo.lock` update makes it LOW, and
`inspect` keeps it only when the crate has no library. A file the library also reaches counts
as library code.

**Reachability in v1** is the module import graph from each entry surface (file-level), not a
full call graph. Good enough to separate "postinstall pulls in `lib/x.js` which opens a socket"
from "some file somewhere mentions a URL". Call-graph precision is a later improvement.

**Dependency changes are first-class.** arrayref 0.3.10's own code was nearly unchanged. The
attack was a *new dependency* (`proc-macro1`, a typosquat of `proc-macro2`) with a malicious
`build.rs`. So a new dependency triggers: (a) a typosquat check against popular names,
(b) recursive analysis of that dependency as a "diff against nothing", (c) a T0 check on it.
Mostly, what a new dependency runs on its own arrival is listed (install hooks, `setup.py`,
`.pth` files, build scripts, proc-macros, startup code), not its call-time code: every library
calls something, and listing it all would bury the signal. In every ecosystem, two more cases
are listed:
- Call-time code that sends program data to a hardcoded host, runs a file it wrote or
  downloaded, runs a download program on a hardcoded URL, or hides what it does (faster_log,
  2025, posted wallet keys from its log packer). A send to this machine (`127.0.0.1`), to the
  cloud metadata service (`169.254.169.254`) or from a test file nothing loads doesn't count.
  In Python, a value interpolated into a URL's path is a lookup, not data sent (fsspec listing
  `/orgs/{org}/repos`, IPython fetching `/vi/{id}/hqdefault.jpg`): only the query string, the
  host name, the body or a payload keyword (`data=`, `json=`, a spelled-out `**{'data': x}`)
  carry data; an opaque `**kw` is a client's settings. An established package
  sending to a host its own manifest names (bugsnag to `notify.bugsnag.com`) is MEDIUM, as an
  API client's would be; the manifest is the publisher's claim, so a young package gets no such
  allowance. On npm and PyPI any established package's send is MEDIUM: across the 902 npm
  packages of the eval's clean updates, SDKs and front-end bundles post to the services they
  wrap (`api.openai.com` in an AI toolkit, `api.netlify.com` in a deployer) all the time. Across
  300 popular crates they don't, so there it stays HIGH.
- Code that runs because the parent starts. For npm: a dependency the new version's
  import-time code loads (`require('dep')` at the top of a file) has its import-time code
  checked too, since it runs as soon as the parent is imported. For PyPI only the strong
  signals count there: on the first-release eval, all import-time code caught 92.3% of 1,805
  malicious packages against 88.2%, but raised 41 of 489 popular projects taken as new (8.4%)
  against 7 (typing-extensions' `eval`, urllib3's network setup, rich starting a process). Only calls count there: a function bound or referenced at import time
  (`promisify(cp.execFile)`, `t = window.fetch`) runs when called. That is how event-stream
  3.3.6 ran flatmap-stream (2018): its loader called `require` through another name with
  hex-decoded module and property names, and compiled the decrypted payload with
  `new module.constructor`; the JS analyzer reports names decoded at run time as hidden code
  and module compiling as dynamic code. For crates: a dependency that the
  crate's own startup code (`#[ctor]`) calls has its library code checked as startup code
  (uniswap-utils calling evm-units, 2025).

A crate look-alike whose payload runs on call (rustdecimal, 2022) is caught by its name and age.
A young package (first published less than 90 days before the parent's release) keeps full
severity, up to HIGH; an established one is MEDIUM at most, except for the strong signals above
and npm install hooks (HIGH whatever their age). An established npm or PyPI package's
import-time code is LOW: `Function('return this')`, a bundler's `require(name)` or a client
built at import are everyday there (115 of the 902 npm packages), so it is shown, not raised.
npm's version lists for installs carry no dates, so a package's age comes from its full version
list, fetched only when an age would change a finding.

## 6. Capabilities (facts)

Analyzers emit typed **facts**, each with file, byte span, the snippet and the entry surfaces
that reach it.

| Capability      | Examples (JS)                                                  |
|-----------------|-----------------------------------------------------------------|
| `net.outbound`  | `http(s).request`, `fetch`, `net.connect`, `dns.*`, WebSocket; literal hosts/IPs/URLs extracted |
| `exec.process`  | `child_process.*`, `Bun.spawn`, `Deno.Command`                  |
| `exec.dropped`  | a process started from a file the same function made executable (`fs.chmodSync(p, 0o755)` then `spawn(p)`), or, in Python, from a file saved from the network anywhere in the module (`urlretrieve(u, p)`, `open(p, 'wb').write(resp.content)`, then `Popen([p])`) |
| `pkg.install`   | installs other packages from code (`pip.main`, `pip._internal.main`, setuptools' `fetch_build_eggs`): code that isn't in the package, chosen when it runs |
| `exec.download` | starts a download program (`curl`, `wget`, PowerShell's `iwr`/`irm`, `certutil`, `bitsadmin`) on a URL written into the code (Python: the command followed through variables and lists); how a dropper fetches its payload without an HTTP library |
| `exec.agent`    | an AI coding agent run with its permission checks off: `claude --dangerously-skip-permissions` (or `permissionMode: 'bypassPermissions'`), `codex --dangerously-bypass-approvals-and-sandbox`, `q chat --trust-all-tools`, `copilot --allow-all-tools`, `gemini --yolo`, as a word in any string; s1ngularity (2025) and the Trivy extension (2026) had agents collect credentials from a natural-language prompt |
| `code.dynamic`  | `eval`, `new Function`, `vm.run*`, `require(<non-literal>)`     |
| `code.obfuscated`| long base64/hex blobs, high-entropy strings, packed/minified-only-in-new-version, `\x`-heavy strings; 16 or more invisible characters in a row (Unicode variation selectors, tag characters, zero-width characters: GlassWorm, 2025, hid its loader in what looks like an empty string) |
| `fs.sensitive`  | reads of `~/.npmrc`, `~/.ssh`, `~/.aws`, browser profiles, wallet keystores, `.env` |
| `env.harvest`   | bulk `process.env` reads/serialization, token-name patterns (`NPM_TOKEN`, `GITHUB_TOKEN`) |
| `persist`       | writes to shell rc files, cron, launch agents, registry Run keys, CI workflow files |
| `publish.self`  | npm/pypi/cargo publish commands or registry API calls (worm propagation) |
| `binary.blob`   | new native binary or opaque file in the package                 |

Python and Rust analyzers map their own APIs onto the same capability set (`subprocess`,
`urllib`/`requests`/`socket`, `exec`/`compile`; `std::process::Command`, `std::net`,
`reqwest` in `build.rs`, etc.).

## 7. Architecture

```
 spec / lockfile diff
        |
   [resolve]  --->  list of (pkg, old_ver, new_ver)  or  (pkg, none, new_ver)
        |
   [fetch]    registry clients + content-addressed cache + integrity check
        |
   [unpack]   safe extraction into an in-memory file tree (limits, no traversal, no symlink escape)
        |
   [ecosystem model]   find entry surfaces (T0/T1/T2/meta) per version
        |
   [analyze]  per-language analyzers -> facts  (+ optional YARA-X rule pass)
        |
   [diff]     match files (path, then content hash / similarity for renames),
              diff fact sets (normalized: ignores line moves/reformatting)
        |
   [score]    rules turn new/changed facts into findings with severity
        |
   [report]   terminal | json | markdown | sarif
```

### Workspace layout (start small, split when it hurts)

```
turncoat/
  crates/
    turncoat-core/     model (Artifact, Entry, Fact, Finding, Report), diff, scoring, rules
    turncoat-cli/      the `turncoat` binary
  docs/
  rules/               built-in TOML rules
  eval/                eval harness + manifests (never raw samples)
```

Fetch/unpack/ecosystems/analyzers live as modules inside `turncoat-core` until a boundary
earns its own crate.

### Key dependencies

| Need | Crate | Note |
|------|-------|------|
| JS/TS parsing | `oxc_parser`, `oxc_ast`, `oxc_semantic` | fastest JS parser in Rust; gives scopes for import graph |
| Python parsing | `tree-sitter` + `tree-sitter-python` | ruff's parser isn't published on crates.io |
| Rust parsing | `syn` (full) + `proc-macro2` span locations | exact; macro bodies parsed as expressions, items or statements, else scanned for string literals |
| Pattern rules | `yara-x` | also lets us load malcontent's rules |
| Archives | `tar`, `flate2`, `zip` | wrapped in our own safe-extract layer |
| HTTP | `reqwest` (rustls) | blocking is fine for v1 |
| Lockfiles | `serde_json`, `toml`, own parsers | package-lock v2/v3, uv.lock, poetry.lock, hashed requirements, Cargo.lock v1-v4; pnpm/yarn later |
| Version requirements | `semver` (crates), `pep440_rs` (PyPI) | pick what Cargo or pip would install |
| CLI/output | `clap`, `serde`, `serde-sarif` (or hand-rolled), `owo-colors` | |

### Registry access (all public, no auth)
- npm: `https://registry.npmjs.org/<name>` gives versions, `dist.tarball`, `dist.integrity`
  (sha512, verified), `_npmUser`, `dist.attestations` (provenance).
- PyPI: `https://pypi.org/pypi/<name>/<version>/json` gives sdist and wheel URLs plus sha256.
- crates.io: `https://static.crates.io/crates/<n>/<n>-<v>.crate`; checksum, yanked flag and
  publish time from the sparse index `https://index.crates.io/`; publisher and trusted
  publishing from `https://crates.io/api/v1/crates/<n>/<v>`, earlier publishers from
  `.../crates/<n>/versions` (only when the publisher changed).
- Open VSX: `https://open-vsx.org/api/<namespace>/<name>/<version>` gives the `.vsix` URL, a
  sha256 (verified), the publishing account and whether trusted publishing was used; an
  extension built per platform is compared on its universal build, else `linux-x64`. The VS
  Code Marketplace's terms allow its extensions to be used only with Visual Studio products,
  so turncoat doesn't fetch from it: its extensions are diffed as local `.vsix` files.

## 8. Rules

Two layers:

1. **Analyzers** (Rust code) produce facts. Hard logic lives here.
2. **Rules** (TOML, user-extendable) turn *changes in facts* into findings:

```toml
[[rule]]
id = "npm.install-hook.added"
when = { meta = "install_script", change = "added" }
severity = "high"
message = "New {hook} script: runs automatically on `npm install`"

[[rule]]
id = "net.new-host.autorun"
when = { capability = "net.outbound", change = "added", tier = "T0" }
severity = "critical"
message = "Install-time code now contacts {host}"

[[rule]]
id = "dep.new.typosquat"
when = { meta = "dependency", change = "added", typosquat_of = "*" }
severity = "high"
message = "New dependency {name} looks like {typosquat_of}"
```

YARA-X rules are an optional third input for byte/string patterns (known payload families,
stealer strings).

## 9. CLI

```
turncoat diff npm:keyv@5.3.1 npm:keyv@5.3.2
turncoat diff ./old ./new --ecosystem npm
turncoat diff npm:keyv@5.3.1..5.3.2           # shorthand
turncoat lock --base main                      # diff lockfile vs a git ref, every bumped package
git diff main -- package-lock.json | turncoat lock -
turncoat explain <finding-id>                  # full evidence for one finding
  --format terminal|json|markdown|sarif   --min-severity low|medium|high|critical
  --offline (cache only)   --rules ./my-rules/   --yara ./malcontent-rules/
```

Exit code: 0 clean, 1 findings at or above `--fail-on` (default `high`), 2 error.

Terminal output example (illustrative mock-up, not real incident data):

```
keyv 5.3.1 -> 5.3.2   CRITICAL

  + [T0] new preinstall script            package.json:14
        "preinstall": "node setup_bun.js"
  + [T0] net.outbound -> 64.x.x.x:443      setup_bun.js:88   (reached from: preinstall)
  + [T0] env.harvest  NPM_TOKEN, GITHUB_TOKEN   setup_bun.js:41
  + [T0] publish.self npm publish          setup_bun.js:203
  ~ publisher changed: alice -> (new) bob
  - provenance attestation dropped

  4 new behaviors, 0 removed. 1 file added, 2 changed.
```

## 10. Evaluation (what makes it credible)

**Malicious set (recall).** Datadog's malicious-software-packages-dataset (Apache-2.0,
~29.8k human-triaged samples) separates *compromised versions of real packages* from
*malicious-from-day-one*. Each compromised sample pairs with its previous clean version
(fetched from the registry), which is exactly a diff test case. Covers npm, PyPI, IDE
extensions, AI skills. OpenSSF malicious-packages (OSV reports) adds crates.io and others
(reports only, no samples).

**Benign set (false positives).** Real consecutive version bumps of the top ~1000 npm, ~500
PyPI, ~500 crates.io packages (last 5 bumps each). Report false positives per 1,000 bumps at
each severity.

**Incident replays (showcases).** CHAINDROP/keyv, node-gyp, Mini Shai-Hulud samples where
available. arrayref's malicious versions were deleted from crates.io, so we build an **inert
replica** (same structure, harmless payload) to demonstrate the detection.

**Performance.** Target <1 s for a typical package diff, warm cache.

**Malware handling rules.**
- Never commit samples. The repo holds manifests (names, versions, hashes) + a fetch script.
- Samples stay in encrypted zips; the harness reads them in memory and never writes
  extracted payloads to disk where possible.
- Run the eval inside WSL/a container, not bare Windows (Defender will also quarantine them).
- turncoat itself never executes analyzed code.

## 11. Milestones

| M | Deliverable | Done when |
|---|-------------|-----------|
| M0 | Workspace, core model, local dir diff for npm, JS analyzer (`net`, `exec`, `code.dynamic`), install-hook detection, terminal output | diffing two hand-made fixture packages prints the right findings |
| M1 | npm registry fetch + cache + integrity, import-graph reachability (T0/T1/T2), meta diff (publisher, provenance, deps), JSON/Markdown | `turncoat diff npm:x@a..b` works on real packages |
| M2 | Eval harness: Datadog npm compromised set + benign top-npm bumps | recall/FP numbers published in `eval/RESULTS.md` |
| M3 | Lockfile mode (package-lock) + SARIF + GitHub Action | PR comment on a test repo |
| M4 | PyPI (setup.py, `.pth`, build backends, wheels vs sdist) | eval numbers for PyPI |
| M5 | crates.io (build.rs, proc-macro, new-dep typosquat), Cargo.lock | arrayref replica caught |
| 0.1 | Release: prebuilt binaries + Action + write-up replaying 2026 incidents | released 2026-12-19 |
| 0.2 | v2: VS Code extensions, agent skills and plugins, MCP servers, Electron apps | released 2026-12-30; repository public 2026-12-31 |

## 12. Decisions

1. **Name**: `turncoat`.
2. **License**: Apache-2.0 (patent grant; matches yara-x, malcontent and the Datadog dataset).
3. **Visibility**: private until the eval numbers and a release existed; public since
   2026-12-31, after 0.2.0.
4. **Ecosystem order**: npm first (most attacks, most samples), then PyPI, then crates.io; then
   VS Code extensions, agent skills and plugins, MCP servers and Electron apps.
5. **crates.io**: published since 0.2.0 as `turncoat` (the command) and `turncoat-core` (the
   engine), so `cargo install turncoat` works.
