# Milestones and verification log

Each milestone lists what "done" means and the evidence that showed it. Every push runs CI:
`cargo fmt --check`, `clippy -D warnings` and all tests on Linux and Windows, plus the
real-registry regression suite (see below).

## Standing checks

| Check | Where | Guards against |
|-------|-------|----------------|
| Unit + fixture tests (inert hand-made packages) | `cargo test` | logic regressions |
| CLI tests (exit codes, output formats, bad input) | `crates/turncoat-cli/tests` | broken UX |
| **Quiet**: 30 real popular-package bumps stay below their allowed severity | `eval/benign-npm.txt`, `regression_npm.rs` | noise creeping in |
| **Visible**: esbuild's install-time network/exec and axios's runtime-chosen transport are still seen | `regression_npm.rs` | the analyzer going blind |
| Live fetch: download, sha512 verify, unpack, then offline from cache | `fetch.rs` (ignored test) | registry/cache breakage |

The regression suite was itself checked: removing the one documented exception
(TypeScript 7) makes it fail with the exact package, file, line and rule.

## M0: local diff engine (done 2026-12-16)

- Workspace, core model, JS analyzer (network, process, dynamic code), npm install hooks and
  implicit `binding.gyp` build, terminal + JSON output.
- Evidence: 6 inert fixtures produce exactly the expected findings; 5 real package bumps
  (axios, esbuild, chalk, express, lodash) produce no findings; lodash (1,054 files) in 0.72 s.
- Gap found and carried to M1: axios chooses `http`/`https` through a variable, which M0
  missed.

## M1: real packages from the registry (done 2026-12-16)

| Step | Done when | Evidence |
|------|-----------|----------|
| Alias tracking | axios's `transport = isHttps ? https : http` is seen | regression test `axios_runtime_transport_is_visible` |
| Evidence at use sites | findings point at the call, not the `require` line | fixture test (`setup.js:5`, not `:3`) |
| `curl ... \| sh` in hooks | flagged as process execution | unit tests incl. `\|\|` not being a pipe |
| Import-graph reachability | install tier flows through `require` chains; chain shown | `deep-install-chain` fixture: byte-identical file flagged because a new hook now reaches it |
| Registry fetch | sha512-verified download, in-memory unpack, cache, `--offline` | unit tests incl. path traversal and symlink entries proven present then skipped; live test |
| Package details diff | new deps (incl. optional/peer), publisher change, provenance dropped | unit tests; exit-code rule fixed (it used to skip "removed" findings, which would have hidden a dropped provenance) |
| Markdown output | PR-comment-ready table + evidence | CLI test |

Real-world noise check: latest stable bump of 30 popular packages, including native and
install-script packages (sharp, puppeteer, bcrypt, sqlite3, esbuild, @swc/core, node-gyp).
First run: 3 HIGH findings. Each was judged:

| Package | Finding | Verdict | Action |
|---------|---------|---------|--------|
| typescript 6.0.3 -> 7.0.2 | import-time code now spawns a process | true positive (TS 7 native rewrite) | kept; documented exception |
| uuid 14.0.2 -> 14.0.3 | `prepare` script changed | false positive: `prepare` never runs for registry installs | `prepare` is now git-only (T2, LOW) |
| bcrypt 5.1.1 -> 6.0.0 | `install` changed to `node-gyp-build` | real but routine | exact standard build-helper commands are MEDIUM; anything else stays HIGH |

After fixes: 29/30 below HIGH, the 30th is the documented true positive. Warm-cache diffs take
30-470 ms.

Known limits carried forward:

- New dependencies are reported, but their own code is not analyzed yet (lockfile mode, M3,
  will diff every changed package).
- Name-based binding tracking ignores shadowing; object-property aliases
  (`const t = { a: https }`) are not followed.
- No typosquat check on new dependency names yet.

## Next

- **M2**: evaluation harness on Datadog's malicious-software-packages dataset (compromised
  versions vs their previous clean version) for recall numbers, run in WSL/container only.
- **M3**: lockfile mode, SARIF, GitHub Action.
