# Evaluation

The suites:

- `benign-npm.txt`: 30 real version bumps of popular packages that must stay quiet. Runs in CI
  (`crates/turncoat-core/tests/regression_npm.rs`).
- **Malware recall** (this folder's `harness.py`): every *compromised* npm package version in
  [DataDog/malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset)
  (`samples/npm/compromised_lib`: hijacked releases of real packages), diffed against the
  previous stable registry release (prereleases only for a prerelease sample or when no stable
  one exists) that the dataset doesn't list as malicious; npm's `0.0.1-security` takedown
  placeholders never count. Results go to
  `eval/results/RESULTS.md`.
- **PyPI recall and false alarms** (`harness_pypi.py`): every PyPI sample in the same dataset's
  `samples/pypi/compromised_lib` whose project still has a clean earlier release on PyPI,
  diffed against that release, using the same kind of file (wheel or sdist) as the sample; and
  the latest release of each of the 500 most-downloaded PyPI projects
  ([hugovk/top-pypi-packages](https://github.com/hugovk/top-pypi-packages)) against the release
  before it. Results go to `eval/results/RESULTS-pypi.md`.
- **crates.io false alarms** (`harness_crates.py`, no malware involved, so it runs outside
  Docker): the latest two releases of the 300 most downloaded crates
  (`benign-crates-300.txt`), with new dependencies inspected. Results go to
  `eval/results/RESULTS-crates.md`. `benign-crates.txt` (25 of them) runs in CI
  (`crates/turncoat-core/tests/regression_crates.rs`).
  `python -I eval/harness_crates.py eval/benign-crates-300.txt target/release/turncoat eval/results/results-crates.jsonl`
- **VS Code false alarms** (`harness_crates.py` with the `openvsx` prefix; no malware
  involved, so it runs outside Docker): the latest two versions of the 300 most downloaded
  extensions on Open VSX (`benign-vscode-300.txt`, made by `vscode_pairs.py`). Results go to
  `eval/results/RESULTS-vscode.md`. Extensions with a native binary run to 200 MB per version,
  so a cold run downloads about 7.5 GB.
  `python -I eval/harness_crates.py eval/benign-vscode-300.txt target/release/turncoat eval/results/results-vscode.jsonl openvsx`
- **Agent skills and plugins, false alarms** (`harness_skills.py`, no malware involved, so it
  runs outside Docker): every plugin and skill in 11 popular skill repositories
  (`skill-repos.txt`: Anthropic's, OpenAI's, Hugging Face's, Microsoft's, Trail of Bits',
  GitHub's awesome-copilot and others). Each unit's latest commit is diffed against the commit
  before it, and run through `turncoat inspect --strict` as if newly added. Results go to
  `eval/results/RESULTS-skills.md`.
  `python -I eval/harness_skills.py eval/skill-repos.txt target/release/turncoat eval/results/results-skills.jsonl`
- **Agent skills, recall** (`harness_skills_intent.py`, in Docker): the 204 skills in the
  dataset's `samples/ai-skills/malicious_intent`, published to do harm (ClawHub campaigns,
  stealers, proof-of-concept attack skills). With no clean version to diff against, each is
  run through `turncoat inspect --strict --offline`. Results go to
  `eval/results/RESULTS-skills-intent.md`.
- **MCP servers, false alarms** (no malware involved, so they run outside Docker): the latest
  update of 150 npm packages (an npm search on the `mcp` keywords, by weekly downloads, that
  depend on an MCP SDK) and 71 PyPI projects (top PyPI projects named `mcp` that require one),
  listed in `benign-mcp-npm.txt` and `benign-mcp-pypi.txt` (made by `mcp_pairs.py`). Each pair
  is diffed as the CLI does, with `harness_crates.py` and the `npm` or `pypi` prefix. Then
  `harness_mcp_tools.py` counts the tools turncoat finds: it diffs each new version against a
  stub holding one placeholder tool, so every tool shows up as new, and lists any description
  read as poisoned. Results go to `eval/results/RESULTS-mcp.md`.
  `python -I eval/harness_crates.py eval/benign-mcp-npm.txt target/release/turncoat eval/results/results-mcp-npm.jsonl npm`
  `python -I eval/harness_mcp_tools.py eval/benign-mcp-npm.txt npm target/release/turncoat eval/results/results-mcp-tools-npm.jsonl`
- **MCP servers, recall** (`harness_skills_intent.py mcp-*`, in Docker): the npm and PyPI
  packages in the dataset's `malicious_intent` folders whose names mention MCP (postmark-mcp
  among them), each run through `turncoat inspect --strict --offline`. Results go to
  `eval/results/RESULTS-mcp-intent.md`.
- **Electron apps, false alarms** (`harness_electron.py`, no malware involved): the latest two
  stable GitHub releases of 40 open-source Electron apps that publish a Linux x64 build, listed
  in `benign-electron.json` (made by `electron_pairs.py`). Each release archive is streamed,
  checked against the SHA-256 GitHub records when it records one, and only the app's archives
  (`resources/*.asar`, `.unpacked/` folders or `resources/app/`), what records its fuses and
  archive hashes, and Electron's V8 snapshots are kept; the pair is diffed and the new release run through `turncoat inspect
  --strict`. The harness also reads the fuse wire, recorded hash, Electron version and snapshot
  hashes itself, in Python, and stores them with each row. Results go to `eval/results/RESULTS-electron.md`.
  `python -I eval/harness_electron.py eval/benign-electron.json target/release/turncoat eval/results/results-electron.jsonl`
  The macOS builds of the same apps (`.zip` releases; `python eval/electron_pairs.py
  eval/benign-electron-mac.json mac` lists them) go to `eval/results/RESULTS-electron-mac.md`:
  `python -I eval/harness_electron.py eval/benign-electron-mac.json target/release/turncoat eval/results/results-electron-mac.jsonl`
  The Windows builds (an x64 `.zip` or Squirrel `-full.nupkg`; `python eval/electron_pairs.py
  eval/benign-electron-win.json win`) go to `eval/results/RESULTS-electron-win.md`:
  `python -I eval/harness_electron.py eval/benign-electron-win.json target/release/turncoat eval/results/results-electron-win.jsonl`
  The Windows installers (an x64 `.exe`: electron-builder's NSIS installer or portable program,
  or Squirrel's `Setup.exe`; `python eval/electron_pairs.py eval/benign-electron-exe.json exe`)
  go to `eval/results/RESULTS-electron-exe.md`; each installer is kept whole and given to
  turncoat as is, and when the new release also has a Windows `.zip` the two builds are diffed
  both ways:
  `python -I eval/harness_electron.py eval/benign-electron-exe.json target/release/turncoat eval/results/results-electron-exe.jsonl`
  `electron_pairs.py` uses `GITHUB_TOKEN` from the environment when it is set; without one,
  GitHub's API allows 60 requests an hour.
- **Arriving packages** (`harness_arrivals.py`, no malware involved, so it runs outside Docker):
  the clean updates the npm and PyPI evals chose (`results/benign.jsonl`,
  `results/benign-pypi.jsonl`), or a pairs list (`name@old..new` per line, such as
  `benign-crates-300.txt` and the 50 command-line crates in `benign-crates-bins.txt`), each
  diffed with its new dependencies inspected, and each new version run through
  `turncoat inspect`, as a project vetting it would. It measures what new dependencies'
  import-time and call-time code adds.
  `python -I eval/harness_arrivals.py target/release/turncoat arrivals-npm.jsonl npm eval/results/benign.jsonl`
  In Docker, on the Linux build: `eval/run.sh arrivals [label]` (network on, clean packages
  only) writes `results/arrivals-npm[-label].jsonl`; `ECO=crates` runs both crates lists
  instead (`arrivals-crates[-label].jsonl`); `IMAGE=<tag>` picks another image, such as one
  built from an earlier commit to compare against.

## Safety rules

The samples are real malware. turncoat never executes the code it reads, and the harness is
built so that a mistake still can't hurt the host:

- Samples are only ever stored in the Docker volume `turncoat-eval`, inside Docker's Linux VM,
  encrypted as the dataset ships them (password-protected zips). They never touch the host
  filesystem and are never committed.
- Every container runs as a non-root user, with a read-only root filesystem, all capabilities
  dropped and `no-new-privileges`.
- Phases that **open** a sample (`probe`, `newdeps`, `analyze`, `pypi-analyze`) also run with `--network none`
  and the data volume mounted read-only. Each sample is decrypted into a `noexec` tmpfs,
  diffed, and deleted before the next one.
- Archive extraction keeps regular files only: entries that escape the target folder, and
  symlinks or hardlinks, are dropped (7-Zip with `-snl-`, a hand-written tar filter).
- The phases with network access (`fetch`, `fetch-deps`, `benign`, and the `pypi-` versions of
  `fetch` and `benign`) download the encrypted
  samples, clean registry versions and the samples' new dependencies, but open no sample. `fetch-deps` reads
  only names and version ranges that `newdeps` wrote out.
- In `analyze`, turncoat's registry is a mirror on the container's loopback, inside the same
  offline container: the version lists saved by `fetch-deps`, plus, for dependencies npm has
  since removed as malware, the dataset's own copies (decrypted into memory, never written to
  the volume) in place of npm's `0.0.1-security` placeholders. That recreates the registry as
  it was while each attack was live, without network access.

## Running

Requires Docker. From the repo root (Linux, macOS, or Git Bash on Windows):

```
eval/run.sh build       # build the image (turncoat release binary + harness)
eval/run.sh fetch       # network: sparse-clone the dataset, choose baselines, warm the cache
eval/run.sh probe       # offline: list entries of a few sample zips (no extraction)
eval/run.sh newdeps     # offline: dependencies each sample adds -> eval/results/newdeps.json
eval/run.sh fetch-deps  # network: cache them; add the dataset's copies of removed malware
eval/run.sh analyze     # offline: decrypt + diff each sample    -> eval/results/results.jsonl
eval/run.sh benign      # network: ~900 clean updates, false alarms -> eval/results/benign.jsonl
eval/run.sh arrivals    # network: those updates diffed + inspected -> eval/results/arrivals-npm.jsonl
eval/run.sh report      # summarize                               -> eval/results/RESULTS.md

eval/run.sh pypi-fetch    # network: PyPI samples, their clean baselines (wheel and sdist)
eval/run.sh pypi-analyze  # offline: decrypt + diff each sample    -> eval/results/results-pypi.jsonl
eval/run.sh pypi-benign   # network: top-500 latest releases, false alarms -> eval/results/benign-pypi.jsonl
eval/run.sh pypi-report   # summarize                               -> eval/results/RESULTS-pypi.md

eval/run.sh skills-fetch    # network: the dataset's malicious skills (opens none)
eval/run.sh skills-analyze  # offline: decrypt + inspect each skill -> eval/results/results-skills-intent.jsonl
eval/run.sh skills-report   # summarize                             -> eval/results/RESULTS-skills-intent.md

eval/run.sh mcp-fetch       # network: the dataset's MCP-named packages (opens none)
eval/run.sh mcp-analyze     # offline: decrypt + inspect each package -> eval/results/results-mcp-intent.jsonl
eval/run.sh mcp-report      # summarize                               -> eval/results/RESULTS-mcp-intent.md
```

To remove every sample afterwards: `docker volume rm turncoat-eval`.

## How to read the numbers

- **Detected** means at least one finding at or above HIGH, the default `--fail-on`.
- **False alarms** (`benign`): each clean baseline diffed against the clean version before it.
  Every HIGH counts as an alarm, even the ones a reviewer would want to see.
- Discovery date is a rough proxy for campaign: one worm can publish hundreds of versions, so
  per-wave rates are reported next to the overall rate.
- A sample is skipped when no clean earlier version exists on the registry (e.g. the package
  was created by the attacker, or every version was hijacked). Skips are counted, not hidden.
- New dependencies are inspected one level deep (their install hooks and the code those reach).
  A takedown by npm is a finding of its own (`npm.dependency.taken-down`), but the mirror hides
  takedowns, so it never counts toward these numbers: detection comes from the code.
