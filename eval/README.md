# Evaluation

Two suites:

- `benign-npm.txt`: 30 real version bumps of popular packages that must stay quiet. Runs in CI
  (`crates/turncoat-core/tests/regression_npm.rs`).
- **Malware recall** (this folder's `harness.py`): every *compromised* npm package version in
  [DataDog/malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset)
  (`samples/npm/compromised_lib`: hijacked releases of real packages), diffed against the
  highest earlier registry version that the dataset doesn't list as malicious. Results go to
  `eval/results/RESULTS.md`.

## Safety rules

The samples are real malware. turncoat never executes the code it reads, and the harness is
built so that a mistake still can't hurt the host:

- Samples are only ever stored in the Docker volume `turncoat-eval`, inside Docker's Linux VM,
  encrypted as the dataset ships them (password-protected zips). They never touch the host
  filesystem and are never committed.
- Every container runs as a non-root user, with a read-only root filesystem, all capabilities
  dropped and `no-new-privileges`.
- Phases that **open** a sample (`probe`, `analyze`) also run with `--network none` and the
  data volume mounted read-only. Each sample is decrypted into a `noexec` tmpfs, diffed, and
  deleted before the next one.
- Archive extraction keeps regular files only: entries that escape the target folder, and
  symlinks or hardlinks, are dropped (7-Zip with `-snl-`, a hand-written tar filter).
- The only phase with network access (`fetch`) downloads the encrypted samples and the clean
  baselines but opens no sample.

## Running

Requires Docker. From the repo root (Linux, macOS, or Git Bash on Windows):

```
eval/run.sh build     # build the image (turncoat release binary + harness)
eval/run.sh fetch     # network: sparse-clone the dataset, choose baselines, warm the cache
eval/run.sh probe     # offline: list entries of a few sample zips (no extraction)
eval/run.sh analyze   # offline: decrypt + diff each sample  -> eval/results/results.jsonl
eval/run.sh report    # summarize                             -> eval/results/RESULTS.md
```

To remove every sample afterwards: `docker volume rm turncoat-eval`.

## How to read the numbers

- **Detected** means at least one finding at or above HIGH, the default `--fail-on`.
- Discovery date is a rough proxy for campaign: one worm can publish hundreds of versions, so
  per-wave rates are reported next to the overall rate.
- A sample is skipped when no clean earlier version exists on the registry (e.g. the package
  was created by the attacker, or every version was hijacked). Skips are counted, not hidden.
- Known limit: a payload hidden only in a *new dependency* is reported as "new dependency"
  (MEDIUM), not analyzed, until lockfile mode (M3).
