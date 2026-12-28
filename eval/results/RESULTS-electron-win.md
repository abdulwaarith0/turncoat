# Electron apps on Windows: false alarms on clean releases

The latest two stable GitHub releases of the 18 apps in `eval/benign-electron.json` that publish
a Windows x64 build the harness can open: a `.zip`, or a Squirrel `-full.nupkg` (a zip with the
app under `lib/net45/`) for insomnia, fiddle and Mailspring (`eval/benign-electron-win.json`,
made by `python eval/electron_pairs.py eval/benign-electron-win.json win` on 2026-12-21). Each
archive was checked against the SHA-256 GitHub records (12 of 17 pairs record one). Kept from
each: the app's archives, the programs beside `resources/` (by their first bytes), which carry
the fuses and the hash an Electron Forge or Packager build records, and the V8 snapshots. Each
pair was diffed and the new release run through `inspect --strict`, as for Linux
([RESULTS-electron.md](RESULTS-electron.md)) and macOS
([RESULTS-electron-mac.md](RESULTS-electron-mac.md)). Per-app rows: `results-electron-win.jsonl`.

Reproduce: `python -I eval/harness_electron.py eval/benign-electron-win.json <turncoat> eval/results/results-electron-win.jsonl`

## Summary

| | diff (latest update) | inspect (new release alone) |
|---|---|---|
| apps analyzed | 17 | 17 |
| **HIGH+** | **0** | **0** |
| MEDIUM (highest) | 4 | 6 |

The two apps whose `inspect` is HIGH on Linux and macOS (beekeeper-studio, cherry-studio) ship
only `.exe` builds for Windows (an installer and a portable program), so they aren't in this set.

One pair couldn't be read: hydralauncher/hydra 5.0 isn't an Electron build, as on Linux.

Time to diff a pair: median 9.0 s, slowest 73 s (Mailspring). Archives: median 29 MiB, largest
582 MiB (insomnia); min ships a `resources/app/` folder instead.

## Archive hashes, fuses and snapshots

The harness reads each release's programs itself, in Python:

- **Archive hashes**: 11 of 17 apps record the hash of `app.asar` in their `.exe` (the
  `INTEGRITY` resource) for Electron to check, and in all 11 it matches the archive. No
  `electron.integrity.header` fired. The six that don't: webtorrent (Electron 10) and notable
  (Electron 7) predate the check, min ships a folder, and upscayl, keeweb and Proton Mail are
  built without it.
- **Fuses**: found in 15 of 17 (not webtorrent or notable; keeweb's Electron 12 has one fuse).
  None was turned weaker between two releases. bruno's wire grew from 8 fuses to 9, as on Linux.
- **Electron version and V8 snapshots**: the version was read from all 17 programs. In the 9
  pairs that keep their Electron, every snapshot is byte for byte the same in both releases, so
  `electron.snapshot.changed` stayed quiet; the other 8 upgrade Electron.
- **Second archives**: Motrix ships Electron's `default_app.asar` beside its own `app.asar`. The
  app's code doesn't name it, so it isn't read.

## The MEDIUMs (diff)

- trilium's `git.new` link and upscayl's bundled lint tool, as on Linux.
- electron/fiddle 0.39.0: the newly bundled `.webpack/sfw/dist/sfw.mjs` makes HTTPS requests and
  starts processes, in code that runs when called (T2), as on macOS.
- insomnia 13.5.0: "Code that runs when the app starts now makes network requests
  (dns/promises.lookup)" in `entry.main.min.js`. The new `src/main/safe-fetch.ts` builds an
  HTTP client as the app starts and gives it a lookup function, which turncoat counts as able
  to run then. Until IPC handlers registered through a helper counted as later (2026-12-28,
  `docs/MILESTONES.md`), 13.4.0's lookup in a lint helper only its handlers reach seemed to run
  at start too, so this one wasn't new; the rows here, as on Linux, are from the rerun after that change.

## What this doesn't cover

- Apps that publish only `.exe` builds (an NSIS installer, a portable program) or another
  7-Zip-packed build aren't read; the harness can't unpack those, and they are most of the Windows builds on GitHub. arm64
  and 32-bit builds were left out, except one: electron/fiddle 0.39.0's `-full.nupkg` is its
  ia32 build, 0.38.0's its x64 one (found on 2026-12-28,
  [RESULTS-electron-exe.md](RESULTS-electron-exe.md)). Squirrel names every processor's package
  the same, and a release keeps the last one uploaded. The pair's Electron changed too, so the
  snapshot rule had nothing to compare; its findings are in the app's JavaScript.
- That the hash rule fires on a Windows program is shown by a fixture and by one altered real
  release: electron/fiddle 0.39.0 with one character of the hash in `electron-fiddle.exe`
  changed gives HIGH `electron.integrity.header` "in electron-fiddle.exe" (`docs/MILESTONES.md`).

## Per app

The Electron, archives, fuses and hash columns are the new release's, as the harness read them
(Electron shows both versions when it changed).

| app | old -> new | Electron | app.asar MiB | SHA-256 checked | archives | fuses | hash in the .exe | diff | inspect |
|---|---|---|---|---|---|---|---|---|---|
| mattermost/desktop | v6.4.2 -> v6.4.3 | 45.2.1 | 10 | yes | app.asar | `010001001` | matches | none | low |
| logseq/logseq | 2.0.3 -> 2.0.4 | 42.11.16 | 182 | yes | app.asar | `101100011` | matches | none | medium |
| Kong/insomnia | core@13.4.0 -> core@13.5.0 | 43.2.0 | 582 | yes | app.asar | `101100011` | matches | medium | medium |
| Eugeny/tabby | v1.0.237 -> v1.0.238 | 43.7.0 | 29 | yes | app.asar | `000000011` | matches | none | low |
| balena-io/etcher | v2.1.9 -> v2.1.12 | 44.9.1 | 4 | yes | app.asar | `101100011` | matches | none | low |
| webtorrent/webtorrent-desktop | v0.23.0 -> v0.24.0 | 10.0.0-beta.11 -> 10.1.0 | 34 | no | app.asar | not found | none | info | low |
| marktext/marktext | v0.23.0 -> v0.24.0 | 42.1.0 -> 45.0.0 | 172 | yes | app.asar | `101000011` | matches | info | low |
| upscayl/upscayl | v2.11.5 -> v2.15.0 | 27.3.10 -> 27.3.11 | 159 | no | app.asar | `1011000` | none | medium | low |
| usebruno/bruno | v4.3.0 -> v4.4.0 | 37.6.1 -> 43.8.4 | 235 | yes | app.asar | `101100011` | matches | info | medium |
| TriliumNext/Notes | v0.94.1 -> v0.95.0 | 36.4.0 | 128 | yes | app.asar | `10110001` | matches | medium | low |
| hydralauncher/hydra | v5.0.2 -> v5.0.3 | | | | | | | not read: no resources/app.asar or resources/app/ in the archive | |
| notable/notable | v1.8.3 -> v1.8.4 | 7.1.9 | 6 | no | app.asar | not found | none | none | low |
| agalwood/Motrix | v2.6.1 -> v2.7.1 | 45.7.0 -> 45.8.1 | 16 | yes | app.asar, default_app.asar | `000001011` | matches | info | low |
| minbrowser/min | v1.35.7 -> v1.35.8 | 43.4.1 -> 45.3.2 | folder | yes | folder | `101100001` | none | none | medium |
| electron/fiddle (x64 -> ia32) | v0.38.0 -> v0.39.0 | 40.1.0 -> 40.8.5 | 20 | yes | app.asar | `00000101` | matches | medium | medium |
| Foundry376/Mailspring | 1.26.2 -> 2.0.2 | 44.9.1 -> 45.6.1 | 116 | yes | app.asar | `101100011` | matches | info | medium |
| keeweb/keeweb | v1.18.6 -> v1.18.7 | 12.0.7 | 1 | no | app.asar | `0` | none | none | low |
| ProtonMail/inbox-desktop | 1.0.5 -> 1.0.6 | 29.0.1 | 0 | no | app.asar | `01001101` | none | none | low |
