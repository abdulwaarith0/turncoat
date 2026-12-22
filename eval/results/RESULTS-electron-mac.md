# Electron apps on macOS: false alarms on clean releases

The latest two stable GitHub releases of the 26 apps in `eval/benign-electron.json` that publish a
macOS `.zip` (`eval/benign-electron-mac.json`, made by `python eval/electron_pairs.py
eval/benign-electron-mac.json mac` on 2026-12-21; a universal build is taken first, then x64,
then arm64). Each archive was checked against the SHA-256 GitHub records (20 of 24 pairs record
one). Kept from each `X.app/Contents/`: `Info.plist`, the app's archives in `Resources/`, and
`Electron Framework`, which carries the fuses, and the V8 snapshots in its resources. Each pair was diffed and the new release run
through `inspect --strict`, as for Linux ([RESULTS-electron.md](RESULTS-electron.md)). Per-app
rows: `results-electron-mac.jsonl`.

Reproduce: `python -I eval/harness_electron.py eval/benign-electron-mac.json <turncoat> eval/results/results-electron-mac.jsonl`

## Summary

| | diff (latest update) | inspect (new release alone) |
|---|---|---|
| apps analyzed | 24 | 24 |
| **HIGH+** | **0** | **2** (8.3%) |
| MEDIUM (highest) | 3 | 6 |

The two inspect HIGHs are the ones the Linux builds give, from the same files: beekeeper-studio's
simple-icons naming drop-box hosts, and cherry-studio's obfuscated main process.

Two pairs couldn't be read. For Kong/insomnia the pair maker took `inso-macos-13.5.0.zip`, the
`inso` command-line tool; Insomnia's own zip (`Insomnia.Core-13.5.0.zip`) has no platform in
its name. notable/notable's zip didn't open in Python's `zipfile`; this wasn't looked into.

Time to diff a pair: median 10.7 s, slowest 166 s (anytype). Archives: median 92 MiB, largest
708 MiB (beekeeper-studio).

## Archive hashes, fuses and snapshots

The harness reads each release's `Info.plist` and fuse wire itself, in Python, and computes the
hash of each archive's index:

- **Archive hashes**: 22 of 24 apps record the hash of `app.asar` in `Info.plist` for Electron to
  check, and in all 22 it matches the archive. No `electron.integrity.header` fired. The two
  that don't record one: min ships a `resources/app/` folder, not an archive, and webtorrent's
  doesn't.
- **Fuses**: found in 23 of 24 (not webtorrent). None was turned weaker between two releases.
  bruno's wire grew from 8 fuses to 9, as on Linux.
- **Second archives**: lobe-chat's `core.asar` is read, as on Linux.
- **Electron version and V8 snapshots**: the version was read from all 24. In 17 of the 18 pairs
  that keep their Electron, every snapshot is the same in both releases. The 18th is Hyper, which
  builds its own snapshot: the first run gave HIGH `electron.snapshot.changed` on it, as on Linux
  ([RESULTS-electron.md](RESULTS-electron.md)), and the rerun gives LOW
  `electron.snapshot.rebuilt`.

## A false HIGH, fixed

The first run gave one diff HIGH: Simplenote 2.27.1 to 2.27.2, 40 findings, every one of them
"added". Simplenote 2.27.1 is a universal build: its `app.asar` is a 3.5 KB file from
`@electron/universal` that loads `app-x64.asar` or `app-arm64.asar` by the Mac's processor. 2.27.2
ships only one processor's build. turncoat compared that small loader with the whole app, so the
whole app looked new.

turncoat now reads `app-x64.asar` (or `app-arm64.asar` when it is the only one) as a universal
app's code. It also checks the hashes `Info.plist` records for the loader and for the other
processor's archive, though it doesn't read them. Rerun, the pair gives INFO, as on Linux; the
table below is from the rerun. What the small loader itself does isn't diffed, but a change to
it no longer matches the hash `Info.plist` records for it.

## The MEDIUMs (diff)

- trilium's `git.new` link and upscayl's bundled lint tool, as on Linux.
- electron/fiddle 0.39.0, which the Linux run couldn't unpack: a newly bundled
  `.webpack/sfw/dist/sfw.mjs` makes HTTPS requests and starts processes, both in code that runs
  when called (T2).

## Per app

The Electron, archives, fuses and hash columns are the new release's, as the harness read them
(Electron shows both versions when it changed).

| app | old -> new | Electron | app.asar MiB | SHA-256 checked | archives | fuses | hash in Info.plist | diff | inspect |
|---|---|---|---|---|---|---|---|---|---|
| mattermost/desktop | v6.4.2 -> v6.4.3 | 45.2.1 | 10 | yes | app.asar | `010011001` | matches | none | low |
| logseq/logseq | 2.0.3 -> 2.0.4 | 42.11.16 | 182 | yes | app.asar | `101100011` | matches | none | medium |
| Kong/insomnia | core@13.4.0 -> core@13.5.0 | | | | | | | not read: no resources/app.asar or resources/app/ in the archive | |
| Eugeny/tabby | v1.0.237 -> v1.0.238 | 43.7.0 | 29 | yes | app.asar | `000000011` | matches | none | low |
| Heroic-Games-Launcher/HeroicGamesLauncher | v2.22.3 -> v2.22.4 | 43.1.1 | 29 | yes | app.asar | `101100011` | matches | none | low |
| balena-io/etcher | v2.1.9 -> v2.1.12 | 44.9.1 | 4 | yes | app.asar | `101100011` | matches | none | low |
| webtorrent/webtorrent-desktop | v0.23.0 -> v0.24.0 | 10.0.0-beta.11 -> 10.1.0 | 34 | no | app.asar | not found | none | info | low |
| marktext/marktext | v0.23.0 -> v0.24.0 | 42.1.0 -> 45.0.0 | 171 | yes | app.asar | `101000011` | matches | info | low |
| ferdium/ferdium-app | v7.2.2 -> v7.2.3 | 43.3.0 | 172 | yes | app.asar | `101111011` | matches | none | low |
| Automattic/simplenote-electron | v2.27.1 -> v2.27.2 | 34.1.1 | 188 | yes | app.asar | `10110001` | matches | info | medium |
| upscayl/upscayl | v2.11.5 -> v2.15.0 | 27.3.10 | 174 | no | app.asar | `1011000` | matches | medium | low |
| usebruno/bruno | v4.3.0 -> v4.4.0 | 37.6.1 -> 43.8.4 | 239 | yes | app.asar | `101100011` | matches | info | medium |
| TriliumNext/Notes | v0.94.1 -> v0.95.0 | 36.4.0 | 87 | yes | app.asar | `10110001` | matches | medium | low |
| beekeeper-studio/beekeeper-studio | v6.3.4 -> v6.3.5 | 44.9.1 | 708 | yes | app.asar | `101100011` | matches | none | high |
| vercel/hyper | v3.4.0 -> v3.4.1 | 20.3.6 | 13 | no | app.asar | `1011000` | matches | low | low |
| RocketChat/Rocket.Chat.Electron | 4.19.5 -> 4.20.0 | 43.8.1 -> 43.9.2 | 103 | yes | app.asar | `000011011` | matches | info | low |
| notable/notable | v1.8.3 -> v1.8.4 | | | | | | | not read: File is not a zip file | |
| anyproto/anytype-ts | v0.57.14-beta -> v0.58.0 | 45.5.0 | 32 | yes | app.asar | `101100011` | matches | none | low |
| CherryHQ/cherry-studio | v2.2.8 -> v2.2.9 | 45.2.2 | 346 | yes | app.asar | `101100011` | matches | info | high |
| altair-graphql/altair | v8.5.13 -> v8.5.15 | 38.3.0 | 125 | yes | app.asar | `10110001` | matches | none | low |
| minbrowser/min | v1.35.7 -> v1.35.8 | 43.4.1 -> 45.3.2 | folder | yes | folder | `101100001` | none | none | medium |
| bitwarden/clients | desktop-v2026.11.1 -> desktop-v2026.11.2 | 45.4.1 | 92 | yes | app.asar | `010011011` | matches | none | low |
| session-foundation/session-desktop | v1.19.1 -> v1.19.2 | 40.0.0 | 124 | yes | app.asar | `10110001` | matches | none | low |
| electron/fiddle | v0.38.0 -> v0.39.0 | 40.1.0 -> 40.8.5 | 20 | yes | app.asar | `00000101` | matches | medium | medium |
| lobehub/lobe-chat | v2.3.9 -> v2.3.11 | 44.5.1 | 7 | yes | app.asar, core.asar | `101100011` | matches | info | medium |
| ProtonMail/inbox-desktop | 1.0.5 -> 1.0.6 | 29.0.1 | 0 | no | app.asar | `01001101` | matches | none | low |
