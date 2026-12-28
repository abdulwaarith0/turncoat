# Electron apps: false alarms on clean releases

The latest two stable GitHub releases of 40 open-source Electron apps that publish a Linux x64
build (`eval/benign-electron.json`, made by `eval/electron_pairs.py` on 2026-12-21). Each release
archive was streamed from GitHub and checked against the SHA-256 GitHub records (30 of 37 pairs
record one). Kept from each: the app's archives (`resources/*.asar`, their `.unpacked/` folders,
or `resources/app/`), the program beside `resources/`, which carries the fuses, and Electron's V8
snapshots. Each pair was diffed (`turncoat diff old new`), and the new release run through `turncoat inspect --strict` as
if newly installed. Per-app rows: `results-electron.jsonl`. The macOS and Windows builds of the
same apps: [RESULTS-electron-mac.md](RESULTS-electron-mac.md),
[RESULTS-electron-win.md](RESULTS-electron-win.md).

Reproduce: `python -I eval/harness_electron.py eval/benign-electron.json <turncoat> eval/results/results-electron.jsonl`

## Summary

| | diff (latest update) | inspect (new release alone) |
|---|---|---|
| apps analyzed | 37 | 37 |
| **HIGH+** | **0** | **2** (5.4%) |
| MEDIUM (highest) | 4 | 7 |

Three pairs couldn't be read: hydralauncher/hydra 5.0 isn't an Electron build (no `app.asar`),
and electron/fiddle and Foundry376/Mailspring ship `.deb` files compressed with zstd, which the
harness's Python can't unpack.

Time to diff a pair: median 7.1 s, slowest 174 s (anytype). Archives: median 50 MiB, largest
708 MiB (beekeeper-studio); two apps ship an unpacked `resources/app/` folder instead.

## Fuses, second archives and snapshots

The harness reads each release's fuse wire and archives itself, in Python, to check what
turncoat had to work with:

- **Fuses**: found in 35 of 37 programs (webtorrent and notable carry no fuse wire). No fuse was
  turned weaker between two releases, and no `electron.fuse.weakened` fired. bruno's wire grew
  from 8 fuses to 9 with its Electron upgrade, which adds a fuse and changes none.
- **Archive hashes**: Linux builds record none; Electron checks them only on macOS and Windows.
- **Second archives**: obsidian's `app.asar` is a 73 KB loader that loads `obsidian.asar`, and
  lobe-chat's loads `core.asar`. turncoat now reads both. obsidian's diff takes 3.2 s and finds
  nothing above INFO. lobe-chat's inspect went from LOW to MEDIUM: code in `core.asar` sends data to six
  hosts (codesandbox.io, api.github.com, AI providers), the same kind of MEDIUM as the other
  apps'.
- **Electron version and V8 snapshots**: the version was read from all 37 programs. In 24 of the
  25 pairs that keep their Electron, every snapshot is byte for byte the same in both releases,
  and apps on the same Electron ship the same snapshots (seven versions shared by two or three
  apps each). The 25th is Hyper, below; the other 12 pairs upgrade Electron.

## A false HIGH, fixed

The first run with the snapshot rule gave one diff HIGH: Hyper 3.4.0 to 3.4.1, both on Electron
20.3.6, with both snapshots changed. Hyper builds its snapshot from its own libraries
(`electron-mksnapshot` and `electron-link`, `bin/mk-snapshot.js` in its repository), so the
snapshot changes with every release. Its snapshots are 8.9 MB to stock Electron 20.3.6's 0.7 MB,
and hold the names `electron-link`'s loader leaves (`snapshotAuxiliaryData`, `snapshotResult`),
which no stock snapshot does. When the old snapshot is one the app built, a change is now
`electron.snapshot.rebuilt` (LOW); Electron's own snapshot replaced, even by one built that way,
stays HIGH. Rerun, Hyper gives LOW on Linux and macOS; the table below is from the rerun.

## The HIGHs (inspect)

- **beekeeper-studio 6.3.5**: `node_modules/simple-icons/index.js` and `index.mjs` name
  `pastebin.com` and `www.file.io`, services turncoat treats as drop boxes. simple-icons is an
  icon set whose data lists each brand's site. The rule is left as is: an exception for files
  naming many hosts would also cover the large bundles where 2025's wallet patches hid their
  payloads.
- **cherry-studio 2.2.9**: `out/main/main.js`, the main process, carries obfuscator output
  (1,797 distinct `_0x` names). That is what the finding says: code that runs at start hides
  what it does.

Neither shows in `diff`: both apps already had the same code in the release before.

## The MEDIUMs

- diff: new hosts referenced at start (freelens' theme credits, trilium's `git.new` link), and
  `Module._compile` in a lint tool bundled by upscayl.
- diff: insomnia 13.5.0: "Code that runs when the app starts now makes network requests
  (dns/promises.lookup)" in `entry.main.min.js`. The new `src/main/safe-fetch.ts` builds an
  HTTP client as the app starts and gives it a lookup function, which turncoat counts as able
  to run then. Until IPC handlers registered through a helper counted as later (2026-12-28,
  `docs/MILESTONES.md`), 13.4.0's lookup in a lint helper only its handlers reach seemed to run
  at start too, so this one wasn't new; the rows here are from the rerun after that change.
- inspect: data sent to hosts the app names in code that runs later (AI providers in bruno,
  insomnia and lobe-chat, sync services, analytics).

## What this doesn't cover

- Linux builds only here; the macOS and Windows builds are in
  [RESULTS-electron-mac.md](RESULTS-electron-mac.md) and
  [RESULTS-electron-win.md](RESULTS-electron-win.md).
- On these clean releases the fuse, archive-hash and snapshot rules stay quiet. That they fire is shown by
  the fixtures and by two altered real releases (`docs/MILESTONES.md`).

## Per app

The Electron, archives and fuses columns are the new release's, as the harness read them
(Electron shows both versions when it changed). A fuse wire is
one character per fuse, in Electron's order: `1` on, `0` off, `r` removed.

| app | old -> new | Electron | app.asar MiB | SHA-256 checked | archives | fuses | diff | inspect |
|---|---|---|---|---|---|---|---|---|
| mattermost/desktop | v6.4.2 -> v6.4.3 | 45.2.1 | 10 | yes | app.asar | `010001001` | none | low |
| logseq/logseq | 2.0.3 -> 2.0.4 | 42.11.16 | 182 | yes | app.asar | `101100011` | none | medium |
| obsidianmd/obsidian-releases | v1.15.0 -> v1.15.1 | 43.8.4 -> 43.8.9 | 0 | yes | app.asar, obsidian.asar | `010000011` | info | low |
| Kong/insomnia | core@13.4.0 -> core@13.5.0 | 43.2.0 | 587 | yes | app.asar | `101100011` | medium | medium |
| Eugeny/tabby | v1.0.237 -> v1.0.238 | 43.7.0 | 29 | yes | app.asar | `000000011` | none | low |
| podman-desktop/podman-desktop | v1.30.7 -> v1.31.0 | 44.4.2 -> 45.3.2 | 174 | yes | app.asar | `000000011` | info | low |
| Heroic-Games-Launcher/HeroicGamesLauncher | v2.22.3 -> v2.22.4 | 43.1.1 | 29 | yes | app.asar | `101100011` | none | low |
| balena-io/etcher | v2.1.9 -> v2.1.12 | 44.9.1 | 4 | yes | app.asar | `101100011` | none | low |
| webtorrent/webtorrent-desktop | v0.23.0 -> v0.24.0 | 10.0.0-beta.11 -> 10.1.0 | 34 | no | app.asar | not found | info | low |
| marktext/marktext | v0.23.0 -> v0.24.0 | 42.1.0 -> 45.0.0 | 171 | yes | app.asar | `101000011` | info | low |
| ferdium/ferdium-app | v7.2.2 -> v7.2.3 | 43.3.0 | 172 | yes | app.asar | `101111011` | none | low |
| Automattic/simplenote-electron | v2.27.1 -> v2.27.2 | 34.1.1 | 188 | yes | app.asar | `10110001` | info | medium |
| johannesjo/super-productivity | v20.3.2 -> v20.4.0 | 44.10.0 | 55 | yes | app.asar | `101100011` | low | none |
| upscayl/upscayl | v2.11.5 -> v2.15.0 | 27.3.10 | 174 | no | app.asar | `1011000` | medium | low |
| mockoon/mockoon | v9.10.0 -> v9.11.0 | 45.1.0 -> 45.5.0 | 50 | yes | app.asar | `101100011` | info | low |
| usebruno/bruno | v4.3.0 -> v4.4.0 | 37.6.1 -> 43.8.4 | 234 | yes | app.asar | `101100011` | info | medium |
| TriliumNext/Notes | v0.94.1 -> v0.95.0 | 36.4.0 | 90 | yes | app.asar | `10110001` | medium | low |
| beekeeper-studio/beekeeper-studio | v6.3.4 -> v6.3.5 | 44.9.1 | 708 | yes | app.asar | `101100011` | none | high |
| hydralauncher/hydra | v5.0.2 -> v5.0.3 | | | | | | not read: no resources/app.asar or resources/app/ in the archive | |
| Zettlr/Zettlr | v4.11.0 -> v4.11.1 | 44.10.2 -> 44.12.0 | 72 | yes | app.asar | `010000011` | info | low |
| vercel/hyper | v3.4.0 -> v3.4.1 | 20.3.6 | 13 | no | app.asar | `1011000` | low | low |
| shiftkey/desktop | release-3.4.13-linux1 -> release-3.4.9-linux1 | 32.3.0 | folder | no | folder | `10110001` | info | medium |
| RocketChat/Rocket.Chat.Electron | 4.19.5 -> 4.20.0 | 43.8.1 -> 43.9.2 | 103 | yes | app.asar | `000011011` | info | low |
| jitsi/jitsi-meet-electron | v2026.12.0 -> v2026.12.1 | 45.5.0 | 2 | yes | app.asar | `101100011` | none | low |
| notable/notable | v1.8.3 -> v1.8.4 | 7.1.9 | 6 | no | app.asar | not found | none | low |
| anyproto/anytype-ts | v0.57.14-beta -> v0.58.0 | 45.5.0 | 31 | yes | app.asar | `101100011` | none | low |
| CherryHQ/cherry-studio | v2.2.8 -> v2.2.9 | 45.2.2 | 376 | yes | app.asar | `101100011` | info | high |
| freelensapp/freelens | v2.0.0 -> v2.1.0 | 44.10.0 -> 44.11.5 | 134 | yes | app.asar | `101100011` | medium | low |
| altair-graphql/altair | v8.5.13 -> v8.5.15 | 38.3.0 | 184 | yes | app.asar | `10110001` | none | low |
| minbrowser/min | v1.35.7 -> v1.35.8 | 43.4.1 -> 45.3.2 | folder | yes | folder | `101100001` | none | medium |
| bitwarden/clients | desktop-v2026.10.3 -> desktop-v2026.10.4 | 43.5.0 | 312 | yes | app.asar | `010001011` | none | low |
| session-foundation/session-desktop | v1.19.1 -> v1.19.2 | 40.0.0 | 124 | yes | app.asar | `10110001` | none | low |
| electron/fiddle | v0.38.0 -> v0.39.0 | | | | | | not read: data.tar.zst is not supported | |
| Foundry376/Mailspring | 1.26.2 -> 2.0.2 | | | | | | not read: data.tar.zst is not supported | |
| lobehub/lobe-chat | v2.3.9 -> v2.3.11 | 44.5.1 | 11 | yes | app.asar, core.asar | `101100011` | info | medium |
| keeweb/keeweb | v1.18.6 -> v1.18.7 | 12.0.7 | 1 | no | app.asar | `1` | none | low |
| th-ch/youtube-music | v3.12.0 -> v3.12.1 | 42.5.0 -> 45.3.2 | 40 | yes | app.asar | `101100011` | info | low |
| ProtonMail/inbox-desktop | 1.0.5 -> 1.0.6 | 29.0.1 | 0 | no | app.asar | `01001101` | none | low |
| electerm/electerm | v6.5.8 -> v6.6.6 | 22.3.27 | 26 | yes | app.asar | `1011000` | low | low |
| zulip/zulip-desktop | v5.14.2 -> v5.14.3 | 45.1.0 -> 45.4.1 | 12 | yes | app.asar | `101100011` | none | low |
