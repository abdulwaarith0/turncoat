# Electron apps: false alarms on clean releases

The latest two stable GitHub releases of 40 open-source Electron apps that publish a Linux x64
build (`eval/benign-electron.json`, made by `eval/electron_pairs.py` on 2026-12-21). Each release
archive was streamed from GitHub and checked against the SHA-256 GitHub records (30 of 37 pairs
record one). Kept from each: the app's archives (`resources/*.asar`, their `.unpacked/` folders,
or `resources/app/`) and the program beside `resources/`, which carries the fuses. Each pair was
diffed (`turncoat diff old new`), and the new release run through `turncoat inspect --strict` as
if newly installed. Per-app rows: `results-electron.jsonl`. The macOS builds of the same apps:
[RESULTS-electron-mac.md](RESULTS-electron-mac.md).

Reproduce: `python -I eval/harness_electron.py eval/benign-electron.json <turncoat> eval/results/results-electron.jsonl`

## Summary

| | diff (latest update) | inspect (new release alone) |
|---|---|---|
| apps analyzed | 37 | 37 |
| **HIGH+** | **0** | **2** (5.4%) |
| MEDIUM (highest) | 3 | 7 |

Three pairs couldn't be read: hydralauncher/hydra 5.0 isn't an Electron build (no `app.asar`),
and electron/fiddle and Foundry376/Mailspring ship `.deb` files compressed with zstd, which the
harness's Python can't unpack.

Time to diff a pair: median 6.6 s, slowest 171 s (anytype). Archives: median 50 MiB, largest
708 MiB (beekeeper-studio); two apps ship an unpacked `resources/app/` folder instead.

## Fuses and second archives

The harness reads each release's fuse wire and archives itself, in Python, to check what
turncoat had to work with:

- **Fuses**: found in 35 of 37 programs (webtorrent and notable carry no fuse wire). No fuse was
  turned weaker between two releases, and no `electron.fuse.weakened` fired. bruno's wire grew
  from 8 fuses to 9 with its Electron upgrade, which adds a fuse and changes none.
- **Archive hashes**: Linux builds record none; Electron checks them only on macOS and Windows.
- **Second archives**: obsidian's `app.asar` is a 73 KB loader that loads `obsidian.asar`, and
  lobe-chat's loads `core.asar`. turncoat now reads both. obsidian's diff takes 3.0 s and finds
  nothing above INFO. lobe-chat's inspect went from LOW to MEDIUM: code in `core.asar` sends data to six
  hosts (codesandbox.io, api.github.com, AI providers), the same kind of MEDIUM as the other
  apps'.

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
- inspect: data sent to hosts the app names in code that runs later (AI providers in bruno,
  insomnia and lobe-chat, sync services, analytics).

## What this doesn't cover

- Linux builds only here; the macOS builds are in
  [RESULTS-electron-mac.md](RESULTS-electron-mac.md). No Windows builds were run: the hash a
  Windows program records is tested on fixtures only.
- On these clean releases the fuse and archive-hash rules stay quiet. That they fire is shown by
  the fixtures and by two altered real releases (`docs/MILESTONES.md`).

## Per app

The archives and fuses columns are the new release's, as the harness read them. A fuse wire is
one character per fuse, in Electron's order: `1` on, `0` off, `r` removed.

| app | old -> new | app.asar MiB | SHA-256 checked | archives | fuses | diff | inspect |
|---|---|---|---|---|---|---|---|
| mattermost/desktop | v6.4.2 -> v6.4.3 | 10 | yes | app.asar | `010001001` | none | low |
| logseq/logseq | 2.0.3 -> 2.0.4 | 182 | yes | app.asar | `101100011` | none | medium |
| obsidianmd/obsidian-releases | v1.15.0 -> v1.15.1 | 0 | yes | app.asar, obsidian.asar | `010000011` | info | low |
| Kong/insomnia | core@13.4.0 -> core@13.5.0 | 587 | yes | app.asar | `101100011` | info | medium |
| Eugeny/tabby | v1.0.237 -> v1.0.238 | 29 | yes | app.asar | `000000011` | none | low |
| podman-desktop/podman-desktop | v1.30.7 -> v1.31.0 | 174 | yes | app.asar | `000000011` | info | low |
| Heroic-Games-Launcher/HeroicGamesLauncher | v2.22.3 -> v2.22.4 | 29 | yes | app.asar | `101100011` | none | low |
| balena-io/etcher | v2.1.9 -> v2.1.12 | 4 | yes | app.asar | `101100011` | none | low |
| webtorrent/webtorrent-desktop | v0.23.0 -> v0.24.0 | 34 | no | app.asar | not found | info | low |
| marktext/marktext | v0.23.0 -> v0.24.0 | 171 | yes | app.asar | `101000011` | info | low |
| ferdium/ferdium-app | v7.2.2 -> v7.2.3 | 172 | yes | app.asar | `101111011` | none | low |
| Automattic/simplenote-electron | v2.27.1 -> v2.27.2 | 188 | yes | app.asar | `10110001` | info | medium |
| johannesjo/super-productivity | v20.3.2 -> v20.4.0 | 55 | yes | app.asar | `101100011` | low | none |
| upscayl/upscayl | v2.11.5 -> v2.15.0 | 174 | no | app.asar | `1011000` | medium | low |
| mockoon/mockoon | v9.10.0 -> v9.11.0 | 50 | yes | app.asar | `101100011` | info | low |
| usebruno/bruno | v4.3.0 -> v4.4.0 | 234 | yes | app.asar | `101100011` | info | medium |
| TriliumNext/Notes | v0.94.1 -> v0.95.0 | 90 | yes | app.asar | `10110001` | medium | low |
| beekeeper-studio/beekeeper-studio | v6.3.4 -> v6.3.5 | 708 | yes | app.asar | `101100011` | none | high |
| hydralauncher/hydra | v5.0.2 -> v5.0.3 | | | | | not read: no resources/app.asar or resources/app/ in the archive | |
| Zettlr/Zettlr | v4.11.0 -> v4.11.1 | 72 | yes | app.asar | `010000011` | info | low |
| vercel/hyper | v3.4.0 -> v3.4.1 | 13 | no | app.asar | `1011000` | info | low |
| shiftkey/desktop | release-3.4.13-linux1 -> release-3.4.9-linux1 | folder | no | folder | `10110001` | info | medium |
| RocketChat/Rocket.Chat.Electron | 4.19.5 -> 4.20.0 | 103 | yes | app.asar | `000011011` | info | low |
| jitsi/jitsi-meet-electron | v2026.12.0 -> v2026.12.1 | 2 | yes | app.asar | `101100011` | none | low |
| notable/notable | v1.8.3 -> v1.8.4 | 6 | no | app.asar | not found | none | low |
| anyproto/anytype-ts | v0.57.14-beta -> v0.58.0 | 31 | yes | app.asar | `101100011` | none | low |
| CherryHQ/cherry-studio | v2.2.8 -> v2.2.9 | 376 | yes | app.asar | `101100011` | info | high |
| freelensapp/freelens | v2.0.0 -> v2.1.0 | 134 | yes | app.asar | `101100011` | medium | low |
| altair-graphql/altair | v8.5.13 -> v8.5.15 | 184 | yes | app.asar | `10110001` | none | low |
| minbrowser/min | v1.35.7 -> v1.35.8 | folder | yes | folder | `101100001` | none | medium |
| bitwarden/clients | desktop-v2026.10.3 -> desktop-v2026.10.4 | 312 | yes | app.asar | `010001011` | none | low |
| session-foundation/session-desktop | v1.19.1 -> v1.19.2 | 124 | yes | app.asar | `10110001` | none | low |
| electron/fiddle | v0.38.0 -> v0.39.0 | | | | | not read: data.tar.zst is not supported | |
| Foundry376/Mailspring | 1.26.2 -> 2.0.2 | | | | | not read: data.tar.zst is not supported | |
| lobehub/lobe-chat | v2.3.9 -> v2.3.11 | 11 | yes | app.asar, core.asar | `101100011` | info | medium |
| keeweb/keeweb | v1.18.6 -> v1.18.7 | 1 | no | app.asar | `1` | none | low |
| th-ch/youtube-music | v3.12.0 -> v3.12.1 | 40 | yes | app.asar | `101100011` | info | low |
| ProtonMail/inbox-desktop | 1.0.5 -> 1.0.6 | 0 | no | app.asar | `01001101` | none | low |
| electerm/electerm | v6.5.8 -> v6.6.6 | 26 | yes | app.asar | `1011000` | low | low |
| zulip/zulip-desktop | v5.14.2 -> v5.14.3 | 12 | yes | app.asar | `101100011` | none | low |
