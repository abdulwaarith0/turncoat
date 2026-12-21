# Electron apps: false alarms on clean releases

The latest two stable GitHub releases of 40 open-source Electron apps that publish a Linux x64
build (`eval/benign-electron.json`, made by `eval/electron_pairs.py` on 2026-12-21). Each release
archive was streamed from GitHub and checked against the SHA-256 GitHub records (30 of 37 pairs
record one); only the app's `resources/app.asar`, `app.asar.unpacked/` or `resources/app/` was
kept. Each pair was diffed (`turncoat diff old new`), and the new release run through `turncoat
inspect --strict` as if newly installed. Per-app rows: `results-electron.jsonl`.

Reproduce: `python -I eval/harness_electron.py eval/benign-electron.json <turncoat> eval/results/results-electron.jsonl`

## Summary

| | diff (latest update) | inspect (new release alone) |
|---|---|---|
| apps analyzed | 37 | 37 |
| **HIGH+** | **0** | **2** (5.4%) |
| MEDIUM (highest) | 3 | 6 |

Three pairs couldn't be read: hydralauncher/hydra 5.0 isn't an Electron build (no `app.asar`),
and electron/fiddle and Foundry376/Mailspring ship `.deb` files compressed with zstd, which the
harness's Python can't unpack.

Time to diff a pair: median 6.8 s, slowest 163 s (anytype). Archives: median 50 MiB, largest
708 MiB (beekeeper-studio); two apps ship an unpacked `resources/app/` folder instead.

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
- inspect: data sent to hosts the app names in code that runs later (AI providers in bruno and
  insomnia, sync services, analytics).

## What this doesn't cover

- obsidian's `app.asar` is a 73 KB loader; the app's code is in a second archive,
  `obsidian.asar`, which turncoat doesn't read. Its clean result says nothing about that code.
- Linux builds only. macOS and Windows builds carry the same `app.asar`, but their native
  modules differ.

## Per app

| app | old -> new | app.asar MiB | SHA-256 checked | diff | inspect |
|---|---|---|---|---|---|
| mattermost/desktop | v6.4.2 -> v6.4.3 | 10 | yes | none | low |
| logseq/logseq | 2.0.3 -> 2.0.4 | 182 | yes | none | medium |
| obsidianmd/obsidian-releases | v1.15.0 -> v1.15.1 | 0 | yes | none | low |
| Kong/insomnia | core@13.4.0 -> core@13.5.0 | 587 | yes | info | medium |
| Eugeny/tabby | v1.0.237 -> v1.0.238 | 29 | yes | none | low |
| podman-desktop/podman-desktop | v1.30.7 -> v1.31.0 | 174 | yes | info | low |
| Heroic-Games-Launcher/HeroicGamesLauncher | v2.22.3 -> v2.22.4 | 29 | yes | none | low |
| balena-io/etcher | v2.1.9 -> v2.1.12 | 4 | yes | none | low |
| webtorrent/webtorrent-desktop | v0.23.0 -> v0.24.0 | 34 | no | info | low |
| marktext/marktext | v0.23.0 -> v0.24.0 | 171 | yes | info | low |
| ferdium/ferdium-app | v7.2.2 -> v7.2.3 | 172 | yes | none | low |
| Automattic/simplenote-electron | v2.27.1 -> v2.27.2 | 188 | yes | info | medium |
| johannesjo/super-productivity | v20.3.2 -> v20.4.0 | 55 | yes | low | none |
| upscayl/upscayl | v2.11.5 -> v2.15.0 | 174 | no | medium | low |
| mockoon/mockoon | v9.10.0 -> v9.11.0 | 50 | yes | info | low |
| usebruno/bruno | v4.3.0 -> v4.4.0 | 234 | yes | info | medium |
| TriliumNext/Notes | v0.94.1 -> v0.95.0 | 90 | yes | medium | low |
| beekeeper-studio/beekeeper-studio | v6.3.4 -> v6.3.5 | 708 | yes | none | high |
| hydralauncher/hydra | v5.0.2 -> v5.0.3 | | | not read: no resources/app.asar or resources/app/ in the archive | |
| Zettlr/Zettlr | v4.11.0 -> v4.11.1 | 72 | yes | info | low |
| vercel/hyper | v3.4.0 -> v3.4.1 | 13 | no | info | low |
| shiftkey/desktop | release-3.4.13-linux1 -> release-3.4.9-linux1 | folder | no | info | medium |
| RocketChat/Rocket.Chat.Electron | 4.19.5 -> 4.20.0 | 103 | yes | info | low |
| jitsi/jitsi-meet-electron | v2026.12.0 -> v2026.12.1 | 2 | yes | none | low |
| notable/notable | v1.8.3 -> v1.8.4 | 6 | no | none | low |
| anyproto/anytype-ts | v0.57.14-beta -> v0.58.0 | 31 | yes | none | low |
| CherryHQ/cherry-studio | v2.2.8 -> v2.2.9 | 376 | yes | info | high |
| freelensapp/freelens | v2.0.0 -> v2.1.0 | 134 | yes | medium | low |
| altair-graphql/altair | v8.5.13 -> v8.5.15 | 184 | yes | none | low |
| minbrowser/min | v1.35.7 -> v1.35.8 | folder | yes | none | medium |
| bitwarden/clients | desktop-v2026.10.3 -> desktop-v2026.10.4 | 312 | yes | none | low |
| session-foundation/session-desktop | v1.19.1 -> v1.19.2 | 124 | yes | none | low |
| electron/fiddle | v0.38.0 -> v0.39.0 | | | not read: data.tar.zst is not supported | |
| Foundry376/Mailspring | 1.26.2 -> 2.0.2 | | | not read: data.tar.zst is not supported | |
| lobehub/lobe-chat | v2.3.9 -> v2.3.11 | 11 | yes | info | low |
| keeweb/keeweb | v1.18.6 -> v1.18.7 | 1 | no | none | low |
| th-ch/youtube-music | v3.12.0 -> v3.12.1 | 40 | yes | info | low |
| ProtonMail/inbox-desktop | 1.0.5 -> 1.0.6 | 0 | no | none | low |
| electerm/electerm | v6.5.8 -> v6.6.6 | 26 | yes | low | low |
| zulip/zulip-desktop | v5.14.2 -> v5.14.3 | 12 | yes | none | low |
