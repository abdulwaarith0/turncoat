# Electron apps from Windows installers: false alarms on clean releases

The latest two stable GitHub releases of the 38 apps of `eval/electron_pairs.py`'s list (41)
that publish a Windows x64 `.exe` of at least 20 MB: an installer, or a portable program when
there's no installer (`eval/benign-electron-exe.json`, made by
`python eval/electron_pairs.py eval/benign-electron-exe.json exe` on 2026-12-28). Each `.exe`
was checked against the SHA-256 GitHub records (32 of 38 pairs record one). turncoat was given
the two `.exe` files as they were downloaded: `turncoat diff old.exe new.exe`, and the new one
alone through `inspect --strict`. Nothing in them was run. Per-app rows:
`results-electron-exe.jsonl`.

Where the same release also publishes a Windows `.zip` or Squirrel `-full.nupkg` (18 apps), the
harness unpacked it to a folder and diffed folder and installer both ways. They hold the same
app, so any finding there is turncoat reading an installer wrong.

Reproduce: `python -I eval/harness_electron.py eval/benign-electron-exe.json <turncoat> eval/results/results-electron-exe.jsonl`

## Summary

| | diff (latest update) | inspect (new release alone) |
|---|---|---|
| apps analyzed | 37 | 37 |
| **HIGH+** | **0** | **2** |
| MEDIUM (highest) | 7 | 8 |

- **Installers read**: 37 of 38. 30 are electron-builder builds (NSIS installers and portable
  programs, both holding a 7z archive), 7 are Squirrel `Setup.exe` files (Electron Forge). The
  one not read is keeweb: a plain NSIS installer that compresses its files itself and keeps
  their names only in its script. turncoat says so: "no Electron app found in it (turncoat reads
  electron-builder's installers and portable programs, Squirrel's Setup.exe and .7z archives)".
- **Same release, folder and installer**: 16 of 17 readable apps give no finding either way.
  The 17th, electron/fiddle, gives HIGH `electron.snapshot.changed` both ways, and the pair was
  wrong, not turncoat: Squirrel names every processor's package the same, and the
  `electron-fiddle-0.39.0-full.nupkg` left on the release is the ia32 one (its programs are
  machine `0x14c`), while the installer is x64. Its snapshots differ because its processor does.
  `electron_pairs.py` now leaves out an unnamed nupkg when the release has setups for other
  processors, and the pair file no longer lists one for Fiddle.
- **The diff HIGH of the first run** (mockoon 9.11.0 -> 9.12.0) was a false alarm, not one in
  the installer: the Linux `.deb` builds of the same two versions gave the same finding. It
  came from IPC handlers registered through a helper, now followed (below); the rows here are
  from the rerun after that change, which gives mockoon INFO.
- **The inspect HIGHs**, beekeeper-studio and cherry-studio, are the two apps that are HIGH on
  Linux and macOS ([RESULTS-electron.md](RESULTS-electron.md)). They publish only `.exe` builds
  for Windows, so the zip eval ([RESULTS-electron-win.md](RESULTS-electron-win.md)) didn't have
  them.

Time to diff a pair: median 32 s, slowest 142 s (insomnia, two 530 MiB installers). Installers:
median 159 MiB, largest 549 MiB (insomnia). Each side is unpacked to its own temporary folder,
and nothing is left behind: after the run there were no `turncoat-app-*` folders left.

## The first run's HIGH (diff): mockoon

"Code that runs when the app starts now starts processes (child_process.spawn)" in
`dist/app.js`. The call isn't new: both versions have it, in the updater that starts a
downloaded `mockoon.setup.<version>.exe`, and both register that updater as an IPC handler. What
changed is how. 9.11.0 passes the handler to `ipcMain.on`, which turncoat knows keeps it for
when a window asks (T2, and `inspect` shows no T2 for a new app). 9.12.0's "harden Electron IPC"
change registers every handler through a local helper that calls `ipcMain.on`, and turncoat
treats a function passed to a local function as run where it's passed, so the same call reads
as running at startup (T1). Fixtures with the two shapes gave MEDIUM T2 and HIGH T1.

turncoat now follows a handler through such a helper (`docs/MILESTONES.md`, 2026-12-28), and
the rerun gives no finding above INFO. The MEDIUM beside it, "references host (127.0.0.1)", went
too: the sign-in flow that waits on a local port for the browser is reached only from a
window's request as well.

## The MEDIUMs (diff)

- trilium's `git.new` link and upscayl's bundled lint tool, as on Linux and in the zip eval.
- insomnia 13.5.0: "Code that runs when the app starts now makes network requests
  (dns/promises.lookup)" in `entry.main.min.js`. The new `src/main/safe-fetch.ts` builds an
  HTTP client as the app starts and gives it a lookup function, which turncoat counts as able
  to run then. Until IPC handlers registered through a helper counted as later (2026-12-28,
  `docs/MILESTONES.md`), 13.4.0's lookup in a lint helper only its handlers reach seemed to run
  at start too, so this one wasn't new; the rows here, as on Linux and in the zip eval, are from the rerun after that change.
- electron/fiddle 0.39.0: the newly bundled `.webpack/sfw/dist/sfw.mjs` makes requests and
  starts processes, in code that runs when called (T2), as on macOS and in the zip eval.
- cherry-studio 2.2.12: two new hosts at startup, `analytics.cherry-ai.com` and
  `www.apache.org`.
- freelens 2.2.0: two new hosts at startup, `tuf-repo-cdn.sigstore.dev` and
  `token.actions.githubusercontent.com` (sigstore verification).
- lobe-chat 2.3.12: `core.asar/dist/streamHost/streamHost.js`, in the second archive the app's
  code names, now opens a UDP socket (T2).

## What this doesn't cover

- Plain NSIS installers (keeweb's kind), MSI and MSIX/AppX packages, and installers that
  download the app when run (the under-20 MB "web setup" kind) aren't read.
- arm64 and 32-bit builds were left out.
- The archives' hashes and fuses weren't checked again in Python here: the harness can't unpack
  the BCJ2-coded programs in the 7z archives. The same-release diffs stand in for it: a folder
  and an installer that disagree on a program's fuses, recorded hash or snapshots give a finding.

## Per app

The installer columns are the new release's. "same release" is the folder vs installer diff and
the installer vs folder diff, for apps that also publish a `.zip` or `.nupkg`.

| app | old -> new | new installer | kind | MiB | SHA-256 checked | diff | inspect | same release |
|---|---|---|---|---|---|---|---|---|
| keeweb/keeweb | v1.18.6 -> v1.18.7 | KeeWeb-1.18.7.win.x64.exe | plain NSIS | 60 | no | not read | not read | zip: not read / not read |
| ProtonMail/inbox-desktop | 1.0.5 -> 1.0.6 | Proton.Mail-1.0.6.Setup.exe | squirrel | 102 | no | none | low | zip: none / none |
| mattermost/desktop | v5.13.7 -> v5.13.8 | mattermost-desktop-setup-5.13.8-win.exe | 7z | 210 | yes | none | low | zip: none / none |
| logseq/logseq | 2.0.3 -> 2.0.4 | Logseq-win-x64-2.0.4-nsis.exe | 7z | 150 | yes | none | medium | zip: none / none |
| obsidianmd/obsidian-releases | v1.15.1 -> v1.16.2 | Obsidian-1.16.2.exe | 7z | 239 | yes | info | low |  |
| Kong/insomnia | core@13.4.0 -> core@13.5.0 | Insomnia.Core-nsis-13.5.0.exe | 7z | 549 | yes | medium | medium | nupkg: none / none |
| Eugeny/tabby | v1.0.237 -> v1.0.238 | tabby-1.0.238-setup-x64.exe | 7z | 162 | yes | none | low | zip: none / none |
| podman-desktop/podman-desktop | v1.30.7 -> v1.31.0 | podman-desktop-1.31.0-x64.exe | 7z | 159 | yes | info | low |  |
| Heroic-Games-Launcher/HeroicGamesLauncher | v2.22.3 -> v2.22.4 | Heroic-2.22.4-Setup-x64.exe | 7z | 148 | yes | none | low |  |
| balena-io/etcher | v2.1.9 -> v2.1.12 | Etcher-2.1.12.Setup.exe | squirrel | 261 | yes | none | low | zip: none / none |
| webtorrent/webtorrent-desktop | v0.23.0 -> v0.24.0 | WebTorrentSetup-v0.24.0.exe | squirrel | 82 | no | info | low | zip: none / none |
| marktext/marktext | v0.23.0 -> v0.24.0 | marktext-win-x64-0.24.0-setup.exe | 7z | 149 | yes | info | low | zip: none / none |
| ferdium/ferdium-app | v7.2.2 -> v7.2.3 | Ferdium-win-AutoSetup-7.2.3-x64.exe | 7z | 129 | yes | none | low |  |
| Automattic/simplenote-electron | v2.27.2 -> v2.27.3 | Simplenote-win-2.27.3-x64.exe | 7z | 109 | yes | info | medium |  |
| johannesjo/super-productivity | v20.3.2 -> v20.4.0 | superProductivity-x64.exe | 7z | 249 | yes | low | none |  |
| upscayl/upscayl | v2.11.5 -> v2.15.0 | upscayl-2.15.0-win.exe | 7z | 249 | no | medium | low | zip: none / none |
| mockoon/mockoon | v9.11.0 -> v9.12.0 | mockoon.setup.9.12.0.exe | 7z | 122 | yes | info | low |  |
| usebruno/bruno | v4.3.0 -> v4.4.0 | bruno_4.4.0_x64_win.exe | 7z | 143 | yes | info | medium | zip: none / none |
| TriliumNext/Notes | v0.94.1 -> v0.95.0 | TriliumNextNotes-v0.95.0-windows-x64.exe | squirrel | 163 | yes | medium | low | zip: none / none |
| beekeeper-studio/beekeeper-studio | v6.3.6 -> v6.3.7 | Beekeeper-Studio-Setup-6.3.7.exe | 7z | 269 | yes | info | high |  |
| Zettlr/Zettlr | v4.11.0 -> v4.11.1 | Zettlr-4.11.1-x64.exe | 7z | 159 | yes | info | low |  |
| vercel/hyper | v3.4.0 -> v3.4.1 | Hyper-Setup-3.4.1.exe | 7z | 70 | no | low | low |  |
| RocketChat/Rocket.Chat.Electron | 4.19.5 -> 4.20.0 | rocketchat-4.20.0-win-x64.exe | 7z | 114 | yes | info | low |  |
| jitsi/jitsi-meet-electron | v2026.12.0 -> v2026.12.1 | jitsi-meet.exe | 7z | 228 | yes | none | low |  |
| notable/notable | v1.8.3 -> v1.8.4 | Notable.Setup.1.8.4.exe | 7z | 86 | no | none | low | zip: none / none |
| anyproto/anytype-ts | v0.57.14-beta -> v0.58.0 | Anytype.Setup.0.58.0.exe | 7z | 257 | yes | none | low |  |
| CherryHQ/cherry-studio | v2.2.11 -> v2.2.12 | Cherry-Studio-2.2.12-win-x64-setup.exe | 7z | 310 | yes | medium | high |  |
| freelensapp/freelens | v2.1.0 -> v2.2.0 | Freelens-2.2.0-windows-amd64.exe | 7z | 168 | yes | medium | low |  |
| altair-graphql/altair | v8.5.13 -> v8.5.15 | altair_8.5.15_x64_win.exe | 7z | 143 | yes | none | low |  |
| agalwood/Motrix | v2.7.1 -> v2.7.2 | Motrix-Setup-2.7.2.exe | 7z | 127 | yes | info | low | zip: none / none |
| minbrowser/min | v1.35.7 -> v1.35.8 | min-1.35.8-setup.exe | squirrel | 157 | yes | none | medium | zip: none / none |
| bitwarden/clients | desktop-v2026.11.1 -> desktop-v2026.11.2 | oss-Bitwarden-Portable-2026.11.2.exe | 7z | 246 | yes | none | low |  |
| session-foundation/session-desktop | v1.19.1 -> v1.19.2 | session-desktop-win-x64-1.19.2.exe | 7z | 122 | yes | none | low |  |
| electron/fiddle | v0.38.0 -> v0.39.0 | electron-fiddle-0.39.0-win32-x64-setup.exe | squirrel | 133 | yes | medium | medium | ia32 nupkg (wrong pair): high / high |
| Foundry376/Mailspring | 2.0.2 -> 2.0.3 | MailspringSetup.exe | squirrel | 291 | yes | info | medium | nupkg: none / none |
| lobehub/lobe-chat | v2.3.11 -> v2.3.12 | LobeHub-2.3.12-setup.exe | 7z | 164 | yes | medium | medium |  |
| th-ch/youtube-music | v3.12.0 -> v3.12.1 | YouTube-Music-3.12.1.exe | 7z | 227 | yes | info | low |  |
| electerm/electerm | v6.8.6 -> v7.0.6 | electerm-7.0.6-win-x64-installer.exe | 7z | 113 | yes | info | low |  |
