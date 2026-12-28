"""Pick clean Electron app releases for the false-alarm eval: open-source apps that publish a
build on GitHub releases, the latest two stable releases of each.

Usage: python -I eval/electron_pairs.py [out.json] [linux|mac|win|exe]
       (defaults: eval/benign-electron.json, linux)

For each repository below, the newest two non-prerelease releases that carry a matching asset.
Linux: an x64 `.tar.gz`, `.tar.xz` or `.zip` when there is one, else a `.deb`. macOS: a `.zip`
(universal, else x64, else arm64), whose `Info.plist` may record the archive's hash. Windows: an
x64 `.zip` or a Squirrel `-full.nupkg` (a zip too), whose program may record the archive's hash.
Windows installers (`exe`): an x64 `.exe`, electron-builder's NSIS installer or portable program
or Squirrel's `Setup.exe`, which turncoat reads as is; with the new release's Windows `.zip`, when
it has one, to compare the two builds of one release. The asset's
SHA-256 is the one GitHub records (`digest`), when it records one. Only release metadata is
read here.
"""

import json
import os
import re
import sys
import urllib.request

HEADERS = {"User-Agent": "turncoat (dependency diff tool)", "Accept": "application/vnd.github+json"}
if os.environ.get("GITHUB_TOKEN"):  # optional: the API's limit without one is 60 requests an hour
    HEADERS["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]

REPOS = """mattermost/desktop logseq/logseq obsidianmd/obsidian-releases Kong/insomnia Eugeny/tabby
podman-desktop/podman-desktop Heroic-Games-Launcher/HeroicGamesLauncher balena-io/etcher
webtorrent/webtorrent-desktop marktext/marktext ferdium/ferdium-app Automattic/simplenote-electron
johannesjo/super-productivity upscayl/upscayl mockoon/mockoon usebruno/bruno TriliumNext/Notes
beekeeper-studio/beekeeper-studio hydralauncher/hydra Zettlr/Zettlr vercel/hyper shiftkey/desktop
RocketChat/Rocket.Chat.Electron jitsi/jitsi-meet-electron notable/notable anyproto/anytype-ts
CherryHQ/cherry-studio freelensapp/freelens altair-graphql/altair agalwood/Motrix minbrowser/min
bitwarden/clients session-foundation/session-desktop electron/fiddle Foundry376/Mailspring
lobehub/lobe-chat keeweb/keeweb th-ch/youtube-music ProtonMail/inbox-desktop electerm/electerm
zulip/zulip-desktop""".split()

# Apps whose release lists hold other builds too: the desktop app's asset, by name.
ASSET = {
    "Kong/insomnia": r"^Insomnia\.Core-[\d.]+\.tar\.gz$",
    "TriliumNext/Notes": r"^TriliumNextNotes-v[\d.]+-linux-x64\.zip$",
    "agalwood/Motrix": r"^Motrix-[\d.]+\.tar\.gz$",
    "bitwarden/clients": r"^Bitwarden-[\d.]+-amd64\.deb$",
}
LINUX = re.compile(r"(linux|amd64|x86_64|x64)", re.I)
ARCHIVE = re.compile(r"\.(tar\.gz|tgz|tar\.xz|zip|deb)$", re.I)
OTHER = re.compile(r"(arm64|aarch64|armv7|armhf|i386|ia32|mac|darwin|win|blockmap|sha\d|source|src)", re.I)


def get(url):
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read())


MAC = re.compile(r"(mac|darwin|osx)", re.I)


def pick_mac(release):
    """A macOS `.zip`: universal first, then x64, then arm64."""
    names = [a for a in release["assets"]
             if a["name"].lower().endswith(".zip") and MAC.search(a["name"])
             and "blockmap" not in a["name"]]
    if not names:
        return None

    def rank(a):
        n = a["name"].lower()
        return (0 if "universal" in n else 2 if "arm64" in n else 1, a["size"])
    return asset_row(release, min(names, key=rank))


WIN = re.compile(r"((?<![a-z])win|windows|-full\.nupkg$)", re.I)
NOT_WIN = re.compile(r"(arm64|aarch64|ia32|i386|mac|darwin|osx|linux|source|src|html|web-app|selfhosted|"
                     r"inso-|bw-|airgap|blockmap|delta)", re.I)
OTHER_CPU = re.compile(r"(arm64|aarch64|ia32|i386|32bit)", re.I)
CPU = re.compile(r"(x64|amd64|x86_64|arm64|aarch64|ia32|i386)", re.I)
# Windows builds whose names don't say so, by name.
WIN_ASSET = {
    "Kong/insomnia": r"^insomnia-[\d.]+-full\.nupkg$",
    "Foundry376/Mailspring": r"^Mailspring-[\d.]+-full\.nupkg$",
    "Eugeny/tabby": r"^tabby-[\d.]+-portable-x64\.zip$",
}


def pick_win(repo, release):
    """A Windows x64 `.zip` or `-full.nupkg`. Squirrel names every processor's package the same,
    so a release with setups for other processors keeps whichever was uploaded last (Fiddle's
    is ia32): its nupkg is left out then."""
    pattern = WIN_ASSET.get(repo)
    other = any(a["name"].lower().endswith(".exe") and OTHER_CPU.search(a["name"])
                for a in release["assets"])
    names = [a for a in release["assets"]
             if (re.match(pattern, a["name"]) if pattern else
                 a["name"].lower().endswith((".zip", ".nupkg"))
                 and WIN.search(a["name"]) and not NOT_WIN.search(a["name"]))
             and not (other and a["name"].endswith("-full.nupkg") and not CPU.search(a["name"]))]
    if not names:
        return None
    return asset_row(release, min(names, key=lambda a: (not re.search("x64|amd64", a["name"], re.I),
                                                        a["name"].endswith(".nupkg"), a["size"])))


MIB = 1 << 20
EXE_OUT = re.compile(r"(arm64|aarch64|ia32|i386|32bit|x86(?!_64)|blockmap|web[-_.]?setup|uninstall|mac|linux)", re.I)


def pick_exe(release):
    """A Windows x64 installer of at least 20 MB (smaller ones download the app when run): one
    built for x64 alone first, then an installer before a portable program, then the smallest."""
    exes = [a for a in release["assets"]
            if a["name"].lower().endswith(".exe") and a["size"] >= 20 * MIB
            and not EXE_OUT.search(a["name"])]
    if not exes:
        return None
    return asset_row(release, min(exes, key=lambda a: (not re.search("x64|amd64", a["name"], re.I),
                                                       "portable" in a["name"].lower(), a["size"])))


def asset_row(release, a):
    digest = a.get("digest") or ""
    return {"tag": release["tag_name"], "name": a["name"], "url": a["browser_download_url"],
            "size": a["size"], "sha256": digest.split(":", 1)[1] if digest.startswith("sha256:") else None}


def pick(repo, release):
    pattern = ASSET.get(repo)
    names = []
    for a in release["assets"]:
        name = a["name"]
        if pattern:
            if not re.match(pattern, name):
                continue
        else:
            bare = re.sub(r"(x86_64|amd64|x64)", "", name)
            if not (ARCHIVE.search(name) and LINUX.search(name)) or OTHER.search(bare):
                continue
        names.append(a)
    if not names:
        return None
    a = min(names, key=lambda a: (not a["name"].endswith((".tar.gz", ".tar.xz", ".zip")), a["size"]))
    return asset_row(release, a)


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "eval/benign-electron.json"
    platform = sys.argv[2] if len(sys.argv) > 2 else "linux"
    pairs = []
    for repo in REPOS:
        found = []
        zip_build = None
        for release in get(f"https://api.github.com/repos/{repo}/releases?per_page=20"):
            if release.get("prerelease") or release.get("draft"):
                continue
            asset = (pick_mac(release) if platform == "mac" else pick_win(repo, release)
                     if platform == "win" else pick_exe(release) if platform == "exe"
                     else pick(repo, release))
            if asset:
                if platform == "exe" and not found:
                    zip_build = pick_win(repo, release)
                found.append(asset)
            if len(found) == 2:
                break
        if len(found) == 2:
            pairs.append({"repo": repo, "old": found[1], "new": found[0]})
            if zip_build:
                pairs[-1]["zip"] = zip_build
            print(repo, found[1]["tag"], "->", found[0]["tag"], flush=True)
        else:
            print(repo, f"skipped: fewer than two releases with a {platform} build", flush=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(pairs, f, indent=1)
        f.write("\n")
    print(f"{len(pairs)} pairs -> {out_path}")


if __name__ == "__main__":
    main()
