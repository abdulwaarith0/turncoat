"""Pick clean Electron app releases for the false-alarm eval: open-source apps that publish a
build on GitHub releases, the latest two stable releases of each.

Usage: python -I eval/electron_pairs.py [out.json] [linux|mac]
       (defaults: eval/benign-electron.json, linux)

For each repository below, the newest two non-prerelease releases that carry a matching asset.
Linux: an x64 `.tar.gz`, `.tar.xz` or `.zip` when there is one, else a `.deb`. macOS: a `.zip`
(universal, else x64, else arm64), whose `Info.plist` may record the archive's hash. The asset's
SHA-256 is the one GitHub records (`digest`), when it records one. Only release metadata is
read here.
"""

import json
import re
import sys
import urllib.request

HEADERS = {"User-Agent": "turncoat (dependency diff tool)", "Accept": "application/vnd.github+json"}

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
        for release in get(f"https://api.github.com/repos/{repo}/releases?per_page=20"):
            if release.get("prerelease") or release.get("draft"):
                continue
            asset = pick_mac(release) if platform == "mac" else pick(repo, release)
            if asset:
                found.append(asset)
            if len(found) == 2:
                break
        if len(found) == 2:
            pairs.append({"repo": repo, "old": found[1], "new": found[0]})
            print(repo, found[1]["tag"], "->", found[0]["tag"], flush=True)
        else:
            print(repo, f"skipped: fewer than two releases with a {platform} build", flush=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(pairs, f, indent=1)
        f.write("\n")
    print(f"{len(pairs)} pairs -> {out_path}")


if __name__ == "__main__":
    main()
