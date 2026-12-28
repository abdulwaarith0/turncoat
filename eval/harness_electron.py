"""False alarms on clean Electron apps: each pair of `benign-electron.json` (made by
`electron_pairs.py`) diffed, and the new release inspected as if newly installed.

Usage: python -I eval/harness_electron.py <pairs.json> <turncoat> <out.jsonl> [work dir]

Each release archive (`.tar.gz`, `.tar.xz`, `.zip`, or a `.deb`'s data archive) is streamed from
GitHub, checked against the SHA-256 GitHub records when it records one, and only what turncoat
reads is kept: the app's archives in `resources/` (with their `.unpacked/` folders) or an unpacked
`resources/app/`, and what records the app's fuses and archive hashes (the executable beside
`resources/`; in a macOS `.app`, `Info.plist` and `Electron Framework`). A Windows installer
(`.exe`) is kept whole and given to turncoat as is; when the pair lists the new release's `.zip`
too, the two builds of that release are also diffed both ways, where nothing should show. Nothing
is run. Rows already in the output are kept, so a stopped run picks up where it left off.
"""

import hashlib
import io
import json
import mmap
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile

HEADERS = {"User-Agent": "turncoat (dependency diff tool)"}
SEVERITIES = ["info", "low", "medium", "high", "critical"]


class Hashing(io.RawIOBase):
    """A readable stream that hashes what passes through it."""

    def __init__(self, raw):
        self.raw, self.sha = raw, hashlib.sha256()

    def readable(self):
        return True

    def readinto(self, b):
        data = self.raw.read(len(b))
        self.sha.update(data)
        b[: len(data)] = data
        return len(data)


MIB = 1 << 20


def keep(name, size):
    """Where an archive member goes, relative to the app folder, or None to skip it: the app's
    archives (`resources/*.asar`, their `.unpacked/` folders, `resources/app/`), and what records
    its fuses and archive hashes (the executable beside `resources/`; in a macOS `.app`,
    `Info.plist` and `Electron Framework`)."""
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if ".." in parts or not parts:
        return None
    for i, p in enumerate(parts):
        if p.endswith(".app") and parts[i + 1:i + 2] == ["Contents"]:
            app, rest = parts[i:i + 2], parts[i + 2:]
            if rest == ["Info.plist"]:
                return "/".join(app + rest)
            if rest[:1] == ["Resources"] and len(rest) > 1 and code_folder(rest[1]):
                return "/".join(app + rest)
            if (rest[:2] == ["Frameworks", "Electron Framework.framework"] and "Versions" in rest
                    and (rest[-1] == "Electron Framework"
                         or rest[-2] == "Resources" and snapshot(rest[-1]))):
                return "/".join(app + rest)
            return None
    for i, p in enumerate(parts):
        if p.lower() == "resources" and i + 1 < len(parts):
            rest = parts[i + 1:]
            if code_folder(rest[0]):
                return "/".join(["resources"] + rest)
            return None
    # Electron's V8 snapshots, beside its program.
    if len(parts) <= 4 and snapshot(parts[-1]):
        return parts[-1]
    # A program beside `resources/`, large enough to be Electron: kept only if it starts as one
    # (`write`), whatever its name (Mattermost's Linux one is `com.Mattermost.Desktop`).
    if len(parts) <= 4 and size >= MIB:
        return parts[-1]
    return None


NATIVE = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def write(src, dest, rel):
    """Copy an archive member to `rel` under `dest`; a program candidate (no folder) only if its
    first bytes say it is one."""
    head = src.read(4)
    if "/" not in rel and not snapshot(rel) and not head.startswith(NATIVE):
        return
    path = os.path.join(dest, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(head)
        shutil.copyfileobj(src, f)


def snapshot(name):
    return name.endswith(".bin") and "snapshot" in name


def code_folder(name):
    return name.endswith((".asar", ".asar.unpacked")) or name == "app"


def extract_tar(stream, mode, dest):
    with tarfile.open(fileobj=stream, mode=mode) as t:
        for m in t:
            rel = keep(m.name, m.size)
            if rel and m.isreg():
                write(t.extractfile(m), dest, rel)


def extract_deb(stream, dest):
    """A .deb is an `ar` archive; the files are in its `data.tar.*` member."""
    if stream.read(8) != b"!<arch>\n":
        raise RuntimeError("not a .deb")
    while True:
        header = stream.read(60)
        if len(header) < 60:
            raise RuntimeError("no data archive in the .deb")
        name = header[:16].decode().strip().rstrip("/")
        size = int(header[48:58].decode().strip())
        if name.startswith("data.tar"):
            body = io.BufferedReader(Limited(stream, size))
            mode = {"data.tar.xz": "r|xz", "data.tar.gz": "r|gz", "data.tar.bz2": "r|bz2",
                    "data.tar": "r|"}.get(name)
            if mode is None:
                raise RuntimeError(f"{name} is not supported")
            extract_tar(body, mode, dest)
            return
        stream.read(size + (size & 1))


class Limited(io.RawIOBase):
    def __init__(self, raw, size):
        self.raw, self.left = raw, size

    def readable(self):
        return True

    def readinto(self, b):
        data = self.raw.read(min(len(b), self.left))
        self.left -= len(data)
        b[: len(data)] = data
        return len(data)


def fetch_app(asset, dest, work):
    """Download `asset` and keep its app's code under `dest`. Returns whether the SHA-256 was
    checked."""
    os.makedirs(dest)
    req = urllib.request.Request(asset["url"], headers=HEADERS)
    name = asset["name"]
    with urllib.request.urlopen(req, timeout=600) as resp:
        stream = Hashing(resp)
        buffered = io.BufferedReader(stream, 1 << 20)
        if name.lower().endswith((".exe", ".7z")):
            # An installer: kept whole, turncoat reads it as is.
            with open(os.path.join(dest, "installer" + os.path.splitext(name)[1].lower()), "wb") as f:
                shutil.copyfileobj(buffered, f)
        elif name.endswith((".zip", ".nupkg")):
            tmp = os.path.join(work, "_download.zip")
            with open(tmp, "wb") as f:
                shutil.copyfileobj(buffered, f)
            with zipfile.ZipFile(tmp) as z:
                for info in z.infolist():
                    rel = keep(info.filename, info.file_size)
                    # Links (macOS frameworks are full of them) are stored as files: skipped.
                    link = (info.external_attr >> 16) & 0o170000 == 0o120000
                    if rel and not info.is_dir() and not link:
                        with z.open(info) as src:
                            write(src, dest, rel)
            os.remove(tmp)
        elif name.endswith(".deb"):
            extract_deb(buffered, dest)
        else:
            extract_tar(buffered, "r|xz" if name.endswith(".xz") else "r|gz", dest)
        # Read what tar left unread, so the hash covers the whole file.
        while buffered.read(1 << 20):
            pass
    if asset.get("sha256"):
        if stream.sha.hexdigest() != asset["sha256"]:
            raise RuntimeError(f"{name}: SHA-256 mismatch")
        return True
    return False


SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"


def find_app(root):
    """The app's main archive and its `resources` folder, in an extracted release."""
    for dirpath, dirnames, filenames in os.walk(root):
        if "app.asar" in filenames:
            return os.path.join(dirpath, "app.asar"), dirpath
        if os.path.basename(dirpath) in ("resources", "Resources") and "app" in dirnames:
            return None, dirpath
    return None, None


def coverage(root):
    """What the release records, read here independently of turncoat: the fuse wire, the
    archive hash the app records (Info.plist or a Windows executable) and whether it matches
    the archive's index, and the app's other archives."""
    asar, resources = find_app(root)
    out = {"archives": sorted(n for n in os.listdir(resources) if n.endswith(".asar")) if resources else []}
    header = None
    if asar:
        with open(asar, "rb") as f:
            head = f.read(16)
            n = int.from_bytes(head[12:16], "little")
            header = hashlib.sha256(f.read(n)).hexdigest()
    recorded = None
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            if name == "Info.plist":
                text = open(path, encoding="utf-8", errors="replace").read()
                m = re.search(r"<key>ElectronAsarIntegrity</key>.*?<key>Resources/app\.asar</key>.*?"
                              r"<key>hash</key>\s*<string>([0-9a-fA-F]+)</string>", text, re.S)
                if m:
                    recorded = m.group(1).lower()
            elif snapshot(name):
                out.setdefault("snapshots", {})[name] = hashlib.sha256(open(path, "rb").read()).hexdigest()
            elif name.endswith((".asar", ".plist")) or "asar.unpacked" in dirpath:
                continue
            else:
                data = open(path, "rb").read()
                at = data.find(SENTINEL)
                v = re.search(rb"Chrome/[\d.]+ Electron/([0-9][0-9A-Za-z.-]*)\x00", data)
                if v and "electron" not in out:
                    out["electron"] = v.group(1).decode()
                if at >= 0 and "fuses" not in out:
                    length = data[at + len(SENTINEL) + 1]
                    wire = data[at + len(SENTINEL) + 2:at + len(SENTINEL) + 2 + length]
                    out["fuses"] = wire.decode("latin-1")
                m = re.search(rb'\[\{"file":"resources\\\\app\.asar","alg":"[^"]+","value":"([0-9a-fA-F]+)"', data)
                if m and recorded is None:
                    recorded = m.group(1).decode().lower()
    out["recorded_hash"] = recorded is not None
    # Which build this turned out to be, whatever its name said.
    kept = [n for _, _, names in os.walk(root) for n in names]
    out["platform"] = ("mac" if "Info.plist" in kept else
                       "windows" if any(n.lower().endswith(".exe") for n in kept) else "linux")
    if recorded is not None and header is not None:
        out["recorded_matches"] = recorded == header
    return out


def installer(root):
    """The installer kept in `root`, if the release is one."""
    for name in ("installer.exe", "installer.7z"):
        if os.path.isfile(os.path.join(root, name)):
            return os.path.join(root, name)
    return None


def installer_kind(path):
    """How the installer carries the app, from its bytes: a 7z archive stored in it
    (electron-builder) or a zip with a `-full.nupkg` (Squirrel). Python can't decode the BCJ2
    filter 7-Zip uses for programs, so the program isn't checked here."""
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        if m.find(b"7z\xbc\xaf\x27\x1c") >= 0:
            return "7z"
        if m.rfind(b"PK\x05\x06") >= 0 and m.find(b"-full.nupkg") >= 0:
            return "squirrel"
    return "unknown"


def run(turncoat, args):
    started = time.time()
    p = subprocess.run([turncoat, *args, "--format", "json", "--min-severity", "info"],
                       capture_output=True, encoding="utf-8", errors="replace",
                       stdin=subprocess.DEVNULL)
    ms = int((time.time() - started) * 1000)
    try:
        report = json.loads(p.stdout)
    except ValueError:
        return {"error": p.stderr.strip()[:300], "ms": ms}
    fs = report.get("findings", [])
    top = max((f["severity"] for f in fs), key=SEVERITIES.index, default=None)
    keep_ = [{k: f.get(k) for k in ("severity", "rule", "tier", "file", "line", "message")}
             for f in fs if SEVERITIES.index(f["severity"]) >= 2]
    return {"max": top, "ecosystem": report.get("ecosystem"), "findings": keep_[:40], "ms": ms}


def main():
    pairs_path, turncoat, out_path = sys.argv[1:4]
    work = sys.argv[4] if len(sys.argv) > 4 else os.path.join("eval", "cache", "electron")
    turncoat = os.path.abspath(turncoat)
    pairs = json.load(open(pairs_path, encoding="utf-8"))
    done = {}
    if os.path.exists(out_path):
        for line in open(out_path, encoding="utf-8"):
            row = json.loads(line)
            if "error" not in row:
                done[row["repo"]] = row
    os.makedirs(work, exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as out:
        for row in done.values():
            out.write(json.dumps(row) + "\n")
        for pair in pairs:
            if pair["repo"] in done:
                continue
            scratch = tempfile.mkdtemp(dir=work)
            row = {"repo": pair["repo"], "old": pair["old"]["tag"], "new": pair["new"]["tag"]}
            try:
                verified = []
                for side in ("old", "new"):
                    verified.append(fetch_app(pair[side], os.path.join(scratch, side), scratch))
                row["verified"] = all(verified)
                sizes = {}
                exe = {side: installer(os.path.join(scratch, side)) for side in ("old", "new")}
                for side in ("old", "new"):
                    if exe[side]:
                        sizes[side] = os.path.getsize(exe[side])
                        row[f"{side}_app"] = {"installer": installer_kind(exe[side])}
                        continue
                    asar, _ = find_app(os.path.join(scratch, side))
                    sizes[side] = os.path.getsize(asar) if asar else None
                    row[f"{side}_app"] = coverage(os.path.join(scratch, side))
                row["asar_bytes" if not exe["new"] else "installer_bytes"] = sizes
                if exe["new"]:
                    row["diff"] = run(turncoat, ["diff", exe["old"], exe["new"]])
                    row["inspect"] = run(turncoat, ["inspect", "--strict", exe["new"]])
                    if pair.get("zip"):
                        # The same release built twice: nothing should show either way.
                        folder = os.path.join(scratch, "zip")
                        fetch_app(pair["zip"], folder, scratch)
                        row["same_release"] = {
                            "zip_to_exe": run(turncoat, ["diff", folder, exe["new"]]),
                            "exe_to_zip": run(turncoat, ["diff", exe["new"], folder]),
                        }
                elif find_app(os.path.join(scratch, "new")) == (None, None):
                    row["error"] = "no resources/app.asar or resources/app/ in the archive"
                else:
                    row["diff"] = run(turncoat, ["diff", os.path.join(scratch, "old"),
                                                 os.path.join(scratch, "new")])
                    row["inspect"] = run(turncoat, ["inspect", "--strict",
                                                    os.path.join(scratch, "new")])
            except Exception as e:  # noqa: BLE001 - recorded, the run goes on
                row["error"] = str(e)[:300]
            finally:
                shutil.rmtree(scratch, ignore_errors=True)
            out.write(json.dumps(row) + "\n")
            out.flush()
            print(pair["repo"], row.get("diff", {}).get("max"), row.get("inspect", {}).get("max"),
                  row.get("error", ""), flush=True)
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
