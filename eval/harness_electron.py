"""False alarms on clean Electron apps: each pair of `benign-electron.json` (made by
`electron_pairs.py`) diffed, and the new release inspected as if newly installed.

Usage: python -I eval/harness_electron.py <pairs.json> <turncoat> <out.jsonl> [work dir]

Each release archive (`.tar.gz`, `.tar.xz`, `.zip`, or a `.deb`'s data archive) is streamed from
GitHub, checked against the SHA-256 GitHub records when it records one, and only the app's code is
kept: `resources/app.asar` and its `app.asar.unpacked/` folder, or an unpacked `resources/app/`.
Electron itself is never written to disk, and nothing is run. Rows already in the output are kept,
so a stopped run picks up where it left off.
"""

import hashlib
import io
import json
import os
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


def keep(name):
    """Where an archive member goes, relative to the app folder, or None to skip it."""
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if ".." in parts:
        return None
    for i, p in enumerate(parts):
        if p.lower() == "resources" and i + 1 < len(parts):
            rest = parts[i + 1:]
            if rest[0] in ("app.asar", "app.asar.unpacked", "app"):
                return "/".join(["resources"] + rest)
    return None


def extract_tar(stream, mode, dest):
    with tarfile.open(fileobj=stream, mode=mode) as t:
        for m in t:
            rel = keep(m.name)
            if rel and m.isreg():
                path = os.path.join(dest, *rel.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as f:
                    shutil.copyfileobj(t.extractfile(m), f)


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
        if name.endswith(".zip"):
            tmp = os.path.join(work, "_download.zip")
            with open(tmp, "wb") as f:
                shutil.copyfileobj(buffered, f)
            with zipfile.ZipFile(tmp) as z:
                for info in z.infolist():
                    rel = keep(info.filename)
                    if rel and not info.is_dir():
                        path = os.path.join(dest, *rel.split("/"))
                        os.makedirs(os.path.dirname(path), exist_ok=True)
                        with z.open(info) as src, open(path, "wb") as f:
                            shutil.copyfileobj(src, f)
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
                for side in ("old", "new"):
                    asar = os.path.join(scratch, side, "resources", "app.asar")
                    sizes[side] = os.path.getsize(asar) if os.path.exists(asar) else None
                row["asar_bytes"] = sizes
                if not any(os.scandir(os.path.join(scratch, "new"))):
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
