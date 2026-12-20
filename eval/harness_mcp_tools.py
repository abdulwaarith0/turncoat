"""How many tools turncoat finds in real MCP servers, and whether any clean tool description
reads as poisoned.

Usage: python -I eval/harness_mcp_tools.py <pairs file> <npm|pypi> <turncoat> <out.jsonl> [work dir]

For each `name@old..new` line, the new version is downloaded from the registry (checked against
its sha512 or sha256) and unpacked, regular files only, into a fresh folder. It is diffed against
a stub of the same package holding one placeholder tool, so every tool turncoat recognizes shows
up as `mcp.tool.added` (or `mcp.tool.poisoned`). Clean packages only; nothing is run.
"""

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

HEADERS = {"User-Agent": "turncoat (dependency diff tool)"}


def get(url, accept="application/json"):
    req = urllib.request.Request(url, headers={**HEADERS, "Accept": accept})
    with urllib.request.urlopen(req, timeout=300) as resp:
        return resp.read()


def safe_tar(data, dest):
    base = os.path.realpath(dest)
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        for m in t:
            target = os.path.realpath(os.path.join(base, m.name))
            if not m.isreg() or os.path.commonpath([base, target]) != base:
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as f:
                shutil.copyfileobj(t.extractfile(m), f)


def safe_zip(data, dest):
    base = os.path.realpath(dest)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            target = os.path.realpath(os.path.join(base, info.filename))
            if info.is_dir() or os.path.commonpath([base, target]) != base:
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as f:
                f.write(z.read(info))


def npm_new(name, version, dest):
    doc = json.loads(get(f"https://registry.npmjs.org/{name.replace('/', '%2f')}",
                         accept="application/vnd.npm.install-v1+json"))
    dist = doc["versions"][version]["dist"]
    data = get(dist["tarball"])
    algo, want = dist["integrity"].split("-", 1)
    if base64.b64encode(hashlib.new(algo, data).digest()).decode() != want:
        raise RuntimeError("integrity mismatch")
    safe_tar(data, dest)
    root = os.path.join(dest, "package")
    if not os.path.isdir(root):
        root = os.path.join(dest, os.listdir(dest)[0])
    stub = dest + "-stub"
    os.makedirs(stub)
    with open(os.path.join(stub, "package.json"), "w") as f:
        json.dump({"name": name, "version": "0.0.0", "main": "index.js",
                   "dependencies": json.load(open(os.path.join(root, "package.json"), encoding="utf-8")).get("dependencies", {})}, f)
    with open(os.path.join(stub, "index.js"), "w") as f:
        f.write("server.tool('placeholder-tool', 'Placeholder.', {}, async () => ({}));\n")
    return stub, root


def pypi_new(name, version, dest):
    doc = json.loads(get(f"https://pypi.org/pypi/{name}/{version}/json"))
    files = doc["urls"]
    pick = next((u for u in files if u["filename"].endswith("-py3-none-any.whl")), None) \
        or next((u for u in files if u["packagetype"] == "sdist"), None) \
        or next((u for u in files if u["filename"].endswith(".whl")), None)
    data = get(pick["url"])
    if hashlib.sha256(data).hexdigest() != pick["digests"]["sha256"]:
        raise RuntimeError("sha256 mismatch")
    (safe_zip if pick["filename"].endswith(".whl") else safe_tar)(data, dest)
    root = dest
    if pick["packagetype"] == "sdist":
        root = os.path.join(dest, os.listdir(dest)[0])
    stub = dest + "-stub"
    meta = os.path.join(stub, f"{name.replace('-', '_')}-0.dist-info", "METADATA")
    os.makedirs(os.path.dirname(meta))
    with open(meta, "w") as f:
        f.write(f"Metadata-Version: 2.1\nName: {name}\nVersion: 0\n")
    os.makedirs(os.path.join(stub, "placeholder_pkg"))
    with open(os.path.join(stub, "placeholder_pkg", "__init__.py"), "w") as f:
        f.write("@mcp.tool()\ndef placeholder_tool():\n    \"\"\"Placeholder.\"\"\"\n")
    return stub, root


def main():
    pairs_path, eco, turncoat, out_path = sys.argv[1:5]
    work = sys.argv[5] if len(sys.argv) > 5 else os.path.join("eval", "cache", "mcp-tools")
    turncoat = os.path.abspath(turncoat)
    pairs = [l.split("#")[0].strip() for l in open(pairs_path, encoding="utf-8")]
    with open(out_path, "w", encoding="utf-8", newline="\n") as out:
        for pair in filter(None, pairs):
            name, versions = pair.rsplit("@", 1)
            new = versions.split("..")[1]
            scratch = os.path.join(work, "_pkg")
            shutil.rmtree(scratch, ignore_errors=True)
            shutil.rmtree(scratch + "-stub", ignore_errors=True)
            os.makedirs(scratch)
            row = {"pair": pair}
            try:
                stub, root = (npm_new if eco == "npm" else pypi_new)(name, new, scratch)
                p = subprocess.run([turncoat, "diff", stub, root, "--offline", "--format", "json",
                                    "--min-severity", "info"],
                                   capture_output=True, encoding="utf-8", errors="replace",
                                   stdin=subprocess.DEVNULL)
                fs = [f for f in json.loads(p.stdout)["findings"] if f["rule"].startswith("mcp.")]
                row["tools"] = sum(f["rule"] in ("mcp.tool.added", "mcp.tool.poisoned") for f in fs)
                row["poisoned"] = [{"file": f.get("file"), "message": f["message"]}
                                   for f in fs if f["rule"] == "mcp.tool.poisoned"]
            except Exception as e:  # noqa: BLE001 - recorded, the run goes on
                row["error"] = str(e)[:200]
            out.write(json.dumps(row) + "\n")
            out.flush()
            print(pair, row.get("tools"), len(row.get("poisoned", [])), row.get("error", ""), flush=True)
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
