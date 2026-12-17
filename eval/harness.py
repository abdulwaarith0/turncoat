"""turncoat evaluation harness. Runs inside the eval container only (see eval/run.sh).

Phases (each is a separate container run):
  fetch       network ON, no samples opened: sparse-clone the dataset's npm compromised samples,
              pick each sample's previous clean version from the registry, warm turncoat's cache.
  probe       network OFF: list file names inside a few encrypted zips (nothing is extracted).
  newdeps     network OFF, read-only data: list the dependencies each sample adds over its
              baseline (names and ranges only) into /out/newdeps.json.
  fetch-deps  network ON, no samples opened: warm turncoat's cache with those dependencies, and
              sparse-add the dataset's (encrypted) copies of any that are known malware.
  analyze     network OFF, read-only data: extract each sample to a noexec tmpfs, diff it against
              its clean predecessor with turncoat, record findings, delete it. turncoat's only
              registry is a mirror on the container's loopback (see `Mirror`).
  benign      network ON, no samples opened: diff each clean baseline against the clean version
              before it (~1,000 real updates) to measure false alarms into /out/benign.jsonl.
  report      no data needed: summarize /out/results.jsonl into /out/RESULTS.md.

Nothing here executes package code. Samples never leave the container's tmpfs in plain form.
"""

import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import urllib.parse
import urllib.request
import zipfile
from collections import Counter, defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA = "/data"
OUT = "/out"
DATASET = os.path.join(DATA, "dataset")
DATASET_URL = "https://github.com/DataDog/malicious-software-packages-dataset"
SAMPLES = "samples/npm/compromised_lib"
MALICIOUS = "samples/npm/malicious_intent"
PLAN = os.path.join(DATA, "plan.json")
PACKUMENTS = os.path.join(DATA, "packuments")
OVERLAY = os.path.join(DATA, "overlay.json")
NEWDEPS = os.path.join(OUT, "newdeps.json")
# turncoat's own cache of version lists (abbreviated packuments), filled by fetch-deps.
TC_PACKUMENTS = os.path.join(DATA, "cache", "npm", "packuments")
DEP_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")
PASSWORD = b"infected"
REGISTRY = "https://registry.npmjs.org"
SEVERITIES = ["info", "low", "medium", "high", "critical"]


def log(*a):
    print(*a, flush=True)


# ------------------------------------------------------------------------------------------
# Versions
# ------------------------------------------------------------------------------------------

SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def semver_key(v):
    """Sort key following semver precedence; None if `v` isn't semver."""
    m = SEMVER.match(v)
    if not m:
        return None
    major, minor, patch, pre = m.groups()
    if pre is None:
        pre_key = (1,)  # a release sorts after all its prereleases
    else:
        parts = []
        for p in pre.split("."):
            parts.append((0, int(p), "") if p.isdigit() else (1, 0, p))
        pre_key = (0, tuple(parts))
    return (int(major), int(minor), int(patch), pre_key)


def dataset_dirname(name):
    """npm name to dataset folder name: `@scope/pkg` -> `@scope@pkg`."""
    return name.replace("/", "@", 1) if name.startswith("@") else name


def url_name(name):
    return name.replace("/", "%2f", 1)


def package_name(dirname):
    """Dataset folder name to npm name: `@scope@pkg` -> `@scope/pkg`."""
    if dirname.startswith("@") and "@" in dirname[1:]:
        scope, pkg = dirname[1:].split("@", 1)
        return f"@{scope}/{pkg}"
    return dirname


# ------------------------------------------------------------------------------------------
# fetch
# ------------------------------------------------------------------------------------------


def git(*args, cwd=None):
    subprocess.run(["git", *args], cwd=cwd, check=True)


def clone_dataset():
    if os.path.isdir(os.path.join(DATASET, ".git")):
        log("dataset already cloned")
        return
    log("cloning dataset (sparse: npm compromised samples + manifest only)")
    git("clone", "--depth", "1", "--filter=blob:none", "--no-checkout", DATASET_URL, DATASET)
    git("sparse-checkout", "set", "--no-cone", f"/{SAMPLES}/", "/samples/npm/manifest.json", cwd=DATASET)
    git("checkout", cwd=DATASET)


def packument(name):
    os.makedirs(PACKUMENTS, exist_ok=True)
    path = os.path.join(PACKUMENTS, urllib.parse.quote(name, safe="") + ".json")
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    url = f"{REGISTRY}/{name.replace('/', '%2f')}"
    req = urllib.request.Request(url, headers={"User-Agent": "turncoat-eval", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            doc = json.load(r)
    except urllib.error.HTTPError as e:
        doc = {"__error": e.code}
    with open(path, "w") as f:
        json.dump(doc, f)
    return doc


def list_samples():
    root = os.path.join(DATASET, SAMPLES)
    out = []
    for dirname in sorted(os.listdir(root)):
        for version in sorted(os.listdir(os.path.join(root, dirname))):
            vdir = os.path.join(root, dirname, version)
            for zf in sorted(os.listdir(vdir)):
                if zf.endswith(".zip"):
                    m = re.match(r"(\d{4}-\d{2}-\d{2})-", zf)
                    out.append({
                        "name": package_name(dirname),
                        "version": version,
                        "discovered": m.group(1) if m else "?",
                        "zip": os.path.relpath(os.path.join(vdir, zf), DATASET),
                    })
    return out


def pick_baseline(sample, malicious_versions):
    """The version a user would upgrade from: the highest earlier registry version that isn't
    known-malicious. For a stable release that is the previous stable release (`^` ranges skip
    prereleases, so users are not on `1.2.3-alpha.0` when `1.2.3` comes out); prereleases are
    used only for a prerelease sample or when no earlier stable version exists. npm's
    `0.0.1-security` placeholders never count: they mean the package was removed as malware."""
    doc = packument(sample["name"])
    if "__error" in doc:
        return None, f"registry HTTP {doc['__error']}"
    target = semver_key(sample["version"])
    if target is None:
        return None, "sample version is not semver"
    candidates = []
    for v in doc.get("versions", {}):
        k = semver_key(v)
        if k is None or k >= target or v in malicious_versions or v.startswith("0.0.1-security"):
            continue
        candidates.append((k, v))
    if not candidates:
        return None, "no earlier clean version on the registry"
    stable = [c for c in candidates if c[0][3] == (1,)]
    sample_is_stable = target[3] == (1,)
    return max(stable if sample_is_stable and stable else candidates)[1], None


def cmd_fetch():
    clone_dataset()
    with open(os.path.join(DATASET, "samples/npm/manifest.json")) as f:
        manifest = json.load(f)
    samples = list_samples()
    log(f"{len(samples)} samples")
    for i, s in enumerate(samples, 1):
        bad = manifest.get(s["name"]) or []
        s["baseline"], s["skip_reason"] = pick_baseline(s, set(bad))
        if s["baseline"]:
            # Warm turncoat's own cache (metadata + verified tarball) for the offline phase.
            spec = f"npm:{s['name']}@{s['baseline']}"
            p = subprocess.run(["turncoat", "diff", spec, spec, "--format", "json"],
                               capture_output=True, text=True)
            if p.returncode == 2:
                s["skip_reason"] = "baseline fetch failed: " + p.stderr.strip()[:200]
                s["baseline"] = None
        if i % 50 == 0:
            log(f"  {i}/{len(samples)}")
    with open(PLAN, "w") as f:
        json.dump(samples, f, indent=1)
    ok = sum(1 for s in samples if s["baseline"])
    log(f"plan written: {ok} with a clean baseline, {len(samples) - ok} skipped")
    for reason, n in Counter(s["skip_reason"] for s in samples if not s["baseline"]).most_common():
        log(f"  skipped {n}: {reason}")


# ------------------------------------------------------------------------------------------
# newdeps / fetch-deps
# ------------------------------------------------------------------------------------------


def deps_of(manifest):
    out = {}
    for field in DEP_FIELDS:
        m = manifest.get(field)
        if isinstance(m, dict):
            out.update({k: v for k, v in m.items() if isinstance(k, str) and isinstance(v, str)})
    return out


def cmd_newdeps():
    """Offline: which dependencies does each sample add over its baseline? Names and ranges only."""
    with open(PLAN) as f:
        plan = json.load(f)
    result = {}
    for i, s in enumerate(plan, 1):
        if not s["baseline"]:
            continue
        with open(os.path.join(PACKUMENTS, urllib.parse.quote(s["name"], safe="") + ".json")) as f:
            base = deps_of(json.load(f)["versions"][s["baseline"]])
        work = tempfile.mkdtemp(dir="/tmp")
        try:
            extract(os.path.join(DATASET, s["zip"]), work)
            root = package_root(work)
            if root:
                with open(os.path.join(root, "package.json"), encoding="utf-8", errors="replace") as f:
                    manifest = json.load(f)
                new = {k: v for k, v in deps_of(manifest).items() if k not in base}
                if new:
                    result[f"{s['name']}@{s['version']}"] = new
        except Exception as e:  # a broken sample is reported by analyze, not here
            log(f"  {s['name']}@{s['version']}: {str(e)[:120]}")
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if i % 100 == 0:
            log(f"  {i}/{len(plan)}")
    with open(NEWDEPS, "w") as f:
        json.dump(result, f, indent=1, sort_keys=True)
    names = {n for deps in result.values() for n in deps}
    log(f"{len(result)} samples add dependencies; {len(names)} distinct names")


def cmd_fetch_deps():
    """Network: warm turncoat's cache with every new dependency (version list + the tarball npm
    would pick), and sparse-add the dataset's copies of any that are known malware."""
    with open(NEWDEPS) as f:
        newdeps = json.load(f)
    pairs = sorted({(n, spec) for deps in newdeps.values() for n, spec in deps.items()})
    empty = tempfile.mkdtemp(dir="/tmp")
    with open(os.path.join(empty, "package.json"), "w") as f:
        json.dump({"name": "empty", "version": "0.0.0"}, f)
    outcomes = Counter()
    for i, (name, spec) in enumerate(pairs, 1):
        d = tempfile.mkdtemp(dir="/tmp")
        with open(os.path.join(d, "package.json"), "w") as f:
            json.dump({"name": "warm", "version": "1.0.0", "dependencies": {name: spec}}, f)
        p = subprocess.run(["turncoat", "diff", empty, d, "--format", "json", "--min-severity", "info"],
                           capture_output=True, text=True)
        shutil.rmtree(d, ignore_errors=True)
        if p.returncode == 2:
            outcomes["turncoat error"] += 1
            continue
        rules = {f["rule"] for f in json.loads(p.stdout)["findings"]}
        if "npm.dependency.not-inspected" in rules:
            outcomes["not inspected"] += 1
        elif "npm.dependency.taken-down" in rules:
            outcomes["taken down by npm"] += 1
        elif "npm.dependency.added-unregistered" in rules:
            outcomes["git or URL (not fetched)"] += 1
        else:
            outcomes["inspected"] += 1
        if i % 50 == 0:
            log(f"  {i}/{len(pairs)}")
    log(f"{len(pairs)} (name, range) pairs: " + ", ".join(f"{n} {k}" for k, n in outcomes.most_common()))

    # The dataset's copies of malicious dependencies (npm has removed the originals).
    listed = subprocess.run(["git", "ls-tree", "--name-only", "HEAD", MALICIOUS + "/"], cwd=DATASET,
                            capture_output=True, text=True, check=True).stdout.split()
    known = {os.path.basename(p) for p in listed}
    wanted = sorted({n for n, _ in pairs if dataset_dirname(n) in known})
    if wanted:
        git("sparse-checkout", "add", *[f"/{MALICIOUS}/{dataset_dirname(n)}/" for n in wanted], cwd=DATASET)
    overlay = []
    for n in wanted:
        for root, _, files in os.walk(os.path.join(DATASET, MALICIOUS, dataset_dirname(n))):
            overlay += [{"name": n, "zip": os.path.relpath(os.path.join(root, fn), DATASET)}
                        for fn in sorted(files) if fn.endswith(".zip")]
    with open(OVERLAY, "w") as f:
        json.dump(overlay, f, indent=1)
    log(f"dataset copies of malicious dependencies: {len(overlay)} zips for {len(wanted)} names: "
        + ", ".join(wanted))


# ------------------------------------------------------------------------------------------
# benign
# ------------------------------------------------------------------------------------------


def cmd_benign():
    """False alarms: each distinct clean baseline diffed against the clean version before it.
    Both sides are registry versions the dataset doesn't list as malicious; no sample is opened."""
    with open(os.path.join(DATASET, "samples/npm/manifest.json")) as f:
        manifest = json.load(f)
    with open(PLAN) as f:
        plan = json.load(f)
    pairs = []
    for name, base in sorted({(s["name"], s["baseline"]) for s in plan if s["baseline"]}):
        prior, _ = pick_baseline({"name": name, "version": base}, set(manifest.get(name) or []))
        if prior:
            pairs.append((name, prior, base))
    log(f"{len(pairs)} clean updates")

    def run(pair):
        name, old, new = pair
        # Own cache: version lists fetched here must not change what the analyze mirror serves.
        p = subprocess.run(["turncoat", "diff", f"npm:{name}@{old}..{new}", "--format", "json",
                            "--min-severity", "info"], capture_output=True, text=True,
                           env={**os.environ, "TURNCOAT_CACHE": os.path.join(DATA, "benign-cache")})
        rec = {"name": name, "old": old, "new": new}
        if p.returncode == 2:
            return {**rec, "status": "turncoat_error", "error": p.stderr.strip()[:300]}
        findings = json.loads(p.stdout)["findings"]
        top = max((SEVERITIES.index(f["severity"]) for f in findings), default=-1)
        return {**rec, "status": "ok", "max_severity": SEVERITIES[top] if top >= 0 else None,
                "findings": [{k: f.get(k) for k in ("severity", "rule", "tier", "file", "line", "message")}
                             for f in findings if SEVERITIES.index(f["severity"]) >= 3][:40]}

    with open(os.path.join(OUT, "benign.jsonl"), "w") as out, ThreadPoolExecutor(8) as pool:
        for i, rec in enumerate(pool.map(run, pairs), 1):
            out.write(json.dumps(rec) + "\n")
            if i % 100 == 0:
                log(f"  {i}/{len(pairs)}")
    log("wrote /out/benign.jsonl")


# ------------------------------------------------------------------------------------------
# mirror
# ------------------------------------------------------------------------------------------


def pack(root):
    """npm-style tarball (`package/...`, regular files only) of an extracted package, in memory."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for dirpath, _, files in os.walk(root):
            for fn in sorted(files):
                path = os.path.join(dirpath, fn)
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                t.add(path, arcname="package/" + os.path.relpath(path, root), recursive=False)
    return buf.getvalue()


class Mirror:
    """A registry on 127.0.0.1 for turncoat inside the offline analyze container.

    Version lists come from turncoat's own cache (fetch-deps saved them from the real registry).
    For dependencies npm has since removed as malware, the dataset's copies are added back as
    versions, served from memory, and npm's `0.0.1-security` placeholders are dropped: the
    registry as it was while the attack was live. Anything else is a 404.
    """

    def __init__(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.versions = defaultdict(dict)  # name -> version -> metadata
        self.tarballs = {}  # path -> bytes
        self._load_overlay()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _load_overlay(self):
        if not os.path.exists(OVERLAY):
            return
        with open(OVERLAY) as f:
            entries = json.load(f)
        for e in entries:
            work = tempfile.mkdtemp(dir="/tmp")
            try:
                extract(os.path.join(DATASET, e["zip"]), work)
                root = package_root(work)
                with open(os.path.join(root, "package.json"), encoding="utf-8", errors="replace") as f:
                    manifest = json.load(f)
                version = manifest.get("version")
                if manifest.get("name") != e["name"] or not isinstance(version, str):
                    log(f"  overlay: {e['zip']} is not {e['name']}, skipped")
                    continue
                tgz = pack(root)
                path = f"/-/overlay/{hashlib.sha256(tgz).hexdigest()}.tgz"
                self.tarballs[path] = tgz
                meta = {k: manifest[k] for k in ("name", "version", *DEP_FIELDS) if k in manifest}
                meta["dist"] = {
                    "tarball": self.url + path,
                    "integrity": "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode(),
                }
                self.versions[e["name"]][version] = meta
            except Exception as ex:
                log(f"  overlay: {e['zip']}: {str(ex)[:120]}")
            finally:
                shutil.rmtree(work, ignore_errors=True)
        log(f"mirror: {sum(len(v) for v in self.versions.values())} dataset versions of "
            f"{len(self.versions)} removed dependencies: "
            + ", ".join(f"{n} {sorted(v)}" for n, v in sorted(self.versions.items())))

    def packument(self, name):
        if name.count("/") > 1 or ".." in name or "\\" in name:
            return None
        path = os.path.join(TC_PACKUMENTS, url_name(name) + ".json")
        doc = None
        if os.path.exists(path):
            with open(path) as f:
                doc = json.load(f)
        extra = self.versions.get(name)
        if extra:
            doc = doc or {"name": name}
            versions = {v: m for v, m in (doc.get("versions") or {}).items()
                        if not v.startswith("0.0.1-security")}
            versions.update(extra)
            doc["versions"] = versions
            semver = [v for v in versions if semver_key(v)]
            doc["dist-tags"] = {"latest": max(semver, key=semver_key)} if semver else {}
        return doc

    def _handler(self):
        mirror = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = mirror.tarballs.get(self.path)
                if body is None and not self.path.startswith("/-/"):
                    doc = mirror.packument(urllib.parse.unquote(self.path[1:]))
                    body = json.dumps(doc).encode() if doc else None
                if body is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        return Handler


# ------------------------------------------------------------------------------------------
# probe / extraction
# ------------------------------------------------------------------------------------------


def cmd_probe(count=5):
    with open(PLAN) as f:
        plan = json.load(f)
    picks = {}
    for s in plan:  # one per discovery date, to see every packaging style
        picks.setdefault(s["discovered"], s)
    for s in list(picks.values())[: int(count)]:
        path = os.path.join(DATASET, s["zip"])
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            enc = {("aes" if i.compress_type == 99 else "zipcrypto") for i in infos if i.flag_bits & 1}
            log(f"{s['zip']}  ({len(infos)} entries, encryption: {enc or 'none'})")
            for i in infos[:8]:
                log(f"    {i.filename}  {i.file_size}")


def extract(zip_path, dest):
    """Decrypt the sample zip into `dest`. Uses 7z, which handles both ZipCrypto and AES."""
    p = subprocess.run(["7zz", "x", "-y", "-snl-", f"-p{PASSWORD.decode()}", f"-o{dest}", zip_path],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError("7z: " + (p.stderr or p.stdout).strip()[-300:])
    # Some samples hold the npm tarball rather than its contents.
    for root, _, files in os.walk(dest):
        for fn in files:
            if fn.endswith(".tgz") or fn.endswith(".tar.gz"):
                safe_untar(os.path.join(root, fn), os.path.join(root, fn + ".d"))


def safe_untar(path, dest):
    """Extract regular files and directories only, never outside `dest`, never links or devices.
    (Python 3.11.2 has no tarfile `data` filter, so do it by hand.)"""
    import tarfile
    base = os.path.realpath(dest)
    os.makedirs(base, exist_ok=True)
    with tarfile.open(path) as t:
        for m in t:
            if not (m.isreg() or m.isdir()):
                continue
            target = os.path.realpath(os.path.join(base, m.name))
            if os.path.commonpath([base, target]) != base:
                continue
            if m.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = t.extractfile(m)
            with open(target, "wb") as f:
                shutil.copyfileobj(src, f)


def package_root(dest):
    """Shallowest directory containing a package.json."""
    best = None
    for root, _, files in os.walk(dest):
        if "package.json" in files:
            depth = root.count(os.sep)
            if best is None or depth < best[0]:
                best = (depth, root)
    return best[1] if best else None


# ------------------------------------------------------------------------------------------
# analyze
# ------------------------------------------------------------------------------------------


def cmd_analyze():
    with open(PLAN) as f:
        plan = json.load(f)
    mirror = Mirror()
    out_path = os.path.join(OUT, "results.jsonl")
    with open(out_path, "w") as out:
        for i, s in enumerate(plan, 1):
            rec = {k: s[k] for k in ("name", "version", "discovered", "baseline", "skip_reason")}
            if s["baseline"]:
                rec.update(analyze_one(s, mirror.url))
            out.write(json.dumps(rec) + "\n")
            if i % 50 == 0:
                log(f"  {i}/{len(plan)}")
    log(f"wrote {out_path}")


def analyze_one(s, registry):
    work = tempfile.mkdtemp(dir="/tmp")
    try:
        try:
            extract(os.path.join(DATASET, s["zip"]), work)
        except Exception as e:
            return {"status": "extract_error", "error": str(e)[:300]}
        root = package_root(work)
        if not root:
            return {"status": "no_package_json"}
        t = time.time()
        # Not --offline: new dependencies are looked up in the mirror. The baseline comes from
        # turncoat's cache, and the container has no network beyond loopback either way.
        p = subprocess.run(
            ["turncoat", "diff", f"npm:{s['name']}@{s['baseline']}", root,
             "--format", "json", "--min-severity", "info"],
            capture_output=True, text=True, env={**os.environ, "TURNCOAT_NPM_REGISTRY": registry})
        ms = int((time.time() - t) * 1000)
        if p.returncode == 2:
            return {"status": "turncoat_error", "error": p.stderr.strip()[:300], "ms": ms}
        report = json.loads(p.stdout)
        findings = report["findings"]
        top = max((SEVERITIES.index(f["severity"]) for f in findings), default=-1)
        return {
            "status": "ok",
            "ms": ms,
            "max_severity": SEVERITIES[top] if top >= 0 else None,
            "counts": dict(Counter(f["severity"] for f in findings)),
            # Findings at medium and above, compact, for the misses/hits analysis.
            "findings": [
                {k: f.get(k) for k in ("severity", "rule", "tier", "file", "line", "message")}
                for f in findings if SEVERITIES.index(f["severity"]) >= 2
            ][:40],
            "unpacked_version": report["new"]["version"],
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------------------------------------------------------
# report
# ------------------------------------------------------------------------------------------


def cmd_report():
    recs = [json.loads(l) for l in open(os.path.join(OUT, "results.jsonl"))]
    ok = [r for r in recs if r.get("status") == "ok"]
    sev = lambda r: SEVERITIES.index(r["max_severity"]) if r["max_severity"] else -1
    hit_high = [r for r in ok if sev(r) >= 3]
    hit_med = [r for r in ok if sev(r) >= 2]

    lines = ["# turncoat evaluation: npm compromised packages", ""]
    lines += [
        "Dataset: DataDog/malicious-software-packages-dataset, `samples/npm/compromised_lib`",
        "(hijacked versions of real packages). Each sample is diffed against the version a user",
        "would upgrade from: the previous stable release on the registry (prereleases only for a",
        "prerelease sample or when no stable one exists) that the dataset doesn't list as",
        "malicious; npm's `0.0.1-security` placeholders never count. A sample counts as",
        "detected when turncoat reports a finding at or above the threshold; HIGH is the default",
        "`--fail-on`, so it is the headline number.",
        "",
        "## Summary",
        "",
        f"- samples: {len(recs)}",
        f"- analyzed: {len(ok)}",
        f"- skipped (no clean baseline or extraction problem): {len(recs) - len(ok)}",
        f"- **detected at HIGH or above: {len(hit_high)}/{len(ok)} ({pct(len(hit_high), len(ok))})**",
        f"- detected at MEDIUM or above: {len(hit_med)}/{len(ok)} ({pct(len(hit_med), len(ok))})",
        "",
    ]
    skips = Counter(r.get("skip_reason") or r.get("status") for r in recs if r.get("status") != "ok")
    if skips:
        lines += ["Skipped, by reason:", ""]
        lines += [f"- {n}: {reason}" for reason, n in skips.most_common()]
        lines.append("")

    # Per discovery date (a proxy for campaign), so one huge wave can't dominate the picture.
    waves = defaultdict(list)
    for r in ok:
        waves[r["discovered"]].append(r)
    lines += ["## By discovery date (campaign proxy)", "",
              "| Discovered | Analyzed | HIGH+ | MEDIUM+ |", "|---|---|---|---|"]
    for d in sorted(waves):
        rs = waves[d]
        h = sum(1 for r in rs if sev(r) >= 3)
        m = sum(1 for r in rs if sev(r) >= 2)
        lines.append(f"| {d} | {len(rs)} | {h} ({pct(h, len(rs))}) | {m} ({pct(m, len(rs))}) |")
    wave_rates = [sum(1 for r in rs if sev(r) >= 3) / len(rs) for rs in waves.values()]
    lines += ["", f"Mean per-wave detection at HIGH+: {pct(sum(wave_rates), len(wave_rates))} "
              f"over {len(wave_rates)} waves.", ""]

    rules = Counter()
    for r in hit_high:
        rules.update({f["rule"] for f in r["findings"] if SEVERITIES.index(f["severity"]) >= 3})
    lines += ["## What fired on detected samples (HIGH+, once per sample)", "",
              "| Rule | Samples |", "|---|---|"]
    lines += [f"| `{rule}` | {n} |" for rule, n in rules.most_common()]

    # New dependencies: what the sample adds, and whether looking inside them mattered.
    dep_rule = lambda f: f["rule"].startswith("dependency.") or f["rule"] == "npm.dependency.taken-down"
    via_dep = [r for r in hit_high if any(dep_rule(f) and SEVERITIES.index(f["severity"]) >= 3
                                          for f in r["findings"])]
    only_dep = [r for r in via_dep if all(dep_rule(f) for f in r["findings"]
                                          if SEVERITIES.index(f["severity"]) >= 3)]
    newdeps_path = os.path.join(OUT, "newdeps.json")
    if os.path.exists(newdeps_path):
        with open(newdeps_path) as f:
            adding = len(json.load(f))
        lines += ["", "## New dependencies", "",
                  f"- samples that add at least one dependency: {adding}",
                  f"- detected at HIGH through a new dependency's install-time behavior: {len(via_dep)}",
                  f"- of those, detected *only* that way: {len(only_dep)}"]

    benign_path = os.path.join(OUT, "benign.jsonl")
    if os.path.exists(benign_path):
        with open(benign_path) as f:
            ben = [r for r in map(json.loads, f) if r.get("status") == "ok"]
        flagged = [r for r in ben if r["max_severity"] and SEVERITIES.index(r["max_severity"]) >= 3]
        brules = Counter()
        for r in flagged:
            brules.update({f["rule"] for f in r["findings"]})
        lines += ["", "## False alarms on clean updates", "",
                  "Each clean baseline diffed against the clean version before it (both from the",
                  "registry, neither listed as malicious). Some of these HIGHs are real changes worth a",
                  "look (a new install script is one); this counts them all as alarms.", "",
                  f"- clean updates: {len(ben)}",
                  f"- **flagged at HIGH or above: {len(flagged)} ({pct(len(flagged), len(ben))})**", "",
                  "| Rule (HIGH+, once per update) | Updates |", "|---|---|"]
        lines += [f"| `{rule}` | {n} |" for rule, n in brules.most_common()]

    misses = [r for r in ok if sev(r) < 3]
    lines += ["", "## Missed at HIGH", ""]
    if misses:
        lines += ["| Package | Version | Baseline | Discovered | Max | Findings (MEDIUM+) |", "|---|---|---|---|---|---|"]
        for r in sorted(misses, key=lambda r: (r["discovered"], r["name"])):
            fs = "; ".join(f"{f['severity']} {f['rule']}" for f in r["findings"][:4]) or "none"
            lines.append(f"| `{r['name']}` | {r['version']} | {r['baseline']} | {r['discovered']} | "
                         f"{r['max_severity'] or 'none'} | {fs} |")
    else:
        lines.append("None.")
    times = sorted(r["ms"] for r in ok)
    if times:
        lines += ["", f"Timing: median {times[len(times) // 2]} ms, p95 {times[int(len(times) * .95)]} ms "
                      "per diff (offline, release build)."]
    with open(os.path.join(OUT, "RESULTS.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    log("\n".join(lines[:22]))


def pct(a, b):
    return f"{100 * a / b:.1f}%" if b else "n/a"


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    {"fetch": cmd_fetch, "probe": lambda: cmd_probe(*sys.argv[2:]), "newdeps": cmd_newdeps,
     "fetch-deps": cmd_fetch_deps, "analyze": cmd_analyze, "benign": cmd_benign,
     "report": cmd_report}.get(
        cmd, lambda: sys.exit("usage: harness.py fetch|probe|newdeps|fetch-deps|analyze|benign|report"))()
