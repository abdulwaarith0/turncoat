"""turncoat evaluation harness for PyPI. Runs inside the eval container only (see eval/run.sh).

Phases (each is a separate container run):
  pypi-fetch    network ON, no samples opened: sparse-add the dataset's PyPI compromised
                samples, pick each sample's previous clean release on PyPI, warm turncoat's cache
                with that release's wheel and sdist.
  pypi-analyze  network OFF, read-only data: extract each sample to a noexec tmpfs, find the
                distribution inside it, diff it against its clean predecessor with turncoat
                (offline), record findings, delete it.
  pypi-benign   network ON, no samples opened: diff the latest release of each of the most
                downloaded PyPI projects against the release before it, to measure false alarms.
  pypi-report   no data needed: summarize into /out/RESULTS-pypi.md.

Nothing here executes package code. Samples never leave the container's tmpfs in plain form.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h  # noqa: E402  (shared: extract, git, log, dataset paths)

SAMPLES = "samples/pypi/compromised_lib"
PLAN = os.path.join(h.DATA, "pypi-plan.json")
PROJECTS = os.path.join(h.DATA, "pypi-projects")
TOP_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
TOP_CACHE = os.path.join(h.DATA, "top-pypi-packages.json")
TOP_N = 500
SEVERITIES = h.SEVERITIES
log = h.log


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


# PEP 440, the common forms: N(.N)*[{a|b|rc}N][.postN][.devN]
PEP440 = re.compile(r"^v?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|rc|alpha|beta|c)[-_.]?(\d*))?"
                    r"(?:[-_.]?(?:post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev[-_.]?(\d*))?$", re.I)


def version_key(v):
    m = PEP440.match(v.strip())
    if not m:
        return None
    release = tuple(int(x) for x in m.group(1).split("."))
    release = release + (0,) * (6 - len(release)) if len(release) < 6 else release
    pre_map = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2}
    pre = (pre_map[m.group(2).lower()], int(m.group(3) or 0)) if m.group(2) else (9, 0)
    post = int(m.group(4) or 0) if m.group(4) is not None or "post" in v.lower() else -1
    dev = int(m.group(5) or 0) if m.group(5) is not None or "dev" in v.lower() else 1 << 30
    # A dev release sorts before its pre/final release.
    if m.group(5) is not None and not m.group(2) and post < 0:
        pre = (-1, 0)
    return (release, pre, post, dev)


def is_stable(v):
    m = PEP440.match(v.strip())
    return bool(m) and not m.group(2) and m.group(5) is None and "dev" not in v.lower()


def project(name):
    """PyPI's release list for a project, cached on the data volume."""
    os.makedirs(PROJECTS, exist_ok=True)
    path = os.path.join(PROJECTS, normalize(name) + ".json")
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    try:
        req = urllib.request.Request(f"https://pypi.org/pypi/{normalize(name)}/json",
                                     headers={"User-Agent": "turncoat-eval"})
        with urllib.request.urlopen(req, timeout=60) as r:
            doc = json.load(r)
    except urllib.error.HTTPError as e:
        doc = {"__error": e.code}
    with open(path, "w") as f:
        json.dump(doc, f)
    return doc


def installable(files):
    """A release pip could install: some wheel or sdist that isn't yanked."""
    return any(not f.get("yanked") and (f["filename"].endswith(".whl") or f.get("packagetype") == "sdist")
               for f in files)


def pick_baseline(name, version, malicious):
    """The release a user would upgrade from: the highest earlier release on PyPI that isn't
    known-malicious and can be installed. A stable sample gets the previous stable release;
    pre-releases only for a pre-release sample or when no stable one exists."""
    doc = project(name)
    if "__error" in doc:
        return None, f"PyPI HTTP {doc['__error']}"
    target = version_key(version)
    if target is None:
        return None, "sample version is not PEP 440"
    candidates = []
    for v, files in (doc.get("releases") or {}).items():
        k = version_key(v)
        if k is None or k >= target or v in malicious or not installable(files):
            continue
        candidates.append((k, v))
    if not candidates:
        return None, "no earlier clean release on PyPI"
    stable = [c for c in candidates if is_stable(c[1])]
    return max(stable if is_stable(version) and stable else candidates)[1], None


def list_samples():
    root = os.path.join(h.DATASET, SAMPLES)
    out = []
    for dirname in sorted(os.listdir(root)):
        for version in sorted(os.listdir(os.path.join(root, dirname))):
            vdir = os.path.join(root, dirname, version)
            for zf in sorted(os.listdir(vdir)):
                if zf.endswith(".zip"):
                    m = re.match(r"(\d{4}-\d{2}-\d{2})-", zf)
                    out.append({"name": dirname, "version": version,
                                "discovered": m.group(1) if m else "?",
                                "zip": os.path.relpath(os.path.join(vdir, zf), h.DATASET)})
    return out


def warm(spec):
    """Download (and verify) a release file into turncoat's cache; True if it exists."""
    p = subprocess.run(["turncoat", "diff", spec, spec, "--format", "json"],
                       capture_output=True, text=True)
    return p.returncode != 2, p.stderr.strip()[:200]


def cmd_fetch():
    h.clone_dataset()
    h.git("sparse-checkout", "add", f"/{SAMPLES}/", "/samples/pypi/manifest.json", cwd=h.DATASET)
    with open(os.path.join(h.DATASET, "samples/pypi/manifest.json")) as f:
        manifest = json.load(f)
    samples = list_samples()
    log(f"{len(samples)} PyPI samples")
    for s in samples:
        bad = set(manifest.get(s["name"]) or [])
        s["baseline"], s["skip_reason"] = pick_baseline(s["name"], s["version"], bad)
        if s["baseline"]:
            got = [warm(f"pypi:{s['name']}@{s['baseline']}#{kind}") for kind in ("wheel", "sdist")]
            if not any(ok for ok, _ in got):
                s["skip_reason"] = "baseline fetch failed: " + got[0][1]
                s["baseline"] = None
    with open(PLAN, "w") as f:
        json.dump(samples, f, indent=1)
    ok = sum(1 for s in samples if s["baseline"])
    log(f"plan written: {ok} with a clean baseline, {len(samples) - ok} skipped")


# ------------------------------------------------------------------------------------------
# finding the distribution inside a sample
# ------------------------------------------------------------------------------------------


def extract_nested_zips(dest):
    """Some samples hold the wheel itself (a zip) rather than its contents. Regular files only,
    never outside the target folder."""
    for root, _, files in os.walk(dest):
        for fn in files:
            if not fn.endswith((".zip", ".whl")) or root.endswith(".d"):
                continue
            path = os.path.join(root, fn)
            target = os.path.realpath(path + ".d")
            try:
                with zipfile.ZipFile(path) as zf:
                    if any(i.flag_bits & 1 for i in zf.infolist()):
                        continue
                    for info in zf.infolist():
                        if info.is_dir() or (info.external_attr >> 16) & 0o170000 == 0o120000:
                            continue
                        out = os.path.realpath(os.path.join(target, info.filename))
                        if os.path.commonpath([target, out]) != target:
                            continue
                        os.makedirs(os.path.dirname(out), exist_ok=True)
                        with zf.open(info) as src, open(out, "wb") as f:
                            shutil.copyfileobj(src, f)
            except (zipfile.BadZipFile, OSError):
                continue


def is_distribution(root):
    """Whether the folder is an unpacked wheel or sdist, not just a folder holding one."""
    names = os.listdir(root)
    return "PKG-INFO" in names or any(n.endswith(".dist-info") for n in names)


def find_root(dest, name):
    """The shallowest directory holding the distribution: a `*.dist-info` (wheel) or `PKG-INFO`
    (sdist) for this project, else a `package_info-<name>-*.json` the dataset left beside an
    unpacked package. Source checkouts the dataset keeps under `sources/` don't count."""
    want = normalize(name)
    best = None
    for root, dirs, files in os.walk(dest):
        rel = os.path.relpath(root, dest)
        if "/sources" in "/" + rel or "/.git" in "/" + rel:
            continue
        score = None
        for d in dirs:
            if d.endswith(".dist-info") and normalize(d[:-len(".dist-info")].rsplit("-", 1)[0]) == want:
                score = 0
        if "PKG-INFO" in files and score is None:
            try:
                with open(os.path.join(root, "PKG-INFO"), errors="replace") as f:
                    head = f.read(4096)
                m = re.search(r"^Name:\s*(\S+)", head, re.M)
                if m and normalize(m.group(1)) == want and ".egg-info" not in root:
                    score = 0
            except OSError:
                pass
        if score is None and any(f.startswith(f"package_info-") and f.endswith(".json") for f in files):
            score = 1
        if score is not None:
            key = (score, rel.count(os.sep))
            if best is None or key < best[0]:
                best = (key, root)
    return best[1] if best else None


def clean_copy(root, work, name, version):
    """Copy the distribution out, undoing the dataset's doubled paths (`a/b.py/a/b.py`), and
    give it a synthetic METADATA (name and version only) if it has none. Returns (path, kind,
    notes)."""
    dst = os.path.join(work, "dist")
    notes = []
    doubled = 0
    for dirpath, _, files in os.walk(root):
        for fn in files:
            src = os.path.join(dirpath, fn)
            if os.path.islink(src) or not os.path.isfile(src):
                continue
            rel = os.path.relpath(src, root).split(os.sep)
            if "sources" in rel[:1] or ".git" in rel:
                continue
            n = len(rel)
            if n % 2 == 0 and rel[: n // 2] == rel[n // 2:]:
                rel = rel[: n // 2]
                doubled += 1
            out = os.path.join(dst, *rel)
            if os.path.exists(out):
                continue
            os.makedirs(os.path.dirname(out), exist_ok=True)
            shutil.copyfile(src, out)
    if doubled:
        notes.append(f"undoubled {doubled} paths")
    top = os.listdir(dst) if os.path.isdir(dst) else []
    if any(t.endswith(".dist-info") for t in top):
        return dst, "wheel", notes
    if "PKG-INFO" in top:
        return dst, "sdist", notes
    if "setup.py" in top or "pyproject.toml" in top:
        return dst, "sdist", notes + ["no PKG-INFO"]
    meta = os.path.join(dst, f"{name.replace('-', '_')}-{version}.dist-info", "METADATA")
    os.makedirs(os.path.dirname(meta), exist_ok=True)
    with open(meta, "w") as f:
        f.write(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    return dst, "wheel", notes + ["synthetic METADATA (sample had none)"]


# ------------------------------------------------------------------------------------------
# analyze
# ------------------------------------------------------------------------------------------


def cmd_analyze():
    with open(PLAN) as f:
        plan = json.load(f)
    out_path = os.path.join(h.OUT, "results-pypi.jsonl")
    with open(out_path, "w") as out:
        for s in plan:
            rec = {k: s[k] for k in ("name", "version", "discovered", "baseline", "skip_reason")}
            if s["baseline"]:
                rec.update(analyze_one(s))
            out.write(json.dumps(rec) + "\n")
            log(f"  {s['name']} {s['version']}: {rec.get('status')} {rec.get('max_severity')}")
    log(f"wrote {out_path}")


def analyze_one(s):
    work = tempfile.mkdtemp(dir="/tmp")
    try:
        try:
            h.extract(os.path.join(h.DATASET, s["zip"]), work)
            root = find_root(work, s["name"])
            # Only a sample that is the wheel file itself gets opened further: archives
            # inside a distribution are part of it.
            if not root or not is_distribution(root):
                extract_nested_zips(work)
                root = find_root(work, s["name"])
        except Exception as e:
            return {"status": "extract_error", "error": str(e)[:300]}
        if not root:
            return {"status": "no_distribution"}
        dist, kind, notes = clean_copy(root, tempfile.mkdtemp(dir="/tmp"), s["name"], s["version"])
        t = time.time()
        p = subprocess.run(
            # No `#kind`: turncoat matches the sample's kind and falls back to what the
            # baseline release has.
            ["turncoat", "diff", f"pypi:{s['name']}@{s['baseline']}", dist, "--offline",
             "--format", "json", "--min-severity", "info"], capture_output=True, text=True)
        ms = int((time.time() - t) * 1000)
        if p.returncode == 2:
            return {"status": "turncoat_error", "error": p.stderr.strip()[:300], "ms": ms,
                    "kind": kind, "notes": notes}
        report = json.loads(p.stdout)
        findings = report["findings"]
        top = max((SEVERITIES.index(f["severity"]) for f in findings), default=-1)
        return {
            "status": "ok", "ms": ms, "kind": kind, "notes": notes,
            "max_severity": SEVERITIES[top] if top >= 0 else None,
            "counts": dict(Counter(f["severity"] for f in findings)),
            "findings": [{k: f.get(k) for k in ("severity", "rule", "tier", "file", "line", "message")}
                         for f in findings if SEVERITIES.index(f["severity"]) >= 2][:40],
            "unpacked_version": report["new"]["version"],
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------------------------------------------------------
# benign
# ------------------------------------------------------------------------------------------


def top_projects():
    if not os.path.exists(TOP_CACHE):
        req = urllib.request.Request(TOP_URL, headers={"User-Agent": "turncoat-eval"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
        with open(TOP_CACHE, "wb") as f:
            f.write(data)
    with open(TOP_CACHE) as f:
        doc = json.load(f)
    return [row["project"] for row in doc["rows"][:TOP_N]]


def latest_pair(name):
    """The two newest stable, installable releases."""
    doc = project(name)
    if "__error" in doc:
        return None
    rel = [(version_key(v), v) for v, files in (doc.get("releases") or {}).items()
           if is_stable(v) and version_key(v) and installable(files)]
    rel.sort()
    return (rel[-2][1], rel[-1][1]) if len(rel) >= 2 else None


def cmd_benign():
    names = top_projects()
    with open(PLAN) as f:
        plan = json.load(f)
    pairs, unpaired = [], []
    for name in names:
        pair = latest_pair(name)
        if pair:
            pairs.append((name, *pair))
        else:
            unpaired.append(name)
    log(f"{len(pairs)} clean updates of the {len(names)} most downloaded projects")

    def run(pair):
        name, old, new = pair
        p = subprocess.run(["turncoat", "diff", f"pypi:{name}@{old}..{new}", "--format", "json",
                            "--min-severity", "info"], capture_output=True, text=True,
                           env={**os.environ, "TURNCOAT_CACHE": os.path.join(h.DATA, "pypi-benign-cache")})
        rec = {"name": name, "old": old, "new": new}
        if p.returncode == 2:
            return {**rec, "status": "turncoat_error", "error": p.stderr.strip()[:300]}
        findings = json.loads(p.stdout)["findings"]
        top = max((SEVERITIES.index(f["severity"]) for f in findings), default=-1)
        return {**rec, "status": "ok", "max_severity": SEVERITIES[top] if top >= 0 else None,
                "findings": [{k: f.get(k) for k in ("severity", "rule", "tier", "file", "line", "message")}
                             for f in findings if SEVERITIES.index(f["severity"]) >= 2][:40]}

    with open(os.path.join(h.OUT, "benign-pypi.jsonl"), "w") as out, ThreadPoolExecutor(8) as pool:
        for name in unpaired:
            out.write(json.dumps({"name": name, "status": "no_pair",
                                  "error": "fewer than two stable releases with files"}) + "\n")
        for i, rec in enumerate(pool.map(run, pairs), 1):
            out.write(json.dumps(rec) + "\n")
            if i % 50 == 0:
                log(f"  {i}/{len(pairs)}")
    log("wrote /out/benign-pypi.jsonl")


# ------------------------------------------------------------------------------------------
# report
# ------------------------------------------------------------------------------------------


def cmd_report():
    pct = h.pct
    recs = [json.loads(l) for l in open(os.path.join(h.OUT, "results-pypi.jsonl"))]
    ok = [r for r in recs if r.get("status") == "ok"]
    sev = lambda r: SEVERITIES.index(r["max_severity"]) if r.get("max_severity") else -1
    hit_high = [r for r in ok if sev(r) >= 3]
    hit_med = [r for r in ok if sev(r) >= 2]
    lines = ["# turncoat evaluation: PyPI compromised packages", "",
             "Dataset: DataDog/malicious-software-packages-dataset, `samples/pypi/compromised_lib`",
             "(hijacked releases of real projects). Each sample is diffed against the release a user",
             "would upgrade from: the previous stable release on PyPI that the dataset doesn't list as",
             "malicious, using the same kind of file (wheel or sdist) as the sample. Samples are",
             "extracted copies, not the files PyPI served: the harness finds the distribution inside",
             "each, undoes paths the collection doubled (`a/b.py/a/b.py`), and gives the few that",
             "lost their metadata a synthetic one with the name and version. A sample counts as",
             "detected when turncoat reports a finding at or above the threshold.", "",
             "## Summary", "",
             f"- samples: {len(recs)}",
             f"- analyzed: {len(ok)}",
             f"- skipped: {len(recs) - len(ok)}",
             f"- **detected at HIGH or above: {len(hit_high)}/{len(ok)} ({pct(len(hit_high), len(ok))})**",
             f"- detected at MEDIUM or above: {len(hit_med)}/{len(ok)} ({pct(len(hit_med), len(ok))})", ""]
    skips = Counter(r.get("skip_reason") or r.get("status") for r in recs if r.get("status") != "ok")
    if skips:
        lines += ["Skipped, by reason:", ""] + [f"- {n}: {reason}" for reason, n in skips.most_common()] + [""]
    lines += ["## Every sample", "",
              "| Package | Version | Baseline | File | Max | Top findings |", "|---|---|---|---|---|---|"]
    for r in sorted(recs, key=lambda r: (r["discovered"], r["name"], r["version"])):
        if r.get("status") != "ok":
            lines.append(f"| `{r['name']}` | {r['version']} | {r.get('baseline') or '-'} | - | "
                         f"skipped | {r.get('skip_reason') or r.get('status')} |")
            continue
        top = "; ".join(f"{f['severity']} {f['rule']}" for f in r["findings"][:3]) or "none"
        note = f" ({', '.join(r['notes'])})" if r.get("notes") else ""
        lines.append(f"| `{r['name']}` | {r['version']} | {r['baseline']} | {r['kind']}{note} | "
                     f"{r['max_severity'] or 'none'} | {top} |")
    rules = Counter()
    for r in hit_high:
        rules.update({f["rule"] for f in r["findings"] if SEVERITIES.index(f["severity"]) >= 3})
    lines += ["", "## What fired on detected samples (HIGH+, once per sample)", "",
              "| Rule | Samples |", "|---|---|"] + [f"| `{k}` | {n} |" for k, n in rules.most_common()]

    benign_path = os.path.join(h.OUT, "benign-pypi.jsonl")
    if os.path.exists(benign_path):
        with open(benign_path) as f:
            all_ben = [json.loads(l) for l in f]
        ben = [r for r in all_ben if r.get("status") == "ok"]
        flagged = [r for r in ben if sev(r) >= 3]
        brules = Counter()
        for r in flagged:
            brules.update({f["rule"] for f in r["findings"] if SEVERITIES.index(f["severity"]) >= 3})
        errors = Counter((r.get("error") or "")[:160] for r in all_ben if r.get("status") != "ok")
        lines += ["", "## False alarms on clean updates", "",
                  f"The latest release of each of the {TOP_N} most downloaded PyPI projects",
                  "(hugovk/top-pypi-packages), diffed against the stable release before it.", "",
                  f"- clean updates analyzed: {len(ben)} (not analyzed: {len(all_ben) - len(ben)})",
                  f"- **flagged at HIGH or above: {len(flagged)} ({pct(len(flagged), len(ben))})**",
                  f"- flagged at MEDIUM or above: {sum(sev(r) >= 2 for r in ben)} "
                  f"({pct(sum(sev(r) >= 2 for r in ben), len(ben))})"]
        if brules:
            lines += ["", "| Rule (HIGH+, once per update) | Updates |", "|---|---|"]
            lines += [f"| `{k}` | {n} |" for k, n in brules.most_common()]
        if flagged:
            lines += ["", "Flagged updates:", ""]
            for r in sorted(flagged, key=lambda r: r["name"]):
                f0 = next(f for f in r["findings"] if SEVERITIES.index(f["severity"]) >= 3)
                lines.append(f"- `{r['name']}` {r['old']} -> {r['new']}: {f0['severity']} `{f0['rule']}` "
                             f"{f0.get('file') or ''}")
        if errors:
            lines += ["", "Not analyzed, by reason:", ""] + [f"- {n}: {e}" for e, n in errors.most_common(8)]
    times = sorted(r["ms"] for r in ok)
    if times:
        lines += ["", f"Timing: median {times[len(times) // 2]} ms per diff (offline, release build)."]
    with open(os.path.join(h.OUT, "RESULTS-pypi.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    log("\n".join(lines[:20]))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    {"pypi-fetch": cmd_fetch, "pypi-analyze": cmd_analyze, "pypi-benign": cmd_benign,
     "pypi-report": cmd_report}.get(
        cmd, lambda: sys.exit("usage: harness_pypi.py pypi-fetch|pypi-analyze|pypi-benign|pypi-report"))()
