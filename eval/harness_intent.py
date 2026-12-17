"""turncoat evaluation on PyPI packages that were malicious from their first release. Runs inside
the eval container only (see eval/run.sh).

The dataset's `samples/pypi/malicious_intent` holds packages published to do harm: typosquats,
dependency-confusion probes, stealers. They have no clean release to diff against, so each is
checked the way `turncoat inspect` checks a package before it is added: what it runs as it
arrives (setup.py, `.pth` files, and what those reach). The harness also records what each runs
when imported (diffed against an empty package), which `inspect` leaves out, and measures both
views on the latest release of the most downloaded projects to see what they cost in false
alarms.

Phases (each is a separate container run):
  intent-fetch    network ON, no samples opened: sparse-add the earliest version of each package.
  intent-analyze  network OFF, read-only data: extract each sample to a noexec tmpfs, find the
                  distribution, inspect it (offline), record findings, delete it.
  intent-benign   network ON, no samples opened: the same two views on clean popular releases.
  intent-report   no data needed: summarize into /out/RESULTS-intent.md.

Nothing here executes package code. Samples never leave the container's tmpfs in plain form.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h  # noqa: E402
import harness_pypi as hp  # noqa: E402

SAMPLES = "samples/pypi/malicious_intent"
PLAN = os.path.join(h.DATA, "intent-plan.json")
RESULTS = "results-intent.jsonl"
BENIGN = "benign-intent.jsonl"
SEVERITIES = h.SEVERITIES
log = h.log


def sev(name):
    return SEVERITIES.index(name) if name else -1


# ------------------------------------------------------------------------------------------
# fetch
# ------------------------------------------------------------------------------------------


def cmd_fetch():
    h.clone_dataset()
    listing = subprocess.run(["git", "ls-tree", "-r", "--name-only", "HEAD", SAMPLES],
                             cwd=h.DATASET, capture_output=True, text=True, check=True).stdout
    by_package = {}
    for path in listing.splitlines():
        if not path.endswith(".zip"):
            continue
        parts = path[len(SAMPLES) + 1:].split("/")
        name = parts[0]
        version = parts[1] if len(parts) == 3 else None
        by_package.setdefault(name, []).append((version, path))
    plan = []
    for name, entries in sorted(by_package.items()):
        # The earliest version in the dataset: the package's first malicious release, or as
        # close to it as the dataset has. Versions that aren't PEP 440 sort last.
        def key(e):
            k = hp.version_key(e[0]) if e[0] else None
            return (k is None, k or (), e[1])
        version, path = min(entries, key=key)
        plan.append({"name": name, "version": version, "versions_in_dataset": len(entries),
                     "zip": path, "discovered": os.path.basename(path)[:10]})
    log(f"{len(plan)} packages, {sum(p['versions_in_dataset'] for p in plan)} samples in all")
    for i in range(0, len(plan), 200):
        h.git("sparse-checkout", "add", *[f"/{p['zip']}" for p in plan[i:i + 200]], cwd=h.DATASET)
    missing = [p for p in plan if not os.path.exists(os.path.join(h.DATASET, p["zip"]))]
    with open(PLAN, "w") as f:
        json.dump(plan, f, indent=1)
    log(f"plan written: {len(plan)} samples ({len(missing)} not checked out)")


# ------------------------------------------------------------------------------------------
# analyze
# ------------------------------------------------------------------------------------------


def find_any_root(work, name):
    """A distribution for `name` (see harness_pypi.find_root), else the shallowest folder with a
    setup.py or pyproject.toml, else the shallowest folder with Python files."""
    root = hp.find_root(work, name)
    if root:
        return root, None
    for marker in (("setup.py", "pyproject.toml"), None):
        best = None
        for d, _, files in os.walk(work):
            if "/sources" in d or "/.git" in d:
                continue
            hit = any(f in marker for f in files) if marker else any(f.endswith(".py") for f in files)
            if hit and (best is None or d.count(os.sep) < best.count(os.sep)):
                best = d
        if best:
            return best, "no metadata; used the folder with " + ("setup.py" if marker else "Python files")
    return None, None


def empty_package(work, name):
    """A package with only its name: diffed against it, everything a package does is new."""
    dist = tempfile.mkdtemp(dir=work)
    meta = os.path.join(dist, f"{name.replace('-', '_')}-0.dist-info", "METADATA")
    os.makedirs(os.path.dirname(meta))
    with open(meta, "w") as f:
        f.write(f"Metadata-Version: 2.1\nName: {name}\nVersion: 0\n")
    return dist


def views(target, work, extra_env=None, offline=True):
    """The two views of one package: `inspect --strict` (what runs as it arrives) and a diff
    against an empty package, kept to import-time findings (what runs when imported)."""
    env = {**os.environ, **(extra_env or {})}
    flags = ["--format", "json", "--min-severity", "info"] + (["--offline"] if offline else [])
    t = time.time()
    p = subprocess.run(["turncoat", "inspect", target, "--strict", *flags],
                       capture_output=True, text=True, env=env)
    ms = int((time.time() - t) * 1000)
    if p.returncode == 2:
        return {"status": "turncoat_error", "error": p.stderr.strip()[:300]}
    report = json.loads(p.stdout)
    install = report["findings"]
    q = subprocess.run(["turncoat", "diff", empty_package(work, report["new"]["name"]), target, *flags],
                       capture_output=True, text=True, env=env)
    if q.returncode == 2:
        return {"status": "turncoat_error", "error": "import view: " + q.stderr.strip()[:300]}
    imported = [f for f in json.loads(q.stdout)["findings"] if f.get("tier") == "T1"]
    keep = lambda fs: [{k: f.get(k) for k in ("severity", "rule", "tier", "file", "line", "message")}
                       for f in fs if sev(f["severity"]) >= 2][:30]
    top = lambda fs: SEVERITIES[max(sev(f["severity"]) for f in fs)] if fs else None
    return {"status": "ok", "ms": ms, "unpacked": report["new"],
            "install_max": top(install), "install": keep(install),
            "import_max": top(imported), "import": keep(imported)}


def analyze_one(s):
    work = tempfile.mkdtemp(dir="/tmp")
    copy = tempfile.mkdtemp(dir="/tmp")
    try:
        zip_path = os.path.join(h.DATASET, s["zip"])
        if not os.path.exists(zip_path):
            return {"status": "not_fetched"}
        try:
            h.extract(zip_path, work)
            root = hp.find_root(work, s["name"])
            if not root or not hp.is_distribution(root):
                hp.extract_nested_zips(work)
            root, note = find_any_root(work, s["name"])
        except Exception as e:
            return {"status": "extract_error", "error": str(e)[:300]}
        if not root:
            return {"status": "no_python_code"}
        dist, kind, notes = hp.clean_copy(root, copy, s["name"], s["version"] or "0")
        rec = views(dist, copy)
        rec.update({"kind": kind, "notes": notes + ([note] if note else [])})
        return rec
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(copy, ignore_errors=True)


def cmd_analyze():
    with open(PLAN) as f:
        plan = json.load(f)
    with open(os.path.join(h.OUT, RESULTS), "w") as out, ThreadPoolExecutor(4) as pool:
        for i, (s, rec) in enumerate(zip(plan, pool.map(analyze_one, plan)), 1):
            out.write(json.dumps({**s, **rec}) + "\n")
            if i % 100 == 0:
                log(f"  {i}/{len(plan)}")
    log(f"wrote /out/{RESULTS}")


# ------------------------------------------------------------------------------------------
# benign
# ------------------------------------------------------------------------------------------


def cmd_benign():
    names = hp.top_projects()
    targets = []
    for name in names:
        pair = hp.latest_pair(name)
        if pair:
            targets.append((name, pair[1]))
    log(f"{len(targets)} latest releases of the {len(names)} most downloaded projects")

    def run(target):
        name, version = target
        work = tempfile.mkdtemp(dir="/tmp")
        try:
            rec = views(f"pypi:{name}@{version}", work, offline=False,
                        extra_env={"TURNCOAT_CACHE": os.path.join(h.DATA, "pypi-benign-cache")})
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return {"name": name, "version": version, **rec}

    with open(os.path.join(h.OUT, BENIGN), "w") as out, ThreadPoolExecutor(8) as pool:
        for i, rec in enumerate(pool.map(run, targets), 1):
            out.write(json.dumps(rec) + "\n")
            if i % 50 == 0:
                log(f"  {i}/{len(targets)}")
    log(f"wrote /out/{BENIGN}")


# ------------------------------------------------------------------------------------------
# report
# ------------------------------------------------------------------------------------------


def cmd_report():
    pct = h.pct
    recs = [json.loads(l) for l in open(os.path.join(h.OUT, RESULTS))]
    ok = [r for r in recs if r.get("status") == "ok"]
    at = lambda r, view, level: sev(r.get(view + "_max")) >= level
    either = lambda r, level: at(r, "install", level) or at(r, "import", level)
    lines = ["# turncoat evaluation: PyPI packages malicious from their first release", "",
             f"Dataset: DataDog/malicious-software-packages-dataset, `{SAMPLES}` (typosquats,",
             "dependency-confusion probes, stealers). There is no clean release to diff against, so",
             "each package's earliest version in the dataset is inspected as a new package. Two views:",
             "", "- **install**: `turncoat inspect --strict`, what runs as the package arrives (setup.py",
             "  when pip builds an sdist, `.pth` files on every Python start, and the code they reach).",
             "  `--strict` keeps full severity; the samples' ages are unknown, which `inspect` treats",
             "  the same way.",
             "- **import**: what the package's code does when it is imported, from a diff against an",
             "  empty package. `inspect` doesn't report this: most packages do something at import.", "",
             "Samples are extracted copies, not the files PyPI served; the few with no metadata get a",
             "synthetic one with the name and version.", "",
             "## Summary", "",
             f"- packages: {len(recs)}",
             f"- analyzed: {len(ok)}",
             f"- skipped: {len(recs) - len(ok)}",
             f"- **install view, HIGH or above: {sum(at(r, 'install', 3) for r in ok)}/{len(ok)} "
             f"({pct(sum(at(r, 'install', 3) for r in ok), len(ok))})**",
             f"- install view, MEDIUM or above: {sum(at(r, 'install', 2) for r in ok)}/{len(ok)} "
             f"({pct(sum(at(r, 'install', 2) for r in ok), len(ok))})",
             f"- import view, HIGH or above: {sum(at(r, 'import', 3) for r in ok)}/{len(ok)} "
             f"({pct(sum(at(r, 'import', 3) for r in ok), len(ok))})",
             f"- either view, HIGH or above: {sum(either(r, 3) for r in ok)}/{len(ok)} "
             f"({pct(sum(either(r, 3) for r in ok), len(ok))})", ""]
    skips = Counter(r.get("status") + (": " + r["error"][:120] if r.get("error") else "")
                    for r in recs if r.get("status") != "ok")
    if skips:
        lines += ["Skipped, by reason:", ""] + [f"- {n}: {k}" for k, n in skips.most_common(10)] + [""]
    kinds = Counter(r.get("kind") for r in ok)
    lines += ["Analyzed, by file kind: " + ", ".join(f"{k} {n}" for k, n in kinds.most_common()), ""]

    by_year = {}
    for r in ok:
        y = r["discovered"][:4]
        row = by_year.setdefault(y, [0, 0, 0])
        row[0] += 1
        row[1] += at(r, "install", 3)
        row[2] += either(r, 3)
    lines += ["## By year discovered", "", "| Year | Packages | Install HIGH+ | Either HIGH+ |",
              "|---|---|---|---|"]
    lines += [f"| {y} | {n} | {a} ({pct(a, n)}) | {b} ({pct(b, n)}) |"
              for y, (n, a, b) in sorted(by_year.items())]

    for view in ("install", "import"):
        rules = Counter()
        for r in ok:
            rules.update({f["rule"] for f in r[view] if sev(f["severity"]) >= 3})
        lines += ["", f"## What fired, {view} view (HIGH+, once per package)", "",
                  "| Rule | Packages |", "|---|---|"]
        lines += [f"| `{k}` | {n} |" for k, n in rules.most_common(25)]

    missed = [r for r in ok if not either(r, 3)]
    lines += ["", "## Missed in both views", "",
              f"{len(missed)} packages. Their highest finding in either view:", ""]
    lines += [f"- {k}: {n}" for k, n in Counter(
        max([r.get("install_max"), r.get("import_max")], key=sev) or "nothing" for r in missed).most_common()]

    benign_path = os.path.join(h.OUT, BENIGN)
    if os.path.exists(benign_path):
        all_ben = [json.loads(l) for l in open(benign_path)]
        ben = [r for r in all_ben if r.get("status") == "ok"]
        lines += ["", "## False alarms on clean packages", "",
                  f"The latest release of each of the {hp.TOP_N} most downloaded PyPI projects",
                  "(hugovk/top-pypi-packages), inspected the same two ways, as if each were new.", "",
                  f"- analyzed: {len(ben)} (not analyzed: {len(all_ben) - len(ben)})",
                  f"- **install view, HIGH or above: {sum(at(r, 'install', 3) for r in ben)} "
                  f"({pct(sum(at(r, 'install', 3) for r in ben), len(ben))})**",
                  f"- install view, MEDIUM or above: {sum(at(r, 'install', 2) for r in ben)} "
                  f"({pct(sum(at(r, 'install', 2) for r in ben), len(ben))})",
                  f"- import view, HIGH or above: {sum(at(r, 'import', 3) for r in ben)} "
                  f"({pct(sum(at(r, 'import', 3) for r in ben), len(ben))})"]
        for view in ("install", "import"):
            rules = Counter()
            for r in ben:
                rules.update({f["rule"] for f in r[view] if sev(f["severity"]) >= 3})
            if rules:
                lines += ["", f"| Rule, {view} view (HIGH+, once per package) | Packages |", "|---|---|"]
                lines += [f"| `{k}` | {n} |" for k, n in rules.most_common(15)]
        flagged = sorted((r for r in ben if at(r, "install", 3)), key=lambda r: r["name"])
        if flagged:
            lines += ["", "Flagged at install, HIGH+:", ""]
            for r in flagged:
                f0 = next(f for f in r["install"] if sev(f["severity"]) >= 3)
                lines.append(f"- `{r['name']}` {r['version']}: `{f0['rule']}` {f0.get('file') or ''}")
        errors = Counter((r.get("error") or "")[:160] for r in all_ben if r.get("status") != "ok")
        if errors:
            lines += ["", "Not analyzed, by reason:", ""] + [f"- {n}: {e}" for e, n in errors.most_common(8)]
    times = sorted(r["ms"] for r in ok)
    if times:
        lines += ["", f"Timing: median {times[len(times) // 2]} ms per `inspect` (offline, release build)."]
    with open(os.path.join(h.OUT, "RESULTS-intent.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    log("\n".join(lines[:32]))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    {"intent-fetch": cmd_fetch, "intent-analyze": cmd_analyze, "intent-benign": cmd_benign,
     "intent-report": cmd_report}.get(
        cmd, lambda: sys.exit("usage: harness_intent.py intent-fetch|intent-analyze|intent-benign|intent-report"))()
