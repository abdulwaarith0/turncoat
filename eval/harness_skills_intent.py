"""turncoat evaluation on agent skills and MCP servers that were malicious from their first
release. Runs inside the eval container only (see eval/run.sh).

Two sample sets:
  skills  the dataset's `samples/ai-skills/malicious_intent`: skills published to do harm
          (ClawHub campaigns, stealers, proof-of-concept attack skills).
  mcp     the npm and PyPI packages in `samples/{npm,pypi}/malicious_intent` named as MCP
          servers (postmark-mcp and others).
They have no clean version to diff against, so each is checked the way `turncoat inspect
--strict` checks a package before it is added.

Phases (each is a separate container run), for SET = skills or mcp:
  SET-fetch    network ON, no samples opened: sparse-add the samples.
  SET-analyze  network OFF, read-only data: extract each sample to a noexec tmpfs, find the
               skill or package, inspect it (offline), record findings, delete it.
  SET-report   no data needed: summarize into /out/RESULTS-SET-intent.md.

Nothing here executes skill code. Samples never leave the container's tmpfs in plain form, and
the report quotes turncoat's messages and file names, not the samples' text.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h  # noqa: E402

SETS = {
    "skills": {
        "dirs": ["samples/ai-skills/malicious_intent"],
        "match": lambda name: True,
        "noun": "skills",
        "title": "agent skills malicious from their first release",
        "what": "what its plugin runs on its own and what its instructions have the agent run",
    },
    "mcp": {
        "dirs": ["samples/npm/malicious_intent", "samples/pypi/malicious_intent"],
        "match": lambda name: "mcp" in name.lower() or "modelcontext" in name.lower(),
        "noun": "packages",
        "title": "MCP server packages malicious from their first release",
        "what": "what runs as it installs, and the tools it offers the agent and their descriptions",
    },
}
SET = "skills"
SAMPLES = SETS["skills"]["dirs"][0]
PLAN = os.path.join(h.DATA, f"{SET}-plan.json")
RESULTS = f"results-{SET}-intent.jsonl"
SEVERITIES = h.SEVERITIES
log = h.log


def sev(name):
    return SEVERITIES.index(name) if name else -1


def cmd_fetch():
    h.clone_dataset()
    conf = SETS[SET]
    plan = []
    for samples in conf["dirs"]:
        listing = subprocess.run(["git", "ls-tree", "-r", "--name-only", "HEAD", samples],
                                 cwd=h.DATASET, capture_output=True, text=True, check=True).stdout
        for path in sorted(listing.splitlines()):
            name = path[len(samples) + 1:].split("/")[0]
            if path.endswith(".zip") and conf["match"](name):
                plan.append({"name": name, "zip": path, "discovered": os.path.basename(path)[:10],
                             "registry": samples.split("/")[1]})
    # One sample per skill or package: the earliest the dataset has (by path for skills, by
    # discovery date for packages).
    first = {}
    for p in plan:
        if p["name"] not in first or (SET != "skills" and p["discovered"] < first[p["name"]]["discovered"]):
            first[p["name"]] = p
    plan = list(first.values())
    if SET == "skills":
        h.git("sparse-checkout", "add", f"/{SAMPLES}/", "/samples/ai-skills/manifest.json", cwd=h.DATASET)
    else:
        h.git("sparse-checkout", "add", *[f"/{p['zip']}" for p in plan], cwd=h.DATASET)
    missing = [p for p in plan if not os.path.exists(os.path.join(h.DATASET, p["zip"]))]
    with open(PLAN, "w") as f:
        json.dump(plan, f, indent=1)
    log(f"{len(plan)} {conf['noun']} planned, {len(missing)} not fetched")


def skill_root(work):
    """The folder to inspect: the one holding a plugin manifest, else the shallowest holding a
    SKILL.md (its parent if there are several side by side), else None."""
    plugins, skills = [], []
    for d, _, files in os.walk(work):
        if d.endswith(os.sep + ".claude-plugin") and "plugin.json" in files:
            plugins.append(os.path.dirname(d))
        if "SKILL.md" in files:
            skills.append(d)
    if plugins:
        return min(plugins, key=lambda d: d.count(os.sep)), None
    if not skills:
        return None, None
    top = min(d.count(os.sep) for d in skills)
    shallow = [d for d in skills if d.count(os.sep) == top]
    if len(shallow) == 1:
        return shallow[0], None
    return os.path.dirname(shallow[0]), "several skills side by side"


def analyze_one(s):
    work = tempfile.mkdtemp(dir="/tmp")
    try:
        zip_path = os.path.join(h.DATASET, s["zip"])
        if not os.path.exists(zip_path):
            return {"status": "not_fetched"}
        try:
            h.extract(zip_path, work)
        except Exception as e:
            return {"status": "extract_error", "error": str(e)[:300]}
        if SET == "skills":
            root, note = skill_root(work)
        elif s.get("registry") == "npm":
            root, note = h.package_root(work), None
        else:
            import harness_intent as hi
            root, note = hi.find_any_root(work, s["name"])
        if not root:
            names = sorted({os.path.splitext(f)[1] or f for _, _, fs in os.walk(work) for f in fs})
            return {"status": "no_skill", "file_kinds": names[:20]}
        t = time.time()
        p = subprocess.run(["turncoat", "inspect", root, "--strict", "--offline",
                            "--format", "json", "--min-severity", "info"],
                           capture_output=True, text=True)
        ms = int((time.time() - t) * 1000)
        if p.returncode == 2:
            return {"status": "turncoat_error", "error": p.stderr.strip()[:300]}
        report = json.loads(p.stdout)
        fs = report["findings"]
        top = SEVERITIES[max(sev(f["severity"]) for f in fs)] if fs else None
        keep = [{k: f.get(k) for k in ("severity", "rule", "tier", "file", "line", "message")}
                for f in fs if sev(f["severity"]) >= 2][:30]
        return {"status": "ok", "ms": ms, "ecosystem": report["ecosystem"], "max": top,
                "findings": keep, "note": note}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def cmd_analyze():
    with open(PLAN) as f:
        plan = json.load(f)
    with open(os.path.join(h.OUT, RESULTS), "w") as out:
        for i, s in enumerate(plan, 1):
            out.write(json.dumps({**s, **analyze_one(s)}) + "\n")
            if i % 50 == 0:
                log(f"  {i}/{len(plan)}")
    log(f"wrote /out/{RESULTS}")


def cmd_report():
    rows = [json.loads(l) for l in open(os.path.join(h.OUT, RESULTS))]
    ok = [r for r in rows if r["status"] == "ok"]
    status = Counter(r["status"] for r in rows)
    at = lambda level: sum(1 for r in ok if sev(r["max"]) >= sev(level))
    pct = lambda n: f"{100 * n / len(ok):.1f}%" if ok else "-"
    rules = Counter()
    for r in ok:
        if sev(r["max"]) >= sev("high"):
            rules.update({f["rule"] for f in r["findings"] if sev(f["severity"]) >= sev("high")})
    conf = SETS[SET]
    noun = conf["noun"]
    where = ", ".join(f"`{d}`" for d in conf["dirs"])
    lines = [
        f"# turncoat evaluation: {conf['title']}",
        "",
        f"Dataset: DataDog/malicious-software-packages-dataset, {where}"
        + (" (names with `mcp`)" if SET == "mcp" else "") + ", one sample each.",
        "Each is checked with `turncoat inspect --strict --offline`, in a container with no network:",
        f"{conf['what']}. Nothing is executed.",
        "",
        "## Summary",
        "",
        f"- {noun}: {len(rows)}",
        f"- inspected: {len(ok)}",
        f"- not inspected: {len(rows) - len(ok)} ({', '.join(f'{k}: {v}' for k, v in sorted(status.items()) if k != 'ok')})",
        f"- **HIGH or above: {at('high')}/{len(ok)} ({pct(at('high'))})**",
        f"- MEDIUM or above: {at('medium')}/{len(ok)} ({pct(at('medium'))})",
        "",
        "## Rules behind the HIGH findings",
        "",
        f"| Rule | {noun.capitalize()} |",
        "|---|---|",
    ]
    lines += [f"| `{rule}` | {n} |" for rule, n in rules.most_common()]
    lines += ["", "## Not caught at HIGH", "", f"| {noun.capitalize()[:-1]} | Highest | Findings |", "|---|---|---|"]
    for r in sorted(ok, key=lambda r: r["name"]):
        if sev(r["max"]) < sev("high"):
            found = "; ".join(sorted({f"{f['severity']} {f['rule']}" for f in r["findings"]}))[:200]
            lines.append(f"| `{r['name']}` | {r['max'] or 'nothing'} | {found} |")
    med = sorted(r["ms"] for r in ok)
    if med:
        lines += ["", f"Timing: median {med[len(med) // 2]} ms per {noun[:-1]} (offline, release build)."]
    with open(os.path.join(h.OUT, f"RESULTS-{SET}-intent.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    log(f"wrote /out/RESULTS-{SET}-intent.md")


def main():
    global SET, PLAN, RESULTS
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    SET, _, phase = cmd.partition("-")
    if SET not in SETS:
        raise SystemExit(f"unknown phase {cmd}")
    PLAN = os.path.join(h.DATA, f"{SET}-plan.json")
    RESULTS = f"results-{SET}-intent.jsonl"
    {"fetch": cmd_fetch, "analyze": cmd_analyze, "report": cmd_report}[phase]()


if __name__ == "__main__":
    main()
