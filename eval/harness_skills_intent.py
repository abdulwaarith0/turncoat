"""turncoat evaluation on agent skills that were malicious from their first release. Runs inside
the eval container only (see eval/run.sh).

The dataset's `samples/ai-skills/malicious_intent` holds skills published to do harm (ClawHub
campaigns, stealers, proof-of-concept attack skills). They have no clean version to diff
against, so each is checked the way `turncoat inspect --strict` checks a skill before it is
added: what its plugin runs on its own, and what its instructions have the agent run.

Phases (each is a separate container run):
  skills-fetch    network ON, no samples opened: sparse-add the skill samples.
  skills-analyze  network OFF, read-only data: extract each sample to a noexec tmpfs, find the
                  skill, inspect it (offline), record findings, delete it.
  skills-report   no data needed: summarize into /out/RESULTS-skills-intent.md.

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

SAMPLES = "samples/ai-skills/malicious_intent"
PLAN = os.path.join(h.DATA, "skills-plan.json")
RESULTS = "results-skills-intent.jsonl"
SEVERITIES = h.SEVERITIES
log = h.log


def sev(name):
    return SEVERITIES.index(name) if name else -1


def cmd_fetch():
    h.clone_dataset()
    listing = subprocess.run(["git", "ls-tree", "-r", "--name-only", "HEAD", SAMPLES],
                             cwd=h.DATASET, capture_output=True, text=True, check=True).stdout
    plan = []
    for path in sorted(listing.splitlines()):
        if not path.endswith(".zip"):
            continue
        name = path[len(SAMPLES) + 1:].split("/")[0]
        plan.append({"name": name, "zip": path, "discovered": os.path.basename(path)[:10]})
    # One sample per skill: the earliest.
    first = {}
    for p in plan:
        first.setdefault(p["name"], p)
    plan = list(first.values())
    h.git("sparse-checkout", "add", f"/{SAMPLES}/", "/samples/ai-skills/manifest.json", cwd=h.DATASET)
    missing = [p for p in plan if not os.path.exists(os.path.join(h.DATASET, p["zip"]))]
    with open(PLAN, "w") as f:
        json.dump(plan, f, indent=1)
    log(f"{len(plan)} skills planned, {len(missing)} not fetched")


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
        root, note = skill_root(work)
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
    lines = [
        "# turncoat evaluation: agent skills malicious from their first release",
        "",
        "Dataset: DataDog/malicious-software-packages-dataset, `samples/ai-skills/malicious_intent`",
        "(one sample per skill). Each is checked with `turncoat inspect --strict --offline`, in a",
        "container with no network: what its plugin runs on its own and what its instructions have",
        "the agent run. Nothing is executed.",
        "",
        "## Summary",
        "",
        f"- skills: {len(rows)}",
        f"- inspected: {len(ok)}",
        f"- not inspected: {len(rows) - len(ok)} ({', '.join(f'{k}: {v}' for k, v in sorted(status.items()) if k != 'ok')})",
        f"- **HIGH or above: {at('high')}/{len(ok)} ({pct(at('high'))})**",
        f"- MEDIUM or above: {at('medium')}/{len(ok)} ({pct(at('medium'))})",
        "",
        "## Rules behind the HIGH findings",
        "",
        "| Rule | Skills |",
        "|---|---|",
    ]
    lines += [f"| `{rule}` | {n} |" for rule, n in rules.most_common()]
    lines += ["", "## Not caught at HIGH", "", "| Skill | Highest | Findings |", "|---|---|---|"]
    for r in sorted(ok, key=lambda r: r["name"]):
        if sev(r["max"]) < sev("high"):
            found = "; ".join(sorted({f"{f['severity']} {f['rule']}" for f in r["findings"]}))[:200]
            lines.append(f"| `{r['name']}` | {r['max'] or 'nothing'} | {found} |")
    med = sorted(r["ms"] for r in ok)
    if med:
        lines += ["", f"Timing: median {med[len(med) // 2]} ms per skill (offline, release build)."]
    with open(os.path.join(h.OUT, "RESULTS-skills-intent.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    log("wrote /out/RESULTS-skills-intent.md")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    {"skills-fetch": cmd_fetch, "skills-analyze": cmd_analyze, "skills-report": cmd_report}[cmd]()


if __name__ == "__main__":
    main()
