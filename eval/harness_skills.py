"""False alarms on agent skills and Claude Code plugins: every skill folder (holding a
`SKILL.md`) and plugin folder (holding `.claude-plugin/plugin.json`) in the repositories
listed, diffed between the last two commits that changed it, and its latest version inspected
as if new. A skill inside a plugin is part of the plugin.

Usage: python -I eval/harness_skills.py <repos file> <turncoat> <out.jsonl> [work dir]
       python -I eval/harness_skills.py report <results.jsonl> <RESULTS.md>

Clean repositories only: no malware is involved, so this runs outside Docker. Repositories are
cloned without blobs into the work dir (default eval/cache/skills); each version of a unit is
exported with `git archive` into a fresh folder and analyzed there. Nothing is run.
"""

import json
import os
import shutil
import subprocess
import sys
import tarfile
import io
import time
from collections import Counter

ORDER = ["info", "low", "medium", "high", "critical"]


def git(*args, cwd):
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True
    ).stdout


def units(repo_dir):
    paths = git("ls-tree", "-r", "--name-only", "HEAD", cwd=repo_dir).decode("utf-8", "replace").splitlines()
    plugins = sorted({p[: -len(".claude-plugin/plugin.json")] for p in paths if p.endswith(".claude-plugin/plugin.json")})
    skills = sorted({p[: -len("SKILL.md")] for p in paths if p == "SKILL.md" or p.endswith("/SKILL.md")})
    skip = ("node_modules/", "/.git/")
    out = [p for p in plugins if not any(s in "/" + p for s in skip)]
    for s in skills:
        if any(s.startswith(p) for p in plugins) or any(x in "/" + s for x in skip):
            continue
        out.append(s)
    return out


def export(repo_dir, sha, unit, dest):
    """The unit's files at `sha`, written under `dest` without the unit's prefix."""
    os.makedirs(dest)
    spec = [unit.rstrip("/")] if unit else []
    data = git("archive", "--format=tar", sha, *spec, cwd=repo_dir)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            rel = member.name[len(unit):] if unit else member.name
            if not rel or rel.startswith("/") or ".." in rel.split("/"):
                continue
            target = os.path.join(dest, rel)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as f:
                f.write(tar.extractfile(member).read())


def run(turncoat, args):
    started = time.time()
    proc = subprocess.run(
        [turncoat, *args, "--format", "json", "--min-severity", "low"],
        capture_output=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL,
    )
    ms = int((time.time() - started) * 1000)
    try:
        report = json.loads(proc.stdout)
    except ValueError:
        return {"error": proc.stderr.strip()[:300], "ms": ms}
    findings = [
        {k: f.get(k) for k in ("rule", "severity", "tier", "file", "line", "message")}
        for f in report.get("findings", [])
    ]
    top = max((f["severity"] for f in findings), key=ORDER.index, default=None)
    return {"max": top, "findings": findings, "ms": ms}


def report(results, out_md):
    rows = [json.loads(l) for l in open(results, encoding="utf-8")]
    rank = lambda v: ORDER.index(v["max"]) if v.get("max") else -1
    lines = [
        "# turncoat evaluation: false alarms on agent skills and plugins",
        "",
        "Every plugin (`.claude-plugin/plugin.json`) and skill (`SKILL.md`, outside a plugin) in the",
        "repositories of `eval/skill-repos.txt`. **diff**: the unit's last commit against the commit",
        "before it. **inspect**: the last commit, `turncoat inspect --strict`, as if newly added.",
        "A HIGH finding is a false alarm unless the table below says otherwise.",
        "",
        "| Repository | Units |",
        "|---|---|",
    ]
    lines += [f"| {repo} | {n} |" for repo, n in Counter(r["repo"] for r in rows).items()]
    for view in ("diff", "inspect"):
        vs = [(r, r[view]) for r in rows if view in r]
        errors = [r for r, v in vs if "error" in v]
        done = [(r, v) for r, v in vs if "error" not in v]
        at = lambda level: sum(1 for _, v in done if rank(v) >= ORDER.index(level))
        lines += [
            "",
            f"## {view}",
            "",
            f"- units: {len(vs)} ({len(errors)} not analyzed)",
            f"- **HIGH or above: {at('high')}/{len(done)} ({100 * at('high') / max(len(done), 1):.1f}%)**",
            f"- MEDIUM or above: {at('medium')}/{len(done)}",
            "",
        ]
        high = [(r, v) for r, v in done if rank(v) >= ORDER.index("high")]
        if high:
            lines += ["| Unit | HIGH findings |", "|---|---|"]
            for r, v in high:
                fs = sorted({f"`{f['rule']}` {f['file']}" for f in v["findings"]
                             if ORDER.index(f["severity"]) >= ORDER.index("high")})
                lines.append(f"| {r['repo']} `{r['unit']}` | {'; '.join(fs)[:300]} |")
        if errors:
            lines += ["", "Not analyzed:", ""]
            lines += [f"- {r['repo']} `{r['unit']}`: {r[view]['error'][:160]}" for r in errors]
    with open(out_md, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def main():
    if sys.argv[1] == "report":
        report(*sys.argv[2:4])
        return
    repos_file, turncoat, out_path = sys.argv[1:4]
    work = sys.argv[4] if len(sys.argv) > 4 else os.path.join("eval", "cache", "skills")
    turncoat = os.path.abspath(turncoat)
    repos = [l.split("#")[0].strip() for l in open(repos_file, encoding="utf-8")]
    os.makedirs(work, exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as out:
        for repo in filter(None, repos):
            repo_dir = os.path.join(work, repo.replace("/", "__"))
            if not os.path.isdir(repo_dir):
                git("clone", "--quiet", "--filter=blob:none", "--no-checkout",
                    f"https://github.com/{repo}.git", repo_dir, cwd=".")
            head = git("rev-parse", "HEAD", cwd=repo_dir).decode().strip()
            for unit in units(repo_dir):
                commits = git("log", "-n", "2", "--format=%H", head, "--", unit or ".", cwd=repo_dir).decode().split()
                scratch = os.path.join(work, "_unit")
                shutil.rmtree(scratch, ignore_errors=True)
                new_dir = os.path.join(scratch, "new")
                export(repo_dir, commits[0], unit, new_dir)
                row = {"repo": repo, "unit": unit or ".", "new": commits[0][:12]}
                row["inspect"] = run(turncoat, ["inspect", "--strict", new_dir])
                if len(commits) > 1:
                    old_dir = os.path.join(scratch, "old")
                    try:
                        export(repo_dir, commits[1], unit, old_dir)
                    except subprocess.CalledProcessError:
                        # The commit before removed the unit: the latest one brought it back.
                        row["note"] = "absent in the previous commit"
                    else:
                        row["old"] = commits[1][:12]
                        row["diff"] = run(turncoat, ["diff", old_dir, new_dir])
                out.write(json.dumps(row) + "\n")
                out.flush()
                print(repo, unit or ".", row.get("diff", {}).get("max"), row["inspect"].get("max"), flush=True)
            shutil.rmtree(os.path.join(work, "_unit"), ignore_errors=True)


if __name__ == "__main__":
    main()
