"""False alarms from arriving packages: clean updates diffed with new dependencies inspected, and
each new version inspected on its own (`turncoat inspect`), as a project vetting it would.

Usage: python -I eval/harness_arrivals.py <turncoat binary> <out .jsonl> <npm|pypi> <pairs .jsonl>...

The pairs are the clean updates the Docker evals already chose (`eval/results/benign.jsonl` for
npm, `benign-pypi.jsonl` for PyPI: records with `name`, `old` and `new`). Every version is a
clean registry release, so this runs outside Docker. Only MEDIUM and above are kept. `THREADS`
in the environment sets how many run at once (default 8).
"""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

SEVERITIES = ["info", "low", "medium", "high", "critical"]
FIELDS = ("severity", "rule", "tier", "file", "line", "message")


def run(binary, args):
    p = subprocess.run(
        [binary, *args, "--format", "json", "--min-severity", "medium", "--fail-on", "critical"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        findings = json.loads(p.stdout)["findings"]
    except (ValueError, KeyError):
        return {"error": p.stderr.strip()[:300]}
    return {
        "max": max((f["severity"] for f in findings), key=SEVERITIES.index, default=None),
        "findings": [{k: f.get(k) for k in FIELDS} for f in findings],
    }


def main():
    binary, out_path, ecosystem, *pair_files = sys.argv[1:]
    jobs = []
    for path in pair_files:
        for line in open(path, encoding="utf-8"):
            if path.endswith(".txt"):
                # A pairs list: `<name>@<old>..<new> [severity]`, `#` comments.
                pair = line.split("#")[0].split()
                if not pair:
                    continue
                name, versions = pair[0].rsplit("@", 1)
                old, new = versions.split("..")
            else:
                r = json.loads(line)
                if not (r.get("status") == "ok" and r.get("old") and r.get("new")):
                    continue
                name, old, new = r["name"], r["old"], r["new"]
            jobs.append(("diff", f"{ecosystem}:{name}@{old}..{new}"))
            jobs.append(("inspect", f"{ecosystem}:{name}@{new}"))

    def go(job):
        kind, target = job
        return {"kind": kind, "args": target, **run(binary, [kind, target])}

    threads = int(os.environ.get("THREADS", "8"))
    with open(out_path, "w", encoding="utf-8", newline="\n") as out, ThreadPoolExecutor(threads) as pool:
        for i, row in enumerate(pool.map(go, jobs), 1):
            out.write(json.dumps(row) + "\n")
            out.flush()
            if i % 200 == 0:
                print(f"{i}/{len(jobs)}", flush=True)


if __name__ == "__main__":
    main()
