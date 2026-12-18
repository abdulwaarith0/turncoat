"""Benign crates.io eval: diff the latest two releases of popular crates and record the findings.

Usage: python -I eval/harness_crates.py <pairs file> <turncoat binary> <output .jsonl>

Each line of the pairs file is `<name>@<old>..<new>`. turncoat downloads both .crate files
(sha256-checked against the index) and analyzes them; nothing is compiled or run. New
dependencies are inspected, as the CLI does by default.
"""

import json
import subprocess
import sys
import time

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def main() -> None:
    pairs_path, binary, out_path = sys.argv[1:4]
    pairs = [line.split("#")[0].strip() for line in open(pairs_path, encoding="utf-8")]
    with open(out_path, "w", encoding="utf-8", newline="\n") as out:
        for pair in filter(None, pairs):
            start = time.monotonic()
            run = subprocess.run(
                [binary, "diff", f"crates:{pair}", "--format", "json", "--min-severity", "info"],
                capture_output=True,
                text=True,
            )
            ms = round((time.monotonic() - start) * 1000)
            row = {"pair": pair, "ms": ms}
            try:
                findings = json.loads(run.stdout)["findings"]
            except (ValueError, KeyError):
                row["error"] = run.stderr.strip()[:300]
            else:
                row["max"] = max(
                    (f["severity"] for f in findings), key=SEVERITIES.index, default=None
                )
                row["findings"] = [
                    {
                        "severity": f["severity"],
                        "rule": f["rule"],
                        "file": f.get("file"),
                        "line": f.get("line"),
                    }
                    for f in findings
                    if SEVERITIES.index(f["severity"]) >= SEVERITIES.index("medium")
                ]
            out.write(json.dumps(row) + "\n")
            out.flush()


if __name__ == "__main__":
    main()
