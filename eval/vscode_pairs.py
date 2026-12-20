"""Build the benign VS Code eval list: the latest two versions of the most downloaded extensions
on Open VSX, as `publisher.name@old..new` lines for eval/harness_crates.py (with the `openvsx`
prefix).

Usage: python -I eval/vscode_pairs.py <count> <output file>

Only metadata is fetched (search results and version lists); nothing is downloaded or run.
Extensions with a single version have no update to diff and are skipped.
"""

import datetime
import json
import sys
import time
import urllib.request

API = "https://open-vsx.org/api"
HEADERS = {"User-Agent": "turncoat (dependency diff tool)"}


def get(url: str):
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers=HEADERS)
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)
        except OSError:
            time.sleep(2 * (attempt + 1))
    raise SystemExit(f"failed: {url}")


def main() -> None:
    count, out_path = int(sys.argv[1]), sys.argv[2]
    pairs = []
    offset = 0
    while len(pairs) < count:
        page = get(f"{API}/-/search?sortBy=downloadCount&sortOrder=desc&size=50&offset={offset}")
        if not page["extensions"]:
            break
        offset += len(page["extensions"])
        for ext in page["extensions"]:
            ns, name = ext["namespace"], ext["name"]
            versions = list(get(f"{API}/{ns}/{name}/versions?size=2")["versions"])
            if len(versions) < 2:
                continue
            new, old = versions[0], versions[1]
            pairs.append(f"{ns}.{name}@{old}..{new}")
            if len(pairs) == count:
                break
    today = datetime.date.today().isoformat()
    with open(out_path, "w", encoding="utf-8", newline="\n") as out:
        out.write(
            f"# Benign VS Code eval: the latest two versions of the {len(pairs)} most downloaded\n"
            f"# extensions with more than one version (Open VSX, {today}).\n"
            "# Run with eval/harness_crates.py ... openvsx.\n"
        )
        for p in pairs:
            out.write(p + "\n")
    print(f"{len(pairs)} pairs")


if __name__ == "__main__":
    main()
