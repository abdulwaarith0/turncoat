"""Build the benign MCP eval lists: the latest two stable versions of the most downloaded npm and
PyPI packages that depend on an MCP SDK, as `name@old..new` lines for eval/harness_crates.py
(with the `npm` or `pypi` prefix).

Usage: python -I eval/mcp_pairs.py <npm count> <pypi count> <npm out> <pypi out>

Only metadata is fetched (search results, package documents, PyPI's JSON API and the
hugovk/top-pypi-packages list); nothing is downloaded or run.
"""

import datetime
import json
import re
import sys
import time
import urllib.parse
import urllib.request

HEADERS = {"User-Agent": "turncoat (dependency diff tool)"}
NPM_SDKS = {"@modelcontextprotocol/sdk", "fastmcp", "mcp-framework", "@mastra/mcp", "mcp-use"}
PY_SDKS = {"mcp", "fastmcp"}
STABLE = re.compile(r"^\d+(\.\d+)*$")


def get(url, accept="application/json"):
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={**HEADERS, "Accept": accept})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            time.sleep(2 * (attempt + 1))
        except OSError:
            time.sleep(2 * (attempt + 1))
    return None


def vkey(v):
    return tuple(int(x) for x in v.split("."))


def npm_pairs(count):
    seen = {}
    for keyword in ("mcp", "mcp-server", "modelcontextprotocol", "model-context-protocol"):
        for start in range(0, 1000, 250):
            q = urllib.parse.quote(f"keywords:{keyword}")
            page = get(f"https://registry.npmjs.org/-/v1/search?text={q}&size=250&from={start}")
            if not page or not page.get("objects"):
                break
            for o in page["objects"]:
                name = o["package"]["name"]
                weekly = (o.get("downloads") or {}).get("weekly", 0)
                seen[name] = max(seen.get(name, 0), weekly)
            time.sleep(0.5)
    pairs = []
    for name, weekly in sorted(seen.items(), key=lambda kv: -kv[1]):
        doc = get(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}",
                  accept="application/vnd.npm.install-v1+json")
        if not doc:
            continue
        latest = doc.get("dist-tags", {}).get("latest", "")
        if not STABLE.match(latest.split("-")[0]) or "-" in latest:
            continue
        deps = doc["versions"].get(latest, {}).get("dependencies", {}) or {}
        if name not in NPM_SDKS and not NPM_SDKS & set(deps):
            continue
        older = sorted((v for v in doc["versions"] if STABLE.match(v) and vkey(v) < vkey(latest)), key=vkey)
        if not older:
            continue
        pairs.append(f"{name}@{older[-1]}..{latest}  # {weekly}/week")
        if len(pairs) == count:
            break
    return pairs


def pypi_pairs(count):
    top = get("https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json")
    names = [r["project"] for r in top["rows"] if "mcp" in r["project"].lower()]
    pairs = []
    for name in names:
        doc = get(f"https://pypi.org/pypi/{name}/json")
        if not doc:
            continue
        reqs = doc["info"].get("requires_dist") or []
        req_names = {re.split(r"[\s;<>=!~\[(]", r, maxsplit=1)[0].lower() for r in reqs}
        if name.lower() not in PY_SDKS and not PY_SDKS & req_names:
            continue
        versions = sorted((v for v, files in doc["releases"].items()
                           if STABLE.match(v) and files and not all(f.get("yanked") for f in files)), key=vkey)
        if len(versions) < 2:
            continue
        pairs.append(f"{name}@{versions[-2]}..{versions[-1]}")
        if len(pairs) == count:
            break
        time.sleep(0.2)
    return pairs


def main():
    npm_count, pypi_count, npm_out, pypi_out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
    today = datetime.date.today().isoformat()
    for pairs, out, what in ((npm_pairs(npm_count), npm_out, "npm packages that depend on an MCP SDK"),
                             (pypi_pairs(pypi_count), pypi_out, "PyPI projects that depend on an MCP SDK")):
        with open(out, "w", encoding="utf-8", newline="\n") as f:
            f.write(f"# Benign MCP eval: the latest two stable versions of the most downloaded\n"
                    f"# {what} ({today}). Made by eval/mcp_pairs.py.\n")
            f.write("\n".join(pairs) + "\n")
        print(out, len(pairs))


if __name__ == "__main__":
    main()
