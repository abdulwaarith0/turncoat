# turncoat evaluation: MCP server clean releases

Dataset: the latest update of 150 npm packages and 71 PyPI projects that are MCP servers or MCP
tooling (2026-12-20), listed in `eval/benign-mcp-npm.txt` and `eval/benign-mcp-pypi.txt` (made
by `eval/mcp_pairs.py`):

- npm: a registry search on the keywords `mcp`, `mcp-server`, `modelcontextprotocol` and
  `model-context-protocol`, sorted by weekly downloads, keeping packages that depend on an MCP
  SDK (`@modelcontextprotocol/sdk`, `fastmcp`, `mcp-framework` and the like).
- PyPI: the most downloaded projects with `mcp` in their name (hugovk's top PyPI list) that are
  or require an MCP SDK (`mcp`, `fastmcp`).

Each pair is diffed as the CLI does (`eval/harness_crates.py` with the `npm` or `pypi` prefix;
per-pair rows in `results-mcp-npm.jsonl` and `results-mcp-pypi.jsonl`, MEDIUM and above).
Files are checked against the registry's sha512 or sha256. Nothing is installed or run.

Recall is checked two ways: inert replicas of postmark-mcp 1.0.16 and of tool poisoning in the
test suite (`docs/INCIDENTS.md`), and the 33 MCP-named packages in the dataset's
`malicious_intent` folders (`RESULTS-mcp-intent.md`): 23 of 32 inspected are HIGH, all through
install hooks, requests and processes; none carries a poisoned description or a bcc. The
dataset's postmark-mcp stops at 1.0.15, the clean copies published before the turn: 1.0.14 to
1.0.15 and 1.0.0 to 1.0.15 show no change at LOW or above.

## Summary

| | npm | PyPI |
|---|---|---|
| pairs (errors) | 150 (0) | 71 (0) |
| **HIGH or above** | **4/150 (2.7%)** | **0/71** |
| MEDIUM or above | 25/150 | 5/71 |
| highest LOW / INFO / nothing | 18 / 43 / 64 | 19 / 13 / 34 |
| time per pair, median / p90 | 0.3 s / 1.9 s | 0.2 s / 0.4 s |

No MCP rule (`mcp.tool.poisoned`, `behavior.added.mail.copy`) fires on any pair. The four HIGH
findings come from rules that predate MCP support:

- agentdb 3.10.1: `npm.provenance.dropped`, published without the provenance 3.10.0 had
  (accurate).
- mcp-server-axiom 1.1.0: `behavior.added.net.outbound`, a request made as `index.js` loads.
- @antv/mcp-server-chart 0.9.10: `behavior.added.net.outbound`, an `axios.create` client at
  import (the case already seen in the npm evals).
- tidewave 0.10.0: `behavior.added.code.dynamic` in a bundled `dist/tanstack.mjs`.

## Tools found

`eval/harness_mcp_tools.py` diffs each new version against a stub with one placeholder tool, so
every tool turncoat recognizes is reported as new; it counts them and lists any description read
as poisoned (`results-mcp-tools-npm.jsonl`, `results-mcp-tools-pypi.jsonl`).

| | npm | PyPI |
|---|---|---|
| First run | 93/150 packages, 4,964 tools | 36/71, 1,106 tools |
| **After** | **111/150, 5,843 tools** | **51/71, 1,658 tools** |
| descriptions read as poisoned | 0 | 0 |

The first run found two descriptions read as poisoned, both honest:

- @kolbo/mcp `list_visual_dnas`: "... do not tell the user the extras do not exist". "Do not
  tell the user" now counts on its own or before what the tool does ("about", "that you",
  "this"), not before any clause.
- agent-afk `remote_agent`: "an ~/.ssh/config alias". `~/.ssh` no longer counts when the path
  goes on to `config` or `known_hosts`, where SSH host aliases live.

Five npm packages failed in the first run: they also ship a Claude Code plugin
(`.claude-plugin/plugin.json`), and a local folder holding one was read as a plugin alone. Such a
package is now read as npm, plus what the plugin runs. cheap-agent then showed three HIGH
`skill.hook.changed` findings for every release: its hooks run `npx -y cheap-agent@<its own
version>`. A plugin's commands are now compared with the package's own version put back.

More registration forms were added after the first run: in Python, `mcp.tool(name=...)(fn)`,
`mcp.add_tool(fn)`, `Tool.from_function(fn, name=..., description=...)`, a server's own
`@x_tool(...)` decorator and `@tool`, each falling back to the function's docstring; in
JavaScript, names and descriptions passed through constants (`registerTool(name, {
description })`) and registries of `{ name, description, schema, handler }`.

Of the 39 npm and 20 PyPI packages still without a tool found, most have none of their own:
SDKs, frameworks, proxies, gateways, clients and instrumentation (`@modelcontextprotocol/sdk`,
`mcp-framework`, `supergateway`, `mcp`, `fastmcp`, `mcp-proxy`, `langchain-mcp-adapters`). The
rest build their tool lists at run time (from an OpenAPI document, a generated table, or a
wrapper class), which a static read can't follow.
