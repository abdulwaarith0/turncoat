# turncoat evaluation: MCP server packages malicious from their first release

Dataset: DataDog/malicious-software-packages-dataset, `samples/npm/malicious_intent`, `samples/pypi/malicious_intent` (names with `mcp`), one sample each.
Each is checked with `turncoat inspect --strict --offline`, in a container with no network:
what runs as it installs, and the tools it offers the agent and their descriptions. Nothing is executed.

## Summary

- packages: 33
- inspected: 32
- not inspected: 1 (turncoat_error: 1)
- **HIGH or above: 23/32 (71.9%)**
- MEDIUM or above: 23/32 (71.9%)

## Rules behind the HIGH findings

| Rule | Packages |
|---|---|
| `behavior.added.net.outbound` | 12 |
| `npm.install-hook.added` | 11 |
| `behavior.added.exec.process` | 9 |
| `behavior.added.net.host` | 8 |
| `behavior.added.code.obfuscated` | 2 |
| `behavior.added.net.send` | 2 |
| `behavior.added.code.dynamic` | 1 |

## Not caught at HIGH

| Package | Highest | Findings |
|---|---|---|
| `@inscada@mcp-server` | nothing |  |
| `auth0-mcp-server` | nothing |  |
| `excluder-mcp-package` | nothing |  |
| `lsp-mcp` | nothing |  |
| `mcp-iso8859-writer` | nothing |  |
| `mcp-lumin` | nothing |  |
| `mcp-secure-server` | nothing |  |
| `mcp-server-todo` | nothing |  |
| `solana-dev-mcp` | nothing |  |

Timing: median 4 ms per package (offline, release build).
