# turncoat evaluation: npm compromised packages

Dataset: DataDog/malicious-software-packages-dataset, `samples/npm/compromised_lib`
(hijacked versions of real packages). Each sample is diffed against the highest earlier
version on the registry that the dataset doesn't list as malicious. A sample counts as
detected when turncoat reports a finding at or above the threshold; HIGH is the default
`--fail-on`, so it is the headline number.

## Summary

- samples: 1448
- analyzed: 1373
- skipped (no clean baseline or extraction problem): 75
- **detected at HIGH or above: 1351/1373 (98.4%)**
- detected at MEDIUM or above: 1371/1373 (99.9%)

Skipped, by reason:

- 43: no earlier clean version on the registry
- 32: registry HTTP 404

## By discovery date (campaign proxy)

| Discovered | Analyzed | HIGH+ | MEDIUM+ |
|---|---|---|---|
| 2024-12-03 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2024-12-20 | 10 | 10 (100.0%) | 10 (100.0%) |
| 2025-03-20 | 1 | 0 (0.0%) | 0 (0.0%) |
| 2025-04-21 | 5 | 5 (100.0%) | 5 (100.0%) |
| 2025-06-06 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2025-06-07 | 17 | 17 (100.0%) | 17 (100.0%) |
| 2025-06-24 | 1 | 0 (0.0%) | 0 (0.0%) |
| 2025-07-17 | 2 | 2 (100.0%) | 2 (100.0%) |
| 2025-07-18 | 7 | 7 (100.0%) | 7 (100.0%) |
| 2025-07-19 | 2 | 2 (100.0%) | 2 (100.0%) |
| 2025-07-20 | 10 | 10 (100.0%) | 10 (100.0%) |
| 2025-08-26 | 7 | 7 (100.0%) | 7 (100.0%) |
| 2025-09-08 | 14 | 14 (100.0%) | 14 (100.0%) |
| 2025-09-09 | 4 | 3 (75.0%) | 4 (100.0%) |
| 2025-09-14 | 51 | 33 (64.7%) | 51 (100.0%) |
| 2025-09-15 | 163 | 163 (100.0%) | 163 (100.0%) |
| 2025-09-16 | 156 | 156 (100.0%) | 156 (100.0%) |
| 2025-11-24 | 412 | 412 (100.0%) | 412 (100.0%) |
| 2025-12-28 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-02-17 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-03-07 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-03-16 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-03-20 | 67 | 67 (100.0%) | 67 (100.0%) |
| 2026-03-21 | 10 | 10 (100.0%) | 10 (100.0%) |
| 2026-03-24 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-03-25 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-03-31 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-04-02 | 4 | 3 (75.0%) | 4 (100.0%) |
| 2026-04-08 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-04-21 | 14 | 14 (100.0%) | 14 (100.0%) |
| 2026-04-22 | 2 | 2 (100.0%) | 2 (100.0%) |
| 2026-04-23 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-04-29 | 4 | 4 (100.0%) | 4 (100.0%) |
| 2026-05-11 | 159 | 159 (100.0%) | 159 (100.0%) |
| 2026-05-12 | 4 | 4 (100.0%) | 4 (100.0%) |
| 2026-05-14 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-05-19 | 51 | 51 (100.0%) | 51 (100.0%) |
| 2026-06-01 | 16 | 16 (100.0%) | 16 (100.0%) |
| 2026-06-03 | 3 | 3 (100.0%) | 3 (100.0%) |
| 2026-06-04 | 40 | 40 (100.0%) | 40 (100.0%) |
| 2026-06-17 | 119 | 119 (100.0%) | 119 (100.0%) |
| 2026-06-25 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-09-23 | 3 | 3 (100.0%) | 3 (100.0%) |
| 2026-10-05 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-10-08 | 1 | 1 (100.0%) | 1 (100.0%) |

Mean per-wave detection at HIGH+: 93.7% over 45 waves.

## What fired on detected samples (HIGH+, once per sample)

| Rule | Samples |
|---|---|
| `npm.install-hook.added` | 1102 |
| `behavior.added.net.host` | 896 |
| `behavior.added.exec.process` | 674 |
| `behavior.added.net.outbound` | 538 |
| `behavior.added.code.dynamic` | 392 |
| `dependency.npm.install-hook.added` | 147 |
| `dependency.behavior.added.net.host` | 146 |
| `dependency.behavior.added.net.outbound` | 146 |
| `dependency.behavior.added.code.obfuscated` | 119 |
| `dependency.behavior.added.code.dynamic` | 119 |
| `npm.dependency.added-unregistered` | 111 |
| `behavior.added.code.obfuscated` | 89 |
| `dependency.behavior.added.net.send` | 27 |
| `npm.install-hook.changed` | 12 |
| `behavior.added.net.send` | 7 |

## New dependencies

- samples that add at least one dependency: 257
- detected at HIGH through a new dependency's install-time behavior: 147
- of those, detected *only* that way: 118

## False alarms on clean updates

Each clean baseline diffed against the clean version before it (both from the
registry, neither listed as malicious). Some of these HIGHs are real changes worth a
look (a new install script is one); this counts them all as alarms.

- clean updates: 904
- **flagged at HIGH or above: 12 (1.3%)**

| Rule (HIGH+, once per update) | Updates |
|---|---|
| `behavior.added.net.outbound` | 4 |
| `behavior.added.exec.process` | 3 |
| `npm.provenance.dropped` | 2 |
| `behavior.added.code.dynamic` | 2 |
| `npm.install-hook.changed` | 1 |
| `behavior.added.net.send` | 1 |

## Missed at HIGH

| Package | Version | Baseline | Discovered | Max | Findings (MEDIUM+) |
|---|---|---|---|---|---|
| `@rxap/ngx-bootstrap` | 19.0.3 | 19.0.3-dev.0 | 2025-03-20 | info | none |
| `@rxap/ngx-bootstrap` | 19.0.4 | 19.0.4-dev.1 | 2025-06-24 | info | none |
| `@coveops/abi` | 2.0.1 | 2.0.0 | 2025-09-09 | medium | medium behavior.added.code.obfuscated; medium behavior.added.code.obfuscated |
| `@thangved/callback-window` | 1.1.4 | 1.1.3-0 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `@tnf-dev/api` | 1.0.8 | 1.0.7 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `@tnf-dev/core` | 1.0.8 | 1.0.7 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `@tnf-dev/js` | 1.0.8 | 1.0.7 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `@tnf-dev/mui` | 1.0.8 | 1.0.7 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `@tnf-dev/react` | 1.0.8 | 1.0.7 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `airchief` | 0.3.1 | 0.3.0 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `airpilot` | 0.8.8 | 0.8.7 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `html-to-base64-image` | 1.0.2 | 1.0.1 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `json-rules-engine-simplified` | 0.2.1 | 0.2.0 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `jumpgate` | 0.0.2 | 0.0.1 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `mcp-knowledge-base` | 0.0.2 | 0.0.1 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `mcp-knowledge-graph` | 1.2.1 | 1.2.0 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `oradm-to-sqlz` | 1.1.2 | 1.1.1 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `react-complaint-image` | 0.0.32 | 0.0.31 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `react-jsonschema-form-conditionals` | 0.3.18 | 0.3.17 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `thangved-react-grid` | 1.0.3 | 1.0.2 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic |
| `tvi-cli` | 0.1.5 | 0.1.4 | 2025-09-14 | medium | medium npm.hook-lookalike.added; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `mgc` | 1.2.1 | 0.0.1-security | 2026-04-02 | medium | medium npm.dependency.added; medium npm.dependency.added; medium npm.dependency.added; medium npm.dependency.added |

Timing: median 299 ms, p95 996 ms per diff (offline, release build).
