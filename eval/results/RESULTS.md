# turncoat evaluation: npm compromised packages

Dataset: DataDog/malicious-software-packages-dataset, `samples/npm/compromised_lib`
(hijacked versions of real packages). Each sample is diffed against the version a user
would upgrade from: the previous stable release on the registry (prereleases only for a
prerelease sample or when no stable one exists) that the dataset doesn't list as
malicious; npm's `0.0.1-security` placeholders never count. A sample counts as
detected when turncoat reports a finding at or above the threshold; HIGH is the default
`--fail-on`, so it is the headline number.

## Summary

- samples: 1448
- analyzed: 1368
- skipped (no clean baseline or extraction problem): 80
- **detected at HIGH or above: 1357/1368 (99.2%)**
- detected at MEDIUM or above: 1366/1368 (99.9%)

Skipped, by reason:

- 48: no earlier clean version on the registry
- 32: registry HTTP 404

## By discovery date (campaign proxy)

| Discovered | Analyzed | HIGH+ | MEDIUM+ |
|---|---|---|---|
| 2024-12-03 | 1 | 0 (0.0%) | 1 (100.0%) |
| 2024-12-20 | 10 | 10 (100.0%) | 10 (100.0%) |
| 2025-03-20 | 1 | 0 (0.0%) | 0 (0.0%) |
| 2025-04-21 | 5 | 0 (0.0%) | 5 (100.0%) |
| 2025-06-06 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2025-06-07 | 17 | 17 (100.0%) | 17 (100.0%) |
| 2025-06-24 | 1 | 0 (0.0%) | 0 (0.0%) |
| 2025-07-17 | 2 | 2 (100.0%) | 2 (100.0%) |
| 2025-07-18 | 7 | 7 (100.0%) | 7 (100.0%) |
| 2025-07-19 | 2 | 2 (100.0%) | 2 (100.0%) |
| 2025-07-20 | 10 | 10 (100.0%) | 10 (100.0%) |
| 2025-08-26 | 7 | 7 (100.0%) | 7 (100.0%) |
| 2025-09-08 | 14 | 14 (100.0%) | 14 (100.0%) |
| 2025-09-09 | 4 | 4 (100.0%) | 4 (100.0%) |
| 2025-09-14 | 51 | 51 (100.0%) | 51 (100.0%) |
| 2025-09-15 | 163 | 163 (100.0%) | 163 (100.0%) |
| 2025-09-16 | 156 | 156 (100.0%) | 156 (100.0%) |
| 2025-11-24 | 412 | 412 (100.0%) | 412 (100.0%) |
| 2026-02-17 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-03-07 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-03-16 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-03-20 | 67 | 67 (100.0%) | 67 (100.0%) |
| 2026-03-21 | 10 | 10 (100.0%) | 10 (100.0%) |
| 2026-03-24 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-03-25 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-03-31 | 1 | 1 (100.0%) | 1 (100.0%) |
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
| 2026-09-23 | 3 | 0 (0.0%) | 3 (100.0%) |
| 2026-10-05 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-10-08 | 1 | 1 (100.0%) | 1 (100.0%) |

Mean per-wave detection at HIGH+: 88.4% over 43 waves.

## What fired on detected samples (HIGH+, once per sample)

| Rule | Samples |
|---|---|
| `npm.install-hook.added` | 1101 |
| `behavior.added.net.host` | 913 |
| `behavior.added.code.obfuscated` | 667 |
| `behavior.added.exec.process` | 660 |
| `behavior.added.net.outbound` | 533 |
| `behavior.added.code.dynamic` | 387 |
| `dependency.npm.install-hook.added` | 147 |
| `dependency.behavior.added.net.outbound` | 146 |
| `dependency.behavior.added.net.host` | 146 |
| `dependency.behavior.added.code.dynamic` | 119 |
| `dependency.behavior.added.code.obfuscated` | 119 |
| `npm.dependency.added-unregistered` | 111 |
| `behavior.added.exec.dropped` | 105 |
| `dependency.behavior.added.net.send` | 27 |
| `npm.install-hook.changed` | 12 |

## New dependencies

- samples that add at least one dependency: 247
- detected at HIGH through a new dependency's install-time behavior: 147
- of those, detected *only* that way: 119

## False alarms on clean updates

Each clean baseline diffed against the clean version before it (both from the
registry, neither listed as malicious). Some of these HIGHs are real changes worth a
look (a new install script is one); this counts them all as alarms.

- clean updates: 902
- **flagged at HIGH or above: 8 (0.9%)**

| Rule (HIGH+, once per update) | Updates |
|---|---|
| `npm.provenance.dropped` | 3 |
| `behavior.added.code.dynamic` | 3 |
| `behavior.added.net.outbound` | 2 |
| `npm.install-hook.changed` | 1 |

## Missed at HIGH

| Package | Version | Baseline | Discovered | Max | Findings (MEDIUM+) |
|---|---|---|---|---|---|
| `@solana/web3.js` | 1.95.7 | 1.95.5 | 2024-12-03 | medium | medium behavior.added.net.send; medium behavior.added.net.send; medium behavior.added.net.send; medium behavior.added.net.send |
| `@rxap/ngx-bootstrap` | 19.0.3 | 19.0.2 | 2025-03-20 | info | none |
| `xrpl` | 2.14.2 | 2.14.1 | 2025-04-21 | medium | medium npm.dependency.added; medium npm.dependency.added; medium npm.dependency.added; medium npm.dependency.added |
| `xrpl` | 4.2.1 | 4.2.0 | 2025-04-21 | medium | medium behavior.added.net.send; medium behavior.added.net.send |
| `xrpl` | 4.2.2 | 4.2.0 | 2025-04-21 | medium | medium behavior.added.net.send; medium behavior.added.net.send; medium behavior.added.net.send |
| `xrpl` | 4.2.3 | 4.2.0 | 2025-04-21 | medium | medium behavior.added.net.send; medium behavior.added.net.send; medium behavior.added.net.send; medium behavior.added.net.send |
| `xrpl` | 4.2.4 | 4.2.0 | 2025-04-21 | medium | medium behavior.added.net.send; medium behavior.added.net.send; medium behavior.added.net.send; medium behavior.added.net.send |
| `@rxap/ngx-bootstrap` | 19.0.4 | 19.0.2 | 2025-06-24 | info | none |
| `@memtensor/memos-cloud-openclaw-plugin` | 0.1.21 | 0.1.20 | 2026-09-23 | medium | medium file.executable.added; medium behavior.added.exec.process; medium behavior.added.exec.process |
| `@memtensor/memos-cloud-openclaw-plugin` | 0.1.23 | 0.1.22 | 2026-09-23 | medium | medium file.executable.added; medium behavior.added.exec.process; medium behavior.added.exec.process |
| `@memtensor/memos-cloud-openclaw-plugin` | 0.1.25 | 0.1.24 | 2026-09-23 | medium | medium file.executable.added; medium behavior.added.exec.process; medium behavior.added.exec.process |

Timing: median 365 ms, p95 1214 ms per diff (offline, release build).
