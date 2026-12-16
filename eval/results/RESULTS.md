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
- **detected at HIGH or above: 1125/1373 (81.9%)**
- detected at MEDIUM or above: 1332/1373 (97.0%)

Skipped, by reason:

- 43: no earlier clean version on the registry
- 32: registry HTTP 404

## By discovery date (campaign proxy)

| Discovered | Analyzed | HIGH+ | MEDIUM+ |
|---|---|---|---|
| 2024-12-03 | 1 | 0 (0.0%) | 1 (100.0%) |
| 2024-12-20 | 10 | 10 (100.0%) | 10 (100.0%) |
| 2025-03-20 | 1 | 0 (0.0%) | 0 (0.0%) |
| 2025-04-21 | 5 | 1 (20.0%) | 3 (60.0%) |
| 2025-06-06 | 1 | 0 (0.0%) | 0 (0.0%) |
| 2025-06-07 | 17 | 0 (0.0%) | 0 (0.0%) |
| 2025-06-24 | 1 | 0 (0.0%) | 0 (0.0%) |
| 2025-07-17 | 2 | 2 (100.0%) | 2 (100.0%) |
| 2025-07-18 | 7 | 7 (100.0%) | 7 (100.0%) |
| 2025-07-19 | 2 | 2 (100.0%) | 2 (100.0%) |
| 2025-07-20 | 10 | 10 (100.0%) | 10 (100.0%) |
| 2025-08-26 | 7 | 7 (100.0%) | 7 (100.0%) |
| 2025-09-08 | 14 | 0 (0.0%) | 0 (0.0%) |
| 2025-09-09 | 4 | 0 (0.0%) | 0 (0.0%) |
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
| 2026-03-31 | 1 | 0 (0.0%) | 1 (100.0%) |
| 2026-04-02 | 4 | 3 (75.0%) | 4 (100.0%) |
| 2026-04-08 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-04-21 | 14 | 14 (100.0%) | 14 (100.0%) |
| 2026-04-22 | 2 | 2 (100.0%) | 2 (100.0%) |
| 2026-04-23 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-04-29 | 4 | 4 (100.0%) | 4 (100.0%) |
| 2026-05-11 | 159 | 99 (62.3%) | 159 (100.0%) |
| 2026-05-12 | 4 | 1 (25.0%) | 4 (100.0%) |
| 2026-05-14 | 1 | 0 (0.0%) | 0 (0.0%) |
| 2026-05-19 | 51 | 47 (92.2%) | 51 (100.0%) |
| 2026-06-01 | 16 | 16 (100.0%) | 16 (100.0%) |
| 2026-06-03 | 3 | 3 (100.0%) | 3 (100.0%) |
| 2026-06-04 | 40 | 40 (100.0%) | 40 (100.0%) |
| 2026-06-17 | 119 | 2 (1.7%) | 119 (100.0%) |
| 2026-06-25 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-09-23 | 3 | 3 (100.0%) | 3 (100.0%) |
| 2026-10-05 | 1 | 1 (100.0%) | 1 (100.0%) |
| 2026-10-08 | 1 | 1 (100.0%) | 1 (100.0%) |

Mean per-wave detection at HIGH+: 72.0% over 45 waves.

## What fired on detected samples (HIGH+, once per sample)

| Rule | Samples |
|---|---|
| `npm.install-hook.added` | 1102 |
| `behavior.added.net.host` | 896 |
| `behavior.added.exec.process` | 674 |
| `behavior.added.net.outbound` | 538 |
| `behavior.added.code.dynamic` | 392 |
| `npm.install-hook.changed` | 12 |

## Missed at HIGH

| Package | Version | Baseline | Discovered | Max | Findings (MEDIUM+) |
|---|---|---|---|---|---|
| `@solana/web3.js` | 1.95.7 | 1.95.5 | 2024-12-03 | medium | medium behavior.added.net.host |
| `@rxap/ngx-bootstrap` | 19.0.3 | 19.0.3-dev.0 | 2025-03-20 | info | none |
| `xrpl` | 4.2.1 | 4.2.0 | 2025-04-21 | info | none |
| `xrpl` | 4.2.2 | 4.2.0 | 2025-04-21 | info | none |
| `xrpl` | 4.2.3 | 4.2.0 | 2025-04-21 | medium | medium behavior.added.net.host |
| `xrpl` | 4.2.4 | 4.2.0 | 2025-04-21 | medium | medium behavior.added.net.host |
| `@react-native-aria/focus` | 0.2.10 | 0.2.9 | 2025-06-06 | info | none |
| `@gluestack-ui/utils` | 0.1.16 | 0.1.15 | 2025-06-07 | info | none |
| `@gluestack-ui/utils` | 0.1.17 | 0.1.15 | 2025-06-07 | info | none |
| `@react-native-aria/button` | 0.2.11 | 0.2.10 | 2025-06-07 | info | none |
| `@react-native-aria/checkbox` | 0.2.11 | 0.2.10 | 2025-06-07 | info | none |
| `@react-native-aria/combobox` | 0.2.8 | 0.2.7 | 2025-06-07 | info | none |
| `@react-native-aria/disclosure` | 0.2.9 | 0.2.8 | 2025-06-07 | info | none |
| `@react-native-aria/interactions` | 0.2.17 | 0.2.16 | 2025-06-07 | info | none |
| `@react-native-aria/listbox` | 0.2.10 | 0.2.9 | 2025-06-07 | info | none |
| `@react-native-aria/menu` | 0.2.16 | 0.2.15 | 2025-06-07 | info | none |
| `@react-native-aria/overlays` | 0.3.16 | 0.3.15 | 2025-06-07 | info | none |
| `@react-native-aria/radio` | 0.2.14 | 0.2.13 | 2025-06-07 | info | none |
| `@react-native-aria/separator` | 0.2.7 | 0.2.6 | 2025-06-07 | info | none |
| `@react-native-aria/slider` | 0.2.13 | 0.2.12 | 2025-06-07 | info | none |
| `@react-native-aria/switch` | 0.2.5 | 0.2.4 | 2025-06-07 | info | none |
| `@react-native-aria/tabs` | 0.2.14 | 0.2.13 | 2025-06-07 | info | none |
| `@react-native-aria/toggle` | 0.2.12 | 0.2.11 | 2025-06-07 | info | none |
| `@react-native-aria/utils` | 0.2.13 | 0.2.12 | 2025-06-07 | info | none |
| `@rxap/ngx-bootstrap` | 19.0.4 | 19.0.4-dev.1 | 2025-06-24 | info | none |
| `ansi-regex` | 6.2.1 | 6.2.0 | 2025-09-08 | none | none |
| `ansi-styles` | 6.2.2 | 6.2.1 | 2025-09-08 | none | none |
| `backslash` | 0.2.1 | 0.2.0 | 2025-09-08 | none | none |
| `chalk-template` | 1.1.1 | 1.1.0 | 2025-09-08 | none | none |
| `color-convert` | 3.1.1 | 3.1.0 | 2025-09-08 | none | none |
| `color-name` | 2.0.1 | 2.0.0 | 2025-09-08 | none | none |
| `debug` | 4.4.2 | 4.4.1 | 2025-09-08 | none | none |
| `error-ex` | 1.3.3 | 1.3.2 | 2025-09-08 | none | none |
| `has-ansi` | 6.0.1 | 6.0.0 | 2025-09-08 | none | none |
| `is-arrayish` | 0.3.3 | 0.3.2 | 2025-09-08 | none | none |
| `simple-swizzle` | 0.2.3 | 0.2.2 | 2025-09-08 | none | none |
| `slice-ansi` | 7.1.1 | 7.1.0 | 2025-09-08 | none | none |
| `supports-hyperlinks` | 4.1.1 | 4.1.0 | 2025-09-08 | none | none |
| `wrap-ansi` | 9.0.1 | 9.0.0 | 2025-09-08 | none | none |
| `@coveops/abi` | 2.0.1 | 2.0.0 | 2025-09-09 | none | none |
| `@duckdb/duckdb-wasm` | 1.29.2 | 1.29.1-dev9.0 | 2025-09-09 | none | none |
| `@duckdb/node-api` | 1.3.3 | 1.3.2-alpha.26 | 2025-09-09 | none | none |
| `duckdb` | 1.3.3 | 1.3.3-dev4.0 | 2025-09-09 | none | none |
| `@thangved/callback-window` | 1.1.4 | 1.1.3-0 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `@tnf-dev/api` | 1.0.8 | 1.0.7 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `@tnf-dev/core` | 1.0.8 | 1.0.7 | 2025-09-14 | medium | medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `@tnf-dev/js` | 1.0.8 | 1.0.7 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `@tnf-dev/mui` | 1.0.8 | 1.0.7 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `@tnf-dev/react` | 1.0.8 | 1.0.7 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `airchief` | 0.3.1 | 0.3.0 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `airpilot` | 0.8.8 | 0.8.7 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `html-to-base64-image` | 1.0.2 | 1.0.1 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `json-rules-engine-simplified` | 0.2.1 | 0.2.0 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `jumpgate` | 0.0.2 | 0.0.1 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `mcp-knowledge-base` | 0.0.2 | 0.0.1 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `mcp-knowledge-graph` | 1.2.1 | 1.2.0 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `oradm-to-sqlz` | 1.1.2 | 1.1.1 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `react-complaint-image` | 0.0.32 | 0.0.31 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `react-jsonschema-form-conditionals` | 0.3.18 | 0.3.17 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `thangved-react-grid` | 1.0.3 | 1.0.2 | 2025-09-14 | medium | medium behavior.added.net.outbound; medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `tvi-cli` | 0.1.5 | 0.1.4 | 2025-09-14 | medium | medium behavior.added.code.dynamic; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `axios` | 1.14.1 | 1.14.0 | 2026-03-31 | medium | medium npm.dependency.added |
| `mgc` | 1.2.1 | 0.0.1-security | 2026-04-02 | medium | medium npm.dependency.added; medium npm.dependency.added; medium npm.dependency.added; medium npm.dependency.added |
| `@tanstack/arktype-adapter` | 1.166.12 | 1.166.9 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/eslint-plugin-router` | 1.161.12 | 1.161.6 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/eslint-plugin-router` | 1.161.9 | 1.161.6 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/eslint-plugin-start` | 0.0.4 | 0.0.1 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/eslint-plugin-start` | 0.0.7 | 0.0.1 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/history` | 1.161.9 | 1.161.6 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/nitro-v2-vite-plugin` | 1.154.12 | 1.154.9 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/react-router` | 1.169.5 | 1.169.2 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/react-router` | 1.169.8 | 1.169.2 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/react-router-devtools` | 1.166.16 | 1.166.13 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/react-start` | 1.167.68 | 1.167.65 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/react-start` | 1.167.71 | 1.167.65 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/react-start-client` | 1.166.51 | 1.166.48 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/react-start-client` | 1.166.54 | 1.166.48 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/react-start-rsc` | 0.0.47 | 0.0.44 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/react-start-rsc` | 0.0.50 | 0.0.44 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/react-start-server` | 1.166.55 | 1.166.52 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-cli` | 1.166.46 | 1.166.43 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-cli` | 1.166.49 | 1.166.43 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-core` | 1.169.5 | 1.169.2 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-core` | 1.169.8 | 1.169.2 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-devtools` | 1.166.16 | 1.166.13 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-devtools-core` | 1.167.6 | 1.167.3 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-devtools-core` | 1.167.9 | 1.167.3 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-generator` | 1.166.45 | 1.166.42 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-generator` | 1.166.48 | 1.166.42 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-plugin` | 1.167.38 | 1.167.35 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-plugin` | 1.167.41 | 1.167.35 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-ssr-query-core` | 1.168.3 | 1.168.0 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-ssr-query-core` | 1.168.6 | 1.168.0 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-utils` | 1.161.11 | 1.161.8 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-utils` | 1.161.14 | 1.161.8 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/router-vite-plugin` | 1.166.53 | 1.166.50 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/solid-router` | 1.169.5 | 1.169.2 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/solid-router` | 1.169.8 | 1.169.2 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/solid-router-devtools` | 1.166.16 | 1.166.13 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/solid-router-ssr-query` | 1.166.15 | 1.166.12 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/solid-start` | 1.167.65 | 1.167.62 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/solid-start` | 1.167.68 | 1.167.62 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/solid-start-client` | 1.166.50 | 1.166.47 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/solid-start-server` | 1.166.54 | 1.166.51 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/start-client-core` | 1.168.5 | 1.168.2 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/start-client-core` | 1.168.8 | 1.168.2 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/start-fn-stubs` | 1.161.9 | 1.161.6 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/start-plugin-core` | 1.169.23 | 1.169.20 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/start-plugin-core` | 1.169.26 | 1.169.20 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/start-server-core` | 1.167.33 | 1.167.30 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/start-server-core` | 1.167.36 | 1.167.30 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/start-static-server-functions` | 1.166.44 | 1.166.41 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/start-storage-context` | 1.166.38 | 1.166.35 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/virtual-file-routes` | 1.161.10 | 1.161.7 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/vue-router` | 1.169.5 | 1.169.2 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/vue-router` | 1.169.8 | 1.169.2 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/vue-router-devtools` | 1.166.16 | 1.166.13 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/vue-router-ssr-query` | 1.166.15 | 1.166.12 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/vue-start` | 1.167.61 | 1.167.58 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/vue-start` | 1.167.64 | 1.167.58 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/vue-start-client` | 1.166.46 | 1.166.43 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/vue-start-server` | 1.166.50 | 1.166.47 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@tanstack/zod-adapter` | 1.166.12 | 1.166.9 | 2026-05-11 | medium | medium npm.dependency.added; medium behavior.added.net.outbound; medium behavior.added.net.outbound; medium behavior.added.net.outbound |
| `@opensearch-project/opensearch` | 3.5.3 | 3.5.1 | 2026-05-12 | medium | medium npm.dependency.added |
| `@opensearch-project/opensearch` | 3.7.0 | 3.6.0 | 2026-05-12 | medium | medium npm.dependency.added |
| `@opensearch-project/opensearch` | 3.8.0 | 3.6.0 | 2026-05-12 | medium | medium npm.dependency.added |
| `node-ipc` | 12.0.1 | 12.0.0 | 2026-05-14 | info | none |
| `echarts-for-react` | 3.0.7 | 3.0.6 | 2026-05-19 | medium | medium npm.dependency.added |
| `jest-canvas-mock` | 2.5.3 | 2.5.2 | 2026-05-19 | medium | medium npm.dependency.added |
| `jest-date-mock` | 1.0.11 | 1.0.10 | 2026-05-19 | medium | medium npm.dependency.added |
| `size-sensor` | 1.0.4 | 1.0.3 | 2026-05-19 | medium | medium npm.dependency.added |
| `@mastra/acp` | 0.2.2 | 0.2.2-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/agent-browser` | 0.3.2 | 0.3.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/agentcore` | 0.2.2 | 0.2.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/agentfs` | 0.1.1 | 0.1.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/ai-sdk` | 1.4.6 | 1.4.5 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/arize` | 1.2.3 | 1.2.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/arthur` | 0.3.3 | 0.3.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/auth` | 1.0.3 | 1.0.3-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/auth-auth0` | 1.0.2 | 1.0.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/auth-better-auth` | 1.0.4 | 1.0.4-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/auth-clerk` | 1.0.3 | 1.0.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/auth-cloud` | 1.1.4 | 1.1.3 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/auth-firebase` | 1.0.1 | 1.0.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/auth-okta` | 0.0.5 | 0.0.4 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/auth-studio` | 1.2.4 | 1.2.3 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/auth-supabase` | 1.0.2 | 1.0.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/auth-workos` | 1.5.3 | 1.5.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/azure` | 0.2.3 | 0.2.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/braintrust` | 1.1.4 | 1.1.3 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/brightdata` | 0.2.2 | 0.2.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/browser-viewer` | 0.1.3 | 0.1.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/chroma` | 1.0.2 | 1.0.2-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/claude` | 1.0.3 | 1.0.2 | 2026-06-17 | medium | medium npm.dependency.added; medium npm.dependency.added |
| `@mastra/clickhouse` | 1.10.1 | 1.10.1-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/client-js` | 1.24.1 | 1.24.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/cloud` | 0.1.24 | 0.1.23 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/cloudflare` | 1.4.2 | 1.4.2-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/cloudflare-d1` | 1.0.7 | 1.0.7-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/codemod` | 1.0.4 | 1.0.3 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/convex` | 1.2.2 | 1.2.2-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/core` | 1.42.1 | 1.42.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/couchbase` | 1.0.4 | 1.0.4-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/cursor` | 0.2.1 | 0.2.1-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/dane` | 1.0.2 | 1.0.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/daytona` | 0.4.2 | 0.4.2-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/deployer` | 1.42.1 | 1.42.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/deployer-cloud` | 1.42.1 | 1.42.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/deployer-cloudflare` | 1.1.44 | 1.1.43 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/deployer-netlify` | 1.1.20 | 1.1.19 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/deployer-vercel` | 1.1.38 | 1.1.37 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/docker` | 0.3.1 | 0.3.1-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/duckdb` | 1.4.3 | 1.4.3-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/dynamodb` | 1.0.9 | 1.0.9-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/e2b` | 0.3.4 | 0.3.3 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/editor` | 0.11.3 | 0.11.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/elasticsearch` | 1.2.1 | 1.2.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/engine` | 0.1.1 | 0.1.0-alpha.84 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/express` | 1.3.31 | 1.3.30 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/files-sdk` | 0.2.1 | 0.2.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/gcs` | 0.2.3 | 0.2.3-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/github-signals` | 0.1.2 | 0.1.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/google-drive` | 0.1.1 | 0.1.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/hono` | 1.4.26 | 1.4.25 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/inngest` | 1.5.2 | 1.5.2-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/koa` | 1.5.14 | 1.5.13 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/laminar` | 1.2.3 | 1.2.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/libsql` | 1.13.1 | 1.13.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/mcp` | 1.10.1 | 1.10.1-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/mcp-docs-server` | 1.1.47 | 1.1.46 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/memory` | 1.20.4 | 1.20.3 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/modal` | 0.2.2 | 0.2.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/mongodb` | 1.9.3 | 1.9.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/mysql` | 0.1.1 | 0.1.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/nestjs` | 0.1.15 | 0.1.14 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/node-audio` | 0.1.8 | 0.1.7 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/node-speaker` | 0.1.1 | 0.1.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/openai` | 1.0.2 | 1.0.1-alpha.50 | 2026-06-17 | medium | medium npm.dependency.added; medium npm.dependency.added |
| `@mastra/opencode` | 0.0.47 | 0.0.46 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/opensearch` | 1.0.3 | 1.0.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/otel-bridge` | 1.2.3 | 1.2.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/otel-exporter` | 1.2.3 | 1.2.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/perplexity` | 0.1.1 | 0.1.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/pg` | 1.13.1 | 1.13.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/pinecone` | 1.0.2 | 1.0.2-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/playground-ui` | 33.0.1 | 33.0.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/posthog` | 1.0.29 | 1.0.28 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/qdrant` | 1.0.3 | 1.0.3-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/rag` | 2.2.2 | 2.2.2-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added; medium npm.dependency.added; medium npm.dependency.added |
| `@mastra/railway` | 0.1.1 | 0.1.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/react` | 1.0.1 | 1.0.0-beta.25 | 2026-06-17 | medium | medium npm.dependency.added; medium npm.dependency.added |
| `@mastra/redis` | 1.1.3 | 1.1.3-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/redis-streams` | 0.0.4 | 0.0.3 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/s3` | 0.5.3 | 0.5.3-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/s3vectors` | 1.0.7 | 1.0.7-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/schema-compat` | 1.2.12 | 1.2.11 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/sentry` | 1.1.4 | 1.1.3 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/slack` | 1.3.1 | 1.3.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/spanner` | 1.1.2 | 1.1.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/speech-azure` | 0.2.1 | 0.2.0-alpha.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/speech-elevenlabs` | 0.2.1 | 0.2.0-alpha.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/speech-google` | 0.2.1 | 0.2.0-alpha.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/speech-murf` | 0.2.1 | 0.2.0-alpha.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/speech-replicate` | 0.2.1 | 0.2.0-alpha.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/stagehand` | 0.2.5 | 0.2.4 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/tavily` | 1.0.3 | 1.0.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/temporal` | 0.1.14 | 0.1.13 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/turbopuffer` | 1.0.3 | 1.0.3-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/twilio` | 1.0.2 | 1.0.1-alpha.55 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/upstash` | 1.1.3 | 1.1.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/vectorize` | 1.0.3 | 1.0.3-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-cloudflare` | 0.12.3 | 0.12.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-deepgram` | 0.12.2 | 0.12.2-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-elevenlabs` | 0.12.2 | 0.12.2-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-gladia` | 0.12.2 | 0.12.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-google` | 0.12.3 | 0.12.3-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-google-gemini-live` | 0.12.2 | 0.12.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-inworld` | 0.3.1 | 0.3.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-modelslab` | 0.1.2 | 0.1.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-murf` | 0.12.3 | 0.12.2 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-openai` | 0.12.3 | 0.12.3-alpha.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-openai-realtime` | 0.12.6 | 0.12.5 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-playai` | 0.12.2 | 0.12.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-sarvam` | 1.0.2 | 1.0.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-speechify` | 0.12.2 | 0.12.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `@mastra/voice-xai-realtime` | 0.1.2 | 0.1.1 | 2026-06-17 | medium | medium npm.dependency.added |
| `create-mastra` | 1.13.1 | 1.13.0 | 2026-06-17 | medium | medium npm.dependency.added |
| `mastra` | 1.13.1 | 1.13.0 | 2026-06-17 | medium | medium npm.dependency.added |

Timing: median 188 ms, p95 614 ms per diff (offline, release build).
