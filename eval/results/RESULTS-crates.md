# turncoat evaluation: crates.io clean releases

Dataset: the latest two stable, unyanked releases of each of the 300 most downloaded crates
on crates.io (2026-12-18), listed in `eval/benign-crates-300.txt`. Each pair is diffed with
new dependencies inspected, as the CLI does by default (`eval/harness_crates.py`; per-pair
rows in `results-crates.jsonl`). Both `.crate` files are checked against the index's sha256;
nothing is compiled or run.

There is no public corpus of malicious crates (crates.io deletes them), so recall is checked
with inert replicas of published incidents in the test suite instead: arrayref's
`proc-macro1` and rustdecimal (see `docs/MILESTONES.md`, M5).

## Summary

- pairs: 300, errors: 0
- **flagged HIGH or above: 0/300 (0.0%)**
- flagged MEDIUM or above: 9/300 (3.0%)
- highest finding LOW: 34; INFO: 113; nothing: 144
- time per pair, warm cache: median 99 ms, p90 267 ms, slowest 2.4 s

## The 9 at MEDIUM

| Pair | Finding |
|---|---|
| itertools 0.15.0..0.16.0 | publisher changed, to an account that never published it before |
| lazy_static 1.5.0..1.5.1 | publisher changed, first-time account |
| pin-utils 0.1.0..0.1.1 | publisher changed, first-time account |
| nu-ansi-term 0.50.1..0.50.3 | publisher changed, first-time account |
| potential_utf 0.1.5..0.1.6 | publisher changed, first-time account |
| axum 0.8.8..0.8.9 | publisher changed, first-time account |
| quick-xml 0.41.0..0.42.0 | publisher changed, first-time account |
| cpufeatures 0.3.1..0.3.2 | new build script runs `$RUSTC` (build tool) |
| allocator-api2 0.3.1..0.4.0 | its new dependency serde_core's build script runs rustc |

A first-time publisher is what a newly added owner, or a takeover through one, looks like;
here they are maintainers joining a project. The two rustc probes are capped at MEDIUM by
design.
