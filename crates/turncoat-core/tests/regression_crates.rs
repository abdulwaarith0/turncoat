//! Real-crates.io regression suite. Needs network; run with `cargo test --release -- --ignored`.
//!
//! * Quiet: real versions of popular crates (`eval/benign-crates.txt`) must not produce
//!   findings above their allowed severity.
//! * Visible: what a real build script runs must still be seen, new dependencies must be
//!   looked inside, and who published a version must be read.

use std::path::PathBuf;

use turncoat_core::crates_index::{Index, parse_range, parse_spec};
use turncoat_core::fetch::default_cache_dir;
use turncoat_core::model::{Severity, Tier};
use turncoat_core::{Options, Source, diff, inspect};

fn options() -> Options {
    Options {
        cache: default_cache_dir(),
        offline: false,
        // As the CLI does by default.
        new_dependencies: true,
    }
}

#[test]
#[ignore = "network"]
fn benign_versions_stay_quiet() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let list = std::fs::read_to_string(root.join("eval/benign-crates.txt")).unwrap();
    let mut failures = Vec::new();
    let mut checked = 0;
    for line in list.lines() {
        let line = line.split('#').next().unwrap().trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let range = parts.next().unwrap();
        let allowed = parts
            .next()
            .map(|s| Severity::parse(s).unwrap_or_else(|| panic!("bad severity in: {line}")))
            .unwrap_or(Severity::Low);
        let (old, new) = parse_range(range).unwrap();
        let report = match diff(&Source::Crates(old), &Source::Crates(new), &options()) {
            Ok(r) => r,
            Err(e) => {
                failures.push(format!("{range}: error: {e}"));
                continue;
            }
        };
        checked += 1;
        for f in report.findings.iter().filter(|f| f.severity > allowed) {
            failures.push(format!(
                "{range}: {} {} {}:{} {}",
                f.severity,
                f.rule,
                f.file.as_deref().unwrap_or(""),
                f.line.unwrap_or(0),
                f.message
            ));
        }
    }
    assert!(checked >= 20, "only {checked} ranges checked");
    assert!(
        failures.is_empty(),
        "{} unexpected findings:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
#[ignore = "network"]
fn a_build_script_probing_rustc_is_visible() {
    // anyhow's build.rs runs `$RUSTC` to learn what the compiler supports.
    let report = inspect(
        &Source::Crates(parse_spec("anyhow@1.0.105").unwrap()),
        &options(),
        true,
    )
    .unwrap();
    let f = report
        .findings
        .iter()
        .find(|f| f.rule == "behavior.added.exec.process")
        .unwrap_or_else(|| panic!("{:#?}", report.findings));
    assert_eq!(
        (f.tier, f.severity, f.file.as_deref()),
        (Some(Tier::Install), Severity::Medium, Some("build.rs"))
    );
    assert!(f.message.contains("build tool: rustc"), "{}", f.message);
}

#[test]
#[ignore = "network"]
fn publishers_are_read() {
    let index = Index::new(default_cache_dir(), false);
    let zizmor = index
        .publication(&parse_spec("zizmor@1.33.1").unwrap())
        .unwrap();
    assert_eq!(zizmor.trusted.as_deref(), Some("github:zizmorcore/zizmor"));
    let syn = index
        .publication(&parse_spec("syn@3.0.10").unwrap())
        .unwrap();
    assert_eq!(
        (syn.account.as_deref(), syn.trusted),
        (Some("dtolnay"), None)
    );
}

#[test]
#[ignore = "network"]
fn new_dependencies_are_inspected() {
    // getrandom 0.4.0 added `rand_core` and `wasip3`, and moved to trusted publishing.
    let (old, new) = parse_range("getrandom@0.3.4..0.4.0").unwrap();
    let report = diff(&Source::Crates(old), &Source::Crates(new), &options()).unwrap();
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(
        rules.contains(&"crate.trusted-publishing.added"),
        "{rules:?}"
    );
    assert!(
        !rules.iter().any(|r| *r == "crate.dependency.not-inspected"),
        "{:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().all(|f| f.severity <= Severity::Low),
        "{:#?}",
        report.findings
    );
}
