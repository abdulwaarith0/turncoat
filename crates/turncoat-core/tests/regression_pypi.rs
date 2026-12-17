//! Real-PyPI regression suite. Needs network; run with `cargo test --release -- --ignored`.
//!
//! * Quiet: real releases of popular projects (`eval/benign-pypi.txt`) must not produce findings
//!   above their allowed severity.
//! * Visible: known build-time code in a real sdist must still be seen.

use std::path::PathBuf;

use turncoat_core::fetch::default_cache_dir;
use turncoat_core::model::{Severity, Tier};
use turncoat_core::pypi_index::{PypiSpec, parse_range};
use turncoat_core::{Options, Source, diff};

fn options() -> Options {
    Options {
        cache: default_cache_dir(),
        offline: false,
        new_dependencies: false,
    }
}

fn pypi(spec: PypiSpec) -> Source {
    Source::Pypi(spec)
}

#[test]
#[ignore = "network"]
fn benign_releases_stay_quiet() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let list = std::fs::read_to_string(root.join("eval/benign-pypi.txt")).unwrap();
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
            .unwrap_or(Severity::Medium);
        let (old, new) = parse_range(range).unwrap();
        let report = match diff(&pypi(old), &pypi(new), &options()) {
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
fn in_tree_build_backend_is_visible() {
    // PyYAML 6.0.2 builds through `packaging/_pyyaml_pep517.py`, shipped in the sdist.
    let (old, new) = parse_range("pyyaml@6.0.1..6.0.2#sdist").unwrap();
    let report = diff(&pypi(old), &pypi(new), &options()).unwrap();
    let f = report
        .findings
        .iter()
        .find(|f| f.rule == "pypi.build-backend.in-tree")
        .unwrap_or_else(|| panic!("{:#?}", report.findings));
    assert_eq!(f.tier, Some(Tier::Install));
    assert!(
        f.message.contains("packaging/_pyyaml_pep517.py"),
        "{}",
        f.message
    );
}
