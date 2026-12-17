//! Real-PyPI regression suite. Needs network; run with `cargo test --release -- --ignored`.
//!
//! * Quiet: real releases of popular projects (`eval/benign-pypi.txt`) must not produce findings
//!   above their allowed severity.
//! * Visible: known build-time code in a real sdist must still be seen, and so must what a new
//!   dependency runs on every Python start and who attested each release (PEP 740).

use std::path::PathBuf;

use turncoat_core::fetch::default_cache_dir;
use turncoat_core::model::{Severity, Tier};
use turncoat_core::pypi_index::{PypiSpec, parse_range};
use turncoat_core::{Options, Source, diff};

fn options() -> Options {
    Options {
        cache: default_cache_dir(),
        offline: false,
        new_dependencies: true,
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

#[test]
#[ignore = "network"]
fn new_dependencies_are_inspected() {
    // A local package whose new version starts requiring coverage (whose wheel ships
    // `a1_coverage.pth`) and a name no one has registered.
    let root = std::env::temp_dir().join(format!("turncoat-newdeps-{}", std::process::id()));
    let write = |version: &str, requires: &[&str]| {
        let dir = root.join(version);
        let meta = dir.join(format!("p-{version}.dist-info"));
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::create_dir_all(dir.join("p")).unwrap();
        std::fs::write(dir.join("p/__init__.py"), "").unwrap();
        let mut text = format!("Metadata-Version: 2.1\nName: p\nVersion: {version}\n");
        for r in requires {
            text.push_str(&format!("Requires-Dist: {r}\n"));
        }
        std::fs::write(meta.join("METADATA"), text).unwrap();
        dir
    };
    let old = write("1.0", &[]);
    let new = write(
        "1.1",
        &["coverage==7.18.0", "turncoat-regression-absent-7f3c9a1e"],
    );
    let report = diff(&Source::Dir(old), &Source::Dir(new), &options()).unwrap();
    std::fs::remove_dir_all(&root).ok();
    let got: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.rule != "pypi.dependency.added")
        .map(|f| {
            format!(
                "{} {} {}",
                f.severity,
                f.rule,
                f.file.as_deref().unwrap_or("-")
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            "HIGH pypi.dependency.missing METADATA",
            // coverage is long established: MEDIUM, not HIGH.
            "MEDIUM dependency.pypi.pth.added coverage-7.18.0/a1_coverage.pth",
        ],
        "{:#?}",
        report.findings
    );
}

#[test]
#[ignore = "network"]
fn provenance_is_compared() {
    // sampleproject 4.0.0 is attested by pypa/sampleproject's release workflow; 3.0.0 is not.
    // Diffed backwards, the attestation disappears.
    let rules = |range: &str| -> Vec<String> {
        let (old, new) = parse_range(range).unwrap();
        diff(&pypi(old), &pypi(new), &options())
            .unwrap()
            .findings
            .iter()
            .filter(|f| f.rule.contains("provenance") || f.rule.contains("publisher"))
            .map(|f| format!("{} {} {}", f.severity, f.rule, f.message))
            .collect()
    };
    assert_eq!(
        rules("sampleproject@3.0.0..4.0.0"),
        [
            "INFO pypi.provenance.added Now published with a PEP 740 attestation, by GitHub `pypa/sampleproject`, workflow `release.yml`"
        ]
    );
    let dropped = rules("sampleproject@4.0.0..3.0.0");
    assert_eq!(dropped.len(), 1, "{dropped:?}");
    assert!(
        dropped[0].starts_with("HIGH pypi.provenance.dropped"),
        "{dropped:?}"
    );
}
