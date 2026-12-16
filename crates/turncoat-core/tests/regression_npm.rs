//! Real-registry regression suite. Needs network; run with `cargo test --release -- --ignored`.
//!
//! * Quiet: real version bumps of popular packages (`eval/benign-npm.txt`) must not produce
//!   findings above their allowed severity. Guards against noise creeping in.
//! * Visible: known install-time behavior in real packages must still be seen. Guards against
//!   the analyzer going blind.

use std::path::PathBuf;

use turncoat_core::fetch::{Spec, default_cache_dir, parse_range};
use turncoat_core::model::{Change, Severity, Tier};
use turncoat_core::{Options, Source, diff_npm};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn options() -> Options {
    Options {
        cache: default_cache_dir(),
        offline: false,
    }
}

#[test]
#[ignore = "network"]
fn benign_bumps_stay_quiet() {
    let list = std::fs::read_to_string(repo_root().join("eval/benign-npm.txt")).unwrap();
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
        let report = match diff_npm(&Source::Npm(old), &Source::Npm(new), &options()) {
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
    assert!(checked >= 25, "only {checked} ranges checked");
    assert!(
        failures.is_empty(),
        "{} unexpected findings:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
#[ignore = "network"]
fn esbuild_install_behavior_is_visible() {
    // An empty package as "old" means everything esbuild does counts as new.
    let empty =
        Source::Dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/npm/empty"));
    let esbuild = Source::Npm(Spec::parse("esbuild@0.24.2").unwrap());
    let report = diff_npm(&empty, &esbuild, &options()).unwrap();
    let has = |rule: &str, file: &str| {
        report.findings.iter().any(|f| {
            f.rule == rule
                && f.file.as_deref() == Some(file)
                && f.tier == Some(Tier::Install)
                && f.change == Change::Added
        })
    };
    assert!(has("npm.install-hook.added", "package.json"));
    assert!(has("behavior.added.net.outbound", "install.js"));
    assert!(has("behavior.added.exec.process", "install.js"));
    assert!(has("behavior.added.net.host", "install.js"));
    assert_eq!(report.max_severity(), Some(Severity::Critical));
}

#[test]
#[ignore = "network"]
fn axios_runtime_transport_is_visible() {
    // axios picks http or https at runtime through a variable; both must be seen.
    let empty =
        Source::Dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/npm/empty"));
    let axios = Source::Npm(Spec::parse("axios@1.8.4").unwrap());
    let report = diff_npm(&empty, &axios, &options()).unwrap();
    for api in ["http.request", "https.request"] {
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.file.as_deref() == Some("lib/adapters/http.js")
                    && f.message.contains(&format!("({api})"))),
            "missing {api}"
        );
    }
}
