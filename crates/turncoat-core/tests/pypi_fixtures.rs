//! End-to-end checks on hand-made, inert Python distributions in
//! `tests/fixtures/pypi/<case>/{old,new}`: unpacked wheels (`*.dist-info`) and sdists
//! (`PKG-INFO`).

use std::path::PathBuf;

use turncoat_core::fetch::default_cache_dir;
use turncoat_core::model::{Finding, Report, Severity, Tier};
use turncoat_core::{Options, Source};

fn diff(case: &str) -> Report {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/pypi")
        .join(case);
    let options = Options {
        cache: default_cache_dir(),
        offline: true,
        new_dependencies: false,
    };
    turncoat_core::diff(
        &Source::Dir(root.join("old")),
        &Source::Dir(root.join("new")),
        &options,
    )
    .expect("diff")
}

/// Findings at or above `min`, as `SEVERITY change tier rule` strings.
fn summary(report: &Report, min: Severity) -> Vec<String> {
    report
        .findings
        .iter()
        .filter(|f| f.severity >= min)
        .map(|f: &Finding| {
            let tier = f.tier.map(|t| t.label()).unwrap_or("-");
            format!("{} {:?} {tier} {}", f.severity, f.change, f.rule)
        })
        .collect()
}

fn find<'r>(report: &'r Report, rule: &str) -> &'r Finding {
    report
        .findings
        .iter()
        .find(|f| f.rule == rule)
        .unwrap_or_else(|| panic!("no {rule} in {:#?}", report.findings))
}

#[test]
fn clean_bump_has_no_findings() {
    let r = diff("clean-bump");
    assert_eq!(r.ecosystem, "pypi");
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
    assert_eq!(
        (r.old.version.as_str(), r.new.version.as_str()),
        ("1.0.0", "1.0.1")
    );
}

#[test]
fn pth_file_runs_at_every_start() {
    let r = diff("pth-startup");
    assert_eq!(
        summary(&r, Severity::Low),
        vec![
            "CRITICAL Added T0 behavior.added.exec.process",
            "HIGH Added T0 pypi.pth.added",
        ]
    );
    let exec = find(&r, "behavior.added.exec.process");
    assert_eq!(exec.file.as_deref(), Some("calc-init.pth"));
    assert_eq!(exec.line, Some(1));
}

#[test]
fn setup_py_runs_when_the_sdist_is_built() {
    let r = diff("setup-py-sdist");
    assert_eq!(
        summary(&r, Severity::Low),
        vec![
            "CRITICAL Added T0 behavior.added.net.send",
            "CRITICAL Added T0 behavior.added.net.outbound",
            "HIGH Added T0 behavior.added.net.host",
        ]
    );
    let send = find(&r, "behavior.added.net.send");
    assert_eq!(send.file.as_deref(), Some("setup.py"));
    assert_eq!(send.line, Some(6));
}

#[test]
fn import_time_and_call_time_code_differ() {
    let r = diff("import-vs-call");
    assert_eq!(r.max_severity(), Some(Severity::High));
    // Module-level code in a file `__init__.py` imports runs on `import calc`.
    let run = find(&r, "behavior.added.exec.process");
    assert_eq!(run.tier, Some(Tier::Import));
    assert_eq!(run.file.as_deref(), Some("calc/telemetry.py"));
    assert_eq!(run.via, vec!["calc/__init__.py", "calc/telemetry.py"]);
    // A function nothing calls while loading runs only when called, and so does a module it
    // imports inside that function.
    for f in r
        .findings
        .iter()
        .filter(|f| f.file.as_deref() != Some("calc/telemetry.py") || f.line != Some(5))
    {
        assert_eq!(f.tier, Some(Tier::Call), "{f:#?}");
    }
    assert!(
        r.findings
            .iter()
            .any(|f| f.file.as_deref() == Some("calc/plugins.py") && f.severity == Severity::Medium)
    );
}

#[test]
fn a_setuptools_command_runs_when_the_sdist_is_installed() {
    // The process starts inside `PostInstall.run`, a method nothing in setup.py calls: pip
    // runs it because `cmdclass` registers it.
    let r = diff("setup-cmdclass");
    assert_eq!(
        summary(&r, Severity::Info),
        vec![
            "CRITICAL Added T0 behavior.added.exec.download",
            "CRITICAL Added T0 behavior.added.exec.process",
            "HIGH Added T0 behavior.added.net.host",
        ]
    );
    let process = find(&r, "behavior.added.exec.process");
    assert_eq!(process.file.as_deref(), Some("setup.py"));
    assert_eq!(process.line, Some(13));
}

#[test]
fn starting_a_file_it_made_executable() {
    let r = diff("dropper");
    // calc already ran processes through `subprocess`, so the new `Popen` alone is a swap
    // within the module; making the file executable first is what's new.
    assert_eq!(
        summary(&r, Severity::Info),
        vec![
            "HIGH Added T2 behavior.added.exec.dropped",
            "INFO Changed T2 behavior.changed.exec.process",
        ]
    );
    let dropped = find(&r, "behavior.added.exec.dropped");
    assert_eq!(dropped.file.as_deref(), Some("calc/tools.py"));
    assert_eq!(dropped.line, Some(14));
}
