//! End-to-end checks on hand-made, inert npm packages in `tests/fixtures/npm/<case>/{old,new}`.

use std::path::PathBuf;

use turncoat_core::model::{Change, Finding, Report, Severity, Tier};

fn diff(case: &str) -> Report {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/npm")
        .join(case);
    turncoat_core::diff_npm_dirs(&root.join("old"), &root.join("new")).expect("diff")
}

/// Findings at or above `min`, as `SEVERITY change tier rule` strings, for compact assertions.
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

#[test]
fn clean_bump_has_no_findings() {
    let r = diff("clean-bump");
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
    assert_eq!(
        (r.old.version.as_str(), r.new.version.as_str()),
        ("1.0.0", "1.0.1")
    );
}

#[test]
fn preinstall_dropper_is_critical() {
    let r = diff("preinstall-dropper");
    assert_eq!(r.max_severity(), Some(Severity::Critical));
    assert_eq!(
        summary(&r, Severity::Low),
        vec![
            "CRITICAL Added T0 behavior.added.exec.process",
            "CRITICAL Added T0 behavior.added.net.outbound",
            "CRITICAL Added T0 behavior.added.code.dynamic",
            "HIGH Added T0 npm.install-hook.added",
            "HIGH Added T0 behavior.added.net.host",
        ]
    );
    let net = r
        .findings
        .iter()
        .find(|f| f.rule == "behavior.added.net.outbound")
        .unwrap();
    assert_eq!(net.file.as_deref(), Some("setup.js"));
    assert_eq!(net.line, Some(7));
    assert_eq!(net.reached_from, vec!["preinstall"]);
    assert!(net.snippet.as_deref().unwrap().contains("https.request"));
    // Evidence points at the call (line 5), not the `require` destructuring (line 3).
    let exec = r
        .findings
        .iter()
        .find(|f| f.rule == "behavior.added.exec.process")
        .unwrap();
    assert_eq!(exec.line, Some(5));
}

#[test]
fn binding_gyp_is_an_implicit_install_hook() {
    let r = diff("binding-gyp-added");
    assert_eq!(
        summary(&r, Severity::Low),
        vec!["HIGH Added T0 npm.install-hook.added"]
    );
    assert_eq!(r.findings[0].file.as_deref(), Some("binding.gyp"));
}

#[test]
fn eval_on_import_is_high() {
    let r = diff("import-time-eval");
    assert_eq!(
        summary(&r, Severity::Low),
        vec!["HIGH Added T1 behavior.added.code.dynamic"]
    );
    assert_eq!(r.findings[0].line, Some(3));
}

#[test]
fn refactor_that_moves_code_is_info_only() {
    let r = diff("refactor-moved");
    assert!(summary(&r, Severity::Low).is_empty(), "{:#?}", r.findings);
    assert!(
        r.findings
            .iter()
            // lib/b.js is reached from `main` through index.js, but `https.get` sits in the
            // exported function: it runs when that is called.
            .all(|f| f.change == Change::Moved && f.tier == Some(Tier::Call))
    );
}

#[test]
fn hook_changed_to_curl() {
    let r = diff("hook-to-curl");
    assert_eq!(
        summary(&r, Severity::Low),
        vec![
            "CRITICAL Added T0 behavior.added.net.outbound",
            "CRITICAL Added T0 behavior.added.exec.process",
            "HIGH Changed T0 npm.install-hook.changed",
            "HIGH Added T0 behavior.added.net.host",
        ]
    );
}

#[test]
fn install_tier_reaches_through_imports() {
    let r = diff("deep-install-chain");
    assert_eq!(
        summary(&r, Severity::Low),
        vec![
            "CRITICAL Added T0 behavior.added.net.outbound",
            "HIGH Added T0 behavior.added.net.host",
            "HIGH Added T0 npm.install-hook.added",
        ]
    );
    // lib/net.js is byte-identical to the old version: only its tier changed.
    let net = &r.findings[0];
    assert_eq!(net.file.as_deref(), Some("lib/net.js"));
    assert_eq!(
        net.via,
        vec!["scripts/setup.js", "lib/util.js", "lib/net.js"]
    );
    assert_eq!(net.reached_from, vec!["main", "postinstall"]);
}

#[test]
fn call_time_send_to_a_new_host_is_high() {
    let r = diff("call-time-send");
    // Sending to a host the old version never named stays HIGH even in code that runs on
    // call; sending to a host it already used is an ordinary call-time change.
    let sends: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule == "behavior.added.net.send")
        .map(|f| (f.severity, f.tier, f.line))
        .collect();
    assert_eq!(
        sends,
        [
            (Severity::High, Some(Tier::Call), Some(10)),
            (Severity::Medium, Some(Tier::Call), Some(6)),
        ]
    );
}
