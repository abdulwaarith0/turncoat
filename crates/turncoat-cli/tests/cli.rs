//! Runs the real `turncoat` binary against the core crate's fixtures.

use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(case: &str, side: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../turncoat-core/tests/fixtures/npm")
        .join(case)
        .join(side)
}

fn run(case: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .arg("diff")
        .arg(fixture(case, "old"))
        .arg(fixture(case, "new"))
        .args(extra)
        .env_remove("NO_COLOR")
        .output()
        .expect("run turncoat")
}

#[test]
fn clean_bump_exits_zero() {
    let out = run("clean-bump", &[]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("NO NEW BEHAVIOR"), "{stdout}");
}

#[test]
fn critical_finding_exits_one_and_prints_evidence() {
    let out = run("preinstall-dropper", &["--no-color"]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("kv-cache 2.0.0 -> 2.0.1   CRITICAL"),
        "{stdout}"
    );
    assert!(
        stdout.contains("setup.js:7  (reached from: preinstall)"),
        "{stdout}"
    );
    assert!(stdout.contains("5 new behaviors"), "{stdout}");
}

#[test]
fn fail_on_threshold_is_respected() {
    // import-time-eval peaks at HIGH, so failing only on CRITICAL passes.
    assert_eq!(
        run("import-time-eval", &["--fail-on", "critical"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(run("import-time-eval", &[]).status.code(), Some(1));
}

#[test]
fn json_output_parses() {
    let out = run("binding-gyp-added", &["--format", "json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(v["ecosystem"], "npm");
    assert_eq!(v["findings"][0]["rule"], "npm.install-hook.added");
    assert_eq!(v["findings"][0]["tier"], "T0");
    assert_eq!(v["findings"][0]["severity"], "high");
}

#[test]
fn missing_dir_exits_two() {
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .args(["diff", "does-not-exist-a", "does-not-exist-b"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn import_chain_is_printed() {
    let out = run("deep-install-chain", &["--no-color"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "lib/net.js:3  (reached from: main, postinstall; chain: scripts/setup.js -> lib/util.js -> lib/net.js)"
        ),
        "{stdout}"
    );
}
