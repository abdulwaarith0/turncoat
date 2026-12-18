//! End-to-end checks on hand-made, inert crates in `tests/fixtures/crates/<case>/{old,new}`.
//! Nothing here is compiled: the fixtures are only read.

use std::path::PathBuf;

use turncoat_core::model::{Report, Severity};
use turncoat_core::{Options, Source};

fn diff(case: &str) -> Report {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/crates")
        .join(case);
    turncoat_core::diff(
        &Source::Dir(root.join("old")),
        &Source::Dir(root.join("new")),
        &Options::default(),
    )
    .expect("diff")
}

/// `SEVERITY tier rule file:line` for findings at or above `min`.
fn summary(report: &Report, min: Severity) -> Vec<String> {
    report
        .findings
        .iter()
        .filter(|f| f.severity >= min)
        .map(|f| {
            let tier = f.tier.map(|t| t.label()).unwrap_or("-");
            let line = f.line.map(|l| format!(":{l}")).unwrap_or_default();
            let file = f.file.as_deref().unwrap_or("-");
            format!("{} {tier} {} {file}{line}", f.severity, f.rule)
        })
        .collect()
}

#[test]
fn a_new_build_script_that_downloads_and_runs_a_file() {
    let r = diff("build-script-dropper");
    assert_eq!(r.ecosystem, "crates");
    assert_eq!(
        summary(&r, Severity::Low),
        [
            "CRITICAL T0 behavior.added.exec.process build.rs:8",
            "CRITICAL T0 behavior.added.exec.dropped build.rs:13",
            "HIGH T0 behavior.added.net.host build.rs:9",
            "LOW T0 crate.build-script.added Cargo.toml",
        ]
    );
}

#[test]
fn a_proc_macro_runs_in_the_compiler() {
    let r = diff("proc-macro-network");
    assert_eq!(
        summary(&r, Severity::Low),
        ["CRITICAL T0 behavior.added.net.outbound src/expand.rs:5"]
    );
    // Reached from the macro's crate root through `mod expand;`.
    assert_eq!(r.findings[0].via, ["src/lib.rs", "src/expand.rs"]);
}

#[test]
fn library_code_runs_on_call_except_at_program_start() {
    let r = diff("library-startup");
    assert_eq!(
        summary(&r, Severity::Low),
        [
            "HIGH T1 behavior.added.exec.process src/lib.rs:12",
            "MEDIUM T2 behavior.added.net.outbound src/lib.rs:6",
        ]
    );
    assert!(
        r.findings[0]
            .message
            .contains("when a program using the crate starts")
    );
}
