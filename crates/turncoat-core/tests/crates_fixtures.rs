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

/// `YYYY-MM-DD` of a day counted from 1970-01-01 (Howard Hinnant's civil-from-days).
fn civil(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The arrayref attack, replayed: a new version adds `proc-macro1` (a look-alike of
/// `proc-macro2`, published days earlier) whose build script fetches and runs a binary. The
/// look-alike is served from a throwaway sparse registry on disk.
#[test]
fn arrayref_replica_is_caught_through_its_new_dependency() {
    use sha2::{Digest, Sha256};

    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crates/arrayref-replica");
    let registry = std::env::temp_dir().join(format!("turncoat-crates-{}", std::process::id()));
    let (index, dl) = (registry.join("index"), registry.join("dl"));
    std::fs::create_dir_all(index.join("pr/oc")).unwrap();
    std::fs::create_dir_all(dl.join("proc-macro1")).unwrap();

    // `cargo package` layout: everything under `proc-macro1-1.0.0/`.
    let mut packed = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    packed
        .append_dir_all("proc-macro1-1.0.0", fixture.join("registry/proc-macro1"))
        .unwrap();
    let bytes = packed.into_inner().unwrap().finish().unwrap();
    std::fs::write(dl.join("proc-macro1/proc-macro1-1.0.0.crate"), &bytes).unwrap();
    let cksum: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        / 86_400;
    let line = format!(
        r#"{{"name":"proc-macro1","vers":"1.0.0","deps":[],"cksum":"{cksum}","features":{{}},"yanked":false,"pubtime":"{}T09:00:00Z","v":2}}"#,
        civil(today - 2)
    );
    std::fs::write(index.join("pr/oc/proc-macro1"), line + "\n").unwrap();

    let url =
        |p: &std::path::Path| format!("file://{}", p.display().to_string().replace('\\', "/"));
    // SAFETY: no other test in this binary reads these variables or fetches crates.
    unsafe {
        std::env::set_var("TURNCOAT_CRATES_INDEX_URL", url(&index));
        std::env::set_var("TURNCOAT_CRATES_DL_URL", url(&dl));
    }
    let report = turncoat_core::diff(
        &Source::Dir(fixture.join("old")),
        &Source::Dir(fixture.join("new")),
        &Options {
            new_dependencies: true,
            ..Options::default()
        },
    )
    .expect("diff");
    std::fs::remove_dir_all(&registry).ok();

    assert_eq!(
        summary(&report, Severity::Medium),
        [
            "HIGH T0 crate.dependency.look-alike Cargo.toml",
            "HIGH T0 dependency.behavior.added.exec.process proc-macro1-1.0.0/build.rs:9",
            "HIGH T0 dependency.behavior.added.exec.dropped proc-macro1-1.0.0/build.rs:14",
        ],
        "{:#?}",
        report.findings
    );
    let look_alike = &report.findings[0];
    assert!(
        look_alike.message.contains("`proc-macro2`"),
        "{}",
        look_alike.message
    );
    // The dependency's own host is not listed: in a new dependency, a host alone counts only
    // when it is a known drop box.
    assert!(
        report.findings[1]
            .message
            .contains("first published 2 days before"),
        "{}",
        report.findings[1].message
    );
}
