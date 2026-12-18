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

/// Crates the throwaway registry serves: (fixture, name, version, published days ago).
const REGISTRY: &[(&str, &str, &str, i64)] = &[
    ("arrayref-replica", "proc-macro1", "1.0.0", 2),
    ("rustdecimal-replica", "rustdecimal", "1.23.1", 5),
];

/// A throwaway sparse registry on disk serving [`REGISTRY`], set as turncoat's crates.io for
/// this test binary. Returns each `.crate`'s sha256 by name.
fn look_alike_registry() -> &'static std::collections::HashMap<&'static str, String> {
    static SUMS: std::sync::OnceLock<std::collections::HashMap<&'static str, String>> =
        std::sync::OnceLock::new();
    SUMS.get_or_init(|| {
        use sha2::{Digest, Sha256};

        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crates");
        let registry = std::env::temp_dir().join(format!("turncoat-crates-{}", std::process::id()));
        let (index, dl) = (registry.join("index"), registry.join("dl"));
        let today = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            / 86_400;
        let mut sums = std::collections::HashMap::new();
        for &(fixture, name, version, age) in REGISTRY {
            // `cargo package` layout: everything under `<name>-<version>/`.
            let mut packed = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ));
            packed
                .append_dir_all(
                    format!("{name}-{version}"),
                    fixtures.join(fixture).join("registry").join(name),
                )
                .unwrap();
            let bytes = packed.into_inner().unwrap().finish().unwrap();
            std::fs::create_dir_all(dl.join(name)).unwrap();
            std::fs::write(dl.join(name).join(format!("{name}-{version}.crate")), &bytes).unwrap();
            let cksum: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
            let line = format!(
                r#"{{"name":"{name}","vers":"{version}","deps":[],"cksum":"{cksum}","features":{{}},"yanked":false,"pubtime":"{}T09:00:00Z","v":2}}"#,
                civil(today - age)
            );
            let at = index.join(&name[..2]).join(&name[2..4]);
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(at.join(name), line + "\n").unwrap();
            sums.insert(name, cksum);
        }

        let url = |p: &std::path::Path| {
            format!("file://{}", p.display().to_string().replace('\\', "/"))
        };
        // SAFETY: set once, before any test of this binary fetches a crate; no test reads
        // the environment otherwise.
        unsafe {
            std::env::set_var("TURNCOAT_CRATES_INDEX_URL", url(&index));
            std::env::set_var("TURNCOAT_CRATES_DL_URL", url(&dl));
        }
        sums
    })
}

/// The arrayref attack, replayed: a new version adds `proc-macro1` (a look-alike of
/// `proc-macro2`, published days earlier) whose build script fetches and runs a binary. The
/// look-alike is served from a throwaway sparse registry on disk.
#[test]
fn arrayref_replica_is_caught_through_its_new_dependency() {
    look_alike_registry();
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crates/arrayref-replica");
    let report = turncoat_core::diff(
        &Source::Dir(fixture.join("old")),
        &Source::Dir(fixture.join("new")),
        &Options {
            new_dependencies: true,
            ..Options::default()
        },
    )
    .expect("diff");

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

fn cargo_lock(packages: &[(&str, &str, Option<&str>)]) -> Vec<u8> {
    let mut out = String::from(
        "# This file is automatically @generated by Cargo.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    );
    for (name, version, checksum) in packages {
        out += &format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        );
        if let Some(c) = checksum {
            out += &format!("checksum = \"{c}\"\n");
        }
    }
    out.into_bytes()
}

fn lock_summary(report: &turncoat_core::model::LockReport) -> Vec<String> {
    report
        .findings()
        .map(|f| {
            let line = f.line.map(|l| format!(":{l}")).unwrap_or_default();
            format!("{} {}{line}", f.severity, f.rule)
        })
        .collect()
}

/// The same attack seen in a project's `Cargo.lock`: the look-alike is newly locked.
#[test]
fn a_look_alike_newly_locked_is_caught() {
    let cksum = &look_alike_registry()["proc-macro1"];
    let report = turncoat_core::diff_cargo_lockfiles(
        &cargo_lock(&[]),
        &cargo_lock(&[("proc-macro1", "1.0.0", Some(cksum.as_str()))]),
        "Cargo.lock",
        &Options::default(),
        2,
    )
    .expect("lock diff");
    assert_eq!(
        lock_summary(&report),
        [
            "HIGH crate.dependency.look-alike",
            "HIGH dependency.behavior.added.exec.process:9",
            "HIGH dependency.behavior.added.exec.dropped:14",
        ],
        "{report:#?}"
    );
    assert!(
        report
            .findings()
            .next()
            .unwrap()
            .message
            .starts_with("Newly locked crate")
    );
}

/// A lockfile that keeps a version but swaps its checksum, to one crates.io doesn't serve.
#[test]
fn a_swapped_checksum_is_caught() {
    let cksum = &look_alike_registry()["proc-macro1"];
    let other = "0".repeat(64);
    let report = turncoat_core::diff_cargo_lockfiles(
        &cargo_lock(&[("proc-macro1", "1.0.0", Some(cksum.as_str()))]),
        &cargo_lock(&[("proc-macro1", "1.0.0", Some(&other))]),
        "Cargo.lock",
        &Options::default(),
        1,
    )
    .expect("lock diff");
    assert_eq!(
        lock_summary(&report),
        [
            "HIGH lockfile.integrity.changed",
            "HIGH lockfile.integrity.mismatch"
        ],
        "{report:#?}"
    );
}

/// rustdecimal (2022): a look-alike of `rust_decimal` whose `Decimal::new` fetched and ran a
/// payload on GitLab CI. Its code runs only when called, so what flags the dependency is its
/// name and age; the call-time code of a new dependency is not listed (see DESIGN).
#[test]
fn rustdecimal_replica_is_caught_by_its_name() {
    look_alike_registry();
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crates/rustdecimal-replica");
    let report = turncoat_core::diff(
        &Source::Dir(fixture.join("old")),
        &Source::Dir(fixture.join("new")),
        &Options {
            new_dependencies: true,
            ..Options::default()
        },
    )
    .expect("diff");
    assert_eq!(
        summary(&report, Severity::Medium),
        ["HIGH T0 crate.dependency.look-alike Cargo.toml"],
        "{:#?}",
        report.findings
    );
    assert!(report.findings[0].message.contains("`rust_decimal`"));
}
