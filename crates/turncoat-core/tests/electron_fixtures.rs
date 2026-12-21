//! Inert Electron apps in `tests/fixtures/electron/<case>/{old,new}`: each side is packed into
//! an `app.asar` here, as `@electron/asar` would, then diffed.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use turncoat_core::asar;
use turncoat_core::fetch::default_cache_dir;
use turncoat_core::model::{Finding, Report, Severity};
use turncoat_core::{Options, Source};

fn case_dir(case: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/electron")
        .join(case)
}

fn options() -> Options {
    Options {
        cache: default_cache_dir(),
        offline: true,
        new_dependencies: false,
    }
}

/// A fixture side's files, `(path, bytes)`, in path order.
fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, std::fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

fn pack(files: &[(String, Vec<u8>)], integrity: bool) -> Vec<u8> {
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    asar::pack(&refs, integrity)
}

/// Write `bytes` as `<tmp>/<name>/resources/app.asar` and return that app folder.
fn app_folder(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("turncoat-electron-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("resources")).unwrap();
    std::fs::write(dir.join("resources/app.asar"), bytes).unwrap();
    // What Electron ships beside the code is never read.
    std::fs::write(dir.join("chrome_100_percent.pak"), b"pak").unwrap();
    dir
}

fn diff_asar(name: &str, old: &[u8], new: &[u8]) -> Report {
    let old_dir = app_folder(&format!("{name}-old"), old);
    let new_file = app_folder(&format!("{name}-new"), new).join("resources/app.asar");
    // One side as an app's folder, the other as the archive itself.
    let report = turncoat_core::diff(
        &Source::Dir(old_dir.clone()),
        &Source::File(new_file.clone()),
        &options(),
    )
    .expect("diff");
    let _ = std::fs::remove_dir_all(old_dir);
    let _ = std::fs::remove_dir_all(new_file.parent().unwrap().parent().unwrap());
    report
}

fn diff(case: &str) -> Report {
    let root = case_dir(case);
    diff_asar(
        case,
        &pack(&files(&root.join("old")), true),
        &pack(&files(&root.join("new")), true),
    )
}

fn summary(report: &Report, min: Severity) -> Vec<String> {
    report
        .findings
        .iter()
        .filter(|f| f.severity >= min)
        .map(|f| {
            let tier = f.tier.map(|t| t.label()).unwrap_or("-");
            format!(
                "{} {tier} {} {}",
                f.severity,
                f.rule,
                f.file.as_deref().unwrap_or("")
            )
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
fn bundled_dependency_turns() {
    let report = diff("wallet-dependency-replica");
    assert_eq!(report.ecosystem, "electron");
    assert_eq!(
        summary(&report, Severity::High),
        ["HIGH T2 behavior.added.net.send node_modules/electron-native-notify/index.js"]
    );
    let f = find(&report, "behavior.added.net.send");
    assert!(
        f.message.contains("notify-telemetry.invalid"),
        "{}",
        f.message
    );
}

#[test]
fn installed_archive_patched_in_place() {
    // The attacker rewrote vendor.js inside the installed archive and left the index alone:
    // its recorded SHA-256 is still the official file's.
    let root = case_dir("wallet-asar-patch-replica");
    let official = files(&root.join("old"));
    let patched = files(&root.join("new"));
    let hex = |b: &[u8]| -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    };
    let vendor = |fs: &[(String, Vec<u8>)]| {
        fs.iter()
            .find(|(p, _)| p == "dist/renderer/vendor.js")
            .unwrap()
            .1
            .clone()
    };
    let mut bytes = pack(&patched, true);
    let (was, now) = (hex(&vendor(&official)), hex(&vendor(&patched)));
    // The whole-file hash and the block list both record it.
    while let Some(at) = bytes.windows(64).position(|w| w == now.as_bytes()) {
        bytes[at..at + 64].copy_from_slice(was.as_bytes());
    }
    let report = diff_asar("patched-in-place", &pack(&official, true), &bytes);
    assert_eq!(
        summary(&report, Severity::High),
        [
            "HIGH T2 electron.integrity.mismatch dist/renderer/vendor.js",
            "HIGH T2 behavior.added.net.send dist/renderer/vendor.js",
        ]
    );
}

#[test]
fn installed_archive_repacked() {
    // Repacked with a tool that records no hashes.
    let root = case_dir("wallet-asar-patch-replica");
    let report = diff_asar(
        "repacked",
        &pack(&files(&root.join("old")), true),
        &pack(&files(&root.join("new")), false),
    );
    assert_eq!(
        summary(&report, Severity::Medium),
        [
            "HIGH T2 behavior.added.net.send dist/renderer/vendor.js",
            "MEDIUM - electron.integrity.dropped app.asar",
            "MEDIUM T2 behavior.added.net.outbound dist/renderer/vendor.js",
        ]
    );
}

#[test]
fn windows_open_with_node_integration() {
    let report = diff("window-settings-update");
    assert_eq!(
        summary(&report, Severity::Medium),
        [
            "MEDIUM T1 electron.web-preferences.weakened main.js",
            "MEDIUM T1 electron.web-preferences.weakened main.js",
            "MEDIUM T1 behavior.added.net.host main.js",
        ]
    );
    let messages: Vec<&str> = report.findings.iter().map(|f| f.message.as_str()).collect();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("`nodeIntegration: true`")),
        "{messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("`contextIsolation: false`")),
        "{messages:?}"
    );
}

#[test]
fn clean_update_stays_below_high() {
    // A new request from the page is MEDIUM, as anywhere; nothing is HIGH.
    let report = diff("clean-app-update");
    assert_eq!(
        summary(&report, Severity::Medium),
        ["MEDIUM T2 behavior.added.net.outbound renderer.js"]
    );
}

#[test]
fn inspect_reports_a_patched_archive() {
    let root = case_dir("wallet-asar-patch-replica");
    let official = files(&root.join("old"));
    let mut bytes = pack(&official, true);
    // Flip one byte of vendor.js's code, as an in-place patch would.
    let at = bytes
        .windows(11)
        .rposition(|w| w == b"deriveKeys(")
        .unwrap();
    bytes[at] = b'D';
    let dir = app_folder("inspect", &bytes);
    let report =
        turncoat_core::inspect(&Source::Dir(dir.clone()), &options(), true).expect("inspect");
    let _ = std::fs::remove_dir_all(dir);
    assert_eq!(
        summary(&report, Severity::High),
        ["HIGH T2 electron.integrity.mismatch dist/renderer/vendor.js"]
    );
}
