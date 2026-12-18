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

/// Days since 1970-01-01 as `YYYY-MM-DD`.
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

/// Packages the throwaway registry serves: (fixture, name, version, published days ago).
const REGISTRY: &[(&str, &str, &str, i64)] =
    &[("event-stream-replica", "flatmap-stream", "0.1.1", 3)];

/// A throwaway npm registry in a temporary folder, served through `file://`: each package of
/// `<fixture>/registry/<name>` packed as npm packs it, with its integrity and publish date
/// (`age` days ago). Set once for the whole test binary.
fn npm_registry() {
    static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        use base64::Engine;
        use sha2::{Digest, Sha512};

        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/npm");
        let root = std::env::temp_dir().join(format!("turncoat-npm-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let today = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            / 86_400;
        for &(fixture, name, version, age) in REGISTRY {
            let mut packed = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ));
            packed
                .append_dir_all(
                    "package",
                    fixtures.join(fixture).join("registry").join(name),
                )
                .unwrap();
            let bytes = packed.into_inner().unwrap().finish().unwrap();
            let tarball = root.join(format!("{name}-{version}.tgz"));
            std::fs::write(&tarball, &bytes).unwrap();
            let integrity = format!(
                "sha512-{}",
                base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&bytes))
            );
            let published = format!("{}T09:00:00.000Z", civil(today - age));
            let packument = serde_json::json!({
                "name": name,
                "dist-tags": {"latest": version},
                "versions": {version: {
                    "name": name,
                    "version": version,
                    "dist": {
                        "tarball": format!("file://{}", tarball.display()),
                        "integrity": integrity,
                    },
                }},
                "time": {"created": published, version: published},
            });
            std::fs::write(root.join(name), packument.to_string()).unwrap();
        }
        // SAFETY: set once, before any registry client of this test binary reads it.
        unsafe {
            std::env::set_var(
                "TURNCOAT_NPM_REGISTRY",
                format!("file://{}", root.display()),
            )
        };
    });
}

#[test]
fn event_stream_flatmap_stream_loader_is_caught() {
    // event-stream 3.3.6 adds flatmap-stream and loads it from index.js; flatmap-stream's
    // loader names everything it uses through hex-decoded strings and builds a module from
    // decrypted source. Before, turncoat saw nothing in it.
    npm_registry();
    let root =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/npm/event-stream-replica");
    let options = turncoat_core::Options {
        new_dependencies: true,
        ..Default::default()
    };
    let r = turncoat_core::diff(
        &turncoat_core::Source::Dir(root.join("old")),
        &turncoat_core::Source::Dir(root.join("new")),
        &options,
    )
    .expect("diff");
    let mut deps: Vec<String> = r
        .findings
        .iter()
        .filter(|f| f.rule.starts_with("dependency."))
        .map(|f| {
            let tier = f.tier.map(|t| t.label()).unwrap_or("-");
            format!(
                "{} {tier} {} {}:{}",
                f.severity,
                f.rule,
                f.file.as_deref().unwrap_or("-"),
                f.line.unwrap_or(0)
            )
        })
        .collect();
    deps.sort();
    assert_eq!(
        deps,
        [
            "HIGH T1 dependency.behavior.added.code.dynamic node_modules/flatmap-stream/index.min.js:2",
            "HIGH T1 dependency.behavior.added.code.dynamic node_modules/flatmap-stream/index.min.js:2",
            "HIGH T1 dependency.behavior.added.code.obfuscated node_modules/flatmap-stream/index.min.js:2",
        ],
        "{:#?}",
        r.findings
    );
    let hidden = r
        .findings
        .iter()
        .find(|f| f.rule == "dependency.behavior.added.code.obfuscated")
        .unwrap();
    assert!(
        hidden.message.starts_with(
            "In new dependency `flatmap-stream@0.1.1`, first published 3 days before, loaded by this package's import-time code: "
        ) && hidden.message.ends_with("(names decoded at runtime)"),
        "{}",
        hidden.message
    );
}
