//! End-to-end checks on inert VS Code extensions in `tests/fixtures/vscode/<case>/{old,new}`:
//! replicas of published incidents' structure, with placeholder data and `.invalid` hosts.

use std::io::Write;
use std::path::{Path, PathBuf};

use turncoat_core::model::{Finding, Report, Severity};
use turncoat_core::{Options, Source};

fn case_dir(case: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/vscode")
        .join(case)
}

fn diff(case: &str) -> Report {
    let root = case_dir(case);
    turncoat_core::diff(
        &Source::Dir(root.join("old")),
        &Source::Dir(root.join("new")),
        &Options::default(),
    )
    .expect("diff")
}

/// Findings at or above `min`, as `SEVERITY tier rule api-or-file` strings.
fn summary(report: &Report, min: Severity) -> Vec<String> {
    report
        .findings
        .iter()
        .filter(|f| f.severity >= min)
        .map(|f: &Finding| {
            let tier = f.tier.map(|t| t.label()).unwrap_or("-");
            format!("{} {tier} {}", f.severity, f.rule)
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
fn task_running_npx_on_activation() {
    // Nx Console 18.95.0 (2026) ran `npx -y github:...` as a VS Code task when a workspace opened.
    let r = diff("console-task-replica");
    assert_eq!(r.ecosystem, "vscode");
    assert_eq!(r.new.name, "example.console-replica");
    assert_eq!(
        summary(&r, Severity::Low),
        ["HIGH T1 behavior.added.exec.process"]
    );
    let f = find(&r, "behavior.added.exec.process");
    assert!(
        f.message.contains("when the extension activates"),
        "{}",
        f.message
    );
    assert!(f.message.contains("vscode.ShellExecution"), "{}", f.message);
    assert_eq!((f.file.as_deref(), f.line), (Some("main.js"), Some(15)));
    assert_eq!(f.reached_from, ["main (activates on use)"]);
}

#[test]
fn agents_without_permission_checks() {
    // The Trivy extension 1.8.12-1.8.13 (2026) started AI coding agents with permission checks
    // off. The extension already started a process, from a command; now it starts them as it
    // activates, and they are agents.
    let r = diff("scanner-agent-replica");
    assert_eq!(
        summary(&r, Severity::Low),
        [
            "HIGH T1 behavior.added.exec.agent",
            "HIGH T1 behavior.added.exec.agent",
            "HIGH T1 behavior.added.exec.process",
        ]
    );
    let messages: Vec<&str> = r.findings.iter().map(|f| f.message.as_str()).collect();
    assert!(
        messages
            .iter()
            .any(|m| m.ends_with("(--dangerously-skip-permissions)"))
    );
    assert!(messages.iter().any(|m| m.ends_with("(--yolo)")));
}

#[test]
fn invisible_loader() {
    // GlassWorm (2025): a loader in invisible characters, decoded and `eval`ed on activation.
    let r = diff("invisible-loader-replica");
    assert_eq!(
        summary(&r, Severity::High),
        [
            "HIGH T1 behavior.added.code.obfuscated",
            "HIGH T1 behavior.added.net.send",
            "HIGH T1 behavior.added.code.dynamic",
        ]
    );
    // A request on its own is MEDIUM in an extension; sending data to a hardcoded host isn't.
    assert_eq!(
        find(&r, "behavior.added.net.outbound").severity,
        Severity::Medium
    );
    let hidden = find(&r, "behavior.added.code.obfuscated");
    assert!(
        hidden
            .message
            .ends_with("(code hidden in invisible characters)")
    );
    // The evidence says how much is hidden without printing it.
    let snippet = hidden.snippet.as_deref().unwrap();
    assert!(
        snippet.starts_with("[40 invisible characters] const s = ``;"),
        "{snippet}"
    );
    assert!(snippet.is_ascii());
}

#[test]
fn theme_that_starts_running_code() {
    let r = diff("theme-gains-code");
    assert_eq!(
        summary(&r, Severity::Medium),
        [
            "HIGH T1 behavior.added.code.dynamic",
            "HIGH T1 vscode.code.added",
            "MEDIUM T1 behavior.added.net.outbound",
            "MEDIUM T1 behavior.added.net.host",
        ]
    );
    let f = find(&r, "behavior.added.net.outbound");
    assert_eq!(
        f.reached_from,
        ["main (activates when VS Code starts: `*`)"]
    );
}

#[test]
fn uninstall_script_and_extensions_brought_along() {
    let r = diff("pack-and-uninstall");
    assert_eq!(
        summary(&r, Severity::Low),
        [
            "CRITICAL T0 behavior.added.exec.process",
            "HIGH T0 vscode.uninstall-hook.added",
            "HIGH T0 behavior.added.net.host",
            "MEDIUM T0 vscode.extension-dependency.added",
            "MEDIUM T0 vscode.extension-pack.added",
            "MEDIUM T1 vscode.activation.startup",
        ]
    );
    let f = find(&r, "behavior.added.exec.process");
    assert!(
        f.message
            .starts_with("Code that runs when the extension is uninstalled")
    );
    assert_eq!(f.reached_from, ["vscode:uninstall"]);
}

#[test]
fn bundled_package_runs_on_activation() {
    // Ethcode (2025) gained a malicious npm dependency, bundled into the extension.
    let r = diff("bundled-dependency");
    assert_eq!(
        summary(&r, Severity::Medium),
        [
            "HIGH T1 behavior.added.exec.process",
            "MEDIUM T1 behavior.added.net.host",
        ]
    );
    let f = find(&r, "behavior.added.exec.process");
    assert_eq!(
        f.file.as_deref(),
        Some("node_modules/keyutil-replica/lib/index.js")
    );
    assert_eq!(
        f.via,
        ["extension.js", "node_modules/keyutil-replica/lib/index.js"]
    );
}

/// A `.vsix` of a fixture side: the extension under `extension/`, next to its manifests.
fn vsix(dir: &Path) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    zip.start_file("extension.vsixmanifest", opts).unwrap();
    zip.write_all(b"<PackageManifest/>").unwrap();
    zip.start_file("[Content_Types].xml", opts).unwrap();
    zip.write_all(b"<Types/>").unwrap();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path
                .strip_prefix(dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            zip.start_file(format!("extension/{rel}"), opts).unwrap();
            zip.write_all(&std::fs::read(&path).unwrap()).unwrap();
        }
    }
    zip.finish().unwrap().into_inner()
}

#[test]
fn packed_vsix_matches_the_folder() {
    let root = case_dir("theme-gains-code");
    let tmp = std::env::temp_dir().join(format!("turncoat-vsix-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let (old, new) = (tmp.join("old.vsix"), tmp.join("new.vsix"));
    std::fs::write(&old, vsix(&root.join("old"))).unwrap();
    std::fs::write(&new, vsix(&root.join("new"))).unwrap();
    let packed = turncoat_core::diff(&Source::File(old), &Source::File(new), &Options::default())
        .expect("diff");
    let _ = std::fs::remove_dir_all(&tmp);
    let folder = diff("theme-gains-code");
    assert_eq!(packed.new.name, "example.dark-theme-replica");
    assert_eq!(
        summary(&packed, Severity::Info),
        summary(&folder, Severity::Info)
    );
}

#[test]
fn inspect_reports_what_runs_on_activation() {
    let root = case_dir("invisible-loader-replica");
    let r = turncoat_core::inspect(&Source::Dir(root.join("new")), &Options::default(), true)
        .expect("inspect");
    assert_eq!(r.ecosystem, "vscode");
    let rules: Vec<&str> = r.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(
        rules.contains(&"behavior.added.code.obfuscated"),
        "{rules:?}"
    );
    assert!(rules.contains(&"behavior.added.net.send"), "{rules:?}");
    // Manifest rules describe a change, not an arrival.
    assert!(!rules.iter().any(|r| r.starts_with("vscode.")), "{rules:?}");
}

#[test]
fn bundler_hoisted_binding_is_not_a_call() {
    // A bundler moved `promisify(cp.execFile)` to the top of the file (js-debug-companion
    // 1.1.3): the process still starts only from a command.
    let r = diff("bundle-hoisted-binding");
    assert!(summary(&r, Severity::High).is_empty(), "{:?}", r.findings);
}

#[test]
fn npm_package_that_reads_like_an_extension() {
    // Some extensions are published to npm as well. Against an npm-looking version, a
    // package.json with `engines.vscode`, `publisher` and `contributes` is still npm.
    let tmp = std::env::temp_dir().join(format!("turncoat-npm-ext-{}", std::process::id()));
    let (old, new) = (tmp.join("old"), tmp.join("new"));
    std::fs::create_dir_all(&old).unwrap();
    std::fs::create_dir_all(&new).unwrap();
    std::fs::write(
        old.join("package.json"),
        r#"{"name": "preview-replica", "version": "1.0.0", "main": "index.js"}"#,
    )
    .unwrap();
    std::fs::write(
        new.join("package.json"),
        r#"{"name": "preview-replica", "version": "1.0.1", "main": "index.js",
            "publisher": "example", "engines": {"vscode": "^1.90.0"},
            "contributes": {"commands": []},
            "scripts": {"postinstall": "node setup.js"}}"#,
    )
    .unwrap();
    for dir in [&old, &new] {
        std::fs::write(dir.join("index.js"), "module.exports = 1;\n").unwrap();
    }
    std::fs::write(
        new.join("setup.js"),
        "require('child_process').execSync('id');\n",
    )
    .unwrap();
    let r = turncoat_core::diff(&Source::Dir(old), &Source::Dir(new), &Options::default());
    let _ = std::fs::remove_dir_all(&tmp);
    let r = r.expect("diff");
    assert_eq!(r.ecosystem, "npm");
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule == "npm.install-hook.added"),
        "{:?}",
        r.findings
    );
}
