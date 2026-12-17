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

#[test]
fn markdown_output() {
    let out = run("preinstall-dropper", &["--format", "markdown"]);
    let md = String::from_utf8_lossy(&out.stdout);
    assert!(
        md.starts_with("### turncoat: `kv-cache` 2.0.0 \u{2192} 2.0.1 \u{2014} **CRITICAL**"),
        "{md}"
    );
    assert!(
        md.contains("| Severity | Change | Tier | Finding | Where |"),
        "{md}"
    );
    assert!(md.contains("| CRITICAL | + | T0 |"), "{md}");
    assert!(md.contains("`setup.js:7`"), "{md}");
    assert!(md.contains("<details><summary>Evidence</summary>"), "{md}");
}

#[test]
fn bad_arguments_exit_two() {
    let bin = env!("CARGO_BIN_EXE_turncoat");
    for args in [
        vec!["diff", "npm:lodash@4.17.21"],  // one version, not a range
        vec!["diff", "npm:not a name@1..2"], // invalid name
        vec!["diff", "npm:lodash@1.0.0..", "x"], // malformed spec
    ] {
        let out = Command::new(bin).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn offline_with_empty_cache_exits_two_without_network() {
    let cache = std::env::temp_dir().join(format!("turncoat-empty-cache-{}", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .args([
            "diff",
            "npm:lodash@4.17.20..4.17.21",
            "--offline",
            "--cache-dir",
        ])
        .arg(&cache)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not in the offline cache"));
}

#[test]
#[ignore = "network"]
fn registry_range_end_to_end() {
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .args(["diff", "npm:chalk@5.3.0..5.4.1", "--no-color"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("chalk 5.3.0 -> 5.4.1"));
}

fn lock_fixture(case: &str, side: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../turncoat-core/tests/fixtures/npm")
        .join(case)
        .join(side)
}

/// A cache directory with nothing in it, so `--offline` can never reach the network.
fn empty_cache(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn lockfile_pair_offline() {
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .arg("lock")
        .arg(lock_fixture("lockfile-offline", "old.json"))
        .arg(lock_fixture("lockfile-offline", "new.json"))
        .args(["--offline", "--no-color", "--cache-dir"])
        .arg(empty_cache("lock-pair"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The integrity change on `pinned` is HIGH even though git packages aren't inspected.
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("3 packages changed: 1 updated, 1 added, 1 removed"),
        "{stdout}"
    );
    assert!(
        stdout.contains("pinned 1.0.0 (same version, new contents)   HIGH"),
        "{stdout}"
    );
    assert!(
        stdout.contains("integrity was sha512-OLD, now sha512-NEW"),
        "{stdout}"
    );
    assert!(stdout.contains("fresh 0.1.0 (new) [dev]   LOW"), "{stdout}");
    assert!(stdout.contains("not in the offline cache"), "{stdout}");
    assert!(
        stdout.contains("No longer installed: dropped 2.0.0 (removed)"),
        "{stdout}"
    );
    assert!(!stdout.contains("stable"), "{stdout}");
}

#[test]
fn lockfile_json_and_markdown() {
    let run = |format: &str| {
        Command::new(env!("CARGO_BIN_EXE_turncoat"))
            .arg("lock")
            .arg(lock_fixture("lockfile-offline", "old.json"))
            .arg(lock_fixture("lockfile-offline", "new.json"))
            .args(["--offline", "--format", format, "--cache-dir"])
            .arg(empty_cache(&format!("lock-{format}")))
            .output()
            .unwrap()
    };
    let json: serde_json::Value = serde_json::from_slice(&run("json").stdout).unwrap();
    let packages = json["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 3);
    assert_eq!(packages[0]["name"], "pinned");
    assert_eq!(
        packages[0]["findings"][0]["rule"],
        "lockfile.integrity.changed"
    );
    assert!(json["lockfile"].as_str().unwrap().ends_with("new.json"));

    let md = String::from_utf8(run("markdown").stdout).unwrap();
    assert!(md.starts_with("### turncoat: `"), "{md}");
    assert!(
        md.contains("#### `pinned 1.0.0 (same version, new contents)` \u{2014} HIGH"),
        "{md}"
    );
    assert!(md.contains("| HIGH | ~ | T0 |"), "{md}");
}

#[test]
fn lockfile_against_git_base() {
    let repo = empty_cache("lock-git-repo");
    std::fs::create_dir_all(&repo).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let lock = repo.join("package-lock.json");
    std::fs::copy(lock_fixture("lockfile-offline", "old.json"), &lock).unwrap();
    git(&["init", "-q"]);
    git(&["add", "package-lock.json"]);
    git(&["commit", "-q", "-m", "old"]);
    std::fs::copy(lock_fixture("lockfile-offline", "new.json"), &lock).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .args([
            "lock",
            "--base",
            "HEAD",
            "--offline",
            "--no-color",
            "--cache-dir",
        ])
        .arg(empty_cache("lock-git-cache"))
        .arg(&lock)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("3 packages changed"), "{stdout}");

    // A ref the repository doesn't have is an error, not an empty diff.
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .args(["lock", "--base", "no-such-ref", "--offline"])
        .arg(&lock)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("git show no-such-ref"));
}

#[test]
fn lockfile_bad_arguments_exit_two() {
    let bin = env!("CARGO_BIN_EXE_turncoat");
    let old = lock_fixture("lockfile-offline", "old.json");
    let one = Command::new(bin).arg("lock").arg(&old).output().unwrap();
    assert_eq!(one.status.code(), Some(2));
    let both = Command::new(bin)
        .args(["lock", "--base", "HEAD"])
        .arg(&old)
        .arg(&old)
        .output()
        .unwrap();
    assert_eq!(both.status.code(), Some(2));
    let option_ref = Command::new(bin)
        .args(["lock", "--base=--output=x"])
        .arg(&old)
        .output()
        .unwrap();
    assert_eq!(option_ref.status.code(), Some(2));
    let v1 = empty_cache("lock-v1");
    std::fs::create_dir_all(&v1).unwrap();
    let v1 = v1.join("package-lock.json");
    std::fs::write(&v1, r#"{"lockfileVersion": 1, "dependencies": {}}"#).unwrap();
    let out = Command::new(bin)
        .arg("lock")
        .arg(&v1)
        .arg(&v1)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("npm 6"));
}

#[test]
fn sarif_for_a_package_diff() {
    let out = run("preinstall-dropper", &["--format", "sarif"]);
    assert_eq!(out.status.code(), Some(1));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["version"], "2.1.0");
    let run = &doc["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "turncoat");
    let results = run["results"].as_array().unwrap();
    let exec = results
        .iter()
        .find(|r| r["ruleId"] == "behavior.added.exec.process")
        .expect("exec result");
    assert_eq!(exec["level"], "error");
    assert_eq!(exec["properties"]["severity"], "CRITICAL");
    let location = &exec["locations"][0]["physicalLocation"];
    assert_eq!(location["artifactLocation"]["uri"], "setup.js");
    assert!(location["region"]["startLine"].as_u64().is_some());
    // Each rule is listed once, at the highest severity it reached.
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    let rule = &rules[exec["ruleIndex"].as_u64().unwrap() as usize];
    assert_eq!(rule["id"], "behavior.added.exec.process");
    assert_eq!(rule["properties"]["security-severity"], "9.5");
}

#[test]
fn sarif_for_a_lockfile_points_at_the_lockfile_line() {
    let new = lock_fixture("lockfile-offline", "new.json");
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .arg("lock")
        .arg(lock_fixture("lockfile-offline", "old.json"))
        .arg(&new)
        .args(["--offline", "--format", "sarif", "--cache-dir"])
        .arg(empty_cache("lock-sarif"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let results = doc["runs"][0]["results"].as_array().unwrap();
    let changed = results
        .iter()
        .find(|r| r["ruleId"] == "lockfile.integrity.changed")
        .expect("integrity result");
    let location = &changed["locations"][0]["physicalLocation"];
    assert!(
        location["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("new.json")
    );
    // `"node_modules/pinned": {` is on line 6 of the fixture.
    let text = std::fs::read_to_string(&new).unwrap();
    let line = text
        .lines()
        .position(|l| l.contains("\"node_modules/pinned\""))
        .unwrap()
        + 1;
    assert_eq!(location["region"]["startLine"], line);
    assert!(
        changed["message"]["text"]
            .as_str()
            .unwrap()
            .starts_with("pinned@1.0.0: ")
    );
}

#[test]
fn python_lockfile_pair_offline() {
    let dir = pypi_fixture("lockfile-offline", "");
    let new = dir.join("new.uv.lock");
    let run = |format: &str| {
        Command::new(env!("CARGO_BIN_EXE_turncoat"))
            .arg("lock")
            .arg(dir.join("old.uv.lock"))
            .arg(&new)
            .args(["--offline", "--no-color", "--format", format, "--cache-dir"])
            .arg(empty_cache(&format!("pylock-{format}")))
            .output()
            .unwrap()
    };
    let out = run("terminal");
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The same version with another digest for the same file is HIGH, even offline.
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    for expected in [
        "4 packages changed: 2 updated, 1 added, 1 removed",
        "pinned 1.0.0 (same version, new contents)   HIGH",
        "different sha256 digests",
        "fresh 0.1.0 (new)   LOW",
        "not in the offline cache",
        "is installed from `git: https://example.invalid/gitdep.git",
        "No longer installed: dropped 2.0.0 (removed)",
    ] {
        assert!(stdout.contains(expected), "{expected}\n{stdout}");
    }
    // The editable project itself and unchanged packages are not listed.
    assert!(
        !stdout.contains("stable") && !stdout.contains("app "),
        "{stdout}"
    );

    // SARIF points at the package's `name = ...` line.
    let out = run("sarif");
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let changed = doc["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "lockfile.integrity.changed")
        .expect("integrity result");
    let text = std::fs::read_to_string(&new).unwrap();
    let line = text.lines().position(|l| l == "name = \"pinned\"").unwrap() + 1;
    assert_eq!(
        changed["locations"][0]["physicalLocation"]["region"]["startLine"],
        line
    );
    assert!(
        changed["message"]["text"]
            .as_str()
            .unwrap()
            .starts_with("pinned==1.0.0: ")
    );
}

#[test]
fn npm_and_python_lockfiles_cannot_be_mixed() {
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .arg("lock")
        .arg(lock_fixture("lockfile-offline", "old.json"))
        .arg(pypi_fixture("lockfile-offline", "new.uv.lock"))
        .args(["--offline", "--cache-dir"])
        .arg(empty_cache("pylock-mixed"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("npm lockfile with a Python one"));
}

#[test]
#[ignore = "network"]
fn requirements_lockfile_end_to_end() {
    // requests is updated and idna is new; certifi keeps its version but pins another digest,
    // one PyPI never served.
    let dir = empty_cache("pylock-requirements");
    std::fs::create_dir_all(&dir).unwrap();
    let old = dir.join("old.txt");
    let new = dir.join("requirements.txt");
    let (ones, zeros) = ("1".repeat(64), "0".repeat(64));
    std::fs::write(
        &old,
        format!("requests==2.32.2\ncertifi==2024.7.4 --hash=sha256:{ones}\n"),
    )
    .unwrap();
    std::fs::write(
        &new,
        format!("requests==2.32.3\ncertifi==2024.7.4 \\\n    --hash=sha256:{zeros}\nidna==3.7\n"),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .arg("lock")
        .arg(&old)
        .arg(&new)
        .arg("--no-color")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    for expected in [
        "3 packages changed: 2 updated, 1 added, 0 removed",
        "certifi 2024.7.4 (same version, new contents)   HIGH",
        "lockfile expects different files for `certifi==2024.7.4` than PyPI serves",
        "requests 2.32.2 -> 2.32.3",
        "idna 3.7 (new)",
    ] {
        assert!(stdout.contains(expected), "{expected}\n{stdout}");
    }
}

fn pypi_fixture(case: &str, side: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../turncoat-core/tests/fixtures/pypi")
        .join(case)
        .join(side)
}

#[test]
fn pypi_directories_are_detected_and_diffed() {
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .arg("diff")
        .arg(pypi_fixture("pth-startup", "old"))
        .arg(pypi_fixture("pth-startup", "new"))
        .arg("--no-color")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("calc 1.0.0 -> 1.0.1   CRITICAL"),
        "{stdout}"
    );
    assert!(stdout.contains("calc-init.pth:1"), "{stdout}");
    assert!(stdout.contains("runs on every Python start"), "{stdout}");

    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .arg("diff")
        .arg(pypi_fixture("clean-bump", "old"))
        .arg(pypi_fixture("clean-bump", "new"))
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ecosystem"], "pypi");
}

#[test]
fn pypi_and_npm_cannot_be_mixed() {
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .arg("diff")
        .arg(fixture("clean-bump", "old"))
        .arg(pypi_fixture("clean-bump", "new"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn pypi_bad_spec_and_empty_offline_cache_exit_two() {
    let cache = empty_cache("pypi");
    for args in [
        vec!["diff", "pypi:requests@2.32.2..2.32.3#egg"],
        vec![
            "diff",
            "pypi:requests@2.32.2..2.32.3",
            "--offline",
            "--cache-dir",
        ],
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_turncoat"));
        cmd.args(&args);
        if args.last() == Some(&"--cache-dir") {
            cmd.arg(&cache);
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[test]
#[ignore = "network"]
fn pypi_range_end_to_end() {
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .args(["diff", "pypi:requests@2.32.2..2.32.3", "--no-color"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("requests 2.32.2 -> 2.32.3"));
}

#[test]
fn inspect_one_package_as_new() {
    let pkg = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../turncoat-core/tests/fixtures/pypi/pth-startup/new");
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .args(["inspect", "--no-color"])
        .arg(&pkg)
        .output()
        .expect("run turncoat");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.starts_with("calc 1.0.1 (as a new package)   HIGH"),
        "{stdout}"
    );
    assert!(stdout.contains("calc-init.pth"), "{stdout}");

    // A package that runs nothing as it arrives.
    let quiet = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../turncoat-core/tests/fixtures/npm/clean-bump/new");
    let out = Command::new(env!("CARGO_BIN_EXE_turncoat"))
        .args(["inspect", "--no-color", "--format", "markdown"])
        .arg(&quiet)
        .output()
        .expect("run turncoat");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("(as a new package)"), "{stdout}");
    assert!(stdout.contains("NO NEW BEHAVIOR"), "{stdout}");
}
