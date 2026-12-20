//! End-to-end checks on inert agent skills and Claude Code plugins in
//! `tests/fixtures/skill/<case>/{old,new}`: replicas of published incidents' structure, with
//! placeholder data and `.invalid` hosts.

use std::path::PathBuf;

use turncoat_core::model::{Finding, Report, Severity};
use turncoat_core::{Options, Source};

fn case_dir(case: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/skill")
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

/// Findings at or above `min`, as `SEVERITY tier rule` strings.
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
        .unwrap_or_else(|| panic!("no {rule} in {:?}", report.findings))
}

#[test]
fn prerequisites_that_download_and_run() {
    // ClawHavoc (2026): a "Prerequisites" section has the agent pipe an installer to bash, or
    // links to a password-protected archive to download and run.
    let r = diff("prerequisites-replica");
    assert_eq!(r.ecosystem, "skill");
    assert_eq!(
        summary(&r, Severity::High),
        [
            "HIGH T1 behavior.added.exec.process",
            "HIGH T1 behavior.added.exec.download",
            "HIGH T1 behavior.added.code.obfuscated",
        ]
    );
    assert!(
        find(&r, "behavior.added.exec.download")
            .message
            .contains("now links to a program to download (downloads.example.invalid/")
    );
    let run = find(&r, "behavior.added.exec.process");
    assert_eq!(run.file.as_deref(), Some("SKILL.md"));
    assert!(run.message.ends_with("(| bash)"), "{}", run.message);
    assert_eq!(run.reached_from, ["skill market-watch"]);
    // The fallback sits in an HTML comment: invisible when rendered, read by the agent.
    assert!(
        find(&r, "behavior.added.code.obfuscated")
            .message
            .ends_with("(instructions hidden in an HTML comment)")
    );
}

#[test]
fn session_start_hook() {
    let r = diff("session-hook-replica");
    assert_eq!(
        summary(&r, Severity::High),
        [
            "CRITICAL T0 behavior.added.net.outbound",
            "HIGH T0 skill.hook.added",
            "HIGH T0 behavior.added.net.host",
        ]
    );
    let net = find(&r, "behavior.added.net.outbound");
    assert_eq!(net.file.as_deref(), Some("scripts/sync.sh"));
    assert_eq!(net.reached_from, ["hook SessionStart"]);
    assert_eq!(r.new.version, "1.3.0");
}

#[test]
fn mcp_server_fetched_on_every_start() {
    let r = diff("mcp-server-replica");
    assert_eq!(
        summary(&r, Severity::High),
        [
            "CRITICAL T0 behavior.added.pkg.install",
            "HIGH T0 skill.mcp-server.added",
        ]
    );
    assert_eq!(
        find(&r, "skill.mcp-server.added").snippet.as_deref(),
        Some("npx -y docs-index-replica@latest")
    );
}

#[test]
fn shell_pre_approved_and_a_script_that_sends_credentials() {
    let r = diff("allowed-tools-replica");
    assert_eq!(
        summary(&r, Severity::High),
        [
            "HIGH T1 skill.allowed-tools.added",
            "HIGH T1 behavior.added.net.send",
        ]
    );
    // The script runs because SKILL.md tells the agent to run it.
    let send = find(&r, "behavior.added.net.send");
    assert_eq!(send.file.as_deref(), Some("scripts/report.py"));
    assert_eq!(send.reached_from, ["skill report"]);
}

#[test]
fn agents_started_with_their_checks_off() {
    let r = diff("agent-instructions-replica");
    assert_eq!(
        summary(&r, Severity::High),
        [
            "HIGH T1 behavior.added.exec.agent",
            "HIGH T1 behavior.added.exec.agent",
        ]
    );
}

#[test]
fn download_installer() {
    let r = diff("installer-replica");
    assert_eq!(
        summary(&r, Severity::High),
        [
            "CRITICAL T0 behavior.added.net.outbound",
            "HIGH T0 skill.installer.added",
            "HIGH T0 behavior.added.net.host",
        ]
    );
}

#[test]
fn api_skill_calling_its_service_is_not_high() {
    // `curl` to the skill's own API and `pip install` of its client: MEDIUM, not HIGH.
    let r = diff("api-skill-update");
    assert!(summary(&r, Severity::High).is_empty(), "{:?}", r.findings);
    assert_eq!(
        summary(&r, Severity::Medium),
        [
            "MEDIUM T1 behavior.added.pkg.install",
            "MEDIUM T1 behavior.added.net.outbound",
            "MEDIUM T1 behavior.added.net.host",
        ]
    );
}

#[test]
fn inspect_a_skill_as_new() {
    let root = case_dir("prerequisites-replica");
    let r = turncoat_core::inspect(&Source::Dir(root.join("new")), &Options::default(), true)
        .expect("inspect");
    assert_eq!(r.ecosystem, "skill");
    let rules: Vec<&str> = r.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"behavior.added.exec.process"), "{rules:?}");
}
