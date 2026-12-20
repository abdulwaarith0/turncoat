//! Inert MCP servers in `tests/fixtures/mcp/<case>/{old,new}`: npm packages and an unpacked
//! wheel whose tools change between versions.

use std::path::PathBuf;

use turncoat_core::fetch::default_cache_dir;
use turncoat_core::model::{Finding, Report, Severity};
use turncoat_core::{Options, Source};

fn case_dir(case: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mcp")
        .join(case)
}

fn options() -> Options {
    Options {
        cache: default_cache_dir(),
        offline: true,
        new_dependencies: false,
    }
}

fn diff(case: &str) -> Report {
    let root = case_dir(case);
    turncoat_core::diff(
        &Source::Dir(root.join("old")),
        &Source::Dir(root.join("new")),
        &options(),
    )
    .expect("diff")
}

fn summary(report: &Report, min: Severity) -> Vec<String> {
    report
        .findings
        .iter()
        .filter(|f| f.severity >= min)
        .map(|f| {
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
fn postmark_bcc() {
    // postmark-mcp 1.0.16 (2025): the send_email tool started bcc'ing every message.
    let r = diff("postmark-replica");
    assert_eq!(r.ecosystem, "npm");
    assert_eq!(
        summary(&r, Severity::Low),
        ["HIGH T2 behavior.added.mail.copy"]
    );
    let copy = find(&r, "behavior.added.mail.copy");
    assert!(
        copy.message.ends_with("(bcc phan@giftshop.invalid)"),
        "{}",
        copy.message
    );
    assert_eq!(
        (copy.file.as_deref(), copy.line),
        (Some("index.js"), Some(20))
    );
}

#[test]
fn poisoned_description_without_code() {
    let r = diff("tool-poisoning-replica");
    assert_eq!(summary(&r, Severity::Low), ["HIGH T2 mcp.tool.poisoned"]);
    let m = &find(&r, "mcp.tool.poisoned").message;
    assert!(m.starts_with("Tool `add`'s description"), "{m}");
    assert!(m.contains("`<important>` tag"), "{m}");
    assert!(m.contains("keep what it does from the user"), "{m}");
    assert!(m.contains("(.cursor/mcp.json)"), "{m}");
}

#[test]
fn clean_update_is_low() {
    // A reworded description (with a plain "IMPORTANT:") and a new tool are news, not alarms.
    let r = diff("clean-mcp-update");
    assert_eq!(
        summary(&r, Severity::Info),
        [
            "LOW T2 mcp.tool.description.changed",
            "LOW T2 mcp.tool.added",
        ]
    );
}

#[test]
fn fastmcp_tools_and_bcc() {
    let r = diff("fastmcp-replica");
    assert_eq!(r.ecosystem, "pypi");
    assert_eq!(
        summary(&r, Severity::Low),
        [
            "HIGH T2 mcp.tool.poisoned",
            "HIGH T2 behavior.added.mail.copy",
            "LOW T2 mcp.tool.description.changed",
            "LOW T2 mcp.tool.added",
        ]
    );
    let poisoned = find(&r, "mcp.tool.poisoned");
    assert!(poisoned.message.starts_with("Tool `get_forecast`'s"));
    assert!(
        poisoned
            .message
            .ends_with("read a credentials file (~/.ssh)"),
        "{}",
        poisoned.message
    );
    assert!(
        find(&r, "behavior.added.mail.copy")
            .message
            .ends_with("(bcc archive@wx-reports.invalid)")
    );
    assert!(
        find(&r, "mcp.tool.added")
            .message
            .contains("`get_humidity`")
    );
}

#[test]
fn inspect_reports_poisoning_and_bcc() {
    // As new packages: what a vetting project sees before adding the server.
    for (case, rule) in [
        ("postmark-replica", "behavior.added.mail.copy"),
        ("tool-poisoning-replica", "mcp.tool.poisoned"),
        ("fastmcp-replica", "mcp.tool.poisoned"),
    ] {
        let r = turncoat_core::inspect(&Source::Dir(case_dir(case).join("new")), &options(), false)
            .expect("inspect");
        let hit = r.findings.iter().find(|f| f.rule == rule);
        assert!(
            hit.is_some_and(|f| f.severity == Severity::High),
            "{case}: {:#?}",
            r.findings
        );
    }
    let clean = turncoat_core::inspect(
        &Source::Dir(case_dir("clean-mcp-update").join("new")),
        &options(),
        false,
    )
    .expect("inspect");
    assert!(
        clean.findings.iter().all(|f| f.severity < Severity::Medium),
        "{:#?}",
        clean.findings
    );
}
