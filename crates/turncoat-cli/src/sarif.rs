//! SARIF 2.1.0 output, for GitHub code scanning and other SARIF viewers.
//!
//! Every finding is a result. A lockfile diff anchors its results to the line of the package's
//! entry in the lockfile (a file in the repository, so code scanning can annotate the change);
//! a single-package diff anchors them to the file inside the package. Each rule carries the
//! highest severity it reached in the run as `security-severity`, which code scanning uses to
//! rank alerts; each result's `level` follows its own severity.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use turncoat_core::model::{Finding, LockPackage, LockReport, Report, Severity};

const INFORMATION_URI: &str = "https://github.com/abdulwaarith0/turncoat";

/// SARIF for a single-package diff.
pub fn report(report: &Report, min: Severity) -> Value {
    let package = format!(
        "{} {} -> {}",
        report.new.name, report.old.version, report.new.version
    );
    let shown: Vec<(&Finding, Location)> = report
        .findings
        .iter()
        .filter(|f| f.severity >= min)
        .map(|f| {
            let location = Location {
                uri: f.file.clone().unwrap_or_else(|| "package.json".into()),
                line: f.line,
            };
            (f, location)
        })
        .collect();
    document(&shown, &package, true)
}

/// SARIF for a lockfile diff. `lockfile_text` is the new lockfile, used to find each package's
/// line.
pub fn lock_report(report: &LockReport, min: Severity, lockfile_text: &str) -> Value {
    let mut shown: Vec<(&Finding, Location)> = Vec::new();
    let mut packages: Vec<String> = Vec::new();
    for p in &report.packages {
        let line = p
            .paths
            .first()
            .and_then(|path| entry_line(lockfile_text, path));
        for f in p.findings.iter().filter(|f| f.severity >= min) {
            shown.push((
                f,
                Location {
                    uri: report.lockfile.clone(),
                    line,
                },
            ));
            packages.push(package_label(p, report.ecosystem));
        }
    }
    // The location is the lockfile line, so the package's code is not its context.
    let mut doc = document(&shown, "", false);
    // Name the package in each result: the location is the lockfile, not the package's file.
    if let Some(results) = doc["runs"][0]["results"].as_array_mut() {
        for ((result, (finding, _)), package) in results.iter_mut().zip(&shown).zip(&packages) {
            let inside = match (&finding.file, finding.line) {
                (Some(file), Some(line)) if file != &report.lockfile => format!(" ({file}:{line})"),
                (Some(file), None) if file != &report.lockfile => format!(" ({file})"),
                _ => String::new(),
            };
            result["message"]["text"] = json!(format!("{package}: {}{inside}", finding.message));
            result["partialFingerprints"]["turncoatFinding/v1"] =
                json!(fingerprint(&[package, &finding.rule, &finding.message]));
            result["properties"]["package"] = json!(package);
        }
    }
    doc
}

/// `a 1.0 -> 1.1`, or one version as the ecosystem writes it: `a@1.0` (npm), `a==1.0` (PyPI).
fn package_label(p: &LockPackage, ecosystem: &str) -> String {
    let at = if ecosystem == "pypi" { "==" } else { "@" };
    match (&p.old, &p.new) {
        (Some(o), Some(n)) if o != n => format!("{} {o} -> {n}", p.name),
        (_, Some(n)) => format!("{}{at}{n}", p.name),
        (Some(o), None) => format!("{}{at}{o}", p.name),
        (None, None) => p.name.clone(),
    }
}

struct Location {
    uri: String,
    line: Option<u32>,
}

/// `snippet_in_region`: the evidence is text at the result's location (true for package files).
fn document(shown: &[(&Finding, Location)], package: &str, snippet_in_region: bool) -> Value {
    // Rules in first-seen order, each at the highest severity it reached.
    let mut order: Vec<&str> = Vec::new();
    let mut highest: BTreeMap<&str, Severity> = BTreeMap::new();
    for (f, _) in shown {
        let slot = highest.entry(&f.rule).or_insert_with(|| {
            order.push(&f.rule);
            f.severity
        });
        *slot = (*slot).max(f.severity);
    }
    let index: BTreeMap<&str, usize> = order.iter().enumerate().map(|(i, r)| (*r, i)).collect();
    let rules: Vec<Value> = order
        .iter()
        .map(|rule| {
            let severity = highest[rule];
            json!({
                "id": rule,
                "shortDescription": { "text": describe(rule) },
                "helpUri": INFORMATION_URI,
                "defaultConfiguration": { "level": level(severity) },
                "properties": {
                    "security-severity": security_severity(severity),
                    "tags": ["security", "supply-chain"],
                },
            })
        })
        .collect();
    let results: Vec<Value> = shown
        .iter()
        .map(|(f, location)| {
            let mut region = json!({});
            if let Some(line) = location.line {
                region["startLine"] = json!(line.max(1));
            }
            let mut physical = json!({
                "artifactLocation": { "uri": location.uri, "uriBaseId": "%SRCROOT%" },
            });
            if location.line.is_some() {
                physical["region"] = region;
            }
            let mut result = json!({
                "ruleId": f.rule,
                "ruleIndex": index[f.rule.as_str()],
                "level": level(f.severity),
                "message": { "text": f.message },
                "locations": [{ "physicalLocation": physical }],
                "partialFingerprints": {
                    "turncoatFinding/v1": fingerprint(&[package, &f.rule, &f.message, f.file.as_deref().unwrap_or("")]),
                },
                "properties": { "severity": f.severity.label() },
            });
            if let Some(tier) = f.tier {
                result["properties"]["tier"] = json!(tier.label());
            }
            // A region needs a start line, and its snippet must be the text there; otherwise the
            // evidence goes in the properties.
            match (&f.snippet, location.line.filter(|_| snippet_in_region)) {
                (Some(snippet), Some(line)) => {
                    result["locations"][0]["physicalLocation"]["contextRegion"] =
                        json!({ "startLine": line.max(1), "snippet": { "text": snippet } });
                }
                (Some(snippet), None) => result["properties"]["snippet"] = json!(snippet),
                _ => {}
            }
            if !f.reached_from.is_empty() {
                result["properties"]["reachedFrom"] = json!(f.reached_from);
            }
            result
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "turncoat",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": INFORMATION_URI,
                    "rules": rules,
                },
            },
            "results": results,
        }],
    })
}

/// A one-line description of a rule id, e.g. `behavior.added.exec.process`.
fn describe(rule: &str) -> String {
    let (prefix, rest) = match rule.strip_prefix("dependency.") {
        Some(rest) => ("In a new dependency: ", rest),
        None => ("", rule),
    };
    let what = if let Some(cap) = rest.strip_prefix("behavior.added.") {
        format!("New behavior: {cap}")
    } else if let Some(cap) = rest.strip_prefix("behavior.removed.") {
        format!("Behavior no longer present: {cap}")
    } else if let Some(cap) = rest.strip_prefix("behavior.changed.") {
        format!("Same behavior through another function: {cap}")
    } else if let Some(cap) = rest.strip_prefix("behavior.moved.") {
        format!("Behavior moved to another file: {cap}")
    } else {
        format!("Package change: {rest}")
    };
    format!("{prefix}{what}")
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// Code scanning's 0-10 scale: 9.0+ critical, 7.0+ high, 4.0+ medium, above 0 low.
fn security_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

/// The 1-based line where the lockfile declares `"<path>": {`.
fn entry_line(text: &str, path: &str) -> Option<u32> {
    let line_of = |at: usize| u32::try_from(text[..at].matches('\n').count() + 1).ok();
    // package-lock.json: `"node_modules/a": {`
    if let Some(at) = text.find(&format!("\"{path}\":")) {
        return line_of(at);
    }
    // uv.lock and poetry.lock: `name = "a"`; requirements: a line starting `a==` or `a[x]==`.
    let toml = format!("name = \"{path}\"");
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let t = line.trim_end();
        let pinned = t.strip_prefix(path).is_some_and(|rest| {
            rest.starts_with("==") || rest.starts_with('[') || rest.starts_with(" @")
        });
        if t == toml || pinned {
            return line_of(offset);
        }
        offset += line.len();
    }
    None
}

/// A stable 64-bit FNV-1a hash, hex: the same finding gets the same fingerprint on every run.
fn fingerprint(parts: &[&str]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for byte in part.bytes().chain([0]) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockfile_lines() {
        let text = "{\n  \"packages\": {\n    \"node_modules/a\": {},\n    \"node_modules/b/node_modules/a\": {}\n  }\n}\n";
        assert_eq!(entry_line(text, "node_modules/a"), Some(3));
        let uv = "version = 1\n\n[[package]]\nname = \"anyio\"\nversion = \"4.4.0\"\n";
        assert_eq!(entry_line(uv, "anyio"), Some(4));
        let req = "# via x\nidna-ext==1\nidna==3.7 \\\n    --hash=sha256:00\n";
        assert_eq!(entry_line(req, "idna"), Some(3));
        assert_eq!(entry_line(text, "node_modules/b/node_modules/a"), Some(4));
        assert_eq!(entry_line(text, "node_modules/c"), None);
    }

    #[test]
    fn fingerprints_are_stable() {
        assert_eq!(fingerprint(&["a", "b"]), fingerprint(&["a", "b"]));
        assert_ne!(fingerprint(&["ab", ""]), fingerprint(&["a", "b"]));
        assert_eq!(fingerprint(&[]), "cbf29ce484222325");
    }

    #[test]
    fn rule_descriptions() {
        assert_eq!(
            describe("dependency.behavior.added.exec.process"),
            "In a new dependency: New behavior: exec.process"
        );
        assert_eq!(
            describe("lockfile.integrity.mismatch"),
            "Package change: lockfile.integrity.mismatch"
        );
    }
}
