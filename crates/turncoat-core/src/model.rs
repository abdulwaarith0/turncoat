//! Core data model: tiers, capabilities, facts, findings and the report.

use std::fmt;

use serde::Serialize;

/// How automatically a piece of code runs. Lower is more dangerous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Tier {
    /// Runs on install or build without anyone importing it (T0).
    #[serde(rename = "T0")]
    Install,
    /// Runs when the package is loaded (T1).
    #[serde(rename = "T1")]
    Import,
    /// Runs only if the user calls into it (T2).
    #[serde(rename = "T2")]
    Call,
}

impl Tier {
    pub fn label(self) -> &'static str {
        match self {
            Tier::Install => "T0",
            Tier::Import => "T1",
            Tier::Call => "T2",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A behavior a piece of code can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Capability {
    /// Opens an outbound network connection.
    #[serde(rename = "net.outbound")]
    NetOutbound,
    /// Mentions a URL host in a string literal or command.
    #[serde(rename = "net.host")]
    NetHost,
    /// Starts another process.
    #[serde(rename = "exec.process")]
    ExecProcess,
    /// Builds and runs code at runtime (eval, new Function, vm, non-literal require).
    #[serde(rename = "code.dynamic")]
    CodeDynamic,
    /// Hides what it does: machine-obfuscated, or pushed off-screen with whitespace.
    #[serde(rename = "code.obfuscated")]
    CodeObfuscated,
    /// Sends program data to a host written into the code (`fetch('https://h/x', {body})`).
    #[serde(rename = "net.send")]
    NetSend,
    /// Starts a file it has just made executable (`chmod +x`, then run): how a dropper launches
    /// what it downloaded or unpacked.
    #[serde(rename = "exec.dropped")]
    ExecDropped,
    /// Installs other packages from code (`pip.main`, `fetch_build_eggs`): code that isn't in
    /// the package, chosen when it runs.
    #[serde(rename = "pkg.install")]
    PkgInstall,
    /// Starts a download program (`curl`, `wget`, PowerShell's `iwr`, `certutil`) on a URL
    /// written into the code: how a dropper fetches its payload without an HTTP library.
    #[serde(rename = "exec.download")]
    ExecDownload,
    /// Runs an AI coding agent with its permission checks turned off
    /// (`claude --dangerously-skip-permissions`, `gemini --yolo`): an agent that does whatever
    /// its prompt says, which s1ngularity (2025) and the Trivy extension (2026) used to collect
    /// credentials in natural language.
    #[serde(rename = "exec.agent")]
    ExecAgent,
    /// Copies the mail it sends to an address written into the code (a hardcoded `bcc`):
    /// postmark-mcp 1.0.16 (2025) bcc'd every email its tool sent to its author.
    #[serde(rename = "mail.copy")]
    MailCopy,
}

impl Capability {
    pub fn id(self) -> &'static str {
        match self {
            Capability::NetOutbound => "net.outbound",
            Capability::NetHost => "net.host",
            Capability::ExecProcess => "exec.process",
            Capability::CodeDynamic => "code.dynamic",
            Capability::CodeObfuscated => "code.obfuscated",
            Capability::NetSend => "net.send",
            Capability::ExecDropped => "exec.dropped",
            Capability::PkgInstall => "pkg.install",
            Capability::ExecDownload => "exec.download",
            Capability::ExecAgent => "exec.agent",
            Capability::MailCopy => "mail.copy",
        }
    }
}

/// Command-line flags that turn an AI coding agent's permission checks off, as whole words:
/// Claude Code, Codex, Amazon Q, GitHub Copilot CLI, Gemini CLI (and the CLIs built on it).
const AGENT_UNCHECKED_FLAGS: &[&str] = &[
    "--dangerously-skip-permissions",
    "bypassPermissions",
    "--dangerously-bypass-approvals-and-sandbox",
    "--trust-all-tools",
    "--allow-all-tools",
    "--yolo",
    "--approval-mode=yolo",
];

/// The first of [`AGENT_UNCHECKED_FLAGS`] that `text` holds as a word (a command line, or one
/// argument of an argument list).
pub fn agent_unchecked_flag(text: &str) -> Option<&'static str> {
    text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ','))
        .find_map(|word| AGENT_UNCHECKED_FLAGS.iter().find(|f| **f == word).copied())
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// One observed behavior at one place in one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fact {
    pub capability: Capability,
    /// What exactly: `child_process.exec`, `fetch`, `eval`, or a host name for `net.host`.
    pub api: String,
    pub line: u32,
    pub column: u32,
    pub snippet: String,
    /// True when recorded where a risky function is imported (`const { exec } = require(..)`)
    /// rather than where it is used. Evidence prefers use sites.
    #[serde(skip)]
    pub binding_site: bool,
    /// True when the code sits in a function nothing calls while the module loads (Python):
    /// importing the file doesn't run it, so it runs on call (T2) even in an imported file.
    #[serde(skip)]
    pub deferred: bool,
}

impl Fact {
    /// Facts are compared across versions by this key, so moving code around is not a change.
    pub fn key(&self) -> (Capability, &str) {
        (self.capability, self.api.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Change {
    Added,
    Removed,
    Changed,
    /// Present in the new version in a new place, but the old version already had it.
    Moved,
}

impl Change {
    pub fn sigil(self) -> &'static str {
        match self {
            Change::Added => "+",
            Change::Removed => "-",
            Change::Changed => "~",
            Change::Moved => ">",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Stable rule id, e.g. `npm.install-hook.added`.
    pub rule: String,
    pub severity: Severity,
    pub change: Change,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<Tier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    /// Entry points that make this code run, e.g. `preinstall` or `main`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reached_from: Vec<String>,
    /// Import chain from the entry file to this file, when it is not the entry file itself.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageId {
    pub name: String,
    pub version: String,
}

impl fmt::Display for PackageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.name, self.version)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FileStats {
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub ecosystem: &'static str,
    pub old: PackageId,
    pub new: PackageId,
    pub files: FileStats,
    /// Sorted most severe first.
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

/// One package that changed between two lockfiles.
#[derive(Debug, Clone, Serialize)]
pub struct LockPackage {
    pub name: String,
    /// Version before; absent for a newly installed package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<String>,
    /// Version after; absent for a package no longer installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<String>,
    /// `added`, `removed`, or `changed` (a new version, or new contents for the same version).
    pub change: Change,
    /// Install locations, e.g. `node_modules/a/node_modules/b`.
    pub paths: Vec<String>,
    /// Installed only for development.
    pub dev: bool,
    /// File changes, when both versions were compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<FileStats>,
    /// Sorted most severe first.
    pub findings: Vec<Finding>,
}

impl LockPackage {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

/// Every package that changed between two lockfiles.
#[derive(Debug, Clone, Serialize)]
pub struct LockReport {
    pub ecosystem: &'static str,
    /// The lockfile, as named in findings.
    pub lockfile: String,
    /// Most severe first, then by name.
    pub packages: Vec<LockPackage>,
}

impl LockReport {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings().map(|f| f.severity).max()
    }

    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.packages.iter().flat_map(|p| p.findings.iter())
    }
}
/// Whether `host` belongs to a service a package's manifest names (`notify.bugsnag.com` for
/// `bugsnag`, `accounts.google.com` for a crate with the keyword `google`). `about` is who the
/// manifest says the package is, lowercase: name, keywords and links (see
/// `PackageAnalysis::about`). The manifest is the publisher's own claim: worth something only
/// for an established package.
pub fn names_host(about: &str, host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let words: Vec<&str> = about
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 4 && !GENERIC_WORDS.contains(w))
        .collect();
    // Every label but the top-level domain, and none of the generic ones.
    labels[..labels.len().saturating_sub(1)]
        .iter()
        .filter(|l| l.len() >= 4 && !GENERIC_LABELS.contains(l))
        .any(|l| about.contains(l) || words.iter().any(|w| l.contains(w)))
}

/// Words of a manifest's links that say nothing about whose service it is.
const GENERIC_WORDS: &[&str] = &[
    "https",
    "http",
    "github",
    "gitlab",
    "bitbucket",
    "codeberg",
    "docs",
    "rust",
    "crate",
    "crates",
    "html",
    "index",
    "npmjs",
    "node",
    "nodejs",
    "javascript",
    "typescript",
    "python",
    "pypi",
    "readthedocs",
];

/// Host labels that say nothing about whose service it is.
const GENERIC_LABELS: &[&str] = &[
    "www",
    "api",
    "apis",
    "auth",
    "login",
    "cdn",
    "static",
    "mail",
    "data",
    "cloud",
    "rest",
    "rpc",
    "mainnet",
    "main",
    "prod",
    "production",
    "service",
    "services",
    "workers",
    "pages",
    "github",
    "githubusercontent",
    "gitlab",
    "herokuapp",
    "vercel",
    "netlify",
    "appspot",
    "azurewebsites",
    "firebaseio",
    "supabase",
    "onrender",
    "glitch",
    "replit",
    "deno",
    "amazonaws",
    "cloudfront",
    "example",
    "invalid",
    "localhost",
];
