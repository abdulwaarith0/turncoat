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
        }
    }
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
