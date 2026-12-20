use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use owo_colors::OwoColorize;
use turncoat_core::fetch::{Spec, default_cache_dir, parse_range};
use turncoat_core::model::{Change, Finding, LockPackage, LockReport, Report, Severity};
use turncoat_core::{Options, Source};
use turncoat_core::{crates_index, openvsx, pypi_index};

mod sarif;

/// A behavior changelog for every dependency update.
#[derive(Parser)]
#[command(name = "turncoat", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show what the new version of a package does that the old one didn't.
    Diff(DiffArgs),
    /// Diff every package that changed between two lockfiles: npm (package-lock.json v2/v3),
    /// Python (uv.lock, poetry.lock, requirements.txt pinned with hashes) or Rust (Cargo.lock).
    Lock(LockArgs),
    /// Show what one package runs as it arrives (on install, build or every Python start) and
    /// once loaded, as a new dependency: to vet a package before adding it.
    Inspect(InspectArgs),
}

#[derive(clap::Args)]
struct InspectArgs {
    /// A package directory or archive (npm `.tgz`, wheel, sdist, `.crate`, `.vsix`),
    /// `npm:name@version`, `pypi:name@version`, `crates:name@version` or
    /// `openvsx:publisher.name@version`.
    package: String,
    /// Full severity for every package, however long published. By default one first
    /// published 90 or more days ago is MEDIUM at most, unless it hides code, starts a file it
    /// made executable, or sends data out at install or build time (a crate: anywhere). npm
    /// install hooks always keep full severity.
    #[arg(long)]
    strict: bool,
    #[command(flatten)]
    common: Common,
}

#[derive(clap::Args)]
struct DiffArgs {
    /// Old version: a package directory or archive (npm `.tgz`, wheel, sdist, `.crate`,
    /// `.vsix`), `npm:name@version`, `pypi:name@version`, `crates:name@version` or
    /// `openvsx:publisher.name@version`; or a whole range alone, `npm:name@old..new` (and
    /// likewise for the others).
    old: String,
    /// New version: a package directory or archive, `npm:name@version`, `pypi:name@version`,
    /// `crates:name@version` or `openvsx:publisher.name@version`.
    new: Option<String>,
    /// Don't download and inspect the dependencies the new version adds.
    #[arg(long)]
    no_new_deps: bool,
    #[command(flatten)]
    common: Common,
}

#[derive(clap::Args)]
struct LockArgs {
    /// The old lockfile; with --base, the lockfile to check (default: package-lock.json).
    old: Option<PathBuf>,
    /// The new lockfile.
    new: Option<PathBuf>,
    /// Compare the lockfile with its copy at this git ref (e.g. `main`, `origin/main`, `HEAD~1`).
    #[arg(long, value_name = "REF")]
    base: Option<String>,
    /// Packages inspected at a time.
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..=64))]
    jobs: u16,
    #[command(flatten)]
    common: Common,
}

/// Options shared by every command.
#[derive(clap::Args)]
struct Common {
    #[arg(long, value_enum, default_value_t = Format::Terminal)]
    format: Format,
    /// Hide findings below this severity (info, low, medium, high, critical).
    #[arg(long, default_value = "low", value_parser = parse_severity)]
    min_severity: Severity,
    /// Exit with status 1 if any finding is at or above this severity.
    #[arg(long, default_value = "high", value_parser = parse_severity)]
    fail_on: Severity,
    /// Use only the download cache; never touch the network.
    #[arg(long)]
    offline: bool,
    /// Download cache directory (default: $TURNCOAT_CACHE or the platform cache dir).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
    /// Disable colored output (also honors NO_COLOR).
    #[arg(long)]
    no_color: bool,
}

impl Common {
    fn color(&self) -> bool {
        !self.no_color && std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
    }

    fn cache(&self) -> Option<PathBuf> {
        self.cache_dir.clone().or_else(default_cache_dir)
    }

    /// Exit status: 1 if any finding is at or above `--fail-on`. Every finding counts,
    /// including removals: a dropped provenance attestation is HIGH.
    fn exit<'a>(&self, mut findings: impl Iterator<Item = &'a Finding>) -> ExitCode {
        if findings.any(|f| f.severity >= self.fail_on) {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        }
    }
}

fn fail(e: impl std::fmt::Display) -> ExitCode {
    eprintln!("turncoat: {e}");
    ExitCode::from(2)
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Terminal,
    Json,
    Markdown,
    /// SARIF 2.1.0, for GitHub code scanning.
    Sarif,
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    Severity::parse(s).ok_or_else(|| format!("unknown severity `{s}`"))
}

fn parse_source(arg: &str) -> Result<Source, String> {
    if let Some(spec) = arg.strip_prefix("npm:") {
        return Spec::parse(spec)
            .map(Source::Npm)
            .map_err(|e| e.to_string());
    }
    if let Some(spec) = arg.strip_prefix("pypi:") {
        return pypi_index::parse_spec(spec)
            .map(Source::Pypi)
            .map_err(|e| e.to_string());
    }
    if let Some(spec) = arg.strip_prefix("crates:") {
        return crates_index::parse_spec(spec)
            .map(Source::Crates)
            .map_err(|e| e.to_string());
    }
    if let Some(spec) = arg.strip_prefix("openvsx:") {
        return openvsx::parse_spec(spec)
            .map(Source::OpenVsx)
            .map_err(|e| e.to_string());
    }
    let path = PathBuf::from(arg);
    Ok(if path.is_file() {
        Source::File(path)
    } else {
        Source::Dir(path)
    })
}

/// Resolve the two positional arguments into old and new sources.
fn sources(old: &str, new: Option<&str>) -> Result<(Source, Source), String> {
    match new {
        Some(new) => Ok((parse_source(old)?, parse_source(new)?)),
        None => {
            let usage = "give two versions, or one `npm:name@old..new`, `pypi:name@old..new`, `crates:name@old..new` or `openvsx:publisher.name@old..new` range";
            if let Some(range) = old.strip_prefix("npm:").filter(|r| r.contains("..")) {
                let (o, n) = parse_range(range).map_err(|e| e.to_string())?;
                Ok((Source::Npm(o), Source::Npm(n)))
            } else if let Some(range) = old.strip_prefix("pypi:").filter(|r| r.contains("..")) {
                let (o, n) = pypi_index::parse_range(range).map_err(|e| e.to_string())?;
                Ok((Source::Pypi(o), Source::Pypi(n)))
            } else if let Some(range) = old.strip_prefix("crates:").filter(|r| r.contains("..")) {
                let (o, n) = crates_index::parse_range(range).map_err(|e| e.to_string())?;
                Ok((Source::Crates(o), Source::Crates(n)))
            } else if let Some(range) = old.strip_prefix("openvsx:").filter(|r| r.contains("..")) {
                let (o, n) = openvsx::parse_range(range).map_err(|e| e.to_string())?;
                Ok((Source::OpenVsx(o), Source::OpenVsx(n)))
            } else {
                Err(usage.into())
            }
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Diff(args) => run_diff(args),
        Command::Lock(args) => run_lock(args),
        Command::Inspect(args) => run_inspect(args),
    }
}

fn run_inspect(args: InspectArgs) -> ExitCode {
    let source = match parse_source(&args.package) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let common = &args.common;
    let options = Options {
        cache: common.cache(),
        offline: common.offline,
        new_dependencies: false,
    };
    let report = match turncoat_core::inspect(&source, &options, args.strict) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    print_report(&report, common)
}

fn run_diff(args: DiffArgs) -> ExitCode {
    let (old, new) = match sources(&args.old, args.new.as_deref()) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let common = &args.common;
    let options = Options {
        cache: common.cache(),
        offline: common.offline,
        new_dependencies: !args.no_new_deps,
    };
    let report = turncoat_core::diff(&old, &new, &options);
    let report = match report {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    print_report(&report, common)
}

/// `name old -> new`, or `name version (as a new package)` for `inspect`. A skill without a
/// version (`-`) shows its name alone.
fn versions(report: &Report) -> String {
    let name = &report.new.name;
    let (old, new) = (&report.old.version, &report.new.version);
    match (old.as_str(), new.as_str()) {
        ("", "-") => format!("{name} (as a new package)"),
        ("", _) => format!("{name} {new} (as a new package)"),
        ("-", "-") => name.to_string(),
        _ => format!("{name} {old} -> {new}"),
    }
}

fn print_report(report: &Report, common: &Common) -> ExitCode {
    match common.format {
        Format::Json => match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => return fail(e),
        },
        Format::Markdown => print!("{}", render_markdown(report, common.min_severity)),
        Format::Sarif => {
            match serde_json::to_string_pretty(&sarif::report(report, common.min_severity)) {
                Ok(s) => println!("{s}"),
                Err(e) => return fail(e),
            }
        }
        Format::Terminal => print!("{}", render(report, common.min_severity, common.color())),
    }
    common.exit(report.findings.iter())
}

fn run_lock(args: LockArgs) -> ExitCode {
    let read = |path: &Path| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
    let loaded = match (&args.base, &args.old, &args.new) {
        (Some(base), lockfile, None) => {
            let path = lockfile
                .clone()
                .unwrap_or_else(|| PathBuf::from("package-lock.json"));
            git_show(base, &path).and_then(|old| Ok((old, read(&path)?, path)))
        }
        (None, Some(old), Some(new)) => read(old).and_then(|o| Ok((o, read(new)?, new.clone()))),
        (Some(_), _, Some(_)) => Err("with --base, give at most one lockfile".to_string()),
        (None, _, _) => {
            Err("give two lockfiles, or --base <REF> to compare with a git ref".to_string())
        }
    };
    let (old, new, path) = match loaded {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    let common = &args.common;
    let options = Options {
        cache: common.cache(),
        offline: common.offline,
        new_dependencies: false,
    };
    let label = path.to_string_lossy().replace('\\', "/");
    // package-lock.json is JSON; Cargo.lock says Cargo wrote it; Python lockfiles are TOML or
    // requirements text.
    let kind = |b: &[u8]| {
        if b.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{') {
            "npm"
        } else if turncoat_core::cargolock::looks_like(b) {
            "Cargo"
        } else {
            "Python"
        }
    };
    let diff_lockfiles = match kind(&new) {
        "npm" => turncoat_core::diff_npm_lockfiles,
        "Cargo" => turncoat_core::diff_cargo_lockfiles,
        _ => turncoat_core::diff_python_lockfiles,
    };
    if kind(&old) != kind(&new) {
        return fail(format!(
            "can't compare a {} lockfile with a {} one",
            kind(&old),
            kind(&new)
        ));
    }
    let report = match diff_lockfiles(&old, &new, &label, &options, usize::from(args.jobs)) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    match common.format {
        Format::Json => match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => return fail(e),
        },
        Format::Markdown => print!("{}", render_lock_markdown(&report, common.min_severity)),
        Format::Sarif => {
            let doc =
                sarif::lock_report(&report, common.min_severity, &String::from_utf8_lossy(&new));
            match serde_json::to_string_pretty(&doc) {
                Ok(s) => println!("{s}"),
                Err(e) => return fail(e),
            }
        }
        Format::Terminal => print!(
            "{}",
            render_lock(&report, common.min_severity, common.color())
        ),
    }
    common.exit(report.findings())
}

/// The lockfile's contents at a git ref, read with `git show` from the lockfile's directory.
fn git_show(base: &str, path: &Path) -> Result<Vec<u8>, String> {
    if base.starts_with('-') || base.contains(':') {
        return Err(format!("`{base}` is not a git ref"));
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file = path
        .file_name()
        .ok_or_else(|| format!("{} is not a file", path.display()))?
        .to_string_lossy();
    let out = std::process::Command::new("git")
        .arg("show")
        .arg(format!("{base}:./{file}"))
        .current_dir(dir)
        .output()
        .map_err(|e| format!("running git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git show {base}:{}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

fn paint(sev: Severity, text: &str, color: bool) -> String {
    if !color {
        return text.to_string();
    }
    match sev {
        Severity::Critical => text.red().bold().to_string(),
        Severity::High => text.red().to_string(),
        Severity::Medium => text.yellow().to_string(),
        Severity::Low => text.cyan().to_string(),
        Severity::Info => text.dimmed().to_string(),
    }
}

fn dim(text: &str, color: bool) -> String {
    if color {
        text.dimmed().to_string()
    } else {
        text.to_string()
    }
}

fn render(report: &Report, min: Severity, color: bool) -> String {
    let mut out = String::new();
    let shown: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.severity >= min)
        .collect();
    let hidden = report.findings.len() - shown.len();
    let verdict = match report.max_severity().filter(|&s| s >= min) {
        Some(s) => paint(s, s.label(), color),
        None => paint(Severity::Info, "NO NEW BEHAVIOR", color),
    };
    let title = bold(&versions(report), color);
    out.push_str(&format!("{title}   {verdict}\n\n"));
    out.push_str(&render_findings(&shown, color));

    let added = report
        .findings
        .iter()
        .filter(|f| f.change == Change::Added)
        .count();
    let removed = report
        .findings
        .iter()
        .filter(|f| f.change == Change::Removed)
        .count();
    if !shown.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "  {added} new {}, {removed} removed. Files: {} added, {} changed, {} removed.\n",
        if added == 1 { "behavior" } else { "behaviors" },
        report.files.added,
        report.files.changed,
        report.files.removed
    ));
    out.push_str(&hidden_note(hidden, color));
    out
}

fn bold(text: &str, color: bool) -> String {
    if color {
        text.bold().to_string()
    } else {
        text.to_string()
    }
}

fn hidden_note(hidden: usize, color: bool) -> String {
    if hidden == 0 {
        return String::new();
    }
    dim(
        &format!("  {hidden} lower-severity findings hidden (use --min-severity info)\n"),
        color,
    )
}

/// One block per finding: severity, message, location and evidence.
fn render_findings(findings: &[&Finding], color: bool) -> String {
    let mut out = String::new();
    for f in findings {
        let tier = f.tier.map(|t| format!("[{t}] ")).unwrap_or_default();
        out.push_str(&format!(
            "  {:<8}  {} {}{}\n",
            paint(f.severity, f.severity.label(), color),
            f.change.sigil(),
            tier,
            f.message
        ));
        let mut loc = String::new();
        if let Some(file) = &f.file {
            loc.push_str(file);
            if let Some(line) = f.line {
                loc.push_str(&format!(":{line}"));
            }
        }
        if !f.reached_from.is_empty() {
            let via = if f.via.is_empty() {
                String::new()
            } else {
                format!("; chain: {}", f.via.join(" -> "))
            };
            loc.push_str(&format!(
                "  (reached from: {}{via})",
                f.reached_from.join(", ")
            ));
        }
        if !loc.is_empty() {
            out.push_str(&format!("            {}\n", dim(&loc, color)));
        }
        if let Some(snippet) = &f.snippet {
            out.push_str(&format!("            > {snippet}\n"));
        }
    }
    out
}

/// `name old -> new`, `name 1.0.0 (new)`, `name 1.0.0 (removed)`, plus `[dev]`.
fn package_title(p: &LockPackage) -> String {
    let versions = match (&p.old, &p.new) {
        (Some(o), Some(n)) if o == n => format!("{n} (same version, new contents)"),
        (Some(o), Some(n)) => format!("{o} -> {n}"),
        (None, Some(n)) => format!("{n} (new)"),
        (Some(o), None) => format!("{o} (removed)"),
        (None, None) => String::new(),
    };
    let dev = if p.dev { " [dev]" } else { "" };
    format!("{} {versions}{dev}", p.name)
}

fn lock_summary(report: &LockReport) -> String {
    let count = |c: Change| report.packages.iter().filter(|p| p.change == c).count();
    let n = report.packages.len();
    format!(
        "{n} {} changed: {} updated, {} added, {} removed",
        if n == 1 { "package" } else { "packages" },
        count(Change::Changed),
        count(Change::Added),
        count(Change::Removed)
    )
}

fn render_lock(report: &LockReport, min: Severity, color: bool) -> String {
    let verdict = match report.max_severity().filter(|&s| s >= min) {
        Some(s) => paint(s, s.label(), color),
        None => paint(Severity::Info, "NO NEW BEHAVIOR", color),
    };
    let mut out = format!(
        "{}   {verdict}\n  {}\n",
        bold(&report.lockfile, color),
        lock_summary(report)
    );
    let mut quiet = Vec::new();
    let mut removed = Vec::new();
    let mut hidden = 0;
    for p in &report.packages {
        let shown: Vec<&Finding> = p.findings.iter().filter(|f| f.severity >= min).collect();
        hidden += p.findings.len() - shown.len();
        if shown.is_empty() {
            if p.change == Change::Removed {
                removed.push(package_title(p));
            } else {
                quiet.push(package_title(p));
            }
            continue;
        }
        let sev = p.max_severity().unwrap_or(Severity::Info);
        out.push_str(&format!(
            "\n{}   {}\n",
            bold(&package_title(p), color),
            paint(sev, sev.label(), color)
        ));
        out.push_str(&render_findings(&shown, color));
    }
    if !quiet.is_empty() {
        out.push_str(&format!(
            "\n  No new behavior: {}\n",
            dim(&quiet.join(", "), color)
        ));
    }
    if !removed.is_empty() {
        out.push_str(&format!(
            "  No longer installed: {}\n",
            dim(&removed.join(", "), color)
        ));
    }
    out.push_str(&hidden_note(hidden, color));
    out
}

/// Escape text for a Markdown table cell.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

/// GitHub-flavored Markdown, suitable for a PR comment.
fn render_markdown(report: &Report, min: Severity) -> String {
    let shown: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.severity >= min)
        .collect();
    let verdict = report
        .max_severity()
        .filter(|&s| s >= min)
        .map(|s| s.label())
        .unwrap_or("NO NEW BEHAVIOR");
    let versions = if report.old.version.is_empty() {
        format!("{} (as a new package)", report.new.version)
    } else {
        format!("{} \u{2192} {}", report.old.version, report.new.version)
    };
    let mut out = format!(
        "### turncoat: `{}` {versions} \u{2014} **{verdict}**\n\n",
        report.new.name
    );
    if shown.is_empty() {
        out.push_str("No new behavior at or above the reporting threshold.\n");
        return out;
    }
    out.push_str(&markdown_findings(&shown));
    out
}

/// A findings table, then the evidence in a collapsed section.
fn markdown_findings(shown: &[&Finding]) -> String {
    let mut out =
        String::from("| Severity | Change | Tier | Finding | Where |\n|---|---|---|---|---|\n");
    for f in shown {
        let mut place = f.file.clone().unwrap_or_default();
        if let Some(line) = f.line {
            place.push_str(&format!(":{line}"));
        }
        let place = if place.is_empty() {
            String::new()
        } else {
            format!("`{}`", cell(&place))
        };
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            f.severity.label(),
            f.change.sigil(),
            f.tier.map(|t| t.label()).unwrap_or(""),
            cell(&f.message),
            place
        ));
    }
    let with_evidence: Vec<&&Finding> = shown.iter().filter(|f| f.snippet.is_some()).collect();
    if !with_evidence.is_empty() {
        out.push_str("\n<details><summary>Evidence</summary>\n\n");
        for f in with_evidence {
            out.push_str(&format!("**{}** ", cell(&f.message)));
            if !f.reached_from.is_empty() {
                out.push_str(&format!("(reached from: {})", f.reached_from.join(", ")));
            }
            if !f.via.is_empty() {
                out.push_str(&format!(" chain: `{}`", f.via.join(" -> ")));
            }
            out.push_str(&format!(
                "\n\n```\n{}\n```\n\n",
                f.snippet.as_deref().unwrap_or("").replace("```", "` ` `")
            ));
        }
        out.push_str("</details>\n");
    }
    out
}

/// GitHub-flavored Markdown for a lockfile diff: one section per package with findings.
fn render_lock_markdown(report: &LockReport, min: Severity) -> String {
    let verdict = report
        .max_severity()
        .filter(|&s| s >= min)
        .map(|s| s.label())
        .unwrap_or("NO NEW BEHAVIOR");
    let mut out = format!(
        "### turncoat: `{}` \u{2014} **{verdict}**\n\n{}.\n",
        cell(&report.lockfile),
        lock_summary(report)
    );
    let mut quiet = Vec::new();
    for p in &report.packages {
        let shown: Vec<&Finding> = p.findings.iter().filter(|f| f.severity >= min).collect();
        if shown.is_empty() {
            quiet.push(format!("`{}`", cell(&package_title(p))));
            continue;
        }
        let sev = p.max_severity().unwrap_or(Severity::Info);
        out.push_str(&format!(
            "\n#### `{}` \u{2014} {}\n\n",
            cell(&package_title(p)),
            sev.label()
        ));
        out.push_str(&markdown_findings(&shown));
    }
    if !quiet.is_empty() {
        out.push_str(&format!(
            "\n<details><summary>{} with nothing at or above the threshold</summary>\n\n{}\n\n</details>\n",
            quiet.len(),
            quiet.join(", ")
        ));
    }
    out
}
