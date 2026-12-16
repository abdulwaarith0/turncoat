use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use owo_colors::OwoColorize;
use turncoat_core::fetch::{Spec, default_cache_dir, parse_range};
use turncoat_core::model::{Change, Finding, Report, Severity};
use turncoat_core::{Options, Source};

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
}

#[derive(clap::Args)]
struct DiffArgs {
    /// Old version: a package directory, `npm:name@version`, or `npm:name@old..new` alone.
    old: String,
    /// New version: a package directory or `npm:name@version`.
    new: Option<String>,
    #[arg(long, value_enum, default_value_t = Ecosystem::Npm)]
    ecosystem: Ecosystem,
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
    /// Don't download and inspect the dependencies the new version adds.
    #[arg(long)]
    no_new_deps: bool,
    /// Download cache directory (default: $TURNCOAT_CACHE or the platform cache dir).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
    /// Disable colored output (also honors NO_COLOR).
    #[arg(long)]
    no_color: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Ecosystem {
    Npm,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Terminal,
    Json,
    Markdown,
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    Severity::parse(s).ok_or_else(|| format!("unknown severity `{s}`"))
}

fn parse_source(arg: &str) -> Result<Source, String> {
    match arg.strip_prefix("npm:") {
        Some(spec) => Spec::parse(spec)
            .map(Source::Npm)
            .map_err(|e| e.to_string()),
        None => Ok(Source::Dir(PathBuf::from(arg))),
    }
}

/// Resolve the two positional arguments into old and new sources.
fn sources(old: &str, new: Option<&str>) -> Result<(Source, Source), String> {
    match new {
        Some(new) => Ok((parse_source(old)?, parse_source(new)?)),
        None => {
            let range = old
                .strip_prefix("npm:")
                .filter(|r| r.contains(".."))
                .ok_or("give two versions, or one `npm:name@old..new` range")?;
            let (o, n) = parse_range(range).map_err(|e| e.to_string())?;
            Ok((Source::Npm(o), Source::Npm(n)))
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Diff(args) => run_diff(args),
    }
}

fn run_diff(args: DiffArgs) -> ExitCode {
    let (old, new) = match sources(&args.old, args.new.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("turncoat: {e}");
            return ExitCode::from(2);
        }
    };
    let options = Options {
        cache: args.cache_dir.clone().or_else(default_cache_dir),
        offline: args.offline,
        new_dependencies: !args.no_new_deps,
    };
    let report = match args.ecosystem {
        Ecosystem::Npm => turncoat_core::diff_npm(&old, &new, &options),
    };
    let report = match report {
        Ok(r) => r,
        Err(e) => {
            eprintln!("turncoat: {e}");
            return ExitCode::from(2);
        }
    };
    match args.format {
        Format::Json => match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("turncoat: {e}");
                return ExitCode::from(2);
            }
        },
        Format::Markdown => print!("{}", render_markdown(&report, args.min_severity)),
        Format::Terminal => {
            let color = !args.no_color
                && std::env::var_os("NO_COLOR").is_none()
                && std::io::stdout().is_terminal();
            print!("{}", render(&report, args.min_severity, color));
        }
    }
    // Every finding counts, including removals: a dropped provenance attestation is HIGH.
    if report.findings.iter().any(|f| f.severity >= args.fail_on) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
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
    let title = format!(
        "{} {} -> {}",
        report.new.name, report.old.version, report.new.version
    );
    let title = if color {
        title.bold().to_string()
    } else {
        title
    };
    out.push_str(&format!("{title}   {verdict}\n\n"));

    for f in &shown {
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
    if hidden > 0 {
        out.push_str(&dim(
            &format!("  {hidden} lower-severity findings hidden (use --min-severity info)\n"),
            color,
        ));
    }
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
    let mut out = format!(
        "### turncoat: `{}` {} \u{2192} {} \u{2014} **{verdict}**\n\n",
        report.new.name, report.old.version, report.new.version
    );
    if shown.is_empty() {
        out.push_str("No new behavior at or above the reporting threshold.\n");
        return out;
    }
    out.push_str("| Severity | Change | Tier | Finding | Where |\n|---|---|---|---|---|\n");
    for f in &shown {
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
