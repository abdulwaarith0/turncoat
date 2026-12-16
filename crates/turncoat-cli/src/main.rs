use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use owo_colors::OwoColorize;
use turncoat_core::model::{Change, Finding, Report, Severity};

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
    /// Old version: an unpacked package directory.
    old: PathBuf,
    /// New version: an unpacked package directory.
    new: PathBuf,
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
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    Severity::parse(s).ok_or_else(|| format!("unknown severity `{s}`"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Diff(args) => run_diff(args),
    }
}

fn run_diff(args: DiffArgs) -> ExitCode {
    let report = match args.ecosystem {
        Ecosystem::Npm => turncoat_core::diff_npm_dirs(&args.old, &args.new),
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
        Format::Terminal => {
            let color = !args.no_color
                && std::env::var_os("NO_COLOR").is_none()
                && std::io::stdout().is_terminal();
            print!("{}", render(&report, args.min_severity, color));
        }
    }
    if report
        .findings
        .iter()
        .any(|f| f.severity >= args.fail_on && f.change != Change::Removed)
    {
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
