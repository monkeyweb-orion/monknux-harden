mod catalog;
mod checks;
mod host;
mod report;
mod scan;
mod term;

use anyhow::Result;
use catalog::Source;
use clap::{Parser, Subcommand};
use std::io::{self, Write};
use std::process::ExitCode;

/// Check a Monknux OS server against rules from ANSSI BP-028 and the Ubuntu 24.04 STIG.
///
/// This version only reports: it never changes the server.
#[derive(Parser)]
#[command(name = "monknux-harden", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show which rules the server meets
    ///
    /// Exit status: 0 if no rule failed, 1 on error, 2 on wrong usage, 3 if any rule failed.
    /// Rules that could not be checked do not change the exit status.
    Report {
        /// Print the full report as JSON
        #[arg(long)]
        json: bool,
        /// Use the rules of one guide only
        #[arg(long, value_enum)]
        source: Option<Source>,
        /// Show every detail and all rules, including the ones left out and why
        #[arg(long, conflicts_with = "json")]
        all: bool,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            // `monknux-harden report | head` closes the pipe early
            let closed = e
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe);
            if !closed {
                eprintln!("Error: {e:#}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    let Command::Report { json, source, all } = Cli::parse().command;
    let report = report::build(&catalog::load()?, &host::Host::local(), source);
    let text = if json {
        serde_json::to_string_pretty(&report)? + "\n"
    } else {
        report::to_text(&report, all, term::colors_enabled())?
    };
    io::stdout().lock().write_all(text.as_bytes())?;
    Ok(if report.summary.fail > 0 {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    })
}
