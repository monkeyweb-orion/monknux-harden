mod catalog;
mod checks;
mod engine;
mod generation;
mod host;
mod report;
mod scan;
mod sysctl;
mod term;
#[cfg(test)]
mod test_folder;

use anyhow::{Result, bail};
use catalog::Source;
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

/// Check a Monknux OS server against rules from ANSSI BP-028 and the Ubuntu 24.04 STIG.
///
/// Only `apply` and `undo` change the server.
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
    /// Show what a level would change, without changing anything
    Plan { level: Level },
    /// Apply a level, after showing the changes
    Apply {
        level: Level,
        /// Do not ask before applying
        #[arg(long)]
        yes: bool,
    },
    /// Show whether the applied settings are still in place
    ///
    /// Exit status: 0 if they are, 1 on error, 2 on wrong usage, 3 if anything is different.
    Status,
    /// Put back what the last apply changed
    Undo {
        /// Discard edits made by hand to the files of this program
        #[arg(long)]
        force: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Level {
    /// For most servers. This version only covers kernel settings
    #[value(alias = "reforcado")]
    Reinforced,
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
    let host = host::Host::local();
    let color = term::colors_enabled();
    match Cli::parse().command {
        Command::Report { json, source, all } => {
            let report = report::build(&catalog::load()?, &host, source);
            print(&if json {
                serde_json::to_string_pretty(&report)? + "\n"
            } else {
                report::to_text(&report, all, color)?
            })?;
            Ok(exit_code(report.summary.fail == 0))
        }
        Command::Plan {
            level: Level::Reinforced,
        } => {
            let plan = engine::Plan::new(&host)?;
            print(&plan.to_text(color)?)?;
            print(if !plan.is_complete() {
                "\nSome settings need root: run again with sudo.\n"
            } else if plan.has_changes() {
                "\nNothing was changed. To apply: monknux-harden apply reinforced\n"
            } else {
                "\nNothing to change.\n"
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Apply {
            level: Level::Reinforced,
            yes,
        } => {
            require_root(&host)?;
            let store = generation::Store::open(&host)?;
            let plan = engine::Plan::new(&host)?;
            print(&plan.to_text(color)?)?;
            if !plan.has_changes() {
                print("\nNothing to change.\n")?;
                return Ok(ExitCode::SUCCESS);
            }
            if !yes && !confirm("\nApply these changes? [y/N] ")? {
                print("Nothing was changed.\n")?;
                return Ok(ExitCode::FAILURE);
            }
            engine::apply(&host, &store, &plan)?;
            print("\nApplied. To go back: monknux-harden undo\n")?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Status => {
            require_root(&host)?;
            let (text, ok) = engine::status(&host, &generation::Store::open(&host)?)?;
            print(&text)?;
            Ok(exit_code(ok))
        }
        Command::Undo { force } => {
            require_root(&host)?;
            let store = generation::Store::open(&host)?;
            print(if engine::undo(&host, &store, force)? {
                "The last change was undone.\n"
            } else {
                "Nothing to undo.\n"
            })?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print(text: &str) -> Result<()> {
    Ok(io::stdout().lock().write_all(text.as_bytes())?)
}

fn exit_code(ok: bool) -> ExitCode {
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn require_root(host: &host::Host) -> Result<()> {
    if !host.is_root {
        bail!("this command needs root: run it again with sudo");
    }
    Ok(())
}

fn confirm(question: &str) -> Result<bool> {
    if !io::stdin().is_terminal() {
        bail!("there is no terminal to confirm the changes: use --yes to apply them");
    }
    print(question)?;
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}
