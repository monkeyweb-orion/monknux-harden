mod admin;
mod audit;
mod catalog;
mod checks;
mod confirm;
mod doctor;
mod engine;
mod files;
mod generation;
mod host;
mod item;
mod report;
mod scan;
mod ssh;
mod status;
mod sudo;
mod sysctl;
mod term;
#[cfg(test)]
mod test_folder;
#[cfg(test)]
mod test_schema;

use anyhow::{Result, bail};
use catalog::Source;
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

/// Not in the usual PATH, so messages show the full command.
const PROGRAM: &str = "sudo /usr/libexec/monknux/monknux-harden";

/// Check a Monknux OS server against rules from ANSSI BP-028 and the Ubuntu 24.04 STIG.
///
/// Only `apply`, `confirm`, and `undo` change the server.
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
        /// Seconds to confirm the change from a new connection, or it is undone
        #[arg(long, value_name = "SECONDS", default_value_t = 120,
              value_parser = clap::value_parser!(u64).range(10..=3600))]
        confirm: u64,
        /// Do not ask before applying. The change must still be confirmed afterwards
        #[arg(long)]
        yes: bool,
    },
    /// Keep the last change. Run it from a new SSH connection
    Confirm,
    /// Show whether the applied settings are still in place
    ///
    /// Without root, some settings cannot be checked, and the text says which ones.
    ///
    /// Exit status: 0 if nothing is different, 1 on error, 2 on wrong usage, 3 if anything is
    /// different, or if a change was not confirmed in time and is still there.
    Status {
        /// Print the status as JSON
        #[arg(long)]
        json: bool,
    },
    /// Put back what the last apply changed
    Undo {
        /// Discard edits made by hand to the files of this program
        #[arg(long)]
        force: bool,
    },
    /// Show the files that changed and that no update explains
    ///
    /// The daily check is part of the reinforced level if aide is installed.
    ///
    /// Exit status: 0 if there is nothing to review, 1 on error, 2 on wrong usage, 3 if there are
    /// changes to review.
    Files {
        #[command(subcommand)]
        action: Option<FilesAction>,
    },
    /// Used by `monknuxctl doctor`: prints its checks as JSON
    #[command(hide = true)]
    DoctorChecks,
    /// Used by the timer and at boot: undoes a change that was not confirmed
    #[command(hide = true)]
    Rollback {
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum FilesAction {
    /// Check the files now
    Check,
    /// Accept the changes found by the last check
    Accept {
        /// Do not ask before accepting
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Level {
    /// For most servers. Covers kernel settings, SSH, sudo, auditing, and file integrity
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
            if let Some(blocker) = plan.blocker()
                && host.is_root
            {
                print(&format!("\nThis plan cannot be applied. {blocker}\n"))?;
                return Ok(ExitCode::SUCCESS);
            }
            print(if !plan.is_complete() {
                "\nSome settings need root: run again with sudo.\n"
            } else if plan.has_changes() {
                "\nNothing was changed by this command.\n"
            } else {
                "\nNothing to change.\n"
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Apply {
            level: Level::Reinforced,
            confirm: seconds,
            yes,
        } => {
            require_root(&host)?;
            let store = generation::Store::open(&host)?;
            engine::check_pending(&host)?;
            let plan = engine::Plan::new(&host)?;
            print(&plan.to_text(color)?)?;
            if !plan.has_changes() {
                print("\nNothing to change.\n")?;
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(blocker) = plan.blocker() {
                bail!("nothing was changed. {blocker}");
            }
            if !yes && !ask("\nApply these changes? [y/N] ")? {
                print("Nothing was changed.\n")?;
                return Ok(ExitCode::FAILURE);
            }
            engine::apply(&host, &store, &plan, &confirm::Systemd, seconds)?;
            print(&format!(
                "\nApplied, but not confirmed. It will be undone in {seconds} s, or if the server restarts.\n\
                 To keep it, open a NEW SSH connection and run:\n  {PROGRAM} confirm\n\
                 To go back now:\n  {PROGRAM} undo\n"
            ))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Confirm => {
            require_root(&host)?;
            let store = generation::Store::open(&host)?;
            print(if engine::confirm(&host, &store, &confirm::Systemd)? {
                "Confirmed: the change stays in place.\n"
            } else {
                "Nothing is waiting for confirmation.\n"
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Rollback { token } => {
            require_root(&host)?;
            let store = generation::Store::wait(&host)?;
            print(
                if engine::rollback(&host, &store, &confirm::Systemd, token.as_deref())? {
                    "The change was not confirmed, so it was undone.\n"
                } else {
                    "Nothing to undo.\n"
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Status { json } => {
            if host.is_root && generation::is_busy(&host)? {
                bail!("another monknux-harden command is running");
            }
            let status = status::Status::read(&host)?;
            print(&if json {
                serde_json::to_string_pretty(&status)? + "\n"
            } else {
                status.to_text()
            })?;
            Ok(exit_code(status.is_ok()))
        }
        Command::DoctorChecks => {
            let busy = host.is_root && generation::is_busy(&host).unwrap_or(false);
            let output = doctor::checks(&host, busy);
            print(&(serde_json::to_string_pretty(&output)? + "\n"))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Files { action } => {
            require_root(&host)?;
            if let Some(FilesAction::Check) = action {
                files::check(&host)?;
            }
            let Some(last) = files::last(&host)? else {
                bail!("no file check has finished yet: see `{PROGRAM} status`");
            };
            print(&last.to_text(files::now()))?;
            if let Some(FilesAction::Accept { yes }) = action {
                if last.changes.is_empty() {
                    print("Nothing to accept.\n")?;
                } else if !yes && !ask("\nAccept these changes? [y/N] ")? {
                    print("Nothing was accepted.\n")?;
                    return Ok(ExitCode::FAILURE);
                } else {
                    files::accept(&host, &last)?;
                    print("Accepted: the next checks compare with the files as they are now.\n")?;
                }
                return Ok(ExitCode::SUCCESS);
            }
            if !last.changes.is_empty() {
                print(&format!(
                    "\nIf you know these changes, accept them:\n  {PROGRAM} files accept\n"
                ))?;
            }
            Ok(exit_code(last.is_ok()))
        }
        Command::Undo { force } => {
            require_root(&host)?;
            let store = generation::Store::open(&host)?;
            print(if engine::undo(&host, &store, &confirm::Systemd, force)? {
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

fn ask(question: &str) -> Result<bool> {
    if !io::stdin().is_terminal() {
        bail!("there is no terminal to answer: use --yes");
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
