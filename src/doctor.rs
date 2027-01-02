//! Checks for `monknuxctl doctor`, printed by the program in `/usr/libexec/monknux/doctor.d`.
//!
//! The contract is in `docs/DOCTOR-CHECKS.md` of Monknux OS. Monitoring tools use the IDs, so they
//! must not change.

use anyhow::Result;
use serde::Serialize;

use crate::files;
use crate::host::Host;
use crate::status::{Confirmation, Outcome, Status};

#[derive(Debug, Serialize)]
pub struct Output {
    schema_version: u32,
    checks: Vec<Check>,
}

#[derive(Debug, Serialize)]
struct Check {
    id: &'static str,
    /// `ok`, `warn`, or `fail`: something that the administrator turned on is not working.
    status: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
}

const DETAILS: &str = "Run `sudo monknuxctl harden status` for details.";

/// A server that does not use any level has no checks. `busy` is true while another command runs.
pub fn checks(host: &Host, busy: bool) -> Output {
    let checks = if busy {
        vec![Check {
            id: "settings",
            status: "warn",
            message: "Another monknux-harden command is running".to_string(),
            hint: Some("Try again when it ends."),
        }]
    } else {
        let mut checks = from_status(Status::read(host));
        checks.extend(file_check(host, files::now()));
        checks
    };
    Output {
        schema_version: 1,
        checks,
    }
}

/// Nothing if the daily file check is not part of what was applied, or is not confirmed yet.
fn file_check(host: &Host, now: u64) -> Option<Check> {
    if !files::is_on(host) {
        return None;
    }
    const REVIEW: &str = "Run `sudo monknuxctl harden files`.";
    let (status, message, hint) = if !host.is_root {
        (
            "warn",
            "The result of the daily file check can only be read with root".to_string(),
            "Run `sudo monknuxctl doctor`.",
        )
    } else {
        match files::last(host) {
            Err(e) => ("warn", format!("{e:#}"), REVIEW),
            Ok(None) => (
                "warn",
                "The first file check has not finished yet".to_string(),
                "Run `sudo monknuxctl harden files check` if this does not change.",
            ),
            Ok(Some(last)) => {
                let when = files::ago(now.saturating_sub(last.time));
                if last.error.is_some() {
                    ("fail", format!("The file check failed {when}"), REVIEW)
                } else if !last.changes.is_empty() {
                    let count = last.changes.len();
                    (
                        "warn",
                        format!("Changed files to review: {count}, found {when}"),
                        REVIEW,
                    )
                } else if last.is_late(now) {
                    (
                        "warn",
                        format!("The last file check was {when}"),
                        "Run `sudo monknuxctl harden files check`.",
                    )
                } else {
                    return Some(Check {
                        id: "files",
                        status: "ok",
                        message: format!("No changed files to review, checked {when}"),
                        hint: None,
                    });
                }
            }
        }
    };
    Some(Check {
        id: "files",
        status,
        message,
        hint: Some(hint),
    })
}

fn from_status(status: Result<Status>) -> Vec<Check> {
    let status = match status {
        Ok(status) => status,
        Err(e) => {
            return vec![Check {
                id: "settings",
                status: "warn",
                message: format!("Could not check the hardening settings: {e:#}"),
                hint: Some(DETAILS),
            }];
        }
    };
    let (result, message, hint) = match status.result {
        Outcome::NotApplied if status.confirmation == Confirmation::None => return Vec::new(),
        Outcome::NotApplied => ("ok", "No level applied".to_string(), None),
        Outcome::InPlace => ("ok", "Reinforced level in place".to_string(), None),
        Outcome::PartlyChecked => (
            "warn",
            format!(
                "Reinforced level applied, but {} settings can only be checked with root",
                status.not_checked.len()
            ),
            Some("Run `sudo monknuxctl doctor`."),
        ),
        Outcome::Different if status.level.is_none() => (
            "warn",
            "There are hardening files, but no saved change to undo".to_string(),
            Some(DETAILS),
        ),
        Outcome::Different => (
            "fail",
            format!(
                "Different from the reinforced level that was applied: {} found",
                status.differences.len()
            ),
            Some(DETAILS),
        ),
    };
    let settings = Check {
        id: "settings",
        status: result,
        message,
        hint,
    };
    let (result, message, hint) = match status.confirmation {
        Confirmation::None => (
            "ok",
            "No change is waiting for confirmation".to_string(),
            None,
        ),
        Confirmation::Waiting { seconds_left } => (
            "warn",
            match seconds_left {
                Some(left) => format!("The last change will be undone in {left} s"),
                None => "The last change will be undone soon".to_string(),
            },
            Some("To keep it, run `sudo monknuxctl harden confirm` from a new SSH connection."),
        ),
        Confirmation::Expired => (
            "fail",
            "The last change was not confirmed in time, and was not undone".to_string(),
            Some("Run `sudo monknuxctl harden undo`."),
        ),
    };
    vec![
        settings,
        Check {
            id: "confirmation",
            status: result,
            message,
            hint,
        },
    ]
}
