//! Checks for `monknuxctl doctor`, printed by the program in `/usr/libexec/monknux/doctor.d`.
//!
//! The contract is in `docs/DOCTOR-CHECKS.md` of Monknux OS. Monitoring tools use the IDs, so they
//! must not change.

use anyhow::Result;
use serde::Serialize;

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
        from_status(Status::read(host))
    };
    Output {
        schema_version: 1,
        checks,
    }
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
