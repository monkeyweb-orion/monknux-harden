//! Whether the applied level is still in place. Only reads, and works in part without root.

use anyhow::Result;
use serde::Serialize;

use crate::confirm::{self, Pending, Phase};
use crate::engine::{self, AUDITING, FILES, INTEGRITY};
use crate::generation;
use crate::host::Host;
use crate::item::State;
use crate::{audit, files};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    NotApplied,
    InPlace,
    /// Nothing is different, but some settings can only be read by root.
    PartlyChecked,
    Different,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "state")]
pub enum Confirmation {
    /// No change is waiting.
    None,
    Waiting {
        /// Only known by root.
        #[serde(skip_serializing_if = "Option::is_none")]
        seconds_left: Option<u64>,
    },
    /// The time is over, and the change was not undone.
    Expired,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub name: String,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub schema_version: u32,
    pub version: &'static str,
    pub running_as_root: bool,
    pub result: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<&'static str>,
    /// Version of the program that made the last change. Only known by root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_by: Option<String>,
    /// How many times `undo` can go back. Only known by root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_changes: Option<u32>,
    pub confirmation: Confirmation,
    pub differences: Vec<Entry>,
    pub not_checked: Vec<Entry>,
}

impl Status {
    pub fn read(host: &Host) -> Result<Status> {
        let mut status = Status {
            schema_version: 1,
            version: env!("CARGO_PKG_VERSION"),
            running_as_root: host.is_root,
            result: Outcome::NotApplied,
            level: None,
            applied_by: None,
            saved_changes: None,
            confirmation: confirmation(host)?,
            differences: Vec::new(),
            not_checked: Vec::new(),
        };
        // Installed after the last apply, or by someone else: not part of what was applied
        let mut left_out = Vec::new();
        if host.is_root {
            let Some((number, saved)) = generation::last(host)? else {
                for path in FILES {
                    if generation::read_file(&host.path(path))?.is_some() {
                        status.differ(path, "exists, but there is no saved change to undo");
                    }
                }
                return Ok(status);
            };
            if !saved.has(audit::FILE) {
                left_out.push(AUDITING);
            }
            if !saved.has(files::FILE) {
                left_out.push(INTEGRITY);
            }
            status.applied_by = Some(saved.version);
            status.saved_changes = Some(number);
            // The other settings of auditd belong to the administrator
            for file in saved.files.iter().filter(|f| f.path != audit::CONFIG) {
                let current = generation::read_file(&host.path(&file.path))?;
                if current.as_ref() != Some(&file.after) {
                    status.differ(
                        &file.path,
                        engine::difference(&file.after, current.as_ref()).trim_end(),
                    );
                }
            }
        } else if !FILES.iter().any(|path| host.path(path).exists()) {
            return Ok(status);
        } else if !host.path(files::FILE).exists() {
            left_out.push(INTEGRITY);
        }
        status.level = Some("reinforced");
        let groups = engine::read_items(host).0;
        let applied = groups.iter().filter(|(name, _)| !left_out.contains(name));
        for (group, item) in applied.flat_map(|(name, items)| items.iter().map(move |i| (name, i)))
        {
            match &item.state {
                State::Missing(why) if host.is_root && [AUDITING, INTEGRITY].contains(group) => {
                    status.differ(&item.name, why);
                }
                State::Missing(_) | State::Keep(_) => {}
                State::Change { from, to } => {
                    status.differ(&item.name, &format!("is {from}, expected {to}"));
                }
                State::Unreadable(e) if host.is_root => status.differ(&item.name, e),
                State::Unreadable(e) => status.not_checked.push(Entry {
                    name: item.name.clone(),
                    detail: e.clone(),
                }),
            }
        }
        if status.result != Outcome::Different {
            status.result = if status.not_checked.is_empty() {
                Outcome::InPlace
            } else {
                Outcome::PartlyChecked
            };
        }
        Ok(status)
    }

    fn differ(&mut self, name: &str, detail: &str) {
        self.result = Outcome::Different;
        self.differences.push(Entry {
            name: name.to_string(),
            detail: detail.to_string(),
        });
    }

    pub fn is_ok(&self) -> bool {
        self.result != Outcome::Different && self.confirmation != Confirmation::Expired
    }

    pub fn to_text(&self) -> String {
        let mut out = match (self.level, &self.applied_by) {
            (None, _) if self.differences.is_empty() => "No level applied.\n".to_string(),
            (None, _) => "No level applied by this server, but these files exist:\n".to_string(),
            (Some(_), Some(version)) => {
                format!("Reinforced level applied by monknux-harden {version}.\n")
            }
            (Some(_), None) => "Reinforced level applied.\n".to_string(),
        };
        if let Some(number) = self.saved_changes {
            out += &format!("Saved changes: {number}\n");
        }
        match self.confirmation {
            Confirmation::None => {}
            Confirmation::Waiting {
                seconds_left: Some(left),
            } => out += &format!("Not confirmed yet: it will be undone in {left} s.\n"),
            Confirmation::Waiting { seconds_left: None } => {
                out += "Not confirmed yet: it will be undone soon.\n";
            }
            Confirmation::Expired => {
                out += "The last change was not confirmed in time, and was not undone: run undo.\n";
            }
        }
        if self.level.is_none() {
            for entry in &self.differences {
                out += &format!("  {}\n", entry.name);
            }
            if !self.differences.is_empty() {
                out += "They may come from a restored backup, and there is no saved change to \
                        undo.\nRun plan to compare them with this server.\n";
            }
        } else if !self.differences.is_empty() {
            out += &format!(
                "\nDifferent from what was applied ({})\n",
                self.differences.len()
            );
            for entry in &self.differences {
                let separator = if entry.detail.starts_with(' ') {
                    '\n'
                } else {
                    ' '
                };
                out += &format!("  {}{separator}{}\n", entry.name, entry.detail);
            }
            out += "\nRun apply to set them again.\n";
        } else if self.result == Outcome::InPlace {
            out += "Everything is as it was applied.\n";
        }
        if !self.not_checked.is_empty() {
            let names: Vec<&str> = self.not_checked.iter().map(|e| e.name.as_str()).collect();
            out += &format!(
                "\nNot checked, because they need root ({}): {}\nRun again with sudo.\n",
                names.len(),
                names.join(", ")
            );
        }
        out
    }
}

fn confirmation(host: &Host) -> Result<Confirmation> {
    if !host.is_root {
        return Ok(if confirm::boot_unit_enabled(host) {
            Confirmation::Waiting { seconds_left: None }
        } else {
            Confirmation::None
        });
    }
    Ok(
        match Pending::load(host)?.map(|p| p.phase(host)).transpose()? {
            None => Confirmation::None,
            Some(Phase::Waiting(left)) => Confirmation::Waiting {
                seconds_left: Some(left),
            },
            Some(Phase::Expired) => Confirmation::Expired,
        },
    )
}
