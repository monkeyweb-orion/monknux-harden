//! Shows, applies, and undoes the settings of a level.

use anyhow::{Context, Result, bail};
use std::fmt::Write;

use crate::confirm::{self, Pending, Phase, Watchdog};
use crate::generation::{self, Content, Generation, SavedFile, Store};
use crate::host::Host;
use crate::sysctl::{self, SETTINGS, State, Value};
use crate::term;

/// Left by `monknuxctl fw ... --confirm` until the change is confirmed or undone.
const FIREWALL_PENDING: &str = "/var/lib/monknux/fw-confirm/pending.json";

const HEADER: &str = "\
# Written by monknux-harden (reinforced level). Do not edit: it is replaced by the next apply.
# To go back: sudo /usr/libexec/monknux/monknux-harden undo
";

pub struct Plan {
    settings: Vec<State>,
    current: Option<Content>,
    wanted: Content,
}

impl Plan {
    pub fn new(host: &Host) -> Result<Plan> {
        let settings: Vec<State> = SETTINGS.iter().map(|s| s.state(host)).collect();
        let mut text = HEADER.to_string();
        for (setting, state) in SETTINGS.iter().zip(&settings) {
            if let State::Known(values) = state {
                text += &setting.lines(values);
            }
        }
        Ok(Plan {
            settings,
            current: generation::read_file(&host.path(sysctl::FILE))?,
            wanted: Content { text, mode: 0o644 },
        })
    }

    fn values(&self) -> impl Iterator<Item = &Value> {
        self.settings
            .iter()
            .filter_map(|state| match state {
                State::Known(values) => Some(values),
                _ => None,
            })
            .flatten()
    }

    fn file_changes(&self) -> bool {
        self.current.as_ref() != Some(&self.wanted)
    }

    pub fn has_changes(&self) -> bool {
        self.file_changes() || self.values().any(|v| v.before != v.after)
    }

    pub fn is_complete(&self) -> bool {
        !self
            .settings
            .iter()
            .any(|s| matches!(s, State::Unreadable(_)))
    }

    pub fn to_text(&self, color: bool) -> Result<String> {
        let mut out = String::new();
        writeln!(
            out,
            "Reinforced level. This version only covers kernel settings: SSH, sudo, passwords,\n\
             auditing, and file integrity come later.\n"
        )?;
        writeln!(out, "{}", term::paint(color, term::BOLD, "Kernel settings"))?;
        for (setting, state) in SETTINGS.iter().zip(&self.settings) {
            let (label, code, detail) = match state {
                State::Missing => ("SKIP", term::DIM, "not in this kernel".to_string()),
                State::Unreadable(e) => ("UNKNOWN", term::YELLOW, e.clone()),
                State::Known(values) => match values.iter().find(|v| v.before != v.after) {
                    Some(v) => (
                        "CHANGE",
                        term::YELLOW,
                        format!("{} -> {}", v.before, v.after),
                    ),
                    None => ("KEEP", term::GREEN, values[0].before.to_string()),
                },
            };
            let label = term::paint(color, code, &format!("{label:<7}"));
            writeln!(out, "  {label}  {}: {detail}", setting.name())?;
            writeln!(out, "           {} ({})", setting.about, setting.rule)?;
        }
        writeln!(out, "\n{}", term::paint(color, term::BOLD, "Files"))?;
        let (label, code) = match (&self.current, self.file_changes()) {
            (None, _) => ("CREATE", term::YELLOW),
            (Some(_), true) => ("REPLACE", term::YELLOW),
            (Some(_), false) => ("KEEP", term::GREEN),
        };
        let label = term::paint(color, code, &format!("{label:<7}"));
        writeln!(out, "  {label}  {}", sysctl::FILE)?;
        Ok(out)
    }
}

/// Fails if an earlier change, of this program or of the firewall, is still pending.
pub fn check_pending(host: &Host) -> Result<()> {
    if Pending::load(host)?.is_some() {
        bail!("the last change is waiting for confirmation: run confirm or undo first");
    }
    if host.path(FIREWALL_PENDING).exists() {
        bail!(
            "a firewall change is waiting for confirmation: run `sudo monknuxctl fw confirm` \
             or wait until it is undone"
        );
    }
    Ok(())
}

/// Applies the plan, to be undone in `seconds` unless it is confirmed.
/// If any step fails, puts back what was there before.
pub fn apply(
    host: &Host,
    store: &Store,
    plan: &Plan,
    watchdog: &impl Watchdog,
    seconds: u64,
) -> Result<()> {
    check_pending(host)?;
    if !plan.is_complete() {
        bail!("some settings could not be read, so nothing was changed");
    }
    let saved = Generation::new(
        vec![SavedFile {
            path: sysctl::FILE.to_string(),
            before: plan.current.clone(),
            after: plan.wanted.clone(),
        }],
        plan.values().cloned().collect(),
    );
    let number = store.last()?.map_or(1, |(n, _)| n + 1);
    let pending = Pending::new(host, number, seconds)?;
    store.save(number, &saved)?;
    // The way back is ready before anything changes
    let applied = pending
        .save(host)
        .and_then(|()| watchdog.start(seconds, &pending.token))
        .and_then(|()| write_all(host, &saved));
    if let Err(e) = applied {
        let undone = restore(host, store, number, &saved).and_then(|()| confirm::clear(host));
        // Without the pending file, a timer that is still there does nothing
        let _ = watchdog.stop();
        return Err(match undone {
            Ok(()) => e.context("nothing was changed: the settings could not be applied"),
            Err(undo) => e.context(format!(
                "the settings were only applied in part, and could not be put back ({undo:#}); \
                 run undo to try again"
            )),
        });
    }
    Ok(())
}

fn write_all(host: &Host, saved: &Generation) -> Result<()> {
    for file in &saved.files {
        generation::write_file(&host.path(&file.path), &file.after)?;
    }
    sysctl::apply(host, &saved.sysctl)
}

/// The saved generation is only removed when everything is back.
fn restore(host: &Host, store: &Store, number: u32, saved: &Generation) -> Result<()> {
    for file in &saved.files {
        let path = host.path(&file.path);
        match &file.before {
            Some(content) => generation::write_file(&path, content)?,
            None => generation::remove_file(&path)?,
        }
    }
    sysctl::restore(host, &saved.sysctl)?;
    store.remove(number)
}

/// Keeps the pending change. Returns false if there is none.
pub fn confirm(host: &Host, _store: &Store, watchdog: &impl Watchdog) -> Result<bool> {
    let Some(pending) = Pending::load(host)? else {
        return Ok(false);
    };
    if matches!(pending.phase(host)?, Phase::Expired) {
        bail!("the time to confirm is over: run undo to go back, and then apply again");
    }
    if pending.is_same_session(host) {
        bail!(
            "this is the session that applied the change, which stays open even if new ones are \
             refused. Open a new SSH connection, outside tmux or screen, and run confirm there"
        );
    }
    confirm::clear(host)?;
    watchdog
        .stop()
        .context("the change was confirmed, but the timer was not removed")?;
    Ok(true)
}

/// Undoes a change that was not confirmed: from the timer, with its token, or at boot.
/// Returns false if there is nothing to undo.
pub fn rollback(
    host: &Host,
    store: &Store,
    watchdog: &impl Watchdog,
    token: Option<&str>,
) -> Result<bool> {
    let Some(pending) = Pending::load(host)? else {
        return Ok(false);
    };
    let is_due = match token {
        Some(token) => pending.token == token,
        None => !pending.is_from_this_boot(host)?,
    };
    if !is_due {
        return Ok(false);
    }
    // Missing if an earlier rollback stopped halfway, after everything was back
    if let Some((number, saved)) = store.last()?
        && number == pending.generation
    {
        restore(host, store, number, &saved).context("the change was not fully undone")?;
    }
    confirm::clear(host)?;
    watchdog
        .stop()
        .context("the change was undone, but the timer was not removed")?;
    Ok(true)
}

/// Undoes the last change, confirmed or not. Returns false if there is nothing to undo.
pub fn undo(host: &Host, store: &Store, watchdog: &impl Watchdog, force: bool) -> Result<bool> {
    let pending = Pending::load(host)?;
    let Some((number, saved)) = store.last()? else {
        if pending.is_some() {
            confirm::clear(host)?;
            watchdog.stop()?;
        }
        return Ok(false);
    };
    if !force {
        for file in &saved.files {
            let current = generation::read_file(&host.path(&file.path))?;
            // Equal to `before` if an earlier apply or undo stopped halfway
            if current.as_ref() != Some(&file.after) && current != file.before {
                bail!(
                    "{} was changed after it was applied, so nothing was undone.\n{}\
                     Use undo --force to discard these edits",
                    file.path,
                    difference(&file.after, current.as_ref())
                );
            }
        }
    }
    restore(host, store, number, &saved).context("the change was not fully undone")?;
    if pending.is_some() {
        confirm::clear(host)?;
        watchdog
            .stop()
            .context("the change was undone, but the timer was not removed")?;
    }
    Ok(true)
}

fn difference(applied: &Content, current: Option<&Content>) -> String {
    let Some(current) = current else {
        return "  The file was removed\n".to_string();
    };
    let mut out = String::new();
    if applied.mode != current.mode {
        out += &format!("  mode {:04o} -> {:04o}\n", applied.mode, current.mode);
    }
    let only_in = |a: &str, b: &str, sign: char| -> String {
        a.lines()
            .filter(|line| !b.lines().any(|other| other == *line))
            .map(|line| format!("  {sign} {}\n", term::clean(line)))
            .collect()
    };
    out += &only_in(&applied.text, &current.text, '-');
    out += &only_in(&current.text, &applied.text, '+');
    if out.is_empty() {
        out += "  Only the order or the number of lines changed\n";
    }
    out
}

/// Text for the user, and whether everything is as it was applied.
pub fn status(host: &Host, store: &Store) -> Result<(String, bool)> {
    let last = store.last()?;
    let mut drift = Vec::new();
    let Some((number, saved)) = last else {
        return Ok(
            if generation::read_file(&host.path(sysctl::FILE))?.is_some() {
                let text = format!(
                    "{} exists, but there is no saved change to undo.\n\
                 It may come from a restored backup. Run plan to compare it with this server.\n",
                    sysctl::FILE
                );
                (text, false)
            } else {
                ("No level applied.\n".to_string(), true)
            },
        );
    };
    for file in &saved.files {
        let current = generation::read_file(&host.path(&file.path))?;
        if current.as_ref() != Some(&file.after) {
            drift.push(format!(
                "{}\n{}",
                file.path,
                difference(&file.after, current.as_ref()).trim_end()
            ));
        }
    }
    for (setting, state) in SETTINGS.iter().zip(Plan::new(host)?.settings) {
        match state {
            State::Missing => {}
            State::Unreadable(e) => drift.push(e),
            State::Known(values) => {
                if let Some(v) = values.iter().find(|v| v.before != v.after) {
                    drift.push(format!(
                        "{} is {}, expected {}",
                        setting.name(),
                        v.before,
                        v.after
                    ));
                }
            }
        }
    }
    let mut out = format!(
        "Reinforced level applied by monknux-harden {} (kernel settings only).\n\
         Saved changes: {number}\n",
        saved.version
    );
    match Pending::load(host)?.map(|p| p.phase(host)).transpose()? {
        None => {}
        Some(Phase::Waiting(left)) => {
            out += &format!("Not confirmed yet: it will be undone in {left} s.\n");
        }
        Some(Phase::Expired) => {
            drift.push("the change was not confirmed in time, and was not undone".to_string());
        }
    }
    if drift.is_empty() {
        out += "Everything is as it was applied.\n";
    } else {
        out += &format!("\nDifferent from what was applied ({})\n", drift.len());
        for line in &drift {
            out += &format!("  {line}\n");
        }
        out += "\nRun apply to set them again.\n";
    }
    Ok((out, drift.is_empty()))
}

#[cfg(test)]
mod tests;
