//! Shows, applies, and undoes the settings of a level.

use anyhow::{Context, Result, bail};
use std::fmt::Write;

use crate::confirm::{self, Pending, Phase, Watchdog};
use crate::generation::{self, Content, Generation, SavedFile, Store};
use crate::host::Host;
use crate::item::{Item, State};
use crate::sysctl::{self, SETTINGS, Value};
use crate::{admin, audit, files, ssh, sudo, term};

/// Left by `monknuxctl fw ... --confirm` until the change is confirmed or undone.
const FIREWALL_PENDING: &str = "/var/lib/monknux/fw-confirm/pending.json";

const HEADER: &str = "\
# Written by monknux-harden (reinforced level). Do not edit: it is replaced by the next apply.
# To go back: sudo /usr/libexec/monknux/monknux-harden undo
";

/// Every file that only this program writes.
pub const FILES: [&str; 5] = [
    sysctl::FILE,
    ssh::FILE,
    sudo::FILE,
    audit::FILE,
    files::FILE,
];

pub const AUDITING: &str = "Auditing";
pub const INTEGRITY: &str = "File integrity";

type Groups = Vec<(&'static str, Vec<Item>)>;

pub struct Plan {
    groups: Groups,
    kernel: Vec<Value>,
    files: Vec<PlannedFile>,
    /// Account that can take over from root, if its login is turned off. If there is none, why.
    admin: Option<Result<String, Vec<String>>>,
}

struct PlannedFile {
    path: &'static str,
    current: Option<Content>,
    wanted: Content,
}

impl PlannedFile {
    fn new(host: &Host, path: &'static str, lines: &str, mode: u32) -> Result<PlannedFile> {
        Ok(PlannedFile {
            path,
            current: generation::read_file(&host.path(path))?,
            wanted: Content {
                text: format!("{HEADER}{lines}"),
                mode,
            },
        })
    }

    fn changes(&self) -> bool {
        self.current.as_ref() != Some(&self.wanted)
    }
}

/// Every setting of the level. For the kernel, also its values and the lines for `sysctl.d`.
pub fn read_items(host: &Host) -> (Groups, Vec<Value>, String) {
    let mut kernel = Vec::new();
    let mut kernel_items = Vec::new();
    let mut kernel_lines = String::new();
    for setting in SETTINGS {
        let state = setting.state(host);
        kernel_items.push(setting.item(&state));
        if let sysctl::State::Known(values) = state {
            kernel_lines += &setting.lines(&values);
            kernel.extend(values);
        }
    }
    let groups = vec![
        ("Kernel settings", kernel_items),
        ("SSH", ssh::items(host)),
        ("sudo", vec![sudo::item(host)]),
        (AUDITING, audit::items(host)),
        (INTEGRITY, vec![files::item(host)]),
    ];
    (groups, kernel, kernel_lines)
}

impl Plan {
    pub fn new(host: &Host) -> Result<Plan> {
        let (groups, kernel, kernel_lines) = read_items(host);
        let ssh_items = &groups[1].1;

        // Without root, some folders cannot be read: the plan says so, and still shows the rest
        let mut files = Vec::new();
        if host.is_root {
            files.push(PlannedFile::new(host, sysctl::FILE, &kernel_lines, 0o644)?);
            if ssh::is_installed(host) {
                let lines = ssh::lines(ssh_items);
                files.push(PlannedFile::new(host, ssh::FILE, &lines, 0o644)?);
            }
            if sudo::is_installed(host) {
                files.push(PlannedFile::new(host, sudo::FILE, sudo::LINES, 0o440)?);
            }
            if audit::is_ready(host) {
                let lines = audit::lines(host);
                files.push(PlannedFile::new(host, audit::FILE, &lines, 0o640)?);
                let current = generation::read_file(&host.path(audit::CONFIG))?
                    .with_context(|| format!("{} does not exist", audit::CONFIG))?;
                files.push(PlannedFile {
                    path: audit::CONFIG,
                    wanted: audit::config(&current)?,
                    current: Some(current),
                });
            }
            if files::is_installed(host) {
                files.push(PlannedFile::new(host, files::FILE, files::LINES, 0o644)?);
            }
        }
        let admin = ssh::closes_root(ssh_items).then(|| admin::find(host));
        Ok(Plan {
            groups,
            kernel,
            files,
            admin,
        })
    }

    fn items(&self) -> impl Iterator<Item = &Item> {
        self.groups.iter().flat_map(|(_, items)| items)
    }

    pub fn has_changes(&self) -> bool {
        self.files.iter().any(PlannedFile::changes)
            || self
                .items()
                .any(|i| matches!(i.state, State::Change { .. }))
    }

    pub fn is_complete(&self) -> bool {
        !self
            .items()
            .any(|i| matches!(i.state, State::Unreadable(_)))
    }

    /// Why this plan cannot be applied.
    pub fn blocker(&self) -> Option<String> {
        let Some(Err(reasons)) = &self.admin else {
            return None;
        };
        let mut text = "Root is the only way in: no other account has both an SSH key and full \
                        access to sudo.\n"
            .to_string();
        for reason in reasons {
            text += &format!("  - {}\n", term::clean(reason));
        }
        text += "Create one, check that it can log in and use sudo, and try again.";
        Some(text)
    }

    pub fn to_text(&self, color: bool) -> Result<String> {
        let mut out = String::new();
        writeln!(
            out,
            "Reinforced level. This version covers kernel settings, SSH, sudo, auditing, and file\n\
             integrity: passwords come later."
        )?;
        for (heading, items) in &self.groups {
            writeln!(out, "\n{}", term::paint(color, term::BOLD, heading))?;
            for item in items {
                let (label, code, detail) = match &item.state {
                    State::Missing(why) => ("SKIP", term::DIM, why.to_string()),
                    State::Unreadable(e) => ("UNKNOWN", term::YELLOW, term::clean(e)),
                    State::Keep(value) => ("KEEP", term::GREEN, term::clean(value)),
                    State::Change { from, to } => (
                        "CHANGE",
                        term::YELLOW,
                        format!("{} -> {to}", term::clean(from)),
                    ),
                };
                let label = term::paint(color, code, &format!("{label:<7}"));
                writeln!(out, "  {label}  {}: {detail}", item.name)?;
                writeln!(out, "           {} ({})", item.about, item.rule)?;
            }
        }
        if !self.files.is_empty() {
            writeln!(out, "\n{}", term::paint(color, term::BOLD, "Files"))?;
        }
        for file in &self.files {
            let (label, code) = match (&file.current, file.changes()) {
                (None, _) => ("CREATE", term::YELLOW),
                (Some(_), true) => ("REPLACE", term::YELLOW),
                (Some(_), false) => ("KEEP", term::GREEN),
            };
            let label = term::paint(color, code, &format!("{label:<7}"));
            writeln!(out, "  {label}  {}", file.path)?;
        }
        if let Some(Ok(name)) = &self.admin {
            writeln!(
                out,
                "\nRoot will not be able to log in with SSH. Use {} and sudo instead.",
                term::clean(name)
            )?;
        }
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
    if let Some(blocker) = plan.blocker() {
        bail!("nothing was changed. {blocker}");
    }
    let saved = Generation::new(
        plan.files
            .iter()
            .map(|file| SavedFile {
                path: file.path.to_string(),
                before: file.current.clone(),
                after: file.wanted.clone(),
            })
            .collect(),
        plan.kernel.clone(),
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
    let host = &host.fresh();
    if saved.has(sudo::FILE) {
        sudo::verify(host)?;
    }
    sysctl::apply(host, &saved.sysctl)?;
    if saved.has(ssh::FILE) {
        // The running service only sees the new settings after they were checked
        ssh::verify(host)?;
        ssh::reload(host)?;
    }
    if saved.has(audit::FILE) {
        audit::load(host)?;
        audit::verify(host)?;
    }
    if saved.has(files::FILE) {
        files::turn_on(host)?;
    }
    Ok(())
}

/// Tries every step, even if one fails. The saved generation is only removed when all worked.
fn restore(host: &Host, store: &Store, number: u32, saved: &Generation) -> Result<()> {
    let mut errors = Vec::new();
    for file in saved
        .files
        .iter()
        .filter(|f| !audit::is_gone(host, &f.path))
    {
        let path = host.path(&file.path);
        let result = match &file.before {
            Some(content) => generation::write_file(&path, content),
            None => generation::remove_file(&path),
        };
        errors.extend(result.err());
    }
    if saved.has(ssh::FILE) {
        errors.extend(ssh::reload(host).err());
    }
    errors.extend(sysctl::restore(host, &saved.sysctl).err());
    if saved.has(audit::FILE) {
        errors.extend(audit::restore(host).err());
    }
    // Stays on if an earlier change had already turned it on
    if saved.has(files::FILE) && !host.path(files::FILE).exists() {
        errors.extend(files::turn_off(host).err());
    }
    if !errors.is_empty() {
        let errors: Vec<String> = errors.iter().map(|e| format!("{e:#}")).collect();
        bail!("{}", errors.join("; "));
    }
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
    files::start_first_check(host)
        .context("the change was confirmed, but the first file check did not start")?;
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
        for file in saved
            .files
            .iter()
            .filter(|f| !audit::is_gone(host, &f.path))
        {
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

pub fn difference(applied: &Content, current: Option<&Content>) -> String {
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

#[cfg(test)]
mod tests;
