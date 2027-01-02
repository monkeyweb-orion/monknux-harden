//! Auditing settings of the reinforced level: the rules of auditd and the size of its logs.

use anyhow::{Result, bail};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::generation::{self, Content};
use crate::host::Host;
use crate::item::{Item, State};

pub const FILE: &str = "/etc/audit/rules.d/50-monknux-harden.rules";
/// Belongs to auditd and has no folder for extra files, so only one line of it is changed.
pub const CONFIG: &str = "/etc/audit/auditd.conf";
const LOADED: &str = "/etc/audit/audit.rules";
/// Copy that `augenrules` leaves of the rules it replaced.
const PREVIOUS: &str = "/etc/audit/audit.rules.prev";
const PROGRAM: &str = "/usr/sbin/auditctl";
const SERVICE: &str = "auditd.service";
/// Start of the key of every rule, to find its records: `ausearch -k monknux-accounts`.
const KEY: &str = "monknux-";
const LOG_MEGABYTES: u32 = 256;

enum Watch {
    /// Changes to a file, even if it does not exist yet, or to anything in a folder.
    Changes(&'static [&'static str]),
    /// Programs started by someone who logged in.
    Runs(&'static [&'static str]),
    /// Complete rules, without the action and the key.
    Calls(&'static [&'static str]),
}

pub struct Group {
    pub key: &'static str,
    watch: Watch,
}

#[rustfmt::skip]
const GROUPS: &[Group] = &[
    Group { key: "accounts", watch: Watch::Changes(&[
        "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/security/opasswd",
    ]) },
    Group { key: "sudoers", watch: Watch::Changes(&["/etc/sudoers", "/etc/sudoers.d"]) },
    Group { key: "cron", watch: Watch::Changes(&[
        "/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
        "/etc/cron.monthly", "/var/spool/cron",
    ]) },
    Group { key: "logins", watch: Watch::Changes(&[
        "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/faillog", "/run/utmp",
    ]) },
    Group { key: "journal", watch: Watch::Changes(&["/var/log/journal"]) },
    // `sudoedit` is a link to `sudo`, and `modprobe` to `kmod`: the kernel sees the real program
    Group { key: "programs", watch: Watch::Runs(&[
        "/usr/bin/su", "/usr/bin/sudo", "/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/newgrp",
        "/usr/bin/passwd", "/usr/bin/gpasswd", "/usr/bin/chage", "/usr/bin/crontab",
        "/usr/bin/mount", "/usr/bin/umount", "/usr/sbin/usermod", "/usr/sbin/useradd",
        "/usr/sbin/unix_update", "/usr/sbin/pam_timestamp_check", "/usr/sbin/apparmor_parser",
        "/usr/sbin/fdisk", "/usr/lib/openssh/ssh-keysign",
    ]) },
    Group { key: "modules", watch: Watch::Runs(&["/usr/bin/kmod"]) },
    Group { key: "modules", watch: Watch::Calls(&[
        "-S init_module,finit_module,delete_module -F auid>=1000 -F auid!=unset",
    ]) },
    Group { key: "privileges", watch: Watch::Calls(&[
        "-S execve -C uid!=euid -F euid=0",
        "-S execve -C gid!=egid -F egid=0",
    ]) },
];

impl Group {
    /// The rules for this server. The kernel refuses paths in folders that do not exist.
    fn rules(&self, host: &Host) -> Vec<String> {
        let key = self.key;
        match self.watch {
            Watch::Changes(paths) => paths
                .iter()
                .filter_map(|path| {
                    let field = if host.path(path).is_dir() {
                        "dir"
                    } else if can_watch(host, path) {
                        "path"
                    } else {
                        return None;
                    };
                    Some(format!(
                        "-a always,exit -F {field}={path} -F perm=wa -F key={KEY}{key}"
                    ))
                })
                .collect(),
            Watch::Runs(paths) => paths
                .iter()
                .filter(|path| can_watch(host, path))
                .map(|path| {
                    format!(
                        "-a always,exit -F path={path} -F perm=x -F auid>=1000 -F auid!=unset \
                         -F key={KEY}{key}"
                    )
                })
                .collect(),
            Watch::Calls(rules) => rules
                .iter()
                .flat_map(|rule| {
                    architectures(std::env::consts::ARCH)
                        .iter()
                        .map(move |arch| {
                            format!("-a always,exit -F arch={arch} {rule} -F key={KEY}{key}")
                        })
                })
                .collect(),
        }
    }
}

fn can_watch(host: &Host, path: &str) -> bool {
    host.path(path).parent().is_some_and(Path::is_dir)
}

/// Programs of 32 bits use other system calls. Debian for ARM64 does not run them by default.
fn architectures(arch: &str) -> &'static [&'static str] {
    if arch == "x86_64" {
        &["b64", "b32"]
    } else {
        &["b64"]
    }
}

pub fn lines(host: &Host) -> String {
    GROUPS
        .iter()
        .flat_map(|group| group.rules(host))
        .map(|rule| rule + "\n")
        .collect()
}

/// What a rule records, written in the same way for a file and for `auditctl -l`.
struct Rule {
    fields: BTreeSet<String>,
    /// Empty for all of them.
    calls: BTreeSet<String>,
    /// Empty for all of them.
    perms: String,
}

/// `None` for anything that does not record, as `-D` or `-a never,exit`.
fn parse(line: &str) -> Option<Rule> {
    let mut rule = Rule {
        fields: BTreeSet::new(),
        calls: BTreeSet::new(),
        perms: String::new(),
    };
    let mut records = false;
    let mut words = line.split_whitespace();
    while let Some(option) = words.next() {
        let value = words.next()?;
        match option {
            "-a" | "-A" => {
                let parts: Vec<&str> = value.split(',').collect();
                if !(parts.contains(&"always") && parts.contains(&"exit")) {
                    return None;
                }
                records = true;
            }
            "-w" => {
                rule.fields.insert(format!("path={value}"));
                records = true;
            }
            "-p" => rule.perms = value.to_string(),
            "-k" => {}
            "-S" if value == "all" => {}
            "-S" => rule.calls.extend(value.split(',').map(str::to_string)),
            "-C" => {
                rule.fields.insert(value.to_string());
            }
            "-F" => match value.split_once('=') {
                Some(("key", _)) => {}
                Some(("perm", perms)) => rule.perms = perms.to_string(),
                Some(("dir", path)) => {
                    rule.fields.insert(format!("path={path}"));
                }
                _ => {
                    let unset = ["auid!=unset", "auid!=4294967295"].contains(&value);
                    let value = if unset { "auid!=-1" } else { value };
                    rule.fields.insert(value.to_string());
                }
            },
            _ => return None,
        }
    }
    records.then_some(rule)
}

impl Rule {
    /// Each field limits what is recorded, so a rule with fewer fields records more.
    fn includes(&self, other: &Rule) -> bool {
        self.fields.is_subset(&other.fields)
            && (self.calls.is_empty()
                || (!other.calls.is_empty() && other.calls.is_subset(&self.calls)))
            && (self.perms.is_empty()
                || (!other.perms.is_empty() && other.perms.chars().all(|p| self.perms.contains(p))))
    }
}

/// The rules in `wanted` that no loaded rule includes.
fn not_loaded(wanted: &[String], loaded: &str) -> Vec<String> {
    let loaded: Vec<Rule> = loaded.lines().filter_map(parse).collect();
    wanted
        .iter()
        .filter(|line| {
            parse(line).is_none_or(|rule| !loaded.iter().any(|other| other.includes(&rule)))
        })
        .cloned()
        .collect()
}

/// For the report: how many rules of these groups there are, and the ones that are not loaded.
pub fn missing_rules(host: &Host, keys: &[&str]) -> Result<(usize, Vec<String>), String> {
    let wanted: Vec<String> = GROUPS
        .iter()
        .filter(|group| keys.contains(&group.key))
        .flat_map(|group| group.rules(host))
        .collect();
    let missing = not_loaded(&wanted, &host.run("auditctl", &["-l"])?);
    Ok((wanted.len(), missing))
}

pub fn is_installed(host: &Host) -> bool {
    host.path(PROGRAM).exists()
}

/// True if auditd was purged, and its configuration with it: there is nothing to put back.
pub fn is_gone(host: &Host, path: &str) -> bool {
    path == CONFIG && !is_installed(host) && !host.path(CONFIG).exists()
}

pub fn is_active(host: &Host) -> Result<bool, String> {
    Ok(host.systemctl("is-active", SERVICE)? == "active")
}

pub fn items(host: &Host) -> Vec<Item> {
    let item = |name: &str, about, rule, state| Item {
        name: name.to_string(),
        about,
        rule,
        state,
    };
    let service = |state| {
        vec![item(
            "auditd",
            "records who changed accounts and used privileges",
            "UBTU-24-100400",
            state,
        )]
    };
    if !is_installed(host) {
        return service(State::Missing(
            "not installed; to include it, run `sudo apt install auditd`",
        ));
    }
    if !host.is_root {
        return service(State::Unreadable("requires root".to_string()));
    }
    match blocked(host) {
        Err(e) => return service(State::Unreadable(e)),
        Ok(Some(why)) => return service(State::Missing(why)),
        Ok(None) => {}
    }
    vec![
        item(
            "Audit rules",
            "changes to accounts, sudo, cron, and logs, and uses of privileged programs",
            "R73",
            rules_state(host).unwrap_or_else(State::Unreadable),
        ),
        item(
            "Audit logs",
            "the oldest records are deleted when they reach this size",
            "UBTU-24-900920",
            logs_state(host).unwrap_or_else(State::Unreadable),
        ),
    ]
}

/// True if the rules can be loaded and undone in this server.
pub fn is_ready(host: &Host) -> bool {
    is_installed(host) && matches!(blocked(host), Ok(None))
}

/// Why the rules cannot be changed, if that is the case.
fn blocked(host: &Host) -> Result<Option<&'static str>, String> {
    if !is_active(host)? {
        return Ok(Some("installed, but the service is not running"));
    }
    if host.path(FILE).exists() {
        return Ok(None);
    }
    let status = host.run("auditctl", &["-s"])?;
    if status.lines().any(|line| line.trim() == "enabled 2") {
        return Ok(Some(
            "its rules are locked until the server restarts (-e 2)",
        ));
    }
    // Loading ours would replace the rules that were only written there
    if host
        .run("augenrules", &["--check"])?
        .contains("should be updated")
    {
        return Ok(Some(
            "/etc/audit/audit.rules is different from /etc/audit/rules.d: \
             move your rules to that folder first",
        ));
    }
    Ok(None)
}

fn rules_state(host: &Host) -> Result<State, String> {
    let wanted: Vec<String> = GROUPS.iter().flat_map(|group| group.rules(host)).collect();
    let missing = not_loaded(&wanted, &host.run("auditctl", &["-l"])?).len();
    let total = wanted.len();
    Ok(if missing == 0 {
        State::Keep(format!("{total} loaded"))
    } else {
        State::Change {
            from: format!("{} of {total} loaded", total - missing),
            to: format!("{total} loaded"),
        }
    })
}

fn option<'a>(config: &'a str, name: &str) -> Option<&'a str> {
    config.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// Megabytes that the logs can take, or `None` if auditd does not delete the oldest ones.
pub fn log_limit(host: &Host) -> Result<Option<u32>, String> {
    Ok(log_size(&host.read(CONFIG)?)?.map(|(size, files)| size.saturating_mul(files)))
}

fn log_size(config: &str) -> Result<Option<(u32, u32)>, String> {
    let action = option(config, "max_log_file_action").unwrap_or("rotate");
    if !action.eq_ignore_ascii_case("rotate") {
        return Ok(None);
    }
    let number = |name: &str| -> Result<u32, String> {
        option(config, name)
            .and_then(|value| value.parse().ok())
            .filter(|n| *n > 0)
            .ok_or_else(|| format!("unexpected value of {name} in {CONFIG}"))
    };
    Ok(Some((number("max_log_file")?, number("num_logs")?)))
}

pub fn keeps_enough(limit: Option<u32>) -> bool {
    limit.is_none_or(|megabytes| megabytes >= LOG_MEGABYTES)
}

fn logs_state(host: &Host) -> Result<State, String> {
    let limit = log_limit(host)?;
    Ok(match limit {
        None => State::Keep("not deleted by auditd".to_string()),
        Some(megabytes) if keeps_enough(limit) => State::Keep(format!("up to {megabytes} MB")),
        Some(megabytes) => State::Change {
            from: format!("up to {megabytes} MB"),
            to: format!("up to {LOG_MEGABYTES} MB"),
        },
    })
}

/// The configuration of auditd with more log files, or as it is if it already keeps enough.
pub fn config(current: &Content) -> Result<Content> {
    let Some((size, files)) = log_size(&current.text).map_err(anyhow::Error::msg)? else {
        return Ok(current.clone());
    };
    if keeps_enough(Some(size.saturating_mul(files))) {
        return Ok(current.clone());
    }
    let wanted = LOG_MEGABYTES.div_ceil(size);
    let text = current
        .text
        .lines()
        .map(|line| match line.split_once('=') {
            Some((key, _)) if key.trim().eq_ignore_ascii_case("num_logs") => {
                format!("num_logs = {wanted}\n")
            }
            _ => format!("{line}\n"),
        })
        .collect();
    Ok(Content {
        text,
        mode: current.mode,
    })
}

/// Loads the rules of every file in the folder, and makes auditd read its configuration.
pub fn load(host: &Host) -> Result<()> {
    host.run("augenrules", &["--load"])
        .map_err(anyhow::Error::msg)?;
    if is_active(host).map_err(anyhow::Error::msg)? {
        host.run("auditctl", &["--signal", "reload"])
            .map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

pub fn verify(host: &Host) -> Result<()> {
    match rules_state(host).map_err(anyhow::Error::msg)? {
        State::Keep(_) => Ok(()),
        State::Change { from, .. } => bail!("only {from}: another file in rules.d removes rules"),
        _ => Ok(()),
    }
}

/// Loads what is left in the folder after the file was put back or removed.
pub fn restore(host: &Host) -> Result<()> {
    // Without auditd, its rules are gone when the server restarts
    if !is_installed(host) {
        return Ok(());
    }
    let loaded = load(host);
    if host.path(FILE).exists() {
        return loaded;
    }
    // Rules of other files may have been broken before: what matters is that ours are gone
    if let Err(e) = loaded {
        let rules = host.run("auditctl", &["-l"]).map_err(anyhow::Error::msg)?;
        let written = fs::read_to_string(host.path(LOADED)).unwrap_or_default();
        if rules.contains(KEY) || written.contains(KEY) {
            return Err(e);
        }
    }
    let previous = host.path(PREVIOUS);
    if fs::read_to_string(&previous).is_ok_and(|text| text.contains(KEY)) {
        generation::remove_file(&previous)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_folder::Folder;

    fn missing(wanted: &str, loaded: &str) -> usize {
        not_loaded(&[wanted.to_string()], loaded).len()
    }

    #[test]
    fn rules_are_recognized_as_the_kernel_lists_them() {
        let passwd = "-a always,exit -F path=/etc/passwd -F perm=wa -F key=monknux-accounts";
        assert_eq!(
            missing(passwd, "-w /etc/passwd -p wa -k monknux-accounts"),
            0
        );
        // Written by the administrator, and broader
        assert_eq!(missing(passwd, "-w /etc/passwd -p rwxa"), 0);
        assert_eq!(missing(passwd, "No rules"), 1);
        assert_eq!(missing(passwd, "-w /etc/passwd -p w -k x"), 1);
        assert_eq!(missing(passwd, "-w /etc/passwd- -p wa -k x"), 1);
        assert_eq!(
            missing(
                passwd,
                "-a always,exit -S all -F path=/etc/passwd -F perm=wa -F auid=1000"
            ),
            1
        );
        assert_eq!(
            missing(
                passwd,
                "-a never,exit -S all -F path=/etc/passwd -F perm=wa"
            ),
            1
        );

        let su = "-a always,exit -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=unset";
        let listed = "-a always,exit -S all -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=-1 -F key=p";
        assert_eq!(missing(su, listed), 0);
        let calls = "-a always,exit -F arch=b64 -S init_module,delete_module -F key=m";
        let listed =
            "-a always,exit -F arch=b64 -S delete_module,init_module,finit_module -F key=m";
        assert_eq!(missing(calls, listed), 0);
        assert_eq!(missing(calls, &listed.replace("b64", "b32")), 1);
        assert_eq!(
            missing(calls, "-a always,exit -F arch=b64 -S init_module"),
            1
        );
    }

    #[test]
    fn every_rule_can_be_recognized() {
        let folder = Folder::new();
        for dir in ["etc/cron.d/x", "usr/bin/x", "usr/sbin/x", "var/log/x"] {
            folder.write(dir, "", 0o644);
        }
        let text = lines(&folder.host());
        assert!(text.contains("-F dir=/etc/cron.d "));
        assert!(text.contains("-F path=/etc/passwd "));
        // These folders do not exist, and the kernel would refuse all the rules
        assert!(!text.contains("/var/spool") && !text.contains("/etc/security"));
        let wanted: Vec<String> = text.lines().map(str::to_string).collect();
        assert!(not_loaded(&wanted, &text).is_empty());
    }

    #[test]
    fn only_the_number_of_log_files_changes() {
        let content = |text: &str| Content {
            text: text.to_string(),
            mode: 0o640,
        };
        let with = |text: &str| config(&content(text)).unwrap().text;
        let before = "# x\nmax_log_file = 8\nnum_logs = 5\nmax_log_file_action = ROTATE\n";
        assert_eq!(with(before), before.replace("= 5", "= 32"));
        for kept in [
            "max_log_file = 100\nnum_logs = 3\n",
            "max_log_file = 8\nnum_logs = 5\nmax_log_file_action = keep_logs\n",
        ] {
            assert_eq!(with(kept), kept);
        }
        assert!(config(&content("max_log_file = x\nnum_logs = 5\n")).is_err());
    }
}
