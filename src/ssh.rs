//! OpenSSH settings of the reinforced level.

use anyhow::{Result, bail};
use std::thread;
use std::time::Duration;

use crate::host::Host;
use crate::item::{Item, State};

/// OpenSSH uses the first value read, so this name comes before the files of Monknux OS.
pub const FILE: &str = "/etc/ssh/sshd_config.d/10-monknux-harden.conf";
const PROGRAM: &str = "/usr/sbin/sshd";
const SERVICE: &str = "ssh.service";

struct Setting {
    name: &'static str,
    target: &'static str,
    /// Gets the value in lower case. True for the target and for anything stricter.
    ok: fn(&str) -> bool,
    about: &'static str,
    rule: &'static str,
}

#[rustfmt::skip]
const SETTINGS: &[Setting] = &[
    Setting { name: "PermitRootLogin", target: "no", ok: |v| v == "no", rule: "UBTU-24-400110",
        about: "root cannot log in: use another account and sudo" },
    Setting { name: "MaxAuthTries", target: "3", ok: |v| v.parse().is_ok_and(|n: u32| n <= 3), rule: "R79",
        about: "attempts per connection; each key offered counts as one" },
    Setting { name: "LogLevel", target: "VERBOSE", ok: |v| v == "verbose" || v.starts_with("debug"), rule: "UBTU-24-200090",
        about: "logs which key was used to log in" },
    Setting { name: "AllowAgentForwarding", target: "no", ok: |v| v == "no", rule: "R79",
        about: "keys of the client cannot be used from this server" },
    Setting { name: "PermitUserEnvironment", target: "no", ok: |v| v == "no", rule: "UBTU-24-300031",
        about: "accounts cannot change the environment of their login" },
];

pub fn is_installed(host: &Host) -> bool {
    host.path(PROGRAM).exists()
}

pub fn items(host: &Host) -> Vec<Item> {
    if !is_installed(host) {
        return vec![Item {
            name: "OpenSSH".to_string(),
            about: "no SSH server to set up",
            rule: "R79",
            state: State::Missing("not installed"),
        }];
    }
    SETTINGS
        .iter()
        .map(|s| Item {
            name: s.name.to_string(),
            about: s.about,
            rule: s.rule,
            state: match host.sshd(s.name) {
                Err(e) => State::Unreadable(e),
                // `sshd -T` gives it in lower case: the file must not change at each apply
                Ok(value) if value.eq_ignore_ascii_case(s.target) => {
                    State::Keep(s.target.to_string())
                }
                Ok(value) if (s.ok)(&value) => State::Keep(value),
                Ok(from) => State::Change {
                    from,
                    to: s.target.to_string(),
                },
            },
        })
        .collect()
}

/// Without OpenSSH, the item says that it is not installed.
pub fn item(host: &Host, name: &str) -> Option<Item> {
    let mut items = items(host);
    if !is_installed(host) {
        return items.pop();
    }
    items.into_iter().find(|i| i.name == name)
}

/// True if the plan turns off the login of root.
pub fn closes_root(items: &[Item]) -> bool {
    items
        .iter()
        .any(|i| i.name == "PermitRootLogin" && matches!(i.state, State::Change { .. }))
}

/// Lines for `sshd_config.d`. A stricter value that is already in use is kept.
pub fn lines(items: &[Item]) -> String {
    items
        .iter()
        .filter_map(|item| match &item.state {
            State::Keep(value) => Some(format!("{} {value}\n", item.name)),
            State::Change { to, .. } => Some(format!("{} {to}\n", item.name)),
            _ => None,
        })
        .collect()
}

/// Fails if OpenSSH would refuse its configuration, or if another file wins over ours.
pub fn verify(host: &Host) -> Result<()> {
    // Runs the same tests as `sshd -t`, and fails in the same cases
    let config = host.run("sshd", &["-T"]).map_err(anyhow::Error::msg)?;
    for s in SETTINGS {
        let value = crate::host::sshd_value(&config, s.name).unwrap_or_default();
        if !(s.ok)(&value) {
            bail!(
                "{} is still \"{value}\": it is set in /etc/ssh/sshd_config before the Include line, \
                 or in a file that comes before {FILE}",
                s.name
            );
        }
    }
    Ok(())
}

/// Open sessions are not closed. Does nothing if the service is not running, as at boot.
pub fn reload(host: &Host) -> Result<()> {
    if !is_active(host)? {
        return Ok(());
    }
    host.run("systemctl", &["reload", SERVICE])
        .map_err(anyhow::Error::msg)?;
    // OpenSSH closes its port for an instant when it reloads, and could also fail to come back
    thread::sleep(Duration::from_secs(1));
    if !is_active(host)? {
        bail!("{SERVICE} stopped when it was reloaded");
    }
    Ok(())
}

fn is_active(host: &Host) -> Result<bool> {
    let state = host
        .systemctl("is-active", SERVICE)
        .map_err(anyhow::Error::msg)?;
    Ok(state == "active")
}
