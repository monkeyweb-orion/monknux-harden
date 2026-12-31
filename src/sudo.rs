//! `sudo` settings of the reinforced level.

use anyhow::{Result, bail};

use crate::host::Host;
use crate::item::{Item, State};

pub const FILE: &str = "/etc/sudoers.d/10-monknux-harden";
pub const LINES: &str = "Defaults use_pty\n";
const VISUDO: &str = "/usr/sbin/visudo";

pub fn is_installed(host: &Host) -> bool {
    host.path(VISUDO).exists()
}

pub fn item(host: &Host) -> Item {
    let state = if !is_installed(host) {
        State::Missing("not installed")
    } else {
        match host.sudoers().map(use_pty) {
            Err(e) => State::Unreadable(e),
            Ok(Some(true)) => State::Keep("on".to_string()),
            Ok(found) => State::Change {
                from: if found.is_some() { "off" } else { "not set" }.to_string(),
                to: "on".to_string(),
            },
        }
    };
    Item {
        name: "use_pty".to_string(),
        about: "commands run in their own terminal, apart from the one of the user",
        rule: "R39",
        state,
    }
}

/// The last global value wins. `None` if it is not set.
fn use_pty(lines: &[String]) -> Option<bool> {
    lines
        .iter()
        .filter_map(|line| line.strip_prefix("Defaults"))
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .flat_map(|rest| rest.split(','))
        .filter_map(|option| match option.trim() {
            "use_pty" => Some(true),
            "!use_pty" => Some(false),
            _ => None,
        })
        .next_back()
}

/// Checks only our file: others may have problems that are not ours to judge.
pub fn verify(host: &Host) -> Result<()> {
    let path = host.path(FILE);
    let path = path.to_string_lossy();
    host.run("visudo", &["-c", "-q", "-f", &path])
        .map_err(anyhow::Error::msg)?;
    if use_pty(host.sudoers().map_err(anyhow::Error::msg)?) != Some(true) {
        bail!("use_pty is still off: another sudoers file, read after {FILE}, turns it off");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_global_value_wins() {
        let value =
            |lines: &[&str]| use_pty(&lines.iter().map(|l| l.to_string()).collect::<Vec<_>>());
        assert_eq!(value(&["Defaults\tenv_reset", "root ALL=(ALL) ALL"]), None);
        assert_eq!(value(&["Defaults env_reset, use_pty"]), Some(true));
        assert_eq!(
            value(&["Defaults use_pty", "Defaults !use_pty"]),
            Some(false)
        );
        // Only for one account
        assert_eq!(
            value(&["Defaults use_pty", "Defaults:bob !use_pty"]),
            Some(true)
        );
    }
}
