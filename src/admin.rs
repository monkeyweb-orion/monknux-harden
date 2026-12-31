//! Looks for an account that can take over from root before its login is turned off.
//! When in doubt, an account does not count.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::host::{Account, Host};

/// Key types, with the start of the encoded key, which repeats the type.
const KEYS: &[(&str, &str)] = &[
    ("ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5"),
    ("ssh-rsa", "AAAAB3NzaC1yc2E"),
    ("ecdsa-sha2-nistp256", "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY"),
    ("ecdsa-sha2-nistp384", "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQ"),
    ("ecdsa-sha2-nistp521", "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjE"),
    (
        "sk-ssh-ed25519@openssh.com",
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t",
    ),
    (
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20",
    ),
];

/// The first account that can log in with a key and use sudo for everything.
/// Otherwise, each regular account and what it lacks.
pub fn find(host: &Host) -> Result<String, Vec<String>> {
    let accounts = match host.accounts() {
        Ok(accounts) => accounts,
        Err(e) => return Err(vec![e]),
    };
    let mut reasons = Vec::new();
    for account in accounts.iter().filter(|a| (1000..65534).contains(&a.uid)) {
        match can_replace_root(host, account) {
            Ok(()) => return Ok(account.name.clone()),
            Err(e) => reasons.push(format!("{}: {e}", account.name)),
        }
    }
    Err(reasons)
}

fn can_replace_root(host: &Host, account: &Account) -> Result<(), String> {
    if [
        "",
        "/bin/false",
        "/usr/bin/false",
        "/usr/sbin/nologin",
        "/sbin/nologin",
    ]
    .contains(&account.shell.as_str())
    {
        return Err("it has no login shell".to_string());
    }
    let shadow = host.read("/etc/shadow")?;
    let fields: Vec<&str> = shadow
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|f| f[0] == account.name)
        .ok_or("it is not in /etc/shadow")?;
    if fields.get(7).is_some_and(|expiry| !expiry.is_empty()) {
        return Err("it has an expiry date".to_string());
    }
    let has_password = fields.get(1).is_some_and(|hash| hash.starts_with('$'));
    let rules = host.run("sudo", &["-n", "-l", "-U", &account.name])?;
    if !can_use_sudo(&rules, has_password) {
        return Err(if can_use_sudo(&rules, true) {
            "sudo asks for a password, and it has none"
        } else {
            "it cannot use sudo for everything"
        }
        .to_string());
    }
    let context = format!("user={},host=localhost,addr=127.0.0.1", account.name);
    let config = host.run("sshd", &["-T", "-C", &context])?;
    let groups = host.run("id", &["-Gn", &account.name])?;
    if !is_allowed(&config, &account.name, &groups) {
        return Err("the SSH settings may not let it in".to_string());
    }
    if !has_key(host, account, &config) {
        return Err("it has no SSH key without restrictions, or others can change it".to_string());
    }
    Ok(())
}

/// Reads the output of `sudo -l -U`.
fn can_use_sudo(rules: &str, has_password: bool) -> bool {
    rules.lines().any(|line| {
        let Some((run_as, commands)) = line
            .trim()
            .strip_prefix('(')
            .and_then(|l| l.split_once(')'))
        else {
            return false;
        };
        let user = run_as.split(':').next().unwrap_or("").trim();
        let commands = commands.trim();
        ["ALL", "root"].contains(&user)
            && (commands == "NOPASSWD: ALL" || (has_password && commands == "ALL"))
    })
}

fn values<'a>(config: &'a str, key: &str) -> Vec<&'a str> {
    config
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(name, _)| *name == key)
        .flat_map(|(_, value)| value.split_whitespace())
        .collect()
}

/// Patterns other than plain names count as a refusal.
fn is_allowed(config: &str, name: &str, groups: &str) -> bool {
    let groups: Vec<&str> = groups.split_whitespace().collect();
    let is_pattern = |v: &&str| v.contains(['*', '?', '!', '@']);
    let allow_users = values(config, "allowusers");
    let allow_groups = values(config, "allowgroups");
    values(config, "pubkeyauthentication") == ["yes"]
        && (allow_users.is_empty() || allow_users.contains(&name))
        && (allow_groups.is_empty() || allow_groups.iter().any(|g| groups.contains(g)))
        && !values(config, "denyusers")
            .iter()
            .any(|v| *v == name || is_pattern(v))
        && !values(config, "denygroups")
            .iter()
            .any(|v| groups.contains(v) || is_pattern(v))
        // More than the key would be needed
        && values(config, "authenticationmethods")
            .iter()
            .all(|m| ["any", "publickey"].contains(m))
        && values(config, "forcecommand").iter().all(|c| *c == "none")
}

fn has_key(host: &Host, account: &Account, config: &str) -> bool {
    values(config, "authorizedkeysfile")
        .iter()
        .filter(|file| **file != "none")
        .any(|file| {
            let path = file
                .replace("%h", &account.home)
                .replace("%u", &account.name)
                .replace("%U", &account.uid.to_string());
            let path = if path.starts_with('/') {
                path
            } else {
                format!("{}/{path}", account.home)
            };
            is_private(host, account, &path)
                && host
                    .read(&path)
                    .is_ok_and(|text| text.lines().any(is_plain_key))
        })
}

/// OpenSSH ignores the keys if another account could change them (`StrictModes`).
fn is_private(host: &Host, account: &Account, path: &str) -> bool {
    let inside_home = Path::new(path).starts_with(&account.home);
    Path::new(path)
        .ancestors()
        .take_while(|p| !inside_home || p.starts_with(&account.home))
        .all(|p| {
            fs::metadata(host.path(&p.to_string_lossy())).is_ok_and(|meta| {
                (meta.uid() == 0 || meta.uid() == account.uid) && meta.mode() & 0o022 == 0
            })
        })
}

/// Keys with options may expire, or only run one command.
fn is_plain_key(line: &str) -> bool {
    let mut words = line.split_whitespace();
    let (Some(kind), Some(key)) = (words.next(), words.next()) else {
        return false;
    };
    key.len() >= 68
        && KEYS
            .iter()
            .any(|(name, start)| *name == kind && key.starts_with(start))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn only_full_sudo_counts() {
        assert!(can_use_sudo("    (ALL) NOPASSWD: ALL\n", false));
        assert!(can_use_sudo("    (ALL : ALL) ALL\n", true));
        assert!(!can_use_sudo("    (ALL : ALL) ALL\n", false));
        assert!(!can_use_sudo("    (root) NOPASSWD: /usr/bin/apt\n", true));
        assert!(!can_use_sudo("    (www-data) NOPASSWD: ALL\n", true));
        assert!(!can_use_sudo(
            "User bob is not allowed to run sudo on x.\n",
            true
        ));
    }

    #[test]
    fn only_plain_keys_count() {
        assert!(is_plain_key(&format!("ssh-ed25519 {KEY} me")));
        assert!(!is_plain_key(&format!("# ssh-ed25519 {KEY} me")));
        assert!(!is_plain_key(&format!(
            "command=\"true\" ssh-ed25519 {KEY}"
        )));
        assert!(!is_plain_key(&format!("ssh-rsa {KEY}")));
        assert!(!is_plain_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
    }

    #[test]
    fn access_lists_are_respected() {
        let allowed = |extra: &str| {
            is_allowed(
                &format!("pubkeyauthentication yes\n{extra}"),
                "ana",
                "ana sudo\n",
            )
        };
        assert!(allowed(""));
        assert!(allowed("allowusers bob\nallowusers ana\n"));
        assert!(allowed(
            "allowgroups sudo\nauthenticationmethods any\nforcecommand none\n"
        ));
        assert!(!allowed("allowusers bob\n"));
        assert!(!allowed("allowgroups staff\n"));
        assert!(!allowed("denyusers an*\n"));
        assert!(!allowed("denygroups sudo\n"));
        assert!(!allowed("authenticationmethods publickey,password\n"));
        assert!(!allowed("forcecommand internal-sftp\n"));
        assert!(!is_allowed("pubkeyauthentication no\n", "ana", "ana"));
    }
}
