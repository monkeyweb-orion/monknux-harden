use super::*;
use crate::doctor;
use crate::status::{Confirmation, Outcome, Status};
use crate::test_folder::Folder;
use crate::test_schema::validate;
use serde_json::Value as Json;
use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

const ETC: &str = "etc/sysctl.d/99-monknux-zz-harden.conf";

// These tests wait for the lock: when another test starts a program, the new process holds a copy
// of it for an instant.

/// Token of the timer that is running, if any.
#[derive(Default)]
struct FakeTimer {
    token: RefCell<Option<String>>,
    broken: bool,
}

impl Watchdog for FakeTimer {
    fn start(&self, _seconds: u64, token: &str) -> Result<()> {
        if self.broken {
            bail!("no systemd");
        }
        *self.token.borrow_mut() = Some(token.to_string());
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        *self.token.borrow_mut() = None;
        Ok(())
    }
}

fn set_boot(folder: &Folder, id: &str, uptime: &str) {
    folder.write("proc/sys/kernel/random/boot_id", id, 0o644);
    folder.write("proc/uptime", uptime, 0o644);
}

fn set_session(folder: &Folder, id: &str) {
    folder.write("proc/self/sessionid", id, 0o644);
}

fn server() -> Folder {
    let folder = Folder::new();
    set_boot(&folder, "boot-1", "1000.50 900.00");
    folder.write("proc/sys/kernel/random/uuid", "token-1", 0o644);
    set_session(&folder, "7");
    for (path, value) in [
        ("kernel/kptr_restrict", "1"),
        ("kernel/sysrq", "438"),
        ("kernel/perf_event_paranoid", "3"),
        ("net/core/bpf_jit_harden", "0"),
        ("net/ipv4/conf/default/secure_redirects", "1"),
        ("net/ipv4/conf/all/secure_redirects", "1"),
        ("net/ipv4/conf/eth0/secure_redirects", "1"),
        ("net/ipv4/conf/wg0/secure_redirects", "0"),
        // Only `default` is open, as in Monknux OS 0.4
        ("net/ipv4/conf/default/accept_source_route", "1"),
        ("net/ipv4/conf/all/accept_source_route", "0"),
        ("net/ipv4/conf/eth0/accept_source_route", "0"),
        ("fs/protected_fifos", "1"),
        ("fs/protected_regular", "2"),
        ("fs/suid_dumpable", "0"),
    ] {
        folder.write(&format!("proc/sys/{path}"), value, 0o644);
    }
    folder.write(
        "etc/sysctl.d/99-monknux-base.conf",
        "vm.swappiness = 10\n",
        0o644,
    );
    folder
}

const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Adds OpenSSH and sudo, and an account that can take over from root.
fn server_with_ssh() -> Folder {
    let folder = server();
    folder.write("usr/sbin/sshd", "", 0o755);
    folder.write("usr/sbin/visudo", "", 0o755);
    folder.write(
        "etc/ssh/sshd_config.d/50-provider.conf",
        "PermitRootLogin yes\nMaxAuthTries 2\n",
        0o644,
    );
    folder.write("etc/sudoers.d/README", "# Local rules\n", 0o440);
    folder.write(
        "etc/sudoers",
        "Defaults use_pty\n@includedir /etc/sudoers.d\n",
        0o440,
    );
    folder.write(
        "etc/passwd",
        "root:x:0:0::/root:/bin/bash\nana:x:UID:1000::/home/ana:/bin/bash\n",
        0o644,
    );
    folder.write(
        "etc/shadow",
        "root:*:1::::::\nana:!:1:0:99999:7:::\n",
        0o640,
    );
    folder.write(
        "home/ana/.ssh/authorized_keys",
        &format!("ssh-ed25519 {KEY} ana\n"),
        0o600,
    );
    for dir in ["home/ana", "home/ana/.ssh"] {
        fs::set_permissions(folder.0.join(dir), PermissionsExt::from_mode(0o700)).unwrap();
    }
    // The files of the test belong to whoever runs it, and that is what is verified
    let uid = fs::metadata(&folder.0).unwrap().uid().max(1000);
    let passwd = folder.0.join("etc/passwd");
    let text = fs::read_to_string(&passwd).unwrap();
    fs::write(&passwd, text.replace("UID", &uid.to_string())).unwrap();
    folder
}

/// OpenSSH uses the first value of each setting, in the order of the file names.
fn sshd_config(root: &Path) -> String {
    let mut files: Vec<PathBuf> = fs::read_dir(root.join("etc/ssh/sshd_config.d"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    let mut config = String::new();
    for file in files {
        config += &fs::read_to_string(file).unwrap().to_lowercase();
    }
    config
        + "permitrootlogin yes\nmaxauthtries 6\nloglevel info\nallowagentforwarding yes\n\
           permituserenvironment no\npubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys\n"
}

fn host_of(folder: &Folder) -> Host {
    let root = folder.0.clone();
    folder.host().with_programs(Rc::new(move |program, args| {
        let log = root.join("calls");
        let calls = fs::read_to_string(&log).unwrap_or_default();
        fs::write(&log, format!("{calls}{program} {}\n", args.join(" "))).unwrap();
        match (program, args) {
            ("sshd", _) => Ok(sshd_config(&root)),
            ("sudo", _) => Ok("    (ALL) NOPASSWD: ALL\n".to_string()),
            ("id", _) => Ok("ana sudo\n".to_string()),
            ("systemctl", ["is-active", _]) => Ok("active".to_string()),
            ("systemctl", ["is-enabled", _]) => Ok(if root.join("timer").exists() {
                "enabled".to_string()
            } else {
                "disabled".to_string()
            }),
            ("systemctl", ["--quiet", "enable", ..]) => {
                fs::write(root.join("timer"), "").map_err(|e| e.to_string())?;
                Ok(String::new())
            }
            ("systemctl", ["--quiet", "disable", ..]) => {
                let _ = fs::remove_file(root.join("timer"));
                Ok(String::new())
            }
            ("auditctl", ["-s"]) => Ok(fs::read_to_string(root.join("audit-status")).unwrap()),
            ("auditctl", ["-l"]) => {
                Ok(fs::read_to_string(root.join("etc/audit/audit.rules")).unwrap())
            }
            ("augenrules", ["--check"]) => Ok(if audit_rules(&root).0 == audit_rules(&root).1 {
                "No change".to_string()
            } else {
                "Rules have changed and should be updated".to_string()
            }),
            ("augenrules", ["--load"]) => {
                let (wanted, current) = audit_rules(&root);
                if wanted != current {
                    fs::write(root.join("etc/audit/audit.rules.prev"), current).unwrap();
                    fs::write(root.join("etc/audit/audit.rules"), &wanted).unwrap();
                }
                if wanted.contains("broken") {
                    return Err("There was an error".to_string());
                }
                Ok(String::new())
            }
            _ => Ok(String::new()),
        }
    }))
}

/// What `augenrules` would write, and what is there.
fn audit_rules(root: &Path) -> (String, String) {
    let mut files: Vec<PathBuf> = fs::read_dir(root.join("etc/audit/rules.d"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    let texts = files.iter().map(|f| fs::read_to_string(f).unwrap());
    let current = fs::read_to_string(root.join("etc/audit/audit.rules")).unwrap();
    (texts.collect(), current)
}

const AUDITD: &str = "# mine\nmax_log_file = 8\nnum_logs = 5\nmax_log_file_action = ROTATE\n";

/// Adds auditd and AIDE.
fn server_with_audit() -> Folder {
    let folder = server();
    folder.write("audit-status", "enabled 1\nfailure 1\n", 0o644);
    folder.write("usr/sbin/auditctl", "", 0o755);
    folder.write("usr/bin/aide", "", 0o755);
    folder.write("etc/monknux/version", "0.5.1\n", 0o644);
    folder.write("etc/passwd", "", 0o644);
    folder.write("etc/audit/auditd.conf", AUDITD, 0o640);
    folder.write("etc/audit/rules.d/audit.rules", "-D\n", 0o640);
    folder.write("etc/audit/audit.rules", "-D\n", 0o640);
    folder
}

fn reloads(folder: &Folder) -> usize {
    let calls = fs::read_to_string(folder.0.join("calls")).unwrap_or_default();
    calls.matches("systemctl reload ssh.service").count()
}

fn value(folder: &Folder, path: &str) -> String {
    fs::read_to_string(folder.0.join("proc/sys").join(path)).unwrap()
}

/// Every file of `/etc` and `/proc`, with its content.
fn snapshot(folder: &Folder) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut folders = vec![folder.0.join("etc"), folder.0.join("proc")];
    while let Some(dir) = folders.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else {
                found.push((
                    path.display().to_string(),
                    fs::read_to_string(&path).unwrap(),
                ));
            }
        }
    }
    found.sort();
    found
}

/// Applies without confirming.
fn try_now(folder: &Folder, timer: &FakeTimer) -> Result<()> {
    let host = host_of(folder);
    apply(&host, &Store::wait(&host)?, &Plan::new(&host)?, timer, 60)
}

fn confirm_now(folder: &Folder, timer: &FakeTimer) -> Result<bool> {
    let host = host_of(folder);
    confirm(&host, &Store::wait(&host)?, timer)
}

fn rollback_now(folder: &Folder, timer: &FakeTimer, token: Option<&str>) -> bool {
    let host = host_of(folder);
    rollback(&host, &Store::wait(&host).unwrap(), timer, token).unwrap()
}

/// Applies, and confirms from another session.
fn apply_now(folder: &Folder) -> Result<()> {
    let timer = FakeTimer::default();
    set_session(folder, "7");
    try_now(folder, &timer)?;
    set_session(folder, "8");
    assert!(confirm_now(folder, &timer)?);
    set_session(folder, "7");
    assert!(timer.token.borrow().is_none());
    Ok(())
}

fn undo_now(folder: &Folder, force: bool) -> Result<bool> {
    let host = host_of(folder);
    undo(&host, &Store::wait(&host)?, &FakeTimer::default(), force)
}

fn is_as_applied(folder: &Folder) -> bool {
    Status::read(&host_of(folder)).unwrap().is_ok()
}

#[test]
fn rules_exist() {
    let catalog = crate::catalog::load().unwrap();
    let plan = Plan::new(&host_of(&server_with_ssh())).unwrap();
    assert_eq!(plan.items().count(), SETTINGS.len() + 8);
    for item in plan.items() {
        assert!(
            catalog.rules.iter().any(|r| r.id == item.rule),
            "{}",
            item.rule
        );
    }
}

#[test]
fn planning_changes_nothing() {
    let folder = server();
    let before = snapshot(&folder);
    let plan = Plan::new(&host_of(&folder)).unwrap();
    assert!(plan.has_changes());
    let text = plan.to_text(false).unwrap();
    assert!(text.contains("CHANGE   kernel.kptr_restrict: 1 -> 2\n"));
    assert!(text.contains("KEEP     kernel.perf_event_paranoid: 3\n"));
    assert!(text.contains("CREATE   /etc/sysctl.d/99-monknux-zz-harden.conf\n"));
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn apply_then_undo_leaves_everything_as_before() {
    let folder = server();
    let before = snapshot(&folder);
    apply_now(&folder).unwrap();
    assert_eq!(value(&folder, "kernel/sysrq"), "0");
    assert_eq!(value(&folder, "net/ipv4/conf/eth0/secure_redirects"), "0");
    let default_route = "net/ipv4/conf/default/accept_source_route";
    assert_eq!(value(&folder, default_route), "0");
    let file = fs::read_to_string(folder.0.join(ETC)).unwrap();
    assert!(file.contains("net.ipv4.conf.*.secure_redirects = 0\n"));
    // Stricter than the target: kept, and written that way
    assert_eq!(value(&folder, "kernel/perf_event_paranoid"), "3");
    assert!(file.contains("kernel.perf_event_paranoid = 3\n"));
    assert!(is_as_applied(&folder));

    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(snapshot(&folder), before);
    assert!(!undo_now(&folder, false).unwrap());
}

#[test]
fn a_second_apply_has_nothing_to_change() {
    let folder = server();
    apply_now(&folder).unwrap();
    assert!(!Plan::new(&host_of(&folder)).unwrap().has_changes());
}

#[test]
fn edited_files_are_only_undone_with_force() {
    let folder = server();
    let before = snapshot(&folder);
    apply_now(&folder).unwrap();
    folder.write(ETC, "kernel.sysrq = 1\n", 0o644);
    assert!(!is_as_applied(&folder));
    let error = undo_now(&folder, false).unwrap_err().to_string();
    assert!(error.contains("  + kernel.sysrq = 1\n"), "{error}");
    assert_eq!(value(&folder, "kernel/sysrq"), "0");
    assert!(undo_now(&folder, true).unwrap());
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn a_failed_apply_puts_everything_back() {
    let folder = server();
    let before = snapshot(&folder);
    let host = host_of(&folder);
    let mut plan = Plan::new(&host).unwrap();
    plan.kernel.push(Value {
        path: "kernel/gone".to_string(),
        before: 0,
        after: 1,
    });
    let store = Store::wait(&host).unwrap();
    let timer = FakeTimer::default();
    assert!(apply(&host, &store, &plan, &timer, 60).is_err());
    assert!(timer.token.borrow().is_none());
    assert!(Pending::load(&host).unwrap().is_none());
    assert!(store.last().unwrap().is_none());
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn an_interrupted_apply_can_be_undone() {
    let folder = server();
    let before = snapshot(&folder);
    apply_now(&folder).unwrap();
    // As if it had stopped after saving the previous state and before writing the file
    fs::remove_file(folder.0.join(ETC)).unwrap();
    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn undo_follows_interfaces_that_come_and_go() {
    let folder = server();
    apply_now(&folder).unwrap();
    fs::remove_dir_all(folder.0.join("proc/sys/net/ipv4/conf/eth0")).unwrap();
    folder.write("proc/sys/net/ipv4/conf/veth1/secure_redirects", "0", 0o644);
    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(value(&folder, "net/ipv4/conf/veth1/secure_redirects"), "1");
    assert_eq!(value(&folder, "net/ipv4/conf/wg0/secure_redirects"), "0");
}

#[test]
fn changes_are_undone_one_at_a_time() {
    let folder = server();
    apply_now(&folder).unwrap();
    folder.write("proc/sys/kernel/sysrq", "1", 0o644);
    assert!(!is_as_applied(&folder));
    apply_now(&folder).unwrap();
    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(value(&folder, "kernel/sysrq"), "1");
    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(value(&folder, "kernel/sysrq"), "438");
}

#[test]
fn apply_refuses_unsafe_states() {
    let folder = server();
    folder.write("var/lib/monknux/fw-confirm/pending.json", "{}", 0o600);
    assert!(
        apply_now(&folder)
            .unwrap_err()
            .to_string()
            .contains("firewall")
    );

    let folder = server();
    folder.write("proc/sys/kernel/sysrq", "?", 0o644);
    assert!(apply_now(&folder).is_err());
    assert!(!folder.0.join(ETC).exists());

    let folder = server();
    std::os::unix::fs::symlink("/dev/null", folder.0.join(ETC)).unwrap();
    assert!(apply_now(&folder).is_err());
}

#[test]
fn only_one_command_at_a_time() {
    let folder = server();
    let host = host_of(&folder);
    let _first = Store::open(&host).unwrap();
    assert!(Store::open(&host).is_err());
}

#[test]
fn a_restored_file_without_saved_state_is_reported() {
    let folder = server();
    assert!(is_as_applied(&folder));
    folder.write(ETC, "kernel.sysrq = 0\n", 0o644);
    assert!(!is_as_applied(&folder));
}

#[test]
fn without_confirmation_the_timer_puts_everything_back() {
    let folder = server();
    let before = snapshot(&folder);
    let timer = FakeTimer::default();
    try_now(&folder, &timer).unwrap();
    assert_eq!(timer.token.borrow().as_deref(), Some("token-1"));
    // Even if the file was edited meanwhile
    folder.write(ETC, "kernel.sysrq = 1\n", 0o644);
    // Neither an old timer nor the boot service undoes a change that is still waiting
    assert!(!rollback_now(&folder, &timer, Some("token-0")));
    assert!(!rollback_now(&folder, &timer, None));
    assert!(rollback_now(&folder, &timer, Some("token-1")));
    assert_eq!(snapshot(&folder), before);
    assert!(timer.token.borrow().is_none());
    assert!(!rollback_now(&folder, &timer, Some("token-1")));
}

#[test]
fn a_restart_without_confirmation_undoes_the_change() {
    let folder = server();
    let timer = FakeTimer::default();
    try_now(&folder, &timer).unwrap();
    set_boot(&folder, "boot-2", "3.00 1.00");
    set_session(&folder, "1");
    assert!(confirm_now(&folder, &timer).is_err());
    assert!(rollback_now(&folder, &timer, None));
    assert!(!folder.0.join(ETC).exists());
    assert!(is_as_applied(&folder));
}

#[test]
fn a_confirmed_change_is_not_undone() {
    let folder = server();
    apply_now(&folder).unwrap();
    let timer = FakeTimer::default();
    assert!(!rollback_now(&folder, &timer, Some("token-1")));
    set_boot(&folder, "boot-2", "3.00 1.00");
    assert!(!rollback_now(&folder, &timer, None));
    assert!(folder.0.join(ETC).exists());
    assert!(!confirm_now(&folder, &timer).unwrap());
}

#[test]
fn an_interrupted_rollback_does_not_undo_an_older_change() {
    let folder = server();
    apply_now(&folder).unwrap();
    folder.write("proc/sys/kernel/sysrq", "1", 0o644);
    let timer = FakeTimer::default();
    try_now(&folder, &timer).unwrap();
    // As if the rollback had stopped after removing the saved generation
    let host = host_of(&folder);
    Store::wait(&host).unwrap().remove(2).unwrap();
    assert!(rollback_now(&folder, &timer, Some("token-1")));
    assert_eq!(Store::wait(&host).unwrap().last().unwrap().unwrap().0, 1);
    assert!(Pending::load(&host).unwrap().is_none());
}

#[test]
fn only_a_new_session_confirms_and_only_in_time() {
    let folder = server();
    let timer = FakeTimer::default();
    try_now(&folder, &timer).unwrap();
    let error = confirm_now(&folder, &timer).unwrap_err().to_string();
    assert!(error.contains("new SSH connection"), "{error}");
    set_session(&folder, "8");
    set_boot(&folder, "boot-1", "1060.00 900.00");
    assert!(confirm_now(&folder, &timer).is_err());
    assert!(!is_as_applied(&folder));
    set_boot(&folder, "boot-1", "1059.00 900.00");
    assert!(confirm_now(&folder, &timer).unwrap());
    assert!(is_as_applied(&folder));
}

#[test]
fn a_pending_change_can_be_undone_but_not_replaced() {
    let folder = server();
    let before = snapshot(&folder);
    let timer = FakeTimer::default();
    try_now(&folder, &timer).unwrap();
    assert!(try_now(&folder, &timer).is_err());
    let host = host_of(&folder);
    assert!(undo(&host, &Store::wait(&host).unwrap(), &timer, false).unwrap());
    assert_eq!(snapshot(&folder), before);
    assert!(timer.token.borrow().is_none());
    assert!(Pending::load(&host).unwrap().is_none());
}

#[test]
fn nothing_is_applied_without_a_timer() {
    let folder = server();
    let before = snapshot(&folder);
    let timer = FakeTimer {
        broken: true,
        ..FakeTimer::default()
    };
    assert!(try_now(&folder, &timer).is_err());
    assert_eq!(snapshot(&folder), before);
    assert!(Pending::load(&host_of(&folder)).unwrap().is_none());
}

#[test]
fn ssh_and_sudo_are_applied_and_undone() {
    let folder = server_with_ssh();
    let before = snapshot(&folder);
    let plan = Plan::new(&host_of(&folder)).unwrap();
    assert!(plan.blocker().is_none(), "{:?}", plan.blocker());
    let text = plan.to_text(false).unwrap();
    assert!(
        text.contains("CHANGE   PermitRootLogin: yes -> no\n"),
        "{text}"
    );
    assert!(text.contains("Use ana and sudo instead."), "{text}");

    apply_now(&folder).unwrap();
    let ssh = fs::read_to_string(
        folder
            .0
            .join("etc/ssh/sshd_config.d/10-monknux-harden.conf"),
    )
    .unwrap();
    assert!(ssh.contains("PermitRootLogin no\n"));
    // Stricter than the target
    assert!(ssh.contains("MaxAuthTries 2\n"));
    let sudo = folder.0.join("etc/sudoers.d/10-monknux-harden");
    assert_eq!(fs::metadata(&sudo).unwrap().mode() & 0o777, 0o440);
    assert_eq!(reloads(&folder), 1);
    assert!(is_as_applied(&folder));
    assert!(!Plan::new(&host_of(&folder)).unwrap().has_changes());

    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(snapshot(&folder), before);
    assert_eq!(reloads(&folder), 2);
}

#[test]
fn root_login_stays_without_another_administrator() {
    let folder = server_with_ssh();
    fs::remove_file(folder.0.join("home/ana/.ssh/authorized_keys")).unwrap();
    let before = snapshot(&folder);
    let error = apply_now(&folder).unwrap_err().to_string();
    assert!(error.contains("ana: it has no SSH key"), "{error}");
    assert_eq!(snapshot(&folder), before);
    assert_eq!(reloads(&folder), 0);
    assert!(Pending::load(&host_of(&folder)).unwrap().is_none());

    // Nothing to lose if root already cannot log in
    folder.write(
        "etc/ssh/sshd_config.d/50-provider.conf",
        "PermitRootLogin no\n",
        0o644,
    );
    apply_now(&folder).unwrap();
}

#[test]
fn keys_that_others_can_change_do_not_count() {
    let folder = server_with_ssh();
    let ssh = folder.0.join("home/ana/.ssh");
    fs::set_permissions(ssh, PermissionsExt::from_mode(0o770)).unwrap();
    assert!(Plan::new(&host_of(&folder)).unwrap().blocker().is_some());
}

#[test]
fn settings_that_another_file_overrides_are_not_kept() {
    for (path, text) in [
        ("etc/ssh/sshd_config.d/05-first.conf", "MaxAuthTries 9\n"),
        ("etc/sudoers.d/90-last", "Defaults !use_pty\n"),
    ] {
        let folder = server_with_ssh();
        folder.write(path, text, 0o440);
        let before = snapshot(&folder);
        let error = format!("{:#}", apply_now(&folder).unwrap_err());
        assert!(error.contains("is still"), "{error}");
        assert_eq!(snapshot(&folder), before);
    }
}

/// Reads the status, after checking its JSON against the schema.
fn status_of(host: &Host) -> Status {
    let schema = include_str!("../../schemas/v1/monknux-harden-status.schema.json");
    let status = Status::read(host).unwrap();
    validate(
        &serde_json::from_str(schema).unwrap(),
        &serde_json::to_value(&status).unwrap(),
        "status",
    );
    status
}

/// ID and status of each check for `monknuxctl doctor`.
fn doctor_of(host: &Host) -> Vec<(String, String)> {
    let output = serde_json::to_value(doctor::checks(host, false)).unwrap();
    assert_eq!(output["schema_version"], 1);
    let text = |check: &Json, key: &str| check[key].as_str().unwrap().to_string();
    let checks = output["checks"].as_array().unwrap();
    checks
        .iter()
        .map(|c| (text(c, "id"), text(c, "status")))
        .collect()
}

fn doctor_says(host: &Host, settings: &str, confirmation: &str) {
    let expected = [("settings", settings), ("confirmation", confirmation)];
    assert_eq!(
        doctor_of(host),
        expected.map(|(id, status)| (id.to_string(), status.to_string()))
    );
}

#[test]
fn status_follows_a_change() {
    let folder = server_with_ssh();
    let host = host_of(&folder);
    assert_eq!(status_of(&host).result, Outcome::NotApplied);
    assert_eq!(status_of(&host).to_text(), "No level applied.\n");
    // Installing the package must not add anything to the doctor, nor create files
    assert!(doctor_of(&host).is_empty());
    assert!(!generation::is_busy(&host).unwrap());
    assert!(!folder.0.join("var").exists());

    let timer = FakeTimer::default();
    try_now(&folder, &timer).unwrap();
    let host = host_of(&folder);
    let status = status_of(&host);
    assert_eq!(status.result, Outcome::InPlace);
    let left = Confirmation::Waiting {
        seconds_left: Some(60),
    };
    assert_eq!(status.confirmation, left);
    assert!(status.is_ok());
    doctor_says(&host, "ok", "warn");

    set_boot(&folder, "boot-1", "1060.00 900.00");
    let status = status_of(&host);
    assert_eq!(status.confirmation, Confirmation::Expired);
    assert!(!status.is_ok());
    doctor_says(&host, "ok", "fail");

    set_boot(&folder, "boot-1", "1059.00 900.00");
    set_session(&folder, "8");
    assert!(confirm_now(&folder, &timer).unwrap());
    doctor_says(&host, "ok", "ok");

    folder.write("proc/sys/kernel/sysrq", "1", 0o644);
    folder.write(ETC, "kernel.sysrq = 1\n", 0o644);
    let status = status_of(&host);
    assert_eq!(status.result, Outcome::Different);
    let text = status.to_text();
    assert!(
        text.contains("Different from what was applied (2)\n"),
        "{text}"
    );
    assert!(text.contains("  kernel.sysrq is 1, expected 0\n"), "{text}");
    assert!(text.contains("\n  + kernel.sysrq = 1\n"), "{text}");
    doctor_says(&host, "fail", "ok");
}

#[test]
fn status_without_root_says_what_it_could_not_check() {
    let folder = server_with_ssh();
    let user = || {
        Host::new(&folder.0, false)
            .with_programs(Rc::new(|_, _| Err("no hostkeys available".to_string())))
    };
    assert_eq!(status_of(&user()).result, Outcome::NotApplied);
    apply_now(&folder).unwrap();
    let status = status_of(&user());
    assert_eq!(status.result, Outcome::PartlyChecked);
    assert!(status.is_ok());
    assert_eq!(status.saved_changes, None);
    assert_eq!(status.not_checked.len(), 5);
    let text = status.to_text();
    assert!(text.contains("because they need root (5): PermitRootLogin, "));
    assert!(!text.contains("Everything is as it was applied"));
    doctor_says(&user(), "warn", "ok");

    let unit = "etc/systemd/system/sysinit.target.wants/monknux-harden-rollback.service";
    folder.write(unit, "", 0o644);
    let waiting = Confirmation::Waiting { seconds_left: None };
    assert_eq!(status_of(&user()).confirmation, waiting);
    doctor_says(&user(), "warn", "warn");

    folder.write("proc/sys/kernel/sysrq", "1", 0o644);
    assert_eq!(status_of(&user()).result, Outcome::Different);
}

#[test]
fn doctor_reports_what_it_cannot_read() {
    let folder = server();
    apply_now(&folder).unwrap();
    folder.write("var/lib/monknux/harden/generations/1.json", "{", 0o600);
    let only = |status: &str| vec![("settings".to_string(), status.to_string())];
    assert_eq!(doctor_of(&host_of(&folder)), only("warn"));
}

#[test]
fn status_notices_another_command() {
    let folder = server();
    let host = host_of(&folder);
    let _running = Store::wait(&host).unwrap();
    assert!(generation::is_busy(&host).unwrap());
    let output = serde_json::to_value(doctor::checks(&host, true)).unwrap();
    assert_eq!(output["checks"][0]["status"], "warn");
}

#[test]
fn auditing_and_file_checks_are_applied_and_undone() {
    let folder = server_with_audit();
    let before = snapshot(&folder);
    let text = Plan::new(&host_of(&folder))
        .unwrap()
        .to_text(false)
        .unwrap();
    assert!(
        text.contains("CHANGE   Audit logs: up to 40 MB -> up to 256 MB\n"),
        "{text}"
    );
    assert!(
        text.contains("CHANGE   Daily file check: off -> on\n"),
        "{text}"
    );
    assert_eq!(snapshot(&folder), before);

    apply_now(&folder).unwrap();
    let read = |path: &str| fs::read_to_string(folder.0.join(path)).unwrap();
    assert_eq!(read("etc/audit/auditd.conf"), AUDITD.replace("= 5", "= 32"));
    assert!(read("etc/audit/audit.rules").contains("-F path=/etc/passwd "));
    let calls = read("calls");
    assert!(calls.contains("auditctl --signal reload\n"));
    assert!(calls.contains("systemctl --no-block start monknux-harden-files.service\n"));
    assert!(is_as_applied(&folder));
    assert!(!Plan::new(&host_of(&folder)).unwrap().has_changes());
    // The other settings of auditd are not ours
    folder.write(
        "etc/audit/auditd.conf",
        &read("etc/audit/auditd.conf").replace("mine", "x"),
        0o640,
    );
    assert!(is_as_applied(&folder));
    let error = undo_now(&folder, false).unwrap_err().to_string();
    assert!(error.contains("auditd.conf was changed"), "{error}");

    folder.write("var/lib/monknux/harden/files/aide.db", "", 0o600);
    assert!(undo_now(&folder, true).unwrap());
    assert_eq!(snapshot(&folder), before);
    assert!(!folder.0.join("timer").exists());
    assert!(!folder.0.join("var/lib/monknux/harden/files").exists());
}

#[test]
fn undoing_a_later_change_keeps_the_file_check() {
    let folder = server_with_audit();
    apply_now(&folder).unwrap();
    folder.write("var/lib/monknux/harden/files/aide.db", "", 0o600);
    folder.write("proc/sys/kernel/sysrq", "1", 0o644);
    apply_now(&folder).unwrap();
    assert!(undo_now(&folder, false).unwrap());
    assert!(folder.0.join("timer").exists());
    assert!(
        folder
            .0
            .join("var/lib/monknux/harden/files/aide.db")
            .exists()
    );
    assert!(
        fs::read_to_string(folder.0.join("etc/audit/audit.rules"))
            .unwrap()
            .contains("monknux-")
    );
}

#[test]
fn packages_installed_after_the_last_apply_are_not_a_difference() {
    let folder = server();
    apply_now(&folder).unwrap();
    let later = server_with_audit();
    for path in [
        "audit-status",
        "usr",
        "etc/audit",
        "etc/monknux",
        "etc/passwd",
    ] {
        fs::rename(later.0.join(path), folder.0.join(path)).unwrap();
    }
    assert!(is_as_applied(&folder));
    assert!(Plan::new(&host_of(&folder)).unwrap().has_changes());
    // Once applied, it has to stay
    apply_now(&folder).unwrap();
    fs::remove_file(folder.0.join("usr/bin/aide")).unwrap();
    assert!(!is_as_applied(&folder));
}

#[test]
fn audit_rules_that_cannot_be_put_back_are_left_alone() {
    for (path, text, why) in [
        ("audit-status", "enabled 2\n", "locked"),
        (
            "etc/audit/audit.rules",
            "-D\n-w /etc/mine -p wa\n",
            "move your rules",
        ),
    ] {
        let folder = server_with_audit();
        folder.write(path, text, 0o640);
        let rules = fs::read_to_string(folder.0.join("etc/audit/audit.rules")).unwrap();
        let plan = Plan::new(&host_of(&folder))
            .unwrap()
            .to_text(false)
            .unwrap();
        assert!(plan.contains(why), "{plan}");
        apply_now(&folder).unwrap();
        assert!(is_as_applied(&folder));
        let after = fs::read_to_string(folder.0.join("etc/audit/audit.rules")).unwrap();
        assert_eq!(after, rules);
    }
}

#[test]
fn broken_audit_rules_of_others_do_not_stop_the_way_back() {
    let folder = server_with_audit();
    folder.write("etc/audit/rules.d/audit.rules", "-D\n-w broken\n", 0o640);
    folder.write("etc/audit/audit.rules", "-D\n-w broken\n", 0o640);
    let before = snapshot(&folder);
    let error = format!("{:#}", apply_now(&folder).unwrap_err());
    assert!(error.contains("nothing was changed"), "{error}");
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn doctor_shows_the_file_check() {
    let folder = server_with_audit();
    let files_of = |host: &Host| {
        doctor_of(host)
            .into_iter()
            .find(|(id, _)| id == "files")
            .map(|(_, s)| s)
    };
    assert_eq!(files_of(&host_of(&folder)), None);
    apply_now(&folder).unwrap();
    let host = host_of(&folder);
    assert_eq!(files_of(&host).as_deref(), Some("warn"));
    let now = files::now();
    for (time, error, changes, expected) in [
        (now, "null", "", "ok"),
        (now - 4 * 86400, "null", "", "warn"),
        (now, "null", r#"{"path": "/etc/x", "what": "new"}"#, "warn"),
        (now, r#""x""#, "", "fail"),
    ] {
        let text = format!(
            r#"{{"time": {time}, "error": {error}, "explained": 0, "changes": [{changes}]}}"#
        );
        folder.write("var/lib/monknux/harden/files/last.json", &text, 0o600);
        assert_eq!(files_of(&host).as_deref(), Some(expected), "{text}");
    }
}

#[test]
fn undo_works_after_auditd_is_purged() {
    let folder = server_with_audit();
    apply_now(&folder).unwrap();
    // dpkg keeps the folders that still have files of others
    for path in [
        "usr/sbin/auditctl",
        "etc/audit/auditd.conf",
        "etc/audit/audit.rules",
        "etc/audit/rules.d/audit.rules",
    ] {
        fs::remove_file(folder.0.join(path)).unwrap();
    }
    assert!(!is_as_applied(&folder));
    assert!(undo_now(&folder, false).unwrap());
    assert!(!folder.0.join("etc/audit/auditd.conf").exists());
    assert!(!folder.0.join(&audit::FILE[1..]).exists());
    assert!(is_as_applied(&folder));
}
