use super::*;
use crate::test_folder::Folder;
use std::cell::RefCell;
use std::fs;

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
    let host = folder.host();
    apply(&host, &Store::wait(&host)?, &Plan::new(&host)?, timer, 60)
}

fn confirm_now(folder: &Folder, timer: &FakeTimer) -> Result<bool> {
    let host = folder.host();
    confirm(&host, &Store::wait(&host)?, timer)
}

fn rollback_now(folder: &Folder, timer: &FakeTimer, token: Option<&str>) -> bool {
    let host = folder.host();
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
    let host = folder.host();
    undo(&host, &Store::wait(&host)?, &FakeTimer::default(), force)
}

fn is_as_applied(folder: &Folder) -> bool {
    let host = folder.host();
    status(&host, &Store::wait(&host).unwrap()).unwrap().1
}

#[test]
fn rules_exist_and_belong_to_the_reinforced_level() {
    let catalog = crate::catalog::load().unwrap();
    for setting in SETTINGS {
        let rule = catalog.rules.iter().find(|r| r.id == setting.rule).unwrap();
        assert_eq!(rule.decision, crate::catalog::Decision::Reinforced);
    }
}

#[test]
fn planning_changes_nothing() {
    let folder = server();
    let before = snapshot(&folder);
    let plan = Plan::new(&folder.host()).unwrap();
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
    assert!(!Plan::new(&folder.host()).unwrap().has_changes());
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
    let host = folder.host();
    let mut plan = Plan::new(&host).unwrap();
    plan.settings.push(State::Known(vec![Value {
        path: "kernel/gone".to_string(),
        before: 0,
        after: 1,
    }]));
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
    let host = folder.host();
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
    let host = folder.host();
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
    let host = folder.host();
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
    assert!(Pending::load(&folder.host()).unwrap().is_none());
}
