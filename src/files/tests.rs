use super::*;
use crate::test_folder::Folder;
use std::os::unix::fs::symlink;
use std::process::Command;
use std::rc::Rc;

/// The real `md5sum`, and an AIDE that prints `report.json`.
fn host_of(folder: &Folder) -> Host {
    let root = folder.0.clone();
    folder
        .host()
        .with_programs(Rc::new(move |program, args| match program {
            "md5sum" => {
                let out = Command::new(program).args(args).output().unwrap();
                assert!(out.status.success());
                Ok(String::from_utf8(out.stdout).unwrap())
            }
            "aide" => {
                fs::write(root.join(&DATABASE[1..]).with_extension("db.new"), args[2]).unwrap();
                fs::read_to_string(root.join("report.json")).map_err(|e| e.to_string())
            }
            _ => Ok(String::new()),
        }))
}

fn sum(text: &str) -> String {
    let folder = Folder::new();
    folder.write("x", text, 0o644);
    let out = Command::new("md5sum").arg(folder.0.join("x")).output();
    String::from_utf8(out.unwrap().stdout).unwrap()[..32].to_string()
}

fn server() -> Folder {
    let folder = Folder::new();
    folder.write(&FILE[1..], LINES, 0o644);
    fs::create_dir_all(folder.0.join("var/lib/monknux/harden")).unwrap();
    folder.write("usr/bin/tool", "new tool", 0o755);
    folder.write("usr/bin/evil", "evil", 0o755);
    folder.write("usr/bin/root", "root", 0o4755);
    folder.write("usr/lib/libx.so.1.2", "library", 0o644);
    folder.write("etc/tool.conf", "default", 0o644);
    folder.write("etc/edited.conf", "edited", 0o644);
    symlink("libx.so.1.2", folder.0.join("usr/lib/libx.so.1")).unwrap();
    symlink("../bin/evil", folder.0.join("usr/lib/libx.so")).unwrap();
    fs::create_dir_all(folder.0.join("etc/alternatives")).unwrap();
    for (link, target) in [("a", "tool"), ("b", "evil")] {
        let target = format!("../../usr/bin/{target}");
        symlink(target, folder.0.join("etc/alternatives").join(link)).unwrap();
    }
    folder.write(
        "var/lib/dpkg/info/tool.list",
        "/.\n/usr/bin/tool\n/usr/bin/evil\n/usr/bin/root\n/usr/bin/gone\n/lib/libx.so.1.2\n\
         /usr/lib/libx.so.1\n/usr/lib/libx.so\n/usr/lib\n/etc/tool.conf\n",
        0o644,
    );
    folder.write(
        "var/lib/dpkg/info/tool.md5sums",
        &format!(
            "{}  usr/bin/tool\n{}  usr/bin/evil\n{}  usr/bin/root\n{}  lib/libx.so.1.2\n",
            sum("new tool"),
            sum("good"),
            sum("root"),
            sum("library")
        ),
        0o644,
    );
    folder.write(
        "var/lib/dpkg/status",
        &format!(
            "Package: tool\nConffiles:\n /etc/tool.conf {}\n /etc/edited.conf {}\n",
            sum("default"),
            sum("default")
        ),
        0o644,
    );
    folder
}

fn report(folder: &Folder, text: &str) {
    folder.write("report.json", text, 0o644);
}

/// Waits for the lock: when another test starts a program, the new process holds a copy of it for
/// an instant.
fn check(host: &Host) -> Result<Last> {
    loop {
        match super::check(host) {
            Err(e) if e.to_string().contains("another file check") => std::thread::yield_now(),
            other => return other,
        }
    }
}

fn accept(host: &Host, seen: &Last) -> Result<()> {
    loop {
        match super::accept(host, seen) {
            Err(e) if e.to_string().contains("another file check") => std::thread::yield_now(),
            other => return other,
        }
    }
}

fn names(last: &Last) -> Vec<&str> {
    last.changes.iter().map(|c| c.path.as_str()).collect()
}

fn database(folder: &Folder) -> String {
    fs::read_to_string(folder.0.join(&DATABASE[1..])).unwrap()
}

#[test]
fn only_what_no_package_explains_is_shown() {
    let folder = server();
    let found: Found = serde_json::from_str(
        r#"{
        "outline": "AIDE found differences", "number_of_entries": {"total": 9},
        "added": {"/usr/lib": "d++", "/usr/bin/root": "f++", "/etc/cron.d/x": "f++",
                  "/etc/alternatives/a": "l++", "/etc/alternatives/b": "l++"},
        "removed": {"/usr/bin/gone": "f--", "/usr/bin/old": "f--", "/etc/old": "f--", "/usr/local/bin/x": "f--"},
        "changed": {"/usr/bin/tool": "f", "/usr/bin/evil": "f", "/usr/lib/libx.so.1.2": "f",
                    "/usr/lib/libx.so.1": "l", "/usr/lib/libx.so": "l",
                    "/etc/tool.conf": "f", "/etc/edited.conf": "f"},
        "details": {
            "/usr/bin/tool": {"size": {"old": 1, "new": 2}, "sha256": {}},
            "/usr/bin/evil": {"sha256": {}},
            "/usr/lib/libx.so.1.2": {"sha256": {}},
            "/usr/lib/libx.so.1": {"linkname": {}},
            "/usr/lib/libx.so": {"linkname": {}},
            "/etc/tool.conf": {"perm": {}, "sha256": {}},
            "/etc/edited.conf": {"sha256": {}}
        }}"#,
    )
    .unwrap();
    let (explained, changes) = explain(&host_of(&folder), &found).unwrap();
    let shown: Vec<String> = changes
        .iter()
        .map(|c| format!("{} {}", c.path, c.what))
        .collect();
    assert_eq!(
        shown,
        [
            "/etc/alternatives/b new",
            "/etc/cron.d/x new",
            "/etc/edited.conf changed (sha256)",
            // The content is the one of the package, but the permissions changed
            "/etc/tool.conf changed (perm, sha256)",
            "/etc/old removed",
            "/usr/bin/evil changed (sha256)",
            // Still in a package
            "/usr/bin/gone removed",
            // As in its package, but it runs as root
            "/usr/bin/root new",
            "/usr/lib/libx.so changed (linkname)",
            "/usr/local/bin/x removed",
        ]
        .map(str::to_string)
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
    );
    assert_eq!(explained, 6);
}

#[test]
fn changes_are_shown_until_they_are_accepted() {
    let folder = server();
    let host = host_of(&folder);
    assert!(last(&host).unwrap().is_none());
    report(&folder, r#"{"number_of_entries": {"total": 9}}"#);
    let first = check(&host).unwrap();
    assert!(first.is_ok() && first.to_text(first.time).contains("recorded as they are"));
    assert_eq!(database(&folder), "--init");

    // An update is accepted without asking
    let update =
        r#"{"changed": {"/usr/bin/tool": "f"}, "details": {"/usr/bin/tool": {"sha256": {}}}}"#;
    report(&folder, update);
    let found = check(&host).unwrap();
    assert_eq!((found.explained, found.is_ok()), (1, true));
    assert_eq!(database(&folder), "--update");

    folder.write(&DATABASE[1..], "known", 0o600);
    report(&folder, r#"{"added": {"/usr/bin/evil": "f"}}"#);
    for _ in 0..2 {
        assert_eq!(names(&check(&host).unwrap()), ["/usr/bin/evil"]);
        assert_eq!(database(&folder), "known");
    }
    let seen = last(&host).unwrap().unwrap();
    assert!(seen.to_text(seen.time).contains("  /usr/bin/evil: new\n"));

    // Something else came up after the list was shown
    report(
        &folder,
        r#"{"added": {"/usr/bin/evil": "f", "/etc/x": "f"}}"#,
    );
    check(&host).unwrap();
    assert!(accept(&host, &seen).is_err());
    assert_eq!(database(&folder), "known");

    accept(&host, &last(&host).unwrap().unwrap()).unwrap();
    assert_eq!(database(&folder), "--update");
    assert!(last(&host).unwrap().unwrap().is_ok());
}

#[test]
fn errors_are_kept_and_shown() {
    let folder = server();
    let host = host_of(&folder);
    assert!(check(&host).is_err());
    let found = last(&host).unwrap().unwrap();
    assert!(!found.is_ok() && found.to_text(found.time).contains("It failed: "));
    assert!(!folder.0.join(&DATABASE[1..]).exists());
    // Nothing is claimed if the answer is not the expected one
    report(&folder, "AIDE found NO differences");
    assert!(check(&host).is_err());
}

#[test]
fn nothing_is_checked_before_the_level_is_confirmed() {
    let folder = server();
    folder.write("var/lib/monknux/harden/pending.json", "{}", 0o600);
    assert!(check(&host_of(&folder)).is_err());
    fs::remove_file(folder.0.join("var/lib/monknux/harden/pending.json")).unwrap();
    fs::remove_file(folder.0.join(&FILE[1..])).unwrap();
    assert!(check(&host_of(&folder)).is_err());
    assert!(!folder.0.join(&DIR[1..]).exists());
}

#[test]
fn times_are_rounded_down() {
    assert_eq!(ago(59), "less than a minute ago");
    assert_eq!(ago(60), "1 minute ago");
    assert_eq!(ago(7300), "2 hours ago");
    assert_eq!(ago(3 * DAY), "3 days ago");
}
