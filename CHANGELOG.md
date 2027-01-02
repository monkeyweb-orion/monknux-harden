# Changelog

## [0.3.0] - 2027-01-01

- The reinforced level includes auditing if `auditd` is installed: rules based on the STIG, and up to 256 MB of logs.
- It also includes a daily file check if `aide` is installed. Files that are as their Debian package installs them need no review, so updates do not cause warnings.
- `files` shows the changed files, `files check` checks them now, and `files accept` accepts them.
- `monknuxctl doctor` shows the result of the file check as `harden.files`.
- The report has 18 new checks. A server without `auditd` and AIDE now gets more failed rules than with 0.2.0.
- Nothing changes in a server that already uses the level until `apply` runs again.

## [0.2.0] - 2026-12-31

- `plan`, `apply`, `status`, and `undo` for the kernel, SSH, and `sudo` settings of the reinforced level. The previous state is saved before each change.
- `confirm` keeps a change. Without it, the change is undone after 120 seconds, or when the server restarts.
- Root login with SSH is only turned off if another account has an SSH key and full access to `sudo`.
- `status` also works without `sudo`, and says which settings it could not check. `status --json` prints it as JSON.
- `monknuxctl doctor` warns about changes that are not confirmed and settings that are no longer in place. It needs Monknux OS 0.5.0.
- The report checks 7 rules of the reinforced level, with 20 new checks. A server that does not use this level now gets more failed rules than with 0.1.0, and exit status 3. Rules that are only partly checked never count as passed.
- The text report starts with a summary, groups the checks by subject, and uses colors in the terminal. The format of the JSON report did not change.
- Without `sudo`, the checks that need root take a single line. `--all` still lists them.

## [0.1.0] - 2026-12-30

First version. It only reports, and never changes the server.

- `report` lists the 275 rules of ANSSI BP-028 v2.0 and the Ubuntu 24.04 STIG (V1R7), with the result of each one.
- Checks for the 51 rules of the Basic level, plus information for the administrator to review.
- `--json`, with a published schema, `--source` for a single guide, and `--all` for every detail.
