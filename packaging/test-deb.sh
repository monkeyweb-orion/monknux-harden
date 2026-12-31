#!/usr/bin/env bash
# Install, run, and remove the package: packaging/test-deb.sh FILE.deb
# Changes the system it runs on: use a disposable Debian 13 container, as root.
set -euo pipefail

DEB="${1:?usage: packaging/test-deb.sh FILE.deb}"
HARDEN=/usr/libexec/monknux/monknux-harden
fail() { echo "ERROR: $*" >&2; exit 1; }

# monknux-base only exists in the Monknux OS repository
dpkg --force-depends -i "$DEB"
test "$("$HARDEN" --version)" = "monknux-harden $(dpkg-deb -f "$DEB" Version)" || fail "unexpected version"

report() { "$HARDEN" report "$@" || [ $? = 3 ] || fail "the report failed"; }
report --all > /tmp/report.txt
grep -q '^Rules by result (275)$' /tmp/report.txt || fail "the report is incomplete"
report --json > /tmp/report.json
grep -q '"schema_version": 1' /tmp/report.json || fail "the JSON report is invalid"

# The status of one check in the JSON report
status() { report --json | grep -A2 "\"id\": \"$1\"" | sed -n 's/.*"status": "\(.*\)".*/\1/p'; }
expect() { test "$(status "$1")" = "$2" || fail "$1 is $(status "$1"), expected $2: $3"; }

expect MNX-PKG-004 pass "default repositories"
echo 'deb [trusted=yes] http://example.invalid ./' > /etc/apt/sources.list.d/test.list
expect MNX-PKG-004 fail "repository with trusted=yes"
rm /etc/apt/sources.list.d/test.list

expect MNX-FIL-006 pass "default programs"
cp /bin/true /opt/unknown
chmod 4755 /opt/unknown
expect MNX-FIL-006 fail "setuid program from outside the packages"
rm /opt/unknown

expect MNX-FIL-003 pass "default folders"
mkdir -m 777 /srv/open
expect MNX-FIL-003 fail "shared folder without the sticky bit"
rmdir /srv/open

DOCTOR=/usr/libexec/monknux/doctor.d/harden
env -i "$DOCTOR" > /tmp/doctor.json || fail "the doctor checks failed"
grep -q '"checks": \[\]' /tmp/doctor.json || fail "the doctor has checks before any level is applied"
test ! -e /var/lib/monknux/harden || fail "the doctor checks created files"

mkdir -p /var/lib/monknux/harden
touch /var/lib/monknux/harden/pending.json
if dpkg -r monknux-harden 2>/dev/null; then fail "removed with a change waiting for confirmation"; fi
rm /var/lib/monknux/harden/pending.json
dpkg -r monknux-harden
test ! -e "$HARDEN" && test ! -e "$DOCTOR" || fail "the program was not removed"
echo "OK: $(basename "$DEB")"
