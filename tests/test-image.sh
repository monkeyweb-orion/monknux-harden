#!/usr/bin/env bash
# Install the package in a Monknux OS image, check its report, and apply and undo a level: tests/test-image.sh IMAGE.qcow2 PACKAGE.deb [OUT_DIR]
# The image is not changed: the virtual machine (amd64, KVM) runs on a temporary copy-on-write disk.
# Several images can be tested at the same time.
set -euo pipefail

IMAGE="$(realpath "${1:?usage: tests/test-image.sh IMAGE.qcow2 PACKAGE.deb [OUT_DIR]}")"
DEB="$(realpath "${2:?usage: tests/test-image.sh IMAGE.qcow2 PACKAGE.deb [OUT_DIR]}")"
NAME="$(basename "$IMAGE" .qcow2)"
OUT="${3:-}"
TMP="$(mktemp -d)"
QEMU_PID=""

cleanup() {
    if [ -n "$QEMU_PID" ]; then
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT
fail() { echo "ERROR: ${NAME}: $*" >&2; exit 1; }

ssh-keygen -q -t ed25519 -N "" -C harden-test -f "$TMP/key"
mkdir "$TMP/seed"
printf 'instance-id: harden-test\nlocal-hostname: harden-test\n' > "$TMP/seed/meta-data"
cat > "$TMP/seed/user-data" <<EOF
#cloud-config
users:
  - name: monknux
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: [adm, sudo]
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat "$TMP/key.pub")"]
EOF
xorriso -as mkisofs -quiet -output "$TMP/seed.iso" -volid cidata -joliet -rock "$TMP/seed" 2>/dev/null
qemu-img create -q -f qcow2 -F qcow2 -b "$IMAGE" "$TMP/disk.qcow2"
cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd "$TMP/vars.fd"
PORT="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"

qemu-system-x86_64 -enable-kvm -cpu host -machine q35,smm=on -m 1024 -smp 2 -display none -monitor none \
    -global driver=cfi.pflash01,property=secure,value=on \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.ms.fd \
    -drive "if=pflash,format=raw,file=$TMP/vars.fd" \
    -drive "file=$TMP/disk.qcow2,if=virtio,format=qcow2" \
    -drive "file=$TMP/seed.iso,media=cdrom,readonly=on" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${PORT}-:22" -device virtio-net-pci,netdev=net0 \
    -serial "file:$TMP/serial.log" &
QEMU_PID=$!

OPTIONS=(-i "$TMP/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o ConnectTimeout=3 -o BatchMode=yes)
guest() { ssh "${OPTIONS[@]}" -p "$PORT" monknux@127.0.0.1 "$@"; }

# Waits for SSH, and for a boot other than $1 if given
wait_ssh() {
    local boot
    for _ in $(seq 60); do
        kill -0 "$QEMU_PID" 2>/dev/null || fail "the virtual machine stopped"
        boot="$(guest cat /proc/sys/kernel/random/boot_id 2>/dev/null)" || boot=""
        if [ -n "$boot" ] && [ "$boot" != "${1:-}" ]; then return; fi
        sleep 1
    done
    tail -n 20 "$TMP/serial.log" >&2
    fail "no SSH access after the wait"
}
wait_ssh
guest 'sudo cloud-init status --wait >/dev/null' || true

scp -q "${OPTIONS[@]}" -P "$PORT" "$DEB" monknux@127.0.0.1:/tmp/package.deb
guest 'bash -s' > "$TMP/guest.log" 2>&1 <<'EOF' || { cat "$TMP/guest.log" >&2; fail "the test in the guest failed"; }
set -euo pipefail
sudo dpkg -i /tmp/package.deb
# Without package lists, the repository checks have nothing to look at
sudo timeout 40 apt-get update -qq || echo "NOTICE: apt-get update failed"
HARDEN=/usr/libexec/monknux/monknux-harden
state() {
    sudo find /etc /usr /boot /var/lib /var/cache /opt /srv /root -xdev -type f \
        ! -path '/var/lib/systemd/*' ! -path '/var/lib/docker/*' ! -path '/var/lib/containerd/*' \
        -printf '%p %m %U %G %s %T@\n' | sort | sha256sum
}
before="$(state)"
code=0; sudo "$HARDEN" report --json > /tmp/root.json || code=$?
[ "$code" = 0 ] || [ "$code" = 3 ] || { echo "unexpected exit status $code"; exit 1; }
sudo "$HARDEN" report --all > /tmp/root.txt || [ $? = 3 ]
"$HARDEN" report --json > /tmp/user.json || [ $? = 3 ]
[ "$before" = "$(state)" ] || { echo "the report changed files on the server"; exit 1; }
sudo systemd-run --quiet --wait --pipe -p MemoryAccounting=yes --unit=harden-cost "$HARDEN" report >/dev/null || [ $? = 3 ]
sudo journalctl -u harden-cost -o cat --no-pager | grep -i consumed || true
EOF
cat "$TMP/guest.log"

guest cat /tmp/root.json > "$TMP/root.json"
guest cat /tmp/user.json > "$TMP/user.json"
guest cat /tmp/root.txt > "$TMP/root.txt"
if [ -n "$OUT" ]; then
    mkdir -p "$OUT"
    for file in root.json user.json root.txt; do cp "$TMP/$file" "$OUT/$NAME-$file"; done
fi
python3 - "$TMP/root.json" "$TMP/user.json" "$NAME" <<'EOF'
import json, sys
root, user = (json.load(open(p)) for p in sys.argv[1:3])
assert root["running_as_root"] and not user["running_as_root"]
assert len(root["rules"]) == len(user["rules"]) == 275
# As root, on a real image, every check must reach a result
stuck = [(c["id"], c["found"]) for c in root["checks"] if c["status"] == "not-checked"]
assert not stuck, stuck
print("OK:", sys.argv[3], root["summary"])
EOF

# Runs a script in the guest, after the functions it needs
guest_test() {
    { cat "$TMP/functions.sh"; cat; } | guest 'bash -s' > "$TMP/guest.log" 2>&1 \
        || { cat "$TMP/guest.log" >&2; fail "$1"; }
}
cat > "$TMP/functions.sh" <<'EOF'
set -euo pipefail
HARDEN=/usr/libexec/monknux/monknux-harden
etc() { sudo find /etc -type f -printf '%p %m %U %G ' -exec sha256sum {} \; | sort; }
kernel() { { sudo sysctl -a 2>/dev/null; sudo sshd -T; } | grep -E '^(permitrootlogin|maxauthtries|loglevel|allowagent|kernel\.(kptr|sysrq|perf_event_paranoid)|net\.core\.bpf_jit|net\.ipv4\.conf\..*\.(secure_redirects|accept_redirects|send_redirects|accept_source_route)|fs\.(protected|suid))' | sort; }
same() { diff "$1" "$2" || { echo "$3"; exit 1; }; }
EOF

cat >> "$TMP/functions.sh" <<'EOF'
DOCTOR=/usr/libexec/monknux/doctor.d/harden
# "ID status" of each check, in one line. The program must work without any environment
doctor() { "$@" env -i "$DOCTOR" | python3 -c 'import json, sys; print(*(c["id"] + " " + c["status"] for c in json.load(sys.stdin)["checks"]))'; }
expect() { [ "$1" = "$2" ] || { echo "expected \"$2\", found \"$1\""; exit 1; }; }
EOF

restart() {
    local boot
    boot="$(guest cat /proc/sys/kernel/random/boot_id)"
    guest 'sudo systemctl reboot' || true
    wait_ssh "$boot"
}
cat >> "$TMP/functions.sh" <<'EOF'
is_original() {
    etc > /tmp/etc.now; same ~/etc.before /tmp/etc.now "$1 left changes in /etc"
    kernel > /tmp/kernel.now; same ~/kernel.before /tmp/kernel.now "$1 left kernel settings changed"
    if sudo test -e /var/lib/monknux/harden/pending.json; then echo "$1 left a pending change"; exit 1; fi
    if systemctl is-active -q monknux-harden-confirm.timer; then echo "$1 left the timer"; exit 1; fi
    if systemctl is-enabled -q monknux-harden-rollback.service; then echo "$1 left the boot service"; exit 1; fi
    if systemctl is-enabled -q monknux-harden-files.timer; then echo "$1 left the file check"; exit 1; fi
    expect "$(sudo auditctl -l)" "No rules"
}
EOF

# The level includes them only if they are installed, and installing them changes nothing else
guest_test "auditd and aide could not be installed" <<'EOF'
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd aide
EOF

guest_test "apply, undo, and the timer failed" <<'EOF'
# Nothing is applied: no checks for the doctor, and nothing is created
"$HARDEN" status | grep -qx 'No level applied.'
sudo "$HARDEN" status --json | grep -q '"result": "not-applied"'
expect "$(doctor sudo)" ""
expect "$(doctor env)" ""
if sudo test -e /var/lib/monknux/harden; then echo "status or doctor created files"; exit 1; fi
# As a provider would do. Without our settings, this one is used
printf 'PermitRootLogin yes\nMaxAuthTries 6\n' | sudo tee /etc/ssh/sshd_config.d/50-test.conf > /dev/null
etc > ~/etc.before; kernel > ~/kernel.before
mv ~/.ssh/authorized_keys ~/.ssh/away
code=0; sudo "$HARDEN" apply reinforced --yes || code=$?
mv ~/.ssh/away ~/.ssh/authorized_keys
[ "$code" = 1 ] || { echo "applied without another administrator"; exit 1; }
is_original "an apply without another administrator"
sudo "$HARDEN" plan reinforced
is_original plan
if sudo "$HARDEN" apply reinforced < /dev/null; then echo "applied without an answer"; exit 1; fi
is_original "a refused apply"
sudo "$HARDEN" apply reinforced --yes
sudo "$HARDEN" status
if sudo "$HARDEN" files check; then echo "checked the files before the confirmation"; exit 1; fi
if sudo "$HARDEN" confirm; then echo "confirmed from the same session"; exit 1; fi
expect "$(doctor sudo)" "settings ok confirmation warn"
expect "$(doctor env)" "settings warn confirmation warn"
sudo "$HARDEN" undo
is_original undo
sudo "$HARDEN" apply reinforced --yes --confirm 10 > /dev/null
kernel > /tmp/kernel.now
if cmp -s ~/kernel.before /tmp/kernel.now; then echo "nothing was applied"; exit 1; fi
for _ in $(seq 25); do
    sudo test -e /var/lib/monknux/harden/pending.json || break
    sleep 1
done
sleep 1
is_original "the timer"
sudo "$HARDEN" apply reinforced --yes --confirm 3600 > /dev/null
EOF

restart
guest_test "a restart did not undo the change" <<'EOF'
sudo journalctl -b -u monknux-harden-rollback -o cat --no-pager
if sudo journalctl -b -o cat --no-pager | grep -i 'ordering cycle'; then exit 1; fi
if sudo test -e /etc/sysctl.d/99-monknux-zz-harden.conf; then echo "the file is still there"; exit 1; fi
systemctl is-system-running --wait > /dev/null || true
kernel > /tmp/kernel.now; same ~/kernel.before /tmp/kernel.now "the restart left kernel settings changed"
expect "$(sudo auditctl -l)" "No rules"
systemctl is-active auditd
if systemctl is-enabled -q monknux-harden-files.timer; then echo "the file check is still on"; exit 1; fi
if systemctl is-enabled -q monknux-harden-rollback.service; then echo "the boot service is still enabled"; exit 1; fi
# Files in /etc may change at boot for other reasons
etc > ~/etc.before
sudo "$HARDEN" apply reinforced --yes > /dev/null
EOF

guest_test "a new connection could not confirm" <<'EOF'
sudo "$HARDEN" confirm
sudo "$HARDEN" status
"$HARDEN" status
for _ in $(seq 60); do
    [ "$(systemctl is-active monknux-harden-files.service)" = activating ] || break
    sleep 1
done
expect "$(doctor sudo)" "settings ok confirmation ok files ok"
expect "$(doctor env)" "settings warn confirmation ok files warn"
sudo sysctl -q kernel.sysrq=1
code=0; "$HARDEN" status || code=$?
expect "$code" 3
expect "$(doctor sudo)" "settings fail confirmation ok files ok"
sudo sysctl -q kernel.sysrq=0
sudo sshd -T > /tmp/sshd.now
grep -qx 'permitrootlogin no' /tmp/sshd.now
grep -qx 'maxauthtries 3' /tmp/sshd.now
sudo grep -qx 'Defaults use_pty' /etc/sudoers.d/10-monknux-harden
sudo "$HARDEN" apply reinforced --yes | grep -q '^Nothing to change' || { echo "the second apply changed something"; exit 1; }
EOF

guest_test "the file check or the audit rules failed" <<'EOF'
files() { code=0; sudo "$HARDEN" files "$@" > /tmp/files.txt || code=$?; }
files check
expect "$code" 0
# What a package installs needs no review, unless it gives privileges
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tree
files check
cat /tmp/files.txt
expect "$code" 0
grep -q '^Explained by Debian packages: ' /tmp/files.txt
echo '# test' | sudo tee /etc/cron.d/test > /dev/null
echo | sudo tee -a /usr/bin/tree > /dev/null
sudo cp /usr/bin/true /usr/bin/unknown
sudo chmod u+s /usr/bin/lsblk
files check
cat /tmp/files.txt
expect "$code" 3
expect "$(grep '^  /' /tmp/files.txt | cut -d: -f1 | xargs)" "/etc/cron.d/test /usr/bin/lsblk /usr/bin/tree /usr/bin/unknown"
expect "$(doctor sudo)" "settings ok confirmation ok files warn"
if systemctl is-failed -q monknux-harden-files.service; then echo "the service failed"; exit 1; fi
sudo "$HARDEN" files accept --yes
files check
expect "$code" 0
# A program that no rule names, and that runs as root
sudo chmod u+s /usr/bin/unknown
/usr/bin/unknown
sudo rm /etc/cron.d/test /usr/bin/unknown
sudo DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq tree
sudo chmod u-s /usr/bin/lsblk
files check
sudo "$HARDEN" files accept --yes > /dev/null

sudo touch /etc/passwd
# Without --input-logs, it reads from the standard input of this script
for key in accounts programs privileges cron; do
    # Loading the rules also leaves records with their keys, but of another type
    sudo ausearch --input-logs -m SYSCALL -k "monknux-$key" > /tmp/records.txt < /dev/null || { echo "no records of $key"; exit 1; }
done
sudo ls -l /var/log/audit
EOF

# Every setting that was applied must pass in the report, and nothing that passed may fail
guest "sudo /usr/libexec/monknux/monknux-harden report --json || [ \$? = 3 ]" > "$TMP/after.json"
python3 - "$TMP/root.json" "$TMP/after.json" <<'EOF' || fail "the report does not match what was applied"
import json, sys
reports = [json.load(open(p)) for p in sys.argv[1:3]]
before, after = ({c["id"]: c for c in r["checks"]} for r in reports)
results = {r["id"]: r["result"] for r in reports[1]["rules"]}
applied = ["MNX-SUD-003"] + ["MNX-SSH-%03d" % n for n in range(4, 9)]
applied += ["MNX-AUD-%03d" % n for n in range(1, 14)] + ["MNX-INT-%03d" % n for n in range(1, 6)]
applied += ["MNX-KRN-%03d" % n for n in (7, 8, 9, 11, 12, 13, 14, 15, 18, 19, 20)]
bad = [(i, after[i]["found"]) for i in applied if after[i]["status"] != "pass"]
bad += [(i, c["found"]) for i, c in after.items() if c["status"] == "fail" and before[i]["status"] != "fail"]
assert not bad, bad
# Rules that are only partly covered never pass, but must no longer fail. The base image lacks
# the kernel settings that come with the Monknux OS firewall package
partly = {i: results[i] for i in ("R39", "R73", "R76", "R79")}
if before["MNX-KRN-002"]["status"] == "pass":
    partly.update({i: results[i] for i in ("R9", "R12", "R14")})
assert set(partly.values()) == {"review"}, partly
fixed = [i for i in after if before[i]["status"] == "fail" and after[i]["status"] == "pass"]
assert "MNX-SSH-006" in fixed, fixed
print("OK: fixed by the level:", *fixed)
print("Still failing:", *(i for i, c in after.items() if c["status"] == "fail"))
EOF

# The running service, and not only the files. The same key would open root otherwise
guest 'sudo install -d -m 700 /root/.ssh && sudo cp ~/.ssh/authorized_keys /root/.ssh/authorized_keys'
root_login() { ssh "${OPTIONS[@]}" -p "$PORT" root@127.0.0.1 true 2>/dev/null; }
if root_login; then fail "root can still log in"; fi

restart
if root_login; then fail "root can log in after a restart"; fi
guest_test "the level did not survive a restart" <<'EOF'
systemctl is-system-running --wait > /dev/null || true
sudo "$HARDEN" status
# In the middle of a file check, which must not count as a failed service
sudo systemctl --no-block start monknux-harden-files.service
sleep 1
expect "$(systemctl is-active monknux-harden-files.service)" activating
sudo "$HARDEN" undo
for _ in $(seq 10); do
    [ "$(systemctl is-active monknux-harden-files.service)" = deactivating ] || break
    sleep 1
done
expect "$(systemctl is-active monknux-harden-files.service)" inactive
expect "$(sudo auditctl -l)" "No rules"
if sudo test -e /var/lib/monknux/harden/files; then echo "undo left the file check"; exit 1; fi
kernel > /tmp/kernel.now; same ~/kernel.before /tmp/kernel.now "undo after a restart left kernel settings changed"
EOF
root_login || fail "undo did not give root its login back"
echo "OK: $NAME apply, confirm, undo, timer, and restart"
