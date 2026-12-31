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
kernel() { sudo sysctl -a 2>/dev/null | grep -E '^(kernel\.(kptr|sysrq|perf_event_paranoid)|net\.core\.bpf_jit|net\.ipv4\.conf\..*\.secure_redirects|fs\.(protected|suid))' | sort; }
same() { diff "$1" "$2" || { echo "$3"; exit 1; }; }
EOF

guest_test "apply and undo failed" <<'EOF'
etc > /tmp/etc.before; kernel > /tmp/kernel.before
sudo "$HARDEN" plan reinforced
etc > /tmp/etc.now; same /tmp/etc.before /tmp/etc.now "plan changed /etc"
if sudo "$HARDEN" apply reinforced < /dev/null; then echo "applied without confirmation"; exit 1; fi
sudo "$HARDEN" apply reinforced --yes
sudo "$HARDEN" status
sudo "$HARDEN" apply reinforced --yes | grep -q '^Nothing to change' || { echo "the second apply changed something"; exit 1; }
sudo "$HARDEN" undo
etc > /tmp/etc.now; same /tmp/etc.before /tmp/etc.now "undo left changes in /etc"
kernel > /tmp/kernel.now; same /tmp/kernel.before /tmp/kernel.now "undo left kernel settings changed"
sudo "$HARDEN" apply reinforced --yes > /dev/null
cp /tmp/kernel.before ~/kernel.before
EOF

BOOT="$(guest cat /proc/sys/kernel/random/boot_id)"
guest 'sudo systemctl reboot' || true
wait_ssh "$BOOT"
guest_test "the level did not survive a restart" <<'EOF'
systemctl is-system-running --wait > /dev/null || true
sudo "$HARDEN" status
sudo "$HARDEN" undo
kernel > /tmp/kernel.now; same ~/kernel.before /tmp/kernel.now "undo after a restart left kernel settings changed"
EOF
echo "OK: $NAME apply, undo, and restart"
