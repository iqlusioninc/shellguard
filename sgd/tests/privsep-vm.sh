#!/usr/bin/env bash
# Run as an ordinary user on x86-64 Linux. Only the disposable guest provisions
# accounts, mounts devpts or talks to the system service manager.
set -euo pipefail
if [[ $EUID == 0 || $(uname -sm) != "Linux x86_64" ]]; then
    echo "Run as a non-root user on x86-64 Linux" >&2
    exit 1
fi

cd "$(dirname "$0")/../.."
cargo build --locked --release --workspace --bins --example privsep
target=$(cargo metadata --locked --no-deps --format-version 1 | jq -er .target_directory)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/seed"
install -m 0755 "$target"/release/{sg,sgd,examples/privsep} "$tmp/seed/"

# Keep the image, digest, root partition offset and kernel version together.
build=20261217-2695
sha512=95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42
offset=134217728
kernel=6.12.122+deb13-cloud-amd64
if [[ -n ${SG_VM_IMAGE:-} ]]; then
    cp --reflink=auto -- "$SG_VM_IMAGE" "$tmp/guest.qcow2"
else
    curl --proto '=https' -fLsS --retry 3 --connect-timeout 20 --max-time 240 -o "$tmp/guest.qcow2" \
        "https://cloud.debian.org/images/cloud/trixie/$build/debian-13-genericcloud-amd64-$build.qcow2"
fi
cd "$tmp"
echo "$sha512  guest.qcow2" | sha512sum -c -

# Boot directly. Extract /boot without mounting an image on the host.
qemu-img convert -O raw \
    'json:{"driver":"raw","offset":'"$offset"',"file":{"driver":"qcow2","file":{"driver":"file","filename":"guest.qcow2"}}}' root.raw
for file in vmlinuz initrd.img; do
    debugfs -R "dump /boot/$file-$kernel $file" root.raw
    test -s "$file"
done
rm root.raw

cat >seed/check <<'GUEST'
#!/bin/bash
set -euo pipefail
exec >/dev/ttyS0 2>&1
export SYSTEMD_COLORS=0
trap 'journalctl -b --no-pager -n 80' ERR
uname -r
systemctl --version | head -1
systemctl start dbus.socket dbus.service
cd /mnt
install -o root -g root -m 0755 sg sgd privsep /usr/local/bin/
for u in sglab-client sglab-guard-a sglab-guard-b sglab-job-a sglab-job-b \
         sglab-timer-a sglab-timer-b; do
    groupadd "$u"
    useradd -m -g "$u" -s /bin/bash "$u"
done
for u in a b; do groupadd "sglab-tty-$u"; done
/usr/local/bin/privsep vm
printf '\nSHELLGUARD_VM_PASS\n'
GUEST
chmod 0755 seed/check
genisoimage -quiet -V sglab -J -R -o seed.iso seed

boot=(
    root=/dev/vda1 rw "console=ttyS0,115200" panic=-1 loglevel=3
    cloud-init=disabled systemd.show_status=no
    systemd.mount-extra=/dev/vdb:/mnt:iso9660:ro systemd.run=/mnt/check
    systemd.run_success_action=poweroff systemd.run_failure_action=poweroff
)
timeout --kill-after=15s 480s qemu-system-x86_64 \
    -no-user-config -nodefaults -no-reboot -display none -serial stdio -monitor none \
    -machine pc,accel=tcg -cpu qemu64 -smp 2 -m 1024 -nic none -snapshot \
    -kernel vmlinuz -initrd initrd.img -append "${boot[*]}" \
    -drive if=virtio,format=qcow2,file=guest.qcow2 \
    -drive if=virtio,readonly=on,format=raw,file=seed.iso \
    | stdbuf -oL tr -d '\r' | tee console.log
# QEMU can exit successfully after a failed boot or a failed test.
grep -aFxq SHELLGUARD_VM_PASS console.log || {
    echo "Guest did not report a successful privsep run" >&2
    exit 1
}
