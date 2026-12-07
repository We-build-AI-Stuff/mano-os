#!/usr/bin/env bash
# Run on a disposable Linux CI runner with an already built and inspected ISO.
set -euo pipefail
if [[ ${GITHUB_ACTIONS:-} != true || $(uname -s) != Linux || $# != 2 ]]; then
    echo 'Expected a Linux CI runner, candidate ISO and evidence directory' >&2
    exit 1
fi
iso=$(realpath "$1")
report=$(realpath "$2")
test -s "$iso"
test -d "$report"
test "$(df -Pk "$RUNNER_TEMP" | awk 'NR==2 {print $4}')" -ge $((8 * 1024 * 1024))
work=$(mktemp -d "$RUNNER_TEMP/mano-fresh-install.XXXXXX")
seed="$work/seed"
mkdir -p "$seed"
installer_args='auto=true priority=critical console=ttyS0,115200n8 DEBIAN_FRONTEND=text'
if [[ ${MANO_CI_VERIFY_BTRFS:-false} == true ]]; then
    : > "$seed/mano-ci-check-btrfs"
    installer_args+=' file=/cdrom/install/preseed.cfg'
fi
xorriso -osirrox on -indev "$iso" -extract /install/vmlinuz "$work/vmlinuz" \
    -extract /install/initrd.gz "$work/initrd.gz"

cat > "$seed/preseed.cfg" <<'EOF'
d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i netcfg/enable boolean false
d-i netcfg/get_hostname string mano-fresh-install
d-i netcfg/get_domain string local
d-i hw-detect/load_firmware boolean false
d-i apt-setup/use_mirror boolean false
d-i apt-setup/services-select multiselect
d-i clock-setup/utc boolean true
d-i clock-setup/ntp boolean false
d-i time/zone string UTC
d-i passwd/root-login boolean false
d-i passwd/user-fullname string Disposable Installer Test User
d-i passwd/username string mano-ci
d-i passwd/user-password-crypted password !
d-i partman-auto/disk string /dev/vda
d-i partman-auto/method string regular
d-i partman-auto/choose_recipe select atomic
d-i partman-partitioning/confirm_write_new_label boolean true
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
d-i pkgsel/run_tasksel boolean false
d-i pkgsel/upgrade select none
popularity-contest popularity-contest/participate boolean false
d-i grub-installer/only_debian boolean true
d-i grub-installer/bootdev string /dev/vda
d-i debian-installer/add-kernel-opts string console=tty0 console=ttyS0,115200n8
d-i preseed/late_command string sh /mano-ci-install-witness
d-i finish-install/reboot_in_progress note
d-i cdrom-detect/eject boolean false
d-i debian-installer/exit/poweroff boolean true
EOF

cat > "$seed/mano-ci-install-witness" <<'EOF'
set -eu
cp /mano-ci-first-boot /target/usr/local/sbin/mano-ci-first-boot
chmod 0755 /target/usr/local/sbin/mano-ci-first-boot
cp /mano-ci-first-boot.service /target/etc/systemd/system/mano-ci-first-boot.service
if [ -f /mano-ci-check-btrfs ]; then
    touch /target/usr/local/sbin/mano-ci-check-btrfs
fi
mkdir -p /target/etc/systemd/system/multi-user.target.wants
ln -s ../mano-ci-first-boot.service /target/etc/systemd/system/multi-user.target.wants/mano-ci-first-boot.service
EOF

cat > "$seed/mano-ci-first-boot" <<'EOF'
#!/bin/sh
set -eu
root=$(findmnt -n -o SOURCE / | cut -d '[' -f1)
case "$root" in /dev/vda[0-9]*) ;; *) exit 1 ;; esac
test "$(dpkg-query -W -f='${Status}' mano-runtime)" = 'install ok installed'
test -x /usr/bin/mano-prompt
test "$(systemctl is-enabled mano-runtime.target || true)" = disabled
if [ -f /usr/local/sbin/mano-ci-check-btrfs ]; then
    test "$(findmnt -n -o FSTYPE /)" = btrfs
    subvolume=$(findmnt -n -o FSROOT /)
    test "$subvolume" = /@rootfs
    snapper --no-dbus -c mano-ci create-config /
    sentinel=/etc/mano/ci-install-snapshot-sentinel
    printf 'before\n' > "$sentinel"
    snapshot=$(snapper --no-dbus -c mano-ci create --print-number --description ci-fresh-install)
    case "$snapshot" in ''|*[!0-9]*) exit 1 ;; esac
    test "$(btrfs property get "/.snapshots/$snapshot/snapshot" ro)" = ro=true
    printf 'after\n' > "$sentinel"
    snapper --no-dbus -c mano-ci undochange "$snapshot..0" "$sentinel"
    test "$(cat "$sentinel")" = before
    printf 'MANO_BTRFS_INSTALL_OK subvolume=%s snapshot=%s restore=verified\n' "$subvolume" "$snapshot"
fi
printf 'MANO_FRESH_INSTALL_OK root=%s package=%s runtime=disabled\n' \
    "$root" "$(dpkg-query -W -f='${Version}' mano-runtime)"
systemctl --no-block poweroff
EOF

cat > "$seed/mano-ci-first-boot.service" <<'EOF'
[Unit]
Description=Verify the CI-only fresh installation

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/mano-ci-first-boot
StandardOutput=journal+console
StandardError=journal+console
EOF

# ISO files may be read-only. Add the test answers to a separate initrd.
{
    cat "$work/initrd.gz"
    (cd "$seed" && printf '%s\n' * \
        | cpio --quiet -o -H newc | gzip -n)
} > "$work/ci-initrd.gz"
disk="$work/target.qcow2"
qemu-img create -f qcow2 "$disk" 12G
accel=tcg
cpu=qemu64
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    accel=kvm
    cpu=host
fi
printf 'Installer QEMU accelerator: %s\n' "$accel" | tee "$report/install-accelerator.txt"
guest=(qemu-system-x86_64 -m 3072 -smp 2 -display none -monitor none -nic none -no-reboot
    -drive "file=$disk,format=qcow2,if=virtio")
timeout --kill-after=15s 25m "${guest[@]}" -accel "$accel" -cpu "$cpu" \
    -cdrom "$iso" -kernel "$work/vmlinuz" \
    -initrd "$work/ci-initrd.gz" -append "$installer_args" \
    -serial "file:$report/installer-serial.log"
# Boot the installed disk without an ISO or a host-provided kernel or initrd.
# The short boot does not depend on KVM access after the installer exits.
printf 'Installed disk QEMU accelerator: tcg\n' | tee -a "$report/install-accelerator.txt"
timeout --kill-after=15s 6m "${guest[@]}" -accel tcg -cpu qemu64 \
    -boot order=c -serial "file:$report/installed-serial.log"
grep -aoE 'MANO_FRESH_INSTALL_OK root=/dev/vda[0-9]+ package=[^[:space:]]+ runtime=disabled' \
    "$report/installed-serial.log" > "$report/fresh-install-result.txt"
if [[ ${MANO_CI_VERIFY_BTRFS:-false} == true ]]; then
    grep -aoE 'MANO_BTRFS_INSTALL_OK subvolume=/[^[:space:]]+ snapshot=[0-9]+ restore=verified' \
        "$report/installed-serial.log" > "$report/btrfs-install-result.txt"
fi
