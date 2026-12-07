#!/usr/bin/env bash
# Run on a disposable Linux CI runner with an already built and inspected ISO.
set -euo pipefail
if [[ ${GITHUB_ACTIONS:-} != true || $(uname -s) != Linux || $# -lt 2 || $# -gt 3 ||
      ( $# == 3 && $3 != --verify-greeter ) ]]; then
    echo 'Expected a Linux CI runner, candidate ISO, evidence directory and optional --verify-greeter' >&2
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
if [[ ${3:-} == --verify-greeter ]]; then
    : > "$seed/mano-ci-check-greeter"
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
target=multi-user.target
if [ -f /mano-ci-check-greeter ]; then
    touch /target/usr/local/sbin/mano-ci-check-greeter
    target=graphical.target
fi
mkdir -p "/target/etc/systemd/system/$target.wants"
ln -s ../mano-ci-first-boot.service "/target/etc/systemd/system/$target.wants/mano-ci-first-boot.service"
EOF

cat > "$seed/mano-ci-first-boot" <<'EOF'
#!/bin/sh
set -eu
root=$(findmnt -n -o SOURCE /)
case "$root" in /dev/vda[0-9]*) ;; *) exit 1 ;; esac
test "$(dpkg-query -W -f='${Status}' mano-runtime)" = 'install ok installed'
test -x /usr/bin/mano-prompt
test "$(systemctl is-enabled mano-runtime.target || true)" = disabled
if [ -f /usr/local/sbin/mano-ci-check-greeter ]; then
    systemctl is-active --quiet greetd.service
    attempt=0
    while ! ps -C agreety -o user:32=,args= \
        | grep -Eq '^_greetd +/usr/sbin/agreety --cmd /usr/local/bin/mano-image-session$'; do
        attempt=$((attempt + 1))
        test "$attempt" -lt 20
        sleep 1
    done
    printf 'MANO_GREETER_READY uid=%s session=/usr/local/bin/mano-image-session\n' "$(id -u _greetd)"
fi
printf 'MANO_FRESH_INSTALL_OK root=%s package=%s runtime=disabled\n' \
    "$root" "$(dpkg-query -W -f='${Version}' mano-runtime)"
systemctl --no-block poweroff
EOF

cat > "$seed/mano-ci-first-boot.service" <<'EOF'
[Unit]
Description=Verify the CI-only fresh installation
After=greetd.service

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
    -initrd "$work/ci-initrd.gz" -append 'auto=true priority=critical console=ttyS0,115200n8 DEBIAN_FRONTEND=text' \
    -serial "file:$report/installer-serial.log"
# Boot the installed disk without an ISO or a host-provided kernel or initrd.
# The short boot does not depend on KVM access after the installer exits.
printf 'Installed disk QEMU accelerator: tcg\n' | tee -a "$report/install-accelerator.txt"
timeout --kill-after=15s 6m "${guest[@]}" -accel tcg -cpu qemu64 \
    -boot order=c -serial "file:$report/installed-serial.log"
grep -aoE 'MANO_FRESH_INSTALL_OK root=/dev/vda[0-9]+ package=[^[:space:]]+ runtime=disabled' \
    "$report/installed-serial.log" > "$report/fresh-install-result.txt"
if [[ ${3:-} == --verify-greeter ]]; then
    grep -aoE 'MANO_GREETER_READY uid=[1-9][0-9]* session=/usr/local/bin/mano-image-session' \
        "$report/installed-serial.log" > "$report/greeter-result.txt"
fi
