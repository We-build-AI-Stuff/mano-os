#!/usr/bin/env bash
# Run on a disposable Linux CI runner with an already built and inspected ISO.
set -euo pipefail
if [[ ${GITHUB_ACTIONS:-} != true || $(uname -s) != Linux || $# -lt 2 || $# -gt 3 ||
      ( $# == 3 && $3 != --verify-login ) ]]; then
    echo 'Expected a Linux CI runner, candidate ISO, evidence directory and optional --verify-login' >&2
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
login_hash='!'
if [[ ${3:-} == --verify-login ]]; then
    : > "$seed/mano-ci-check-greeter"
    login_password=$(openssl rand -hex 20)
    login_hash=$(printf '%s\n' "$login_password" | openssl passwd -6 -stdin)
fi
if [[ ${MANO_CI_VERIFY_INSTALL_TASK:-false} == true ]]; then
    test "${3:-}" = --verify-login
    (umask 077 && printf '%s' "$login_password" > "$seed/mano-ci-login-password")
    cp "$(dirname "$0")/probe_installed_image_task.py" "$(dirname "$0")/ci_tty.py" "$seed/"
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
d-i passwd/username string ci-human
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
printf 'd-i passwd/user-password-crypted password %s\n' "$login_hash" >> "$seed/preseed.cfg"

cat > "$seed/mano-ci-install-witness" <<'EOF'
set -eu
cp /mano-ci-first-boot /target/usr/local/sbin/mano-ci-first-boot
chmod 0755 /target/usr/local/sbin/mano-ci-first-boot
cp /mano-ci-first-boot.service /target/etc/systemd/system/mano-ci-first-boot.service
if [ -f /mano-ci-login-password ]; then
    mkdir -p /target/usr/local/lib/mano-ci
    cp /probe_installed_image_task.py /ci_tty.py /target/usr/local/lib/mano-ci/
    (umask 077 && cat /mano-ci-login-password > /target/root/mano-ci-login-password)
    (umask 077 && printf 'mano-phase0-ci\n' > /target/etc/mano-lab-disposable)
fi
if [ -f /mano-ci-check-btrfs ]; then
    touch /target/usr/local/sbin/mano-ci-check-btrfs
fi
target=multi-user.target
if [ -f /mano-ci-check-greeter ]; then
    touch /target/usr/local/sbin/mano-ci-check-greeter
    cp /mano-ci-check-prompt /target/usr/local/sbin/mano-ci-check-prompt
    chmod 0755 /target/usr/local/sbin/mano-ci-check-prompt
    target=graphical.target
fi
mkdir -p "/target/etc/systemd/system/$target.wants"
ln -s ../mano-ci-first-boot.service "/target/etc/systemd/system/$target.wants/mano-ci-first-boot.service"
EOF

cat > "$seed/mano-ci-first-boot" <<'EOF'
#!/bin/sh
set -eu
poweroff_on_failure() {
    status=$?
    if [ "$status" -ne 0 ]; then
        systemctl --no-block poweroff || :
    fi
    exit "$status"
}
trap poweroff_on_failure EXIT
root=$(findmnt -n -o SOURCE / | cut -d '[' -f1)
case "$root" in /dev/vda[0-9]*) ;; *) exit 1 ;; esac
test "$(dpkg-query -W -f='${Status}' mano-runtime)" = 'install ok installed'
test -x /usr/bin/mano-prompt
test "$(systemctl is-enabled mano-runtime.target || true)" = disabled
if [ -f /root/mano-ci-login-password ]; then
    mv /root/mano-ci-login-password /run/mano-ci-login-password
fi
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
    uid=$(id -u ci-human)
    attempt=0
    export MANO_CI_SESSION_UID="$uid"
    while ! /usr/local/sbin/mano-ci-check-prompt; do
        attempt=$((attempt + 1))
        test "$attempt" -lt 90
        sleep 1
    done
    printf 'MANO_PROMPT_LOGIN_OK uid=%s app_id=org.mano.Prompt\n' "$uid"
fi
if [ -f /run/mano-ci-login-password ]; then
    env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/usr/lib/mano-os \
        /usr/bin/python3 /usr/local/lib/mano-ci/probe_installed_image_task.py
fi
printf 'MANO_FRESH_INSTALL_OK root=%s package=%s runtime=disabled\n' \
    "$root" "$(dpkg-query -W -f='${Version}' mano-runtime)"
systemctl --no-block poweroff
EOF

cat > "$seed/mano-ci-check-prompt" <<'EOF'
#!/bin/sh
set -eu
for socket in /run/user/"$MANO_CI_SESSION_UID"/sway-ipc."$MANO_CI_SESSION_UID".*.sock; do
    [ -S "$socket" ] || continue
    if runuser -u ci-human -- /usr/bin/swaymsg -s "$socket" -t get_tree -r \
        | python3 -c 'import json, sys
def prompt_visible(node):
    return (node.get("app_id") == "org.mano.Prompt" and node.get("focused") is True
            or any(prompt_visible(child) for key in ("nodes", "floating_nodes")
                   for child in node.get(key, ())))
try:
    sys.exit(0 if prompt_visible(json.load(sys.stdin)) else 1)
except (ValueError, TypeError):
    sys.exit(1)'; then
        exit 0
    fi
done
exit 1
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
    -initrd "$work/ci-initrd.gz" -append "$installer_args" \
    -serial "file:$report/installer-serial.log"
# Boot the installed disk without an ISO or a host-provided kernel or initrd.
# The task probe starts the packaged services under their normal CPU quotas.
# Check the device again before using KVM for the installed guest.
installed_accel=tcg
installed_cpu=qemu64
if [[ ${MANO_CI_VERIFY_INSTALL_TASK:-false} == true && -r /dev/kvm && -w /dev/kvm ]]; then
    installed_accel=kvm
    installed_cpu=host
fi
printf 'Installed disk QEMU accelerator: %s\n' "$installed_accel" | tee -a "$report/install-accelerator.txt"
installed=("${guest[@]}" -accel "$installed_accel" -cpu "$installed_cpu" -boot order=c
    -serial "file:$report/installed-serial.log")
if [[ ${3:-} == --verify-login ]]; then
    MANO_CI_LOGIN_PASSWORD="$login_password" python3 "$(dirname "$0")/probe_image_login.py" \
        "$work" "$report" "${installed[@]}"
else
    timeout --kill-after=15s 6m "${installed[@]}"
fi
if [[ ${MANO_CI_VERIFY_INSTALL_TASK:-false} == true ]]; then
    grep -aoE 'MANO_INSTALLED_TASK_OK action=[0-9a-f]{32} sha256=[0-9a-f]{64} stop=latched' \
        "$report/installed-serial.log" > "$report/installed-task-result.txt"
fi
grep -aoE 'MANO_FRESH_INSTALL_OK root=/dev/vda[0-9]+ package=[^[:space:]]+ runtime=disabled' \
    "$report/installed-serial.log" > "$report/fresh-install-result.txt"
if [[ ${MANO_CI_VERIFY_BTRFS:-false} == true ]]; then
    grep -aoE 'MANO_BTRFS_INSTALL_OK subvolume=/[^[:space:]]+ snapshot=[0-9]+ restore=verified' \
        "$report/installed-serial.log" > "$report/btrfs-install-result.txt"
fi
if [[ ${3:-} == --verify-login ]]; then
    grep -aoE 'MANO_GREETER_READY uid=[1-9][0-9]* session=/usr/local/bin/mano-image-session' \
        "$report/installed-serial.log" > "$report/greeter-result.txt"
    grep -aoE 'MANO_PROMPT_LOGIN_OK uid=[1-9][0-9]* app_id=org\.mano\.Prompt' \
        "$report/installed-serial.log" > "$report/prompt-login-result.txt"
fi
