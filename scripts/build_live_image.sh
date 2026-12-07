#!/usr/bin/env bash
# Build only inside the disposable Debian 13 amd64 CI container.
set -euo pipefail
source /etc/os-release
if [[ ${GITHUB_ACTIONS:-} != true || $ID != debian || $VERSION_ID != 13 ||
      $(dpkg --print-architecture) != amd64 || ! ${1:-} =~ ^[0-9a-f]{40}$ ||
      ! ${2:-} =~ ^[0-9]+$ ]]; then
    echo "Expected a Debian 13 CI container, source revision and source epoch" >&2
    exit 1
fi
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=3 update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
    live-build debootstrap xorriso squashfs-tools isolinux syslinux-common dosfstools \
    grub-pc-bin grub-efi-amd64-bin mtools ca-certificates python3-venv \
    gcc libc6-dev libpam0g-dev libjson-c-dev libsystemd-dev libseccomp-dev pkg-config

build_dir=$(mktemp -d)
cd "$build_dir"
python3 -m venv build-python
build-python/bin/pip download --only-binary=:all: --require-hashes \
    -r /source/packaging/runtime/requirements.lock -d wheels
build-python/bin/python /source/scripts/build_runtime_deb.py --wheelhouse wheels \
    --output /output --revision "$1" --source-date-epoch "$2"
dpkg-query -W live-build debootstrap xorriso squashfs-tools > /output/build-tools.tsv

mkdir image
cd image
# Pin the build archive independently of the update repositories inside the image.
snapshot=20261206T000000Z
debian_snapshot="https://snapshot.debian.org/archive/debian/$snapshot"
security_snapshot="https://snapshot.debian.org/archive/debian-security/$snapshot"
printf '%s\n' "$debian_snapshot" "$security_snapshot" > /output/build-repositories.txt
lb config --ignore-system-defaults --mode debian --distribution trixie --architecture amd64 \
    --binary-image iso-hybrid --bootloaders 'syslinux grub-efi' --debian-installer live \
    --debian-installer-gui false --iso-volume 'mano-OS development' \
    --debian-installer-preseedfile preseed.cfg \
    --mirror-bootstrap "$debian_snapshot" --mirror-chroot "$debian_snapshot" \
    --mirror-chroot-security "$security_snapshot" --mirror-debian-installer "$debian_snapshot" \
    --mirror-binary https://deb.debian.org/debian --mirror-binary-security https://deb.debian.org/debian-security \
    --debootstrap-options '--include=ca-certificates' \
    --apt-options '--yes -o Acquire::Check-Valid-Until=false' \
    --bootappend-live 'boot=live components hostname=mano console=tty0 console=ttyS0,115200n8'
mkdir -p config/packages.chroot config/bootloaders/{isolinux,grub-pc}
recovery_args='nopersistence systemd.unit=multi-user.target systemd.mask=mano-runtime.target'
# The Debian BIOS menu waits for input by default. Boot its live entry after five seconds.
isolinux_template=/usr/share/live/build/bootloaders/isolinux/isolinux.cfg
grep -qx 'timeout 0' "$isolinux_template"
sed 's/^timeout 0$/timeout 50/' "$isolinux_template" > config/bootloaders/isolinux/isolinux.cfg
{
    cat /usr/share/live/build/bootloaders/grub-pc/config.cfg
    printf '\nset timeout=5\n'
} > config/bootloaders/grub-pc/config.cfg
mkdir -p config/package-lists
printf 'greetd\n' > config/package-lists/mano-image.list.chroot
includes=config/includes.chroot
install -Dm0644 /source/packaging/image/greetd.toml "$includes/etc/greetd/config.toml"
install -Dm0644 /source/packaging/image/greetd-installed.conf \
    "$includes/etc/systemd/system/greetd.service.d/10-installed-system.conf"
install -Dm0755 /source/packaging/image/mano-image-session "$includes/usr/local/bin/mano-image-session"
{
    cat /usr/share/live/build/bootloaders/syslinux_common/live.cfg.in
    cat <<EOF

label mano-recovery-@FLAVOUR@
    menu immediate
    menu label mano-OS ^recovery console
    linux @LINUX@
    initrd @INITRD@
    append @APPEND_LIVE@ $recovery_args
EOF
} > config/bootloaders/isolinux/live.cfg.in
{
    cat /usr/share/live/build/bootloaders/grub-pc/grub.cfg
    cat <<EOF

menuentry 'mano-OS recovery console' --hotkey=r {
    linux @KERNEL_LIVE@ @APPEND_LIVE@ $recovery_args
    initrd @INITRD_LIVE@
}
EOF
} > config/bootloaders/grub-pc/grub.cfg
cp /output/mano-runtime_*_amd64.deb config/packages.chroot/
install -Dm0644 /source/packaging/image/installer-preseed.cfg config/preseed/filesystem.cfg.installer
lb build
test -s live-image-amd64.hybrid.iso
mv live-image-amd64.hybrid.iso /output/mano-os-development_amd64.iso
cd /output
sha256sum mano-runtime_*_amd64.deb mano-os-development_amd64.iso > SHA256SUMS
