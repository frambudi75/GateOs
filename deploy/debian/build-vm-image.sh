#!/usr/bin/env bash
set -euo pipefail

# Build a GateOS Debian 12 VM appliance image (qcow2 + vmdk) for KVM/QEMU, Proxmox VE, and VMware.
# Requires: debootstrap, qemu-utils, parted, dosfstools (run as root on Linux).
if [ "$(id -u)" -ne 0 ]; then
    echo "Error: run as root"
    exit 1
fi

ARCH="${1:-amd64}"
IMG_SIZE="${IMG_SIZE:-8G}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist"
RAW_IMG="${OUT_DIR}/gateos-debian12-${ARCH}.raw"
QCOW2_IMG="${OUT_DIR}/gateos-debian12-${ARCH}.qcow2"
VMDK_IMG="${OUT_DIR}/gateos-debian12-${ARCH}.vmdk"

if [ ! -f "$ROOT_DIR/bin/gateosd-linux-${ARCH}" ]; then
    echo "Error: run ./scripts/build-release.sh first to generate bin/gateosd-linux-${ARCH}"
    exit 1
fi

mkdir -p "$OUT_DIR"
truncate -s "$IMG_SIZE" "$RAW_IMG"
parted -s "$RAW_IMG" mklabel gpt mkpart primary ext4 1MiB 100% set 1 boot on

LOOP_DEV=$(losetup --find --partscan --show "$RAW_IMG")
trap 'umount -R /mnt/gateos-vm 2>/dev/null || true; losetup -d "$LOOP_DEV" 2>/dev/null || true' EXIT

mkfs.ext4 -F "${LOOP_DEV}p1"
mkdir -p /mnt/gateos-vm
mount "${LOOP_DEV}p1" /mnt/gateos-vm

debootstrap --arch="$ARCH" bookworm /mnt/gateos-vm http://deb.debian.org/debian
install -m 0755 "$ROOT_DIR/bin/gateosd-linux-${ARCH}" /mnt/gateos-vm/usr/local/bin/gateosd
install -m 0755 "$ROOT_DIR/bin/gateos-tui-linux-${ARCH}" /mnt/gateos-vm/usr/local/bin/gateos-tui
install -m 0644 "$ROOT_DIR/deploy/debian/gateosd.service" /mnt/gateos-vm/etc/systemd/system/gateosd.service
install -m 0644 "$ROOT_DIR/deploy/debian/gateos-watchdog.service" /mnt/gateos-vm/etc/systemd/system/gateos-watchdog.service
install -m 0644 "$ROOT_DIR/deploy/debian/gateos-watchdog.timer" /mnt/gateos-vm/etc/systemd/system/gateos-watchdog.timer
install -m 0644 "$ROOT_DIR/deploy/debian/99-gateos-sysctl.conf" /mnt/gateos-vm/etc/sysctl.d/99-gateos.conf

chroot /mnt/gateos-vm systemctl enable systemd-networkd gateosd gateos-watchdog.timer

umount -R /mnt/gateos-vm
losetup -d "$LOOP_DEV"

qemu-img convert -f raw -O qcow2 -c "$RAW_IMG" "$QCOW2_IMG"
qemu-img convert -f raw -O vmdk "$RAW_IMG" "$VMDK_IMG"
rm -f "$RAW_IMG"

echo "Generated VM images:"
echo "  - $QCOW2_IMG (KVM / Proxmox VE)"
echo "  - $VMDK_IMG (VMware)"
