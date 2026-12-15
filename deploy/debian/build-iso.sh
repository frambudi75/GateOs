#!/usr/bin/env bash
set -euo pipefail

# GateOS Debian 12 (Bookworm) Bootable Installer ISO Builder (using live-build)
# Run on a Debian/Ubuntu host with: sudo ./deploy/debian/build-iso.sh [amd64|arm64]

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: please run as root (sudo ./deploy/debian/build-iso.sh)"
    exit 1
fi

if ! command -v lb >/dev/null 2>&1; then
    echo "Error: live-build ('lb') not found. Install with: sudo apt-get install -y live-build"
    exit 1
fi

ARCH="${1:-amd64}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKDIR="${ROOT_DIR}/build-iso"

if [ ! -f "$ROOT_DIR/internal/web/dist/index.html" ] && command -v npm >/dev/null 2>&1; then
    echo "Building Vue 3 + TypeScript Web UI..."
    (cd "$ROOT_DIR/frontend" && npm ci && npm run build)
fi

if [ ! -f "$ROOT_DIR/bin/gateosd-linux-${ARCH}" ] || [ ! -f "$ROOT_DIR/bin/gateos-tui-linux-${ARCH}" ]; then
    echo "Building Linux (${ARCH}) binaries..."
    mkdir -p "$ROOT_DIR/bin"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -ldflags "-s -w" -o "$ROOT_DIR/bin/gateosd-linux-${ARCH}" "$ROOT_DIR/cmd/gateosd"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -ldflags "-s -w" -o "$ROOT_DIR/bin/gateos-tui-linux-${ARCH}" "$ROOT_DIR/cmd/gateos-tui"
fi

rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
cd "$WORKDIR"

KERNEL_PKG="linux-image-${ARCH}"

lb config \
    --distribution bookworm \
    --architectures "$ARCH" \
    --binary-images iso-hybrid \
    --archive-areas "main non-free-firmware" \
    --debian-installer live

mkdir -p config/package-lists
cat << EOF > config/package-lists/gateos.list.chroot
${KERNEL_PKG}
firmware-linux-free
nftables
dnsmasq
wireguard-tools
ethtool
iproute2
tcpdump
curl
ca-certificates
libpam0g
pamtester
snmpd
keepalived
EOF

mkdir -p config/includes.chroot/usr/local/bin
mkdir -p config/includes.chroot/etc/systemd/system
mkdir -p config/includes.chroot/etc/sysctl.d

cp "$ROOT_DIR/bin/gateosd-linux-${ARCH}" config/includes.chroot/usr/local/bin/gateosd
cp "$ROOT_DIR/bin/gateos-tui-linux-${ARCH}" config/includes.chroot/usr/local/bin/gateos-tui
chmod +x config/includes.chroot/usr/local/bin/gateosd config/includes.chroot/usr/local/bin/gateos-tui

cp "$ROOT_DIR/deploy/debian/gateosd.service" config/includes.chroot/etc/systemd/system/gateosd.service
cp "$ROOT_DIR/deploy/debian/gateos-watchdog.service" config/includes.chroot/etc/systemd/system/gateos-watchdog.service
cp "$ROOT_DIR/deploy/debian/gateos-watchdog.timer" config/includes.chroot/etc/systemd/system/gateos-watchdog.timer
cp "$ROOT_DIR/deploy/debian/99-gateos-sysctl.conf" config/includes.chroot/etc/sysctl.d/99-gateos.conf

mkdir -p config/hooks/live
cat << 'EOF' > config/hooks/live/01-enable-gateos.hook.chroot
#!/bin/sh
set -e
mkdir -p /var/lib/gateos/feeds /var/lib/gateos/tls /run/gateos
chmod 0700 /var/lib/gateos/tls
systemctl enable systemd-networkd
systemctl enable gateosd
systemctl enable gateos-watchdog.timer
EOF
chmod +x config/hooks/live/01-enable-gateos.hook.chroot

lb build
ISO_OUT="$WORKDIR/live-image-${ARCH}.hybrid.iso"
if [ -f "$ISO_OUT" ]; then
    (cd "$WORKDIR" && sha256sum "live-image-${ARCH}.hybrid.iso" > "live-image-${ARCH}.hybrid.iso.sha256")
fi
echo "ISO build complete: $ISO_OUT"
