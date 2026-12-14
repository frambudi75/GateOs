#!/usr/bin/env bash
set -euo pipefail

# GateOS Debian Bookworm Minimal ISO Builder (using live-build)
# Run on a Debian/Ubuntu host with: sudo ./deploy/debian/build-iso.sh

WORKDIR="$(pwd)/build-iso"
ROOT_DIR="$(pwd)"

if [ ! -f "$ROOT_DIR/bin/gateosd-linux-amd64" ] || [ ! -f "$ROOT_DIR/bin/gateos-tui-linux-amd64" ]; then
    echo "Building Linux binaries..."
    GOOS=linux GOARCH=amd64 go build -o "$ROOT_DIR/bin/gateosd-linux-amd64" ./cmd/gateosd
    GOOS=linux GOARCH=amd64 go build -o "$ROOT_DIR/bin/gateos-tui-linux-amd64" ./cmd/gateos-tui
fi

rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
cd "$WORKDIR"

lb config \
    --distribution bookworm \
    --architectures amd64 \
    --binary-images iso-hybrid \
    --archive-areas "main non-free-firmware" \
    --debian-installer live

mkdir -p config/package-lists
cat << 'EOF' > config/package-lists/gateos.list.chroot
linux-image-amd64
firmware-linux-free
nftables
dnsmasq
systemd-networkd
wireguard-tools
ethtool
iproute2
tcpdump
curl
ca-certificates
EOF

mkdir -p config/includes.chroot/usr/local/bin
mkdir -p config/includes.chroot/etc/systemd/system
mkdir -p config/includes.chroot/etc/sysctl.d

cp "$ROOT_DIR/bin/gateosd-linux-amd64" config/includes.chroot/usr/local/bin/gateosd
cp "$ROOT_DIR/bin/gateos-tui-linux-amd64" config/includes.chroot/usr/local/bin/gateos-tui
chmod +x config/includes.chroot/usr/local/bin/gateosd config/includes.chroot/usr/local/bin/gateos-tui

cp "$ROOT_DIR/deploy/debian/gateosd.service" config/includes.chroot/etc/systemd/system/gateosd.service
cp "$ROOT_DIR/deploy/debian/99-gateos-sysctl.conf" config/includes.chroot/etc/sysctl.d/99-gateos-sysctl.conf

mkdir -p config/hooks/live
cat << 'EOF' > config/hooks/live/01-enable-gateos.hook.chroot
#!/bin/sh
set -e
systemctl enable systemd-networkd
systemctl enable gateosd
EOF
chmod +x config/hooks/live/01-enable-gateos.hook.chroot

lb build
echo "ISO build complete: $WORKDIR/live-image-amd64.hybrid.iso"
