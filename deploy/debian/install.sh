#!/usr/bin/env bash
set -euo pipefail

# GateOS Appliance Installer for Debian 12 (Bookworm)
# Usage: sudo ./deploy/debian/install.sh

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: please run as root (sudo ./deploy/debian/install.sh)"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [ ! -f "$ROOT_DIR/bin/gateosd-linux-amd64" ] || [ ! -f "$ROOT_DIR/bin/gateos-tui-linux-amd64" ]; then
    echo "Error: Linux binaries not found in $ROOT_DIR/bin/"
    exit 1
fi

echo "[1/5] Installing required Debian packages..."
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    nftables \
    dnsmasq \
    wireguard-tools \
    ethtool \
    iproute2 \
    snmpd \
    libpam0g \
    pamtester \
    ca-certificates

echo "[2/5] Installing GateOS binaries..."
install -m 0755 "$ROOT_DIR/bin/gateosd-linux-amd64" /usr/local/bin/gateosd
install -m 0755 "$ROOT_DIR/bin/gateos-tui-linux-amd64" /usr/local/bin/gateos-tui

echo "[3/5] Creating runtime and data directories..."
mkdir -p /var/lib/gateos/feeds /var/lib/gateos/tls /run/gateos
chmod 0700 /var/lib/gateos/tls

echo "[4/5] Applying kernel sysctl and systemd units..."
install -m 0644 "$SCRIPT_DIR/99-gateos-sysctl.conf" /etc/sysctl.d/99-gateos.conf
sysctl --system >/dev/null

install -m 0644 "$SCRIPT_DIR/gateosd.service" /etc/systemd/system/gateosd.service
install -m 0644 "$SCRIPT_DIR/gateos-watchdog.service" /etc/systemd/system/gateos-watchdog.service
install -m 0644 "$SCRIPT_DIR/gateos-watchdog.timer" /etc/systemd/system/gateos-watchdog.timer
systemctl daemon-reload
systemctl enable systemd-networkd
systemctl enable gateosd
systemctl enable --now gateos-watchdog.timer

echo "[5/5] Starting GateOS daemon..."
systemctl restart systemd-networkd
systemctl restart gateosd

echo ""
echo "GateOS installed successfully!"
echo "  - Web UI : https://10.10.1.1:8443 (login with your Linux user)"
echo "  - Console: sudo gateos-tui"
