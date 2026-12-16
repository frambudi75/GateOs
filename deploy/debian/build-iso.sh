#!/usr/bin/env bash
set -euo pipefail

# GateOS Debian 12 (Bookworm) Bootable Installer ISO Builder (fully automatic)
# Run on a Debian/Ubuntu host with: sudo ./deploy/debian/build-iso.sh [amd64|arm64]

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: please run as root (sudo ./deploy/debian/build-iso.sh)"
    exit 1
fi

ARCH="${1:-amd64}"
DEBIAN_MIRROR="${DEBIAN_MIRROR:-http://deb.debian.org/debian}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKDIR="${ROOT_DIR}/build-iso"
GO_VERSION="1.22.12"

# If running on Ubuntu's legacy live-build 3.0~ and Docker is available, delegate to debian:bookworm
# so native Debian 12 live-build runs cleanly with full --debian-installer live support.
if [ ! -f /.dockerenv ] && command -v docker >/dev/null 2>&1; then
    if ! command -v lb >/dev/null 2>&1 || lb --version 2>/dev/null | grep -q '^3\.0~'; then
        echo "[auto] Delegating ISO build to debian:bookworm container (native Debian 12 live-build)..."
        exec docker run --rm --privileged -e GATEOS_VERSION="${GATEOS_VERSION:-}" -e DEBIAN_MIRROR="$DEBIAN_MIRROR" -v "$ROOT_DIR":/src -w /src debian:bookworm bash ./deploy/debian/build-iso.sh "$ARCH"
    fi
fi

# 1. Auto-install live-build and Debian keyring if missing
if ! command -v lb >/dev/null 2>&1 || ! command -v cpio >/dev/null 2>&1 || ! command -v uuidgen >/dev/null 2>&1 || [ ! -f /usr/share/keyrings/debian-archive-keyring.gpg ]; then
    echo "[auto] Installing live-build and ISO/EFI packaging tools..."
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        live-build debootstrap xorriso squashfs-tools curl ca-certificates debian-archive-keyring \
        cpio wget dosfstools mtools isolinux syslinux-common syslinux-utils uuid-runtime xz-utils \
        grub-common grub-pc-bin grub-efi-amd64-bin
fi

# 2. Ensure Go >= 1.22 is available if Linux binaries are not prebuilt
ensure_go() {
    local host_arch
    case "$(uname -m)" in
        x86_64|amd64) host_arch="amd64" ;;
        aarch64|arm64) host_arch="arm64" ;;
        *) echo "Unsupported host architecture: $(uname -m)"; exit 1 ;;
    esac

    if command -v go >/dev/null 2>&1; then
        local ver minor
        ver="$(go version | awk '{print $3}' | sed 's/^go//')"
        minor="$(echo "$ver" | cut -d. -f2)"
        if [ "${minor:-0}" -ge 22 ]; then
            GO_BIN="$(command -v go)"
            return 0
        fi
        echo "[auto] Host Go ($ver) is older than 1.22; fetching Go ${GO_VERSION}..."
    else
        echo "[auto] Go not found; fetching Go ${GO_VERSION}..."
    fi

    local go_tmp="/tmp/gateos-go-${GO_VERSION}"
    if [ ! -x "${go_tmp}/go/bin/go" ]; then
        mkdir -p "$go_tmp"
        curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${host_arch}.tar.gz" | tar -C "$go_tmp" -xz
    fi
    GO_BIN="${go_tmp}/go/bin/go"
}

if [ ! -f "$ROOT_DIR/internal/web/dist/index.html" ] && command -v npm >/dev/null 2>&1; then
    echo "Building Vue 3 + TypeScript Web UI..."
    (cd "$ROOT_DIR/frontend" && npm ci && npm run build)
fi

if [ "${SKIP_BUILD:-0}" != "1" ] || [ ! -f "$ROOT_DIR/bin/gateosd-linux-${ARCH}" ] || [ ! -f "$ROOT_DIR/bin/gateos-tui-linux-${ARCH}" ]; then
    ensure_go
    echo "Building Linux (${ARCH}) binaries using $("$GO_BIN" version)..."
    mkdir -p "$ROOT_DIR/bin"
    BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    LDFLAGS="-s -w -X gateos/internal/version.BuildDate=${BUILD_DATE}"
    if [ -n "${GATEOS_VERSION:-}" ]; then
        LDFLAGS="${LDFLAGS} -X gateos/internal/version.Version=${GATEOS_VERSION}"
    fi
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" "$GO_BIN" build -buildvcs=false -ldflags "$LDFLAGS" -o "$ROOT_DIR/bin/gateosd-linux-${ARCH}" "$ROOT_DIR/cmd/gateosd"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" "$GO_BIN" build -buildvcs=false -ldflags "-s -w" -o "$ROOT_DIR/bin/gateos-tui-linux-${ARCH}" "$ROOT_DIR/cmd/gateos-tui"
fi

rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
cd "$WORKDIR"

KERNEL_PKG="linux-image-${ARCH}"
DI_MODE="live"
EXTRA_LB_OPTS=()
if lb --version 2>/dev/null | grep -q '^3\.0~'; then
    echo "[auto] Detected legacy Ubuntu live-build 3.0~; using --debian-installer false and --linux-packages none"
    DI_MODE="false"
    EXTRA_LB_OPTS+=(--linux-packages none)
fi

lb config \
    --mode debian \
    --distribution bookworm \
    --architectures "$ARCH" \
    --binary-images iso-hybrid \
    --archive-areas "main non-free-firmware" \
    --mirror-bootstrap "$DEBIAN_MIRROR" \
    --mirror-chroot "$DEBIAN_MIRROR" \
    --mirror-binary "$DEBIAN_MIRROR" \
    "${EXTRA_LB_OPTS[@]}" \
    --security false \
    --apt-source-archives false \
    --debian-installer "$DI_MODE"

mkdir -p config/archives
cat << 'EOF' > config/archives/bookworm-security.list.chroot
deb http://security.debian.org/debian-security bookworm-security main non-free-firmware
EOF
cp config/archives/bookworm-security.list.chroot config/archives/bookworm-security.list.binary

cat << 'EOF' > config/archives/bookworm-backports.list.chroot
deb http://deb.debian.org/debian bookworm-backports main non-free-firmware
EOF
cp config/archives/bookworm-backports.list.chroot config/archives/bookworm-backports.list.binary

mkdir -p config/package-lists
cat << EOF > config/package-lists/gateos.list.chroot
${KERNEL_PKG}
live-boot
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
sudo
openssh-server
snmpd
keepalived
isolinux
syslinux-common
EOF

mkdir -p config/includes.chroot/usr/local/bin
mkdir -p config/includes.chroot/etc/systemd/system
mkdir -p config/includes.chroot/etc/sysctl.d
mkdir -p config/includes.chroot/etc/modules-load.d

cp "$ROOT_DIR/bin/gateosd-linux-${ARCH}" config/includes.chroot/usr/local/bin/gateosd
cp "$ROOT_DIR/bin/gateos-tui-linux-${ARCH}" config/includes.chroot/usr/local/bin/gateos-tui
chmod +x config/includes.chroot/usr/local/bin/gateosd config/includes.chroot/usr/local/bin/gateos-tui

cp "$ROOT_DIR/deploy/debian/gateosd.service" config/includes.chroot/etc/systemd/system/gateosd.service
cp "$ROOT_DIR/deploy/debian/gateos-watchdog.service" config/includes.chroot/etc/systemd/system/gateos-watchdog.service
cp "$ROOT_DIR/deploy/debian/gateos-watchdog.timer" config/includes.chroot/etc/systemd/system/gateos-watchdog.timer
cp "$ROOT_DIR/deploy/debian/99-gateos-sysctl.conf" config/includes.chroot/etc/sysctl.d/99-gateos.conf
printf "nf_conntrack\n" > config/includes.chroot/etc/modules-load.d/gateos.conf

mkdir -p config/hooks/live
cat << 'EOF' > config/hooks/live/01-enable-gateos.hook.chroot
#!/bin/sh
set -e
mkdir -p /var/lib/gateos/feeds /var/lib/gateos/tls /run/gateos
chmod 0700 /var/lib/gateos/tls
groupadd -f gateos-admin
groupadd -f gateos-viewer
if ! dpkg -s suricata >/dev/null 2>&1; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y -t bookworm-backports --no-install-recommends suricata
fi
if [ -f /usr/lib/ISOLINUX/isolinux.bin ] && [ ! -e /usr/lib/syslinux/isolinux.bin ]; then
    mkdir -p /usr/lib/syslinux
    ln -sf /usr/lib/ISOLINUX/isolinux.bin /usr/lib/syslinux/isolinux.bin
fi
if [ -d /usr/lib/syslinux/modules/bios ]; then
    for f in /usr/lib/syslinux/modules/bios/*.c32; do
        [ -e "$f" ] && ln -sf "$f" /usr/lib/syslinux/
    done
fi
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
