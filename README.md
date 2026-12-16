# GateOS — Network Security Platform

**GateOS** is an independent, Linux-based **Network Security Platform** that unifies stateful firewall policy control, hardware-abstracted network management, threat defense, VPN connectivity, and real-time telemetry in a single appliance-ready system.

> **Positioning:** Built for network administrators, infrastructure engineers, and security developers who want a transparent, modular alternative to proprietary firewall appliances—without moving packet forwarding out of the Linux kernel.  
> **Release Status:** **Beta (`v0.5.1`)** — Core firewall, live telemetry, ISO installer, and GitHub self-update are verified on Debian 12 / Proxmox VE (`x86_64`); see the [Feature & Verification Matrix](#feature--verification-matrix) below.

---

## Dashboard & Management Interface

GateOS ships with an embedded **Vue 3 + TypeScript** Web UI (compiled into `gateosd` via `internal/web/dist`) and a loopback **Console TUI** (`gateos-tui`) for initial serial/console recovery.

- **Overview & Live Telemetry:** Real-time CPU/memory, active `conntrack` count, RX/TX interface rates via WebSocket (`/api/v1/monitor/ws`), and Multi-WAN status.
- **Network & Routing:** Logical port mapping (`port1`, `port2`, ...), 802.1Q VLANs, Static Routing, Policy-Based Routing (PBR), DHCP pools, and DNS resolver/forwarder.
- **Firewall & Security:** Zone-based IPv4/IPv6 policies, rate/connection limits, DNAT/SNAT, Connection Tracking viewer, Kernel Firewall Event Logs, Threat Intelligence feeds, Suricata IDS/IPS, and Audit Trail.

### Live Screenshots

![GateOS Dashboard Overview](docs/images/dashboard.png)

<details>
<summary>More Screenshots: Network &amp; Multi-WAN · About &amp; 1-Click GitHub Updates</summary>

![GateOS Network & Multi-WAN](docs/images/network.png)

![GateOS About & Updates](docs/images/about-updates.png)

</details>

---

## Key Features

- **Control Plane / Data Plane Separation:** Go daemon (`gateosd`) validates and compiles configurations; the Linux kernel (`nftables`, `systemd-networkd`, `dnsmasq`, `WireGuard`, `strongSwan`, `Suricata`, `keepalived`) handles all packet forwarding.
- **Hardware Abstraction Layer:** Discovers physical Ethernet NICs via Linux `sysfs`, filters virtual/VLAN interfaces, binds logical ports by MAC address, and cascades `OSName` changes to child VLANs across hardware swaps.
- **Zone-Based Stateful Firewall (`nftables`):** Dual-stack IPv4/IPv6 `inet` ruleset, deny-by-default inbound policy, anti-lockout protection for management zones, rate/connection limiting, SNAT masquerade, and DNAT port forwarding.
- **Transactional Safe Apply & Watchdog Rollback:** Pre-deployment validation (`ValidateFirewall` + `nft -c -f`), staged draft edits, persistent `.rollback.json` snapshots across crashes/reboots, and an independent `gateos-watchdog.timer` systemd unit.
- **Routing & Multi-WAN:** Static routes, Policy-Based Routing (`[RoutingPolicyRule]`), and Multi-WAN route-metric prioritization.
- **Threat Defense & VPN:** Automated Threat Intelligence feeds (URLhaus, Phishing Army, StevenBlack, Spamhaus DROP), Suricata IDS/IPS (`af-packet` / `nfqueue`) with EVE JSON security event monitoring, 1-click WireGuard provisioning, and IPsec IKEv2 (`swanctl.conf`).
- **Authentication, RBAC & Audit Logging:** No shared default password in production—uses Linux PAM (`pamtester`) on appliances or mandatory Initial Administrator Setup with PBKDF2-HMAC-SHA256, SHA-256 hashed persistent sessions, `SameSite=Strict` cookies, `X-CSRF-Token` verification, `admin`/`viewer` RBAC, and immutable JSONL audit logs.
- **Appliance & Enterprise Readiness:** Checksum-verified backup & restore, VRRP High Availability (`keepalived`), centralized node status reporting, and `-recover` console factory reset.

---

## Architecture Overview

```text
+-----------------------------------------------------------------------+
|                       Control Plane (Go Daemon)                       |
|  cmd/gateosd  ->  internal/api (REST + WebSocket + RBAC + CSRF)       |
|               ->  internal/discovery (sysfs NIC -> logical port map)  |
|               ->  internal/renderer  (nftables, networkd, dnsmasq,    |
|                                       swanctl, suricata, keepalived)  |
|               ->  internal/executor  (Safe Apply + Watchdog Rollback) |
+-----------------------------------+-----------------------------------+
                                    | Atomic Config Deployment
                                    v
+-----------------------------------------------------------------------+
|                      Data Plane (Linux Kernel)                        |
|   nftables (inet filter / ip nat)  |  systemd-networkd (VLAN / PBR)   |
|   dnsmasq (DHCP + DNS sinkhole)    |  WireGuard / strongSwan / Suricata|
+-----------------------------------------------------------------------+
```

---

## Supported Platforms & Requirements

| Target | Architecture | Status |
|---|---|---|
| Linux Binary (`gateosd`, `gateos-tui`) | `x86_64` (`amd64`), `ARM64` (`arm64`) | Cross-compiled & unit-tested |
| Debian 12 (Bookworm) Bare-Metal / VM | `x86_64` | Verified on Proxmox VE / KVM (`live-image-amd64.hybrid.iso` + 1-click GitHub Release updater) |
| Hypervisors (KVM/QEMU, Proxmox VE, VMware) | `x86_64` | `.qcow2` / `.vmdk` & live-installer `.iso` builders included |

- **Minimum Requirements:** 1+ vCPU (`amd64` or `arm64`), **512 MB RAM** for base gateway (2 GB+ recommended when enabling **Suricata IDS/IPS**), 4 GB storage (8–16 GB recommended for logs and ET rulesets), and 2+ Ethernet NICs (or 1 NIC in lab/VLAN mode).
- **NIC Compatibility:** Hardware-independent MAC-based mapping via Linux `sysfs`; see [Hardware Compatibility Matrix](docs/hardware-matrix.md) for kernel drivers (`igb`, `igc`, `ixgbe`, `r8169`, `virtio_net`, `vmxnet3`).

### Feature & Verification Matrix

| Capability | Implementation Status | Verification Level |
|---|---|---|
| ISO Installer (`build-iso.sh`) & First-Boot Recovery | Implemented | Verified on Proxmox VE / Debian 12 (`x86_64`) |
| `nftables` Policies, Priority, 1-Click Client Block, DNAT/SNAT | Implemented | Verified on live VM + unit-tested (`internal/renderer`) |
| `systemd-networkd` Static/DHCP IP, VLAN, Routing | Implemented | Verified on live VM (`virtio_net`) + unit-tested |
| `dnsmasq` DHCP Pools, Active Leases, DNS Overrides, Sinkhole | Implemented | Verified on live VM + unit-tested (`internal/api`) |
| Threat Feeds (URLhaus, Phishing Army, StevenBlack, Spamhaus) | Implemented | Verified on live VM + unit-tested (`internal/feeds`) |
| Suricata IDS/IPS + Emerging Threats Open + Security Alerts | Implemented | Package (`bookworm-backports`) & UI integrated; live traffic tuning ongoing |
| GitHub Releases 1-Click Self-Update (`0.5.0` → `0.5.1`) | Implemented | Verified end-to-end on live VM |
| WireGuard, IPsec (`swanctl`), VRRP HA (`keepalived`), ARM64 | Implemented | Cross-compiled & unit-tested; multi-node / ARM64 hardware validation pending |
| Security Architecture & Threat Model | Documented | See [docs/security/threat-model.md](docs/security/threat-model.md) |

---

## Installation Guide

### Option 1: Debian 12 Bare-Metal / VM Installer

1. Build the Web UI and Linux binaries:
   ```bash
   ./scripts/build-release.sh
   ```
2. Run the installer as `root` on Debian 12 (Bookworm):
   ```bash
   chmod +x deploy/debian/install.sh
   sudo ./deploy/debian/install.sh
   ```
3. Access the Web UI at `https://<lan-ip>:8443` and sign in using your Debian Linux user (`root`, `sudo`, or `gateos-admin` group for `admin`; `gateos-viewer` group for `viewer`).

### Option 2: Bootable Installer ISO

Build a bootable Debian 12 live-installer `.iso` on a Debian/Ubuntu host:
```bash
sudo apt-get update && sudo apt-get install -y live-build debootstrap xorriso squashfs-tools
./scripts/build-release.sh
sudo ./deploy/debian/build-iso.sh amd64
```
Or trigger the **Build GateOS ISO** workflow in GitHub Actions to download `live-image-amd64.hybrid.iso` and its `.sha256` checksum.

### Option 3: VM Appliance Image (`.qcow2` / `.vmdk`)

```bash
./scripts/build-release.sh
sudo ./deploy/debian/build-vm-image.sh amd64
```

### Backup, Restore & Recovery Mode

- **Backup & Restore:** Download a checksum-verified bundle via `GET /api/v1/system/backup` and restore via `POST /api/v1/system/restore` (validated against `SHA-256` and `ValidateFirewall` before staging).
- **Console Recovery Mode:** If an appliance becomes unreachable or misconfigured, run from local console:
  ```bash
  sudo gateosd -recover -config /var/lib/gateos/config.json -runtime /run/gateos
  ```
  This clears pending/staged transactions and restores a safe factory LAN management configuration while preserving physical NIC discovery.

---

## Quick Start (Development)

Requirements: **Go 1.22+** and **Node.js 20+**.

1. Run backend unit tests:
   ```bash
   go test -v ./...
   ```
2. (Optional) Rebuild the Vue 3 + TypeScript frontend:
   ```bash
   cd frontend && npm install && npm run build && cd ..
   ```
3. Start `gateosd` locally (non-Linux hosts run inapt-get  dry-run mode without modifying host networking):
   ```bash
   go run ./cmd/gateosd -config ./dev-data/config.json -runtime ./dev-data/run -feeds ./dev-data/feeds -tls ./dev-data/tls
   ```
4. Open **`https://localhost:8443`** in your browser:
   - On first launch without `pamtester`, GateOS presents the **Initial Administrator Setup** screen to create your first admin account (minimum 8-character password; no hardcoded default password).
   - For local console TUI testing: `go run ./cmd/gateos-tui`.

---

## Documentation

- [Architecture Overview](docs/architecture.md)
- [REST API Reference](docs/api.md)
- [Deployment Guide](docs/deployment.md)
- [Hardware Compatibility Matrix](docs/hardware-matrix.md)
- [Product Roadmap](docs/roadmap.md)
- [User Guide](docs/user_guide.md)

---

## Security

- GateOS enforces **deny-by-default** WAN firewall policies, **anti-lockout** checks, **rate-limited** authentication, **PBKDF2-HMAC-SHA256** password hashing, **SHA-256** hashed session tokens, `HttpOnly` + `SameSite=Strict` cookies, `X-CSRF-Token` validation on mutations, and RBAC (`admin` / `viewer`).
- **Reporting Vulnerabilities:** Please do not open public GitHub issues for security vulnerabilities. Report findings privately to the repository maintainers via GitHub Security Advisories or private contact so a fix can be verified before disclosure.

---

## Roadmap

Development follows the phased engineering plan in [docs/roadmap.md](docs/roadmap.md) covering Foundation & Security (**P0**), Network Management (**P1**), Modern UI & Monitoring (**P2**), Advanced Network Security (**P3**), and Appliance & Enterprise Readiness (**P4**).

---

## Contributing

Contributions are welcome:
1. Fork the repository and create a feature branch.
2. Ensure backend tests pass (`go test -v ./...`) and frontend type-checks pass (`cd frontend && npm run build`).
3. Keep changes modular and preserve Control Plane / Data Plane separation.

---

## License

Licensed under the [MIT License](LICENSE).
