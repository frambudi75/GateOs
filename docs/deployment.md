# Panduan Build OS & Deployment — GateOS

GateOS dibangun di atas **Debian 12 (Bookworm)** agar memiliki dukungan driver NIC yang luas dan stabilitas jangka panjang.

## 1. Metode Instalasi

### A. Live Installer ISO (`deploy/debian/build-iso.sh`)
Gunakan `sudo bash ./deploy/debian/build-iso.sh amd64` di Debian 12 atau Ubuntu (otomatis mendelegasikan proses `live-build` ke container `debian:bookworm` jika dijalankan di host non-Debian).
Image `.iso` sudah menyertakan:
- Kernel Linux 6.1+ & `firmware-linux-free`
- Paket inti: `nftables`, `dnsmasq`, `wireguard-tools`, `ethtool`, `iproute2`, `tcpdump`, `sudo`, `openssh-server`, `snmpd`, `keepalived`, `pamtester`, serta `suricata` (via `bookworm-backports`)
- Binary `gateosd`, `gateos-tui`, dan systemd units (`gateosd.service`, `gateos-watchdog.timer`)

### B. Instalasi di Atas Debian 12 Existing (`deploy/debian/install.sh`)
1. Build binary Linux + Web UI dengan `./scripts/build-release.sh` (atau unduh binary rilis dari GitHub Releases).
2. Jalankan `sudo ./deploy/debian/install.sh` pada host Debian 12 target.

## 2. Hardening OS Dasar
Saat image/installer dijalankan:
- Mengaktifkan `net.ipv4.ip_forward = 1` dan `net.ipv6.conf.all.forwarding = 1` di `/etc/sysctl.d/99-gateos.conf`.
- Mengalihkan manajemen interface ke `systemd-networkd` (`ensureNetworkdOwnership`) agar tidak bentrok dengan `ifupdown`/`dhclient`.
- Firewall `nftables` menggunakan default policy `drop` untuk input & forward dengan proteksi anti-lockout zona manajemen.

## 3. Target Platform Deployment
- **Bare-Metal Appliance:** Mini PC (Intel N100/N305/J4125) atau server rack dengan minimal 2 port Ethernet.
- **Virtual Machine (Hypervisor):** Proxmox VE, KVM/QEMU, VMware ESXi (terverifikasi di Proxmox VE / KVM dengan NIC `virtio_net`).

## 4. Kebutuhan Minimum Hardware

| Profil | CPU | RAM | Storage | NIC |
| --- | --- | --- | --- | --- |
| **Dasar (Firewall, NAT, DHCP/DNS, WireGuard)** | 1+ vCPU (`x86_64` / `arm64`) | **512 MB** minimum (1 GB disarankan) | **4 GB** (8 GB disarankan) | 2 Ethernet (atau 1 NIC untuk lab/VLAN) |
| **Dengan Suricata IDS/IPS + Emerging Threats** | 2–4 vCPU | **2 GB** minimum (4 GB disarankan) | **8–16 GB+** untuk ruleset & log `eve.json` | 2+ Ethernet |
