# Panduan Build OS & Deployment — GateOS

GateOS dibangun di atas **Debian Minimal (Bookworm / Trixie)** agar memiliki dukungan driver NIC yang luas dan stabilitas jangka panjang.

## 1. Strategi Packaging (Bertahap)
1. **Tahap Dev (Package `.deb`):** `gateosd`, `gatecli`, `gateos-tui`, dan Web UI dikemas menjadi paket `.deb` yang bisa diinstal di atas Debian Server standar.
2. **Tahap Release (Bootable ISO):** Menggunakan **`live-build`** atau **Packer + Preseed** untuk menghasilkan file `.iso` installer yang sudah berisi:
   - Kernel Linux 6.x+ & `linux-firmware` (dukungan driver NIC Intel/Realtek/Broadcom/Mellanox).
   - Paket inti: `nftables`, `systemd-networkd`, `dnsmasq`, `wireguard-tools`, `ethtool`, `iproute2`, `tcpdump`.
   - Paket GateOS (`gateosd`, `gateos-tui`, `gatecli`).

## 2. Hardening OS Dasar
Saat image OS dibangun, konfigurasi berikut diterapkan secara otomatis:
- Menonaktifkan service yang tidak perlu (menghemat RAM & mengurangi attack surface).
- Mengaktifkan `net.ipv4.ip_forward = 1` dan `net.ipv6.conf.all.forwarding = 1` di `/etc/sysctl.d/99-gateos.conf`.
- Mengaktifkan `rp_filter` (Reverse Path Filtering) atau menonaktifkannya secara selektif jika Multi-WAN aktif.
- SSH secara default hanya mendengarkan pada interface **LAN** (bukan WAN).

## 3. Target Platform Deployment
- **Bare-Metal Appliance:** Mini PC (Intel N100/N305/J4125), server rack 1U dengan minimal 2 port Ethernet.
- **Virtual Machine (Hypervisor):** Proxmox VE, VMware ESXi, KVM/QEMU, Hyper-V (disarankan menggunakan tipe NIC `virtio` atau PCI passthrough untuk performa maksimal).

## 4. Kebutuhan Minimum Hardware
- **CPU:** x86_64 2 Core (disarankan 4 Core jika mengaktifkan IDS/IPS atau VPN berat).
- **RAM:** 1 GB minimum (2–4 GB disarankan).
- **Storage:** 8 GB SSD/NVMe (disarankan 16 GB+ untuk log lokal).
- **NIC:** Minimal 2 port Ethernet (1 WAN, 1 LAN) — atau 1 port dengan VLAN (*router-on-a-stick*).
