# Product Requirements Document (PRD) — GateOS

## 1. Latar Belakang
Banyak solusi firewall open-source saat ini (seperti pfSense/OPNsense berbasis FreeBSD) memiliki dukungan driver NIC modern (misalnya Realtek 2.5GbE tertentu) yang tertinggal serta antarmuka yang terasa kompleks bagi pengguna baru. Di sisi lain, firewall enterprise seperti FortiGate menawarkan manajemen berbasis Zone/Policy yang intuitif, namun berbiaya tinggi dan tertutup.

**GateOS** hadir untuk menjembatani keduanya: menggunakan **kernel Linux modern** sebagai pondasi yang kuat dan kompatibel dengan banyak hardware, dibungkus dengan **control plane terpusat** dan **Web UI modern** yang mudah dikonfigurasi.

## 2. Target Pengguna
1. **Homelab & Enthusiast:** Pengguna mini PC (mis. Intel N100/N305, multi-port 2.5GbE) atau Proxmox VM.
2. **UMKM / Kantor Cabang:** Butuh gateway aman, multi-WAN failover, dan VPN site-to-site/remote access tanpa biaya lisensi per-user.
3. **Sysadmin / DevOps:** Membutuhkan firewall yang bisa diautomasi via REST API atau konfigurasi deklaratif (YAML).

## 3. Ruang Lingkup Fitur

### Fase 1 — MVP (Core Firewall & Routing)
- **Hardware & NIC Auto-Detection:** Deteksi otomatis interface fisik (`/sys/class/net` + `ethtool`), status link, speed, driver, dan mapping ke nama logis (`port1`, `port2`, dst).
- **Interface & VLAN Management:** Static IP, DHCP Client (WAN), PPPoE, VLAN (802.1Q), dan Linux Bridge.
- **Zone-Based Firewall (`nftables`):** Grouping interface ke Zone (`WAN`, `LAN`, `DMZ`), Policy Allow/Deny/Reject, stateful inspection (`ct state established,related`).
- **NAT:** Source NAT (Masquerade) untuk akses internet, Destination NAT (Port Forwarding), dan 1:1 NAT.
- **DHCP & DNS Server:** DHCP server per-interface/VLAN dan DNS forwarder/resolver (`dnsmasq` / `unbound`).
- **Safe Apply & Auto-Rollback:** Timer konfirmasi (default 60 detik) saat mengubah rule/interface agar admin tidak terkunci (lockout).
- **Web UI & Console TUI:** Wizard setup awal di console (assign WAN/LAN) dan dashboard Web UI untuk konfigurasi harian.

### Fase 2 — Essential NGFW & VPN
- **VPN:** WireGuard (server & site-to-site) dan IPsec (`strongSwan`).
- **Multi-WAN:** Failover & Load Balancing antar ISP.
- **Live Monitoring:** Grafik bandwidth real-time per interface, active connection/conntrack viewer, dan firewall log viewer.
- **Backup & Restore:** Export/import seluruh konfigurasi sebagai satu file terenkripsi/YAML.

### Fase 3 — Advanced & OS Packaging
- **Dynamic Routing:** BGP & OSPF melalui FRRouting (FRR).
- **IDS/IPS & DNS Filtering:** Integrasi Suricata (inline/alert) dan blocklist DNS (iklan/malware).
- **Custom ISO Builder:** Image Debian minimal bootable (`live-build`) siap install ke bare-metal atau VM.

## 4. Non-Functional Requirements
- **Keamanan:** Web UI berjalan di HTTPS (TLS) dengan role-based access; prinsip *default deny* untuk trafik masuk dari `WAN`.
- **Reliabilitas:** Perubahan konfigurasi bersifat *atomic* (`nft -f`); kegagalan validasi tidak boleh merusak rule yang sedang berjalan.
- **Performa:** Minim overhead control plane (< 150 MB RAM idle untuk core daemon + Web UI).
