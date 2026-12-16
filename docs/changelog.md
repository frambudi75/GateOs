# Changelog — GateOS

Semua perubahan penting pada proyek GateOS dicatat di file ini. Format mengikuti [Keep a Changelog](https://keepachangelog.com/) agar mudah disalin ke catatan **GitHub Release**.

## [Unreleased] — Menuju `v0.5.2` (Stabilization & Hardening)

### Added
- **Suricata IDS/IPS & Security Alerts**: panel konfigurasi Suricata IDS/IPS (`ids` alert / `ips` NFQueue drop) di menu *Threat Intelligence*, starter rules deteksi SMBv1/EternalBlue & C2, sinkronisasi **Emerging Threats Open** (`POST /api/v1/security/ids/update`), tabel *Security Alerts* (`eve.json` + `GATEOS-THREAT-DROP`), serta paket `suricata` di ISO builder.
- **Quick Block Client Internet (IP / PC)**: panel pemblokiran internet 1-klik berdasarkan IP/CIDR (`Priority 20 drop LAN → WAN`) di menu *Firewall & NAT* serta tombol *Block Inet / Unblock* langsung pada tabel *Active DHCP Leases*.
- **Staged Changes Indicator & Export CSV**: badge pengingat *"Staged changes"* di topbar saat ada perubahan yang belum di-apply (`has_staged_changes`), tombol **Export CSV** di *Administrator Audit Trail* dan *Firewall Event Logs*, serta screenshot asli GateOS di `README.md`.
- **Sidebar & Security Docs Polish**: ikon SVG menu sidebar, status badge/pill, avatar user footer, serta dokumen `docs/security/threat-model.md`.

### Fixed
- **Updater Recovery & RBAC Hardening**: membuat backup binary `.bak` secara otomatis sebelum self-update serta menambahkan unit test regresi RBAC, secret redaction, dan recovery (`security_hardening_test.go`).
- **ISO Suricata & Kernel Tuning (`build-iso.sh`, `99-gateos-sysctl.conf`)**: menginstal `suricata` via `apt-get install -t bookworm-backports` di chroot hook (menghindari konflik dependensi pin), selalu mem-build ulang binary terbaru saat membuat ISO, memuat modul `nf_conntrack`, serta menambahkan tuning `nf_conntrack_max=262144`, `tcp_syncookies=1`, `somaxconn=4096`, dan `netdev_max_backlog=16384`.
- **UI Panel Separation**: memisahkan panel *Local DNS Host Overrides* dari *DNS Resolver & Forwarders*.

---

## [v0.5.1] — 2026-12-16

### Added
- **Toggle Enable/Disable Rule**: tombol *Enable/Disable* per rule di Firewall Policies (`PUT /api/v1/policies/{id}/toggle`) dan Port Forwarding DNAT (`PUT /api/v1/nat/{id}/toggle`).
- **Power Control Appliance**: tombol **Reboot** & **Shutdown** appliance (`POST /api/v1/system/power`) dengan dialog konfirmasi dan audit logging di menu *System, Users & Audit*.
- **Quick Table Filters**: kotak filter pencarian cepat di tabel *Firewall Policies*, *Administrator Audit Trail*, dan *Active DHCP Leases*.

### Fixed
- **GitHub Self-Update Rate-Limit Fallback (`update.go`)**: otomatis fallback ke redirect `/releases/latest` (tanpa API rate limit) jika `api.github.com` mengembalikan HTTP `403`/`429`.

---

## [v0.5.0] — 2026-12-16

### Added
- **Dashboard Overview Lengkap & Micro-Interaksi**: panel *Host System Resources* (CPU %, Load Avg, RAM Host, Root Disk `/` dengan progress bar animasi), kartu status *Interfaces & Zone*, *Top Talkers & Protocol Breakdown* (`TCP`/`UDP`/`ICMP`), *Security & Recent Drops*, pulse indicator live, serta transisi tab halus (`fade-slide`).
- **Halaman About & Updates (`AboutPanel.vue`)**: menampilkan versi GateOS, commit, build date, distro Linux, kernel, CPU, RAM, uptime, dan config SHA-256.
- **Self-Update dari GitHub Releases**: endpoint `GET /api/v1/system/update/check` dan `POST /api/v1/system/update/apply` untuk cek rilis terbaru, unduh binary `gateosd-<os>-<arch>`, verifikasi ELF + SHA-256, ganti binary atomik, dan restart `gateosd`.
- **GitHub Actions Release Workflow (`.github/workflows/release.yml`)**: build otomatis `gateosd-linux-amd64`, `gateosd-linux-arm64`, dan `checksums.txt` saat tag `v*` di-push.
- **Pagination Reusable (`Pagination.vue`)**: kontrol halaman (`10 / 25 / 50` baris, `Prev` / `Next`) pada tabel *Administrator Audit Trail*, *Connection Tracking*, *Firewall Event Logs*, *Firewall Policies*, *System Listening Ports*, dan *Active DHCP Leases*.
- **Active DHCP Leases & Local DNS Host Overrides**: endpoint `GET /api/v1/services/dhcp/leases` dan tabel perangkat terhubung di menu *DHCP & DNS Services*, plus form pemetaan domain lokal (`proxmox.lan → IP`) ke `dnsmasq`.
- **Configuration Backup & Restore UI**: tombol *Download Backup (.json)* dan *Restore from File* (mendukung signed bundle SHA-256) di menu *System, Users & Audit*.
- **Browser Tab Favicon (`favicon.svg`)**: ikon perisai GateOS pada tab browser.
- **Panduan Inline & Priority Policy**: input `Priority` pada Firewall Policies serta info cara blokir IP/domain, bypass DNS ISP ("Internet Positif") dengan `no-resolv` + forwarder (`1.1.1.1`, `9.9.9.9`, atau `127.0.0.1#5353`), dan pengingat policy `WAN → LAN` untuk DNAT.

### Fixed
- **UI Spacing (`tab-stack`)**: memulihkan jarak vertikal antar-panel pada transisi tab.
- **Threat Intelligence Feeds**: mengganti URL feed URLhaus yang sudah retired (`HTTP 410`) ke `urlhaus-filter-hosts.txt`.
- **Network Apply (`systemd-networkd`)**: memastikan `/etc/network/interfaces` tidak bentrok saat perubahan IP statis/DHCP diterapkan dari Web UI.

---

## [v0.4.0] — 2026-12-15

### Added
- **Debian Bookworm ISO Builder (`deploy/debian/build-iso.sh`)**: dukungan build `.iso` installer secara otomatis melalui container `debian:bookworm` saat dijalankan di Ubuntu/Linux non-Debian, lengkap dengan paket `sudo` dan `openssh-server`.
- **Live Telemetry & Host Inspection**: grafik traffic RX/TX real-time via WebSocket, daftar *System Listening Ports* dengan tombol *Use in DNAT*, tampilan IP DHCP aktif pada tabel interface, serta kontrol status SSH & SNMP.
- **Integrasi Linux PAM Users**: daftar user Linux dan manajemen user langsung di menu *Users & RBAC*.

### Fixed
- **1-NIC First-Boot Lockout**: mencegah lockout SSH/Web UI pada appliance dengan 1 interface (`port1` di-set `LAN` dengan default accept + management access), serta melewati pool `dnsmasq` untuk interface yang belum ter-bind.
- **UI Null Safety**: mencegah error saat `wan_members` atau `nics` bernilai `null`.

---

## [v0.1.0] — Tahap Perancangan Awal

### Added
- Inisiasi struktur dokumentasi proyek di folder `docs/`:
  - `readme.md`, `prd.md`, `architecture.md`, `DESIGN.md`
  - `diagram.md`, `flowchart.md`
  - `database.md`, `api.md`, `rules.md`
  - `docker.md`, `deployment.md`, `user_guide.md`
