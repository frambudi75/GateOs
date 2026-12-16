# GateOS — Architecture Revision & Implementation Roadmap

**Dokumen:** Rencana Pengembangan Arsitektur dan Revisi Produk  
**Produk:** GateOS  
**Arah Produk:** Independent Network Security & Firewall Platform  
**Status:** Active Implementation (`v0.5.1` Beta)  
**Target:** Bare-metal appliance, mini PC, server rack, dan virtual machine

---

## 1. Visi dan Identitas Produk

GateOS dikembangkan sebagai sistem operasi firewall dan network security dengan identitas produk sendiri.

GateOS tidak bertujuan menjadi tiruan pfSense, OPNsense, atau FortiGate. Produk tersebut dapat menjadi referensi dari sisi kapabilitas, tetapi GateOS harus memiliki pendekatan arsitektur, desain antarmuka, dan pengalaman operasional yang khas.

### Keputusan utama

| Area | Keputusan |
|---|---|
| Target perangkat | Multi-platform hardware |
| Arsitektur CPU | x86_64 dan ARM64 sebagai target pengembangan |
| Deployment | Bare-metal, mini PC, rack server, VM |
| Backend | Go |
| Frontend | Modern SPA |
| Frontend stack | Vue 3 + TypeScript |
| Firewall engine | Linux nftables |
| Network management | systemd-networkd |
| DNS & DHCP | dnsmasq |
| VPN | WireGuard |
| API | REST API + WebSocket |
| Identitas produk | Independent enterprise brand |

**Prinsip:** GateOS harus memiliki kemampuan beradaptasi dengan berbagai perangkat tanpa mengorbankan konsistensi fitur dan keamanan.

Catatan: dukungan perangkat tidak berarti semua NIC dan platform langsung kompatibel. Perlu ada hardware compatibility testing dan daftar perangkat yang telah divalidasi.

---

## 2. Revisi Arsitektur Sistem

Arsitektur GateOS perlu dipisahkan menjadi beberapa lapisan agar pengembangan fitur tidak saling mengganggu.

### 2.1 High-Level Architecture

```text
                 GATEOS MANAGEMENT UI
                 Vue 3 + TypeScript
                          |
                     HTTPS / WSS
                          |
                    REST API Layer
                          |
                   Authentication
                          |
                  GATEOS CONTROL PLANE
                          |
        +-----------------+-----------------+
        |                 |                 |
   Network Manager   Firewall Manager   VPN Manager
        |                 |                 |
   Interface/VLAN     nftables Engine    WireGuard
        |                 |                 |
        +-----------------+-----------------+
                          |
                  Linux Network Stack
                          |
                  Physical / Virtual NIC
```

### 2.2 Control Plane

Control Plane bertanggung jawab mengelola konfigurasi dan kebijakan sistem.

Komponen utama:

- Network Configuration Manager
- Firewall Policy Manager
- NAT Manager
- DHCP & DNS Manager
- VPN Manager
- User & Access Manager
- System Configuration Manager
- Monitoring & Telemetry Manager
- Configuration Backup & Restore

Control Plane tidak boleh mengubah konfigurasi sistem secara sembarangan. Setiap perubahan harus melewati validasi sebelum diterapkan.

### 2.3 Data Plane

Data Plane menangani lalu lintas jaringan secara langsung.

Komponen utama:

- Linux Kernel Networking
- nftables
- Connection Tracking
- Routing & Forwarding
- NAT
- VLAN
- Network Interface
- WireGuard

Prinsip desain:

- Pemrosesan trafik tetap dilakukan oleh kernel.
- Go bertindak sebagai pengelola konfigurasi dan kebijakan.
- Jangan memindahkan packet forwarding ke proses aplikasi Go.
- Perubahan konfigurasi harus dapat diterapkan secara terkontrol dan dapat dipulihkan.

### 2.4 Hardware Abstraction Layer

GateOS perlu memiliki lapisan abstraksi perangkat keras.

Fungsinya:

- Deteksi network interface.
- Identifikasi MAC address.
- Informasi driver dan link state.
- Identifikasi kecepatan interface.
- Pemetaan physical interface ke logical interface.
- Dukungan interface virtual dan VLAN.
- Pemeriksaan kompatibilitas hardware.

Hindari mengikat konfigurasi hanya pada nama interface seperti `eth0` atau `ens18`.

Gunakan identitas interface yang stabil dan pemetaan logical port agar konfigurasi tidak berubah ketika urutan NIC berubah.

---

## 3. Revisi Struktur Project

Struktur project perlu mendukung pemisahan komponen dan pengembangan jangka panjang.

Struktur aktual repository (`v0.5.1`):

```text
GateOs/
├── cmd/
│   ├── gateosd/             # Control plane daemon + embedded Web UI
│   └── gateos-tui/          # Loopback console TUI
│
├── internal/
│   ├── api/                 # REST API, WebSocket, RBAC, CSRF, self-updater
│   ├── audit/               # Immutable JSONL audit trail
│   ├── auth/                # PAM + PBKDF2 + SHA-256 session store
│   ├── config/              # Single-source JSON config schema & defaults
│   ├── discovery/           # Linux sysfs NIC discovery & MAC binding
│   ├── executor/            # Transactional Safe Apply + rollback watchdog
│   ├── feeds/               # Threat intelligence feed downloader
│   ├── monitor/             # Host CPU/RAM/disk, conntrack, logs, Suricata EVE
│   ├── renderer/            # nftables, networkd, dnsmasq, WireGuard, Suricata
│   ├── tlsutil/             # Self-signed HTTPS cert generator
│   ├── version/             # Build-time version/commit/repo metadata
│   ├── vpn/                 # WireGuard keygen & peer provisioning
│   └── web/                 # go:embed static bundle (dist/)
│
├── frontend/                # Vue 3 + TypeScript + Vite SPA
├── deploy/
│   └── debian/              # build-iso.sh, install.sh, systemd units, sysctl
├── docs/                    # Architecture, API, Deployment, Security, Roadmap
├── scripts/                 # build-release.sh, generate-vm-images.sh
├── go.mod
└── README.md
```

---

## 4. Modern Frontend & Design Identity

GateOS harus memiliki desain antarmuka yang terlihat seperti produk network security profesional.

### Design Direction

**Karakter desain:**

- Modern enterprise networking.
- Minimalis dan informatif.
- Tegas, konsisten, dan mudah dibaca.
- Fokus pada informasi operasional.
- Tidak menggunakan dekorasi berlebihan.
- Tidak terlihat seperti template dashboard generik.

### Rekomendasi visual

| Elemen | Rekomendasi |
|---|---|
| Primary background | Deep navy / charcoal |
| Accent | Electric blue / cyan |
| Typography | Inter |
| Layout | Compact sidebar + workspace |
| Cards | Hanya untuk informasi penting |
| Charts | Network traffic dan system metrics |
| Tables | Padat, informatif, dan mudah difilter |
| Status | Konsisten untuk online, warning, error |

### Struktur menu utama

1. Overview
2. Network
   - Interfaces
   - VLAN
   - Routing
   - Multi-WAN
3. Firewall
   - Policies
   - NAT
   - Aliases
   - Connection Tracking
4. Security
   - Threat Intelligence
   - DNS Filtering
   - Security Events
5. VPN
   - WireGuard
   - VPN Peers
6. Services
   - DHCP
   - DNS
7. Monitoring
   - Traffic
   - System
   - Logs
8. System
   - Users
   - Backup & Restore
   - Updates
   - Hardware
   - Settings

Menu dapat dikembangkan bertahap. Jangan menampilkan seluruh modul sebagai fitur aktif sebelum implementasinya siap.

---

## 5. Security & Configuration Reliability

Keamanan harus menjadi bagian dari arsitektur inti, bukan fitur tambahan.

### 5.1 Authentication & Authorization

Implementasi yang perlu diprioritaskan:

- Tidak menggunakan kredensial default yang sama pada instalasi produksi.
- Initial setup wajib membuat password administrator.
- Session expiration.
- Rate limiting untuk autentikasi.
- CSRF protection.
- Secure cookie.
- Role-Based Access Control (RBAC).
- Audit log untuk aktivitas administrator.
- Pengelolaan sertifikat HTTPS.

### 5.2 Safe Apply & Configuration Rollback

Fitur Safe Apply perlu ditingkatkan menjadi mekanisme konfigurasi transaksional.

Alur yang direkomendasikan:

1. Administrator membuat perubahan.
2. GateOS melakukan validasi konfigurasi.
3. GateOS membuat snapshot konfigurasi aktif.
4. GateOS melakukan pre-check terhadap aturan firewall dan konfigurasi jaringan.
5. Perubahan diterapkan.
6. Sistem memeriksa konektivitas dan kesehatan layanan.
7. Administrator mengonfirmasi perubahan.
8. Jika gagal atau tidak dikonfirmasi, konfigurasi sebelumnya dipulihkan.

Rollback harus tetap bekerja ketika proses daemon mengalami crash atau perangkat reboot.

Gunakan mekanisme watchdog atau recovery service independen agar proses rollback tidak hanya bergantung pada proses utama GateOS.

### 5.3 Firewall Policy Engine

Fitur yang perlu diperkuat:

- Stateful firewall.
- Zone-based firewall.
- IPv4 dan IPv6.
- Source dan destination matching.
- Port dan protocol matching.
- Connection tracking.
- NAT dan port forwarding.
- Policy ordering.
- Policy validation.
- Atomic ruleset deployment.
- Rule logging.

Default security policy harus bersifat deny-by-default untuk trafik yang tidak diizinkan, dengan pengecualian yang eksplisit dan terdokumentasi untuk kebutuhan operasional.

---

## 6. Prioritas Implementasi

Pengembangan dilakukan secara bertahap. Fokus pertama bukan menambah sebanyak mungkin fitur, melainkan membangun fondasi yang stabil.

### P0 — Foundation & Security

**Prioritas tertinggi**

- [x] Audit arsitektur dan kode GateOS saat ini.
- [x] Pisahkan Control Plane dan Data Plane.
- [ ] Rapikan struktur project.
- [x] Implementasikan hardware abstraction.
- [x] Perkuat authentication dan session management.
- [x] Perbaiki Safe Apply dan persistent rollback.
- [x] Validasi firewall policy sebelum deployment.
- [x] Tambahkan automated test untuk firewall engine.
- [x] Tambahkan audit logging.

**Target:** Core system stabil dan aman untuk pengujian appliance.

### P1 — Network Management

- [x] Network interface management.
- [x] Logical port mapping.
- [x] VLAN management.
- [x] Static routing.
- [x] DHCP server management.
- [x] DNS management.
- [x] Multi-WAN foundation.
- [x] Network diagnostics.
- [x] Import/export konfigurasi.

**Target:** GateOS dapat digunakan sebagai router dan firewall dengan pengelolaan jaringan yang konsisten.

### P2 — Modern UI & Monitoring

- [x] Migrasi frontend ke Vue 3 + TypeScript.
- [x] Implementasi design system GateOS.
- [x] Dashboard overview.
- [x] Live interface monitoring.
- [x] Traffic statistics.
- [x] Firewall event logs.
- [x] Connection tracking view.
- [x] WebSocket telemetry.
- [x] Responsive management interface.

**Target:** Pengalaman administrasi modern dan nyaman digunakan.

### P3 — Advanced Network Security

- [x] Advanced firewall policies.
- [x] DNS filtering.
- [x] Threat intelligence feeds.
- [x] WireGuard management.
- [x] IPsec VPN.
- [x] Policy-based routing.
- [x] IDS/IPS integration.
- [x] Security event monitoring.

**Target:** Memperluas kemampuan GateOS sebagai platform network security.

### P4 — Appliance & Enterprise Readiness

- [x] Automated installation.
- [x] Hardware compatibility matrix.
- [x] x86_64 appliance image (verified on Proxmox VE / KVM).
- [ ] ARM64 hardware validation (cross-compile binary & ISO builder ready; live ARM64 hardware test pending).
- [x] VM image.
- [x] Configuration backup and restore.
- [x] Update management.
- [x] Recovery mode.
- [x] High Availability.
- [x] Centralized management.

**Target:** GateOS siap digunakan pada berbagai perangkat dan lingkungan operasional.

---

## 7. Testing & Quality Assurance

Setiap modul harus memiliki pengujian yang sesuai sebelum dinyatakan siap.

### Testing Matrix

| Area | Pengujian |
|---|---|
| Firewall | Rule validation, allow/deny, NAT |
| Network | Interface detection, VLAN, routing |
| Security | Authentication, RBAC, session |
| Recovery | Safe Apply, rollback, reboot |
| VPN | Peer connectivity, tunnel recovery |
| Hardware | NIC compatibility, link state |
| Frontend | UI interaction, API integration |
| System | Resource usage, service recovery |

### Platform Testing

Target pengujian:

- Debian-based VM.
- KVM/QEMU.
- VMware.
- Proxmox VE.
- Mini PC x86_64.
- Server x86_64.
- ARM64 development board atau server yang kompatibel.

Jangan menyatakan sebuah platform telah didukung secara resmi sebelum pengujian instalasi, networking, recovery, dan stabilitas selesai.

---

## 8. Prinsip Pengembangan GateOS

Semua pengembangan berikutnya harus mengikuti prinsip berikut:

1. **Security First** — Keamanan menjadi fondasi setiap fitur.
2. **Hardware Independent** — Tidak bergantung pada satu model perangkat.
3. **Modular Architecture** — Setiap komponen memiliki tanggung jawab jelas.
4. **Atomic Configuration** — Perubahan konfigurasi harus tervalidasi dan dapat dipulihkan.
5. **API-Driven** — Frontend berkomunikasi dengan backend melalui API yang terdefinisi.
6. **Operational Visibility** — Administrator dapat memahami kondisi sistem dengan cepat.
7. **No Feature Illusion** — Jangan menampilkan fitur sebagai aktif jika backend belum benar-benar mendukungnya.
8. **Test Before Release** — Setiap rilis harus melewati pengujian fungsional dan regresi.

---

## 9. Rekomendasi Urutan Eksekusi

Urutan kerja yang disarankan:

1. Audit implementasi GateOS saat ini.
2. Tetapkan arsitektur target dan kontrak antarmodul.
3. Perkuat firewall engine dan mekanisme Safe Apply.
4. Bangun hardware abstraction dan network management.
5. Rapikan authentication, authorization, dan audit logging.
6. Siapkan API contract untuk frontend.
7. Migrasikan frontend ke Vue 3 + TypeScript.
8. Bangun design system dan dashboard GateOS.
9. Tambahkan advanced security features.
10. Siapkan installer, appliance image, dan platform compatibility testing.

**Catatan penting:** Jangan melakukan rewrite total sekaligus. Pertahankan fitur yang sudah stabil, migrasikan secara bertahap, dan pastikan setiap perubahan memiliki test serta jalur rollback.

---

## 10. Definisi Keberhasilan

GateOS dapat dianggap mencapai fondasi produk yang matang apabila:

- Dapat diinstal pada beberapa jenis perangkat yang telah divalidasi.
- Interface jaringan dapat dikenali secara konsisten.
- Firewall policy diterapkan secara aman.
- Konfigurasi dapat dipulihkan setelah kegagalan.
- Administrator dapat mengelola sistem melalui Web UI modern.
- Monitoring memberikan informasi operasional yang akurat.
- Sistem memiliki dokumentasi dan automated test yang memadai.
- Setiap rilis dapat dipertanggungjawabkan melalui changelog dan pengujian.

**Product Direction:**

GateOS — Independent Network Security & Firewall Platform.

Dibangun dengan arsitektur modular, keamanan berlapis, dukungan multi-platform, dan pengalaman administrasi modern.





## 10. Next Engineering Priorities (`v0.5.x` → `v0.6.0`: Stabilization & Hardening)

Setelah P0–P3 selesai dan mayoritas P4 terimplementasi pada `v0.5.1`, fokus menuju **`v0.6.0`** adalah **Stabilization & Hardening** pada 4 pilar (tanpa menambah fitur generik baru):

1. **Reliability:** Memastikan *Safe Apply* dan anti-lockout tetap aman pada berbagai topologi (`1-NIC`, `2-NIC`, `VLAN`, `Multi-WAN`).
2. **Security:** Audit RBAC (`viewer` vs `admin`), redaksi secret, session security, dan rate-limiting API.
3. **Compatibility:** Validasi perangkat keras ARM64, driver NIC fisik (`igb`, `igc`, `ixgbe`, `r8169`), serta pengujian Multi-Node HA (`keepalived`) & tuning Suricata IPS (`nfqueue`).
4. **Recovery:** Backup binary `.bak` sebelum self-update, backup/restore config SHA-256, auto-rollback 60 detik, dan `gateosd -recover`.