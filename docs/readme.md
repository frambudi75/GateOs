# GateOS — Linux-Based Next-Gen Firewall OS

> **Status:** Tahap Perancangan Awal (Dokumentasi & Arsitektur)  
> **Working Name:** GateOS (dapat diubah sesuai kebutuhan)

GateOS adalah sistem operasi firewall berbasis **Linux (Debian Minimal)** yang menggabungkan kekuatan dan fleksibilitas kernel Linux (dukungan NIC/driver luas, `nftables`, WireGuard, FRR) dengan kemudahan konfigurasi **zone-based policy** ala FortiGate dan **Web UI modern** yang ringan.

## Tujuan Utama
- **Mudah Dikonfigurasi:** Abstraksi konfigurasi jaringan (`port1/WAN`, `port2/LAN`) dan firewall berbasis Zone & Policy, tanpa perlu menulis aturan `nftables` secara manual.
- **Kuat & Aman:** Berbasis `nftables` atomic ruleset, auto-rollback untuk mencegah lockout, serta dukungan VPN (WireGuard/IPsec) dan IDS/IPS (Suricata).
- **Hardware-Friendly:** Berjalan di atas kernel Linux 6.x+ sehingga mendukung berbagai NIC Ethernet 1G/2.5G/10G (Intel, Realtek, Mellanox, virtio).
- **API-First & GitOps Ready:** Semua konfigurasi disimpan dalam format terstruktur (YAML/SQLite) dan dikelola melalui REST API yang sama oleh Web UI maupun CLI.

## Peta Dokumentasi

| Dokumen | Deskripsi |
| --- | --- |
| [prd.md](prd.md) | Product Requirements Document: visi, target pengguna, fitur MVP, dan roadmap |
| [architecture.md](architecture.md) | Arsitektur sistem, komponen control plane & data plane, serta tech stack |
| [DESIGN.md](DESIGN.md) | Prinsip desain UI/UX, CLI, dan skema konfigurasi |
| [diagram.md](diagram.md) | Diagram arsitektur, packet flow, dan topologi jaringan |
| [flowchart.md](flowchart.md) | Alur boot, deteksi NIC, apply config, dan mekanisme auto-rollback |
| [database.md](database.md) | Skema penyimpanan konfigurasi (SQLite/YAML) dan log |
| [api.md](api.md) | Spesifikasi REST API & WebSocket untuk Web UI dan CLI |
| [rules.md](rules.md) | Model firewall policy, zone, NAT, dan konversi ke `nftables` |
| [docker.md](docker.md) | Panduan simulasi & development menggunakan Docker / Linux container |
| [deployment.md](deployment.md) | Panduan build ISO/image Debian & instalasi ke bare-metal/VM |
| [user_guide.md](user_guide.md) | Panduan awal pengguna (first-boot wizard, setup WAN/LAN, rule dasar) |
| [changelog.md](changelog.md) | Catatan perubahan proyek |
