# Spesifikasi REST API — GateOS (`gateosd`)

Semua manajemen (Web UI, Console TUI, dan `gatecli`) berkomunikasi melalui REST API di `https://<lan-ip>:8443/api/v1` (atau Unix socket lokal `/run/gateosd.sock` untuk CLI/TUI).

## 1. Autentikasi
- `POST /api/v1/auth/login` — Login dengan username/password, mengembalikan JWT / session cookie.
- `POST /api/v1/auth/logout` — Mengakhiri sesi.
- Header otorisasi: `Authorization: Bearer <token>` (mendukung API token untuk otomasi).

## 2. Hardware & Interfaces
- `GET /api/v1/system/hardware/nics` — Scan NIC fisik saat ini (nama OS, MAC, driver, link up/down, speed).
- `GET /api/v1/interfaces` — Daftar semua interface logis (`port1`, `port2`, VLAN, dll).
- `PUT /api/v1/interfaces/{id}` — Ubah IP, mode (`dhcp`/`static`), atau assign ke Zone.

## 3. Zones, Policies & NAT
- `GET /api/v1/zones` — Daftar zone dan interface anggotanya.
- `POST /api/v1/zones` — Buat zone baru (mis. `GUEST`, `IOT`).
- `GET /api/v1/policies` — Ambil daftar firewall policy terurut berdasarkan priority.
- `POST /api/v1/policies` — Tambah policy baru.
- `PUT /api/v1/policies/{id}` — Edit policy.
- `POST /api/v1/policies/reorder` — Ubah urutan prioritas policy.
- `GET /api/v1/nat` & `POST /api/v1/nat` — Kelola aturan Port Forwarding (DNAT).

## 4. Transaksi Config & Auto-Rollback
- `GET /api/v1/config/diff` — Lihat perbedaan antara *staged config* dan *active config*.
- `POST /api/v1/config/apply` — Validasi (`nft -c -f`) dan terapkan konfigurasi dengan timer rollback (default `60` detik).
- `POST /api/v1/config/confirm` — Konfirmasi bahwa koneksi aman setelah apply (membatalkan timer rollback).
- `POST /api/v1/config/rollback` — Kembalikan ke snapshot sebelumnya secara manual.
- `GET /api/v1/config/export` & `POST /api/v1/config/import` — Export/Import konfigurasi YAML.

## 5. Monitoring & Logs (Real-Time)
- `GET /api/v1/monitor/stats` — CPU, RAM, disk, dan throughput TX/RX per interface.
- `GET /api/v1/monitor/conntrack` — Daftar koneksi aktif di kernel.
- `WS /api/v1/ws/logs` — WebSocket stream untuk live firewall logs.
