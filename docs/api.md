# Spesifikasi REST API — GateOS (`gateosd`)

Web UI & API berjalan di `https://<lan-ip>:8443/api/v1` (HTTPS dengan session cookie `HttpOnly` / Bearer token).  
Loopback TUI berjalan di `http://127.0.0.1:8080/api/v1` (khusus localhost, tanpa auth).

## 1. Kesehatan & Autentikasi
- `GET /api/v1/health` — Status service (`{"status":"ok","service":"gateosd"}`).
- `POST /api/v1/auth/login` — Login (PAM grup `root`/`sudo`/`gateos-admin` di Linux, dev fallback di Windows).
- `POST /api/v1/auth/logout` — Hapus session.
- `GET /api/v1/auth/status` — Status autentikasi saat ini.

## 2. Hardware, Interfaces & VLAN
- `GET /api/v1/nics` — Scan NIC fisik dari `/sys/class/net`.
- `PUT /api/v1/interfaces/{id}` — Update `zone`, `mode`, `ip_cidr`, `gateway`.
- `DELETE /api/v1/interfaces/{id}` — Hapus sub-interface VLAN (`vlan_id > 0`).
- `POST /api/v1/interfaces/vlan` — Buat VLAN 802.1Q baru.

## 3. Policies & NAT
- `POST /api/v1/policies` — Tambah firewall policy.
- `DELETE /api/v1/policies/{id}` — Hapus firewall policy.
- `POST /api/v1/nat` — Tambah aturan Destination NAT (Port Forwarding).
- `DELETE /api/v1/nat/{id}` — Hapus aturan NAT.

## 4. Threat Filter, VPN & System
- `PUT /api/v1/security/filter` — Update pengaturan Threat & DNS Filter.
- `GET /api/v1/security/feeds` — Lihat status & jumlah entri feed terakhir.
- `POST /api/v1/security/feeds/update` — Unduh feed & muat ulang `threat_ips_v4` di `nftables`.
- `PUT /api/v1/vpn/wireguard` — Simpan konfigurasi WireGuard.
- `POST /api/v1/vpn/wireguard/keygen` — Generate keypair Curve25519 server.
- `POST /api/v1/vpn/wireguard/client` — Provision peer + generate `.conf` client.
- `DELETE /api/v1/vpn/wireguard/peers/{name}` — Hapus peer WireGuard.
- `PUT /api/v1/system/settings` — Update `hostname`, `timezone`, `ntp_servers`, dan `snmp`.
- `GET /api/v1/monitor/overview` — Telemetri host, counter `/proc/net/dev`, dan jumlah `conntrack`.

## 5. Transaksi Konfigurasi & Rollback
- `GET /api/v1/config` — Ambil seluruh `config.json` aktif.
- `POST /api/v1/config/render` — Preview hasil render `nftables.conf`, `dnsmasq.conf`, `networkd`, `wg0.conf`, `snmpd.conf`, `timesyncd.conf`.
- `POST /api/v1/config/apply` — Validasi & terapkan semua config + mulai timer auto-rollback 60s.
- `POST /api/v1/config/confirm` — Konfirmasi perubahan (batalkan timer rollback).
- `POST /api/v1/config/rollback` — Kembalikan snapshot sebelumnya secara manual.
- `GET /api/v1/config/status` — Status timer konfirmasi/rollback.
