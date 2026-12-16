# Spesifikasi REST API — GateOS (`gateosd`)

Web UI & API berjalan di `https://<lan-ip>:8443/api/v1` (HTTPS dengan session cookie `HttpOnly; SameSite=Strict` + header `X-CSRF-Token` untuk request mutasi).  
Loopback TUI berjalan di `http://127.0.0.1:8080/api/v1` (khusus localhost, tanpa auth).

## 1. Kesehatan, Autentikasi & RBAC
- `GET /api/v1/health` — Status service (`{"status":"ok","service":"gateosd"}`).
- `POST /api/v1/auth/setup` — Initial Administrator Setup (hanya aktif saat mode non-PAM dan belum ada user lokal).
- `POST /api/v1/auth/login` — Login (Linux PAM grup `root`/`sudo`/`gateos-admin`, atau local PBKDF2 user).
- `POST /api/v1/auth/logout` — Hapus session.
- `GET /api/v1/auth/status` — Status autentikasi, role, dan `csrf_token`.
- `GET /api/v1/users` — Daftar user lokal & user Linux PAM.
- `POST /api/v1/users` — Tambah/ubah user (`admin` / `viewer`).
- `DELETE /api/v1/users/{username}` — Hapus user.
- `GET /api/v1/audit?limit=100` — Ambil entri JSONL Administrator Audit Trail.

## 2. Hardware, Interfaces, VLAN & Routing
- `GET /api/v1/nics` — Scan NIC fisik dari `/sys/class/net` (beserta MAC, driver, link state, dan IP aktif).
- `PUT /api/v1/interfaces/{id}` — Update `zone`, `mode`, `ip_cidr`, `gateway`, `mtu`, `wan_priority`, `wan_weight`.
- `POST /api/v1/interfaces/vlan` — Buat VLAN 802.1Q baru.
- `DELETE /api/v1/interfaces/{id}` — Hapus sub-interface VLAN (`vlan_id > 0`).
- `POST /api/v1/routes` / `DELETE /api/v1/routes/{id}` — Static routing.
- `POST /api/v1/routing/policy` / `DELETE /api/v1/routing/policy/{id}` — Policy-Based Routing (PBR).
- `GET /api/v1/network/multiwan` — Status interface & priority Multi-WAN.

## 3. Firewall Policies & NAT
- `POST /api/v1/policies` — Tambah firewall policy (`priority`, `src_zone`, `dst_zone`, `src_addr`, `dst_addr`, `protocol`, `ports`, `action`, `nat`, `log`).
- `PUT /api/v1/policies/{id}/toggle` — Aktifkan / nonaktifkan firewall policy sementara.
- `DELETE /api/v1/policies/{id}` — Hapus firewall policy.
- `POST /api/v1/nat` — Tambah aturan Destination NAT (Port Forwarding).
- `PUT /api/v1/nat/{id}/toggle` — Aktifkan / nonaktifkan aturan DNAT.
- `DELETE /api/v1/nat/{id}` — Hapus aturan NAT.

## 4. Threat Intelligence, Suricata IDS/IPS & VPN
- `PUT /api/v1/security/filter` — Update pengaturan Threat & DNS Filter (`custom_blocked`, malware/phishing/ads, `ip_threat_feed`).
- `GET /api/v1/security/feeds` — Status & jumlah entri feed terakhir.
- `POST /api/v1/security/feeds/update` — Unduh feed & muat ulang `threat_ips_v4` di `nftables`.
- `PUT /api/v1/security/ids` — Simpan konfigurasi Suricata IDS/IPS (`enabled`, `mode: ids|ips`, `nfqueue_num`).
- `POST /api/v1/security/ids/update` — Unduh ruleset **Emerging Threats Open** ke `/var/lib/suricata/rules/suricata.rules` dan reload `suricata`.
- `GET /api/v1/security/events?limit=100` — Ambil alert keamanan dari Suricata (`eve.json`) dan `GATEOS-THREAT-DROP`.
- `PUT /api/v1/vpn/wireguard` — Simpan konfigurasi WireGuard.
- `POST /api/v1/vpn/wireguard/keygen` — Generate keypair Curve25519 server.
- `POST /api/v1/vpn/wireguard/client` — Provision peer + generate `.conf` client.
- `DELETE /api/v1/vpn/wireguard/peers/{name}` — Hapus peer WireGuard.
- `PUT /api/v1/vpn/ipsec` — Simpan konfigurasi IPsec IKEv2 (`swanctl.conf`).

## 5. DHCP & DNS Services
- `GET /api/v1/services/dhcp/leases` — Daftar client aktif dari `/var/lib/misc/dnsmasq.leases`.
- `PUT /api/v1/services/dhcp/{interface_id}` / `DELETE /api/v1/services/dhcp/{interface_id}` — Kelola DHCP server pool.
- `PUT /api/v1/services/dns` — Kelola `local_domain`, `upstream_servers`, dan `custom_records` (Local DNS Host Overrides).

## 6. Monitoring, Diagnostics & System Management
- `GET /api/v1/monitor/overview` — Telemetri host (CPU %, load average, RAM host, disk `/`, uptime), counter `/proc/net/dev`, dan jumlah `conntrack`.
- `GET /api/v1/monitor/conntrack?limit=100` — Daftar sesi aktif netfilter `conntrack`.
- `GET /api/v1/monitor/firewall-logs?limit=100` — Event log kernel `nftables`.
- `GET /api/v1/monitor/listening-ports` — Socket TCP/UDP yang sedang listening di host.
- `GET /api/v1/monitor/ws` — Stream WebSocket telemetri real-time + `apply_status`.
- `POST /api/v1/diagnostics` — Jalankan `ping` atau `dns` lookup tervalidasi.
- `PUT /api/v1/system/settings` — Update `hostname`, `timezone`, `ntp_servers`, `snmp`, dan `ssh`.
- `GET /api/v1/system/hardware` — Informasi arsitektur, CPU, dan NIC terdeteksi.
- `GET /api/v1/system/version` — Versi GateOS, commit, build date, distro, kernel, CPU, RAM, uptime, dan config SHA-256.
- `GET /api/v1/system/status` — Ringkasan versi, overview, dan status systemd service (`gateosd`, `nftables`, `dnsmasq`, `suricata`, dll.).
- `GET /api/v1/system/update/check` — Cek rilis terbaru di GitHub Releases (dengan fallback bebas rate-limit).
- `POST /api/v1/system/update/apply` — Unduh binary rilis, verifikasi ELF + SHA-256, ganti binary atomik, dan restart `gateosd`.
- `POST /api/v1/system/power` — Jalankan `reboot` atau `shutdown` appliance.
- `GET /api/v1/system/backup` / `POST /api/v1/system/restore` — Unduh & restore bundle backup konfigurasi ber-checksum SHA-256.
- `PUT /api/v1/system/ha` — Konfigurasi VRRP High Availability (`keepalived`).
- `PUT /api/v1/system/controller` / `GET /api/v1/system/node-status` — Konfigurasi & status node untuk manajemen terpusat.

## 7. Transaksi Konfigurasi & Safe Apply
- `GET /api/v1/config` — Ambil `config.json` aktif (secret disamarkan untuk role `viewer`).
- `GET /api/v1/config/export` / `POST /api/v1/config/import` — Export / import JSON konfigurasi.
- `POST /api/v1/config/render` — Preview hasil render `nftables.conf`, `dnsmasq.conf`, `networkd`, `wg0.conf`, `snmpd.conf`, `timesyncd.conf`.
- `POST /api/v1/config/apply` — Validasi & terapkan config + mulai timer auto-rollback 60s.
- `POST /api/v1/config/confirm` — Konfirmasi perubahan dan simpan permanen ke `config.json`.
- `POST /api/v1/config/rollback` — Kembalikan snapshot sebelumnya secara manual.
- `GET /api/v1/config/status` — Status timer konfirmasi/rollback serta `has_staged_changes`.
