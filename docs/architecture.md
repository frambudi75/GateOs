# Arsitektur Sistem — GateOS

GateOS memisahkan **Data Plane** (kernel Linux yang memproses paket jaringan secara cepat) dari **Control Plane** (`gateosd`, daemon manajemen, validasi, dan API).

## 1. Tech Stack Aktif (`v0.5.1`)

| Lapisan | Teknologi Aktif | Peran di GateOS |
| --- | --- | --- |
| **Base OS** | Debian 12 (Bookworm) | Kernel Linux 6.1+, dukungan driver NIC luas, ekosistem paket stabil |
| **Packet Filter & NAT** | `nftables` (`inet` dual-stack + `ip nat`) | Atomic ruleset replacement, zone-based policy, DNAT/SNAT, threat set |
| **Control Plane Daemon** | **Go** (`cmd/gateosd`) | Single static binary (`CGO_ENABLED=0`), REST + WebSocket API, renderer, executor |
| **Network Config** | `systemd-networkd` + `sysfs` discovery | Pengelolaan IP statis/DHCP, VLAN 802.1Q, static routing, PBR |
| **DNS & DHCP** | `dnsmasq` | DHCP server pools, active leases, DNS forwarder (`no-resolv`), DNS sinkhole & local overrides |
| **IDS / IPS** | `Suricata` (Emerging Threats Open) | Inspeksi paket di gateway (`af-packet` IDS atau `nfqueue` IPS), output `eve.json` |
| **VPN** | WireGuard (`wg-quick@wg0`) + `strongSwan` (`swanctl.conf`) | Tunnel site-to-site dan client-to-site |
| **High Availability** | `keepalived` | VRRP virtual IP failover |
| **Config & State Store** | JSON (`/var/lib/gateos/config.json`) + JSONL Audit Log | Staged/rollback snapshots (`.staged.json`, `.rollback.json`), SHA-256 backup bundle |
| **Web UI** | **Vue 3 + TypeScript + Vite** (`internal/web/dist`) | Di-embed langsung ke dalam binary `gateosd` via `go:embed` |

## 2. Komponen Utama

### A. Control Plane (`gateosd`)
Satu service utama (`systemd`) yang bertanggung jawab atas:
1. **Config Store:** Membaca dan menyimpan *Single Source of Truth* di `/var/lib/gateos/config.json` (plus `/var/lib/gateos/users.json` bila tidak memakai PAM, dan `/var/lib/gateos/audit.jsonl`).
2. **Hardware Discovery (`internal/discovery`):** Membaca `/sys/class/net`, MAC address, driver, dan link state untuk memetakan NIC fisik ke nama logis (`port1`, `port2`, ...).
3. **Config Compiler / Renderer (`internal/renderer`):** Menghasilkan konfigurasi target untuk `nftables.conf`, `systemd-networkd`, `dnsmasq.conf`, `suricata.yaml`, `wg0.conf`, `swanctl.conf`, `snmpd.conf`, `timesyncd.conf`, dan `keepalived.conf`.
4. **Transaction & Rollback Manager (`internal/executor`):** Menjalankan validasi `ValidateFirewall` + `nft -c -f` sebelum apply, menyimpan snapshot rollback, dan menjalankan auto-rollback 60 detik (serta `gateos-watchdog.timer`) jika konfirmasi tidak diterima.
5. **REST API, WebSocket & Self-Updater (`internal/api`):** Melayani Web UI, stream telemetri real-time (`/api/v1/monitor/ws`), dan update binary langsung dari GitHub Releases.

### B. Data Plane (Linux Kernel)
- Semua forwarding paket tetap ditangani langsung oleh kernel Linux (`net.ipv4.ip_forward=1`, `nftables` hooks, WireGuard kernel module, `conntrack`).
- Control plane bekerja *out-of-band*, sehingga restart `gateosd` tidak memutus koneksi jaringan yang sedang berjalan.

### C. Management Interfaces
- **Web UI:** Akses utama admin melalui HTTPS (port `8443`).
- **Console TUI (`gateos-tui`):** Menu interaktif di layar monitor/serial console untuk assign interface awal, melihat status port, dan recovery.
- **Recovery Mode (`gateosd -recover`):** Reset aman ke konfigurasi manajemen bawaan melalui console lokal.
