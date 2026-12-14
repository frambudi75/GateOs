# Arsitektur Sistem — GateOS

GateOS memisahkan **Data Plane** (kernel Linux yang memproses paket jaringan secara cepat) dari **Control Plane** (daemon manajemen, validasi, dan API).

## 1. Tech Stack yang Direkomendasikan

| Lapisan | Teknologi | Alasan Pemilihan |
| --- | --- | --- |
| **Base OS** | Debian Minimal (Bookworm/Trixie) | Kernel Linux 6.x+ stabil, dukungan driver NIC luas, ekosistem paket matang |
| **Packet Filter & NAT** | `nftables` | Standar modern kernel Linux, mendukung *atomic ruleset replacement* |
| **Control Plane Daemon** | **Go** (alternatif: Rust) | Single binary, cepat, concurrency bagus, mudah berinteraksi dengan Netlink/DB/HTTP |
| **Network Config** | `systemd-networkd` / Netlink | Pengelolaan IP, VLAN, route, dan link state yang deterministik |
| **DNS & DHCP** | `dnsmasq` atau `unbound` + `kea-dhcp4` | Ringan, stabil, dan mudah di-generate konfigurasinya dari config pusat |
| **VPN** | WireGuard (kernel) + `strongSwan` | Performa tinggi dan standar industri |
| **Database Config** | SQLite + Export/Import YAML | Transaksional untuk API/UI, namun tetap mudah dibaca & di-backup sebagai YAML |
| **Web UI** | SvelteKit / React + Tailwind (served oleh Go binary) | Ringan, responsif, dan bisa di-embed langsung ke dalam binary control plane |

## 2. Komponen Utama

### A. Control Plane (`gateosd`)
Satu service utama yang berjalan sebagai systemd unit dan memiliki tanggung jawab:
1. **Config Store:** Membaca dan menyimpan *Single Source of Truth* (tidak ada edit manual file `/etc/nftables.conf` oleh user).
2. **Hardware Discovery:** Membaca `/sys/class/net`, PCI info, MAC address, dan `ethtool` untuk mengenali NIC fisik serta memetakannya ke nama logis (`port1`, `port2`, ...).
3. **Config Compiler / Renderer:** Mengubah konfigurasi high-level (Zone, Policy, NAT, Interface) menjadi konfigurasi rendah (`nftables` ruleset, file `.network`, `dnsmasq.conf`, `wg0.conf`).
4. **Transaction & Rollback Manager:** Menjalankan `nft -c -f` (dry-run check) sebelum apply, membuat snapshot konfigurasi sebelumnya, dan menjalankan timer auto-rollback jika konfirmasi UI tidak diterima.
5. **REST API & WebSocket:** Melayani Web UI, Console TUI, dan CLI lokal.

### B. Data Plane (Linux Kernel)
- Semua forwarding paket tetap ditangani langsung oleh kernel Linux (`net.ipv4.ip_forward=1`, `nftables` hooks, WireGuard kernel module, `conntrack`).
- Control plane tidak berada di jalur paket (*out-of-band*), sehingga jika daemon UI/API di-restart, koneksi jaringan yang sedang berjalan tidak terputus.

### C. Management Interfaces
- **Web UI:** Akses utama admin melalui HTTPS (port 443/8443).
- **Console TUI (`gateos-tui`):** Menu interaktif di layar monitor/serial console (mirip pfSense) untuk assign interface WAN/LAN awal, reset password, atau factory reset.
- **CLI (`gatecli`):** Tool baris perintah yang memanggil API lokal untuk otomasi dan troubleshooting.
