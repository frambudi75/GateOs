# Prinsip Desain & Pengalaman Pengguna — GateOS

## 1. Filosofi Desain: "Strong Core, Zero Friction"
1. **Abstraksi Hardware yang Konsisten:**  
   User tidak berurusan dengan nama interface acak seperti `enp3s0f1` atau `ens18`. Saat pertama boot, sistem memetakan setiap NIC fisik berdasarkan MAC address ke `port1`, `port2`, `port3`, dst., lengkap dengan label opsional (`WAN`, `LAN`, `DMZ`).
2. **Zone-Based Policy (Ala FortiGate):**  
   Aturan firewall tidak ditulis per-interface dengan syntax rumit, melainkan antar **Zone**:
   - `LAN -> WAN`: Allow (NAT Masquerade)
   - `WAN -> LAN`: Implicit Deny
   - `LAN -> DMZ`: Allow HTTP/HTTPS/SSH
3. **Safe by Default:**  
   - Trafik masuk dari `WAN` ke router maupun ke `LAN` secara default diblokir (*default deny*), kecuali koneksi balasan (`established,related`).
   - Akses Web UI & SSH hanya aktif di zone `LAN` secara default.
4. **Konfigurasi Deklaratif & Anti-Lockout:**  
   Setiap perubahan disimpan sebagai *staged config* terlebih dahulu, divalidasi, lalu diterapkan dengan mode *confirm-or-rollback* (60 detik).

## 2. Struktur Navigasi Web UI
- **Dashboard:** Status CPU/RAM, status link tiap `port`, grafik throughput real-time, top active sessions.
- **Network:**
  - *Interfaces:* Mapping fisik (`port1`..`portN`), IP/DHCP/PPPoE, VLAN, Bridge.
  - *Zones:* Pengelompokan interface ke Zone (`WAN`, `LAN`, `DMZ`, `VPN`).
  - *Routing:* Static routes, default gateway, Multi-WAN failover.
  - *DHCP & DNS:* Lease table, static DHCP mapping, DNS forwarder & custom host.
- **Policy & Objects:**
  - *Firewall Policies:* Tabel aturan berurutan (drag-and-drop priority) antar Zone.
  - *NAT / Port Forwarding:* DNAT, SNAT, 1:1 NAT.
  - *Address & Service Objects:* Alias IP/Subnet (mis. `Server_Web`, `Admin_PC`) dan grup port (`Web_Ports`).
- **VPN:** WireGuard peers/interfaces dan IPsec tunnels.
- **Logs & Monitor:** Live firewall log (`drop`/`accept`), active `conntrack` table, packet capture ringan.
- **System:** Backup/Restore YAML, update sistem, user & API token, reboot/shutdown.

## 3. Desain Console TUI (`gateos-tui`)
Ditampilkan di TTY1 / Serial Console setelah boot:
```text
GateOS v0.1 — Console Menu
--------------------------
Interfaces:
  port1 (enp1s0 | Intel I225-V | 2.5Gbps UP)   -> WAN (DHCP: 192.168.1.10)
  port2 (enp2s0 | Intel I225-V | 1Gbps UP)     -> LAN (Static: 10.10.1.1/24)

1) Assign Interfaces (WAN / LAN)
2) Set Interface IP Address
3) Reset Web UI Admin Password
4) Restore Factory Defaults
5) Open Diagnostic Shell
6) Reboot / Shutdown
```
