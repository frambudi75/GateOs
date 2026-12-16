# Security Architecture & Threat Model — GateOS

## 1. Trust Boundaries
1. **WAN (Untrusted):** Default policy `drop` untuk seluruh paket masuk (*inbound* dan *forward*). Service manajemen (`:8443` Web UI, SSH) tidak dibuka dari WAN secara default.
2. **LAN / Management (Trusted with Auth):** Akses Web UI (`:8443` HTTPS) dan SSH; seluruh perubahan konfigurasi wajib melewati autentikasi, RBAC, dan CSRF protection.
3. **Loopback (`127.0.0.1:8080`):** Dikhususkan untuk `gateos-tui` pada console lokal fisik/serial.

## 2. Mitigasi Ancaman Utama

| Ancaman | Kontrol di GateOS |
| --- | --- |
| **Credential Brute-Force / Default Password** | Tidak ada hardcoded default password. Appliance menggunakan Linux PAM (`pamtester` + grup `gateos-admin`), sedangkan mode non-PAM mewajibkan *Initial Administrator Setup* dengan PBKDF2-HMAC-SHA256. |
| **Session Hijacking / CSRF** | Session token di-hash SHA-256 di disk, cookie `HttpOnly; SameSite=Strict`, serta header wajib `X-CSRF-Token` pada seluruh request mutasi (`POST`/`PUT`/`DELETE`). |
| **Privilege Escalation (Viewer)** | Middleware RBAC menolak seluruh request mutasi dari role `viewer` dan menyamarkan secret pada endpoint export/backup. |
| **Admin Lockout saat Salah Rule Firewall** | Proteksi anti-lockout zona manajemen + Safe Apply dengan `nft -c -f` dry-run dan auto-rollback 60 detik (termasuk `gateos-watchdog.timer` lintas reboot) + mode `gateosd -recover`. |
| **Command / Config Injection** | Tidak ada interpolasi shell bebas pada renderer; seluruh input divalidasi (`ValidateFirewall`, IP/CIDR, interface name, port range) sebelum ditulis ke file runtime. |
| **Supply-Chain Tampering saat Self-Update** | Endpoint `/api/v1/system/update/apply` hanya mengambil aset langsung dari repository resmi `frambudi75/GateOs`, memverifikasi magic bytes ELF Linux + ukuran minimum + checksum SHA-256 (`checksums.txt`) sebelum mengganti binary. |

## 3. Batasan yang Diketahui (Scope)
- **Traffic Lateral Sesama Subnet LAN:** Paket antar-PC dalam satu switch/subnet LAN tidak melewati gateway GateOS; gunakan segmentasi **VLAN** agar traffic antar-segmen diperiksa oleh `nftables` dan Suricata.
- **Payload Terenkripsi (TLS/HTTPS):** GateOS tidak melakukan *SSL/TLS Man-in-the-Middle decryption*; proteksi di layer ini mengandalkan DNS sinkhole, IP blocklist, dan deteksi metadata/C2 oleh Suricata.
