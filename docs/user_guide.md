# Panduan Pengguna Awal — GateOS

Panduan ini menjelaskan langkah pertama setelah menginstal atau menyalakan GateOS untuk pertama kali.

## 1. First-Boot & Deteksi NIC Otomatis
Saat pertama kali menyala, GateOS memindai port Ethernet fisik yang terpasang di `/sys/class/net` dan memetakannya menjadi `port1`, `port2`, dst.:

- **Mode 2+ NIC (Gateway):**
  - `port1` dikonfigurasi sebagai **WAN** (DHCP Client).
  - `port2` dikonfigurasi sebagai **LAN** (`10.10.1.1/24` + DHCP Server `10.10.1.100–10.10.1.200`).
- **Mode 1 NIC (Single-Interface / Lab VM):**
  - `port1` otomatis tetap berada di zona **LAN** (DHCP Client) dengan akses manajemen terbuka agar Web UI (`:8443`) dan SSH tidak terkunci saat boot pertama.

## 2. Mengubah Assignment Port via Console TUI
Jika posisi kabel `WAN` dan `LAN` tertukar, Anda bisa mengaturnya langsung dari layar monitor / serial console:
1. Jalankan `gateos-tui` pada console lokal.
2. Sistem menampilkan daftar port beserta status link (`UP`/`DOWN`) dan driver NIC.
3. Atur port `WAN` dan `LAN`, lalu simpan.

## 3. Akses Web UI & Autentikasi (Tanpa Default Password Hardcoded)
1. Hubungkan PC Anda ke jaringan `LAN` (atau cek IP `port1` pada mode 1 NIC).
2. Buka browser dan akses: **`https://<ip-gateos>:8443`**
3. **Autentikasi:**
   - **Appliance / ISO Debian (PAM aktif):** Login menggunakan username & password user Linux yang tergabung dalam grup `gateos-admin` (atau `root`), yang dibuat saat instalasi Debian.
   - **Mode Standalone / Non-PAM:** Pada akses pertama tanpa user lokal, Web UI menampilkan halaman **Initial Administrator Setup** untuk membuat akun admin pertama Anda (tidak ada password default bawaan yang di-hardcode).

## 4. Membuat Firewall Policy & Safe Apply
Secara default, trafik `LAN → WAN` diizinkan agar client bisa mengakses internet, sedangkan trafik masuk dari `WAN` ditolak (*deny-by-default*).

1. Masuk ke menu **Firewall & NAT**.
2. Isi form **Add Policy** (atau gunakan panel **Quick Block Client Internet** untuk memblokir IP PC tertentu dalam 1 klik).
3. Klik **Add Policy** (perubahan masuk ke status *staged*, ditandai badge **`Staged changes`** di kanan atas).
4. Klik **Apply Changes** di kanan atas.
5. Klik **Confirm** dalam waktu 60 detik untuk mengunci perubahan secara permanen (jika akses terputus, sistem otomatis *rollback* ke aturan sebelumnya).
