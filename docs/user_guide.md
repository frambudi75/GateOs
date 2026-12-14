# Panduan Pengguna Awal — GateOS

Panduan ini menjelaskan langkah pertama setelah menginstal atau menyalakan GateOS untuk pertama kali.

## 1. First-Boot & Deteksi NIC Otomatis
Saat pertama kali menyala, GateOS akan memindai seluruh port Ethernet (NIC) yang terpasang dan menamainya secara berurutan sebagai `port1`, `port2`, `port3`, dst.

Jika Anda mencolokkan kabel ke port fisik:
- **`port1` (Default WAN):** Otomatis dikonfigurasi sebagai DHCP Client untuk mendapatkan IP dari modem/ISP.
- **`port2` (Default LAN):** Otomatis dikonfigurasi dengan IP statis `10.10.1.1/24` dan menjalankan DHCP Server (`10.10.1.100` – `10.10.1.200`).

## 2. Mengubah Assignment Port via Console TUI
Jika posisi kabel `WAN` dan `LAN` tertukar, Anda bisa mengaturnya langsung dari layar monitor / serial console:
1. Pada menu `GateOS Console`, pilih **`1) Assign Interfaces (WAN / LAN)`**.
2. Sistem akan menampilkan daftar port beserta status link (`UP`/`DOWN`), kecepatan (`1Gbps`/`2.5Gbps`), dan driver NIC-nya.
3. Pilih port mana yang menjadi `WAN` dan `LAN`, lalu simpan.

## 3. Akses Web UI
1. Hubungkan laptop/PC Anda ke port `LAN` (`port2`).
2. Pastikan PC Anda mendapatkan IP otomatis (DHCP) di subnet `10.10.1.x`.
3. Buka browser dan akses: **`https://10.10.1.1:8443`**
4. Login menggunakan kredensial default (wajib diganti pada login pertama).

## 4. Membuat Firewall Policy Pertama
Secara default, trafik `LAN -> WAN` sudah diizinkan agar Anda bisa langsung mengakses internet, sedangkan semua trafik masuk dari `WAN` diblokir.

Untuk menambah aturan baru (misal membuka akses ke server DMZ atau memblokir port tertentu):
1. Masuk ke menu **Policy & Objects -> Firewall Policies**.
2. Klik **Add Policy**.
3. Pilih **Source Zone**, **Destination Zone**, **Service** (mis. `HTTPS`), dan **Action** (`Accept` / `Drop`).
4. Klik **Apply Changes**.
5. Klik **Confirm** dalam waktu 60 detik untuk menyimpan perubahan secara permanen (jika akses terputus, sistem otomatis kembali ke aturan sebelumnya).
