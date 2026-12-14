# Skema Database & Penyimpanan Konfigurasi — GateOS

GateOS menggunakan **SQLite** (`/var/lib/gateos/config.db`) sebagai penyimpanan transaksional utama agar Web UI dan API cepat dan aman dari race condition, serta mendukung **Export/Import YAML** untuk backup dan GitOps.

## 1. Tabel Utama (Konfigurasi)

### `interfaces`
Menyimpan mapping NIC fisik ke nama logis dan konfigurasi IP.
- `id` (TEXT PK): Nama logis (`port1`, `port2`, `vlan10`, `wg0`)
- `os_name` (TEXT): Nama interface kernel saat ini (`enp1s0`, `eth0`)
- `mac_address` (TEXT UNIQUE): MAC address fisik untuk binding permanen
- `driver` (TEXT): Nama driver kernel (`igc`, `r8169`, `virtio_net`)
- `zone_id` (TEXT FK -> `zones.id`): Zone tempat interface tergabung (`WAN`, `LAN`, `DMZ`)
- `mode` (TEXT): `dhcp` | `static` | `pppoe` | `disabled`
- `ip_cidr` (TEXT): Contoh `10.10.1.1/24`
- `gateway` (TEXT): Opsional untuk static WAN
- `mtu` (INTEGER): Default `1500`

### `zones`
- `id` (TEXT PK): `WAN`, `LAN`, `DMZ`, `VPN`
- `description` (TEXT)
- `default_input` (TEXT): `drop` | `accept` (trafik ke router sendiri)
- `default_forward` (TEXT): `drop` | `accept`

### `address_objects` & `service_objects`
- `address_objects`: `id`, `name`, `type` (`ip` | `cidr` | `range` | `fqdn`), `value`
- `service_objects`: `id`, `name`, `protocol` (`tcp` | `udp` | `icmp` | `any`), `ports` (`80,443` atau `1000-2000`)

### `firewall_policies`
- `id` (INTEGER PK)
- `priority` (INTEGER): Urutan evaluasi rule (kecil ke besar)
- `name` (TEXT)
- `enabled` (BOOLEAN)
- `src_zone` (TEXT FK -> `zones.id`)
- `dst_zone` (TEXT FK -> `zones.id`)
- `src_addr` (TEXT): `any` atau referensi `address_objects`
- `dst_addr` (TEXT): `any` atau referensi `address_objects`
- `service` (TEXT): `any` atau referensi `service_objects`
- `action` (TEXT): `accept` | `drop` | `reject`
- `nat_enabled` (BOOLEAN): Aktifkan SNAT/Masquerade pada policy ini
- `log_enabled` (BOOLEAN)

### `nat_rules` (DNAT / Port Forwarding)
- `id` (INTEGER PK)
- `name` (TEXT)
- `enabled` (BOOLEAN)
- `in_interface` (TEXT FK -> `interfaces.id`)
- `protocol` (TEXT): `tcp` | `udp`
- `ext_port` (INTEGER)
- `int_ip` (TEXT)
- `int_port` (INTEGER)

### `config_snapshots`
Menyimpan riwayat konfigurasi dalam bentuk JSON/YAML blob untuk **atomic rollback** dan audit trail.
- `id` (INTEGER PK)
- `created_at` (DATETIME)
- `created_by` (TEXT)
- `status` (TEXT): `active` | `staged` | `rolled_back`
- `payload_yaml` (TEXT)
