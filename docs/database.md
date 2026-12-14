# Penyimpanan Konfigurasi — GateOS

GateOS menyimpan seluruh konfigurasi sebagai *Single Source of Truth* dalam satu file JSON atomic (`config.json`, default `/var/lib/gateos/config.json` di Linux atau `./data/config.json` saat dev).

## Struktur `config.json` (`internal/config/types.go`)

```json
{
  "hostname": "gateos",
  "system": {
    "timezone": "Asia/Jakarta",
    "ntp_servers": ["0.id.pool.ntp.org", "time.google.com"],
    "snmp": {
      "enabled": false,
      "community": "gateos-ro",
      "location": "Server Room",
      "allowed_cidr": "10.10.1.0/24"
    }
  },
  "interfaces": [
    { "id": "port1", "os_name": "enp1s0", "mac": "...", "zone": "WAN", "mode": "dhcp", "mtu": 1500 },
    { "id": "port2", "os_name": "enp2s0", "mac": "...", "zone": "LAN", "mode": "static", "ip_cidr": "10.10.1.1/24", "mtu": 1500 }
  ],
  "zones": [
    { "id": "WAN", "default_input": "drop" },
    { "id": "LAN", "default_input": "accept" },
    { "id": "DMZ", "default_input": "drop" }
  ],
  "policies": [],
  "nat_rules": [],
  "dhcp_pools": [],
  "threat_filter": {
    "enabled": true,
    "block_malware": true,
    "block_phishing": true,
    "block_ads": false,
    "ip_threat_feed": true
  },
  "wireguard": {
    "enabled": false,
    "interface": "wg0",
    "listen_port": 51820,
    "address_cidr": "10.20.0.1/24"
  }
}
```

## Snapshot & Auto-Rollback
Saat `POST /api/v1/config/apply` dijalankan, `executor.Manager` membuat *deep clone* konfigurasi aktif di memori sebelum menerapkan perubahan. Jika `POST /api/v1/config/confirm` tidak dipanggil dalam 60 detik, konfigurasi lama otomatis ditulis ulang ke `config.json` dan seluruh service di-reload.
