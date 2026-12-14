# Model Firewall Rules & Konversi `nftables` — GateOS

GateOS menggunakan **Zone-Based Firewall** di atas `nftables` (`inet` family agar mendukung IPv4 & IPv6 sekaligus dalam satu tabel).

## 1. Konsep Zone & Policy
1. Setiap interface (`port1`, `port2`, `vlan10`) dimasukkan ke dalam tepat satu **Zone** (`WAN`, `LAN`, `DMZ`).
2. Trafik antar interface di dalam **Zone yang sama** bisa diatur (default: *allow* atau *isolate*).
3. Trafik **antar Zone berbeda** secara default adalah **DENY**, kecuali ada policy yang mengizinkannya.
4. Koneksi balasan (`ct state established,related`) selalu diizinkan di awal chain untuk performa tinggi (*stateful inspection*).

## 2. Contoh Konfigurasi High-Level (YAML)

```yaml
zones:
  - id: WAN
    interfaces: [port1]
    default_input: drop
  - id: LAN
    interfaces: [port2]
    default_input: accept

policies:
  - name: "Allow LAN to Internet"
    src_zone: LAN
    dst_zone: WAN
    src_addr: any
    dst_addr: any
    service: [http, https, dns, icmp]
    action: accept
    nat: true
    log: false
```

## 3. Hasil Render ke `nftables` (`/run/gateos/nftables.conf`)

Control plane (`gateosd`) akan mengompilasi YAML di atas menjadi ruleset `nftables` yang bersih dan atomic:

```nft
flush ruleset

table inet gateos_filter {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
        ct state invalid drop

        # Zone LAN boleh akses Web UI & DNS router
        iifname { "port2" } accept

        # Zone WAN drop semua kecuali yang diizinkan eksplisit
        iifname { "port1" } counter drop
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
        ct state established,related accept
        ct state invalid drop

        # Policy: Allow LAN -> WAN
        iifname { "port2" } oifname { "port1" } tcp dport { 80, 443 } accept
        iifname { "port2" } oifname { "port1" } udp dport 53 accept
        iifname { "port2" } oifname { "port1" } icmp type echo-request accept

        # Default deny dengan logging opsional
        counter log prefix "GATEOS-DROP: " drop
    }
}

table ip gateos_nat {
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname "port1" masquerade
    }
}
```

## 4. Aturan Validasi Sebelum Apply
- Tidak boleh ada policy yang mereferensikan interface/zone yang sudah dihapus.
- Sebelum menjalankan `nft -f`, `gateosd` wajib menjalankan `nft -c -f /run/gateos/nftables.conf`. Jika exit code != 0, apply dibatalkan.
