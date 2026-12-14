# GateOS

**GateOS** is a Linux-based Next-Generation Firewall OS combining the hardware compatibility and performance of a modern Linux kernel (`nftables`, `systemd-networkd`, `dnsmasq`, `WireGuard`) with a **zone-based policy** model and a responsive **HTTPS Web UI** + **Console TUI**.

## Key Features
- **Hardware NIC Auto-Detection:** Discovers physical Ethernet interfaces via Linux `sysfs`, binds them by MAC address to logical ports (`port1`, `port2`, ...), and supports 802.1Q **VLANs**.
- **Zone-Based Firewall (`nftables`):** Stateful inspection (`inet` family), default-deny inbound WAN, Source NAT (Masquerade), and Destination NAT (Port Forwarding).
- **Safe Apply & Auto-Rollback:** Dry-run validation (`nft -c -f`) before applying, with a 60-second confirmation timer to prevent admin lockouts.
- **DHCP Server:** Interface/VLAN DHCP pools, DNS options, and static MAC-to-IP reservations (`dnsmasq`).
- **Threat & DNS Filtering:** Automated sync for open threat feeds (URLhaus, Phishing Army, StevenBlack, Spamhaus DROP) compiled into `dnsmasq` sinkholes and `nftables` IP sets.
- **1-Click WireGuard VPN:** Built-in Curve25519 keygen and FortiClient-style `.conf` client provisioning (Full Tunnel / Split Tunnel).
- **System & Monitoring:** Hybrid Linux PAM / local auth with rate-limiting, auto-generated self-signed TLS, NTP (`systemd-timesyncd`), SNMP (`snmpd`), and Live Telemetry (`/proc/net/dev` & `conntrack`).
- **Console TUI (`gateos-tui`):** Terminal menu for initial WAN/LAN assignment and IP setup.

## Quick Start (Development on Windows / Linux)

```bash
go test ./...
go run ./cmd/gateosd
```

Open **`https://localhost:8443`** in your browser.  
Default dev credentials: `admin` / `gateos` (on Linux with `pamtester`, GateOS authenticates against local Linux users).

## Quick Start (Debian 12 Appliance VM)

1. Build Linux binaries:
   ```bash
   GOOS=linux GOARCH=amd64 go build -o bin/gateosd-linux-amd64 ./cmd/gateosd
   GOOS=linux GOARCH=amd64 go build -o bin/gateos-tui-linux-amd64 ./cmd/gateos-tui
   ```
2. Run the installer on a Debian 12 VM:
   ```bash
   chmod +x deploy/debian/install.sh
   sudo ./deploy/debian/install.sh
   ```

## Documentation
Full architecture, API, database, and deployment docs are available in [`docs/`](docs/readme.md).

## License
Licensed under the [MIT License](LICENSE).
