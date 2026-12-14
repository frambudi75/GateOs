# Diagram Arsitektur & Aliran Paket — GateOS

## 1. Arsitektur Komponen

```mermaid
flowchart TB
    subgraph Users["Management Interfaces"]
        WebUI["Web UI (HTTPS)"]
        CLI["gatecli / Console TUI"]
    end

    subgraph ControlPlane["Control Plane (User Space)"]
        API["REST API & Auth"]
        Engine["gateosd Core Engine"]
        DB[("SQLite / YAML Config")]
        HW["Hardware Discovery (sysfs / ethtool)"]
        Renderer["Config Renderer & Validator"]
    end

    subgraph DataPlane["Data Plane (Linux Kernel & Daemons)"]
        NFT["nftables (Filter / NAT)"]
        Netd["systemd-networkd (IP / VLAN / Route)"]
        DNS["dnsmasq / unbound (DHCP / DNS)"]
        WG["WireGuard / strongSwan (VPN)"]
    end

    WebUI --> API
    CLI --> API
    API --> Engine
    Engine <--> DB
    Engine --> HW
    Engine --> Renderer
    Renderer -->|"nft -c -f / nft -f"| NFT
    Renderer -->|".network files"| Netd
    Renderer -->|"config reload"| DNS
    Renderer -->|"wg syncconf"| WG
```

## 2. Alur Paket di Kernel (`nftables` Hooks)

```mermaid
flowchart LR
    In["NIC Masuk (port1/WAN)"] --> Ingress["Ingress / Netdev"]
    Ingress --> Prerouting["Prerouting (DNAT / Port Forward)"]
    Prerouting --> Route{"Routing Decision"}
    Route -->|"Untuk Router"| Input["Input (Filter Local)"]
    Route -->|"Untuk Subnet Lain"| Forward["Forward (Zone Policy Filter)"]
    Input --> LocalApp["Service Lokal (Web UI / SSH / VPN)"]
    Forward --> Postrouting["Postrouting (SNAT / Masquerade)"]
    LocalApp --> Output["Output (Filter)"]
    Output --> Postrouting
    Postrouting --> Out["NIC Keluar (port2/LAN)"]
```
