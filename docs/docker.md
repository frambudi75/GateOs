# Simulasi & Development Menggunakan Docker — GateOS

Sebelum membangun ISO/image Debian penuh, pengembangan `gateosd` (control plane) dan pengujian `nftables` dapat dilakukan secara cepat menggunakan Docker/Container di mesin development (Windows WSL2 / Linux).

## 1. Tujuan Simulasi Docker
- Menguji kompilasi YAML -> `nftables` (`nft -c -f` dan `nft -f`).
- Mensimulasikan topologi **Client (LAN) -> GateOS Router -> Internet (WAN)** menggunakan Docker bridge networks.
- Mengembangkan REST API & Web UI tanpa harus menunggu proses boot VM setiap kali mengubah kode.

## 2. Kebutuhan Container Firewall
Agar container bisa memanipulasi `nftables`, `ip route`, dan `ip link`, container GateOS membutuhkan capability kernel berikut:
- `--cap-add=NET_ADMIN`
- `--cap-add=NET_RAW`
- `--sysctl net.ipv4.ip_forward=1`

## 3. Contoh Topologi Simulasi (`docker-compose.yml` Konsep)

```yaml
services:
  gateos:
    image: debian:bookworm-slim
    container_name: gateos-dev
    cap_add:
      - NET_ADMIN
      - NET_RAW
    sysctls:
      - net.ipv4.ip_forward=1
    networks:
      wan_net:
        ipv4_address: 172.20.0.2
      lan_net:
        ipv4_address: 10.10.1.1
    ports:
      - "8443:8443" # Web UI / API

  lan-client:
    image: alpine:latest
    container_name: gateos-lan-client
    cap_add:
      - NET_ADMIN
    networks:
      lan_net:
        ipv4_address: 10.10.1.10
    command: sh -c "ip route replace default via 10.10.1.1 && sleep infinity"

networks:
  wan_net:
    driver: bridge
    ipam:
      config:
        - subnet: 172.20.0.0/24
  lan_net:
    driver: bridge
    internal: true # Tidak bisa langsung ke internet tanpa lewat GateOS
    ipam:
      config:
        - subnet: 10.10.1.0/24
```

## 4. Batasan Simulasi Docker
- **Deteksi Driver Hardware:** Di dalam Docker, `ethtool` / PCI sysfs tidak menampilkan hardware NIC asli (`igc`, `r8125`). Untuk menguji fitur hardware discovery & `systemd-networkd` secara penuh, tetap gunakan VM (Proxmox / VirtualBox / QEMU-KVM) dengan multi-NIC.
