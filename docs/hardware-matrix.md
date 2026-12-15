# GateOS Hardware & Platform Compatibility Matrix

## Supported Architectures

| Architecture | Binary Target | Appliance / VM Support | Status |
|---|---|---|---|
| `x86_64` (`amd64`) | `gateosd-linux-amd64` | Mini PC, Rack Server, KVM/QEMU, Proxmox VE, VMware | Primary |
| `ARM64` (`arm64`) | `gateosd-linux-arm64` | ARM64 SBC / Server (Debian 12 Bookworm) | Supported |

## Virtualization & Hypervisors

| Platform | Recommended NIC Model | Image Format | Notes |
|---|---|---|---|
| KVM / QEMU | `virtio_net` | `.qcow2` | Built via `deploy/debian/build-vm-image.sh` |
| Proxmox VE | `virtio` | `.qcow2` | Use `qm importdisk` with VirtIO SCSI/Net |
| VMware ESXi / Workstation | `vmxnet3` / `e1000e` | `.vmdk` | MAC binding preserves `port1`/`port2` order |

## Physical NIC Drivers Tested / Supported by Kernel Abstraction

| Vendor / Family | Linux Kernel Driver | Notes |
|---|---|---|
| Intel Gigabit / 2.5GbE | `igb`, `igc`, `e1000e` | Recommended for x86_64 firewall appliances |
| Intel 10GbE | `ixgbe`, `i40e` | Supports VLAN & jumbo MTU up to 9216 |
| Realtek 1GbE / 2.5GbE | `r8169`, `r8125` | Common on mini PCs; mapped by MAC via sysfs |
| Broadcom / Mellanox | `tg3`, `bnxt_en`, `mlx5_core` | Server-grade NICs |
| VirtIO / VMware | `virtio_net`, `vmxnet3` | Paravirtualized high-throughput drivers |

## Recovery & Minimum Requirements

- **OS Base:** Debian 12 (Bookworm) with `nftables`, `systemd-networkd`, `dnsmasq`, `wireguard-tools`.
- **Minimum RAM / Storage:** 512 MB RAM, 4 GB storage (8 GB recommended for logs/feeds).
- **Console Recovery Mode:** Run `sudo gateosd -recover` to reset to safe factory management configuration while preserving NIC discovery.
