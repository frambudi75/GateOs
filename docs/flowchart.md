# Flowchart Operasional — GateOS

## 1. Alur Boot & Deteksi Hardware NIC

```mermaid
flowchart TD
    Boot["System Boot (Debian Kernel 6.x+)"] --> LoadDrivers["Kernel Load NIC Drivers (igc, r8169, virtio, dll)"]
    LoadDrivers --> StartDaemon["Start gateosd"]
    StartDaemon --> ScanNIC["Scan /sys/class/net & ethtool"]
    ScanNIC --> CheckDB{"Config DB sudah ada?"}
    CheckDB -->|"Belum (First Boot)"| AutoMap["Map NIC berdasarkan MAC ke port1, port2..."]
    AutoMap --> DefaultAssign["Set port1=WAN (DHCP), port2=LAN (10.10.1.1/24)"]
    DefaultAssign --> ApplySafe["Apply Default Ruleset (Block WAN In, Allow LAN Out)"]
    CheckDB -->|"Sudah Ada"| MatchMAC["Cocokkan MAC Address di DB dengan NIC Fisik"]
    MatchMAC --> ApplySaved["Render & Apply Saved Config"]
    ApplySafe --> Ready["Web UI & Console TUI Siap"]
    ApplySaved --> Ready
```

## 2. Alur Apply Konfigurasi & Auto-Rollback (Anti-Lockout)

```mermaid
flowchart TD
    Edit["Admin ubah Policy / Interface di Web UI"] --> Stage["Simpan sebagai Staged Config"]
    Stage --> Validate["Render & Validasi Syntax (nft -c -f)"]
    Validate -->|"Gagal"| Reject["Tolak perubahan & tampilkan error"]
    Validate -->|"Lolos"| Snapshot["Simpan Snapshot Config Aktif"]
    Snapshot --> Apply["Apply Config ke Kernel (Atomic)"]
    Apply --> StartTimer["Mulai Timer Rollback (60 detik)"]
    StartTimer --> WaitConfirm{"Admin klik Confirm dalam 60s?"}
    WaitConfirm -->|"Ya"| Commit["Hapus Timer & Jadikan Config Permanen"]
    WaitConfirm -->|"Tidak / Koneksi Putus"| Rollback["Otomatis Restore Snapshot Sebelumnya"]
```
