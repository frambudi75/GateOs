package discovery

import (
	"os"
	"path/filepath"
	"testing"

	"gateos/internal/config"
)

func TestScanNICsAndMapToConfig(t *testing.T) {
	tmp := t.TempDir()

	// Create mock lo (should be ignored) and two physical NICs
	createMockNIC(t, tmp, "lo", "00:00:00:00:00:00", "unknown", "-1")
	createMockNIC(t, tmp, "enp1s0", "aa:bb:cc:dd:ee:01", "up", "2500")
	createMockNIC(t, tmp, "enp2s0", "aa:bb:cc:dd:ee:02", "up", "1000")

	nics, err := ScanNICs(tmp)
	if err != nil {
		t.Fatalf("ScanNICs failed: %v", err)
	}
	if len(nics) != 2 {
		t.Fatalf("expected 2 physical NICs, got %d", len(nics))
	}
	if nics[0].OSName != "enp1s0" || nics[1].OSName != "enp2s0" {
		t.Fatalf("unexpected NIC order: %+v", nics)
	}

	cfg := config.DefaultConfig()
	MapNICsToConfig(cfg, nics)

	if cfg.Interfaces[0].OSName != "enp1s0" || cfg.Interfaces[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("expected port1 bound to enp1s0, got %+v", cfg.Interfaces[0])
	}
	if cfg.Interfaces[1].OSName != "enp2s0" || cfg.Interfaces[1].MAC != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("expected port2 bound to enp2s0, got %+v", cfg.Interfaces[1])
	}
}

func createMockNIC(t *testing.T, root, name, mac, state, speed string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "address"), []byte(mac+"\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "operstate"), []byte(state+"\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "speed"), []byte(speed+"\n"), 0644)
}

func TestScanNICsFiltersVirtualAndVLANInterfaces(t *testing.T) {
	tmp := t.TempDir()

	createMockNIC(t, tmp, "enp1s0", "aa:bb:cc:dd:ee:01", "up", "2500")
	createMockNIC(t, tmp, "enp2s0", "aa:bb:cc:dd:ee:02", "up", "1000")
	// Virtual/VLAN interfaces that must be ignored even with non-zero MACs.
	createMockNIC(t, tmp, "enp2s0.20", "aa:bb:cc:dd:ee:02", "up", "1000")
	createMockNIC(t, tmp, "wg0", "aa:bb:cc:dd:ee:03", "unknown", "-1")
	createMockNIC(t, tmp, "br-lan", "aa:bb:cc:dd:ee:04", "up", "-1")
	createMockNIC(t, tmp, "tun0", "aa:bb:cc:dd:ee:05", "up", "-1")
	createMockNIC(t, tmp, "eth99", "aa:bb:cc:dd:ee:06", "up", "-1")
	_ = os.WriteFile(filepath.Join(tmp, "eth99", "type"), []byte("65534\n"), 0644)

	nics, err := ScanNICs(tmp)
	if err != nil {
		t.Fatalf("ScanNICs failed: %v", err)
	}
	if len(nics) != 2 {
		t.Fatalf("expected 2 physical NICs after virtual filtering, got %d: %+v", len(nics), nics)
	}

	cfg := config.DefaultConfig()
	MapNICsToConfig(cfg, nics)
	if cfg.Interfaces[1].OSName != "enp2s0" {
		t.Fatalf("expected port2 OSName enp2s0 (not VLAN enp2s0.20), got %q", cfg.Interfaces[1].OSName)
	}
}

func TestMapNICsHardwareMigrationAndVLANSync(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces[0].MAC = "11:22:33:44:55:01"
	cfg.Interfaces[0].OSName = "enp1s0"
	cfg.Interfaces[1].MAC = "11:22:33:44:55:02"
	cfg.Interfaces[1].OSName = "enp2s0"
	cfg.Interfaces = append(cfg.Interfaces, config.Interface{
		ID:       "port2.20",
		OSName:   "enp2s0.20",
		Zone:     "DMZ",
		Mode:     config.ModeStatic,
		IPCIDR:   "10.10.20.1/24",
		VLANID:   20,
		ParentID: "port2",
		MTU:      1500,
	})

	// Simulate migration to new hardware / cloned VM with 3 brand-new NICs.
	newNICs := []PhysicalNIC{
		{OSName: "eth0", MAC: "aa:11:22:33:44:01", Driver: "virtio_net"},
		{OSName: "eth1", MAC: "aa:11:22:33:44:02", Driver: "virtio_net"},
		{OSName: "eth2", MAC: "aa:11:22:33:44:03", Driver: "virtio_net"},
	}
	MapNICsToConfig(cfg, newNICs)

	if cfg.Interfaces[0].OSName != "eth0" || cfg.Interfaces[0].MAC != "aa:11:22:33:44:01" {
		t.Fatalf("expected port1 rebound to eth0, got %+v", cfg.Interfaces[0])
	}
	if cfg.Interfaces[1].OSName != "eth1" || cfg.Interfaces[1].MAC != "aa:11:22:33:44:02" {
		t.Fatalf("expected port2 rebound to eth1, got %+v", cfg.Interfaces[1])
	}
	if cfg.Interfaces[2].OSName != "eth1.20" {
		t.Fatalf("expected VLAN port2.20 OSName synced to eth1.20, got %q", cfg.Interfaces[2].OSName)
	}
	if len(cfg.Interfaces) != 4 || cfg.Interfaces[3].ID != "port3" || cfg.Interfaces[3].OSName != "eth2" {
		t.Fatalf("expected extra NIC registered as port3, got %+v", cfg.Interfaces)
	}
}

func TestMapNICsSingleNICFirstBootNoLockout(t *testing.T) {
	cfg := config.DefaultConfig()
	nics := []PhysicalNIC{
		{OSName: "ens18", MAC: "bc:24:11:1c:1d:0a", Driver: "virtio_net"},
	}
	MapNICsToConfig(cfg, nics)
	if cfg.Interfaces[0].Zone != "LAN" || cfg.Interfaces[0].OSName != "ens18" {
		t.Fatalf("expected single-NIC first boot to assign port1 to LAN, got %+v", cfg.Interfaces[0])
	}
}
