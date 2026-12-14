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
