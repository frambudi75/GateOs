package executor

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"gateos/internal/config"
)

func TestWriteNetworkdRemovesStaleFiles(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "20-gateos-port3.network")
	other := filepath.Join(dir, "50-admin.network")
	_ = os.WriteFile(stale, []byte("old"), 0644)
	_ = os.WriteFile(other, []byte("keep"), 0644)

	if err := writeNetworkd(dir, nil); err != nil {
		t.Fatalf("writeNetworkd failed: %v", err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("expected stale GateOS unit to be removed")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("expected non-GateOS unit to be kept")
	}
}

func TestApplyConfirmAndAutoRollback(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	prev := config.DefaultConfig()
	next := config.DefaultConfig()
	next.Hostname = "gateos-edited"

	var rolledBack atomic.Bool
	mgr := NewManager(cfgPath, runDir, 150*time.Millisecond, func(restored *config.Config) {
		if restored.Hostname == "gateos" {
			rolledBack.Store(true)
		}
	})

	// Test 1: Apply + Confirm cancels rollback
	st, err := mgr.Apply(prev, next)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !st.PendingConfirm {
		t.Fatalf("expected PendingConfirm=true after Apply")
	}
	st = mgr.Confirm()
	if st.PendingConfirm {
		t.Fatalf("expected PendingConfirm=false after Confirm")
	}
	time.Sleep(200 * time.Millisecond)
	if rolledBack.Load() {
		t.Fatalf("did not expect rollback after Confirm")
	}

	// Test 2: Apply without Confirm triggers auto-rollback
	if _, err := mgr.Apply(prev, next); err != nil {
		t.Fatalf("second Apply failed: %v", err)
	}
	time.Sleep(250 * time.Millisecond)
	if !rolledBack.Load() {
		t.Fatalf("expected auto-rollback to fire after timeout")
	}
	if mgr.Status().PendingConfirm {
		t.Fatalf("expected PendingConfirm=false after auto-rollback")
	}
}
