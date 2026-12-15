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

func TestCrashRecoveryRestoresSnapshot(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	prev := config.DefaultConfig()
	if err := config.Save(cfgPath, prev); err != nil {
		t.Fatalf("Save prev failed: %v", err)
	}
	next := config.DefaultConfig()
	next.Hostname = "gateos-crashed"

	mgr1 := NewManager(cfgPath, runDir, 5*time.Second, nil)
	if _, err := mgr1.Apply(prev, next); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	// Simulate process crash before Confirm by stopping the in-memory timer.
	mgr1.mu.Lock()
	if mgr1.timer != nil {
		mgr1.timer.Stop()
		mgr1.timer = nil
	}
	mgr1.mu.Unlock()

	if _, err := os.Stat(cfgPath + ".rollback.json"); err != nil {
		t.Fatalf("expected persistent rollback file to exist: %v", err)
	}

	mgr2 := NewManager(cfgPath, runDir, 5*time.Second, nil)
	restored, ok, err := mgr2.RecoverPending()
	if err != nil {
		t.Fatalf("RecoverPending failed: %v", err)
	}
	if !ok || restored == nil || restored.Hostname != prev.Hostname {
		t.Fatalf("expected recovery to restore %q, got ok=%v restored=%+v", prev.Hostname, ok, restored)
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load config failed: %v", err)
	}
	if loaded.Hostname != prev.Hostname {
		t.Fatalf("expected disk config hostname %q, got %q", prev.Hostname, loaded.Hostname)
	}
	if _, err := os.Stat(cfgPath + ".rollback.json"); !os.IsNotExist(err) {
		t.Fatalf("expected rollback file to be removed after recovery")
	}
}

func TestWatchdogCheckRollsBackAfterExpiry(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	prev := config.DefaultConfig()
	if err := config.Save(cfgPath, prev); err != nil {
		t.Fatalf("Save prev failed: %v", err)
	}
	next := config.DefaultConfig()
	next.Hostname = "gateos-hung"

	mgr1 := NewManager(cfgPath, runDir, 80*time.Millisecond, nil)
	if _, err := mgr1.Apply(prev, next); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	mgr1.mu.Lock()
	if mgr1.timer != nil {
		mgr1.timer.Stop()
		mgr1.timer = nil
	}
	mgr1.mu.Unlock()

	mgr2 := NewManager(cfgPath, runDir, 80*time.Millisecond, nil)
	rolled, err := mgr2.WatchdogCheck()
	if err != nil {
		t.Fatalf("WatchdogCheck before expiry failed: %v", err)
	}
	if rolled {
		t.Fatalf("did not expect watchdog rollback before expiry")
	}

	time.Sleep(110 * time.Millisecond)

	rolled, err = mgr2.WatchdogCheck()
	if err != nil {
		t.Fatalf("WatchdogCheck after expiry failed: %v", err)
	}
	if !rolled {
		t.Fatalf("expected watchdog rollback after expiry")
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load config failed: %v", err)
	}
	if loaded.Hostname != prev.Hostname {
		t.Fatalf("expected disk config hostname %q, got %q", prev.Hostname, loaded.Hostname)
	}
}

func TestConsecutiveApplyPreservesBaseline(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	v1 := config.DefaultConfig()
	v1.Hostname = "gateos-v1"
	v2 := config.DefaultConfig()
	v2.Hostname = "gateos-v2"
	v3 := config.DefaultConfig()
	v3.Hostname = "gateos-v3"

	mgr := NewManager(cfgPath, runDir, 5*time.Second, nil)
	if _, err := mgr.Apply(v1, v2); err != nil {
		t.Fatalf("first Apply failed: %v", err)
	}
	if _, err := mgr.Apply(v2, v3); err != nil {
		t.Fatalf("second Apply failed: %v", err)
	}

	if _, err := mgr.Rollback(); err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load config failed: %v", err)
	}
	if loaded.Hostname != "gateos-v1" {
		t.Fatalf("expected rollback to baseline %q, got %q", "gateos-v1", loaded.Hostname)
	}
}
