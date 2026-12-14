package executor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"gateos/internal/config"
	"gateos/internal/renderer"
)

// ApplyStatus describes the current transaction / rollback state.
type ApplyStatus struct {
	PendingConfirm bool   `json:"pending_confirm"`
	RemainingSec   int    `json:"remaining_sec"`
	LastAppliedAt  string `json:"last_applied_at,omitempty"`
	DryRunPlatform bool   `json:"dry_run_platform"`
}

// Manager handles atomic config validation, application, and auto-rollback.
type Manager struct {
	mu             sync.Mutex
	runtimeDir     string
	configPath     string
	rollbackDelay  time.Duration
	snapshot       *config.Config
	pendingConfirm bool
	expiresAt      time.Time
	lastAppliedAt  time.Time
	timer          *time.Timer
	onRollback     func(*config.Config)
}

// NewManager creates an apply/rollback manager.
func NewManager(configPath, runtimeDir string, rollbackDelay time.Duration, onRollback func(*config.Config)) *Manager {
	if rollbackDelay <= 0 {
		rollbackDelay = 60 * time.Second
	}
	return &Manager{
		configPath:    configPath,
		runtimeDir:    runtimeDir,
		rollbackDelay: rollbackDelay,
		onRollback:    onRollback,
	}
}

// Apply validates and applies cfg, saving prevCfg as a rollback snapshot.
func (m *Manager) Apply(prevCfg, newCfg *config.Config) (ApplyStatus, error) {
	nftConf, err := renderer.RenderNFTables(newCfg)
	if err != nil {
		return m.Status(), fmt.Errorf("render nftables: %w", err)
	}
	dnsConf := renderer.RenderDnsmasq(newCfg)
	netFiles := renderer.RenderNetworkd(newCfg)

	if err := os.MkdirAll(m.runtimeDir, 0755); err != nil {
		return m.Status(), fmt.Errorf("create runtime dir: %w", err)
	}

	nftPath := filepath.Join(m.runtimeDir, "nftables.conf")
	if err := os.WriteFile(nftPath, []byte(nftConf), 0644); err != nil {
		return m.Status(), fmt.Errorf("write nftables.conf: %w", err)
	}
	if err := os.WriteFile(filepath.Join(m.runtimeDir, "dnsmasq.conf"), []byte(dnsConf), 0644); err != nil {
		return m.Status(), fmt.Errorf("write dnsmasq.conf: %w", err)
	}
	netDir := filepath.Join(m.runtimeDir, "networkd")
	_ = os.MkdirAll(netDir, 0755)
	for _, nf := range netFiles {
		_ = os.WriteFile(filepath.Join(netDir, nf.Filename), []byte(nf.Content), 0644)
	}
	_ = os.WriteFile(filepath.Join(m.runtimeDir, "timesyncd.conf"), []byte(renderer.RenderTimesyncd(newCfg)), 0644)
	_ = os.WriteFile(filepath.Join(m.runtimeDir, "snmpd.conf"), []byte(renderer.RenderSNMPd(newCfg)), 0644)
	_ = os.WriteFile(filepath.Join(m.runtimeDir, "wg0.conf"), []byte(renderer.RenderWireGuard(newCfg)), 0600)

	// Execute kernel/system commands only on Linux when tools exist.
	if runtime.GOOS == "linux" {
		if _, err := exec.LookPath("nft"); err == nil {
			if out, err := exec.Command("nft", "-c", "-f", nftPath).CombinedOutput(); err != nil {
				return m.Status(), fmt.Errorf("nftables validation failed: %v (%s)", err, string(out))
			}
			if out, err := exec.Command("nft", "-f", nftPath).CombinedOutput(); err != nil {
				return m.Status(), fmt.Errorf("nftables apply failed: %v (%s)", err, string(out))
			}
		}
		m.reloadLinuxServices(newCfg, netFiles)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.timer != nil {
		m.timer.Stop()
	}
	m.snapshot = cloneConfig(prevCfg)
	m.pendingConfirm = true
	m.lastAppliedAt = time.Now()
	m.expiresAt = m.lastAppliedAt.Add(m.rollbackDelay)

	m.timer = time.AfterFunc(m.rollbackDelay, func() {
		_, _ = m.Rollback()
	})

	return m.statusLocked(), nil
}

// Confirm commits the applied configuration and cancels the rollback timer.
func (m *Manager) Confirm() ApplyStatus {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.pendingConfirm = false
	m.snapshot = nil
	return m.statusLocked()
}

// Rollback restores the previous snapshot if a confirmation is pending.
func (m *Manager) Rollback() (ApplyStatus, error) {
	m.mu.Lock()
	if !m.pendingConfirm || m.snapshot == nil {
		st := m.statusLocked()
		m.mu.Unlock()
		return st, nil
	}
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	restored := cloneConfig(m.snapshot)
	m.pendingConfirm = false
	m.snapshot = nil
	cb := m.onRollback
	m.mu.Unlock()

	if err := config.Save(m.configPath, restored); err != nil {
		return m.Status(), err
	}
	if nftConf, err := renderer.RenderNFTables(restored); err == nil {
		nftPath := filepath.Join(m.runtimeDir, "nftables.conf")
		_ = os.WriteFile(nftPath, []byte(nftConf), 0644)
		if runtime.GOOS == "linux" {
			if _, err := exec.LookPath("nft"); err == nil {
				_ = exec.Command("nft", "-f", nftPath).Run()
			}
		}
	}
	if cb != nil {
		cb(restored)
	}
	return m.Status(), nil
}

// Status returns the current rollback timer status.
func (m *Manager) Status() ApplyStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *Manager) statusLocked() ApplyStatus {
	rem := 0
	if m.pendingConfirm {
		rem = int(time.Until(m.expiresAt).Seconds())
		if rem < 0 {
			rem = 0
		}
	}
	last := ""
	if !m.lastAppliedAt.IsZero() {
		last = m.lastAppliedAt.Format(time.RFC3339)
	}
	return ApplyStatus{
		PendingConfirm: m.pendingConfirm,
		RemainingSec:   rem,
		LastAppliedAt:  last,
		DryRunPlatform: runtime.GOOS != "linux",
	}
}

func (m *Manager) reloadLinuxServices(cfg *config.Config, netFiles []renderer.NetworkdFile) {
	if _, err := os.Stat("/etc/systemd/network"); err == nil {
		for _, nf := range netFiles {
			_ = os.WriteFile(filepath.Join("/etc/systemd/network", nf.Filename), []byte(nf.Content), 0644)
		}
		_ = exec.Command("networkctl", "reload").Run()
	}
	if _, err := os.Stat("/etc/dnsmasq.d"); err == nil {
		if b, err := os.ReadFile(filepath.Join(m.runtimeDir, "dnsmasq.conf")); err == nil {
			_ = os.WriteFile("/etc/dnsmasq.d/gateos.conf", b, 0644)
			_ = exec.Command("systemctl", "reload-or-restart", "dnsmasq").Run()
		}
	}
	if _, err := os.Stat("/etc/systemd/timesyncd.conf"); err == nil {
		if b, err := os.ReadFile(filepath.Join(m.runtimeDir, "timesyncd.conf")); err == nil {
			_ = os.WriteFile("/etc/systemd/timesyncd.conf", b, 0644)
			_ = exec.Command("systemctl", "restart", "systemd-timesyncd").Run()
		}
	}
	if cfg.System.Timezone != "" {
		_ = exec.Command("timedatectl", "set-timezone", cfg.System.Timezone).Run()
	}
	if cfg.System.SNMP.Enabled {
		if _, err := os.Stat("/etc/snmp"); err == nil {
			if b, err := os.ReadFile(filepath.Join(m.runtimeDir, "snmpd.conf")); err == nil {
				_ = os.WriteFile("/etc/snmp/snmpd.conf", b, 0644)
				_ = exec.Command("systemctl", "reload-or-restart", "snmpd").Run()
			}
		}
	}
	if cfg.WireGuard.Enabled {
		if _, err := os.Stat("/etc/wireguard"); err == nil {
			if b, err := os.ReadFile(filepath.Join(m.runtimeDir, "wg0.conf")); err == nil {
				_ = os.WriteFile("/etc/wireguard/wg0.conf", b, 0600)
				_ = exec.Command("systemctl", "reload-or-restart", "wg-quick@wg0").Run()
			}
		}
	}
}

func cloneConfig(src *config.Config) *config.Config {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Interfaces = append([]config.Interface(nil), src.Interfaces...)
	cp.Zones = append([]config.Zone(nil), src.Zones...)
	cp.Policies = append([]config.Policy(nil), src.Policies...)
	cp.NATRules = append([]config.NATRule(nil), src.NATRules...)
	cp.DHCPPools = append([]config.DHCPPool(nil), src.DHCPPools...)
	return &cp
}
