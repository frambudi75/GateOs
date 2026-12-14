package executor

import (
	"fmt"
	"log"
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

// ApplyNow deploys cfg immediately without a rollback timer (used at boot).
func (m *Manager) ApplyNow(cfg *config.Config) error {
	if err := m.deploy(cfg); err != nil {
		return err
	}
	m.mu.Lock()
	m.lastAppliedAt = time.Now()
	m.mu.Unlock()
	return nil
}

// Apply validates and applies newCfg, keeping prevCfg as a rollback snapshot.
func (m *Manager) Apply(prevCfg, newCfg *config.Config) (ApplyStatus, error) {
	if err := m.deploy(newCfg); err != nil {
		return m.Status(), err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.timer != nil {
		m.timer.Stop()
	}
	m.snapshot = prevCfg.Clone()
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

// Rollback restores the previous snapshot (all services, not only nftables) if a confirmation is pending.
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
	restored := m.snapshot.Clone()
	m.pendingConfirm = false
	m.snapshot = nil
	cb := m.onRollback
	m.mu.Unlock()

	if err := config.Save(m.configPath, restored); err != nil {
		return m.Status(), err
	}
	deployErr := m.deploy(restored)
	if cb != nil {
		cb(restored)
	}
	return m.Status(), deployErr
}

// ReloadThreatSet loads the downloaded IP threat feed into the live nftables set.
func (m *Manager) ReloadThreatSet(cfg *config.Config) {
	if runtime.GOOS != "linux" || !cfg.ThreatFilter.Enabled || !cfg.ThreatFilter.IPThreatFeed {
		return
	}
	feed := filepath.Join(renderer.FeedsDir, "threat-ips-v4.nft")
	if _, err := os.Stat(feed); err != nil {
		return
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	_ = exec.Command("nft", "flush", "set", "inet", "gateos_filter", "threat_ips_v4").Run()
	if out, err := exec.Command("nft", "-f", feed).CombinedOutput(); err != nil {
		log.Printf("threat set load failed: %v (%s)", err, out)
	}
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

// deploy renders every service config for cfg, writes it, and (on Linux) applies it.
func (m *Manager) deploy(cfg *config.Config) error {
	nftConf, err := renderer.RenderNFTables(cfg)
	if err != nil {
		return fmt.Errorf("render nftables: %w", err)
	}
	netFiles := renderer.RenderNetworkd(cfg)

	if err := os.MkdirAll(m.runtimeDir, 0755); err != nil {
		return fmt.Errorf("create runtime dir: %w", err)
	}
	nftPath := filepath.Join(m.runtimeDir, "nftables.conf")
	files := map[string]string{
		"nftables.conf":  nftConf,
		"dnsmasq.conf":   renderer.RenderDnsmasq(cfg),
		"timesyncd.conf": renderer.RenderTimesyncd(cfg),
		"snmpd.conf":     renderer.RenderSNMPd(cfg),
		"wg0.conf":       renderer.RenderWireGuard(cfg),
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(m.runtimeDir, name), []byte(content), 0600); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	netDir := filepath.Join(m.runtimeDir, "networkd")
	if err := writeNetworkd(netDir, netFiles); err != nil {
		return err
	}

	if runtime.GOOS != "linux" {
		return nil
	}
	if _, err := exec.LookPath("nft"); err == nil {
		if out, err := exec.Command("nft", "-c", "-f", nftPath).CombinedOutput(); err != nil {
			return fmt.Errorf("nftables validation failed: %v (%s)", err, string(out))
		}
		if out, err := exec.Command("nft", "-f", nftPath).CombinedOutput(); err != nil {
			return fmt.Errorf("nftables apply failed: %v (%s)", err, string(out))
		}
	}
	m.ReloadThreatSet(cfg)
	m.reloadLinuxServices(cfg, netFiles)
	return nil
}

// writeNetworkd replaces all GateOS-owned unit files in dir, so removed or disabled ports disappear.
func writeNetworkd(dir string, netFiles []renderer.NetworkdFile) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	old, _ := filepath.Glob(filepath.Join(dir, "*-gateos-*"))
	for _, f := range old {
		_ = os.Remove(f)
	}
	for _, nf := range netFiles {
		if err := os.WriteFile(filepath.Join(dir, nf.Filename), []byte(nf.Content), 0644); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) reloadLinuxServices(cfg *config.Config, netFiles []renderer.NetworkdFile) {
	if _, err := os.Stat("/etc/systemd/network"); err == nil {
		if err := writeNetworkd("/etc/systemd/network", netFiles); err != nil {
			log.Printf("networkd write failed: %v", err)
		}
		_ = exec.Command("networkctl", "reload").Run()
	}
	copyAndRun := func(src, dst string, mode os.FileMode, args ...string) {
		b, err := os.ReadFile(filepath.Join(m.runtimeDir, src))
		if err != nil {
			return
		}
		if err := os.WriteFile(dst, b, mode); err != nil {
			log.Printf("write %s failed: %v", dst, err)
			return
		}
		_ = exec.Command("systemctl", args...).Run()
	}
	if _, err := os.Stat("/etc/dnsmasq.d"); err == nil {
		copyAndRun("dnsmasq.conf", "/etc/dnsmasq.d/gateos.conf", 0644, "restart", "dnsmasq")
	}
	if _, err := os.Stat("/etc/systemd/timesyncd.conf"); err == nil {
		copyAndRun("timesyncd.conf", "/etc/systemd/timesyncd.conf", 0644, "restart", "systemd-timesyncd")
	}
	if cfg.System.Timezone != "" {
		_ = exec.Command("timedatectl", "set-timezone", cfg.System.Timezone).Run()
	}
	if cfg.System.SNMP.Enabled {
		if _, err := os.Stat("/etc/snmp"); err == nil {
			copyAndRun("snmpd.conf", "/etc/snmp/snmpd.conf", 0644, "restart", "snmpd")
		}
	} else {
		_ = exec.Command("systemctl", "stop", "snmpd").Run()
	}
	if cfg.WireGuard.Enabled {
		if _, err := os.Stat("/etc/wireguard"); err == nil {
			copyAndRun("wg0.conf", "/etc/wireguard/wg0.conf", 0600, "restart", "wg-quick@wg0")
		}
	} else {
		_ = exec.Command("systemctl", "stop", "wg-quick@wg0").Run()
	}
}
