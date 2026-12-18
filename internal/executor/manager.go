package executor

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"gateos/internal/config"
	"gateos/internal/renderer"
)

type pendingTransaction struct {
	Snapshot  *config.Config `json:"snapshot"`
	Applied   *config.Config `json:"applied,omitempty"`
	AppliedAt time.Time      `json:"applied_at"`
	ExpiresAt time.Time      `json:"expires_at"`
}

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
	applied        *config.Config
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
	m.mu.Lock()
	wasPending := m.pendingConfirm && m.snapshot != nil
	var baseline *config.Config
	if wasPending {
		baseline = m.snapshot.Clone()
	} else {
		baseline = prevCfg.Clone()
	}
	m.mu.Unlock()

	now := time.Now()
	expires := now.Add(m.rollbackDelay)
	if err := m.writePending(pendingTransaction{
		Snapshot:  baseline,
		Applied:   newCfg.Clone(),
		AppliedAt: now,
		ExpiresAt: expires,
	}); err != nil {
		return m.Status(), fmt.Errorf("persist rollback snapshot: %w", err)
	}

	if err := m.deploy(newCfg); err != nil {
		_ = m.deploy(baseline)
		if !wasPending && m.pendingPath() != "" {
			_ = os.Remove(m.pendingPath())
		}
		return m.Status(), err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.timer != nil {
		m.timer.Stop()
	}
	m.snapshot = baseline
	m.applied = newCfg.Clone()
	m.pendingConfirm = true
	m.lastAppliedAt = now
	m.expiresAt = expires

	m.timer = time.AfterFunc(m.rollbackDelay, func() {
		_, _ = m.Rollback()
	})

	return m.statusLocked(), nil
}

// Confirm commits the applied configuration and cancels the rollback timer.
func (m *Manager) Confirm() ApplyStatus {
	m.mu.Lock()
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	committed := m.applied
	m.pendingConfirm = false
	m.snapshot = nil
	m.applied = nil
	st := m.statusLocked()
	m.mu.Unlock()

	if committed != nil && m.configPath != "" {
		_ = config.Save(m.configPath, committed)
	}
	m.clearPendingFiles()
	return st
}

// Rollback restores the previous snapshot (all services, not only nftables) if a confirmation is pending.
func (m *Manager) Rollback() (ApplyStatus, error) {
	m.mu.Lock()
	var restored *config.Config
	if m.pendingConfirm && m.snapshot != nil {
		restored = m.snapshot.Clone()
	} else {
		tx, err := m.readPending()
		if err != nil || tx == nil || tx.Snapshot == nil {
			st := m.statusLocked()
			m.mu.Unlock()
			return st, nil
		}
		restored = tx.Snapshot.Clone()
	}
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.pendingConfirm = false
	m.snapshot = nil
	m.applied = nil
	cb := m.onRollback
	m.mu.Unlock()

	if m.configPath != "" {
		if err := config.Save(m.configPath, restored); err != nil {
			return m.Status(), err
		}
	}
	deployErr := m.deploy(restored)
	m.clearPendingFiles()
	if cb != nil {
		cb(restored)
	}
	return m.Status(), deployErr
}

// RecoverPending restores any unconfirmed transaction left on disk after a crash or reboot.
func (m *Manager) RecoverPending() (*config.Config, bool, error) {
	if m.pendingPath() == "" {
		return nil, false, nil
	}
	tx, err := m.readPending()
	if os.IsNotExist(err) {
		if m.stagedPath() != "" {
			_ = os.Remove(m.stagedPath())
		}
		return nil, false, nil
	}
	if err != nil || tx == nil || tx.Snapshot == nil {
		return nil, false, fmt.Errorf("read pending rollback: %w", err)
	}

	if err := config.Save(m.configPath, tx.Snapshot); err != nil {
		return nil, false, err
	}
	m.clearPendingFiles()
	deployErr := m.deploy(tx.Snapshot)

	m.mu.Lock()
	m.pendingConfirm = false
	m.snapshot = nil
	m.applied = nil
	m.lastAppliedAt = time.Now()
	cb := m.onRollback
	m.mu.Unlock()

	if cb != nil {
		cb(tx.Snapshot.Clone())
	}
	return tx.Snapshot.Clone(), true, deployErr
}

// WatchdogCheck rolls back an expired pending transaction on disk even if the main daemon is hung.
func (m *Manager) WatchdogCheck() (bool, error) {
	if m.pendingPath() == "" {
		return false, nil
	}
	tx, err := m.readPending()
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil || tx == nil || tx.Snapshot == nil {
		return false, fmt.Errorf("watchdog read pending: %w", err)
	}
	if time.Now().Before(tx.ExpiresAt) {
		return false, nil
	}

	if err := config.Save(m.configPath, tx.Snapshot); err != nil {
		return false, err
	}
	m.clearPendingFiles()
	deployErr := m.deploy(tx.Snapshot)
	return true, deployErr
}

func (m *Manager) pendingPath() string {
	if m.configPath == "" {
		return ""
	}
	return m.configPath + ".rollback.json"
}

func (m *Manager) stagedPath() string {
	if m.configPath == "" {
		return ""
	}
	return m.configPath + ".staged.json"
}

func (m *Manager) writePending(tx pendingTransaction) error {
	p := m.pendingPath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(tx, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (m *Manager) readPending() (*pendingTransaction, error) {
	p := m.pendingPath()
	if p == "" {
		return nil, os.ErrNotExist
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var tx pendingTransaction
	if err := json.Unmarshal(data, &tx); err != nil {
		return nil, err
	}
	return &tx, nil
}

func (m *Manager) clearPendingFiles() {
	if p := m.pendingPath(); p != "" {
		_ = os.Remove(p)
	}
	if s := m.stagedPath(); s != "" {
		_ = os.Remove(s)
	}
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
		"wg0.conf":        renderer.RenderWireGuard(cfg),
		"swanctl.conf":    renderer.RenderIPsec(cfg),
		"suricata.yaml":   renderer.RenderIDS(cfg),
		"keepalived.conf": renderer.RenderKeepalived(cfg),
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
	if err := m.reloadLinuxServices(cfg, netFiles); err != nil {
		return err
	}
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

func (m *Manager) reloadLinuxServices(cfg *config.Config, netFiles []renderer.NetworkdFile) error {
	info, err := os.Stat("/run/systemd/system")
	hasSystemd := err == nil && info.IsDir()

	if _, err := os.Stat("/etc/systemd/network"); err == nil {
		if err := writeNetworkd("/etc/systemd/network", netFiles); err != nil {
			return fmt.Errorf("networkd write failed: %w", err)
		}
		if hasSystemd {
			ensureNetworkdOwnership()
			if _, err := exec.LookPath("networkctl"); err == nil {
				if out, err := exec.Command("networkctl", "reload").CombinedOutput(); err != nil {
					return fmt.Errorf("networkctl reload failed: %v (%s)", err, strings.TrimSpace(string(out)))
				}
				for _, iface := range cfg.Interfaces {
					if iface.Mode != config.ModeDisabled && iface.OSName != "" {
						_ = exec.Command("networkctl", "reconfigure", iface.OSName).Run()
					}
				}
			}
		}
	}

	copyConfig := func(src, dst string, mode os.FileMode) error {
		b, err := os.ReadFile(filepath.Join(m.runtimeDir, src))
		if err != nil {
			return fmt.Errorf("read runtime %s: %w", src, err)
		}
		if err := os.WriteFile(dst, b, mode); err != nil {
			return fmt.Errorf("write %s failed: %w", dst, err)
		}
		return nil
	}
	restartUnit := func(unit string) error {
		if !hasSystemd {
			return nil
		}
		if out, err := exec.Command("systemctl", "restart", unit).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl restart %s failed: %v (%s)", unit, err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	if _, err := os.Stat("/etc/dnsmasq.d"); err == nil {
		if err := copyConfig("dnsmasq.conf", "/etc/dnsmasq.d/gateos.conf", 0644); err != nil {
			return err
		}
		if err := restartUnit("dnsmasq"); err != nil {
			return err
		}
	}
	if _, err := os.Stat("/etc/systemd/timesyncd.conf"); err == nil {
		if err := copyConfig("timesyncd.conf", "/etc/systemd/timesyncd.conf", 0644); err != nil {
			return err
		}
		if err := restartUnit("systemd-timesyncd"); err != nil {
			return err
		}
	}
	if cfg.System.Timezone != "" && hasSystemd {
		if _, err := exec.LookPath("timedatectl"); err == nil {
			if out, err := exec.Command("timedatectl", "set-timezone", cfg.System.Timezone).CombinedOutput(); err != nil {
				return fmt.Errorf("set timezone failed: %v (%s)", err, strings.TrimSpace(string(out)))
			}
		}
	}
	if cfg.System.SNMP.Enabled {
		if _, err := os.Stat("/etc/snmp"); err == nil {
			if err := copyConfig("snmpd.conf", "/etc/snmp/snmpd.conf", 0644); err != nil {
				return err
			}
			if err := restartUnit("snmpd"); err != nil {
				return err
			}
		}
	} else if hasSystemd {
		_ = exec.Command("systemctl", "stop", "snmpd").Run()
	}
	if cfg.WireGuard.Enabled {
		if _, err := os.Stat("/etc/wireguard"); err == nil {
			if err := copyConfig("wg0.conf", "/etc/wireguard/wg0.conf", 0600); err != nil {
				return err
			}
			if err := restartUnit("wg-quick@wg0"); err != nil {
				return err
			}
		}
	} else if hasSystemd {
		_ = exec.Command("systemctl", "stop", "wg-quick@wg0").Run()
	}
	if cfg.IDS.Enabled {
		if _, err := os.Stat("/etc/suricata"); err == nil {
			if err := copyConfig("suricata.yaml", "/etc/suricata/suricata.yaml", 0644); err != nil {
				return err
			}
			_ = os.MkdirAll("/var/log/suricata", 0755)
			_ = os.MkdirAll("/var/lib/suricata/rules", 0755)
			rulesPath := "/var/lib/suricata/rules/suricata.rules"
			if _, err := os.Stat(rulesPath); os.IsNotExist(err) {
				_ = os.WriteFile(rulesPath, []byte(starterSuricataRules), 0644)
			}
			if hasSystemd {
				if err := configureSuricataSystemd(cfg); err != nil {
					return err
				}
			}
			if _, err := exec.LookPath("suricata"); err == nil {
				if out, err := exec.Command("suricata", "-T", "-c", "/etc/suricata/suricata.yaml").CombinedOutput(); err != nil {
					return fmt.Errorf("suricata config test failed: %v (%s)", err, strings.TrimSpace(string(out)))
				}
			}
			if err := restartUnit("suricata"); err != nil {
				return err
			}
		}
	} else if hasSystemd {
		_ = exec.Command("systemctl", "stop", "suricata").Run()
	}
	if hasSystemd {
		if _, err := os.Stat("/etc/ssh/sshd_config.d"); err == nil {
			if cfg.System.SSH.Enabled {
				port := cfg.System.SSH.Port
				if port <= 0 || port > 65535 {
					port = 22
				}
				rootRule := "prohibit-password"
				if cfg.System.SSH.PermitRoot {
					rootRule = "yes"
				}
				sshConf := fmt.Sprintf("# Auto-generated by gateosd.\nPort %d\nPermitRootLogin %s\n", port, rootRule)
				if err := os.WriteFile("/etc/ssh/sshd_config.d/99-gateos.conf", []byte(sshConf), 0644); err != nil {
					return fmt.Errorf("write sshd config failed: %w", err)
				}
				_ = exec.Command("systemctl", "restart", "ssh").Run()
			} else if cfg.System.SSH.Port > 0 {
				_ = exec.Command("systemctl", "stop", "ssh").Run()
			}
		}
	}
	return nil
}

// ensureNetworkdOwnership prevents Debian installer's ifupdown/dhclient from fighting systemd-networkd.
func ensureNetworkdOwnership() {
	const ifacesPath = "/etc/network/interfaces"
	b, err := os.ReadFile(ifacesPath)
	if err != nil {
		return
	}
	content := string(b)
	if !strings.Contains(content, "dhcp") && !strings.Contains(content, "static") && !strings.Contains(content, "allow-hotplug") {
		return
	}
	if _, err := os.Stat(ifacesPath + ".gateos.bak"); os.IsNotExist(err) {
		_ = os.WriteFile(ifacesPath+".gateos.bak", b, 0644)
	}
	loOnly := "# Managed by GateOS (systemd-networkd)\nauto lo\niface lo inet loopback\n"
	if os.WriteFile(ifacesPath, []byte(loOnly), 0644) == nil {
		_ = exec.Command("pkill", "dhclient").Run()
	}
}

// configureSuricataSystemd aligns Debian's suricata.service CLI flags with IPS (nfqueue) vs IDS (af-packet).
func configureSuricataSystemd(cfg *config.Config) error {
	dropInDir := "/etc/systemd/system/suricata.service.d"
	if err := os.MkdirAll(dropInDir, 0755); err != nil {
		return err
	}
	flag := "--af-packet"
	if strings.EqualFold(cfg.IDS.Mode, "ips") {
		nfq := cfg.IDS.NFQueueNum
		if nfq < 0 {
			nfq = 0
		}
		flag = fmt.Sprintf("-q %d", nfq)
	}
	unit := fmt.Sprintf("[Service]\nExecStart=\nExecStart=/usr/bin/suricata -D %s -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid\n", flag)
	if err := os.WriteFile(filepath.Join(dropInDir, "gateos.conf"), []byte(unit), 0644); err != nil {
		return err
	}
	return exec.Command("systemctl", "daemon-reload").Run()
}

const starterSuricataRules = `# GateOS built-in starter ransomware & intrusion rules
alert tcp any any -> $HOME_NET 445 (msg:"GATEOS-IDS Possible SMBv1 EternalBlue / Ransomware Lateral Probe"; content:"|ff|SMB"; offset:4; depth:4; sid:9000001; rev:1;)
alert tcp $HOME_NET any -> $EXTERNAL_NET [4444,5555,6666,9001,9050] (msg:"GATEOS-IDS Suspicious Outbound C2 / Tor Port"; flow:to_server,established; sid:9000002; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"GATEOS-IDS Executable Download Over Plain HTTP"; flow:established,to_client; content:"MZ"; offset:0; depth:2; sid:9000003; rev:1;)
`
