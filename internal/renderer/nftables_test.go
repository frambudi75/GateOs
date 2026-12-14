package renderer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gateos/internal/config"
)

func TestRenderNFTablesDefault(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces[0].OSName = "enp1s0"
	cfg.Interfaces[1].OSName = "enp2s0"
	cfg.NATRules = []config.NATRule{
		{
			ID:          1,
			Name:        "Web Server",
			Enabled:     true,
			InInterface: "port1",
			Protocol:    "tcp",
			ExtPort:     443,
			IntIP:       "10.10.1.50",
			IntPort:     8443,
		},
	}

	out, err := RenderNFTables(cfg)
	if err != nil {
		t.Fatalf("RenderNFTables failed: %v", err)
	}

	checks := []string{
		"table inet gateos_filter",
		`iifname { "enp2s0" } accept`,
		`iifname { "enp1s0" } counter drop`,
		`iifname { "enp2s0" } oifname { "enp1s0" } accept`,
		`iifname "enp1s0" tcp dport 443 dnat to 10.10.1.50:8443`,
		`oifname { "enp1s0" } masquerade`,
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q\nOutput:\n%s", want, out)
		}
	}
}

func TestDnsmasqOnlyIncludesSyncedFeeds(t *testing.T) {
	old := FeedsDir
	FeedsDir = t.TempDir()
	defer func() { FeedsDir = old }()

	cfg := config.DefaultConfig() // malware + phishing enabled by default
	if out := RenderDnsmasq(cfg); strings.Contains(out, "conf-file=") {
		t.Fatalf("expected no conf-file before feeds exist:\n%s", out)
	}

	_ = os.WriteFile(filepath.Join(FeedsDir, "dns-malware.conf"), []byte("address=/x.example/0.0.0.0\n"), 0644)
	out := RenderDnsmasq(cfg)
	if !strings.Contains(out, "dns-malware.conf") || strings.Contains(out, "dns-phishing.conf") {
		t.Fatalf("expected only the synced malware feed:\n%s", out)
	}
}

func TestRenderDnsmasqDefault(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces[1].OSName = "enp2s0"
	cfg.DHCPPools[0].StaticHosts = []config.StaticHost{
		{Name: "nas", MAC: "aa:bb:cc:dd:ee:99", IP: "10.10.1.50"},
	}

	out := RenderDnsmasq(cfg)
	checks := []string{
		"interface=enp2s0",
		"dhcp-range=interface:enp2s0,10.10.1.100,10.10.1.200,12h",
		"dhcp-option=interface:enp2s0,6,10.10.1.1,1.1.1.1",
		"dhcp-host=aa:bb:cc:dd:ee:99,10.10.1.50,nas",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("expected dnsmasq output to contain %q\nOutput:\n%s", want, out)
		}
	}
}
