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

func TestRenderDnsmasqDNSConfig(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DNS = config.DNSConfig{
		LocalDomain:     "corp.lan",
		UpstreamServers: []string{"1.1.1.1", "8.8.8.8"},
		CustomRecords: []config.DNSRecord{
			{Hostname: "nas.corp.lan", IP: "10.10.1.50", Enabled: true},
			{Hostname: "disabled.corp.lan", IP: "10.10.1.99", Enabled: false},
		},
	}

	out := RenderDnsmasq(cfg)
	checks := []string{
		"domain=corp.lan",
		"local=/corp.lan/",
		"no-resolv",
		"server=1.1.1.1",
		"server=8.8.8.8",
		"address=/nas.corp.lan/10.10.1.50",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("expected dnsmasq DNS output to contain %q\nOutput:\n%s", want, out)
		}
	}
	if strings.Contains(out, "disabled.corp.lan") {
		t.Errorf("did not expect disabled DNS record in output:\n%s", out)
	}
}

func TestRenderDnsmasqSkipsUnboundInterface(t *testing.T) {
	cfg := config.DefaultConfig() // port2 has empty OSName and MAC by default
	out := RenderDnsmasq(cfg)
	if strings.Contains(out, "interface=port2") {
		t.Fatalf("expected unbound port2 DHCP pool to be skipped in dnsmasq.conf:\n%s", out)
	}
}

func TestRenderIPsecIDSAndAdvancedPolicy(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces[0].OSName = "enp1s0"
	cfg.Interfaces[1].OSName = "enp2s0"
	cfg.Policies = append(cfg.Policies, config.Policy{
		ID:        2,
		Priority:  200,
		Name:      "Rate Limit SSH",
		Enabled:   true,
		SrcZone:   "LAN",
		DstZone:   "WAN",
		SrcAddr:   "any",
		DstAddr:   "any",
		Protocol:  "tcp",
		Ports:     []int{22},
		Action:    "accept",
		RateLimit: "10/minute",
	})
	cfg.IDS = config.IDSConfig{
		Enabled:    true,
		Mode:       "ips",
		NFQueueNum: 3,
	}
	cfg.IPsec = config.IPsecConfig{
		Enabled: true,
		Tunnels: []config.IPsecTunnel{
			{
				Name:         "branch1",
				Enabled:      true,
				LocalID:      "hq.gateos.local",
				RemoteAddr:   "203.0.113.20",
				LocalSubnet:  "10.10.1.0/24",
				RemoteSubnet: "10.20.1.0/24",
				PSK:          "SuperSecretIPsecKey#1",
			},
		},
	}

	nftOut, err := RenderNFTables(cfg)
	if err != nil {
		t.Fatalf("RenderNFTables failed: %v", err)
	}
	if !strings.Contains(nftOut, "limit rate 10/minute accept") {
		t.Fatalf("expected rate-limit rule in nftables output:\n%s", nftOut)
	}
	if !strings.Contains(nftOut, "queue num 3 bypass") {
		t.Fatalf("expected IPS nfqueue hook in nftables output:\n%s", nftOut)
	}

	swan := RenderIPsec(cfg)
	if !strings.Contains(swan, "remote_addrs = 203.0.113.20") || !strings.Contains(swan, "local_ts = 10.10.1.0/24") {
		t.Fatalf("unexpected swanctl.conf:\n%s", swan)
	}

	suricata := RenderIDS(cfg)
	if !strings.Contains(suricata, "queue-num: 3") || !strings.Contains(suricata, "gateos-mode: ips") {
		t.Fatalf("unexpected suricata.yaml:\n%s", suricata)
	}
}

func TestRenderKeepalivedHA(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces[1].OSName = "enp2s0"
	cfg.HA = config.HAConfig{
		Enabled:     true,
		Role:        "primary",
		InterfaceID: "port2",
		VRID:        51,
		Priority:    180,
		VirtualIP:   "10.10.1.254/24",
		PeerIP:      "10.10.1.2",
	}
	if err := ValidateFirewall(cfg); err != nil {
		t.Fatalf("expected valid HA config, got %v", err)
	}
	out := RenderKeepalived(cfg)
	checks := []string{
		"state MASTER",
		"interface enp2s0",
		"virtual_router_id 51",
		"priority 180",
		"10.10.1.2",
		"10.10.1.254/24",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in keepalived.conf:\n%s", want, out)
		}
	}
}

func TestRenderNFTablesIPv6AndSanitization(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces[0].OSName = "enp1s0"
	cfg.Interfaces[1].OSName = "enp2s0"
	cfg.Policies = append(cfg.Policies,
		config.Policy{
			ID:       2,
			Priority: 200,
			Name:     "Allow\nflush ruleset",
			Enabled:  true,
			SrcZone:  "LAN",
			DstZone:  "WAN",
			SrcAddr:  "2001:db8:1::/64",
			DstAddr:  "2001:db8:2::10",
			Protocol: "tcp",
			Ports:    []int{443},
			Action:   "accept",
		},
		config.Policy{
			ID:       3,
			Priority: 300,
			Name:     "Allow ICMPv6",
			Enabled:  true,
			SrcZone:  "LAN",
			DstZone:  "WAN",
			SrcAddr:  "any",
			DstAddr:  "any",
			Protocol: "icmpv6",
			Action:   "accept",
		},
	)

	out, err := RenderNFTables(cfg)
	if err != nil {
		t.Fatalf("RenderNFTables failed: %v", err)
	}
	checks := []string{
		"ip6 saddr 2001:db8:1::/64 ip6 daddr 2001:db8:2::10 tcp dport { 443 } accept",
		"meta l4proto ipv6-icmp accept",
		"# Policy 2: Allowflush ruleset",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q\nOutput:\n%s", want, out)
		}
	}
	if strings.Count(out, "\nflush ruleset\n") != 1 {
		t.Fatalf("expected exactly one standalone flush ruleset statement, got:\n%s", out)
	}
}

func TestValidateFirewallRejectsInvalidConfigs(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(cfg *config.Config)
	}{
		{
			name: "anti-lockout when sole LAN interface is disabled",
			mutate: func(cfg *config.Config) {
				cfg.Interfaces[1].Mode = config.ModeDisabled
			},
		},
		{
			name: "anti-lockout when sole LAN interface is moved to WAN",
			mutate: func(cfg *config.Config) {
				cfg.Interfaces[1].Zone = "WAN"
			},
		},
		{
			name: "unknown src_zone",
			mutate: func(cfg *config.Config) {
				cfg.Policies[0].SrcZone = "GUEST"
			},
		},
		{
			name: "ports specified on protocol any",
			mutate: func(cfg *config.Config) {
				cfg.Policies[0].Protocol = "any"
				cfg.Policies[0].Ports = []int{80}
			},
		},
		{
			name: "ports specified on protocol icmp",
			mutate: func(cfg *config.Config) {
				cfg.Policies[0].Protocol = "icmp"
				cfg.Policies[0].Ports = []int{80}
			},
		},
		{
			name: "mixed IPv4 src and IPv6 dst",
			mutate: func(cfg *config.Config) {
				cfg.Policies[0].SrcAddr = "10.10.1.0/24"
				cfg.Policies[0].DstAddr = "2001:db8::/32"
			},
		},
		{
			name: "icmp with IPv6 address",
			mutate: func(cfg *config.Config) {
				cfg.Policies[0].Protocol = "icmp"
				cfg.Policies[0].SrcAddr = "2001:db8::/64"
			},
		},
		{
			name: "icmpv6 with IPv4 address",
			mutate: func(cfg *config.Config) {
				cfg.Policies[0].Protocol = "icmpv6"
				cfg.Policies[0].DstAddr = "1.1.1.1"
			},
		},
		{
			name: "invalid action",
			mutate: func(cfg *config.Config) {
				cfg.Policies[0].Action = "allow"
			},
		},
		{
			name: "nat rule unknown interface",
			mutate: func(cfg *config.Config) {
				cfg.NATRules = []config.NATRule{{
					ID:          1,
					Name:        "Bad NAT",
					Enabled:     true,
					InInterface: "port99",
					Protocol:    "tcp",
					ExtPort:     80,
					IntIP:       "10.10.1.10",
					IntPort:     80,
				}}
			},
		},
		{
			name: "nat rule ipv6 int_ip",
			mutate: func(cfg *config.Config) {
				cfg.NATRules = []config.NATRule{{
					ID:          1,
					Name:        "IPv6 NAT",
					Enabled:     true,
					InInterface: "port1",
					Protocol:    "tcp",
					ExtPort:     80,
					IntIP:       "2001:db8::10",
					IntPort:     80,
				}}
			},
		},
		{
			name: "static route invalid cidr",
			mutate: func(cfg *config.Config) {
				cfg.Routes = []config.StaticRoute{{
					ID:          1,
					Enabled:     true,
					Destination: "not-a-cidr",
					Gateway:     "10.10.1.254",
				}}
			},
		},
		{
			name: "static route mixed IPv4/IPv6 family",
			mutate: func(cfg *config.Config) {
				cfg.Routes = []config.StaticRoute{{
					ID:          1,
					Enabled:     true,
					Destination: "192.168.10.0/24",
					Gateway:     "2001:db8::1",
				}}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			tc.mutate(cfg)
			if err := ValidateFirewall(cfg); err == nil {
				t.Fatalf("expected ValidateFirewall error for %s, got nil", tc.name)
			}
			if _, err := RenderNFTables(cfg); err == nil {
				t.Fatalf("expected RenderNFTables error for %s, got nil", tc.name)
			}
		})
	}
}
