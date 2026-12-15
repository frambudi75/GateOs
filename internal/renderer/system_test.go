package renderer

import (
	"strings"
	"testing"

	"gateos/internal/config"
)

func TestRenderSystemSNMPAndWireGuard(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.System.SNMP.Enabled = true
	cfg.System.SNMP.Community = "my-ro-comm"
	cfg.System.SNMP.AllowedCIDR = "10.10.1.0/24"
	cfg.WireGuard.Enabled = true
	cfg.WireGuard.ListenPort = 51820
	cfg.WireGuard.Peers = []config.WireGuardPeer{
		{Name: "laptop", PublicKey: "PUBKEY123", AllowedIPs: "10.20.0.2/32"},
	}

	ts := RenderTimesyncd(cfg)
	if !strings.Contains(ts, "NTP=0.id.pool.ntp.org time.google.com") {
		t.Fatalf("unexpected timesyncd.conf:\n%s", ts)
	}

	snmp := RenderSNMPd(cfg)
	if !strings.Contains(snmp, "rocommunity my-ro-comm 10.10.1.0/24") {
		t.Fatalf("unexpected snmpd.conf:\n%s", snmp)
	}

	wg := RenderWireGuard(cfg)
	if !strings.Contains(wg, "ListenPort = 51820") || !strings.Contains(wg, "PublicKey = PUBKEY123") {
		t.Fatalf("unexpected wg0.conf:\n%s", wg)
	}
}

func TestRenderNetworkdModesAndDisabledVLAN(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces[0].OSName = "enp1s0"
	cfg.Interfaces[0].Mode = config.ModePPPoE
	cfg.Interfaces[1].OSName = "enp2s0"
	cfg.Interfaces = append(cfg.Interfaces,
		config.Interface{
			ID:       "port2.10",
			OSName:   "enp2s0.10",
			Zone:     "DMZ",
			Mode:     config.ModeStatic,
			IPCIDR:   "10.10.10.1/24",
			VLANID:   10,
			ParentID: "port2",
			MTU:      1500,
		},
		config.Interface{
			ID:       "port2.99",
			OSName:   "enp2s0.99",
			Zone:     "DMZ",
			Mode:     config.ModeDisabled,
			VLANID:   99,
			ParentID: "port2",
			MTU:      1500,
		},
	)

	files := RenderNetworkd(cfg)
	byName := make(map[string]string, len(files))
	for _, f := range files {
		byName[f.Filename] = f.Content
	}

	port1Net := byName["20-gateos-port1.network"]
	if !strings.Contains(port1Net, "DHCP=no") || !strings.Contains(port1Net, "ConfigureWithoutCarrier=yes") {
		t.Fatalf("expected PPPoE networkd directives for port1:\n%s", port1Net)
	}
	if _, ok := byName["10-gateos-enp2s0.10.netdev"]; !ok {
		t.Fatalf("expected active VLAN netdev 10-gateos-enp2s0.10.netdev")
	}
	if _, ok := byName["10-gateos-enp2s0.99.netdev"]; ok {
		t.Fatalf("did not expect disabled VLAN netdev 10-gateos-enp2s0.99.netdev")
	}
	port2Net := byName["20-gateos-port2.network"]
	if !strings.Contains(port2Net, "VLAN=enp2s0.10") || strings.Contains(port2Net, "VLAN=enp2s0.99") {
		t.Fatalf("unexpected VLAN list on port2:\n%s", port2Net)
	}
}

func TestRenderNetworkdStaticRoutes(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces[0].OSName = "enp1s0"
	cfg.Interfaces[1].OSName = "enp2s0"
	cfg.Routes = []config.StaticRoute{
		{
			ID:          1,
			Name:        "Branch Office",
			Enabled:     true,
			Destination: "192.168.50.0/24",
			Gateway:     "10.10.1.254",
			InterfaceID: "port2",
			Metric:      100,
		},
	}

	files := RenderNetworkd(cfg)
	var port2Net string
	for _, f := range files {
		if f.Filename == "20-gateos-port2.network" {
			port2Net = f.Content
			break
		}
	}
	checks := []string{
		"[Route]",
		"Destination=192.168.50.0/24",
		"Gateway=10.10.1.254",
		"Metric=100",
	}
	for _, want := range checks {
		if !strings.Contains(port2Net, want) {
			t.Fatalf("expected %q in port2 networkd file:\n%s", want, port2Net)
		}
	}
}

func TestRenderNetworkdMultiWANMetric(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces[0].OSName = "enp1s0"
	cfg.Interfaces[0].WANPriority = 1
	cfg.Interfaces = append(cfg.Interfaces, config.Interface{
		ID:          "port3",
		OSName:      "enp3s0",
		Zone:        "WAN",
		Mode:        config.ModeStatic,
		IPCIDR:      "198.51.100.2/24",
		Gateway:     "198.51.100.1",
		WANPriority: 2,
		MTU:         1500,
	})

	files := RenderNetworkd(cfg)
	byName := make(map[string]string, len(files))
	for _, f := range files {
		byName[f.Filename] = f.Content
	}
	if !strings.Contains(byName["20-gateos-port1.network"], "[DHCPv4]\nRouteMetric=100") {
		t.Fatalf("expected primary WAN DHCP RouteMetric=100:\n%s", byName["20-gateos-port1.network"])
	}
	if !strings.Contains(byName["20-gateos-port3.network"], "[Route]\nGateway=198.51.100.1\nMetric=200") {
		t.Fatalf("expected backup WAN static route Metric=200:\n%s", byName["20-gateos-port3.network"])
	}
}

func TestRenderNetworkdPolicyBasedRouting(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces[0].OSName = "enp1s0"
	cfg.Interfaces[1].OSName = "enp2s0"
	cfg.PolicyRoutes = []config.PolicyRoute{
		{
			ID:          1,
			Name:        "Guest via WAN2",
			Enabled:     true,
			SrcCIDR:     "10.10.20.0/24",
			InterfaceID: "port1",
			Gateway:     "203.0.113.1",
			Table:       100,
			Priority:    110,
		},
	}

	files := RenderNetworkd(cfg)
	var port1Net string
	for _, f := range files {
		if f.Filename == "20-gateos-port1.network" {
			port1Net = f.Content
			break
		}
	}
	checks := []string{
		"[Route]\nGateway=203.0.113.1\nTable=100",
		"[RoutingPolicyRule]\nFrom=10.10.20.0/24\nTable=100\nPriority=110",
	}
	for _, want := range checks {
		if !strings.Contains(port1Net, want) {
			t.Fatalf("expected %q in port1 networkd file:\n%s", want, port1Net)
		}
	}
}
