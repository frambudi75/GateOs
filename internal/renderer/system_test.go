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
