package config

import "testing"

func TestCloneIsDeep(t *testing.T) {
	orig := DefaultConfig()
	orig.WireGuard.Peers = []WireGuardPeer{{Name: "a"}}
	cp := orig.Clone()
	cp.WireGuard.Peers[0].Name = "changed"
	cp.DHCPPools[0].DNSServers[0] = "9.9.9.9"
	if orig.WireGuard.Peers[0].Name != "a" || orig.DHCPPools[0].DNSServers[0] == "9.9.9.9" {
		t.Fatalf("Clone shares nested slices with the original")
	}
}
