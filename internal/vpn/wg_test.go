package vpn

import (
	"strings"
	"testing"
)

func TestGenerateKeyPairAndClientConfig(t *testing.T) {
	srvKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	derivedPub, err := PublicFromPrivate(srvKP.PrivateKey)
	if err != nil || derivedPub != srvKP.PublicKey {
		t.Fatalf("PublicFromPrivate mismatch: %v", err)
	}

	cliKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("client GenerateKeyPair failed: %v", err)
	}

	conf := RenderClientConfig(ClientConfigParams{
		ClientPrivateKey: cliKP.PrivateKey,
		ClientAddress:    "10.20.0.2/32",
		ServerPublicKey:  srvKP.PublicKey,
		ServerEndpoint:   "vpn.example.com",
		ListenPort:       51820,
		TunnelMode:       "full",
		DNSServer:        "10.20.0.1",
	})

	if !strings.Contains(conf, "Endpoint = vpn.example.com:51820") ||
		!strings.Contains(conf, "AllowedIPs = 0.0.0.0/0, ::/0") {
		t.Fatalf("unexpected client config:\n%s", conf)
	}
}
