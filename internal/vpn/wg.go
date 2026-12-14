package vpn

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// KeyPair holds a base64-encoded Curve25519 WireGuard keypair.
type KeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// GenerateKeyPair creates a real Curve25519 keypair using Go stdlib crypto/ecdh.
func GenerateKeyPair() (KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// PublicFromPrivate derives the base64 Curve25519 public key from a base64 private key.
func PublicFromPrivate(privB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil {
		return "", err
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// ClientConfigParams describes a FortiClient-style WireGuard client profile.
type ClientConfigParams struct {
	ClientPrivateKey string
	ClientAddress    string
	ServerPublicKey  string
	ServerEndpoint   string
	ListenPort       int
	TunnelMode       string // "split" or "full"
	LANSubnet        string
	DNSServer        string
}

// RenderClientConfig builds a ready-to-import WireGuard .conf file for Windows/macOS/mobile.
func RenderClientConfig(p ClientConfigParams) string {
	allowedIPs := "0.0.0.0/0, ::/0"
	if strings.ToLower(p.TunnelMode) == "split" {
		if p.LANSubnet != "" {
			allowedIPs = p.LANSubnet
		} else {
			allowedIPs = "10.10.1.0/24"
		}
	}

	port := p.ListenPort
	if port == 0 {
		port = 51820
	}
	endpoint := strings.TrimSpace(p.ServerEndpoint)
	if endpoint != "" && !strings.Contains(endpoint, ":") {
		endpoint = fmt.Sprintf("%s:%d", endpoint, port)
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", p.ClientPrivateKey))
	b.WriteString(fmt.Sprintf("Address = %s\n", p.ClientAddress))
	if p.DNSServer != "" {
		b.WriteString(fmt.Sprintf("DNS = %s\n", p.DNSServer))
	}
	b.WriteString("\n[Peer]\n")
	b.WriteString(fmt.Sprintf("PublicKey = %s\n", p.ServerPublicKey))
	if endpoint != "" {
		b.WriteString(fmt.Sprintf("Endpoint = %s\n", endpoint))
	}
	b.WriteString(fmt.Sprintf("AllowedIPs = %s\n", allowedIPs))
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String()
}
