package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// InterfaceMode defines how an interface obtains its IP address.
type InterfaceMode string

const (
	ModeDHCP     InterfaceMode = "dhcp"
	ModeStatic   InterfaceMode = "static"
	ModePPPoE    InterfaceMode = "pppoe"
	ModeDisabled InterfaceMode = "disabled"
)

// Interface represents a logical firewall port (e.g. port1, port2, port2.10).
type Interface struct {
	ID         string        `json:"id"`
	OSName     string        `json:"os_name"`
	MAC        string        `json:"mac"`
	Driver     string        `json:"driver,omitempty"`
	Zone       string        `json:"zone"`
	Mode       InterfaceMode `json:"mode"`
	IPCIDR     string        `json:"ip_cidr,omitempty"`
	Gateway    string        `json:"gateway,omitempty"`
	VLANID      int           `json:"vlan_id,omitempty"`
	ParentID    string        `json:"parent_id,omitempty"`
	MTU         int           `json:"mtu,omitempty"`
	WANPriority int           `json:"wan_priority,omitempty"`
	WANWeight   int           `json:"wan_weight,omitempty"`
}

// Zone groups one or more interfaces under shared default policies.
type Zone struct {
	ID           string `json:"id"`
	Description  string `json:"description,omitempty"`
	DefaultInput string `json:"default_input"` // accept | drop
}

// Policy represents a zone-to-zone firewall rule.
type Policy struct {
	ID         int      `json:"id"`
	Priority   int      `json:"priority"`
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	SrcZone    string   `json:"src_zone"`
	DstZone    string   `json:"dst_zone"`
	SrcAddr    string   `json:"src_addr"` // "any" or CIDR/IP
	DstAddr    string   `json:"dst_addr"` // "any" or CIDR/IP
	Protocol   string   `json:"protocol"` // tcp | udp | icmp | any
	Ports      []int    `json:"ports,omitempty"`
	Action    string   `json:"action"` // accept | drop | reject
	NAT       bool     `json:"nat"`
	Log       bool     `json:"log"`
	RateLimit string   `json:"rate_limit,omitempty"` // e.g. "100/second", "60/minute"
	ConnLimit int      `json:"conn_limit,omitempty"`
}

// NATRule represents a Destination NAT (Port Forwarding) rule.
type NATRule struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	InInterface string `json:"in_interface"`
	Protocol    string `json:"protocol"` // tcp | udp
	ExtPort     int    `json:"ext_port"`
	IntIP       string `json:"int_ip"`
	IntPort     int    `json:"int_port"`
}

// DHCPPool configures DHCP server settings for a LAN/VLAN interface.
type DHCPPool struct {
	InterfaceID string       `json:"interface_id"`
	Enabled     bool         `json:"enabled"`
	RangeStart  string       `json:"range_start"`
	RangeEnd    string       `json:"range_end"`
	LeaseTime   string       `json:"lease_time"`
	DNSServers  []string     `json:"dns_servers,omitempty"`
	StaticHosts []StaticHost `json:"static_hosts,omitempty"`
}

// StaticHost binds a MAC address to a fixed IPv4 address.
type StaticHost struct {
	Name string `json:"name"`
	MAC  string `json:"mac"`
	IP   string `json:"ip"`
}

// DNSRecord defines a local static DNS host entry.
type DNSRecord struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	Enabled  bool   `json:"enabled"`
}

// DNSConfig configures local DNS resolution and upstream forwarders.
type DNSConfig struct {
	LocalDomain     string      `json:"local_domain,omitempty"`
	UpstreamServers []string    `json:"upstream_servers,omitempty"`
	CustomRecords   []DNSRecord `json:"custom_records,omitempty"`
}

// ThreatFilter configures DNS-level and IP-level malware/ad/phishing filtering.
type ThreatFilter struct {
	Enabled        bool     `json:"enabled"`
	BlockMalware   bool     `json:"block_malware"`
	BlockPhishing  bool     `json:"block_phishing"`
	BlockAds       bool     `json:"block_ads"`
	IPThreatFeed   bool     `json:"ip_threat_feed"`
	CustomBlocked  []string `json:"custom_blocked,omitempty"`
}

// SNMPConfig configures snmpd monitoring agent settings.
type SNMPConfig struct {
	Enabled     bool   `json:"enabled"`
	Community   string `json:"community"`
	Location    string `json:"location,omitempty"`
	Contact     string `json:"contact,omitempty"`
	AllowedCIDR string `json:"allowed_cidr,omitempty"`
}

// SSHConfig configures OpenSSH server settings.
type SSHConfig struct {
	Enabled    bool `json:"enabled"`
	Port       int  `json:"port,omitempty"`
	PermitRoot bool `json:"permit_root"`
}

// SystemSettings configures timezone, NTP, SNMP, and SSH.
type SystemSettings struct {
	Timezone   string     `json:"timezone"`
	NTPServers []string   `json:"ntp_servers"`
	SNMP       SNMPConfig `json:"snmp"`
	SSH        SSHConfig  `json:"ssh,omitempty"`
}

// WireGuardPeer represents a remote WireGuard client or site-to-site peer.
type WireGuardPeer struct {
	Name       string `json:"name"`
	PublicKey  string `json:"public_key"`
	AllowedIPs string `json:"allowed_ips"`
}

// WireGuardConfig configures the WireGuard VPN interface.
type WireGuardConfig struct {
	Enabled     bool            `json:"enabled"`
	Interface   string          `json:"interface"`
	ListenPort  int             `json:"listen_port"`
	AddressCIDR string          `json:"address_cidr"`
	PrivateKey  string          `json:"private_key,omitempty"`
	Peers       []WireGuardPeer `json:"peers,omitempty"`
}

// StaticRoute represents a kernel IPv4/IPv6 static route.
type StaticRoute struct {
	ID          int    `json:"id"`
	Name        string `json:"name,omitempty"`
	Enabled     bool   `json:"enabled"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	InterfaceID string `json:"interface_id,omitempty"`
	Metric      int    `json:"metric,omitempty"`
}

// PolicyRoute represents a policy-based routing (PBR) rule and routing table entry.
type PolicyRoute struct {
	ID          int    `json:"id"`
	Name        string `json:"name,omitempty"`
	Enabled     bool   `json:"enabled"`
	SrcCIDR     string `json:"src_cidr,omitempty"`
	DstCIDR     string `json:"dst_cidr,omitempty"`
	InterfaceID string `json:"interface_id"`
	Gateway     string `json:"gateway"`
	Table       int    `json:"table"`
	Priority    int    `json:"priority"`
}

// IPsecTunnel defines an IPsec site-to-site IKEv2 tunnel (strongSwan swanctl).
type IPsecTunnel struct {
	Name         string `json:"name"`
	Enabled      bool   `json:"enabled"`
	LocalID      string `json:"local_id"`
	RemoteAddr   string `json:"remote_addr"`
	RemoteID     string `json:"remote_id,omitempty"`
	LocalSubnet  string `json:"local_subnet"`
	RemoteSubnet string `json:"remote_subnet"`
	PSK          string `json:"psk"`
	IKEProposal  string `json:"ike_proposal,omitempty"`
	ESPProposal  string `json:"esp_proposal,omitempty"`
}

// IPsecConfig configures the IPsec VPN subsystem.
type IPsecConfig struct {
	Enabled bool          `json:"enabled"`
	Tunnels []IPsecTunnel `json:"tunnels,omitempty"`
}

// IDSConfig configures Suricata IDS/IPS integration.
type IDSConfig struct {
	Enabled    bool     `json:"enabled"`
	Mode       string   `json:"mode"` // "ids" | "ips"
	Interfaces []string `json:"interfaces,omitempty"`
	NFQueueNum int      `json:"nfqueue_num,omitempty"`
}

// HAConfig configures VRRP High Availability (keepalived).
type HAConfig struct {
	Enabled     bool   `json:"enabled"`
	Role        string `json:"role"` // "primary" | "backup"
	InterfaceID string `json:"interface_id"`
	VRID        int    `json:"vrid"`
	Priority    int    `json:"priority"`
	VirtualIP   string `json:"virtual_ip"`
	PeerIP      string `json:"peer_ip,omitempty"`
}

// ControllerConfig configures centralized fleet management registration.
type ControllerConfig struct {
	Enabled      bool   `json:"enabled"`
	ManagerURL   string `json:"manager_url,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	HeartbeatSec int    `json:"heartbeat_sec,omitempty"`
}

// Config is the single source of truth for GateOS.
type Config struct {
	Hostname     string          `json:"hostname"`
	System       SystemSettings  `json:"system"`
	Interfaces   []Interface     `json:"interfaces"`
	Zones        []Zone          `json:"zones"`
	Policies     []Policy        `json:"policies"`
	NATRules     []NATRule       `json:"nat_rules"`
	Routes       []StaticRoute   `json:"routes,omitempty"`
	PolicyRoutes []PolicyRoute   `json:"policy_routes,omitempty"`
	DHCPPools    []DHCPPool      `json:"dhcp_pools"`
	DNS          DNSConfig       `json:"dns,omitempty"`
	ThreatFilter ThreatFilter    `json:"threat_filter"`
	IDS          IDSConfig        `json:"ids,omitempty"`
	HA           HAConfig         `json:"ha,omitempty"`
	Controller   ControllerConfig `json:"controller,omitempty"`
	WireGuard    WireGuardConfig  `json:"wireguard"`
	IPsec        IPsecConfig      `json:"ipsec,omitempty"`
}

// DefaultConfig returns a safe out-of-the-box configuration.
func DefaultConfig() *Config {
	return &Config{
		Hostname: "gateos",
		System: SystemSettings{
			Timezone:   "Asia/Jakarta",
			NTPServers: []string{"0.id.pool.ntp.org", "time.google.com"},
			SNMP: SNMPConfig{
				Enabled:     false,
				Community:   "gateos-ro",
				Location:    "Server Room",
				AllowedCIDR: "10.10.1.0/24",
			},
			SSH: SSHConfig{
				Enabled:    true,
				Port:       22,
				PermitRoot: false,
			},
		},
		Zones: []Zone{
			{ID: "WAN", Description: "External Untrusted Network", DefaultInput: "drop"},
			{ID: "LAN", Description: "Internal Trusted Network", DefaultInput: "accept"},
			{ID: "DMZ", Description: "Demilitarized Zone", DefaultInput: "drop"},
		},
		Interfaces: []Interface{
			{ID: "port1", Zone: "WAN", Mode: ModeDHCP, MTU: 1500},
			{ID: "port2", Zone: "LAN", Mode: ModeStatic, IPCIDR: "10.10.1.1/24", MTU: 1500},
		},
		Policies: []Policy{
			{
				ID:       1,
				Priority: 100,
				Name:     "Allow LAN to WAN",
				Enabled:  true,
				SrcZone:  "LAN",
				DstZone:  "WAN",
				SrcAddr:  "any",
				DstAddr:  "any",
				Protocol: "any",
				Action:   "accept",
				NAT:      true,
				Log:      false,
			},
		},
		DHCPPools: []DHCPPool{
			{
				InterfaceID: "port2",
				Enabled:     true,
				RangeStart:  "10.10.1.100",
				RangeEnd:    "10.10.1.200",
				LeaseTime:   "12h",
				DNSServers:  []string{"10.10.1.1", "1.1.1.1"},
			},
		},
		DNS: DNSConfig{
			LocalDomain:     "gateos.lan",
			UpstreamServers: []string{"1.1.1.1", "9.9.9.9"},
		},
		ThreatFilter: ThreatFilter{
			Enabled:       true,
			BlockMalware:  true,
			BlockPhishing: true,
			BlockAds:      false,
			IPThreatFeed:  true,
		},
		WireGuard: WireGuardConfig{
			Enabled:     false,
			Interface:   "wg0",
			ListenPort:  51820,
			AddressCIDR: "10.20.0.1/24",
		},
	}
}

// Load reads Config from a JSON file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save writes Config to a JSON file atomically.
func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
