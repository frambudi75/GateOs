package renderer

import (
	"bytes"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gateos/internal/config"
)

var rateLimitRe = regexp.MustCompile(`^[1-9][0-9]*/(second|minute|hour)$`)

func parseAddrFamily(addr string) (string, error) {
	a := strings.TrimSpace(addr)
	if a == "" || a == "any" {
		return "", nil
	}
	if ip := net.ParseIP(a); ip != nil {
		if ip.To4() != nil {
			return "ip", nil
		}
		return "ip6", nil
	}
	if ip, _, err := net.ParseCIDR(a); err == nil {
		if ip.To4() != nil {
			return "ip", nil
		}
		return "ip6", nil
	}
	return "", fmt.Errorf("invalid IP or CIDR %q", addr)
}

// ValidatePolicy validates a single firewall policy against available zones.
func ValidatePolicy(p config.Policy, zones map[string]config.Zone) error {
	if p.SrcZone == "" {
		return fmt.Errorf("policy %q: src_zone is required", stripControl(p.Name))
	}
	if _, ok := zones[p.SrcZone]; !ok {
		return fmt.Errorf("policy %q: unknown src_zone %q", stripControl(p.Name), p.SrcZone)
	}
	if p.DstZone == "" {
		return fmt.Errorf("policy %q: dst_zone is required", stripControl(p.Name))
	}
	if _, ok := zones[p.DstZone]; !ok {
		return fmt.Errorf("policy %q: unknown dst_zone %q", stripControl(p.Name), p.DstZone)
	}

	srcFam, err := parseAddrFamily(p.SrcAddr)
	if err != nil {
		return fmt.Errorf("policy %q src_addr: %w", stripControl(p.Name), err)
	}
	dstFam, err := parseAddrFamily(p.DstAddr)
	if err != nil {
		return fmt.Errorf("policy %q dst_addr: %w", stripControl(p.Name), err)
	}
	if srcFam != "" && dstFam != "" && srcFam != dstFam {
		return fmt.Errorf("policy %q: src_addr and dst_addr cannot mix IPv4 and IPv6", stripControl(p.Name))
	}

	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	if proto == "" {
		proto = "any"
	}
	switch proto {
	case "any", "tcp", "udp", "icmp", "icmpv6":
	default:
		return fmt.Errorf("policy %q: invalid protocol %q", stripControl(p.Name), p.Protocol)
	}

	if len(p.Ports) > 0 && proto != "tcp" && proto != "udp" {
		return fmt.Errorf("policy %q: ports can only be specified for tcp or udp protocol", stripControl(p.Name))
	}
	for _, port := range p.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("policy %q: port %d must be between 1 and 65535", stripControl(p.Name), port)
		}
	}

	fam := srcFam
	if fam == "" {
		fam = dstFam
	}
	if proto == "icmp" && fam == "ip6" {
		return fmt.Errorf("policy %q: protocol icmp cannot be used with IPv6 addresses; use icmpv6", stripControl(p.Name))
	}
	if proto == "icmpv6" && fam == "ip" {
		return fmt.Errorf("policy %q: protocol icmpv6 cannot be used with IPv4 addresses; use icmp", stripControl(p.Name))
	}

	action := strings.ToLower(strings.TrimSpace(p.Action))
	switch action {
	case "accept", "drop", "reject":
	default:
		return fmt.Errorf("policy %q: invalid action %q", stripControl(p.Name), p.Action)
	}
	if p.RateLimit != "" && !rateLimitRe.MatchString(strings.TrimSpace(p.RateLimit)) {
		return fmt.Errorf("policy %q: invalid rate_limit %q (expected e.g. 100/second)", stripControl(p.Name), p.RateLimit)
	}
	if p.ConnLimit < 0 {
		return fmt.Errorf("policy %q: conn_limit cannot be negative", stripControl(p.Name))
	}
	return nil
}

// ValidateNATRule validates a single DNAT port-forwarding rule.
func ValidateNATRule(nat config.NATRule, ifaces map[string]config.Interface) error {
	if nat.InInterface == "" {
		return fmt.Errorf("nat rule %q: in_interface is required", stripControl(nat.Name))
	}
	if _, ok := ifaces[nat.InInterface]; !ok {
		return fmt.Errorf("nat rule %q references unknown interface %q", stripControl(nat.Name), nat.InInterface)
	}
	proto := strings.ToLower(strings.TrimSpace(nat.Protocol))
	if proto != "tcp" && proto != "udp" {
		return fmt.Errorf("nat rule %q has invalid protocol %q", stripControl(nat.Name), nat.Protocol)
	}
	if nat.ExtPort < 1 || nat.ExtPort > 65535 || nat.IntPort < 1 || nat.IntPort > 65535 {
		return fmt.Errorf("nat rule %q: ports must be between 1 and 65535", stripControl(nat.Name))
	}
	ip := net.ParseIP(strings.TrimSpace(nat.IntIP))
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("nat rule %q: int_ip must be a valid IPv4 address", stripControl(nat.Name))
	}
	return nil
}

// ValidateFirewall checks zones, interfaces (including anti-lockout), policies, and NAT rules.
func ValidateFirewall(cfg *config.Config) error {
	if cfg == nil {
		return fmt.Errorf("config is nil")
	}

	zones := make(map[string]config.Zone, len(cfg.Zones))
	for _, z := range cfg.Zones {
		if z.ID == "" {
			return fmt.Errorf("zone id is required")
		}
		if _, dup := zones[z.ID]; dup {
			return fmt.Errorf("duplicate zone %q", z.ID)
		}
		if z.DefaultInput != "accept" && z.DefaultInput != "drop" {
			return fmt.Errorf("zone %q: default_input must be accept or drop", z.ID)
		}
		zones[z.ID] = z
	}

	ifaces := make(map[string]config.Interface, len(cfg.Interfaces))
	seenMAC := make(map[string]string)
	mgmtIfaces := 0
	for _, iface := range cfg.Interfaces {
		if !isValidIfaceName(iface.ID) {
			return fmt.Errorf("invalid interface id %q", iface.ID)
		}
		if _, dup := ifaces[iface.ID]; dup {
			return fmt.Errorf("duplicate interface id %q", iface.ID)
		}
		if iface.OSName != "" && !isValidIfaceName(iface.OSName) {
			return fmt.Errorf("interface %q: invalid os_name %q", iface.ID, iface.OSName)
		}
		if iface.VLANID == 0 && iface.MAC != "" {
			hw, err := net.ParseMAC(iface.MAC)
			if err != nil {
				return fmt.Errorf("interface %q: invalid mac %q", iface.ID, iface.MAC)
			}
			macKey := strings.ToLower(hw.String())
			if prevID, dup := seenMAC[macKey]; dup {
				return fmt.Errorf("duplicate mac %q bound to both %s and %s", macKey, prevID, iface.ID)
			}
			seenMAC[macKey] = iface.ID
		}
		if iface.MTU != 0 && (iface.MTU < 576 || iface.MTU > 9216) {
			return fmt.Errorf("interface %q: mtu must be between 576 and 9216", iface.ID)
		}
		if iface.WANPriority < 0 || iface.WANWeight < 0 {
			return fmt.Errorf("interface %q: wan_priority and wan_weight cannot be negative", iface.ID)
		}
		switch iface.Mode {
		case config.ModeDHCP, config.ModeStatic, config.ModePPPoE, config.ModeDisabled:
		default:
			return fmt.Errorf("interface %q: invalid mode %q", iface.ID, iface.Mode)
		}
		if iface.Mode == config.ModeStatic {
			if iface.IPCIDR == "" {
				return fmt.Errorf("interface %q: static mode requires a valid ip_cidr", iface.ID)
			}
			if _, _, err := net.ParseCIDR(iface.IPCIDR); err != nil {
				return fmt.Errorf("interface %q: static mode requires a valid ip_cidr", iface.ID)
			}
		} else if iface.IPCIDR != "" {
			if _, _, err := net.ParseCIDR(iface.IPCIDR); err != nil {
				return fmt.Errorf("interface %q: invalid ip_cidr %q", iface.ID, iface.IPCIDR)
			}
		}
		if iface.Gateway != "" && net.ParseIP(iface.Gateway) == nil {
			return fmt.Errorf("interface %q: invalid gateway %q", iface.ID, iface.Gateway)
		}
		if iface.Zone != "" {
			z, ok := zones[iface.Zone]
			if !ok {
				return fmt.Errorf("interface %q: unknown zone %q", iface.ID, iface.Zone)
			}
			if iface.Mode != config.ModeDisabled && z.DefaultInput == "accept" {
				mgmtIfaces++
			}
		}
		ifaces[iface.ID] = iface
	}

	for _, iface := range cfg.Interfaces {
		if iface.VLANID == 0 {
			continue
		}
		if iface.VLANID < 1 || iface.VLANID > 4094 {
			return fmt.Errorf("vlan interface %q: vlan_id must be between 1 and 4094", iface.ID)
		}
		parent, ok := ifaces[iface.ParentID]
		if !ok {
			return fmt.Errorf("vlan interface %q: unknown parent_id %q", iface.ID, iface.ParentID)
		}
		if parent.VLANID > 0 {
			return fmt.Errorf("vlan interface %q: parent %q cannot itself be a VLAN", iface.ID, iface.ParentID)
		}
		if iface.Mode != config.ModeDisabled && parent.Mode == config.ModeDisabled {
			return fmt.Errorf("vlan interface %q cannot be active while parent %q is disabled", iface.ID, iface.ParentID)
		}
	}

	if mgmtIfaces == 0 {
		return fmt.Errorf("anti-lockout: at least one active interface must remain in an input-accepting management zone")
	}

	seenPolicyID := make(map[int]bool, len(cfg.Policies))
	for _, p := range cfg.Policies {
		if p.ID > 0 {
			if seenPolicyID[p.ID] {
				return fmt.Errorf("duplicate policy id %d", p.ID)
			}
			seenPolicyID[p.ID] = true
		}
		if err := ValidatePolicy(p, zones); err != nil {
			return err
		}
	}

	seenNATID := make(map[int]bool, len(cfg.NATRules))
	for _, nat := range cfg.NATRules {
		if nat.ID > 0 {
			if seenNATID[nat.ID] {
				return fmt.Errorf("duplicate nat id %d", nat.ID)
			}
			seenNATID[nat.ID] = true
		}
		if err := ValidateNATRule(nat, ifaces); err != nil {
			return err
		}
	}

	seenRouteID := make(map[int]bool, len(cfg.Routes))
	for _, r := range cfg.Routes {
		if r.ID > 0 {
			if seenRouteID[r.ID] {
				return fmt.Errorf("duplicate route id %d", r.ID)
			}
			seenRouteID[r.ID] = true
		}
		if err := ValidateRoute(r, ifaces); err != nil {
			return err
		}
	}

	seenDHCP := make(map[string]bool, len(cfg.DHCPPools))
	for _, pool := range cfg.DHCPPools {
		if seenDHCP[pool.InterfaceID] {
			return fmt.Errorf("duplicate dhcp pool for interface %q", pool.InterfaceID)
		}
		seenDHCP[pool.InterfaceID] = true
		if err := ValidateDHCPPool(pool, ifaces); err != nil {
			return err
		}
	}

	if err := ValidateDNS(cfg.DNS); err != nil {
		return err
	}

	seenPBR := make(map[int]bool, len(cfg.PolicyRoutes))
	for _, pr := range cfg.PolicyRoutes {
		if pr.ID > 0 {
			if seenPBR[pr.ID] {
				return fmt.Errorf("duplicate policy route id %d", pr.ID)
			}
			seenPBR[pr.ID] = true
		}
		if err := ValidatePolicyRoute(pr, ifaces); err != nil {
			return err
		}
	}

	if err := ValidateIPsec(cfg.IPsec); err != nil {
		return err
	}
	if err := ValidateIDS(cfg.IDS, ifaces); err != nil {
		return err
	}
	if err := ValidateHA(cfg.HA, ifaces); err != nil {
		return err
	}

	return nil
}

// ValidateHA validates VRRP High Availability configuration.
func ValidateHA(ha config.HAConfig, ifaces map[string]config.Interface) error {
	if !ha.Enabled {
		return nil
	}
	role := strings.ToLower(strings.TrimSpace(ha.Role))
	if role != "primary" && role != "backup" {
		return fmt.Errorf("ha: role must be primary or backup")
	}
	iface, ok := ifaces[ha.InterfaceID]
	if !ok {
		return fmt.Errorf("ha: unknown interface_id %q", ha.InterfaceID)
	}
	if iface.Mode == config.ModeDisabled {
		return fmt.Errorf("ha: interface %q is disabled", ha.InterfaceID)
	}
	if ha.VRID < 1 || ha.VRID > 255 {
		return fmt.Errorf("ha: vrid must be between 1 and 255")
	}
	if _, _, err := net.ParseCIDR(strings.TrimSpace(ha.VirtualIP)); err != nil {
		return fmt.Errorf("ha: virtual_ip must be a valid CIDR (e.g. 10.10.1.254/24)")
	}
	if ha.PeerIP != "" && net.ParseIP(strings.TrimSpace(ha.PeerIP)) == nil {
		return fmt.Errorf("ha: invalid peer_ip %q", ha.PeerIP)
	}
	return nil
}

// ValidatePolicyRoute validates a Policy-Based Routing rule.
func ValidatePolicyRoute(pr config.PolicyRoute, ifaces map[string]config.Interface) error {
	if pr.SrcCIDR == "" && pr.DstCIDR == "" {
		return fmt.Errorf("policy route %q: src_cidr or dst_cidr is required", stripControl(pr.Name))
	}
	if pr.SrcCIDR != "" {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(pr.SrcCIDR)); err != nil {
			return fmt.Errorf("policy route %q: invalid src_cidr %q", stripControl(pr.Name), pr.SrcCIDR)
		}
	}
	if pr.DstCIDR != "" {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(pr.DstCIDR)); err != nil {
			return fmt.Errorf("policy route %q: invalid dst_cidr %q", stripControl(pr.Name), pr.DstCIDR)
		}
	}
	if net.ParseIP(strings.TrimSpace(pr.Gateway)) == nil {
		return fmt.Errorf("policy route %q: invalid gateway %q", stripControl(pr.Name), pr.Gateway)
	}
	iface, ok := ifaces[pr.InterfaceID]
	if !ok {
		return fmt.Errorf("policy route %q: unknown interface_id %q", stripControl(pr.Name), pr.InterfaceID)
	}
	if pr.Enabled && iface.Mode == config.ModeDisabled {
		return fmt.Errorf("policy route %q: interface %q is disabled", stripControl(pr.Name), pr.InterfaceID)
	}
	if pr.Table < 1 || pr.Table > 252 {
		return fmt.Errorf("policy route %q: table must be between 1 and 252", stripControl(pr.Name))
	}
	if pr.Priority < 0 {
		return fmt.Errorf("policy route %q: priority cannot be negative", stripControl(pr.Name))
	}
	return nil
}

// ValidateIPsec validates strongSwan IPsec tunnel configuration.
func ValidateIPsec(ipsec config.IPsecConfig) error {
	seen := make(map[string]bool, len(ipsec.Tunnels))
	for _, t := range ipsec.Tunnels {
		name := stripControl(t.Name)
		if !isValidIfaceName(name) {
			return fmt.Errorf("ipsec tunnel: invalid name %q", t.Name)
		}
		if seen[name] {
			return fmt.Errorf("ipsec tunnel: duplicate name %q", name)
		}
		seen[name] = true
		if net.ParseIP(strings.TrimSpace(t.RemoteAddr)) == nil {
			return fmt.Errorf("ipsec tunnel %q: invalid remote_addr %q", name, t.RemoteAddr)
		}
		if _, _, err := net.ParseCIDR(strings.TrimSpace(t.LocalSubnet)); err != nil {
			return fmt.Errorf("ipsec tunnel %q: invalid local_subnet %q", name, t.LocalSubnet)
		}
		if _, _, err := net.ParseCIDR(strings.TrimSpace(t.RemoteSubnet)); err != nil {
			return fmt.Errorf("ipsec tunnel %q: invalid remote_subnet %q", name, t.RemoteSubnet)
		}
		if t.Enabled && len(t.PSK) < 8 {
			return fmt.Errorf("ipsec tunnel %q: psk must be at least 8 characters", name)
		}
	}
	return nil
}

// ValidateIDS validates Suricata IDS/IPS integration settings.
func ValidateIDS(ids config.IDSConfig, ifaces map[string]config.Interface) error {
	if !ids.Enabled {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(ids.Mode))
	if mode != "ids" && mode != "ips" {
		return fmt.Errorf("ids: mode must be ids or ips")
	}
	if ids.NFQueueNum < 0 || ids.NFQueueNum > 65535 {
		return fmt.Errorf("ids: nfqueue_num must be between 0 and 65535")
	}
	for _, id := range ids.Interfaces {
		if _, ok := ifaces[id]; !ok {
			return fmt.Errorf("ids: unknown interface %q", id)
		}
	}
	return nil
}

// ValidateDHCPPool validates a DHCP server pool configuration.
func ValidateDHCPPool(pool config.DHCPPool, ifaces map[string]config.Interface) error {
	iface, ok := ifaces[pool.InterfaceID]
	if !ok {
		return fmt.Errorf("dhcp pool: unknown interface_id %q", pool.InterfaceID)
	}
	if pool.Enabled && iface.Mode == config.ModeDisabled {
		return fmt.Errorf("dhcp pool %q: cannot enable DHCP on disabled interface", pool.InterfaceID)
	}
	startIP := net.ParseIP(strings.TrimSpace(pool.RangeStart)).To4()
	if startIP == nil {
		return fmt.Errorf("dhcp pool %q: invalid range_start %q", pool.InterfaceID, pool.RangeStart)
	}
	endIP := net.ParseIP(strings.TrimSpace(pool.RangeEnd)).To4()
	if endIP == nil {
		return fmt.Errorf("dhcp pool %q: invalid range_end %q", pool.InterfaceID, pool.RangeEnd)
	}
	if bytes.Compare(startIP, endIP) > 0 {
		return fmt.Errorf("dhcp pool %q: range_start must be <= range_end", pool.InterfaceID)
	}
	for _, dns := range pool.DNSServers {
		if net.ParseIP(strings.TrimSpace(dns)) == nil {
			return fmt.Errorf("dhcp pool %q: invalid dns server %q", pool.InterfaceID, dns)
		}
	}
	for _, host := range pool.StaticHosts {
		if stripControl(host.Name) == "" {
			return fmt.Errorf("dhcp pool %q: static host name is required", pool.InterfaceID)
		}
		if _, err := net.ParseMAC(strings.TrimSpace(host.MAC)); err != nil {
			return fmt.Errorf("dhcp pool %q static host %q: invalid mac %q", pool.InterfaceID, host.Name, host.MAC)
		}
		if ip := net.ParseIP(strings.TrimSpace(host.IP)); ip == nil || ip.To4() == nil {
			return fmt.Errorf("dhcp pool %q static host %q: invalid IPv4 %q", pool.InterfaceID, host.Name, host.IP)
		}
	}
	return nil
}

// ValidateDNS validates local domain, upstream forwarders, and static DNS records.
func ValidateDNS(dns config.DNSConfig) error {
	if dns.LocalDomain != "" && !isValidDomain(strings.TrimSpace(dns.LocalDomain)) {
		return fmt.Errorf("dns: invalid local_domain %q", dns.LocalDomain)
	}
	for _, srv := range dns.UpstreamServers {
		if net.ParseIP(strings.TrimSpace(srv)) == nil {
			return fmt.Errorf("dns: invalid upstream server IP %q", srv)
		}
	}
	for _, rec := range dns.CustomRecords {
		if !isValidDomain(strings.TrimSpace(rec.Hostname)) {
			return fmt.Errorf("dns: invalid record hostname %q", rec.Hostname)
		}
		if net.ParseIP(strings.TrimSpace(rec.IP)) == nil {
			return fmt.Errorf("dns: invalid record IP %q for %s", rec.IP, rec.Hostname)
		}
	}
	return nil
}

// ValidateRoute validates a single static route entry.
func ValidateRoute(r config.StaticRoute, ifaces map[string]config.Interface) error {
	dstIP, _, err := net.ParseCIDR(strings.TrimSpace(r.Destination))
	if err != nil {
		return fmt.Errorf("route %q: invalid destination CIDR %q", stripControl(r.Name), r.Destination)
	}
	gwIP := net.ParseIP(strings.TrimSpace(r.Gateway))
	if gwIP == nil {
		return fmt.Errorf("route %q: invalid gateway IP %q", stripControl(r.Name), r.Gateway)
	}
	if (dstIP.To4() != nil) != (gwIP.To4() != nil) {
		return fmt.Errorf("route %q: destination and gateway must use the same IP family", stripControl(r.Name))
	}
	if r.Metric < 0 {
		return fmt.Errorf("route %q: metric cannot be negative", stripControl(r.Name))
	}
	if r.InterfaceID != "" {
		iface, ok := ifaces[r.InterfaceID]
		if !ok {
			return fmt.Errorf("route %q: unknown interface_id %q", stripControl(r.Name), r.InterfaceID)
		}
		if r.Enabled && iface.Mode == config.ModeDisabled {
			return fmt.Errorf("route %q: interface %q is disabled", stripControl(r.Name), r.InterfaceID)
		}
	}
	return nil
}

// RenderNFTables compiles a GateOS Config into a complete, atomic nftables ruleset.
func RenderNFTables(cfg *config.Config) (string, error) {
	if err := ValidateFirewall(cfg); err != nil {
		return "", err
	}
	zoneIfaces := buildZoneInterfaceMap(cfg)
	ifaceOSName := buildInterfaceOSNameMap(cfg)

	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# Auto-generated by gateosd. Do not edit manually.\n\n")
	b.WriteString("flush ruleset\n\n")

	// Filter table (IPv4 + IPv6)
	b.WriteString("table inet gateos_filter {\n")

	if cfg.ThreatFilter.Enabled && cfg.ThreatFilter.IPThreatFeed {
		b.WriteString("    set threat_ips_v4 {\n")
		b.WriteString("        type ipv4_addr\n")
		b.WriteString("        flags interval\n")
		b.WriteString("        auto-merge\n")
		b.WriteString("        # Populated by feed updater (Spamhaus DROP / Abuse.ch Feodo)\n")
		b.WriteString("    }\n\n")
	}

	// Input chain
	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority 0; policy drop;\n")
	b.WriteString("        iifname \"lo\" accept\n")
	b.WriteString("        ct state established,related accept\n")
	b.WriteString("        ct state invalid drop\n")
	if cfg.WireGuard.Enabled && cfg.WireGuard.ListenPort > 0 {
		b.WriteString(fmt.Sprintf("        udp dport %d accept\n", cfg.WireGuard.ListenPort))
	}

	for _, z := range cfg.Zones {
		ifaces := zoneIfaces[z.ID]
		if len(ifaces) == 0 {
			continue
		}
		if z.DefaultInput == "accept" {
			b.WriteString(fmt.Sprintf("        iifname { %s } accept\n", quoteJoin(ifaces)))
		} else {
			b.WriteString(fmt.Sprintf("        iifname { %s } counter drop\n", quoteJoin(ifaces)))
		}
	}
	b.WriteString("    }\n\n")

	// Forward chain
	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority 0; policy drop;\n")
	b.WriteString("        ct state established,related accept\n")
	b.WriteString("        ct state invalid drop\n")
	if cfg.ThreatFilter.Enabled && cfg.ThreatFilter.IPThreatFeed {
		b.WriteString("        ip daddr @threat_ips_v4 counter log prefix \"GATEOS-THREAT-DROP: \" drop\n")
	}
	if cfg.IDS.Enabled && strings.EqualFold(cfg.IDS.Mode, "ips") {
		b.WriteString(fmt.Sprintf("        queue num %d bypass\n", cfg.IDS.NFQueueNum))
	}

	policies := make([]config.Policy, len(cfg.Policies))
	copy(policies, cfg.Policies)
	sort.Slice(policies, func(i, j int) bool {
		return policies[i].Priority < policies[j].Priority
	})

	for _, p := range policies {
		if !p.Enabled {
			continue
		}
		srcIfaces := zoneIfaces[p.SrcZone]
		dstIfaces := zoneIfaces[p.DstZone]
		if len(srcIfaces) == 0 || len(dstIfaces) == 0 {
			continue
		}

		rule := buildForwardRule(p, srcIfaces, dstIfaces)
		b.WriteString(fmt.Sprintf("        # Policy %d: %s\n", p.ID, stripControl(p.Name)))
		b.WriteString(fmt.Sprintf("        %s\n", rule))
	}

	b.WriteString("        counter log prefix \"GATEOS-DROP: \" drop\n")
	b.WriteString("    }\n")
	b.WriteString("}\n\n")

	// NAT table (IPv4)
	b.WriteString("table ip gateos_nat {\n")
	b.WriteString("    chain prerouting {\n")
	b.WriteString("        type nat hook prerouting priority -100; policy accept;\n")
	for _, nat := range cfg.NATRules {
		if !nat.Enabled {
			continue
		}
		osName, ok := ifaceOSName[nat.InInterface]
		if !ok {
			return "", fmt.Errorf("nat rule %q references unknown interface %q", nat.Name, nat.InInterface)
		}
		proto := strings.ToLower(strings.TrimSpace(nat.Protocol))
		if proto != "tcp" && proto != "udp" {
			return "", fmt.Errorf("nat rule %q has invalid protocol %q", stripControl(nat.Name), nat.Protocol)
		}
		b.WriteString(fmt.Sprintf("        # NAT %d: %s\n", nat.ID, stripControl(nat.Name)))
		b.WriteString(fmt.Sprintf("        iifname %q %s dport %d dnat to %s:%d\n",
			osName, proto, nat.ExtPort, strings.TrimSpace(nat.IntIP), nat.IntPort))
	}
	b.WriteString("    }\n\n")

	b.WriteString("    chain postrouting {\n")
	b.WriteString("        type nat hook postrouting priority 100; policy accept;\n")
	snatZones := make(map[string]bool)
	for _, p := range policies {
		if p.Enabled && p.NAT && p.Action == "accept" {
			snatZones[p.DstZone] = true
		}
	}
	zoneIDs := make([]string, 0, len(snatZones))
	for z := range snatZones {
		zoneIDs = append(zoneIDs, z)
	}
	sort.Strings(zoneIDs)
	for _, zoneID := range zoneIDs {
		ifaces := zoneIfaces[zoneID]
		if len(ifaces) == 0 {
			continue
		}
		b.WriteString(fmt.Sprintf("        oifname { %s } masquerade\n", quoteJoin(ifaces)))
	}
	b.WriteString("    }\n")
	b.WriteString("}\n")

	return b.String(), nil
}

func buildZoneInterfaceMap(cfg *config.Config) map[string][]string {
	m := make(map[string][]string)
	for _, iface := range cfg.Interfaces {
		if iface.Zone == "" || iface.Mode == config.ModeDisabled {
			continue
		}
		name := iface.OSName
		if name == "" {
			name = iface.ID
		}
		m[iface.Zone] = append(m[iface.Zone], name)
	}
	return m
}

func buildInterfaceOSNameMap(cfg *config.Config) map[string]string {
	m := make(map[string]string, len(cfg.Interfaces))
	for _, iface := range cfg.Interfaces {
		name := iface.OSName
		if name == "" {
			name = iface.ID
		}
		m[iface.ID] = name
	}
	return m
}

func buildForwardRule(p config.Policy, srcIfaces, dstIfaces []string) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("iifname { %s }", quoteJoin(srcIfaces)))
	parts = append(parts, fmt.Sprintf("oifname { %s }", quoteJoin(dstIfaces)))

	if p.SrcAddr != "" && p.SrcAddr != "any" {
		fam, _ := parseAddrFamily(p.SrcAddr)
		if fam == "" {
			fam = "ip"
		}
		parts = append(parts, fmt.Sprintf("%s saddr %s", fam, strings.TrimSpace(p.SrcAddr)))
	}
	if p.DstAddr != "" && p.DstAddr != "any" {
		fam, _ := parseAddrFamily(p.DstAddr)
		if fam == "" {
			fam = "ip"
		}
		parts = append(parts, fmt.Sprintf("%s daddr %s", fam, strings.TrimSpace(p.DstAddr)))
	}

	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	if (proto == "tcp" || proto == "udp") && len(p.Ports) > 0 {
		parts = append(parts, fmt.Sprintf("%s dport { %s }", proto, joinInts(p.Ports)))
	} else if proto == "icmp" {
		parts = append(parts, "ip protocol icmp")
	} else if proto == "icmpv6" {
		parts = append(parts, "meta l4proto ipv6-icmp")
	} else if proto == "tcp" || proto == "udp" {
		parts = append(parts, fmt.Sprintf("meta l4proto %s", proto))
	}

	if p.RateLimit != "" {
		parts = append(parts, fmt.Sprintf("limit rate %s", strings.TrimSpace(p.RateLimit)))
	}
	if p.ConnLimit > 0 {
		parts = append(parts, fmt.Sprintf("ct count over %d drop", p.ConnLimit))
	} else {
		if p.Log {
			parts = append(parts, fmt.Sprintf("log prefix %q", fmt.Sprintf("GATEOS-POLICY-%d: ", p.ID)))
		}
		action := strings.ToLower(stripControl(p.Action))
		switch action {
		case "accept", "drop", "reject":
		default:
			action = "drop"
		}
		parts = append(parts, action)
	}
	return strings.Join(parts, " ")
}

func quoteJoin(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(quoted, ", ")
}

func joinInts(nums []int) string {
	s := make([]string, len(nums))
	for i, n := range nums {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ", ")
}
