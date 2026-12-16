package discovery

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gateos/internal/config"
)

// PhysicalNIC describes a network interface discovered from Linux sysfs.
type PhysicalNIC struct {
	OSName       string `json:"os_name"`
	MAC          string `json:"mac"`
	Driver       string `json:"driver"`
	OperState    string `json:"oper_state"`
	SpeedMbps    string `json:"speed_mbps"`
	MTU          int      `json:"mtu,omitempty"`
	LinkDetected bool     `json:"link_detected"`
	IPs          []string `json:"ips,omitempty"`
}

// ScanNICs inspects sysfs (typically /sys/class/net) and returns non-loopback physical NICs.
func ScanNICs(sysfsNetPath string) ([]PhysicalNIC, error) {
	entries, err := os.ReadDir(sysfsNetPath)
	if err != nil {
		return nil, err
	}

	var nics []PhysicalNIC
	for _, entry := range entries {
		name := entry.Name()
		nicDir := filepath.Join(sysfsNetPath, name)
		if isVirtualNIC(sysfsNetPath, name, nicDir, entry) {
			continue
		}

		mac := readTrimmed(filepath.Join(nicDir, "address"))
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}

		operState := readTrimmed(filepath.Join(nicDir, "operstate"))
		if operState == "" {
			operState = "unknown"
		}

		speed := readTrimmed(filepath.Join(nicDir, "speed"))
		if speed == "" || speed == "-1" {
			speed = "unknown"
		}

		mtu, _ := strconv.Atoi(readTrimmed(filepath.Join(nicDir, "mtu")))
		carrier := readTrimmed(filepath.Join(nicDir, "carrier"))
		linkDetected := carrier == "1" || operState == "up"
		driver := readDriver(nicDir)

		nics = append(nics, PhysicalNIC{
			OSName:       name,
			MAC:          strings.ToLower(mac),
			Driver:       driver,
			OperState:    operState,
			SpeedMbps:    speed,
			MTU:          mtu,
			LinkDetected: linkDetected,
			IPs:          readInterfaceIPv4s(name),
		})
	}

	sort.Slice(nics, func(i, j int) bool {
		return nics[i].OSName < nics[j].OSName
	})

	return nics, nil
}

// MapNICsToConfig binds discovered physical NICs to logical ports (port1, port2, ...)
// using MAC addresses as the stable identifier.
func MapNICsToConfig(cfg *config.Config, nics []PhysicalNIC) {
	byMAC := make(map[string]PhysicalNIC, len(nics))
	for _, n := range nics {
		if _, exists := byMAC[n.MAC]; !exists {
			byMAC[n.MAC] = n
		}
	}

	// Hardware replacement / VM clone recovery: if configured MACs exist but none match any
	// discovered physical NIC on this host, reset stale MAC bindings so ports rebind cleanly.
	configuredMACs := 0
	matchedCount := 0
	for _, iface := range cfg.Interfaces {
		if iface.VLANID == 0 && iface.MAC != "" {
			configuredMACs++
			if _, ok := byMAC[strings.ToLower(iface.MAC)]; ok {
				matchedCount++
			}
		}
	}
	if configuredMACs > 0 && matchedCount == 0 && len(nics) > 0 {
		for i := range cfg.Interfaces {
			if cfg.Interfaces[i].VLANID == 0 {
				cfg.Interfaces[i].MAC = ""
				cfg.Interfaces[i].OSName = ""
			}
		}
	}

	usedMAC := make(map[string]bool)

	// First pass: update OSName/driver for interfaces that already have a bound MAC.
	for i := range cfg.Interfaces {
		if cfg.Interfaces[i].VLANID > 0 {
			continue
		}
		mac := strings.ToLower(cfg.Interfaces[i].MAC)
		if mac != "" {
			if nic, ok := byMAC[mac]; ok {
				cfg.Interfaces[i].OSName = nic.OSName
				cfg.Interfaces[i].Driver = nic.Driver
				usedMAC[mac] = true
			}
		}
	}

	// Second pass: bind unbound default ports (e.g., port1, port2 on first boot).
	firstBootSingleNIC := len(nics) == 1 && len(cfg.Interfaces) >= 2 &&
		cfg.Interfaces[0].MAC == "" && cfg.Interfaces[1].MAC == ""
	for i := range cfg.Interfaces {
		if cfg.Interfaces[i].MAC != "" || cfg.Interfaces[i].VLANID > 0 {
			continue
		}
		for _, nic := range nics {
			if usedMAC[nic.MAC] {
				continue
			}
			cfg.Interfaces[i].MAC = nic.MAC
			cfg.Interfaces[i].OSName = nic.OSName
			cfg.Interfaces[i].Driver = nic.Driver
			if firstBootSingleNIC && i == 0 {
				// Avoid locking out Web UI / SSH when appliance boots with only 1 physical NIC.
				cfg.Interfaces[i].Zone = "LAN"
			}
			usedMAC[nic.MAC] = true
			break
		}
	}

	// Third pass: register any remaining extra NICs as unassigned ports without colliding with existing IDs.
	for _, nic := range nics {
		if usedMAC[nic.MAC] {
			continue
		}
		cfg.Interfaces = append(cfg.Interfaces, config.Interface{
			ID:     nextLogicalPortID(cfg.Interfaces),
			OSName: nic.OSName,
			MAC:    nic.MAC,
			Driver: nic.Driver,
			Zone:   "",
			Mode:   config.ModeDisabled,
			MTU:    1500,
		})
		usedMAC[nic.MAC] = true
	}

	// Fourth pass: keep VLAN OSNames synchronized with their parent interface OSName.
	SyncVLANNames(cfg)
}

// SyncVLANNames updates every VLAN interface's OSName to match its parent interface OSName.
func SyncVLANNames(cfg *config.Config) {
	if cfg == nil {
		return
	}
	parentOSByID := make(map[string]string, len(cfg.Interfaces))
	for _, iface := range cfg.Interfaces {
		if iface.VLANID == 0 {
			name := iface.OSName
			if name == "" {
				name = iface.ID
			}
			parentOSByID[iface.ID] = name
		}
	}
	for i := range cfg.Interfaces {
		if cfg.Interfaces[i].VLANID > 0 && cfg.Interfaces[i].ParentID != "" {
			if parentName, ok := parentOSByID[cfg.Interfaces[i].ParentID]; ok {
				cfg.Interfaces[i].OSName = fmt.Sprintf("%s.%d", parentName, cfg.Interfaces[i].VLANID)
			}
		}
	}
}

func nextLogicalPortID(ifaces []config.Interface) string {
	existing := make(map[string]bool, len(ifaces))
	for _, iface := range ifaces {
		existing[iface.ID] = true
	}
	for n := 1; ; n++ {
		id := fmt.Sprintf("port%d", n)
		if !existing[id] {
			return id
		}
	}
}

var virtualPrefixes = []string{
	"veth", "docker", "br-", "virbr", "wg", "tun", "tap",
	"ppp", "sit", "gre", "ip6tnl", "dummy", "bond", "cali", "flannel", "cni",
}

func isVirtualNIC(sysfsNetPath, name, nicDir string, entry os.DirEntry) bool {
	if name == "lo" || strings.ContainsAny(name, ".@") {
		return true
	}
	for _, prefix := range virtualPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	if entry.Type()&os.ModeSymlink != 0 {
		if target, err := os.Readlink(filepath.Join(sysfsNetPath, name)); err == nil {
			if strings.Contains(filepath.ToSlash(target), "/devices/virtual/") {
				return true
			}
		}
	}
	if arpType := readTrimmed(filepath.Join(nicDir, "type")); arpType != "" && arpType != "1" {
		return true
	}
	if _, err := os.Stat(filepath.Join(nicDir, "bridge")); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(nicDir, "bonding")); err == nil {
		return true
	}
	if uevent := readTrimmed(filepath.Join(nicDir, "uevent")); uevent != "" {
		if strings.Contains(uevent, "DEVTYPE=vlan") ||
			strings.Contains(uevent, "DEVTYPE=bridge") ||
			strings.Contains(uevent, "DEVTYPE=wireguard") ||
			strings.Contains(uevent, "DEVTYPE=bond") {
			return true
		}
	}
	return false
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readDriver(nicDir string) string {
	driverLink := filepath.Join(nicDir, "device", "driver")
	target, err := os.Readlink(driverLink)
	if err != nil {
		return "unknown"
	}
	return filepath.Base(target)
}

func readInterfaceIPv4s(name string) []string {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
			out = append(out, ipnet.String())
		}
	}
	return out
}
