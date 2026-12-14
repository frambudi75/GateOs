package discovery

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gateos/internal/config"
)

// PhysicalNIC describes a network interface discovered from Linux sysfs.
type PhysicalNIC struct {
	OSName    string `json:"os_name"`
	MAC       string `json:"mac"`
	Driver    string `json:"driver"`
	OperState string `json:"oper_state"`
	SpeedMbps string `json:"speed_mbps"`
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
		if name == "lo" || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "docker") {
			continue
		}

		nicDir := filepath.Join(sysfsNetPath, name)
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

		driver := readDriver(nicDir)

		nics = append(nics, PhysicalNIC{
			OSName:    name,
			MAC:       strings.ToLower(mac),
			Driver:    driver,
			OperState: operState,
			SpeedMbps: speed,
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
		byMAC[n.MAC] = n
	}

	usedMAC := make(map[string]bool)

	// First pass: update OSName/driver for interfaces that already have a bound MAC.
	for i := range cfg.Interfaces {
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
			usedMAC[nic.MAC] = true
			break
		}
	}

	// Third pass: register any remaining extra NICs as unassigned ports.
	nextPortNum := len(cfg.Interfaces) + 1
	for _, nic := range nics {
		if usedMAC[nic.MAC] {
			continue
		}
		cfg.Interfaces = append(cfg.Interfaces, config.Interface{
			ID:     fmt.Sprintf("port%d", nextPortNum),
			OSName: nic.OSName,
			MAC:    nic.MAC,
			Driver: nic.Driver,
			Zone:   "",
			Mode:   config.ModeDisabled,
			MTU:    1500,
		})
		nextPortNum++
	}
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
