package monitor

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ConntrackEntry represents an active kernel netfilter connection.
type ConntrackEntry struct {
	Protocol string `json:"protocol"`
	State    string `json:"state,omitempty"`
	SrcIP    string `json:"src_ip"`
	DstIP    string `json:"dst_ip"`
	SrcPort  int    `json:"src_port,omitempty"`
	DstPort  int    `json:"dst_port,omitempty"`
	Packets  uint64 `json:"packets,omitempty"`
	Bytes    uint64 `json:"bytes,omitempty"`
}

// FirewallLogEntry represents a parsed kernel nftables log event.
type FirewallLogEntry struct {
	Timestamp string `json:"timestamp"`
	Prefix    string `json:"prefix"`
	InIface   string `json:"in_iface,omitempty"`
	OutIface  string `json:"out_iface,omitempty"`
	SrcIP     string `json:"src_ip,omitempty"`
	DstIP     string `json:"dst_ip,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	SrcPort   int    `json:"src_port,omitempty"`
	DstPort   int    `json:"dst_port,omitempty"`
	Raw       string `json:"raw"`
}

// SecurityEvent represents an IDS/IPS alert or threat-intelligence block event.
type SecurityEvent struct {
	Timestamp string `json:"timestamp"`
	Source    string `json:"source"` // "suricata" | "nftables"
	Severity  int    `json:"severity"`
	Signature string `json:"signature"`
	Category  string `json:"category,omitempty"`
	SrcIP     string `json:"src_ip,omitempty"`
	DstIP     string `json:"dst_ip,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Action    string `json:"action,omitempty"`
}

// InterfaceTraffic holds RX/TX byte counters for a network interface.
type InterfaceTraffic struct {
	Name    string `json:"name"`
	RXBytes uint64 `json:"rx_bytes"`
	TXBytes uint64 `json:"tx_bytes"`
}

// Overview holds real-time system and firewall telemetry.
type Overview struct {
	OS              string             `json:"os"`
	Arch            string             `json:"arch"`
	CPUs            int                `json:"cpus"`
	UptimeSec       int64              `json:"uptime_sec"`
	HostUptimeSec   int64              `json:"host_uptime_sec,omitempty"`
	MemAllocMB      uint64             `json:"mem_alloc_mb"`
	CPUPercent      float64            `json:"cpu_percent"`
	LoadAvg         string             `json:"load_avg,omitempty"`
	HostMemUsedMB   uint64             `json:"host_mem_used_mb"`
	HostMemTotalMB  uint64             `json:"host_mem_total_mb"`
	DiskUsedGB      float64            `json:"disk_used_gb"`
	DiskTotalGB     float64            `json:"disk_total_gb"`
	DiskPercent     float64            `json:"disk_percent"`
	ActiveConntrack int                `json:"active_conntrack"`
	Interfaces      []InterfaceTraffic `json:"interfaces"`
}

var (
	startTime   = time.Now()
	cpuMu       sync.Mutex
	prevCPUTot  uint64
	prevCPUIdle uint64
)

// Collect gathers real system and network metrics without fabricated placeholders.
func Collect() Overview {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	ov := Overview{
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		CPUs:            runtime.NumCPU(),
		UptimeSec:       int64(time.Since(startTime).Seconds()),
		MemAllocMB:      ms.Alloc / (1024 * 1024),
		ActiveConntrack: -1,
		Interfaces:      []InterfaceTraffic{},
	}

	if runtime.GOOS == "linux" {
		ov.Interfaces = readProcNetDev("/proc/net/dev")
		ov.ActiveConntrack = countConntrack("/proc/sys/net/netfilter/nf_conntrack_count", "/proc/net/nf_conntrack")
		ov.CPUPercent = readProcCPUPercent("/proc/stat")
		ov.LoadAvg = readProcLoadAvg("/proc/loadavg")
		ov.HostMemUsedMB, ov.HostMemTotalMB = readProcMemInfo("/proc/meminfo")
		ov.HostUptimeSec = readProcUptime("/proc/uptime")
		ov.DiskUsedGB, ov.DiskTotalGB, ov.DiskPercent = readRootDiskUsage()
	}
	return ov
}

func readProcCPUPercent(path string) float64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0
		}
		var total, idle uint64
		for i := 1; i < len(fields); i++ {
			v, _ := strconv.ParseUint(fields[i], 10, 64)
			total += v
			if i == 4 || i == 5 { // idle + iowait
				idle += v
			}
		}
		cpuMu.Lock()
		defer cpuMu.Unlock()
		if prevCPUTot == 0 || total <= prevCPUTot {
			prevCPUTot = total
			prevCPUIdle = idle
			return 0
		}
		dt := total - prevCPUTot
		di := uint64(0)
		if idle > prevCPUIdle {
			di = idle - prevCPUIdle
		}
		prevCPUTot = total
		prevCPUIdle = idle
		pct := float64(dt-di) * 100.0 / float64(dt)
		if pct < 0 {
			return 0
		}
		if pct > 100 {
			return 100
		}
		return float64(int(pct*10)) / 10
	}
	return 0
}

func readProcLoadAvg(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(raw))
	if len(fields) >= 3 {
		return strings.Join(fields[:3], " ")
	}
	return ""
}

func readProcMemInfo(path string) (usedMB, totalMB uint64) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0
	}
	var totalKB, availKB uint64
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB, _ = strconv.ParseUint(fields[1], 10, 64)
		case "MemAvailable:":
			availKB, _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	if totalKB == 0 {
		return 0, 0
	}
	totalMB = totalKB / 1024
	if availKB <= totalKB {
		usedMB = (totalKB - availKB) / 1024
	}
	return usedMB, totalMB
}

func readProcUptime(path string) int64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) > 0 {
		if sec, err := strconv.ParseFloat(fields[0], 64); err == nil {
			return int64(sec)
		}
	}
	return 0
}

func readProcNetDev(path string) []InterfaceTraffic {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []InterfaceTraffic
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		if lineNum <= 2 {
			continue
		}
		line := strings.TrimSpace(scanner.Text())
		colon := strings.Index(line, ":")
		if colon == -1 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if name == "lo" {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		out = append(out, InterfaceTraffic{Name: name, RXBytes: rx, TXBytes: tx})
	}
	return out
}

func countConntrack(countPath, procPath string) int {
	if b, err := os.ReadFile(countPath); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			return n
		}
	}
	f, err := os.Open(procPath)
	if err != nil {
		return -1
	}
	defer f.Close()
	count := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		count++
	}
	return count
}

// CollectConntrack reads active connection tracking entries on Linux.
func CollectConntrack(limit int) []ConntrackEntry {
	if runtime.GOOS != "linux" {
		return []ConntrackEntry{}
	}
	return ParseConntrackFile("/proc/net/nf_conntrack", limit)
}

// ParseConntrackFile parses /proc/net/nf_conntrack formatted lines.
func ParseConntrackFile(path string, limit int) []ConntrackEntry {
	if limit <= 0 {
		limit = 100
	}
	f, err := os.Open(path)
	if err != nil {
		return []ConntrackEntry{}
	}
	defer f.Close()

	entries := make([]ConntrackEntry, 0)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() && len(entries) < limit {
		if e, ok := parseConntrackLine(scanner.Text()); ok {
			entries = append(entries, e)
		}
	}
	return entries
}

func parseConntrackLine(line string) (ConntrackEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return ConntrackEntry{}, false
	}
	entry := ConntrackEntry{
		Protocol: fields[2],
	}
	for _, f := range fields[4:] {
		switch {
		case f == "ESTABLISHED" || f == "SYN_SENT" || f == "SYN_RECV" || f == "FIN_WAIT" || f == "TIME_WAIT" || f == "CLOSE" || f == "UNREPLIED" || f == "ASSURED":
			if entry.State == "" {
				entry.State = f
			}
		case strings.HasPrefix(f, "src=") && entry.SrcIP == "":
			entry.SrcIP = strings.TrimPrefix(f, "src=")
		case strings.HasPrefix(f, "dst=") && entry.DstIP == "":
			entry.DstIP = strings.TrimPrefix(f, "dst=")
		case strings.HasPrefix(f, "sport=") && entry.SrcPort == 0:
			entry.SrcPort, _ = strconv.Atoi(strings.TrimPrefix(f, "sport="))
		case strings.HasPrefix(f, "dport=") && entry.DstPort == 0:
			entry.DstPort, _ = strconv.Atoi(strings.TrimPrefix(f, "dport="))
		case strings.HasPrefix(f, "packets=") && entry.Packets == 0:
			entry.Packets, _ = strconv.ParseUint(strings.TrimPrefix(f, "packets="), 10, 64)
		case strings.HasPrefix(f, "bytes=") && entry.Bytes == 0:
			entry.Bytes, _ = strconv.ParseUint(strings.TrimPrefix(f, "bytes="), 10, 64)
		}
	}
	if entry.SrcIP == "" && entry.DstIP == "" {
		return ConntrackEntry{}, false
	}
	return entry, true
}

// CollectFirewallLogs reads recent GATEOS-* nftables kernel log events on Linux.
func CollectFirewallLogs(limit int) []FirewallLogEntry {
	if limit <= 0 {
		limit = 100
	}
	if runtime.GOOS != "linux" {
		return []FirewallLogEntry{}
	}
	if _, err := exec.LookPath("journalctl"); err == nil {
		out, err := exec.Command("journalctl", "-k", "--no-pager", "-n", strconv.Itoa(limit*2), "-o", "short-iso").CombinedOutput()
		if err == nil {
			return ParseFirewallLogLines(strings.Split(string(out), "\n"), limit)
		}
	}
	data, err := os.ReadFile("/var/log/kern.log")
	if err != nil {
		return []FirewallLogEntry{}
	}
	return ParseFirewallLogLines(strings.Split(string(data), "\n"), limit)
}

// ParseFirewallLogLines extracts structured GATEOS-* firewall log entries newest-first.
func ParseFirewallLogLines(lines []string, limit int) []FirewallLogEntry {
	if limit <= 0 {
		limit = 100
	}
	var out []FirewallLogEntry
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || !strings.Contains(line, "GATEOS-") {
			continue
		}
		out = append(out, parseFirewallLogLine(line))
	}
	if out == nil {
		return []FirewallLogEntry{}
	}
	return out
}

func parseFirewallLogLine(line string) FirewallLogEntry {
	e := FirewallLogEntry{Raw: line}
	fields := strings.Fields(line)
	if len(fields) > 0 {
		e.Timestamp = fields[0]
	}
	for _, f := range fields {
		switch {
		case strings.HasPrefix(f, "GATEOS-"):
			e.Prefix = strings.TrimSuffix(f, ":")
		case strings.HasPrefix(f, "IN="):
			e.InIface = strings.TrimPrefix(f, "IN=")
		case strings.HasPrefix(f, "OUT="):
			e.OutIface = strings.TrimPrefix(f, "OUT=")
		case strings.HasPrefix(f, "SRC="):
			e.SrcIP = strings.TrimPrefix(f, "SRC=")
		case strings.HasPrefix(f, "DST="):
			e.DstIP = strings.TrimPrefix(f, "DST=")
		case strings.HasPrefix(f, "PROTO="):
			e.Protocol = strings.TrimPrefix(f, "PROTO=")
		case strings.HasPrefix(f, "SPT="):
			e.SrcPort, _ = strconv.Atoi(strings.TrimPrefix(f, "SPT="))
		case strings.HasPrefix(f, "DPT="):
			e.DstPort, _ = strconv.Atoi(strings.TrimPrefix(f, "DPT="))
		}
	}
	return e
}

// CollectSecurityEvents aggregates Suricata EVE alerts and nftables threat-drop events.
func CollectSecurityEvents(limit int) []SecurityEvent {
	if limit <= 0 {
		limit = 100
	}
	var events []SecurityEvent
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/var/log/suricata/eve.json"); err == nil {
			events = append(events, ParseSuricataEveLines(strings.Split(string(data), "\n"), limit)...)
		}
		for _, fl := range CollectFirewallLogs(limit) {
			if strings.Contains(fl.Prefix, "THREAT") {
				events = append(events, SecurityEvent{
					Timestamp: fl.Timestamp,
					Source:    "nftables",
					Severity:  2,
					Signature: fl.Prefix,
					Category:  "Threat Intelligence Feed",
					SrcIP:     fl.SrcIP,
					DstIP:     fl.DstIP,
					Protocol:  fl.Protocol,
					Action:    "blocked",
				})
			}
		}
	}
	if len(events) > limit {
		events = events[:limit]
	}
	if events == nil {
		return []SecurityEvent{}
	}
	return events
}

// ParseSuricataEveLines parses Suricata EVE JSON lines for alert events newest-first.
func ParseSuricataEveLines(lines []string, limit int) []SecurityEvent {
	if limit <= 0 {
		limit = 100
	}
	type eveRecord struct {
		Timestamp string `json:"timestamp"`
		EventType string `json:"event_type"`
		SrcIP     string `json:"src_ip"`
		DestIP    string `json:"dest_ip"`
		Proto     string `json:"proto"`
		Alert     struct {
			Action    string `json:"action"`
			Signature string `json:"signature"`
			Category  string `json:"category"`
			Severity  int    `json:"severity"`
		} `json:"alert"`
	}
	var out []SecurityEvent
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var rec eveRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec.EventType != "alert" {
			continue
		}
		out = append(out, SecurityEvent{
			Timestamp: rec.Timestamp,
			Source:    "suricata",
			Severity:  rec.Alert.Severity,
			Signature: rec.Alert.Signature,
			Category:  rec.Alert.Category,
			SrcIP:     rec.SrcIP,
			DstIP:     rec.DestIP,
			Protocol:  rec.Proto,
			Action:    rec.Alert.Action,
		})
	}
	if out == nil {
		return []SecurityEvent{}
	}
	return out
}

// ListeningPort represents a local TCP or UDP listening socket on the host.
type ListeningPort struct {
	Protocol  string `json:"protocol"`
	LocalAddr string `json:"local_addr"`
	Port      int    `json:"port"`
}

// ServiceStatus describes the systemd state of a core GateOS service.
type ServiceStatus struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`
	State  string `json:"state"`
}

// CollectListeningPorts reads active TCP/UDP listening ports on Linux from /proc/net.
func CollectListeningPorts() []ListeningPort {
	if runtime.GOOS != "linux" {
		return []ListeningPort{}
	}
	var ports []ListeningPort
	ports = append(ports, parseProcNetSockets("/proc/net/tcp", "tcp", true)...)
	ports = append(ports, parseProcNetSockets("/proc/net/udp", "udp", false)...)
	if ports == nil {
		return []ListeningPort{}
	}
	return ports
}

func parseProcNetSockets(path, proto string, listenOnly bool) []ListeningPort {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	seen := make(map[string]bool)
	var out []ListeningPort
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		if lineNum == 1 {
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		if listenOnly && fields[3] != "0A" {
			continue
		}
		parts := strings.Split(fields[1], ":")
		if len(parts) != 2 {
			continue
		}
		port64, err := strconv.ParseInt(parts[1], 16, 32)
		if err != nil || port64 <= 0 {
			continue
		}
		ipHex := parts[0]
		ipStr := "0.0.0.0"
		if len(ipHex) == 8 {
			if b, err := strconv.ParseUint(ipHex, 16, 32); err == nil {
				ipStr = strconv.Itoa(int(b&0xff)) + "." +
					strconv.Itoa(int((b>>8)&0xff)) + "." +
					strconv.Itoa(int((b>>16)&0xff)) + "." +
					strconv.Itoa(int((b>>24)&0xff))
			}
		}
		key := proto + ":" + ipStr + ":" + strconv.Itoa(int(port64))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ListeningPort{
			Protocol:  proto,
			LocalAddr: ipStr,
			Port:      int(port64),
		})
	}
	return out
}

// CollectServiceStatuses checks systemd unit states for core GateOS services on Linux.
func CollectServiceStatuses() []ServiceStatus {
	units := []string{"gateosd", "nftables", "systemd-networkd", "dnsmasq", "ssh", "snmpd", "wg-quick@wg0"}
	out := make([]ServiceStatus, 0, len(units))
	for _, u := range units {
		state := "inactive"
		if runtime.GOOS == "linux" {
			b, err := exec.Command("systemctl", "is-active", u).Output()
			if s := strings.TrimSpace(string(b)); s != "" {
				state = s
			} else if err != nil {
				state = "inactive"
			}
		}
		out = append(out, ServiceStatus{
			Name:   u,
			Active: state == "active",
			State:  state,
		})
	}
	return out
}
