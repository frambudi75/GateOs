package monitor

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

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
	MemAllocMB      uint64             `json:"mem_alloc_mb"`
	ActiveConntrack int                `json:"active_conntrack"`
	Interfaces      []InterfaceTraffic `json:"interfaces"`
}

var startTime = time.Now()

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
	}
	return ov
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
