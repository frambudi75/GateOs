package monitor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseConntrackFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nf_conntrack")
	sample := "ipv4     2 tcp      6 431999 ESTABLISHED src=10.10.1.100 dst=1.1.1.1 sport=51234 dport=443 packets=12 bytes=2048 src=1.1.1.1 dst=203.0.113.5 sport=443 dport=51234 [ASSURED] mark=0 use=1\n" +
		"ipv4     2 udp      17 29 src=10.10.1.101 dst=8.8.8.8 sport=40000 dport=53 packets=1 bytes=64 [UNREPLIED]\n"
	if err := os.WriteFile(path, []byte(sample), 0644); err != nil {
		t.Fatal(err)
	}

	entries := ParseConntrackFile(path, 10)
	if len(entries) != 2 {
		t.Fatalf("expected 2 conntrack entries, got %d", len(entries))
	}
	if entries[0].Protocol != "tcp" || entries[0].State != "ESTABLISHED" || entries[0].SrcIP != "10.10.1.100" || entries[0].DstPort != 443 || entries[0].Bytes != 2048 {
		t.Fatalf("unexpected first conntrack entry: %+v", entries[0])
	}
	if entries[1].Protocol != "udp" || entries[1].DstPort != 53 {
		t.Fatalf("unexpected second conntrack entry: %+v", entries[1])
	}
}

func TestParseFirewallLogLines(t *testing.T) {
	lines := []string{
		"unrelated kernel message",
		"2026-12-15T10:00:01+0700 gateos kernel: GATEOS-DROP: IN=enp1s0 OUT= SRC=198.51.100.10 DST=10.10.1.1 PROTO=TCP SPT=55555 DPT=22",
		"2026-12-15T10:00:05+0700 gateos kernel: GATEOS-POLICY-1: IN=enp2s0 OUT=enp1s0 SRC=10.10.1.50 DST=1.1.1.1 PROTO=TCP SPT=44444 DPT=443",
	}

	logs := ParseFirewallLogLines(lines, 10)
	if len(logs) != 2 {
		t.Fatalf("expected 2 firewall log entries, got %d", len(logs))
	}
	if logs[0].Prefix != "GATEOS-POLICY-1" || logs[0].DstPort != 443 || logs[0].InIface != "enp2s0" {
		t.Fatalf("expected newest log first, got %+v", logs[0])
	}
	if logs[1].Prefix != "GATEOS-DROP" || logs[1].SrcIP != "198.51.100.10" || logs[1].DstPort != 22 {
		t.Fatalf("unexpected second log entry: %+v", logs[1])
	}
}

func TestParseSuricataEveLines(t *testing.T) {
	lines := []string{
		`{"timestamp":"2026-12-15T10:00:00Z","event_type":"stats"}`,
		`{"timestamp":"2026-12-15T10:01:00Z","event_type":"alert","src_ip":"198.51.100.55","dest_ip":"10.10.1.50","proto":"TCP","alert":{"action":"blocked","signature":"ET EXPLOIT Attempt","category":"Attempted User Privilege Gain","severity":1}}`,
	}
	events := ParseSuricataEveLines(lines, 10)
	if len(events) != 1 {
		t.Fatalf("expected 1 alert event, got %d", len(events))
	}
	if events[0].Source != "suricata" || events[0].Severity != 1 || events[0].Action != "blocked" || events[0].Signature != "ET EXPLOIT Attempt" {
		t.Fatalf("unexpected parsed Suricata event: %+v", events[0])
	}
}
