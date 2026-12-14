package feeds

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gateos/internal/config"
)

func TestSyncEnabledFeeds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/malware":
			_, _ = w.Write([]byte("# comment\n127.0.0.1 localhost\n0.0.0.0 evil.example\n0.0.0.0 evil.example\n"))
		case "/drop":
			_, _ = w.Write([]byte("; Spamhaus DROP\n192.0.2.0/24 ; SBL001\n198.51.100.5\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	feedsDir := t.TempDir()
	sources := []Source{
		{ID: "malware", Kind: "dns", URL: srv.URL + "/malware", OutputFile: "dns-malware.conf"},
		{ID: "ip_threat", Kind: "ip", URL: srv.URL + "/drop", OutputFile: "threat-ips-v4.nft"},
	}

	updater := NewUpdater(feedsDir, sources)
	tf := config.ThreatFilter{
		Enabled:      true,
		BlockMalware: true,
		IPThreatFeed: true,
	}

	statuses, err := updater.SyncEnabled(tf)
	if err != nil {
		t.Fatalf("SyncEnabled failed: %v", err)
	}
	if len(statuses) != 2 {
		t.Fatalf("expected 2 statuses, got %d", len(statuses))
	}
	if statuses[0].Entries != 1 || statuses[1].Entries != 2 {
		t.Fatalf("unexpected entry counts: %+v", statuses)
	}

	dnsOut, _ := os.ReadFile(filepath.Join(feedsDir, "dns-malware.conf"))
	if !strings.Contains(string(dnsOut), "address=/evil.example/0.0.0.0") {
		t.Fatalf("unexpected dnsmasq feed output:\n%s", string(dnsOut))
	}

	ipOut, _ := os.ReadFile(filepath.Join(feedsDir, "threat-ips-v4.nft"))
	if !strings.Contains(string(ipOut), "192.0.2.0/24") || !strings.Contains(string(ipOut), "198.51.100.5") {
		t.Fatalf("unexpected nft feed output:\n%s", string(ipOut))
	}
}
