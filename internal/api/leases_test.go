package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gateos/internal/config"
	"gateos/internal/executor"
)

func TestHandleDHCPLeases(t *testing.T) {
	tmp := t.TempDir()
	leaseFile := filepath.Join(tmp, "dnsmasq.leases")
	exp := time.Now().Add(2 * time.Hour).Unix()
	content := "" +
		strconvFormat(exp) + " aa:bb:cc:dd:ee:01 10.10.1.105 laptop-habib 01:aa:bb:cc:dd:ee:01\n" +
		"0 aa:bb:cc:dd:ee:02 10.10.1.50 * *\n"
	if err := os.WriteFile(leaseFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	prev := dnsmasqLeasesPath
	dnsmasqLeasesPath = leaseFile
	defer func() { dnsmasqLeasesPath = prev }()

	cfgPath := filepath.Join(tmp, "config.json")
	mgr := executor.NewManager(cfgPath, filepath.Join(tmp, "run"), 5*time.Second, nil)
	srv := NewServer(config.DefaultConfig(), cfgPath, tmp, mgr, nil, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/services/dhcp/leases", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Leases []DHCPLease `json:"leases"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Leases) != 2 || out.Leases[0].Hostname != "laptop-habib" || out.Leases[1].ExpiresAt != "static" {
		t.Fatalf("unexpected leases: %+v", out.Leases)
	}
}

func strconvFormat(v int64) string {
	return time.Unix(v, 0).Format("1136239445")[0:0] + func() string {
		b, _ := json.Marshal(v)
		return string(b)
	}()
}
