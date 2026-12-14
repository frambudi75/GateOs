package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"gateos/internal/config"
	"gateos/internal/executor"
)

func TestInterfaceUpdateAndCreateVLAN(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	cfg := config.DefaultConfig()
	mgr := executor.NewManager(cfgPath, runDir, 5*time.Second, nil)
	srv := NewServer(cfg, cfgPath, tmp, mgr, nil, nil)
	handler := srv.Routes()

	// 1. Update port2 IP
	body := `{"zone":"LAN","mode":"static","ip_cidr":"192.168.50.1/24"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/interfaces/port2", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT interface, got %d: %s", rec.Code, rec.Body.String())
	}

	var updated config.Interface
	_ = json.NewDecoder(rec.Body).Decode(&updated)
	if updated.IPCIDR != "192.168.50.1/24" {
		t.Fatalf("expected updated IP 192.168.50.1/24, got %s", updated.IPCIDR)
	}

	// 2. Create VLAN 20 on port2
	vlanBody := `{"parent_id":"port2","vlan_id":20,"zone":"DMZ","mode":"static","ip_cidr":"10.10.20.1/24"}`
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/interfaces/vlan", bytes.NewBufferString(vlanBody))
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST vlan, got %d: %s", rec2.Code, rec2.Body.String())
	}

	var vlan config.Interface
	_ = json.NewDecoder(rec2.Body).Decode(&vlan)
	if vlan.ID != "port2.20" || vlan.VLANID != 20 || vlan.Zone != "DMZ" {
		t.Fatalf("unexpected vlan response: %+v", vlan)
	}

	// 3. Reject invalid IP CIDR and short WG client IP (previously panicked)
	reqBad := httptest.NewRequest(http.MethodPut, "/api/v1/interfaces/port2", bytes.NewBufferString(`{"ip_cidr":"not-a-cidr"}`))
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid ip_cidr, got %d", recBad.Code)
	}

	reqWG := httptest.NewRequest(http.MethodPost, "/api/v1/vpn/wireguard/client", bytes.NewBufferString(`{"name":"p1","client_ip":"10"}`))
	recWG := httptest.NewRecorder()
	handler.ServeHTTP(recWG, reqWG)
	if recWG.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid client_ip, got %d", recWG.Code)
	}

	// 4. Delete VLAN
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/v1/interfaces/port2.20", nil)
	recDel := httptest.NewRecorder()
	handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE vlan, got %d", recDel.Code)
	}

	// 5. Diagnostics rejects shell metacharacters
	reqDiagBad := httptest.NewRequest(http.MethodPost, "/api/v1/diagnostics", bytes.NewBufferString(`{"type":"ping","target":"1.1.1.1; whoami"}`))
	recDiagBad := httptest.NewRecorder()
	handler.ServeHTTP(recDiagBad, reqDiagBad)
	if recDiagBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsafe diagnostics target, got %d", recDiagBad.Code)
	}
}
