package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gateos/internal/auth"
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

func TestStagedEditsAndConfirmPersistence(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	cfg := config.DefaultConfig()
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save initial config failed: %v", err)
	}
	mgr := executor.NewManager(cfgPath, runDir, 5*time.Second, nil)
	srv := NewServer(cfg, cfgPath, tmp, mgr, nil, nil)
	handler := srv.Routes()

	reqEdit := httptest.NewRequest(http.MethodPut, "/api/v1/system/settings", bytes.NewBufferString(`{"hostname":"gateos-next","system":{"timezone":"UTC"}}`))
	recEdit := httptest.NewRecorder()
	handler.ServeHTTP(recEdit, reqEdit)
	if recEdit.Code != http.StatusOK {
		t.Fatalf("expected 200 on settings update, got %d: %s", recEdit.Code, recEdit.Body.String())
	}

	// Confirmed config on disk must remain unchanged before Apply+Confirm.
	confirmedOnDisk, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load confirmed config failed: %v", err)
	}
	if confirmedOnDisk.Hostname != "gateos" {
		t.Fatalf("expected confirmed hostname %q before apply, got %q", "gateos", confirmedOnDisk.Hostname)
	}
	stagedOnDisk, err := config.Load(cfgPath + ".staged.json")
	if err != nil {
		t.Fatalf("Load staged config failed: %v", err)
	}
	if stagedOnDisk.Hostname != "gateos-next" {
		t.Fatalf("expected staged hostname %q, got %q", "gateos-next", stagedOnDisk.Hostname)
	}

	reqApply := httptest.NewRequest(http.MethodPost, "/api/v1/config/apply", nil)
	recApply := httptest.NewRecorder()
	handler.ServeHTTP(recApply, reqApply)
	if recApply.Code != http.StatusOK {
		t.Fatalf("expected 200 on apply, got %d: %s", recApply.Code, recApply.Body.String())
	}

	reqConfirm := httptest.NewRequest(http.MethodPost, "/api/v1/config/confirm", nil)
	recConfirm := httptest.NewRecorder()
	handler.ServeHTTP(recConfirm, reqConfirm)
	if recConfirm.Code != http.StatusOK {
		t.Fatalf("expected 200 on confirm, got %d: %s", recConfirm.Code, recConfirm.Body.String())
	}

	committed, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load committed config failed: %v", err)
	}
	if committed.Hostname != "gateos-next" {
		t.Fatalf("expected committed hostname %q after confirm, got %q", "gateos-next", committed.Hostname)
	}
	if _, err := os.Stat(cfgPath + ".staged.json"); !os.IsNotExist(err) {
		t.Fatalf("expected staged file to be removed after confirm")
	}
	if _, err := os.Stat(cfgPath + ".rollback.json"); !os.IsNotExist(err) {
		t.Fatalf("expected rollback file to be removed after confirm")
	}
}

func TestFirewallValidationAndAntiLockoutAPI(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	cfg := config.DefaultConfig()
	mgr := executor.NewManager(cfgPath, runDir, 5*time.Second, nil)
	srv := NewServer(cfg, cfgPath, tmp, mgr, nil, nil)
	handler := srv.Routes()

	// Anti-lockout: moving sole LAN port to WAN must be rejected and leave config unchanged.
	reqMove := httptest.NewRequest(http.MethodPut, "/api/v1/interfaces/port2", bytes.NewBufferString(`{"zone":"WAN"}`))
	recMove := httptest.NewRecorder()
	handler.ServeHTTP(recMove, reqMove)
	if recMove.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on anti-lockout zone change, got %d: %s", recMove.Code, recMove.Body.String())
	}
	if srv.cfg.Interfaces[1].Zone != "LAN" {
		t.Fatalf("expected port2 zone to remain LAN, got %s", srv.cfg.Interfaces[1].Zone)
	}

	// Anti-lockout: disabling sole LAN port must be rejected.
	reqDisable := httptest.NewRequest(http.MethodPut, "/api/v1/interfaces/port2", bytes.NewBufferString(`{"mode":"disabled"}`))
	recDisable := httptest.NewRecorder()
	handler.ServeHTTP(recDisable, reqDisable)
	if recDisable.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on anti-lockout disable, got %d: %s", recDisable.Code, recDisable.Body.String())
	}

	// Policy with unknown zone must be rejected.
	reqBadZone := httptest.NewRequest(http.MethodPost, "/api/v1/policies", bytes.NewBufferString(`{"name":"bad","src_zone":"LAN","dst_zone":"NONEXISTENT","protocol":"tcp","ports":[443],"action":"accept"}`))
	recBadZone := httptest.NewRecorder()
	handler.ServeHTTP(recBadZone, reqBadZone)
	if recBadZone.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown dst_zone, got %d: %s", recBadZone.Code, recBadZone.Body.String())
	}

	// Policy with ports on protocol=any must be rejected.
	reqBadPorts := httptest.NewRequest(http.MethodPost, "/api/v1/policies", bytes.NewBufferString(`{"name":"bad-ports","src_zone":"LAN","dst_zone":"WAN","protocol":"any","ports":[443],"action":"accept"}`))
	recBadPorts := httptest.NewRecorder()
	handler.ServeHTTP(recBadPorts, reqBadPorts)
	if recBadPorts.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ports with protocol=any, got %d: %s", recBadPorts.Code, recBadPorts.Body.String())
	}

	// Valid IPv6 policy must succeed.
	reqV6 := httptest.NewRequest(http.MethodPost, "/api/v1/policies", bytes.NewBufferString(`{"name":"allow-v6","enabled":true,"src_zone":"LAN","dst_zone":"WAN","src_addr":"2001:db8:1::/64","dst_addr":"any","protocol":"tcp","ports":[443],"action":"accept"}`))
	recV6 := httptest.NewRecorder()
	handler.ServeHTTP(recV6, reqV6)
	if recV6.Code != http.StatusCreated {
		t.Fatalf("expected 201 on valid IPv6 policy, got %d: %s", recV6.Code, recV6.Body.String())
	}
}

func TestInterfaceMACRebindMTUAndVLANParentValidation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	sysfs := filepath.Join(tmp, "sysfs")
	for _, nic := range []struct{ name, mac string }{
		{"eth0", "aa:bb:cc:dd:ee:01"},
		{"eth1", "aa:bb:cc:dd:ee:02"},
	} {
		dir := filepath.Join(sysfs, nic.name)
		_ = os.MkdirAll(dir, 0755)
		_ = os.WriteFile(filepath.Join(dir, "address"), []byte(nic.mac+"\n"), 0644)
	}

	cfg := config.DefaultConfig()
	cfg.Interfaces[0].MAC = "aa:bb:cc:dd:ee:01"
	cfg.Interfaces[0].OSName = "eth0"
	cfg.Interfaces[1].MAC = "aa:bb:cc:dd:ee:02"
	cfg.Interfaces[1].OSName = "eth1"
	cfg.Interfaces = append(cfg.Interfaces, config.Interface{
		ID:       "port2.30",
		OSName:   "eth1.30",
		Zone:     "DMZ",
		Mode:     config.ModeStatic,
		IPCIDR:   "10.10.30.1/24",
		VLANID:   30,
		ParentID: "port2",
		MTU:      1500,
	})

	mgr := executor.NewManager(cfgPath, runDir, 5*time.Second, nil)
	srv := NewServer(cfg, cfgPath, sysfs, mgr, nil, nil)
	handler := srv.Routes()

	// Reject static mode without ip_cidr (port1 currently has empty IPCIDR).
	reqBadStatic := httptest.NewRequest(http.MethodPut, "/api/v1/interfaces/port1", bytes.NewBufferString(`{"mode":"static"}`))
	recBadStatic := httptest.NewRecorder()
	handler.ServeHTTP(recBadStatic, reqBadStatic)
	if recBadStatic.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for static mode without ip_cidr, got %d: %s", recBadStatic.Code, recBadStatic.Body.String())
	}

	// Reject duplicate MAC across port1 and port2.
	reqDupMAC := httptest.NewRequest(http.MethodPut, "/api/v1/interfaces/port1", bytes.NewBufferString(`{"mac":"aa:bb:cc:dd:ee:02"}`))
	recDupMAC := httptest.NewRecorder()
	handler.ServeHTTP(recDupMAC, reqDupMAC)
	if recDupMAC.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate MAC, got %d: %s", recDupMAC.Code, recDupMAC.Body.String())
	}

	// Update MTU and OSName on port2, verifying VLAN port2.30 OSName cascades automatically.
	reqRebind := httptest.NewRequest(http.MethodPut, "/api/v1/interfaces/port2", bytes.NewBufferString(`{"os_name":"enp2s0","mtu":9000}`))
	recRebind := httptest.NewRecorder()
	handler.ServeHTTP(recRebind, reqRebind)
	if recRebind.Code != http.StatusOK {
		t.Fatalf("expected 200 on port2 rebind/mtu update, got %d: %s", recRebind.Code, recRebind.Body.String())
	}
	if srv.cfg.Interfaces[2].OSName != "enp2s0.30" {
		t.Fatalf("expected cascaded VLAN OSName enp2s0.30, got %q", srv.cfg.Interfaces[2].OSName)
	}

	// Reject disabling parent port1 if an active VLAN is placed on it.
	srv.cfg.Interfaces = append(srv.cfg.Interfaces, config.Interface{
		ID:       "port1.40",
		OSName:   "eth0.40",
		Zone:     "DMZ",
		Mode:     config.ModeStatic,
		IPCIDR:   "10.10.40.1/24",
		VLANID:   40,
		ParentID: "port1",
		MTU:      1500,
	})
	reqDisableParent := httptest.NewRequest(http.MethodPut, "/api/v1/interfaces/port1", bytes.NewBufferString(`{"mode":"disabled"}`))
	recDisableParent := httptest.NewRecorder()
	handler.ServeHTTP(recDisableParent, reqDisableParent)
	if recDisableParent.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when disabling parent with active VLAN, got %d: %s", recDisableParent.Code, recDisableParent.Body.String())
	}
}

func TestEndToEndSetupCSRFRBACAndAuditTrail(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	cfg := config.DefaultConfig()
	cfg.WireGuard.PrivateKey = "SECRET_WG_PRIV_KEY"
	cfg.System.SNMP.Community = "SECRET_SNMP_COMM"

	authMgr := auth.NewManager(true, "", "")
	if err := authMgr.SetUsersFile(filepath.Join(tmp, "users.json")); err != nil {
		t.Fatalf("SetUsersFile failed: %v", err)
	}
	if err := authMgr.SetSessionsFile(filepath.Join(tmp, "sessions.json")); err != nil {
		t.Fatalf("SetSessionsFile failed: %v", err)
	}

	mgr := executor.NewManager(cfgPath, runDir, 5*time.Second, nil)
	srv := NewServer(cfg, cfgPath, tmp, mgr, nil, authMgr)
	handler := srv.Routes()

	// 1. Auth status indicates setup required when no local users exist.
	reqStatus := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	recStatus := httptest.NewRecorder()
	handler.ServeHTTP(recStatus, reqStatus)
	var st map[string]any
	_ = json.NewDecoder(recStatus.Body).Decode(&st)
	if st["needs_setup"] != true {
		t.Fatalf("expected needs_setup=true, got %+v", st)
	}

	// 2. Initial setup creates admin account and sets session + CSRF cookies.
	reqSetup := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"username":"secadmin","password":"AdminPassword#1"}`))
	recSetup := httptest.NewRecorder()
	handler.ServeHTTP(recSetup, reqSetup)
	if recSetup.Code != http.StatusCreated {
		t.Fatalf("expected 201 on setup, got %d: %s", recSetup.Code, recSetup.Body.String())
	}
	var setupResp map[string]any
	_ = json.NewDecoder(recSetup.Body).Decode(&setupResp)
	csrfAdmin, _ := setupResp["csrf_token"].(string)
	var adminCookie *http.Cookie
	for _, c := range recSetup.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			adminCookie = c
		}
	}
	if adminCookie == nil || csrfAdmin == "" {
		t.Fatalf("expected session cookie and csrf_token from setup")
	}

	// 3. Cookie mutation without X-CSRF-Token -> 403.
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "/api/v1/users", bytes.NewBufferString(`{"username":"viewer1","password":"ViewerPassword#1","role":"viewer"}`))
	reqNoCSRF.AddCookie(adminCookie)
	recNoCSRF := httptest.NewRecorder()
	handler.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", recNoCSRF.Code)
	}

	// 4. Cookie mutation with X-CSRF-Token creates viewer user -> 201.
	reqCreateViewer := httptest.NewRequest(http.MethodPost, "/api/v1/users", bytes.NewBufferString(`{"username":"viewer1","password":"ViewerPassword#1","role":"viewer"}`))
	reqCreateViewer.AddCookie(adminCookie)
	reqCreateViewer.Header.Set(auth.CSRFHeaderName, csrfAdmin)
	recCreateViewer := httptest.NewRecorder()
	handler.ServeHTTP(recCreateViewer, reqCreateViewer)
	if recCreateViewer.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating viewer user, got %d: %s", recCreateViewer.Code, recCreateViewer.Body.String())
	}

	// 5. Login as viewer, check GET /api/v1/config redacts secrets, and mutation returns 403.
	reqViewerLogin := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"viewer1","password":"ViewerPassword#1"}`))
	recViewerLogin := httptest.NewRecorder()
	handler.ServeHTTP(recViewerLogin, reqViewerLogin)
	if recViewerLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 on viewer login, got %d", recViewerLogin.Code)
	}
	var vLoginResp map[string]any
	_ = json.NewDecoder(recViewerLogin.Body).Decode(&vLoginResp)
	csrfViewer, _ := vLoginResp["csrf_token"].(string)
	var viewerCookie *http.Cookie
	for _, c := range recViewerLogin.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			viewerCookie = c
		}
	}

	reqViewerCfg := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	reqViewerCfg.AddCookie(viewerCookie)
	recViewerCfg := httptest.NewRecorder()
	handler.ServeHTTP(recViewerCfg, reqViewerCfg)
	if recViewerCfg.Code != http.StatusOK {
		t.Fatalf("expected 200 on viewer config GET, got %d", recViewerCfg.Code)
	}
	var viewCfg config.Config
	_ = json.NewDecoder(recViewerCfg.Body).Decode(&viewCfg)
	if viewCfg.WireGuard.PrivateKey != "[REDACTED]" || viewCfg.System.SNMP.Community != "[REDACTED]" {
		t.Fatalf("expected secrets redacted for viewer, got wg=%q snmp=%q", viewCfg.WireGuard.PrivateKey, viewCfg.System.SNMP.Community)
	}

	reqViewerMutate := httptest.NewRequest(http.MethodPost, "/api/v1/config/apply", nil)
	reqViewerMutate.AddCookie(viewerCookie)
	reqViewerMutate.Header.Set(auth.CSRFHeaderName, csrfViewer)
	recViewerMutate := httptest.NewRecorder()
	handler.ServeHTTP(recViewerMutate, reqViewerMutate)
	if recViewerMutate.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer apply, got %d", recViewerMutate.Code)
	}

	// 6. Admin reads audit log and verifies recorded actions.
	reqAudit := httptest.NewRequest(http.MethodGet, "/api/v1/audit?limit=20", nil)
	reqAudit.AddCookie(adminCookie)
	recAudit := httptest.NewRecorder()
	handler.ServeHTTP(recAudit, reqAudit)
	if recAudit.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/audit, got %d", recAudit.Code)
	}
	var auditResp struct {
		Entries []map[string]any `json:"entries"`
	}
	_ = json.NewDecoder(recAudit.Body).Decode(&auditResp)
	if len(auditResp.Entries) < 4 {
		t.Fatalf("expected at least 4 audit entries, got %d: %+v", len(auditResp.Entries), auditResp.Entries)
	}
}

func TestStaticRoutesAndConfigImportExportAPI(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	cfg := config.DefaultConfig()
	mgr := executor.NewManager(cfgPath, runDir, 5*time.Second, nil)
	srv := NewServer(cfg, cfgPath, tmp, mgr, nil, nil)
	handler := srv.Routes()

	// 1. Add valid static route
	reqAdd := httptest.NewRequest(http.MethodPost, "/api/v1/routes", bytes.NewBufferString(`{"name":"HQ","enabled":true,"destination":"172.16.0.0/16","gateway":"10.10.1.254","interface_id":"port2","metric":50}`))
	recAdd := httptest.NewRecorder()
	handler.ServeHTTP(recAdd, reqAdd)
	if recAdd.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST /api/v1/routes, got %d: %s", recAdd.Code, recAdd.Body.String())
	}

	// 2. Reject invalid route (unknown interface)
	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/routes", bytes.NewBufferString(`{"enabled":true,"destination":"172.17.0.0/16","gateway":"10.10.1.254","interface_id":"port99"}`))
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid route, got %d", recBad.Code)
	}

	// 3. Export config and re-import it
	reqExp := httptest.NewRequest(http.MethodGet, "/api/v1/config/export", nil)
	recExp := httptest.NewRecorder()
	handler.ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusOK {
		t.Fatalf("expected 200 on export, got %d", recExp.Code)
	}
	if recExp.Header().Get("Content-Disposition") == "" {
		t.Fatalf("expected Content-Disposition header on export")
	}
	exportedBytes := recExp.Body.Bytes()

	// Delete route first, then import exported config to restore it.
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/v1/routes/1", nil)
	recDel := httptest.NewRecorder()
	handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE /api/v1/routes/1, got %d", recDel.Code)
	}

	reqImp := httptest.NewRequest(http.MethodPost, "/api/v1/config/import", bytes.NewReader(exportedBytes))
	recImp := httptest.NewRecorder()
	handler.ServeHTTP(recImp, reqImp)
	if recImp.Code != http.StatusOK {
		t.Fatalf("expected 200 on import, got %d: %s", recImp.Code, recImp.Body.String())
	}
	if len(srv.cfg.Routes) != 1 || srv.cfg.Routes[0].Destination != "172.16.0.0/16" {
		t.Fatalf("expected imported route restored, got %+v", srv.cfg.Routes)
	}
}

func TestDHCPDNSAndMultiWANAPI(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	cfg := config.DefaultConfig()
	cfg.Interfaces[0].WANPriority = 2
	cfg.Interfaces = append(cfg.Interfaces, config.Interface{
		ID:          "port3",
		OSName:      "eth2",
		Zone:        "WAN",
		Mode:        config.ModeStatic,
		IPCIDR:      "198.51.100.2/24",
		Gateway:     "198.51.100.1",
		WANPriority: 1,
		WANWeight:   3,
		MTU:         1500,
	})

	mgr := executor.NewManager(cfgPath, runDir, 5*time.Second, nil)
	srv := NewServer(cfg, cfgPath, tmp, mgr, nil, nil)
	handler := srv.Routes()

	// 1. Update DHCP pool on port2
	reqDHCP := httptest.NewRequest(http.MethodPut, "/api/v1/services/dhcp/port2", bytes.NewBufferString(`{"enabled":true,"range_start":"10.10.1.50","range_end":"10.10.1.150","lease_time":"24h","dns_servers":["10.10.1.1"]}`))
	recDHCP := httptest.NewRecorder()
	handler.ServeHTTP(recDHCP, reqDHCP)
	if recDHCP.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT dhcp pool, got %d: %s", recDHCP.Code, recDHCP.Body.String())
	}

	// Reject inverted DHCP range
	reqBadDHCP := httptest.NewRequest(http.MethodPut, "/api/v1/services/dhcp/port2", bytes.NewBufferString(`{"enabled":true,"range_start":"10.10.1.200","range_end":"10.10.1.100"}`))
	recBadDHCP := httptest.NewRecorder()
	handler.ServeHTTP(recBadDHCP, reqBadDHCP)
	if recBadDHCP.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on inverted DHCP range, got %d", recBadDHCP.Code)
	}

	// 2. Update DNS config
	reqDNS := httptest.NewRequest(http.MethodPut, "/api/v1/services/dns", bytes.NewBufferString(`{"local_domain":"office.lan","upstream_servers":["1.1.1.1"],"custom_records":[{"hostname":"fw.office.lan","ip":"10.10.1.1","enabled":true}]}`))
	recDNS := httptest.NewRecorder()
	handler.ServeHTTP(recDNS, reqDNS)
	if recDNS.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT dns, got %d: %s", recDNS.Code, recDNS.Body.String())
	}

	// 3. Multi-WAN status sorted by priority (port3 priority 1 before port1 priority 2)
	reqMW := httptest.NewRequest(http.MethodGet, "/api/v1/network/multiwan", nil)
	recMW := httptest.NewRecorder()
	handler.ServeHTTP(recMW, reqMW)
	if recMW.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET multiwan, got %d", recMW.Code)
	}
	var mwResp struct {
		WANMembers []struct {
			ID          string `json:"id"`
			WANPriority int    `json:"wan_priority"`
		} `json:"wan_members"`
	}
	_ = json.NewDecoder(recMW.Body).Decode(&mwResp)
	if len(mwResp.WANMembers) != 2 || mwResp.WANMembers[0].ID != "port3" || mwResp.WANMembers[1].ID != "port1" {
		t.Fatalf("expected port3 (prio 1) then port1 (prio 2), got %+v", mwResp.WANMembers)
	}
}

func TestMonitorConntrackLogsAndWebSocket(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	cfg := config.DefaultConfig()
	mgr := executor.NewManager(cfgPath, runDir, 5*time.Second, nil)
	srv := NewServer(cfg, cfgPath, tmp, mgr, nil, nil)
	handler := srv.Routes()

	for _, ep := range []string{"/api/v1/monitor/conntrack?limit=10", "/api/v1/monitor/firewall-logs?limit=10"} {
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d: %s", ep, rec.Code, rec.Body.String())
		}
	}

	ts := httptest.NewServer(handler)
	defer ts.Close()

	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(ts.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatalf("dial test server failed: %v", err)
	}
	defer conn.Close()

	reqRaw := "GET /api/v1/monitor/ws HTTP/1.1\r\n" +
		"Host: " + strings.TrimPrefix(ts.URL, "http://") + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := conn.Write([]byte(reqRaw)); err != nil {
		t.Fatalf("write ws handshake failed: %v", err)
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("expected 101 Switching Protocols, got %q (err=%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read ws header failed: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	// Read first WebSocket text frame.
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		t.Fatalf("read ws frame header failed: %v", err)
	}
	if hdr[0] != 0x81 {
		t.Fatalf("expected FIN+text frame 0x81, got 0x%x", hdr[0])
	}
	length := int(hdr[1] & 0x7f)
	if length == 126 {
		ext := make([]byte, 2)
		_, _ = io.ReadFull(br, ext)
		length = int(ext[0])<<8 | int(ext[1])
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(br, payload); err != nil {
		t.Fatalf("read ws frame payload failed: %v", err)
	}
	var msg map[string]any
	if err := json.Unmarshal(payload, &msg); err != nil {
		t.Fatalf("unmarshal ws payload failed: %v (%s)", err, string(payload))
	}
	if _, ok := msg["overview"]; !ok {
		t.Fatalf("expected overview field in ws telemetry frame: %+v", msg)
	}
}

func TestP3PolicyRoutingIPsecIDSSecurityEventsAPI(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	cfg := config.DefaultConfig()
	mgr := executor.NewManager(cfgPath, runDir, 5*time.Second, nil)
	srv := NewServer(cfg, cfgPath, tmp, mgr, nil, nil)
	handler := srv.Routes()

	// 1. Add policy-based route
	reqPBR := httptest.NewRequest(http.MethodPost, "/api/v1/routing/policy", bytes.NewBufferString(`{"name":"VIP PBR","enabled":true,"src_cidr":"10.10.1.50/32","interface_id":"port1","gateway":"203.0.113.1","table":110,"priority":120}`))
	recPBR := httptest.NewRecorder()
	handler.ServeHTTP(recPBR, reqPBR)
	if recPBR.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST /api/v1/routing/policy, got %d: %s", recPBR.Code, recPBR.Body.String())
	}

	// 2. Configure IPsec tunnel (and verify short PSK is rejected)
	reqBadIPsec := httptest.NewRequest(http.MethodPut, "/api/v1/vpn/ipsec", bytes.NewBufferString(`{"enabled":true,"tunnels":[{"name":"br1","enabled":true,"local_id":"hq","remote_addr":"203.0.113.20","local_subnet":"10.10.1.0/24","remote_subnet":"10.20.1.0/24","psk":"short"}]}`))
	recBadIPsec := httptest.NewRecorder()
	handler.ServeHTTP(recBadIPsec, reqBadIPsec)
	if recBadIPsec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on short IPsec PSK, got %d", recBadIPsec.Code)
	}

	reqIPsec := httptest.NewRequest(http.MethodPut, "/api/v1/vpn/ipsec", bytes.NewBufferString(`{"enabled":true,"tunnels":[{"name":"br1","enabled":true,"local_id":"hq","remote_addr":"203.0.113.20","local_subnet":"10.10.1.0/24","remote_subnet":"10.20.1.0/24","psk":"StrongIPsecPSK#2026"}]}`))
	recIPsec := httptest.NewRecorder()
	handler.ServeHTTP(recIPsec, reqIPsec)
	if recIPsec.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT /api/v1/vpn/ipsec, got %d: %s", recIPsec.Code, recIPsec.Body.String())
	}

	// 3. Configure Suricata IPS
	reqIDS := httptest.NewRequest(http.MethodPut, "/api/v1/security/ids", bytes.NewBufferString(`{"enabled":true,"mode":"ips","nfqueue_num":2}`))
	recIDS := httptest.NewRecorder()
	handler.ServeHTTP(recIDS, reqIDS)
	if recIDS.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT /api/v1/security/ids, got %d: %s", recIDS.Code, recIDS.Body.String())
	}

	// 4. Security events endpoint
	reqEv := httptest.NewRequest(http.MethodGet, "/api/v1/security/events?limit=20", nil)
	recEv := httptest.NewRecorder()
	handler.ServeHTTP(recEv, reqEv)
	if recEv.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/security/events, got %d", recEv.Code)
	}
}

func TestP4BackupRestoreHardwareHAAndCentralizedAPI(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	runDir := filepath.Join(tmp, "run")

	cfg := config.DefaultConfig()
	mgr := executor.NewManager(cfgPath, runDir, 5*time.Second, nil)
	srv := NewServer(cfg, cfgPath, tmp, mgr, nil, nil)
	handler := srv.Routes()

	// 1. Hardware & version endpoints
	for _, ep := range []string{"/api/v1/system/hardware", "/api/v1/system/version"} {
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d", ep, rec.Code)
		}
	}

	// 2. Configure HA & Centralized Controller
	reqHA := httptest.NewRequest(http.MethodPut, "/api/v1/system/ha", bytes.NewBufferString(`{"enabled":true,"role":"primary","interface_id":"port2","vrid":55,"priority":150,"virtual_ip":"10.10.1.254/24"}`))
	recHA := httptest.NewRecorder()
	handler.ServeHTTP(recHA, reqHA)
	if recHA.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT /api/v1/system/ha, got %d: %s", recHA.Code, recHA.Body.String())
	}

	reqCtrl := httptest.NewRequest(http.MethodPut, "/api/v1/system/controller", bytes.NewBufferString(`{"enabled":true,"manager_url":"https://ctrl.gateos.local","node_id":"fw-edge-01","heartbeat_sec":30}`))
	recCtrl := httptest.NewRecorder()
	handler.ServeHTTP(recCtrl, reqCtrl)
	if recCtrl.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT /api/v1/system/controller, got %d: %s", recCtrl.Code, recCtrl.Body.String())
	}

	reqNode := httptest.NewRequest(http.MethodGet, "/api/v1/system/node-status", nil)
	recNode := httptest.NewRecorder()
	handler.ServeHTTP(recNode, reqNode)
	if recNode.Code != http.StatusOK || !strings.Contains(recNode.Body.String(), "fw-edge-01") {
		t.Fatalf("unexpected node-status response (%d): %s", recNode.Code, recNode.Body.String())
	}

	// 3. Backup bundle & checksum-verified restore
	reqBak := httptest.NewRequest(http.MethodGet, "/api/v1/system/backup", nil)
	recBak := httptest.NewRecorder()
	handler.ServeHTTP(recBak, reqBak)
	if recBak.Code != http.StatusOK {
		t.Fatalf("expected 200 on backup, got %d", recBak.Code)
	}
	bundleBytes := recBak.Body.Bytes()

	// Tampered checksum must be rejected
	reqBadRestore := httptest.NewRequest(http.MethodPost, "/api/v1/system/restore", bytes.NewBufferString(`{"version":"1","sha256":"0000","config":{}}`))
	recBadRestore := httptest.NewRecorder()
	handler.ServeHTTP(recBadRestore, reqBadRestore)
	if recBadRestore.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on tampered backup checksum, got %d", recBadRestore.Code)
	}

	reqRestore := httptest.NewRequest(http.MethodPost, "/api/v1/system/restore", bytes.NewReader(bundleBytes))
	recRestore := httptest.NewRecorder()
	handler.ServeHTTP(recRestore, reqRestore)
	if recRestore.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid restore, got %d: %s", recRestore.Code, recRestore.Body.String())
	}
}
