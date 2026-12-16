package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gateos/internal/auth"
	"gateos/internal/config"
	"gateos/internal/executor"
)

func TestBackupExecutable(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "gateosd")
	bak := filepath.Join(tmp, "gateosd.bak")
	want := []byte("#!/bin/sh\necho gateos\n")
	if err := os.WriteFile(src, want, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := backupExecutable(src, bak); err != nil {
		t.Fatalf("backupExecutable failed: %v", err)
	}
	got, err := os.ReadFile(bak)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("backup content mismatch: got %q want %q", got, want)
	}
}

func TestRedactViewerSecrets(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.WireGuard.PrivateKey = "wg-secret"
	cfg.System.SNMP.Community = "snmp-secret"
	cfg.IPsec.Tunnels = []config.IPsecTunnel{{Name: "t1", PSK: "ipsec-secret"}}

	redactViewerSecrets(cfg)

	if cfg.WireGuard.PrivateKey != "[REDACTED]" ||
		cfg.System.SNMP.Community != "[REDACTED]" ||
		cfg.IPsec.Tunnels[0].PSK != "[REDACTED]" {
		t.Fatalf("expected all secrets redacted, got %+v", cfg)
	}
}

func TestViewerBlockedFromAdminHardeningEndpoints(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	mgr := executor.NewManager(cfgPath, filepath.Join(tmp, "run"), 5*time.Second, nil)
	authMgr := auth.NewManager(true, "", "")
	if err := authMgr.SetUsersFile(filepath.Join(tmp, "users.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := authMgr.UpsertUser("readonly", "SecretPass123!", auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	tok, _, ok := authMgr.LoginSession("readonly", "SecretPass123!")
	if !ok {
		t.Fatal("expected viewer login to succeed")
	}

	srv := NewServer(config.DefaultConfig(), cfgPath, tmp, mgr, nil, authMgr)
	handler := srv.Routes()

	cases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/system/power", `{"action":"reboot"}`},
		{http.MethodPost, "/api/v1/system/update/apply", `{}`},
		{http.MethodPut, "/api/v1/policies/1/toggle", `{}`},
		{http.MethodPut, "/api/v1/security/ids", `{"enabled":true,"mode":"ids"}`},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s: expected 403 for viewer, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestSystemPowerRejectsInvalidAction(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	mgr := executor.NewManager(cfgPath, filepath.Join(tmp, "run"), 5*time.Second, nil)
	srv := NewServer(config.DefaultConfig(), cfgPath, tmp, mgr, nil, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/system/power", bytes.NewBufferString(`{"action":"format"}`))
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid power action, got %d: %s", rec.Code, rec.Body.String())
	}
}
