package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"gateos/internal/config"
	"gateos/internal/executor"
)

func TestIsNewerVersion(t *testing.T) {
	if !isNewerVersion("v0.5.1", "0.5.0") {
		t.Fatal("expected v0.5.1 > 0.5.0")
	}
	if !isNewerVersion("v1.0.0", "v0.9.9") {
		t.Fatal("expected v1.0.0 > v0.9.9")
	}
	if isNewerVersion("v0.5.0", "0.5.0") {
		t.Fatal("expected v0.5.0 == 0.5.0 not newer")
	}
	if isNewerVersion("v0.4.9", "0.5.0") {
		t.Fatal("expected v0.4.9 < 0.5.0 not newer")
	}
}

func TestHandleUpdateCheckMockGitHub(t *testing.T) {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tag_name": "v9.9.9",
			"name": "GateOS v9.9.9",
			"body": "Security fixes",
			"published_at": "2026-12-16T00:00:00Z",
			"html_url": "https://github.com/frambudi75/GateOs/releases/tag/v9.9.9",
			"assets": [
				{"name": "gateosd-linux-amd64", "size": 9000000, "browser_download_url": "https://example.com/gateosd-linux-amd64"},
				{"name": "gateosd-windows-amd64", "size": 9000000, "browser_download_url": "https://example.com/gateosd-windows-amd64"},
				{"name": "checksums.txt", "size": 256, "browser_download_url": "https://example.com/checksums.txt"}
			]
		}`))
	}))
	defer gh.Close()

	prevBase := githubAPIBase
	githubAPIBase = gh.URL
	defer func() { githubAPIBase = prevBase }()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	mgr := executor.NewManager(cfgPath, filepath.Join(tmp, "run"), 5*time.Second, nil)
	srv := NewServer(config.DefaultConfig(), cfgPath, tmp, mgr, nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/system/update/check", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var out updateCheckResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !out.UpdateAvailable || out.TagName != "v9.9.9" || out.LatestVersion != "9.9.9" {
		t.Fatalf("unexpected update result: %+v", out)
	}
}

func TestHandleUpdateCheckRateLimitFallback(t *testing.T) {
	ghAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
	}))
	defer ghAPI.Close()

	ghWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/frambudi75/GateOs/releases/latest":
			w.Header().Set("Location", "https://github.com/frambudi75/GateOs/releases/tag/v9.9.9")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer ghWeb.Close()

	prevAPI, prevWeb := githubAPIBase, githubWebBase
	githubAPIBase, githubWebBase = ghAPI.URL, ghWeb.URL
	defer func() { githubAPIBase, githubWebBase = prevAPI, prevWeb }()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	mgr := executor.NewManager(cfgPath, filepath.Join(tmp, "run"), 5*time.Second, nil)
	srv := NewServer(config.DefaultConfig(), cfgPath, tmp, mgr, nil, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/system/update/check", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on rate-limit fallback, got %d: %s", rec.Code, rec.Body.String())
	}
	var out updateCheckResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.UpdateAvailable || out.TagName != "v9.9.9" || out.AssetURL == "" {
		t.Fatalf("unexpected fallback result: %+v", out)
	}
}
