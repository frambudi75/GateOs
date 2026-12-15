package auth

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestHasAdminGroup(t *testing.T) {
	if !hasAdminGroup("budi adm sudo") || !hasAdminGroup("root") {
		t.Fatalf("expected sudo/root to be admin")
	}
	if hasAdminGroup("budi users sudoers-extra") {
		t.Fatalf("expected non-admin groups to be rejected")
	}
}

func TestLoginLogoutAndMiddleware(t *testing.T) {
	mgr := NewManager(true, "admin", "secret123")

	if _, ok := mgr.Login("admin", "wrong"); ok {
		t.Fatalf("expected wrong password to fail")
	}

	tok, ok := mgr.Login("admin", "secret123")
	if !ok || tok == "" {
		t.Fatalf("expected valid login to succeed")
	}

	handler := mgr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Unauthenticated request to protected API -> 401
	req1 := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec1.Code)
	}

	// Authenticated request -> 200
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	req2.Header.Set("Authorization", "Bearer "+tok)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 with token, got %d", rec2.Code)
	}

	// Logout -> 401 again
	mgr.Logout(tok)
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req2)
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", rec3.Code)
	}

	// Security headers present
	if rec3.Header().Get("X-Frame-Options") != "DENY" || rec3.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers")
	}

	// Rate limit after 5 failures
	for i := 0; i < 5; i++ {
		if !mgr.AllowLoginAttempt("10.10.1.5") {
			t.Fatalf("expected attempt %d to be allowed", i)
		}
		mgr.RecordFailure("10.10.1.5")
	}
	if mgr.AllowLoginAttempt("10.10.1.5") {
		t.Fatalf("expected 6th attempt to be rate limited")
	}
}

func TestInitialSetupNoDefaultPasswordAndPersistence(t *testing.T) {
	tmp := t.TempDir()
	usersFile := filepath.Join(tmp, "users.json")
	sessionsFile := filepath.Join(tmp, "sessions.json")

	mgr := NewManager(true, "", "")
	if err := mgr.SetUsersFile(usersFile); err != nil {
		t.Fatalf("SetUsersFile failed: %v", err)
	}
	if err := mgr.SetSessionsFile(sessionsFile); err != nil {
		t.Fatalf("SetSessionsFile failed: %v", err)
	}

	if !mgr.NeedsSetup() {
		t.Fatalf("expected NeedsSetup=true when no users and no devPass configured")
	}
	// Hardcoded default admin/gateos must NOT work.
	if _, ok := mgr.Login("admin", "gateos"); ok {
		t.Fatalf("expected default admin/gateos login to be rejected")
	}
	if err := mgr.SetupAdmin("rootadmin", "short"); err == nil {
		t.Fatalf("expected short password to be rejected")
	}
	if err := mgr.SetupAdmin("rootadmin", "StrongPass#2026"); err != nil {
		t.Fatalf("SetupAdmin failed: %v", err)
	}
	if mgr.NeedsSetup() {
		t.Fatalf("expected NeedsSetup=false after SetupAdmin")
	}
	if err := mgr.SetupAdmin("other", "StrongPass#2026"); err != ErrAlreadyConfigured {
		t.Fatalf("expected ErrAlreadyConfigured on second setup, got %v", err)
	}

	tok, principal, ok := mgr.LoginSession("rootadmin", "StrongPass#2026")
	if !ok || tok == "" || principal.Role != RoleAdmin || principal.CSRFToken == "" {
		t.Fatalf("expected valid LoginSession after setup, got ok=%v principal=%+v", ok, principal)
	}

	// Reload persisted users & hashed sessions into a new Manager instance.
	mgr2 := NewManager(true, "", "")
	if err := mgr2.SetUsersFile(usersFile); err != nil {
		t.Fatalf("reload users failed: %v", err)
	}
	if err := mgr2.SetSessionsFile(sessionsFile); err != nil {
		t.Fatalf("reload sessions failed: %v", err)
	}
	if mgr2.NeedsSetup() {
		t.Fatalf("expected reloaded manager NeedsSetup=false")
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: tok})
	p2, viaCookie, ok := mgr2.AuthenticateRequest(req)
	if !ok || !viaCookie || p2.Username != "rootadmin" || p2.Role != RoleAdmin {
		t.Fatalf("expected persisted session to remain valid across restart, got ok=%v viaCookie=%v p=%+v", ok, viaCookie, p2)
	}
}

func TestCSRFAndRBACEnforcement(t *testing.T) {
	tmp := t.TempDir()
	mgr := NewManager(true, "", "")
	_ = mgr.SetUsersFile(filepath.Join(tmp, "users.json"))
	_ = mgr.SetSessionsFile(filepath.Join(tmp, "sessions.json"))

	if err := mgr.SetupAdmin("alice", "AdminPass#123"); err != nil {
		t.Fatalf("SetupAdmin failed: %v", err)
	}
	if _, err := mgr.UpsertUser("bob", "ViewerPass#123", RoleViewer); err != nil {
		t.Fatalf("UpsertUser viewer failed: %v", err)
	}

	adminTok, adminP, ok := mgr.LoginSession("alice", "AdminPass#123")
	if !ok {
		t.Fatalf("admin login failed")
	}
	viewerTok, viewerP, ok := mgr.LoginSession("bob", "ViewerPass#123")
	if !ok {
		t.Fatalf("viewer login failed")
	}

	handler := mgr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Cookie POST without CSRF header -> 403
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "/api/v1/policies", nil)
	reqNoCSRF.AddCookie(&http.Cookie{Name: SessionCookieName, Value: adminTok})
	recNoCSRF := httptest.NewRecorder()
	handler.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cookie POST without CSRF token, got %d", recNoCSRF.Code)
	}

	// Cookie POST with valid CSRF header -> 200
	reqWithCSRF := httptest.NewRequest(http.MethodPost, "/api/v1/policies", nil)
	reqWithCSRF.AddCookie(&http.Cookie{Name: SessionCookieName, Value: adminTok})
	reqWithCSRF.Header.Set(CSRFHeaderName, adminP.CSRFToken)
	recWithCSRF := httptest.NewRecorder()
	handler.ServeHTTP(recWithCSRF, reqWithCSRF)
	if recWithCSRF.Code != http.StatusOK {
		t.Fatalf("expected 200 for cookie POST with valid CSRF token, got %d", recWithCSRF.Code)
	}

	// Viewer GET /api/v1/config -> 200
	reqViewerGet := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	reqViewerGet.AddCookie(&http.Cookie{Name: SessionCookieName, Value: viewerTok})
	recViewerGet := httptest.NewRecorder()
	handler.ServeHTTP(recViewerGet, reqViewerGet)
	if recViewerGet.Code != http.StatusOK {
		t.Fatalf("expected 200 for viewer GET /api/v1/config, got %d", recViewerGet.Code)
	}

	// Viewer POST /api/v1/policies (even with CSRF) -> 403
	reqViewerPost := httptest.NewRequest(http.MethodPost, "/api/v1/policies", nil)
	reqViewerPost.AddCookie(&http.Cookie{Name: SessionCookieName, Value: viewerTok})
	reqViewerPost.Header.Set(CSRFHeaderName, viewerP.CSRFToken)
	recViewerPost := httptest.NewRecorder()
	handler.ServeHTTP(recViewerPost, reqViewerPost)
	if recViewerPost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST /api/v1/policies, got %d", recViewerPost.Code)
	}

	// Viewer GET /api/v1/users -> 403
	reqViewerUsers := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	reqViewerUsers.Header.Set("Authorization", "Bearer "+viewerTok)
	recViewerUsers := httptest.NewRecorder()
	handler.ServeHTTP(recViewerUsers, reqViewerUsers)
	if recViewerUsers.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer GET /api/v1/users, got %d", recViewerUsers.Code)
	}

	// Viewer can still logout with CSRF
	reqViewerLogout := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	reqViewerLogout.AddCookie(&http.Cookie{Name: SessionCookieName, Value: viewerTok})
	reqViewerLogout.Header.Set(CSRFHeaderName, viewerP.CSRFToken)
	recViewerLogout := httptest.NewRecorder()
	handler.ServeHTTP(recViewerLogout, reqViewerLogout)
	if recViewerLogout.Code != http.StatusOK {
		t.Fatalf("expected 200 for viewer logout with CSRF, got %d", recViewerLogout.Code)
	}
}
