package auth

import (
	"net/http"
	"net/http/httptest"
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
