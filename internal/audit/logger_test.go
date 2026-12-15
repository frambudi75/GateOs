package audit

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLoggerPersistenceSanitizationAndOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l1 := NewLogger(path)

	l1.Log(Entry{
		Actor:   "alice",
		Role:    "admin",
		Action:  "auth.login",
		Outcome: "success",
		Detail:  "line1\nforged-json",
	})
	l1.Log(Entry{
		Actor:    "bob",
		Role:     "viewer",
		Action:   "rbac.denied",
		Resource: "/api/v1/policies",
		Outcome:  "denied",
	})

	recent := l1.Recent(10)
	if len(recent) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(recent))
	}
	if recent[0].Actor != "bob" || recent[1].Actor != "alice" {
		t.Fatalf("expected newest-first order, got %+v", recent)
	}
	if strings.ContainsAny(recent[1].Detail, "\r\n") {
		t.Fatalf("expected newlines stripped from detail, got %q", recent[1].Detail)
	}

	// Reload from disk into a fresh Logger instance.
	l2 := NewLogger(path)
	reloaded := l2.Recent(10)
	if len(reloaded) != 2 || reloaded[0].Action != "rbac.denied" || reloaded[1].Action != "auth.login" {
		t.Fatalf("unexpected reloaded entries: %+v", reloaded)
	}
}
