package tlsutil

import (
	"os"
	"testing"
)

func TestEnsureSelfSignedCert(t *testing.T) {
	dir := t.TempDir()
	cert, key, err := EnsureSelfSignedCert(dir, "gateos.local")
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert failed: %v", err)
	}
	if _, err := os.Stat(cert); err != nil {
		t.Fatalf("cert file missing: %v", err)
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatalf("key file missing: %v", err)
	}
}
