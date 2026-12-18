package secret

import (
	"testing"

	"github.com/zalando/go-keyring"
)

func TestOSKeyringStoreMockLifecycle(t *testing.T) {
	keyring.MockInit()
	ks := OSKeyringStore{}

	if _, err := ks.Get("missing_ref"); err == nil || !IsNotFound(err) {
		t.Fatalf("expected IsNotFound(err) on missing key, got %v", err)
	}
	if err := ks.Set("ref_1", "s3cr3t"); err != nil {
		t.Fatalf("OSKeyringStore.Set failed: %v", err)
	}
	got, err := ks.Get("ref_1")
	if err != nil || got != "s3cr3t" {
		t.Fatalf("OSKeyringStore.Get got=%q err=%v", got, err)
	}
	if err := ks.Delete("ref_1"); err != nil {
		t.Fatalf("OSKeyringStore.Delete failed: %v", err)
	}
	if err := ks.Delete("ref_1"); err != nil {
		t.Fatalf("OSKeyringStore.Delete idempotent on missing key failed: %v", err)
	}
	if _, err := ks.Get("ref_1"); err == nil || !IsNotFound(err) {
		t.Fatalf("expected IsNotFound after Delete, got %v", err)
	}
}
