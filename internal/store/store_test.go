package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/secret"
)

func openTestStore(t *testing.T) (*Store, *catalog.Catalog, secret.Store) {
	t.Helper()
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, cat, sec
}

func TestOpenWithDepsSpecialPathChars(t *testing.T) {
	specialHome := filepath.Join(t.TempDir(), "team#1%test")
	if err := os.MkdirAll(specialHome, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	sec := secret.NewFileStore(filepath.Join(specialHome, "kr.json"))
	cat := catalog.New(specialHome)
	st, err := OpenWithDeps(specialHome, sec, cat)
	if err != nil {
		t.Fatalf("OpenWithDeps failed on special path: %v", err)
	}
	defer st.Close()
	if _, err := os.Stat(filepath.Join(specialHome, "state.db")); err != nil {
		t.Fatalf("expected state.db inside %q: %v", specialHome, err)
	}
	var mode string
	if err := st.writeDB.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || !strings.EqualFold(mode, "wal") {
		t.Fatalf("expected WAL mode, got %q err=%v", mode, err)
	}
	if _, err := st.readDB.Exec(`CREATE TABLE should_fail (id INT)`); err == nil {
		t.Fatal("expected readDB with query_only(ON) to reject writes")
	}
}
