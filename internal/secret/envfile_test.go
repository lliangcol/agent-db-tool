package secret

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseEnvBytes(t *testing.T) {
	t.Run("valid dev env", func(t *testing.T) {
		raw := []byte("AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=shop-dev\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=root\nDB_PASSWORD=\"p@ss#1\"\nDB_SSL=0\n")
		parsed, err := ParseEnvBytes(raw, t.TempDir())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if parsed.Env != "development" || parsed.Alias != "shop-dev" || parsed.Password != "p@ss#1" || parsed.TLSMode != "none" {
			t.Fatalf("unexpected parsed result: %+v", parsed)
		}
	})

	t.Run("prod requires tls or explicit non-ssl ack", func(t *testing.T) {
		raw := []byte("AGENT_DB_ENV=prod\nAGENT_DB_PRODUCTION_READONLY=true\nDB_HOST=10.0.0.5\nDB_PORT=3306\nDB_USER=ro\nDB_PASSWORD=secret\nDB_SSL=0\n")
		if _, err := ParseEnvBytes(raw, t.TempDir()); err == nil {
			t.Fatalf("expected error for prod plaintext without ack")
		}
		rawAck := append(raw, []byte("AGENT_DB_PROD_READONLY_ALLOW_NON_SSL=true\n")...)
		parsed, err := ParseEnvBytes(rawAck, t.TempDir())
		if err != nil {
			t.Fatalf("expected acked prod plaintext to pass, got: %v", err)
		}
		if parsed.Env != "production" || !parsed.AllowProdNonSSL {
			t.Fatalf("unexpected prod parsed: %+v", parsed)
		}
	})

	t.Run("rejects conflicting password and ref", func(t *testing.T) {
		raw := []byte("AGENT_DB_ENV=test\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=u\nDB_PASSWORD=a\nDB_PASSWORD_REF=server_cred_0123456789abcdef01234567\n")
		if _, err := ParseEnvBytes(raw, t.TempDir()); err == nil {
			t.Fatalf("expected conflict error")
		}
	})
}

func TestFileStoreIsolation(t *testing.T) {
	dir := t.TempDir()
	fs := NewFileStore(filepath.Join(dir, "keyring.json"))
	if err := fs.Set("cred_1", "s3cr3t"); err != nil {
		t.Fatalf("set failed: %v", err)
	}
	got, err := fs.Get("cred_1")
	if err != nil || got != "s3cr3t" {
		t.Fatalf("get mismatch: got=%q err=%v", got, err)
	}
	if err := fs.Delete("cred_1"); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if _, err := fs.Get("cred_1"); err == nil {
		t.Fatalf("expected error after delete")
	}
}

func FuzzParseEnv(f *testing.F) {
	seeds := [][]byte{
		[]byte("AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=shop-dev\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=root\nDB_PASSWORD=\"p@ss#1\"\nDB_SSL=0\n"),
		[]byte("AGENT_DB_ENV=prod\nAGENT_DB_PRODUCTION_READONLY=true\nAGENT_DB_PROD_READONLY_ALLOW_NON_SSL=true\nDB_HOST=10.0.0.5\nDB_PORT=3306\nDB_USER=ro\nDB_PASSWORD_REF=server_cred_0123456789abcdef01234567\n"),
		[]byte("AGENT_DB_ENV=test\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=u\nDB_PASSWORD=p\nDB_READ_ENDPOINTS=10.0.0.2:3306,10.0.0.3:3307\nDB_READ_USER=ro\nDB_READ_PASSWORD=rp\n"),
		[]byte("\xEF\xBB\xBFAGENT_DB_ENV=dev\r\nDB_HOST=localhost\r\nDB_PORT=3306\r\nDB_USER=u\r\nDB_PASSWORD='multi\nline'\r\n"),
		[]byte("INVALID_LINE_WITHOUT_EQ"),
		[]byte("AGENT_DB_ENV=dev\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=u\nDB_PASSWORD=\"unclosed"),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	tmpDir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseEnvBytes(data, tmpDir)
	})
}

func TestParseEnvReadPoolAllowList(t *testing.T) {
	base := "AGENT_DB_ENV=dev\nAGENT_DB_ALLOWED_HOSTS=10.0.0.1,10.0.0.2\nAGENT_DB_ALLOWED_USERS=ro_user\nDB_HOST=10.0.0.1\nDB_PORT=3306\nDB_USER=ro_user\nDB_PASSWORD=pw\n"

	// Disallowed DB_READ_HOST must be rejected
	if _, err := ParseEnvBytes([]byte(base+"DB_READ_HOST=169.254.169.254\n"), t.TempDir()); err == nil {
		t.Fatal("expected disallowed DB_READ_HOST to be rejected")
	}

	// Disallowed host inside DB_READ_ENDPOINTS must be rejected
	if _, err := ParseEnvBytes([]byte(base+"DB_READ_ENDPOINTS=10.0.0.2:3306,10.0.0.9:3306\n"), t.TempDir()); err == nil {
		t.Fatal("expected disallowed host in DB_READ_ENDPOINTS to be rejected")
	}

	// Disallowed DB_READ_USER must be rejected
	if _, err := ParseEnvBytes([]byte(base+"DB_READ_HOST=10.0.0.2\nDB_READ_USER=root\n"), t.TempDir()); err == nil {
		t.Fatal("expected disallowed DB_READ_USER to be rejected")
	}

	// Allowed read endpoint and user must succeed
	parsed, err := ParseEnvBytes([]byte(base+"DB_READ_ENDPOINTS=10.0.0.2:3306\nDB_READ_USER=ro_user\n"), t.TempDir())
	if err != nil {
		t.Fatalf("expected allowed read pool to pass, got %v", err)
	}
	if len(parsed.ReadEndpoints) != 1 || parsed.ReadEndpoints[0].Host != "10.0.0.2" {
		t.Fatalf("unexpected read endpoints: %+v", parsed.ReadEndpoints)
	}
}

func TestDefaultStorePathValidation(t *testing.T) {
	t.Setenv("AGENT_DB_TEST_KEYRING_FILE", "relative/keyring.json")
	if _, err := DefaultStore(); err == nil {
		t.Fatal("expected relative AGENT_DB_TEST_KEYRING_FILE to be rejected")
	}

	absPath := filepath.Join(t.TempDir(), "kr.json")
	t.Setenv("AGENT_DB_TEST_KEYRING_FILE", absPath)
	st, err := DefaultStore()
	if err != nil {
		t.Fatalf("DefaultStore valid abs path failed: %v", err)
	}
	if err := st.Set("k1", "v1"); err != nil {
		t.Fatalf("FileStore Set failed: %v", err)
	}
	if got, err := st.Get("k1"); err != nil || got != "v1" {
		t.Fatalf("FileStore Get failed: got=%q err=%v", got, err)
	}
	if _, err := os.Stat(absPath); err != nil {
		t.Fatalf("expected keyring file at %q: %v", absPath, err)
	}
}

func TestParseTLSValidation(t *testing.T) {
	dir := t.TempDir()
	base := "AGENT_DB_ENV=dev\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=root\nDB_PASSWORD=pw\nDB_SSL=1\nDB_SSL_SERVER_NAME=db.example.com\n"

	// 1. Corrupt PEM containing header marker must be rejected.
	badPEM := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPEM, []byte("-----BEGIN CERTIFICATE-----\nnot-valid-base64\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEnvBytes([]byte(base+"DB_SSL_CA="+badPEM+"\n"), dir); err == nil {
		t.Fatal("expected invalid PEM to be rejected")
	}

	// 2. Oversized CA (>256 KiB) must be rejected.
	bigPEM := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(bigPEM, []byte(strings.Repeat("A", 257*1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEnvBytes([]byte(base+"DB_SSL_CA="+bigPEM+"\n"), dir); err == nil {
		t.Fatal("expected >256KiB CA file to be rejected")
	}

	// 3. Symlink CA path must be rejected even when pointing to a valid PEM (skip only if OS lacks symlink privilege).
	goodPEM := filepath.Join(dir, "good.pem")
	if err := os.WriteFile(goodPEM, []byte("-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEnvBytes([]byte(base+"DB_SSL_CA="+goodPEM+"\n"), dir); err != nil {
		t.Fatalf("expected valid PEM to pass before symlink check: %v", err)
	}
	linkPEM := filepath.Join(dir, "link.pem")
	if err := os.Symlink(goodPEM, linkPEM); err == nil {
		if _, err := ParseEnvBytes([]byte(base+"DB_SSL_CA="+linkPEM+"\n"), dir); err == nil {
			t.Fatal("expected symlink CA file to be rejected")
		}
	}
}

func TestParseEnvInlineCommentsControlsAndKeyringGuards(t *testing.T) {
	// Empty password with inline comment must parse as empty string, not "# empty"
	env1 := "AGENT_DB_ENV=dev\nAGENT_DB_ALLOWED_ENVIRONMENTS=development\nDB_HOST=127.0.0.1\t# local\nDB_PORT=3306\nDB_USER=app\nDB_PASSWORD= # empty\n"
	p, err := ParseEnvBytes([]byte(env1), "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.Host != "127.0.0.1" || p.Password != "" {
		t.Fatalf("unexpected parsed host=%q password=%q", p.Host, p.Password)
	}

	// Control char in DB_HOST or empty DB_USER must be rejected
	if _, err := ParseEnvBytes([]byte("AGENT_DB_ENV=dev\nDB_HOST=\"127.0.0.1\\n\"\nDB_PORT=3306\nDB_USER=app\nDB_PASSWORD=x\n"), ""); err == nil {
		t.Fatal("expected newline in DB_HOST to be rejected")
	}
	if _, err := ParseEnvBytes([]byte("AGENT_DB_ENV=dev\nDB_HOST=[]\nDB_PORT=3306\nDB_USER=app\nDB_PASSWORD=x\n"), ""); err == nil {
		t.Fatal("expected empty bracketed DB_HOST to be rejected")
	}

	// FileStore Get on non-existent parent dir must still return IsNotFound(err) == true
	fs := NewFileStore(filepath.Join(t.TempDir(), "missing-dir", "kr.json"))
	if _, gErr := fs.Get("server_cred_0123456789abcdef01234567"); !IsNotFound(gErr) {
		t.Fatalf("expected IsNotFound=true, got %v", gErr)
	}
	if sErr := fs.Set("", "pw"); sErr == nil {
		t.Fatal("expected empty ref to be rejected")
	}
}
