package catalog

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/secret"
)

func TestCatalogImportGetListAndDeleteWithSecrets(t *testing.T) {
	home := t.TempDir()
	cat := New(home)
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))

	caPath := filepath.Join(home, "ca.pem")
	caPEM := "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n"
	if err := os.WriteFile(caPath, []byte(caPEM), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	envText := "AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=app-dev\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=rw\nDB_PASSWORD=pw1\nDB_SSL=1\nDB_SSL_CA=" + caPath + "\nDB_SSL_SERVER_NAME=db.internal\nDB_READ_HOST=127.0.0.2\nDB_READ_USER=ro\nDB_READ_PASSWORD=pw2\n"
	srv, err := cat.ImportFromEnv(sec, []byte(envText), home, "", false)
	if err != nil {
		t.Fatalf("import env: %v", err)
	}
	if srv.TLSCaFile != "certs/"+srv.ID+"-ca.pem" {
		t.Fatalf("unexpected tlsCaFile: %q", srv.TLSCaFile)
	}
	gotPEM, err := cat.ReadCAPEM(srv)
	if err != nil || gotPEM != caPEM {
		t.Fatalf("ReadCAPEM mismatch: err=%v", err)
	}

	rawCatalog, err := os.ReadFile(cat.FilePath())
	if err != nil {
		t.Fatalf("read servers.json: %v", err)
	}
	if strings.Contains(string(rawCatalog), "pw1") || strings.Contains(string(rawCatalog), "pw2") {
		t.Fatalf("servers.json must never contain plaintext passwords")
	}

	list, err := cat.List(false)
	if err != nil || len(list) != 1 || list[0].Alias != "app-dev" {
		t.Fatalf("list mismatch: %+v err=%v", list, err)
	}

	if _, err := cat.DeleteWithSecrets(sec, "app-dev"); err != nil {
		t.Fatalf("DeleteWithSecrets failed: %v", err)
	}
	if _, err := sec.Get(srv.CredRef); err == nil {
		t.Fatalf("expected primary secret deleted")
	}
	if _, err := sec.Get(srv.ReadCredRef); err == nil {
		t.Fatalf("expected read secret deleted")
	}
	if _, err := os.Stat(filepath.Join(home, "certs", srv.ID+"-ca.pem")); !os.IsNotExist(err) {
		t.Fatalf("expected CA cert removed, got err=%v", err)
	}
}

func TestCatalogRejectsCAPathTraversal(t *testing.T) {
	home := t.TempDir()
	cat := New(home)
	srv := &ServerSpec{ID: "srv_1", TLSCaFile: "../outside.pem"}
	if _, err := cat.AbsCAPath(srv); err == nil {
		t.Fatalf("expected path traversal error")
	}
}

func TestCatalogUpsertRejectsProdDDLAndUnencryptedProd(t *testing.T) {
	cat := New(t.TempDir())
	err := cat.Upsert(ServerSpec{
		ID: "srv_prod_ddl", Env: "production", Host: "127.0.0.1", Port: 3306, User: "ro",
		CredRef: "server_cred_000000000000000000000000", TLSMode: "none", AllowProdNonSSL: true, AllowWriteDDL: true,
	}, "")
	var ae *apperr.AppError
	if !errors.As(err, &ae) || ae.Code != apperr.CodeProductionReadOnly {
		t.Fatalf("expected PRODUCTION_READ_ONLY for prod AllowWriteDDL, got %v", err)
	}

	err = cat.Upsert(ServerSpec{
		ID: "srv_prod_nossl", Env: "production", Host: "127.0.0.1", Port: 3306, User: "ro",
		CredRef: "server_cred_000000000000000000000000", TLSMode: "none", AllowProdNonSSL: false,
	}, "")
	if !errors.As(err, &ae) || ae.Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for prod without TLS, got %v", err)
	}
}

func TestDeriveServerIDAndCredRef(t *testing.T) {
	id1, cred1 := DeriveServerIDAndCredRef("development", "127.0.0.1", 3306, "rw")
	id2, cred2 := DeriveServerIDAndCredRef("development", "127.0.0.1", 3306, "rw")
	if id1 != id2 || cred1 != cred2 {
		t.Fatalf("expected deterministic IDs, got (%q,%q) vs (%q,%q)", id1, cred1, id2, cred2)
	}
	if !strings.HasPrefix(id1, "server_") || len(id1) != len("server_")+24 {
		t.Fatalf("unexpected server ID format: %q", id1)
	}
	if !strings.HasPrefix(cred1, "server_cred_") || len(cred1) != len("server_cred_")+24 {
		t.Fatalf("unexpected credRef format: %q", cred1)
	}
	id3, _ := DeriveServerIDAndCredRef("test", "127.0.0.1", 3306, "rw")
	if id1 == id3 {
		t.Fatalf("expected different env to produce different server ID")
	}
}

func TestCatalogValidationAndDuplicateImport(t *testing.T) {
	home := t.TempDir()
	cat := New(home)
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))

	err := cat.Upsert(ServerSpec{
		ID: "srv_bad_alias", Alias: "server_bad", Env: "development", Host: "127.0.0.1", Port: 3306, User: "rw",
		CredRef: "server_cred_000000000000000000000000", TLSMode: "none",
	}, "")
	if err == nil {
		t.Fatalf("expected invalid alias starting with server_ to fail")
	}

	err = cat.Upsert(ServerSpec{
		ID: "srv_bad_db", Alias: "ok-alias", Env: "development", Host: "127.0.0.1", Port: 3306, User: "rw",
		DefaultDB: "bad-db!", CredRef: "server_cred_000000000000000000000000", TLSMode: "none",
	}, "")
	if err == nil {
		t.Fatalf("expected invalid defaultDatabase to fail")
	}

	env1 := "AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=dup-dev\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=rw\nDB_PASSWORD=pw1\nDB_SSL=0\n"
	if _, err := cat.ImportFromEnv(sec, []byte(env1), home, "", false); err != nil {
		t.Fatalf("first import failed: %v", err)
	}
	env2 := "AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=dup-dev\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=rw\nDB_PASSWORD=pw2\nDB_SSL=0\n"
	if _, err := cat.ImportFromEnv(sec, []byte(env2), home, "", false); err == nil {
		t.Fatalf("expected duplicate import with update=false to fail")
	}

	// Updating with new password but invalid alias must restore old password in keyring
	envBadUpdate := "AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=server_invalid\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=rw\nDB_PASSWORD=pw_broken\nDB_SSL=0\n"
	if _, err := cat.ImportFromEnv(sec, []byte(envBadUpdate), home, "", true); err == nil {
		t.Fatalf("expected update with invalid alias to fail")
	}
	srv, err := cat.Get("dup-dev")
	if err != nil {
		t.Fatalf("get dup-dev: %v", err)
	}
	if pw, err := sec.Get(srv.CredRef); err != nil || pw != "pw1" {
		t.Fatalf("expected pw1 preserved after failed update, got %q (err=%v)", pw, err)
	}

	// Updating an existing server to add a new read password with an invalid alias must roll back the new readCredRef.
	envBadReadAdd := "AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=server_invalid\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=rw\nDB_PASSWORD=pw1\nDB_READ_HOST=127.0.0.2\nDB_READ_USER=ro\nDB_READ_PASSWORD=new_ro_pw\nDB_SSL=0\n"
	if _, err := cat.ImportFromEnv(sec, []byte(envBadReadAdd), home, "", true); err == nil {
		t.Fatalf("expected update adding read password with invalid alias to fail")
	}
	readSum := sha256.Sum256([]byte(srv.ID + "|read"))
	readCredRef := fmt.Sprintf("server_cred_%x", readSum[:12])
	if _, err := sec.Get(readCredRef); !secret.IsNotFound(err) {
		t.Fatalf("expected newly added readCredRef %s to be rolled back, got err=%v", readCredRef, err)
	}

	if err := ValidateCAPEM("-----BEGIN CERTIFICATE-----\nnot-valid-pem"); err == nil {
		t.Fatalf("expected malformed PEM without valid base64/END block to fail ValidateCAPEM")
	}
}

func TestCatalogConcurrentUpsertOSLock(t *testing.T) {
	home := t.TempDir()
	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c := New(home)
			srv := ServerSpec{
				ID:      fmt.Sprintf("srv_%d", idx),
				Alias:   fmt.Sprintf("node-%d", idx),
				Env:     "dev",
				Host:    "127.0.0.1",
				Port:    3306 + idx,
				User:    "ro",
				CredRef: fmt.Sprintf("cred_%d", idx),
				TLSMode: "none",
			}
			if err := c.Upsert(srv, ""); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Upsert failed: %v", err)
	}
	list, err := New(home).List(true)
	if err != nil || len(list) != workers {
		t.Fatalf("expected %d servers persisted under concurrent OS lock, got %d (err=%v)", workers, len(list), err)
	}
}

func TestCatalogWriteBypassesStaleCacheRefCountAndExportInitialGuards(t *testing.T) {
	home := t.TempDir()
	catA := New(home)
	catB := New(home)

	s1 := ServerSpec{ID: "srv_1", Alias: "n1", Env: "dev", Host: "10.0.0.1", Port: 3306, User: "u1", CredRef: "cred_shared", TLSMode: "none"}
	if err := catA.Upsert(s1, ""); err != nil {
		t.Fatal(err)
	}
	// Warm catA cache
	if _, err := catA.Get("srv_1"); err != nil {
		t.Fatal(err)
	}
	// catB updates same-length Host within the same filesystem timestamp granularity
	s1.Host = "10.0.0.2"
	if err := catB.Upsert(s1, ""); err != nil {
		t.Fatal(err)
	}
	// catA writes s2; write path must bypass stale cache and preserve s1.Host=10.0.0.2
	s2 := ServerSpec{ID: "srv_2", Alias: "n2", Env: "dev", Host: "10.0.0.3", Port: 3306, User: "u2", CredRef: "cred_shared", TLSMode: "none"}
	if err := catA.Upsert(s2, ""); err != nil {
		t.Fatal(err)
	}
	got1, err := New(home).Get("srv_1")
	if err != nil || got1.Host != "10.0.0.2" {
		t.Fatalf("expected catA write to preserve catB update 10.0.0.2, got %+v err=%v", got1, err)
	}

	// DeleteWithSecrets must keep shared credential while another server references it
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	_ = sec.Set("cred_shared", "pw")
	if _, err := catA.DeleteWithSecrets(sec, "srv_2"); err != nil {
		t.Fatal(err)
	}
	if pw, err := sec.Get("cred_shared"); err != nil || pw != "pw" {
		t.Fatalf("expected shared cred to remain after deleting srv_2, got pw=%q err=%v", pw, err)
	}
	if _, err := catA.DeleteWithSecrets(sec, "srv_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := sec.Get("cred_shared"); !secret.IsNotFound(err) {
		t.Fatalf("expected shared cred deleted once refcount==0, got %v", err)
	}

	// ExportInitial must reject prod AllowWriteDDL and ID/Alias collisions
	catExp := New(t.TempDir())
	if err := catExp.ExportInitial([]BatchServerEntry{{Spec: ServerSpec{
		ID: "srv_p", Env: "production", Host: "10.0.0.1", Port: 3306, User: "u", CredRef: "c", AllowWriteDDL: true, AllowProdNonSSL: true,
	}}}); err == nil {
		t.Fatal("expected ExportInitial to reject production AllowWriteDDL=true")
	}

	// RequireHumanCommit is rejected on prod/preprod and persisted on development/test
	if err := catA.Upsert(ServerSpec{
		ID: "srv_prod_hc", Env: "production", Host: "10.0.0.9", Port: 3306, User: "u", CredRef: "c",
		RequireHumanCommit: true, AllowProdNonSSL: true,
	}, ""); err == nil || apperr.AsAppError(err).Code != apperr.CodeProductionReadOnly {
		t.Fatalf("expected PRODUCTION_READ_ONLY for prod RequireHumanCommit, got %v", err)
	}
	if err := catA.Upsert(ServerSpec{
		ID: "srv_dev_hc", Env: "development", Host: "10.0.0.10", Port: 3306, User: "u", CredRef: "c",
		RequireHumanCommit: true,
	}, ""); err != nil {
		t.Fatalf("expected dev RequireHumanCommit to succeed, got %v", err)
	}
	if got, err := catA.Get("srv_dev_hc"); err != nil || !got.RequireHumanCommit {
		t.Fatalf("expected RequireHumanCommit=true persisted, got %+v err=%v", got, err)
	}

	// ImportParsedEnv with update=true must preserve existing RequireHumanCommit=true
	parsedEnv := &secret.ParsedEnv{
		Alias: "dev-hc-env", Env: "development", Host: "10.0.0.11", Port: 3306,
		User: "u", Password: "p1", HasPassword: true, DefaultDB: "app", TLSMode: "none",
	}
	imp1, err := catA.ImportParsedEnv(sec, parsedEnv, "", false)
	if err != nil {
		t.Fatalf("initial ImportParsedEnv failed: %v", err)
	}
	imp1.RequireHumanCommit = true
	if err := catA.Upsert(*imp1, ""); err != nil {
		t.Fatalf("enable RequireHumanCommit failed: %v", err)
	}
	parsedEnv.Password = "p2"
	imp2, err := catA.ImportParsedEnv(sec, parsedEnv, "", true)
	if err != nil || !imp2.RequireHumanCommit {
		t.Fatalf("expected ImportParsedEnv --update to preserve RequireHumanCommit=true, got %+v err=%v", imp2, err)
	}
}
