package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/secret"
)

func TestV1ToV2MigrationExportsServersAndCerts(t *testing.T) {
	home := t.TempDir()
	dbPath := filepath.Join(home, "state.db")
	rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	caPEM := "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n"
	_, err = rawDB.Exec(`
		CREATE TABLE servers (
			id TEXT PRIMARY KEY, alias TEXT UNIQUE, env TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
			user_name TEXT NOT NULL, default_db TEXT NOT NULL DEFAULT '', cred_ref TEXT NOT NULL,
			read_endpoints_json TEXT NOT NULL DEFAULT '[]', read_user TEXT NOT NULL DEFAULT '', read_cred_ref TEXT NOT NULL DEFAULT '',
			tls_mode TEXT NOT NULL, tls_server_name TEXT NOT NULL DEFAULT '', tls_ca_pem TEXT NOT NULL DEFAULT '',
			read_tls_server TEXT NOT NULL DEFAULT '', nic_id TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '',
			max_join_size INTEGER NOT NULL DEFAULT 1000000, select_limit INTEGER NOT NULL DEFAULT 500,
			max_exec_ms INTEGER NOT NULL DEFAULT 10000, allow_write_ddl INTEGER NOT NULL DEFAULT 0,
			allow_prod_non_ssl INTEGER NOT NULL DEFAULT 0, retired_at TEXT NOT NULL DEFAULT '',
			verified_at TEXT NOT NULL DEFAULT '', engine TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '',
			catalog_json TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
		);
		INSERT INTO servers (id, alias, env, host, port, user_name, cred_ref, tls_mode, tls_server_name, tls_ca_pem, created_at, updated_at)
		VALUES ('server_v1', 'legacy-prod', 'production', '10.0.0.1', 3306, 'ro', 'server_cred_0123456789abcdef01234567', 'verify-identity', 'db.internal', ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
	`, caPEM)
	_ = rawDB.Close()
	if err != nil {
		t.Fatalf("seed v1 table: %v", err)
	}

	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("migrate v1->v2: %v", err)
	}
	defer func() { _ = st.Close() }()

	srv, err := cat.Get("legacy-prod")
	if err != nil {
		t.Fatalf("expected migrated server in catalog: %v", err)
	}
	gotPEM, err := cat.ReadCAPEM(srv)
	if err != nil || gotPEM != caPEM {
		t.Fatalf("expected migrated CA PEM, got err=%v", err)
	}
	var uv int
	if err := st.readDB.QueryRow(`PRAGMA user_version`).Scan(&uv); err != nil || uv != 3 {
		t.Fatalf("expected user_version=3, got %d err=%v", uv, err)
	}
}

func TestV3LosslessIndexBackfillAndAtomicOpAudit(t *testing.T) {
	st, cat, sec := openTestStore(t)
	home := filepath.Dir(st.DBPath())
	params := []any{19.99, int64(1)}
	paramsSha := guard.ParamsSha256(params)
	if err := st.InsertOperationWithAudit(Operation{
		OpID: "op-v3-keep", ServerID: "srv_1", DBName: "app", Action: "exec",
		SQLText: "UPDATE t SET price=? WHERE id=?", SQLSha256: "sha1", Params: params, State: apperr.StatePlanned,
		ExecutionOutcome: "not_started", TransactionOutcome: "not_started",
	}, AuditEntry{
		Action: "exec-preview", OpID: "op-v3-keep", ServerID: "srv_1", DBName: "app",
		State: apperr.StatePlanned, SQLSha256: "sha1", DetailJSON: fmt.Sprintf(`{"paramsSha256":%q}`, paramsSha),
	}); err != nil {
		t.Fatalf("InsertOperationWithAudit: %v", err)
	}
	// Simulate an existing v3 database without idx_audit_log_op_action and user_version=3.
	if _, err := st.writeDB.Exec(`DROP INDEX IF EXISTS idx_audit_log_op_action; PRAGMA user_version = 3;`); err != nil {
		t.Fatalf("downgrade user_version to 3: %v", err)
	}
	_ = st.Close()

	reopened, err := OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("reopen v3->v4 store: %v", err)
	}
	defer reopened.Close()

	op, err := reopened.GetOperation("op-v3-keep")
	if err != nil || op.OpID != "op-v3-keep" {
		t.Fatalf("expected v3 operation preserved after v4 migration, got op=%+v err=%v", op, err)
	}
	if len(op.Params) != 2 || op.Params[0] != float64(19.99) || guard.ParamsSha256(op.Params) != paramsSha {
		t.Fatalf("expected float param 19.99 preserved across decodeOp, got params=%#v (sha=%s want=%s)", op.Params, guard.ParamsSha256(op.Params), paramsSha)
	}
	sha, _, auditSrv, auditDB, found, err := reopened.GetPreviewAuditPlan("op-v3-keep")
	if err != nil || !found || sha != "sha1" || auditSrv != "srv_1" || auditDB != "app" {
		t.Fatalf("expected preview audit preserved with server/db binding, got sha=%q srv=%q db=%q found=%v err=%v", sha, auditSrv, auditDB, found, err)
	}
	var idxName string
	if err := reopened.readDB.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name='idx_audit_log_op_action'`).Scan(&idxName); err != nil {
		t.Fatalf("expected idx_audit_log_op_action created in v4 migration: %v", err)
	}
	var ver int
	if err := reopened.readDB.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil || ver != 3 {
		t.Fatalf("expected user_version=3, got ver=%d err=%v", ver, err)
	}
}

func TestReadOnlyVerifyDoesNotCreateHMACKeyAndAtomicV1Migration(t *testing.T) {
	// 1. Read-only verification on an empty store must not create/persist audit_hmac_key_v2.
	st, _, sec := openTestStore(t)
	resInc, err := st.VerifyAuditChainIncremental()
	if err != nil || !resInc.Valid || resInc.ChainLength != 0 {
		t.Fatalf("VerifyAuditChainIncremental: res=%+v err=%v", resInc, err)
	}
	resFull, err := st.VerifyAuditChainFull()
	if err != nil || !resFull.Valid || resFull.ChainLength != 0 {
		t.Fatalf("VerifyAuditChainFull: res=%+v err=%v", resFull, err)
	}
	if _, err := sec.Get(auditKeyRef); !secret.IsNotFound(err) {
		t.Fatalf("expected audit HMAC key absent after read-only verify on empty store, got err=%v", err)
	}
	_ = st.Close()

	// 2. Partial v1->v3 migration failure must NOT create servers.json or drop legacy servers table.
	home := t.TempDir()
	dbPath := filepath.Join(home, "state.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	_, err = rawDB.Exec(`
		PRAGMA user_version = 1;
		CREATE TABLE servers (
			id TEXT PRIMARY KEY, alias TEXT NOT NULL DEFAULT '', env TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, user_name TEXT NOT NULL,
			default_db TEXT NOT NULL DEFAULT '', cred_ref TEXT NOT NULL, read_endpoints_json TEXT NOT NULL DEFAULT '', read_user TEXT NOT NULL DEFAULT '', read_cred_ref TEXT NOT NULL DEFAULT '',
			tls_mode TEXT NOT NULL DEFAULT 'none', tls_server_name TEXT NOT NULL DEFAULT '', tls_ca_pem TEXT NOT NULL DEFAULT '', read_tls_server TEXT NOT NULL DEFAULT '', nic_id TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '',
			max_join_size INTEGER NOT NULL DEFAULT 1000000, select_limit INTEGER NOT NULL DEFAULT 500, max_exec_ms INTEGER NOT NULL DEFAULT 10000, allow_write_ddl INTEGER NOT NULL DEFAULT 0, allow_prod_non_ssl INTEGER NOT NULL DEFAULT 0,
			retired_at TEXT NOT NULL DEFAULT '', verified_at TEXT NOT NULL DEFAULT '', engine TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', catalog_json TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT ''
		);
		INSERT INTO servers (id, alias, env, host, port, user_name, default_db, cred_ref, tls_mode)
		VALUES ('srv_1', 'good', 'dev', '127.0.0.1', 3306, 'ro', 'app', 'cred_1', 'none');
		INSERT INTO servers (id, alias, env, host, port, user_name, default_db, cred_ref, tls_mode)
		VALUES ('srv_2', 'bad', 'invalid-env', '127.0.0.1', 3307, 'ro', 'app', 'cred_2', 'none');
	`)
	_ = rawDB.Close()
	if err != nil {
		t.Fatalf("seed legacy v1 db: %v", err)
	}
	cat := catalog.New(home)
	sec2 := secret.NewFileStore(filepath.Join(home, "kr.json"))
	if _, err := OpenWithDeps(home, sec2, cat); err == nil {
		t.Fatalf("expected OpenWithDeps to fail on invalid env in row 2")
	}
	if cat.Exists() {
		t.Fatalf("servers.json must NOT exist after failed partial v1 migration")
	}

	// Fix row 2 and retry OpenWithDeps -> both servers must be exported.
	rawDB2, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopen raw sqlite: %v", err)
	}
	_, err = rawDB2.Exec(`UPDATE servers SET env = 'test' WHERE id = 'srv_2'`)
	_ = rawDB2.Close()
	if err != nil {
		t.Fatalf("fix row 2: %v", err)
	}
	migrated, err := OpenWithDeps(home, sec2, cat)
	if err != nil {
		t.Fatalf("OpenWithDeps retry failed: %v", err)
	}
	defer migrated.Close()
	srvs, err := cat.List(true)
	if err != nil || len(srvs) != 2 {
		t.Fatalf("expected both legacy servers migrated after retry, got %d (err=%v)", len(srvs), err)
	}
}

func TestMigrateBackfillsStateUpdatedIndexOnExistingV3(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.writeDB.Exec(`DROP INDEX IF EXISTS idx_operations_state_updated`); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	st2, err := OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	var cnt int
	if err := st2.readDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_operations_state_updated'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("expected idx_operations_state_updated to be backfilled on existing user_version=3 DB, got count=%d", cnt)
	}
}
