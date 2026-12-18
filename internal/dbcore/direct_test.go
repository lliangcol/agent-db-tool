package dbcore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/secret"
)

func TestEncodeCompactCellAndRehydrate(t *testing.T) {
	// UNSIGNED BIGINT must remain lossless string
	ubig := EncodeCompactCell(sql.RawBytes("18446744073709551615"), "BIGINT UNSIGNED")
	if s, ok := ubig.(string); !ok || s != "18446744073709551615" {
		t.Fatalf("expected lossless string for BIGINT UNSIGNED, got %T %v", ubig, ubig)
	}
	// Signed BIGINT must also remain string
	sbig := EncodeCompactCell(sql.RawBytes("9007199254740993"), "BIGINT")
	if s, ok := sbig.(string); !ok || s != "9007199254740993" {
		t.Fatalf("expected lossless string for BIGINT, got %T %v", sbig, sbig)
	}
	// INT UNSIGNED -> int64
	uintVal := EncodeCompactCell(sql.RawBytes("4294967295"), "INT UNSIGNED")
	if n, ok := uintVal.(int64); !ok || n != 4294967295 {
		t.Fatalf("expected int64 4294967295, got %T %v", uintVal, uintVal)
	}

	// UNSIGNED INT prefix form (e.g. "UNSIGNED INT", "UNSIGNED TINYINT") -> int64
	uPrefix := EncodeCompactCell(sql.RawBytes("4294967295"), "UNSIGNED INT")
	if n, ok := uPrefix.(int64); !ok || n != 4294967295 {
		t.Fatalf("expected int64 4294967295 for UNSIGNED INT, got %T %v", uPrefix, uPrefix)
	}

	cols := []ColumnMeta{
		{Name: "id", Type: "BIGINT UNSIGNED"},
		{Name: "cnt", Type: "INT"},
		{Name: "note", Type: "VARCHAR"},
	}
	rows := [][]any{{ubig, uintVal, nil}}
	typed := RehydrateTypedRows(cols, rows)
	if typed[0][0].Type != "integer" || typed[0][0].Value != "18446744073709551615" {
		t.Fatalf("unexpected rehydrated cell 0: %+v", typed[0][0])
	}
	if typed[0][2].Type != "null" || typed[0][2].Value != nil {
		t.Fatalf("unexpected rehydrated null cell: %+v", typed[0][2])
	}

	tsv := FormatTSV(cols, rows)
	if !strings.Contains(tsv, "id\tcnt\tnote\n18446744073709551615\t4294967295\tNULL\n") {
		t.Fatalf("unexpected TSV output: %q", tsv)
	}
}

func TestCheckGrantLineAndExplainUnionAll(t *testing.T) {
	// Dangerous privileges with comma immediately after name, dynamic privileges, and global ALL
	for _, bad := range []string{
		"GRANT FILE, EXECUTE ON *.* TO 'u'@'%'",
		"GRANT SELECT, SUPER ON *.* TO 'u'@'%'",
		"GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO 'u'@'%'",
		"GRANT CLONE_ADMIN, SELECT ON *.* TO 'u'@'%'",
		"GRANT ALL PRIVILEGES ON *.* TO 'u'@'%'",
		"GRANT ALL ON *.* TO 'u'@'%'",
		"GRANT SELECT ON app.* TO 'u'@'%' WITH GRANT OPTION",
	} {
		err := checkGrantLine(bad)
		var ae *apperr.AppError
		if !errors.As(err, &ae) || ae.Code != apperr.CodeAccountPrivilegesDenied {
			t.Fatalf("expected ACCOUNT_PRIVILEGES_DENIED for %q, got %v", bad, err)
		}
	}
	for _, okLine := range []string{
		"GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'u'@'%'",
		"GRANT ALL PRIVILEGES ON app.* TO 'u'@'%'",
	} {
		if err := checkGrantLine(okLine); err != nil {
			t.Fatalf("expected %q to pass, got %v", okLine, err)
		}
	}

	// UNION ALL across 10 branches of 1000 rows each => 10000 (not 1000^10)
	var unionRows []explainRow
	for i := 1; i <= 10; i++ {
		unionRows = append(unionRows, explainRow{id: string(rune('0' + i)), accessType: "ALL", rows: 1000, hasRows: true})
	}
	unionRows = append(unionRows, explainRow{id: "", accessType: "ALL", hasRows: false}) // UNION RESULT
	sum, err := summarizeExplainRows(unionRows, 50000)
	if err != nil || sum.EstimatedRows != 10000 {
		t.Fatalf("expected UNION ALL sum 10000 within 50000 budget, got sum=%+v err=%v", sum, err)
	}

	// Join within same id=1 multiplies: 1000 * 1000 = 1000000 > 500000 -> rejected
	joinRows := []explainRow{
		{id: "1", accessType: "ALL", rows: 1000, hasRows: true},
		{id: "1", accessType: "ALL", rows: 1000, hasRows: true},
	}
	if _, err := summarizeExplainRows(joinRows, 500000); err == nil {
		t.Fatalf("expected join product 1000000 to exceed 500000 budget")
	}
}

func TestPoolGetPoolByAddrValidation(t *testing.T) {
	home := t.TempDir()
	cat := catalog.New(home)
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	_ = sec.Set("server_cred_1", "pw")
	p := NewPool(cat, sec)
	defer p.Close()

	srv := &catalog.ServerSpec{
		ID: "srv_1", Env: "test", Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "server_cred_1",
		ReadEndpoints: []secret.Endpoint{{Host: "127.0.0.2", Port: 3307}},
	}
	mp, rel, err := p.AcquirePoolByAddr(t.Context(), srv, "app", RoleRead, "127.0.0.2:3307")
	if err != nil || mp.Addr != "127.0.0.2:3307" {
		t.Fatalf("expected replica pool 127.0.0.2:3307, got mp=%+v err=%v", mp, err)
	}
	rel()
	if _, _, err := p.AcquirePoolByAddr(t.Context(), srv, "app", RoleRead, "10.0.0.9:3306"); err == nil {
		t.Fatalf("expected error for unknown endpoint addr")
	}

	eng := NewDirectEngine(cat, sec)
	rec, _ := eng.ExecuteQuery(t.Context(), QueryOptions{
		ServerIDOrAlias: "srv_1", Database: "app", SQL: "SELECT 1", Format: "json",
	}, QueryHooks{})
	if rec.ErrorCode != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for unsupported format 'json', got %+v", rec)
	}
}

func BenchmarkFormatTSV(b *testing.B) {
	cols := []ColumnMeta{
		{Name: "id", Type: "INT"}, {Name: "name", Type: "VARCHAR"}, {Name: "note", Type: "TEXT"},
		{Name: "score", Type: "DOUBLE"}, {Name: "active", Type: "TINYINT"},
	}
	rows := make([][]any, 1000)
	for i := range rows {
		rows[i] = []any{int64(i), "alice", "line1\tline2\nline3", 99.5, true}
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = FormatTSV(cols, rows)
	}
}

func BenchmarkRehydrateTypedRows(b *testing.B) {
	cols := []ColumnMeta{
		{Name: "id", Type: "INT UNSIGNED"}, {Name: "big", Type: "BIGINT"}, {Name: "name", Type: "VARCHAR"},
		{Name: "amt", Type: "DECIMAL"}, {Name: "ts", Type: "TIMESTAMP"},
	}
	rows := make([][]any, 1000)
	for i := range rows {
		rows[i] = []any{float64(i), "9007199254740993", "alice", "12.34", "2026-12-05 00:00:00"}
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = RehydrateTypedRows(cols, rows)
	}
}

func TestValidateWriteServerPolicyAndExplainWrite(t *testing.T) {
	if err := ValidateWriteServerPolicy(nil, "app"); err == nil {
		t.Fatalf("expected error for nil server")
	}
	if err := ValidateWriteServerPolicy(&catalog.ServerSpec{Env: "development", RetiredAt: "2026-01-01T00:00:00Z"}, "app"); err == nil {
		t.Fatalf("expected error for retired server")
	} else {
		var ae *apperr.AppError
		if !errors.As(err, &ae) || ae.Code != apperr.CodeServerRetired {
			t.Fatalf("expected SERVER_RETIRED, got %v", err)
		}
	}
	if err := ValidateWriteServerPolicy(&catalog.ServerSpec{Env: "production"}, "app"); err == nil {
		t.Fatalf("expected error for production server")
	} else {
		var ae *apperr.AppError
		if !errors.As(err, &ae) || ae.Code != apperr.CodeProductionReadOnly {
			t.Fatalf("expected PRODUCTION_READ_ONLY, got %v", err)
		}
	}
	if err := ValidateWriteServerPolicy(&catalog.ServerSpec{Env: "development"}, ""); err == nil {
		t.Fatalf("expected error for empty database")
	}
	devSrv := &catalog.ServerSpec{Env: "development", MaxJoinSize: 1000}
	if err := ValidateWriteServerPolicy(devSrv, "app"); err != nil {
		t.Fatalf("expected valid dev server, got %v", err)
	}

	if _, _, err := ValidateAndExplainWrite(t.Context(), nil, devSrv, &ServerIdentity{ReadOnly: true}, "app", "INSERT INTO t(a) VALUES (1)", nil); err == nil {
		t.Fatalf("expected read_only node rejection")
	}
	if _, _, err := ValidateAndExplainWrite(t.Context(), nil, devSrv, &ServerIdentity{}, "app", "CREATE TABLE t(id INT)", nil); err == nil {
		t.Fatalf("expected DDL rejection when AllowWriteDDL=false")
	}
	if _, _, err := ValidateAndExplainWrite(t.Context(), nil, devSrv, &ServerIdentity{}, "app", "INSERT INTO t(a) VALUES (?); INSERT INTO t(a) VALUES (?)", []any{1, 2}); err == nil {
		t.Fatalf("expected multi-statement params rejection")
	}
	stmts, explains, err := ValidateAndExplainWrite(t.Context(), nil, devSrv, &ServerIdentity{}, "app", "INSERT INTO t(a) VALUES (1)", nil)
	if err != nil || len(stmts) != 1 || len(explains) != 0 {
		t.Fatalf("expected single INSERT to pass without EXPLAIN, got stmts=%d explains=%d err=%v", len(stmts), len(explains), err)
	}

	if err := checkGrantLine("GRANT SESSION_VARIABLES_ADMIN ON *.* TO 'u'@'%'"); err == nil {
		t.Fatalf("expected SESSION_VARIABLES_ADMIN to be denied")
	}
	if _, err := summarizeExplainRows([]explainRow{{id: "1", rows: 1, hasRows: true}}, 0); err == nil {
		t.Fatalf("expected zero explain budget to fail")
	}
	roles, err := extractGrantedRoles("GRANT `r_admin`@`%`, `r_read`@`localhost` TO `app_user`@`%`")
	if err != nil || len(roles) != 2 || roles[0] != "`r_admin`@`%`" || roles[1] != "`r_read`@`localhost`" {
		t.Fatalf("unexpected extracted roles: %#v, err=%v", roles, err)
	}
	if badRoles, err := extractGrantedRoles("GRANT `bad;DROP`@`%` TO `u`@`%`"); err == nil || len(badRoles) != 0 {
		t.Fatalf("expected unsafe role token rejected with error, got roles=%#v err=%v", badRoles, err)
	}
}

type stubSecretStore struct{}

func (stubSecretStore) Set(string, string) error   { return nil }
func (stubSecretStore) Get(string) (string, error) { return "pw", nil }
func (stubSecretStore) Delete(string) error        { return nil }

func TestGetPoolPreservesDistinctDBNames(t *testing.T) {
	pool := NewPool(nil, stubSecretStore{})
	defer pool.Close()

	srv := &catalog.ServerSpec{
		ID:        "srv-1",
		Host:      "127.0.0.1",
		Port:      3306,
		User:      "app",
		CredRef:   "server_cred_0123456789abcdef01234567",
		UpdatedAt: "2026-01-01T00:00:00Z",
	}

	cand := endpointCandidate{Host: srv.Host, Port: srv.Port, User: srv.User, CredRef: srv.CredRef}
	mp1, err := pool.getSinglePool(t.Context(), srv, "db1", RoleRead, cand)
	if err != nil {
		t.Fatalf("getSinglePool(db1) failed: %v", err)
	}
	mp2, err := pool.getSinglePool(t.Context(), srv, "db2", RoleRead, cand)
	if err != nil {
		t.Fatalf("getSinglePool(db2) failed: %v", err)
	}
	mpEmpty, err := pool.getSinglePool(t.Context(), srv, "", RoleRead, cand)
	if err != nil {
		t.Fatalf("getSinglePool(empty) failed: %v", err)
	}
	if mp1 == mp2 || mp1 == mpEmpty || mp2 == mpEmpty {
		t.Fatalf("expected distinct ManagedPool instances per dbName")
	}

	pool.mu.Lock()
	entryCount := len(pool.entries)
	pool.mu.Unlock()
	if entryCount != 3 {
		t.Fatalf("expected 3 active pool entries across distinct dbNames, got %d", entryCount)
	}

	// Updating config (MaxExecMs) for db1 should evict only db1's old pool, keeping db2 and "" intact.
	srvUpdated := *srv
	srvUpdated.MaxExecMs = 5000
	mp1New, err := pool.getSinglePool(t.Context(), &srvUpdated, "db1", RoleRead, cand)
	if err != nil {
		t.Fatalf("getSinglePool(db1 updated) failed: %v", err)
	}
	if mp1New == mp1 {
		t.Fatalf("expected new pool after MaxExecMs change")
	}
	pool.mu.Lock()
	_, hasOldDB1 := pool.entries[mp1.Key]
	_, hasDB2 := pool.entries[mp2.Key]
	_, hasEmpty := pool.entries[mpEmpty.Key]
	_, hasNewDB1 := pool.entries[mp1New.Key]
	pool.mu.Unlock()
	if hasOldDB1 || !hasDB2 || !hasEmpty || !hasNewDB1 {
		t.Fatalf("unexpected pool retention after db1 rotation: oldDB1=%v db2=%v empty=%v newDB1=%v", hasOldDB1, hasDB2, hasEmpty, hasNewDB1)
	}
}

type blockingKillConnector struct {
	started chan struct{}
	release chan struct{}
}

func (c *blockingKillConnector) Connect(context.Context) (driver.Conn, error) {
	return &blockingKillConn{started: c.started, release: c.release}, nil
}
func (c *blockingKillConnector) Driver() driver.Driver { return nil }

type blockingKillConn struct {
	started chan struct{}
	release chan struct{}
}

func (c *blockingKillConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *blockingKillConn) Close() error                        { return nil }
func (c *blockingKillConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *blockingKillConn) ExecContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	close(c.started)
	<-c.release
	return driver.RowsAffected(0), nil
}

func TestWatchKillQueryWaitsForInFlightCallback(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	db := sql.OpenDB(&blockingKillConnector{started: started, release: release})
	defer db.Close()

	ctx, cancel := context.WithCancel(context.Background())
	stopKill := WatchKillQuery(ctx, db, 42)
	cancel()
	<-started

	stopped := make(chan struct{})
	go func() {
		stopKill()
		close(stopped)
	}()

	select {
	case <-stopped:
		t.Fatal("stopKill returned before in-flight KillQuery finished")
	case <-time.After(30 * time.Millisecond):
	}

	close(release)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stopKill did not unblock after KillQuery finished")
	}
}

func TestGetPoolRejectsUnknownTLSModeAndUnconfirmedProdNonSSL(t *testing.T) {
	pool := NewPool(catalog.New(t.TempDir()), stubSecretStore{})
	defer pool.Close()

	badTLS := &catalog.ServerSpec{
		ID: "srv_bad_tls", Env: "development", Host: "127.0.0.1", Port: 3306,
		User: "u", CredRef: "c", TLSMode: "verify-ca", UpdatedAt: "2026-01-01T00:00:00Z",
	}
	if _, err := pool.getSinglePool(t.Context(), badTLS, "app", RoleRead, endpointCandidate{Host: badTLS.Host, Port: badTLS.Port, User: badTLS.User, CredRef: badTLS.CredRef}); err == nil {
		t.Fatal("expected unknown tlsMode to fail closed")
	}

	prodNonSSL := &catalog.ServerSpec{
		ID: "srv_prod_nonssl", Env: "production", Host: "127.0.0.1", Port: 3306,
		User: "u", CredRef: "c", TLSMode: "none", AllowProdNonSSL: false, UpdatedAt: "2026-01-01T00:00:00Z",
	}
	if _, err := pool.getSinglePool(t.Context(), prodNonSSL, "app", RoleRead, endpointCandidate{Host: prodNonSSL.Host, Port: prodNonSSL.Port, User: prodNonSSL.User, CredRef: prodNonSSL.CredRef}); err == nil {
		t.Fatal("expected prod tlsMode=none without AllowProdNonSSL to fail")
	}

	devNonSSL := &catalog.ServerSpec{
		ID: "srv_dev_nonssl", Env: "development", Host: "127.0.0.1", Port: 3306,
		User: "u", CredRef: "c", TLSMode: "none", UpdatedAt: "2026-01-01T00:00:00Z",
	}
	if _, err := pool.getSinglePool(t.Context(), devNonSSL, "app", RoleRead, endpointCandidate{Host: devNonSSL.Host, Port: devNonSSL.Port, User: devNonSSL.User, CredRef: devNonSSL.CredRef}); err != nil {
		t.Fatalf("expected dev tlsMode=none to succeed, got %v", err)
	}
}

func TestExecDirectValidationPaths(t *testing.T) {
	home := t.TempDir()
	cat := catalog.New(home)
	if err := cat.Upsert(catalog.ServerSpec{
		ID: "srv_prod", Alias: "prod-ro", Env: "production",
		Host: "127.0.0.1", Port: 3306, User: "ro", CredRef: "c1",
		TLSMode: "none", AllowProdNonSSL: true,
	}, ""); err != nil {
		t.Fatal(err)
	}
	eng := NewDirectEngine(cat, stubSecretStore{})
	defer eng.Close()

	recBadID := eng.ExecDirect(t.Context(), ExecOptions{
		OperationID: "bad id!", ServerIDOrAlias: "prod-ro", Database: "app", SQL: "DELETE FROM t WHERE id=1",
	})
	if recBadID.State != apperr.StateBlocked || recBadID.ErrorCode != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for bad opID, got %+v", recBadID)
	}

	recProd := eng.ExecDirect(t.Context(), ExecOptions{
		ServerIDOrAlias: "prod-ro", Database: "app", SQL: "DELETE FROM t WHERE id=1",
	})
	if recProd.State != apperr.StateBlocked || recProd.ErrorCode != apperr.CodeProductionReadOnly {
		t.Fatalf("expected PRODUCTION_READ_ONLY for prod write, got %+v", recProd)
	}
	if untracked, _ := recProd.Verification["untracked"].(bool); !untracked {
		t.Fatalf("expected ExecDirect receipt to be marked untracked=true, got %+v", recProd.Verification)
	}
}

func TestMaybeSQLModeSensitiveSyntaxErr(t *testing.T) {
	syntaxErr := apperr.New(apperr.CodeSQLSyntaxInvalid, "unclosed string", 2)
	otherErr := apperr.New(apperr.CodeInvalidArgument, "bad arg", 2)
	if !maybeSQLModeSensitivePreErr(`SELECT 'C:\' AS p`, syntaxErr) {
		t.Fatalf("expected backslash syntax error to be deferred for NO_BACKSLASH_ESCAPES check")
	}
	if !maybeSQLModeSensitivePreErr(`SELECT "col" FROM t`, syntaxErr) {
		t.Fatalf("expected double-quote syntax error to be deferred for ANSI_QUOTES check")
	}
	if maybeSQLModeSensitivePreErr(`SELECT 1`, syntaxErr) {
		t.Fatalf("expected plain SQL syntax error not to be deferred")
	}
	if maybeSQLModeSensitivePreErr(`SELECT 'C:\'`, otherErr) {
		t.Fatalf("expected non-syntax error not to be deferred")
	}
}

type writeStubDriver struct {
	onExec      func()
	execErr     error
	commitErr   error
	rollbackErr error
	affected    int64
}

func (d *writeStubDriver) Open(string) (driver.Conn, error) {
	return &writeStubConn{d: d}, nil
}

type writeStubConnector struct{ d *writeStubDriver }

func (c writeStubConnector) Connect(context.Context) (driver.Conn, error) {
	return &writeStubConn{d: c.d}, nil
}
func (c writeStubConnector) Driver() driver.Driver { return c.d }

type writeStubConn struct{ d *writeStubDriver }

func (c *writeStubConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *writeStubConn) Close() error                        { return nil }
func (c *writeStubConn) Begin() (driver.Tx, error)           { return &writeStubTx{d: c.d}, nil }
func (c *writeStubConn) ExecContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	if c.d.onExec != nil {
		c.d.onExec()
	}
	if c.d.execErr != nil {
		return nil, c.d.execErr
	}
	return driver.RowsAffected(c.d.affected), nil
}

type writeStubTx struct{ d *writeStubDriver }

func (tx *writeStubTx) Commit() error   { return tx.d.commitErr }
func (tx *writeStubTx) Rollback() error { return tx.d.rollbackErr }

func TestRunWriteStatementsOutcomes(t *testing.T) {
	dml := []guard.Statement{{SQL: "UPDATE t SET a=1 WHERE id=?", Kind: "update"}}
	ddl := []guard.Statement{{SQL: "CREATE TABLE t2 (id INT)", Kind: "create", IsDDL: true}}

	openConn := func(drv *writeStubDriver) *sql.Conn {
		db := sql.OpenDB(writeStubConnector{d: drv})
		t.Cleanup(func() { _ = db.Close() })
		conn, err := db.Conn(t.Context())
		if err != nil {
			t.Fatalf("open stub conn: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}

	// 1. DML commit success
	aff, hasDDL, rbErr, unkErr := RunWriteStatements(t.Context(), openConn(&writeStubDriver{affected: 3}), dml, []any{1})
	if aff != 3 || hasDDL || rbErr != nil || unkErr != nil {
		t.Fatalf("DML commit: got aff=%d hasDDL=%v rbErr=%v unkErr=%v", aff, hasDDL, rbErr, unkErr)
	}

	// 2. DML exec error + rollback success -> rbErr != nil, unkErr == nil
	_, _, rbErr, unkErr = RunWriteStatements(t.Context(), openConn(&writeStubDriver{execErr: errors.New("boom")}), dml, []any{1})
	if rbErr == nil || unkErr != nil {
		t.Fatalf("DML rollback success: expected rbErr!=nil unkErr==nil, got rbErr=%v unkErr=%v", rbErr, unkErr)
	}

	// 3. DML exec error + rollback failure -> unkErr != nil (OUTCOME_UNKNOWN)
	_, _, rbErr, unkErr = RunWriteStatements(t.Context(), openConn(&writeStubDriver{execErr: errors.New("boom"), rollbackErr: errors.New("rb fail")}), dml, []any{1})
	if rbErr != nil || unkErr == nil {
		t.Fatalf("DML rollback fail: expected rbErr==nil unkErr!=nil, got rbErr=%v unkErr=%v", rbErr, unkErr)
	}

	// 4. DML commit failure -> unkErr != nil (OUTCOME_UNKNOWN)
	_, _, rbErr, unkErr = RunWriteStatements(t.Context(), openConn(&writeStubDriver{affected: 1, commitErr: errors.New("commit lost")}), dml, []any{1})
	if rbErr != nil || unkErr == nil {
		t.Fatalf("DML commit fail: expected rbErr==nil unkErr!=nil, got rbErr=%v unkErr=%v", rbErr, unkErr)
	}

	// 5. DDL executes without BeginTx and error returns unkErr != nil
	_, hasDDL, rbErr, unkErr = RunWriteStatements(t.Context(), openConn(&writeStubDriver{execErr: errors.New("ddl err")}), ddl, nil)
	if !hasDDL || rbErr != nil || unkErr == nil {
		t.Fatalf("DDL fail: expected hasDDL=true rbErr==nil unkErr!=nil, got hasDDL=%v rbErr=%v unkErr=%v", hasDDL, rbErr, unkErr)
	}
}

func TestMaybeSQLModeSensitivePreErr(t *testing.T) {
	_, err := guard.Inspect(`DELETE FROM "users" WHERE "deleted_at" IS NOT NULL`, guard.InspectOptions{TargetDB: "app", ReadOnly: false})
	if err == nil || apperr.AsAppError(err).Code != apperr.CodeUnsafeWriteDenied {
		t.Fatalf("expected UNSAFE_WRITE_DENIED under AnsiQuotes=false, got %v", err)
	}
	if !maybeSQLModeSensitivePreErr(`DELETE FROM "users" WHERE "deleted_at" IS NOT NULL`, err) {
		t.Fatalf("expected maybeSQLModeSensitivePreErr=true for double-quoted UNSAFE_WRITE_DENIED")
	}

	_, errNoQuote := guard.Inspect(`DELETE FROM users WHERE 'a' = 'a'`, guard.InspectOptions{TargetDB: "app", ReadOnly: false})
	if errNoQuote == nil || apperr.AsAppError(errNoQuote).Code != apperr.CodeUnsafeWriteDenied {
		t.Fatalf("expected UNSAFE_WRITE_DENIED for tautology without double quotes, got %v", errNoQuote)
	}
	if maybeSQLModeSensitivePreErr(`DELETE FROM users WHERE 'a' = 'a'`, errNoQuote) {
		t.Fatalf("expected maybeSQLModeSensitivePreErr=false when no double quotes present")
	}
}

func TestRunWriteStatementsCancelledRollbackAndWatchKillIdempotent(t *testing.T) {
	openConn := func(drv *writeStubDriver) *sql.Conn {
		db := sql.OpenDB(writeStubConnector{d: drv})
		t.Cleanup(func() { _ = db.Close() })
		c, err := db.Conn(t.Context())
		if err != nil {
			t.Fatalf("open conn: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	dml, err := guard.Inspect("UPDATE t SET v = 1 WHERE id = ?", guard.InspectOptions{TargetDB: "app", ReadOnly: false})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Pre-cancelled context returns before BeginTx
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	_, _, rbErr, unkErr := RunWriteStatements(preCtx, openConn(&writeStubDriver{}), dml, []any{1})
	if !errors.Is(rbErr, context.Canceled) || unkErr != nil {
		t.Fatalf("pre-cancelled DML: expected context.Canceled rbErr and nil unkErr, got rbErr=%v unkErr=%v", rbErr, unkErr)
	}

	// 2. Live mid-exec cancellation + rollback succeeds -> rbErr==context.Canceled, unkErr==nil
	ctx2, cancel2 := context.WithCancel(context.Background())
	_, _, rbErr, unkErr = RunWriteStatements(ctx2, openConn(&writeStubDriver{onExec: cancel2, execErr: context.Canceled}), dml, []any{1})
	if !errors.Is(rbErr, context.Canceled) || unkErr != nil {
		t.Fatalf("mid-exec cancel + rollback ok: expected context.Canceled rbErr and nil unkErr, got rbErr=%v unkErr=%v", rbErr, unkErr)
	}

	// 3. Live mid-exec cancellation + rollback fails -> must NOT be masked as sql.ErrTxDone; unkErr!=nil
	ctx3, cancel3 := context.WithCancel(context.Background())
	_, _, rbErr, unkErr = RunWriteStatements(ctx3, openConn(&writeStubDriver{onExec: cancel3, execErr: context.Canceled, rollbackErr: errors.New("rb lost")}), dml, []any{1})
	if rbErr != nil || unkErr == nil {
		t.Fatalf("mid-exec cancel + failed rollback: expected rbErr==nil unkErr!=nil, got rbErr=%v unkErr=%v", rbErr, unkErr)
	}

	// 4. Mid-exec cancel where ExecContext still returns nil -> pre-commit ctx.Err() rollback branch
	ctx4, cancel4 := context.WithCancel(context.Background())
	_, _, rbErr, unkErr = RunWriteStatements(ctx4, openConn(&writeStubDriver{onExec: cancel4, affected: 1}), dml, []any{1})
	if !errors.Is(rbErr, context.Canceled) || unkErr != nil {
		t.Fatalf("pre-commit cancel + rollback ok: expected context.Canceled rbErr and nil unkErr, got rbErr=%v unkErr=%v", rbErr, unkErr)
	}
	ctx5, cancel5 := context.WithCancel(context.Background())
	_, _, rbErr, unkErr = RunWriteStatements(ctx5, openConn(&writeStubDriver{onExec: cancel5, affected: 1, rollbackErr: errors.New("pre-commit rb lost")}), dml, []any{1})
	if rbErr != nil || unkErr == nil {
		t.Fatalf("pre-commit cancel + failed rollback: expected rbErr==nil unkErr!=nil, got rbErr=%v unkErr=%v", rbErr, unkErr)
	}

	// WatchKillQuery stopKill must be safe/idempotent when called twice without cancellation
	dbKill := sql.OpenDB(&blockingKillConnector{started: make(chan struct{}), release: make(chan struct{})})
	defer dbKill.Close()
	stopKill := WatchKillQuery(context.Background(), dbKill, 99)
	stopKill()
	stopKill()
}

type readOnlyStubConnector struct {
	roVal int64
}

func (c *readOnlyStubConnector) Connect(context.Context) (driver.Conn, error) {
	return &readOnlyStubConn{roVal: c.roVal}, nil
}
func (c *readOnlyStubConnector) Driver() driver.Driver { return nil }

type readOnlyStubConn struct{ roVal int64 }

func (c *readOnlyStubConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *readOnlyStubConn) Close() error                        { return nil }
func (c *readOnlyStubConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *readOnlyStubConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(q, "@@read_only") {
		return &singleCellRows{col: "@@read_only", val: c.roVal}, nil
	}
	return &emptyStubRows{cols: []string{"Slave_IO_Running"}}, nil
}

type singleCellRows struct {
	col  string
	val  int64
	done bool
}

func (r *singleCellRows) Columns() []string { return []string{r.col} }
func (r *singleCellRows) Close() error      { return nil }
func (r *singleCellRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

type emptyStubRows struct{ cols []string }

func (r *emptyStubRows) Columns() []string              { return r.cols }
func (r *emptyStubRows) Close() error                   { return nil }
func (r *emptyStubRows) Next(dest []driver.Value) error { return io.EOF }

func TestRefreshConnReadOnlyAndCheckReplicaLag(t *testing.T) {
	db := sql.OpenDB(&readOnlyStubConnector{roVal: 0})
	defer db.Close()
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	staleIdent := &ServerIdentity{Engine: "mysql", ReadOnly: true}
	refreshed, err := RefreshConnReadOnly(t.Context(), conn, staleIdent)
	if err != nil {
		t.Fatalf("RefreshConnReadOnly failed: %v", err)
	}
	if refreshed.ReadOnly {
		t.Fatalf("expected refreshed.ReadOnly=false after @@read_only=0, got true")
	}
	if _, err := CheckReplicaLag(t.Context(), conn, refreshed.Engine, refreshed.ReadOnly, 5); err == nil || apperr.AsAppError(err).Code != apperr.CodeReplicaLagExceeded {
		t.Fatalf("expected CodeReplicaLagExceeded on promoted primary, got %v", err)
	}
}

type schemaStubConnector struct {
	queries *[]string
	handler func(query string) (driver.Rows, error)
}

func (c *schemaStubConnector) Connect(context.Context) (driver.Conn, error) {
	return &schemaStubConn{queries: c.queries, handler: c.handler}, nil
}
func (c *schemaStubConnector) Driver() driver.Driver { return nil }

type schemaStubConn struct {
	queries *[]string
	handler func(query string) (driver.Rows, error)
}

func (c *schemaStubConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *schemaStubConn) Close() error                        { return nil }
func (c *schemaStubConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *schemaStubConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if c.queries != nil {
		*c.queries = append(*c.queries, query)
	}
	return c.handler(query)
}

type matrixRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *matrixRows) Columns() []string { return r.cols }
func (r *matrixRows) Close() error      { return nil }
func (r *matrixRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func TestInspectSchemaModesAndTruncation(t *testing.T) {
	eng := NewDirectEngine(catalog.New(t.TempDir()), stubSecretStore{})
	defer eng.Close()
	if _, err := eng.InspectSchema(t.Context(), InspectOptions{ServerIDOrAlias: "dev", Detail: "invalid"}); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for invalid detail, got %v", err)
	}

	// 1. detail="tables" with 5001 rows sets truncated=true and caps matches at 5000
	dbTables := sql.OpenDB(&schemaStubConnector{handler: func(q string) (driver.Rows, error) {
		rows := make([][]driver.Value, maxInspectTables+1)
		for i := range rows {
			rows[i] = []driver.Value{"app", fmt.Sprintf("tbl_%04d", i), "订单表"}
		}
		return &matrixRows{cols: []string{"TABLE_SCHEMA", "TABLE_NAME", "TABLE_COMMENT"}, data: rows}, nil
	}})
	defer dbTables.Close()
	connTables, err := dbTables.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer connTables.Close()
	tblRes, err := inspectSchemaOnConn(t.Context(), connTables, "srv_1", InspectOptions{Database: "app"}, InspectDetailTables)
	if err != nil {
		t.Fatalf("inspectSchemaOnConn(tables) failed: %v", err)
	}
	tblMatches, _ := tblRes["matches"].([]TableSummary)
	if tblRes["detail"] != InspectDetailTables || tblRes["truncated"] != true || len(tblMatches) != maxInspectTables || tblMatches[0].Comment != "订单表" {
		t.Fatalf("unexpected tables result: truncated=%v len=%d first=%+v", tblRes["truncated"], len(tblMatches), tblMatches[0])
	}

	// 2. detail="columns" with 2001 rows sets truncated=true and preserves ColumnType/Default/Extra/Comment
	dbCols := sql.OpenDB(&schemaStubConnector{handler: func(q string) (driver.Rows, error) {
		rows := make([][]driver.Value, maxInspectColumns+1)
		for i := range rows {
			var def any = "0.00"
			if i == 0 {
				def = nil
			}
			rows[i] = []driver.Value{"app", "orders", fmt.Sprintf("col_%04d", i), "decimal", "decimal(18,4)", "NO", "MUL", def, "auto_increment", "金额"}
		}
		return &matrixRows{cols: []string{"TABLE_SCHEMA", "TABLE_NAME", "COLUMN_NAME", "DATA_TYPE", "COLUMN_TYPE", "IS_NULLABLE", "COLUMN_KEY", "COLUMN_DEFAULT", "EXTRA", "COLUMN_COMMENT"}, data: rows}, nil
	}})
	defer dbCols.Close()
	connCols, err := dbCols.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer connCols.Close()
	colRes, err := inspectSchemaOnConn(t.Context(), connCols, "srv_1", InspectOptions{Database: "app", Table: "orders"}, InspectDetailColumns)
	if err != nil {
		t.Fatalf("inspectSchemaOnConn(columns) failed: %v", err)
	}
	colMatches, _ := colRes["matches"].([]TableDesc)
	if colRes["truncated"] != true || len(colMatches) != 1 || len(colMatches[0].Columns) != maxInspectColumns {
		t.Fatalf("unexpected columns truncation: truncated=%v tables=%d", colRes["truncated"], len(colMatches))
	}
	if colMatches[0].Columns[0].Default != nil || colMatches[0].Columns[1].Default == nil || *colMatches[0].Columns[1].Default != "0.00" || colMatches[0].Columns[0].ColumnType != "decimal(18,4)" || colMatches[0].Columns[0].Comment != "金额" {
		t.Fatalf("unexpected column metadata: c0=%+v c1=%+v", colMatches[0].Columns[0], colMatches[0].Columns[1])
	}

	// 3. detail="full" attaches tableComment and ordered composite indexes; 0 columns skips extra queries
	var fullQueries []string
	dbFull := sql.OpenDB(&schemaStubConnector{queries: &fullQueries, handler: func(q string) (driver.Rows, error) {
		switch {
		case strings.Contains(q, "information_schema.COLUMNS"):
			return &matrixRows{
				cols: []string{"TABLE_SCHEMA", "TABLE_NAME", "COLUMN_NAME", "DATA_TYPE", "COLUMN_TYPE", "IS_NULLABLE", "COLUMN_KEY", "COLUMN_DEFAULT", "EXTRA", "COLUMN_COMMENT"},
				data: [][]driver.Value{
					{"app", "orders", "id", "bigint", "bigint(20) unsigned", "NO", "PRI", nil, "auto_increment", "主键"},
					{"app", "orders", "tenant_id", "bigint", "bigint(20)", "NO", "MUL", nil, "", "租户"},
					{"app", "orders", "status", "tinyint", "tinyint(4)", "NO", "", "1", "", "状态"},
				},
			}, nil
		case strings.Contains(q, "information_schema.TABLES"):
			return &matrixRows{
				cols: []string{"TABLE_SCHEMA", "TABLE_NAME", "TABLE_COMMENT", "TABLE_TYPE", "TABLE_ROWS", "DATA_LENGTH", "INDEX_LENGTH"},
				data: [][]driver.Value{{"app", "orders", "订单主表", "BASE TABLE", int64(1234), int64(65536), nil}},
			}, nil
		case strings.Contains(q, "information_schema.STATISTICS"):
			return &matrixRows{
				cols: []string{"TABLE_SCHEMA", "TABLE_NAME", "INDEX_NAME", "NON_UNIQUE", "SEQ_IN_INDEX", "COLUMN_NAME", "INDEX_TYPE", "CARDINALITY"},
				data: [][]driver.Value{
					{"app", "orders", "PRIMARY", int64(0), int64(1), "id", "BTREE", int64(1234)},
					{"app", "orders", "idx_tenant_status", int64(1), int64(1), "tenant_id", "BTREE", int64(50)},
					{"app", "orders", "idx_tenant_status", int64(1), int64(2), "status", "BTREE", nil},
				},
			}, nil
		case strings.Contains(q, "information_schema.KEY_COLUMN_USAGE"):
			return &matrixRows{
				cols: []string{"TABLE_SCHEMA", "TABLE_NAME", "CONSTRAINT_NAME", "COLUMN_NAME", "REFERENCED_TABLE_SCHEMA", "REFERENCED_TABLE_NAME", "REFERENCED_COLUMN_NAME"},
				data: [][]driver.Value{
					{"app", "orders", "fk_orders_tenant", "tenant_id", "app", "tenants", "id"},
					{"app", "orders", "fk_orders_comp", "tenant_id", "app", "sub_tenants", "tenant_id"},
					{"app", "orders", "fk_orders_comp", "status", "app", "sub_tenants", "status"},
				},
			}, nil
		default:
			return nil, fmt.Errorf("unexpected query: %s", q)
		}
	}})
	defer dbFull.Close()
	connFull, err := dbFull.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer connFull.Close()
	fullRes, err := inspectSchemaOnConn(t.Context(), connFull, "srv_1", InspectOptions{Database: "app", Table: "orders"}, InspectDetailFull)
	if err != nil {
		t.Fatalf("inspectSchemaOnConn(full) failed: %v", err)
	}
	fullMatches, _ := fullRes["matches"].([]TableDesc)
	if len(fullQueries) != 4 || len(fullMatches) != 1 || fullMatches[0].TableComment != "订单主表" || len(fullMatches[0].Indexes) != 2 || len(fullMatches[0].ForeignKeys) != 2 {
		t.Fatalf("unexpected full result: queries=%d matches=%+v", len(fullQueries), fullMatches)
	}
	fk0, fk1 := fullMatches[0].ForeignKeys[0], fullMatches[0].ForeignKeys[1]
	if fk0.ConstraintName != "fk_orders_tenant" || len(fk0.Columns) != 1 || fk0.ReferencedTable != "tenants" {
		t.Fatalf("unexpected fk0: %+v", fk0)
	}
	if fk1.ConstraintName != "fk_orders_comp" || len(fk1.Columns) != 2 || fk1.ReferencedColumns[1] != "status" {
		t.Fatalf("unexpected composite fk1: %+v", fk1)
	}
	idx1 := fullMatches[0].Indexes[1]
	if idx1.Name != "idx_tenant_status" || idx1.Unique || len(idx1.Columns) != 2 || idx1.Columns[0] != "tenant_id" || idx1.Columns[1] != "status" {
		t.Fatalf("unexpected composite index: %+v", idx1)
	}
	if fullMatches[0].TableType != "BASE TABLE" || fullMatches[0].EstimatedRows == nil || *fullMatches[0].EstimatedRows != 1234 || fullMatches[0].DataBytes == nil || *fullMatches[0].DataBytes != 65536 || fullMatches[0].IndexBytes != nil {
		t.Fatalf("unexpected table stats: %+v", fullMatches[0])
	}
	if len(idx1.ColumnCardinalities) != 2 || idx1.ColumnCardinalities[0] == nil || *idx1.ColumnCardinalities[0] != 50 || idx1.ColumnCardinalities[1] != nil {
		t.Fatalf("unexpected column cardinalities: %+v", idx1.ColumnCardinalities)
	}

	// 0 columns skips TABLES/STATISTICS queries
	var emptyQueries []string
	dbEmpty := sql.OpenDB(&schemaStubConnector{queries: &emptyQueries, handler: func(q string) (driver.Rows, error) {
		return &matrixRows{cols: []string{"TABLE_SCHEMA", "TABLE_NAME", "COLUMN_NAME", "DATA_TYPE", "COLUMN_TYPE", "IS_NULLABLE", "COLUMN_KEY", "COLUMN_DEFAULT", "EXTRA", "COLUMN_COMMENT"}}, nil
	}})
	defer dbEmpty.Close()
	connEmpty, err := dbEmpty.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer connEmpty.Close()
	if _, err := inspectSchemaOnConn(t.Context(), connEmpty, "srv_1", InspectOptions{Database: "app", Table: "missing"}, InspectDetailFull); err != nil {
		t.Fatalf("empty full inspect failed: %v", err)
	}
	if len(emptyQueries) != 1 {
		t.Fatalf("expected 1 query when 0 columns match, got %d", len(emptyQueries))
	}
}

func TestQuerySingleStatementOnlyAndMaxRowsLimit(t *testing.T) {
	home := t.TempDir()
	cat := catalog.New(home)
	if err := cat.Upsert(catalog.ServerSpec{
		ID: "srv_ro", Alias: "dev-ro", Env: "dev", Host: "127.0.0.1", Port: 3306, User: "ro", CredRef: "c1", TLSMode: "none",
	}, ""); err != nil {
		t.Fatal(err)
	}
	eng := NewDirectEngine(cat, stubSecretStore{})
	defer eng.Close()

	rec, _ := eng.ExecuteQuery(t.Context(), QueryOptions{
		ServerIDOrAlias: "dev-ro", Database: "app", SQL: "SELECT 1; SELECT 2", SingleStatementOnly: true,
	}, QueryHooks{})
	if rec.State != apperr.StateBlocked || rec.ErrorCode != apperr.CodeInvalidArgument {
		t.Fatalf("expected SingleStatementOnly to block multi-statement query with INVALID_ARGUMENT, got %+v", rec)
	}

	if shouldTruncateQuery(QueryOptions{MaxRowsLimit: 10}, 9, 0, 0) {
		t.Fatal("expected totalRows=9 < MaxRowsLimit=10 not to truncate")
	}
	if !shouldTruncateQuery(QueryOptions{MaxRowsLimit: 10}, 10, 0, 0) {
		t.Fatal("expected totalRows=10 >= MaxRowsLimit=10 to truncate")
	}
	if shouldTruncateQuery(QueryOptions{}, 10, MaxTotalResultBytes, MaxPagesPerOp-1) {
		t.Fatal("expected default limits not to truncate before byte/page cap")
	}
	if !shouldTruncateQuery(QueryOptions{}, 10, MaxTotalResultBytes+1, 0) {
		t.Fatal("expected byte cap exceeded to truncate")
	}
	if !shouldTruncateQuery(QueryOptions{MaxRowsLimit: 500, MaxBytesLimit: 1024}, 10, 1025, 0) {
		t.Fatal("expected MaxBytesLimit exceeded to truncate even below MaxRowsLimit")
	}
	if shouldTruncateQuery(QueryOptions{MaxRowsLimit: 500, MaxBytesLimit: 1024}, 10, 1024, 0) {
		t.Fatal("expected totalBytes == MaxBytesLimit not to truncate")
	}
}
