package engine

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/dbcore"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	"github.com/lliangcol/agent-db-tool/internal/store"
)

func newTestExecutor(t *testing.T) *Executor {
	t.Helper()
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ex := NewExecutor(home, st, sec)
	t.Cleanup(ex.Close)
	return ex
}

func TestCommitExecBlocksRetiredServer(t *testing.T) {
	ex := newTestExecutor(t)
	if err := ex.Secrets.Set("cred_ret", "pw"); err != nil {
		t.Fatalf("set cred: %v", err)
	}
	if err := ex.Catalog.Upsert(catalog.ServerSpec{
		ID: "srv_ret", Alias: "retired-dev", Env: "development",
		Host: "127.0.0.1", Port: 3306, User: "rw", CredRef: "cred_ret",
		RetiredAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, ""); err != nil {
		t.Fatalf("upsert server: %v", err)
	}
	rec := ex.CommitExec(t.Context(), ExecOptions{
		OperationID:     "op-ret-1",
		ServerIDOrAlias: "retired-dev",
		Database:        "app",
	})
	if rec.State != apperr.StateBlocked || rec.ErrorCode != apperr.CodeServerRetired {
		t.Fatalf("expected SERVER_RETIRED, got %+v", rec)
	}
}

func TestQueryForMCPDefaultsToCompactAndStatusRehydrates(t *testing.T) {
	ex := newTestExecutor(t)

	// QueryForMCP with empty/tsv format forces compact before validation; missing server proves options were processed cleanly.
	rec := ex.QueryForMCP(t.Context(), QueryOptions{
		ServerIDOrAlias: "missing-srv",
		Database:        "app",
		SQL:             "SELECT 1",
		Format:          "tsv",
	})
	if rec.State != apperr.StateBlocked || rec.ErrorCode != apperr.CodeServerNotFound {
		t.Fatalf("expected SERVER_NOT_FOUND, got %+v", rec)
	}

	// Status dynamically reconstructs Receipt from flat Operation fields (including operator resolve override).
	if err := ex.Store.SaveOperation(store.Operation{
		OpID: "op-stat-1", ServerID: "srv_1", ServerAlias: "dev", Env: "development", DBName: "app",
		Action: "exec", SQLText: "UPDATE t SET a=1 WHERE id=1", SQLSha256: "sha",
		State: apperr.StateInFlight, ExecutionOutcome: "unknown", TransactionOutcome: "unknown",
		OwnerPID: 0,
	}); err != nil {
		t.Fatalf("save op: %v", err)
	}
	if _, err := ex.Store.ResolveUnknownOperation("op-stat-1"); err != nil {
		t.Fatalf("resolve op: %v", err)
	}
	stRec := ex.Status("op-stat-1")
	if stRec.State != apperr.StateBlocked || stRec.ErrorCode != "UNKNOWN_CLOSED_BY_OPERATOR" || stRec.ServerID != "srv_1" {
		t.Fatalf("unexpected Status receipt: %+v", stRec)
	}
}

func TestCancelReturnsErrorWhenTargetMissing(t *testing.T) {
	ex := newTestExecutor(t)
	if err := ex.Store.InsertOperation(store.Operation{
		OpID: "op-cancel-1", ServerID: "srv_missing", Env: "test", DBName: "app",
		Action: "query", SQLText: "SELECT 1", SQLSha256: "sha",
		State: apperr.StateInFlight, ExecutionOutcome: "unknown", TransactionOutcome: "not_started",
		OwnerPID: os.Getpid(), ConnID: 42, EndpointAddr: "127.0.0.1:3306",
	}); err != nil {
		t.Fatalf("insert op: %v", err)
	}
	rec := ex.Cancel(t.Context(), "op-cancel-1")
	if rec.ErrorCode != apperr.CodeServerNotFound || rec.State != apperr.StateBlocked {
		t.Fatalf("expected Cancel to surface SERVER_NOT_FOUND instead of faking validated, got %+v", rec)
	}
}

func TestExecutorControlPlaneFacades(t *testing.T) {
	ex := newTestExecutor(t)

	saved, err := ex.SaveServerWithPassword(ServerSaveInput{
		Alias: "dev-facade", Env: "dev", Host: "127.0.0.1", Port: 3306, User: "rw", Password: "secret-pw",
	})
	if err != nil {
		t.Fatalf("SaveServerWithPassword create failed: %v", err)
	}
	if pw, err := ex.Secrets.Get(saved.CredRef); err != nil || pw != "secret-pw" {
		t.Fatalf("expected password persisted in secret store, got pw=%q err=%v", pw, err)
	}

	allowDDL := true
	maxJoin := int64(250000)
	updated, err := ex.UpdateServer(ServerUpdateInput{
		ServerID: saved.ID, AllowWriteDDL: &allowDDL, MaxJoinSize: &maxJoin, Retire: true,
	})
	if err != nil || !updated.AllowWriteDDL || updated.MaxJoinSize != 250000 || updated.RetiredAt == "" {
		t.Fatalf("UpdateServer failed: updated=%+v err=%v", updated, err)
	}

	rep := ex.Doctor()
	if !rep.AuditValid || rep.ServerCount != 1 || rep.SQLiteBytes <= 0 {
		t.Fatalf("unexpected Doctor report: %+v", rep)
	}

	if _, err := ex.Compact(-1, false); err == nil {
		t.Fatalf("expected negative days error from Compact")
	}
	prevRes, err := ex.Compact(7, true)
	if err != nil || !prevRes.Preview || prevRes.PreviewPages != 0 {
		t.Fatalf("Compact preview failed: res=%+v err=%v", prevRes, err)
	}
	execRes, err := ex.Compact(7, false)
	if err != nil || execRes.Preview || execRes.CompactedPages != 0 {
		t.Fatalf("Compact exec failed: res=%+v err=%v", execRes, err)
	}
}

func TestVerifyFrozenPlanHashRejectsTamper(t *testing.T) {
	ex := newTestExecutor(t)
	origSQL := "UPDATE items SET name='a' WHERE id=1"
	origSha := guard.SQLSha256(origSQL)
	if err := ex.Store.InsertOperation(store.Operation{
		OpID: "op-tamper-1", ServerID: "srv_1", ServerAlias: "dev", Env: "development", DBName: "app",
		Action: "exec", SQLText: origSQL, SQLSha256: origSha, State: apperr.StatePlanned,
		ExecutionOutcome: "not_started", TransactionOutcome: "not_started", OwnerPID: os.Getpid(),
	}); err != nil {
		t.Fatalf("insert op: %v", err)
	}
	if _, err := ex.Store.AppendAudit(store.AuditEntry{
		Action: "exec-preview", OpID: "op-tamper-1", ServerID: "srv_1", DBName: "app", State: apperr.StatePlanned, SQLSha256: origSha,
	}); err != nil {
		t.Fatalf("append audit: %v", err)
	}

	op, err := ex.Store.GetOperation("op-tamper-1")
	if err != nil {
		t.Fatalf("get op: %v", err)
	}
	if err := ex.verifyFrozenPlanHash(op); err != nil {
		t.Fatalf("expected valid frozen plan hash, got %v", err)
	}

	// Tamper SQLText while keeping SQLSha256 unchanged
	op.SQLText = "DELETE FROM items WHERE id=1"
	err = ex.verifyFrozenPlanHash(op)
	if ae := apperr.AsAppError(err); ae.Code != apperr.CodeAuditChainBroken {
		t.Fatalf("expected AUDIT_CHAIN_BROKEN on SQLText tamper, got %+v", ae)
	}

	// Tamper both SQLText and SQLSha256 to match each other, mismatching exec-preview audit_log
	op.SQLSha256 = guard.SQLSha256(op.SQLText)
	err = ex.verifyFrozenPlanHash(op)
	if ae := apperr.AsAppError(err); ae.Code != apperr.CodeAuditChainBroken {
		t.Fatalf("expected AUDIT_CHAIN_BROKEN on audit hash mismatch, got %+v", ae)
	}
}

func TestCommitExecBlocksExternalAuditTamperWithIncrementalVerify(t *testing.T) {
	ex := newTestExecutor(t)
	if _, err := ex.Store.AppendAudit(store.AuditEntry{
		Action: "exec-preview", OpID: "op-inc-1", ServerID: "srv_1", DBName: "app", State: apperr.StatePlanned,
	}); err != nil {
		t.Fatalf("append audit: %v", err)
	}
	// Warm the incremental watermark
	if res, err := ex.Store.VerifyAuditChainIncremental(); err != nil || !res.Valid {
		t.Fatalf("expected valid incremental verify, got res=%+v err=%v", res, err)
	}
	// Externally tamper audit_log using a separate SQLite connection bypassing Store
	rawDB, err := sql.Open("sqlite", ex.Store.DBPath())
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`DROP TRIGGER IF EXISTS trg_audit_no_update; UPDATE audit_log SET action = 'tampered' WHERE seq = 1;`); err != nil {
		t.Fatalf("tamper audit_log: %v", err)
	}
	rec := ex.CommitExec(t.Context(), ExecOptions{OperationID: "op-inc-1", ServerIDOrAlias: "srv_1", Database: "app"})
	if rec.State != apperr.StateBlocked || rec.ErrorCode != apperr.CodeAuditChainBroken {
		t.Fatalf("expected BLOCKED AUDIT_CHAIN_BROKEN after external tamper, got %+v", rec)
	}
}

func TestExecutorDeleteOperationsAtomicAudit(t *testing.T) {
	ex := newTestExecutor(t)
	if err := ex.Store.InsertOperation(store.Operation{
		OpID: "op-del-1", ServerID: "srv_1", ServerAlias: "dev", Env: "development", DBName: "app",
		Action: "query", SQLText: "SELECT 1", SQLSha256: "sha", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
	}); err != nil {
		t.Fatalf("insert op: %v", err)
	}
	deleted, err := ex.DeleteOperations([]string{"op-del-1"})
	if err != nil || deleted != 1 {
		t.Fatalf("expected deleted=1, got deleted=%d err=%v", deleted, err)
	}
	res, err := ex.Store.VerifyAuditChainFull()
	if err != nil || !res.Valid || res.ChainLength != 1 {
		t.Fatalf("expected valid 1-entry audit chain after DeleteOperations, got res=%+v err=%v", res, err)
	}
}

func TestAdvanceWatermarkDoesNotLaunderExternalAuditTamper(t *testing.T) {
	ex := newTestExecutor(t)
	if _, err := ex.Store.AppendAudit(store.AuditEntry{
		Action: "exec-preview", OpID: "op-launder-1", ServerID: "srv_1", DBName: "app", State: apperr.StatePlanned,
	}); err != nil {
		t.Fatalf("append audit 1: %v", err)
	}
	if res, err := ex.Store.VerifyAuditChainIncremental(); err != nil || !res.Valid {
		t.Fatalf("expected valid incremental verify, got res=%+v err=%v", res, err)
	}
	// External tamper on seq=1
	rawDB, err := sql.Open("sqlite", ex.Store.DBPath())
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`DROP TRIGGER IF EXISTS trg_audit_no_update; UPDATE audit_log SET action = 'tampered' WHERE seq = 1;`); err != nil {
		t.Fatalf("tamper audit_log: %v", err)
	}
	// Subsequent AppendAudit must NOT launder the tampered watermark
	if _, err := ex.Store.AppendAudit(store.AuditEntry{
		Action: "query", OpID: "op-launder-2", ServerID: "srv_1", DBName: "app", State: apperr.StateQuerySucceeded,
	}); err != nil {
		t.Fatalf("append audit 2: %v", err)
	}
	res, err := ex.Store.VerifyAuditChainIncremental()
	if err != nil {
		t.Fatalf("verify incremental err: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected incremental verify to detect external tamper after subsequent append, got %+v", res)
	}
}

func TestVerifyFrozenPlanHashFailClosedAndParamsBinding(t *testing.T) {
	ex := newTestExecutor(t)
	sqlText := "DELETE FROM items WHERE id = ?"
	sqlSha := guard.SQLSha256(sqlText)
	params := []any{int64(42)}
	paramsSha := guard.ParamsSha256(params)

	// 1. Missing exec-preview audit must fail closed
	if err := ex.Store.InsertOperation(store.Operation{
		OpID: "op-no-audit", ServerID: "srv_1", ServerAlias: "dev", Env: "development", DBName: "app",
		Action: "exec", SQLText: sqlText, SQLSha256: sqlSha, Params: params, State: apperr.StatePlanned,
		ExecutionOutcome: "not_started", TransactionOutcome: "not_started", OwnerPID: os.Getpid(),
	}); err != nil {
		t.Fatalf("insert op-no-audit: %v", err)
	}
	opNoAudit, err := ex.Store.GetOperation("op-no-audit")
	if err != nil {
		t.Fatalf("get op-no-audit: %v", err)
	}
	if ae := apperr.AsAppError(ex.verifyFrozenPlanHash(opNoAudit)); ae.Code != apperr.CodeAuditChainBroken {
		t.Fatalf("expected AUDIT_CHAIN_BROKEN when exec-preview audit missing, got %+v", ae)
	}

	// 2. With exec-preview audit binding paramsSha256: valid params pass, tampered params fail
	if err := ex.Store.InsertOperation(store.Operation{
		OpID: "op-with-params", ServerID: "srv_1", ServerAlias: "dev", Env: "development", DBName: "app",
		Action: "exec", SQLText: sqlText, SQLSha256: sqlSha, Params: params, State: apperr.StatePlanned,
		ExecutionOutcome: "not_started", TransactionOutcome: "not_started", OwnerPID: os.Getpid(),
	}); err != nil {
		t.Fatalf("insert op-with-params: %v", err)
	}
	if _, err := ex.Store.AppendAudit(store.AuditEntry{
		Action: "exec-preview", OpID: "op-with-params", ServerID: "srv_1", DBName: "app", State: apperr.StatePlanned,
		SQLSha256: sqlSha, DetailJSON: `{"paramsSha256":"` + paramsSha + `"}`,
	}); err != nil {
		t.Fatalf("append audit: %v", err)
	}
	opWithParams, err := ex.Store.GetOperation("op-with-params")
	if err != nil {
		t.Fatalf("get op-with-params: %v", err)
	}
	if err := ex.verifyFrozenPlanHash(opWithParams); err != nil {
		t.Fatalf("expected valid frozen plan with matching params, got %v", err)
	}
	opWithParams.Params = []any{int64(1)}
	if ae := apperr.AsAppError(ex.verifyFrozenPlanHash(opWithParams)); ae.Code != apperr.CodeAuditChainBroken {
		t.Fatalf("expected AUDIT_CHAIN_BROKEN on tampered params, got %+v", ae)
	}
}

func TestSaveServerWithPasswordRestoresKeyringOnFailure(t *testing.T) {
	ex := newTestExecutor(t)
	saved, err := ex.SaveServerWithPassword(ServerSaveInput{
		Alias: "keep-pw", Env: "dev", Host: "127.0.0.1", Port: 3306, User: "rw", Password: "old-password",
	})
	if err != nil {
		t.Fatalf("initial save failed: %v", err)
	}
	// Attempt update with new password + invalid alias ("server_bad") which fails in Catalog.Upsert
	_, err = ex.SaveServerWithPassword(ServerSaveInput{
		ServerID: saved.ID, Alias: "server_bad", Env: "dev", Host: "127.0.0.1", Port: 3306, User: "rw", Password: "new-password",
	})
	if err == nil {
		t.Fatalf("expected SaveServerWithPassword with invalid alias to fail")
	}
	gotPw, err := ex.Secrets.Get(saved.CredRef)
	if err != nil || gotPw != "old-password" {
		t.Fatalf("expected old-password restored in keyring, got %q (err=%v)", gotPw, err)
	}
}

func TestExecutorPageCompactZeroCopyAndValidation(t *testing.T) {
	ex := newTestExecutor(t)
	op := store.Operation{
		OpID: "op-page-compact", ServerID: "srv_1", ServerAlias: "dev", Env: "development", DBName: "app",
		Action: "query", SQLText: "SELECT id FROM t", SQLSha256: "sha", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		StmtColumns: [][]store.ColumnMeta{{{Name: "id", Type: "BIGINT"}}},
	}
	if err := ex.Store.FinalizeQuery(op, []store.ResultPage{
		{OpID: "op-page-compact", StmtIndex: 0, PageIndex: 0, RowsJSON: `[["9007199254740993"]]`},
		{OpID: "op-page-compact", StmtIndex: 0, PageIndex: 1, RowsJSON: `{broken-json`},
	}, store.AuditEntry{}); err != nil {
		t.Fatalf("FinalizeQuery: %v", err)
	}
	rec := ex.Page("op-page-compact", 0, 0, 1, CompactFormat)
	if rec.State != apperr.StateQuerySucceeded {
		t.Fatalf("expected QUERY_SUCCEEDED, got %+v", rec)
	}
	encoded := apperr.MarshalJSON(rec)
	if !strings.Contains(encoded, `[["9007199254740993"]]`) {
		t.Fatalf("expected compact rows JSON preserved verbatim, got %s", encoded)
	}
	badRec := ex.Page("op-page-compact", 0, 1, 1, CompactFormat)
	if badRec.State != apperr.StateBlocked || badRec.ErrorCode != apperr.CodeInternalError {
		t.Fatalf("expected INTERNAL_ERROR on invalid stored JSON, got %+v", badRec)
	}

	// count > 50, count < 0, and invalid format must fail with INVALID_ARGUMENT
	for _, tc := range []struct {
		name   string
		count  int
		format string
	}{
		{"count-too-large", 51, CompactFormat},
		{"count-negative", -1, CompactFormat},
		{"unsupported-format", 1, "tsv"},
	} {
		r := ex.Page("op-page-compact", 0, 0, tc.count, tc.format)
		if r.State != apperr.StateBlocked || r.ErrorCode != apperr.CodeInvalidArgument {
			t.Fatalf("%s: expected INVALID_ARGUMENT, got %+v", tc.name, r)
		}
	}
}

func TestExecutorPageBatchDefaultAndExpiredAndDoctorErrors(t *testing.T) {
	ex := newTestExecutor(t)
	op := store.Operation{
		OpID: "op-page-batch", ServerID: "srv_1", ServerAlias: "dev", Env: "development", DBName: "app",
		Action: "query", SQLText: "SELECT id FROM t", SQLSha256: "sha", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		StmtColumns: [][]store.ColumnMeta{{{Name: "id", Type: "BIGINT"}}},
	}
	if err := ex.Store.FinalizeQuery(op, []store.ResultPage{
		{OpID: "op-page-batch", StmtIndex: 0, PageIndex: 0, RowsJSON: `[["9007199254740993"]]`},
		{OpID: "op-page-batch", StmtIndex: 0, PageIndex: 1, RowsJSON: `[["9007199254740994"]]`},
		{OpID: "op-page-batch", StmtIndex: 0, PageIndex: 2, RowsJSON: `[["9007199254740995"]]`},
	}, store.AuditEntry{}); err != nil {
		t.Fatalf("FinalizeQuery: %v", err)
	}
	batchRec := ex.Page("op-page-batch", 0, 0, 2, DefaultFormat)
	if batchRec.State != apperr.StateQuerySucceeded {
		t.Fatalf("expected QUERY_SUCCEEDED, got %+v", batchRec)
	}
	dataMap, _ := batchRec.Data.(map[string]any)
	if rc, _ := dataMap["returnedCount"].(int); rc != 2 {
		t.Fatalf("expected returnedCount=2, got %+v", dataMap)
	}
	if np, _ := dataMap["nextPage"].(int); np != 2 {
		t.Fatalf("expected nextPage=2, got %+v", dataMap)
	}
	encoded := apperr.MarshalJSON(batchRec)
	if !strings.Contains(encoded, `"type":"BIGINT"`) || !strings.Contains(encoded, `"9007199254740993"`) {
		t.Fatalf("expected rehydrated DefaultFormat rows in batch response, got %s", encoded)
	}

	// Expired pages
	opExp := op
	opExp.OpID = "op-page-expired"
	opExp.PagesExpired = true
	if err := ex.Store.SaveOperation(opExp); err != nil {
		t.Fatalf("SaveOperation: %v", err)
	}
	expRec := ex.Page("op-page-expired", 0, 0, 1, CompactFormat)
	if expRec.State != apperr.StateBlocked || expRec.ErrorCode != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for expired pages, got %+v", expRec)
	}

	// Doctor surfaces AuditError when store is closed
	_ = ex.Store.Close()
	doc := ex.Doctor()
	if doc.AuditValid || doc.AuditError == "" {
		t.Fatalf("expected Doctor to surface AuditError on closed store, got %+v", doc)
	}
}

func TestPrivilegedMutationRollsBackCatalogWhenAuditFails(t *testing.T) {
	ex := newTestExecutor(t)
	// First save a non-DDL server while store is open.
	baseSrv, err := ex.SaveServerWithPassword(ServerSaveInput{
		Alias: "dev-base", Env: "dev", Host: "127.0.0.1", Port: 3306, User: "rw", Password: "pw1", AllowWriteDDL: false,
	})
	if err != nil {
		t.Fatalf("save baseSrv: %v", err)
	}
	// Close store so AppendAudit fails.
	_ = ex.Store.Close()

	// 1. Creating a new AllowWriteDDL server must roll back both servers.json and keyring.
	if _, err := ex.SaveServerWithPassword(ServerSaveInput{
		Alias: "dev-new-ddl", Env: "dev", Host: "127.0.0.1", Port: 3307, User: "rw", Password: "pw2", AllowWriteDDL: true,
	}); err == nil {
		t.Fatalf("expected SaveServerWithPassword(create, AllowWriteDDL) to fail when audit fails")
	}
	if _, err := ex.Catalog.Get("dev-new-ddl"); err == nil {
		t.Fatalf("expected dev-new-ddl rolled back from servers.json")
	}

	// 2. Editing existing server to enable AllowWriteDDL must roll back AllowWriteDDL=false and restore pw1.
	if _, err := ex.SaveServerWithPassword(ServerSaveInput{
		ServerID: baseSrv.ID, Alias: "dev-base", Env: "dev", Host: "127.0.0.1", Port: 3306, User: "rw", Password: "pw-changed", AllowWriteDDL: true,
	}); err == nil {
		t.Fatalf("expected SaveServerWithPassword(edit, AllowWriteDDL) to fail when audit fails")
	}
	gotSrv, err := ex.Catalog.Get(baseSrv.ID)
	if err != nil || gotSrv.AllowWriteDDL {
		t.Fatalf("expected AllowWriteDDL=false restored in servers.json, got %+v (err=%v)", gotSrv, err)
	}
	if gotPw, err := ex.Secrets.Get(baseSrv.CredRef); err != nil || gotPw != "pw1" {
		t.Fatalf("expected pw1 restored in keyring, got %q (err=%v)", gotPw, err)
	}

	// 3. ImportServerFromEnv(update=true) enabling AllowWriteDDL must roll back both servers.json and keyring on audit failure.
	envUpdate := "AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=dev-base\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=rw\nDB_PASSWORD=pw-env-new\nDB_SSL=0\nAGENT_DB_ALLOW_WRITE_DDL=1\n"
	if _, err := ex.ImportServerFromEnv([]byte(envUpdate), t.TempDir(), "", true); err == nil {
		t.Fatalf("expected ImportServerFromEnv(update, AllowWriteDDL) to fail when audit fails")
	}
	gotSrv2, err := ex.Catalog.Get(baseSrv.ID)
	if err != nil || gotSrv2.AllowWriteDDL {
		t.Fatalf("expected AllowWriteDDL=false restored after ImportServerFromEnv rollback, got %+v (err=%v)", gotSrv2, err)
	}
	if gotPw2, err := ex.Secrets.Get(baseSrv.CredRef); err != nil || gotPw2 != "pw1" {
		t.Fatalf("expected pw1 restored in keyring after ImportServerFromEnv rollback, got %q (err=%v)", gotPw2, err)
	}

	// 4.verify-identity -> none rollback must restore deleted CA PEM file on disk.
	ex2 := newTestExecutor(t)
	caPEM := "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"
	tlsSrv, err := ex2.SaveServerWithPassword(ServerSaveInput{
		Alias: "prod-tls", Env: "prod", Host: "127.0.0.1", Port: 3306, User: "ro", Password: "pw1",
		TLSMode: "verify-identity", TLSServerName: "db.internal", TLSCaPEM: caPEM,
	})
	if err != nil {
		t.Fatalf("save tlsSrv: %v", err)
	}
	_ = ex2.Store.Close()
	if _, err := ex2.SaveServerWithPassword(ServerSaveInput{
		ServerID: tlsSrv.ID, Alias: "prod-tls", Env: "prod", Host: "127.0.0.1", Port: 3306, User: "ro",
		TLSMode: "none", AllowProdNonSSL: true,
	}); err == nil {
		t.Fatalf("expected SaveServerWithPassword(verify-identity -> none, AllowProdNonSSL) to fail when audit fails")
	}
	restoredTLS, err := ex2.Catalog.Get(tlsSrv.ID)
	if err != nil || restoredTLS.TLSMode != "verify-identity" || restoredTLS.TLSCaFile == "" {
		t.Fatalf("expected verify-identity restored, got %+v (err=%v)", restoredTLS, err)
	}
	if restoredCA, err := ex2.Catalog.ReadCAPEM(restoredTLS); err != nil || restoredCA != strings.TrimSpace(caPEM) {
		t.Fatalf("expected CA PEM restored on disk, got %q (err=%v)", restoredCA, err)
	}

	// 5. DeleteServer must roll back servers.json, CA PEM, and keyring when AppendAudit fails.
	if _, err := ex2.DeleteServer(tlsSrv.ID); err == nil {
		t.Fatalf("expected DeleteServer to fail when audit fails")
	}
	restoredAfterDel, err := ex2.Catalog.Get(tlsSrv.ID)
	if err != nil || restoredAfterDel.TLSCaFile == "" {
		t.Fatalf("expected server restored after DeleteServer audit failure, got %+v (err=%v)", restoredAfterDel, err)
	}
	if restoredPw, err := ex2.Secrets.Get(tlsSrv.CredRef); err != nil || restoredPw != "pw1" {
		t.Fatalf("expected keyring pw1 restored after DeleteServer audit failure, got %q (err=%v)", restoredPw, err)
	}
	if restoredCA2, err := ex2.Catalog.ReadCAPEM(restoredAfterDel); err != nil || restoredCA2 != strings.TrimSpace(caPEM) {
		t.Fatalf("expected CA PEM restored after DeleteServer audit failure, got %q (err=%v)", restoredCA2, err)
	}
}

func TestExecutorEnvDowngradeRollbackRetireConflictAndLocalCancel(t *testing.T) {
	ex := newTestExecutor(t)
	prodSrv, err := ex.SaveServerWithPassword(ServerSaveInput{
		Alias: "prod-ro", Env: "prod", Host: "127.0.0.1", Port: 3306, User: "ro", Password: "pw1", AllowProdNonSSL: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Reject Retire+Restore together
	if _, err := ex.UpdateServer(ServerUpdateInput{ServerID: prodSrv.ID, Retire: true, Restore: true}); err == nil {
		t.Fatal("expected Retire+Restore together to fail")
	}

	// Downgrading prod -> dev must roll back if AppendAudit fails
	_ = ex.Store.Close()
	if _, err := ex.SaveServerWithPassword(ServerSaveInput{
		ServerID: prodSrv.ID, Alias: "prod-ro", Env: "dev", Host: "127.0.0.1", Port: 3306, User: "ro",
	}); err == nil {
		t.Fatal("expected prod -> dev downgrade to fail when audit fails")
	}
	got, err := ex.Catalog.Get(prodSrv.ID)
	if err != nil || got.Env != "production" {
		t.Fatalf("expected env rolled back to production, got %+v err=%v", got, err)
	}

	// Local Cancel must invoke registered cancelFunc and append cancel audit
	ex2 := newTestExecutor(t)
	canceled := false
	tok := ex2.registerCancel("op-local-1", func() { canceled = true })
	defer ex2.unregisterCancel("op-local-1", tok)
	rec := ex2.Cancel(t.Context(), "op-local-1")
	if rec.State != apperr.StateValidated || !canceled {
		t.Fatalf("expected local cancel invoked and VALIDATED receipt, got canceled=%v rec=%+v", canceled, rec)
	}
	entries, err := ex2.Store.ListAuditEntries(10)
	if err != nil || len(entries) == 0 || entries[0].Action != "cancel" {
		t.Fatalf("expected cancel audit entry, got %+v err=%v", entries, err)
	}

	// UpdateServer must reject non-positive guardrail limits on an existing server with INVALID_ARGUMENT.
	updSrv, err := ex2.SaveServerWithPassword(ServerSaveInput{
		Alias: "dev-upd", Env: "dev", Host: "127.0.0.1", Port: 3306, User: "ro", Password: "pw2",
	})
	if err != nil {
		t.Fatal(err)
	}
	neg := int64(-10)
	zero := int64(0)
	for _, in := range []ServerUpdateInput{
		{ServerID: updSrv.ID, SelectLimit: &neg},
		{ServerID: updSrv.ID, SelectLimit: &zero},
		{ServerID: updSrv.ID, MaxJoinSize: &zero},
		{ServerID: updSrv.ID, MaxJoinSize: &neg},
		{ServerID: updSrv.ID, MaxExecMs: &neg},
		{ServerID: updSrv.ID, MaxExecMs: &zero},
	} {
		_, err := ex2.UpdateServer(in)
		var ae *apperr.AppError
		if !errors.As(err, &ae) || ae.Code != apperr.CodeInvalidArgument {
			t.Fatalf("expected UpdateServer(%+v) to return INVALID_ARGUMENT, got err=%v", in, err)
		}
	}
}

func TestCompactBoundsCancelMultiHandleAndImportRollback(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	ex := NewExecutor(home, st, sec)
	defer ex.Close()

	// 1. Compact rejects days > MaxCompactDays (duration overflow guard)
	if _, err := ex.Compact(106752, false); apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for days=106752, got %v", err)
	}
	if _, err := ex.Compact(MaxCompactDays, true); err != nil {
		t.Fatalf("expected MaxCompactDays preview to succeed, got %v", err)
	}

	// 2. Duplicate registerCancel/unregisterCancel preserves first active handle
	var cancelled1, cancelled2 bool
	tok1 := ex.registerCancel("op-dup", func() { cancelled1 = true })
	tok2 := ex.registerCancel("op-dup", func() { cancelled2 = true })
	ex.unregisterCancel("op-dup", tok2)
	for _, fn := range ex.lookupCancels("op-dup") {
		fn()
	}
	if !cancelled1 || cancelled2 {
		t.Fatalf("expected first cancel handle preserved after second unregistered, got c1=%v c2=%v", cancelled1, cancelled2)
	}
	ex.unregisterCancel("op-dup", tok1)

	// 3. ImportServerFromEnv rollback preserves pre-existing DB_PASSWORD_REF / DB_READ_PASSWORD_REF secrets
	preRef := "server_cred_aaaaaaaaaaaaaaaaaaaaaaaa"
	if err := sec.Set(preRef, "preseeded_pw"); err != nil {
		t.Fatal(err)
	}
	baseEnv := "AGENT_DB_ENV=dev\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=dev_u\nDB_PASSWORD=primary_pw\nDB_SSL=0\n"
	srv, err := ex.ImportServerFromEnv([]byte(baseEnv), home, "dev_rb", false)
	if err != nil {
		t.Fatalf("initial import: %v", err)
	}
	allowDDL := true
	if _, err := ex.UpdateServer(ServerUpdateInput{ServerID: srv.ID, AllowWriteDDL: &allowDDL}); err != nil {
		t.Fatalf("enable AllowWriteDDL: %v", err)
	}
	_ = st.Close()

	// Case A: update=true adding ReadEndpoints without DB_READ_PASSWORD preserves primary CredRef
	updEnv := baseEnv + "DB_READ_ENDPOINTS=127.0.0.2:3307\n"
	if _, err := ex.ImportServerFromEnv([]byte(updEnv), home, "dev_rb", true); err == nil || apperr.AsAppError(err).Code == apperr.CodeInvalidArgument {
		t.Fatalf("expected ImportServerFromEnv to fail at store/audit (not INVALID_ARGUMENT), got %v", err)
	}
	if gotPwd, gErr := sec.Get(srv.CredRef); gErr != nil || gotPwd != "primary_pw" {
		t.Fatalf("expected primary CredRef preserved after audit rollback, got pwd=%q err=%v", gotPwd, gErr)
	}

	// Case B: update=true referencing pre-existing DB_READ_PASSWORD_REF preserves preRef
	updRefEnv := baseEnv + "DB_READ_ENDPOINTS=127.0.0.2:3307\nDB_READ_PASSWORD_REF=" + preRef + "\n"
	if _, err := ex.ImportServerFromEnv([]byte(updRefEnv), home, "dev_rb", true); err == nil || apperr.AsAppError(err).Code == apperr.CodeInvalidArgument {
		t.Fatalf("expected ImportServerFromEnv(DB_READ_PASSWORD_REF) to fail at store/audit (not INVALID_ARGUMENT), got %v", err)
	}
	if gotPre, gErr := sec.Get(preRef); gErr != nil || gotPre != "preseeded_pw" {
		t.Fatalf("expected pre-seeded DB_READ_PASSWORD_REF preserved after update rollback, got %q err=%v", gotPre, gErr)
	}

	// Case C: update=false new prod server using DB_PASSWORD_REF preserves preRef and removes server from catalog
	newProdRefEnv := "AGENT_DB_ENV=production\nAGENT_DB_PRODUCTION_READONLY=true\nDB_HOST=10.0.0.99\nDB_PORT=3306\nDB_USER=ro_prod\nDB_PASSWORD_REF=" + preRef + "\nDB_SSL=0\nAGENT_DB_PROD_READONLY_ALLOW_NON_SSL=true\n"
	if _, err := ex.ImportServerFromEnv([]byte(newProdRefEnv), home, "prod_rb", false); err == nil || apperr.AsAppError(err).Code == apperr.CodeInvalidArgument {
		t.Fatalf("expected ImportServerFromEnv(new prod DB_PASSWORD_REF) to fail at store/audit (not INVALID_ARGUMENT), got %v", err)
	}
	if gotPre, gErr := sec.Get(preRef); gErr != nil || gotPre != "preseeded_pw" {
		t.Fatalf("expected pre-seeded DB_PASSWORD_REF preserved after create rollback, got %q err=%v", gotPre, gErr)
	}
	if _, gErr := ex.Catalog.Get("prod_rb"); gErr == nil {
		t.Fatal("expected new prod server to be rolled back from catalog")
	}
}

func TestPageCompactNormalizesNullRows(t *testing.T) {
	ex := newTestExecutor(t)
	op := store.Operation{
		OpID:        "op_empty_compact",
		ServerID:    "srv_1",
		DBName:      "app",
		Action:      "query",
		State:       apperr.StateQuerySucceeded,
		StmtColumns: [][]store.ColumnMeta{{{Name: "id", Type: "INT"}}},
	}
	if err := ex.Store.FinalizeQuery(op, []store.ResultPage{{
		OpID:      op.OpID,
		StmtIndex: 0,
		PageIndex: 0,
		RowsJSON:  "null",
	}}, store.AuditEntry{Action: "query", OpID: op.OpID, State: apperr.StateQuerySucceeded}); err != nil {
		t.Fatalf("FinalizeQuery: %v", err)
	}
	rec := ex.Page(op.OpID, 0, 0, 1, CompactFormat)
	if rec.State != apperr.StateQuerySucceeded {
		t.Fatalf("Page failed: %+v", rec)
	}
	b, err := json.Marshal(rec.Data)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"rows":[]`) {
		t.Fatalf("expected compact Page to emit \"rows\":[], got %s", string(b))
	}
}

func TestSaveServerWithPasswordValidationAndMetadataReset(t *testing.T) {
	ex := newTestExecutor(t)
	srv, err := ex.SaveServerWithPassword(ServerSaveInput{
		Alias:    "v6-test",
		Env:      "dev",
		Host:     "[::1]",
		Port:     3306,
		User:     "dev_u",
		Password: "pw1",
		TLSMode:  "none",
	})
	if err != nil {
		t.Fatalf("SaveServerWithPassword IPv6: %v", err)
	}
	if srv.Host != "::1" {
		t.Fatalf("expected stripped IPv6 host ::1, got %q", srv.Host)
	}
	// Seed discovery metadata, then change host -> must clear VerifiedAt/Engine/Version/CatalogDBs
	srv.VerifiedAt = "2026-12-01T00:00:00Z"
	srv.Engine = "mariadb"
	srv.Version = "11.4.0"
	srv.CatalogDBs = []string{"app"}
	if err := ex.Catalog.Upsert(*srv, ""); err != nil {
		t.Fatal(err)
	}
	updated, err := ex.SaveServerWithPassword(ServerSaveInput{
		ServerID: srv.ID,
		Alias:    "v6-test",
		Env:      "dev",
		Host:     "127.0.0.1",
		Port:     3306,
		User:     "dev_u",
		TLSMode:  "none",
	})
	if err != nil {
		t.Fatalf("SaveServerWithPassword host change: %v", err)
	}
	if updated.VerifiedAt != "" || updated.Engine != "" || updated.Version != "" || len(updated.CatalogDBs) != 0 {
		t.Fatalf("expected discovery metadata cleared on host change, got %+v", updated)
	}
	// Control characters and negative limits must be rejected
	if _, err := ex.SaveServerWithPassword(ServerSaveInput{
		Env: "dev", Host: "127.0.\x000.1", Port: 3306, User: "u", Password: "pw",
	}); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for control char in host, got %v", err)
	}
	for _, tc := range []ServerSaveInput{
		{ServerID: srv.ID, Env: "dev", Host: "127.0.0.1", Port: 3306, User: "dev_u", SelectLimit: -1},
		{ServerID: srv.ID, Env: "dev", Host: "127.0.0.1", Port: 3306, User: "dev_u", MaxExecMs: -5},
		{ServerID: srv.ID, Env: "dev", Host: "127.0.0.1", Port: 3306, User: "dev_u", MaxJoinSize: -10},
	} {
		if _, err := ex.SaveServerWithPassword(tc); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
			t.Fatalf("expected CodeInvalidArgument for negative limit %+v, got %v", tc, err)
		}
	}
}

func TestRequireHumanCommitBlocksMCPPreservesPlannedAndAuditsRollback(t *testing.T) {
	ex := newTestExecutor(t)
	srv, err := ex.SaveServerWithPassword(ServerSaveInput{
		Alias: "hitl-dev", Env: "dev", Host: "127.0.0.1", Port: 3306, User: "rw", Password: "pw1",
		TLSMode: "none", RequireHumanCommit: true,
	})
	if err != nil {
		t.Fatalf("SaveServerWithPassword failed: %v", err)
	}
	if !srv.RequireHumanCommit {
		t.Fatalf("expected RequireHumanCommit=true")
	}

	// Seed a PLANNED operation
	sqlText := "UPDATE items SET qty=1 WHERE id=1"
	sqlSha := guard.SQLSha256(sqlText)
	if err := ex.Store.InsertOperationWithAudit(store.Operation{
		OpID: "op-hitl-1", ServerID: srv.ID, ServerAlias: srv.Alias, Env: srv.Env, DBName: "app",
		Action: "exec", SQLText: sqlText, SQLSha256: sqlSha, State: apperr.StatePlanned,
		ExecutionOutcome: "not_started", TransactionOutcome: "not_started",
	}, store.AuditEntry{
		Action: "exec-preview", OpID: "op-hitl-1", ServerID: srv.ID, DBName: "app",
		State: apperr.StatePlanned, SQLSha256: sqlSha, DetailJSON: `{"paramsSha256":""}`,
	}); err != nil {
		t.Fatal(err)
	}

	// MCP CommitExec must be blocked with HUMAN_APPROVAL_REQUIRED without consuming PLANNED state
	rec := ex.CommitExec(t.Context(), ExecOptions{
		OperationID: "op-hitl-1", ServerIDOrAlias: "hitl-dev", Database: "app", CallerSource: CallerSourceMCP,
	})
	if rec.State != apperr.StateBlocked || rec.ErrorCode != apperr.CodeHumanApprovalRequired {
		t.Fatalf("expected HUMAN_APPROVAL_REQUIRED, got %+v", rec)
	}
	stRec := ex.Status("op-hitl-1")
	if stRec.State != apperr.StatePlanned {
		t.Fatalf("expected PLANNED state preserved after MCP block, got %+v", stRec)
	}

	// RejectOperation transitions PLANNED -> BLOCKED (POLICY_REJECTED)
	rejOp, err := ex.RejectOperation("op-hitl-1", "需补充工单号")
	if err != nil || rejOp.State != apperr.StateBlocked || rejOp.ErrorCode != apperr.CodePolicyRejected {
		t.Fatalf("RejectOperation failed: op=%+v err=%v", rejOp, err)
	}

	// Toggling RequireHumanCommit true -> false must roll back servers.json when AppendAudit fails
	reqFalse := false
	// Break audit secret so AppendAudit fails closed
	if err := ex.Secrets.Set("audit_hmac_key_v2", "not-hex"); err != nil {
		t.Fatal(err)
	}
	ex2 := NewExecutor(ex.Home, func() *store.Store {
		s, err := store.OpenWithDeps(ex.Home, ex.Secrets, ex.Catalog)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}(), ex.Secrets)
	defer func() {
		ex2.Close()
		_ = ex2.Store.Close()
	}()
	if _, err := ex2.UpdateServer(ServerUpdateInput{ServerID: srv.ID, RequireHumanCommit: &reqFalse}); err == nil {
		t.Fatal("expected UpdateServer disabling RequireHumanCommit to fail when audit fails")
	}
	reloaded, err := ex.Catalog.Get(srv.ID)
	if err != nil || !reloaded.RequireHumanCommit {
		t.Fatalf("expected RequireHumanCommit=true rolled back on audit failure, got %+v err=%v", reloaded, err)
	}
}

func TestImportServerFromEnvPreservesRequireHumanCommit(t *testing.T) {
	ex := newTestExecutor(t)
	envFile := filepath.Join(t.TempDir(), "dev.env")
	raw1 := []byte("AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=env-hc\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=rw\nDB_PASSWORD=pw1\nDB_NAME=app\nDB_SSL=0\n")
	srv, err := ex.ImportServerFromEnv(raw1, envFile, "", false)
	if err != nil {
		t.Fatalf("initial import failed: %v", err)
	}
	reqTrue := true
	if _, err := ex.UpdateServer(ServerUpdateInput{ServerID: srv.ID, RequireHumanCommit: &reqTrue}); err != nil {
		t.Fatalf("enable RequireHumanCommit failed: %v", err)
	}
	raw2 := []byte("AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=env-hc\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=rw\nDB_PASSWORD=pw2\nDB_NAME=app\nDB_SSL=0\n")
	updated, err := ex.ImportServerFromEnv(raw2, envFile, "", true)
	if err != nil || !updated.RequireHumanCommit {
		t.Fatalf("expected ImportServerFromEnv --update to preserve RequireHumanCommit=true, got %+v err=%v", updated, err)
	}
}

func TestValidateExportTargetAndWriteExportPage(t *testing.T) {
	ex := newTestExecutor(t)
	outDir := t.TempDir()

	// Directory target rejected
	if _, _, _, err := ex.validateExportTarget(outDir, "csv", 0, false); err == nil {
		t.Fatal("expected directory target rejected")
	}
	// Missing parent directory rejected
	if _, _, _, err := ex.validateExportTarget(filepath.Join(outDir, "missing-dir", "out.csv"), "csv", 0, false); err == nil {
		t.Fatal("expected missing parent dir rejected")
	}
	// Target inside AGENT_DB_HOME rejected
	if _, _, _, err := ex.validateExportTarget(filepath.Join(ex.Home, "leak.csv"), "csv", 0, false); err == nil {
		t.Fatal("expected AGENT_DB_HOME export target rejected")
	}
	// Existing file without overwrite vs overwrite=true
	existing := filepath.Join(outDir, "existing.csv")
	if err := os.WriteFile(existing, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ex.validateExportTarget(existing, "csv", 0, false); err == nil {
		t.Fatal("expected existing file rejected without overwrite")
	}
	if abs, expFmt, mr, err := ex.validateExportTarget(existing, "TSV", 50, true); err != nil || abs == "" || expFmt != ExportFormatTSV || mr != 50 {
		t.Fatalf("expected overwrite=true TSV valid, got abs=%q fmt=%q mr=%d err=%v", abs, expFmt, mr, err)
	}
	// Symlink target rejected if OS permits symlink creation
	symPath := filepath.Join(outDir, "sym.csv")
	if err := os.Symlink(existing, symPath); err == nil {
		if _, _, _, err := ex.validateExportTarget(symPath, "csv", 0, true); err == nil {
			t.Fatal("expected symlink target rejected")
		}
	}

	// writeExportPage covers CSV, TSV, and JSONL + formula sanitization
	cols := []dbcore.ColumnMeta{{Name: "=hdr"}, {Name: "ok"}, {Name: "flag"}}
	rows := [][]any{{"+cmd", nil, true}, {"@sum", "v", false}}
	var csvBuf bytes.Buffer
	cw := csv.NewWriter(&csvBuf)
	if err := writeExportPage(ExportFormatCSV, 0, cols, rows, bufio.NewWriter(&csvBuf), cw); err != nil {
		t.Fatalf("writeExportPage(csv) failed: %v", err)
	}
	if !strings.Contains(csvBuf.String(), "'=hdr,ok,flag") || !strings.Contains(csvBuf.String(), "'+cmd,,true") || !strings.Contains(csvBuf.String(), "'@sum,v,false") {
		t.Fatalf("unexpected CSV output: %q", csvBuf.String())
	}

	var tsvBuf bytes.Buffer
	tw := csv.NewWriter(&tsvBuf)
	tw.Comma = '\t'
	if err := writeExportPage(ExportFormatTSV, 0, cols, rows, bufio.NewWriter(&tsvBuf), tw); err != nil {
		t.Fatalf("writeExportPage(tsv) failed: %v", err)
	}
	if !strings.Contains(tsvBuf.String(), "'=hdr\tok\tflag") || !strings.Contains(tsvBuf.String(), "'+cmd\t\ttrue") {
		t.Fatalf("unexpected TSV output: %q", tsvBuf.String())
	}

	var jsonlBuf bytes.Buffer
	jbw := bufio.NewWriter(&jsonlBuf)
	if err := writeExportPage(ExportFormatJSONL, 0, cols, rows, jbw, nil); err != nil {
		t.Fatalf("writeExportPage(jsonl) failed: %v", err)
	}
	_ = jbw.Flush()
	if !strings.Contains(jsonlBuf.String(), `"=hdr":"+cmd"`) || !strings.Contains(jsonlBuf.String(), `"ok":null`) {
		t.Fatalf("unexpected JSONL output: %q", jsonlBuf.String())
	}
}
