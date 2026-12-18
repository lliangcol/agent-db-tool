package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
)

func TestCompactResultPagesAndFinalizeQuery(t *testing.T) {
	st, _, _ := openTestStore(t)

	// Insert an IN_FLIGHT query (no pages yet) and a completed query with old pages.
	if err := st.SaveOperation(Operation{
		OpID: "op_inflight", ServerID: "srv_1", Env: "dev", DBName: "app",
		Action: "query", SQLText: "SELECT 1", SQLSha256: "s1",
		State: apperr.StateInFlight, ExecutionOutcome: "unknown", TransactionOutcome: "not_started",
		OwnerPID: os.Getpid(),
	}); err != nil {
		t.Fatalf("save inflight: %v", err)
	}

	oldTime := time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339Nano)
	err := st.FinalizeQuery(Operation{
		OpID: "op_done", ServerID: "srv_1", Env: "dev", DBName: "app",
		Action: "query", SQLText: "SELECT 2", SQLSha256: "s2",
		State: apperr.StateQuerySucceeded, ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		RowCount: 1,
	}, []ResultPage{
		{OpID: "op_done", StmtIndex: 0, PageIndex: 0, RowsJSON: `[[2]]`, CreatedAt: oldTime},
	}, AuditEntry{
		Action: "query", OpID: "op_done", ServerID: "srv_1", DBName: "app", State: apperr.StateQuerySucceeded,
	})
	if err != nil {
		t.Fatalf("FinalizeQuery: %v", err)
	}

	cutoff := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339Nano)
	deleted, err := st.CompactResultPages(cutoff)
	if err != nil || deleted != 1 {
		t.Fatalf("CompactResultPages: deleted=%d err=%v", deleted, err)
	}

	inFlightOp, err := st.GetOperation("op_inflight")
	if err != nil || inFlightOp.PagesExpired {
		t.Fatalf("CompactResultPages must NOT expire IN_FLIGHT query, got %+v err=%v", inFlightOp, err)
	}
	doneOp, err := st.GetOperation("op_done")
	if err != nil || !doneOp.PagesExpired {
		t.Fatalf("expected op_done pagesExpired=true, got %+v err=%v", doneOp, err)
	}

	_, _, stats, err := st.ListOperationsWithStats(50, 0, "", "", "", "")
	if err != nil || stats["total"] != 2 || stats["inFlight"] != 1 || stats["succeeded"] != 1 {
		t.Fatalf("unexpected stats: %+v err=%v", stats, err)
	}
}

func TestCompactResultPagesAndV1ProdMigration(t *testing.T) {
	st, home, sec := openTestStore(t)

	// 0-row completed query should NOT be marked pages_expired by empty CompactResultPages or older cutoff.
	zeroOp := Operation{
		OpID:      "op_zero_1",
		Action:    "query",
		ServerID:  "srv_1",
		DBName:    "app",
		State:     apperr.StateQuerySucceeded,
		UpdatedAt: "2026-12-06T01:00:00Z",
	}
	if err := st.FinalizeQuery(zeroOp, nil, AuditEntry{
		Action:   "query",
		OpID:     "op_zero_1",
		ServerID: "srv_1",
		DBName:   "app",
		State:    apperr.StateQuerySucceeded,
	}); err != nil {
		t.Fatalf("FinalizeQuery: %v", err)
	}
	if n, err := st.CompactResultPages(""); err != nil || n != 0 {
		t.Fatalf("expected no-op CompactResultPages(\"\"), got n=%d err=%v", n, err)
	}
	if n, err := st.CompactResultPages("2020-01-01T00:00:00Z"); err != nil || n != 0 {
		t.Fatalf("expected 0 deleted for old cutoff, got n=%d err=%v", n, err)
	}
	gotZero, err := st.GetOperation("op_zero_1")
	if err != nil {
		t.Fatalf("GetOperation: %v", err)
	}
	if gotZero.PagesExpired {
		t.Fatalf("expected newer 0-row query not to be marked PagesExpired")
	}
	_ = st.Close()

	// Legacy v1 servers table with env="prod" must normalize before IsProdLike and migrate into catalog.
	v1Home := t.TempDir()
	dbPath := filepath.Join(v1Home, "state.db")
	rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	_, err = rawDB.Exec(`CREATE TABLE servers (
		id TEXT PRIMARY KEY, alias TEXT, env TEXT, host TEXT, port INTEGER, user_name TEXT,
		default_db TEXT, cred_ref TEXT, read_endpoints_json TEXT, read_user TEXT, read_cred_ref TEXT,
		tls_mode TEXT, tls_server_name TEXT, tls_ca_pem TEXT, read_tls_server TEXT, nic_id TEXT,
		source_ip TEXT, max_join_size INTEGER, select_limit INTEGER, max_exec_ms INTEGER,
		allow_write_ddl INTEGER, allow_prod_non_ssl INTEGER, retired_at TEXT, verified_at TEXT,
		engine TEXT, version TEXT, catalog_json TEXT, created_at TEXT, updated_at TEXT
	);
	INSERT INTO servers VALUES (
		'srv_v1_prod', 'prod-alias', 'prod', '10.0.0.1', 3306, 'ro_user',
		'app', 'server_cred_0123456789abcdef01234567', '', '', '',
		'none', '', '', '', '',
		'', 1000000, 1000, 10000,
		1, 0, '', '',
		'', '', '', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
	);`)
	_ = rawDB.Close()
	if err != nil {
		t.Fatalf("seed v1 servers: %v", err)
	}
	cat := catalog.New(v1Home)
	st2, err := OpenWithDeps(v1Home, sec, cat)
	if err != nil {
		t.Fatalf("OpenWithDeps v1 migrate failed: %v", err)
	}
	defer st2.Close()
	migrated, err := cat.Get("srv_v1_prod")
	if err != nil {
		t.Fatalf("expected v1 prod server to be migrated to catalog, got err=%v", err)
	}
	if migrated.Env != "production" || migrated.AllowWriteDDL || !migrated.AllowProdNonSSL {
		t.Fatalf("unexpected migrated prod server fields: %+v", migrated)
	}
	_ = home
}

func TestResultPagesCreatedAtIndexUsed(t *testing.T) {
	st, _, _ := openTestStore(t)
	rows, err := st.readDB.Query(`EXPLAIN QUERY PLAN SELECT COUNT(*) FROM result_pages WHERE created_at < ?`, "2026-01-01T00:00:00Z")
	if err != nil {
		t.Fatalf("explain query plan: %v", err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		details = append(details, detail)
	}
	joined := strings.Join(details, " | ")
	if !strings.Contains(joined, "idx_result_pages_created") {
		t.Fatalf("expected query plan to use idx_result_pages_created, got: %s", joined)
	}
}

func TestFlushQueryPagesBatchAndZeroOrphansOnFailOrCrash(t *testing.T) {
	st, _, _ := openTestStore(t)

	// 1. Flush 16 + 16 pages + 3 tail pages -> all 35 pages readable & audit chain valid
	if err := st.InsertOperation(Operation{
		OpID: "op-batch-ok", ServerID: "srv_1", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "sha_b1", State: apperr.StateInFlight,
	}); err != nil {
		t.Fatal(err)
	}
	makeBatch := func(opID string, start, count int) []ResultPage {
		out := make([]ResultPage, count)
		for i := 0; i < count; i++ {
			out[i] = ResultPage{OpID: opID, StmtIndex: 0, PageIndex: start + i, RowsJSON: fmt.Sprintf(`[[%d]]`, start+i)}
		}
		return out
	}
	if err := st.FlushQueryPagesBatch("op-batch-ok", makeBatch("op-batch-ok", 0, QueryPageFlushBatchSize)); err != nil {
		t.Fatalf("FlushQueryPagesBatch 1 failed: %v", err)
	}
	if err := st.FlushQueryPagesBatch("op-batch-ok", makeBatch("op-batch-ok", QueryPageFlushBatchSize, QueryPageFlushBatchSize)); err != nil {
		t.Fatalf("FlushQueryPagesBatch 2 failed: %v", err)
	}
	if err := st.FinalizeQuery(Operation{
		OpID: "op-batch-ok", ServerID: "srv_1", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "sha_b1", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "committed",
	}, makeBatch("op-batch-ok", 2*QueryPageFlushBatchSize, 3), AuditEntry{
		Action: "query", OpID: "op-batch-ok", ServerID: "srv_1", DBName: "app", State: apperr.StateQuerySucceeded,
	}); err != nil {
		t.Fatalf("FinalizeQuery failed: %v", err)
	}
	_, total, bundle, err := st.GetPageBundle("op-batch-ok", 0, 32, 10)
	if err != nil || total != 35 || len(bundle) != 3 {
		t.Fatalf("expected 35 total pages and 3 tail pages, got total=%d len=%d err=%v", total, len(bundle), err)
	}
	if vRes, err := st.VerifyAuditChainIncremental(); err != nil || !vRes.Valid {
		t.Fatalf("expected valid audit chain after batched flush, got %+v err=%v", vRes, err)
	}

	// 2. Failed query after intermediate flush leaves 0 orphan result_pages
	if err := st.InsertOperation(Operation{
		OpID: "op-batch-fail", ServerID: "srv_1", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "sha_b2", State: apperr.StateInFlight,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.FlushQueryPagesBatch("op-batch-fail", makeBatch("op-batch-fail", 0, QueryPageFlushBatchSize)); err != nil {
		t.Fatal(err)
	}
	if err := st.FinalizeQuery(Operation{
		OpID: "op-batch-fail", ServerID: "srv_1", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "sha_b2", State: apperr.StateQueryFailed,
		ExecutionOutcome: "failed", TransactionOutcome: "rolled_back", ErrorCode: apperr.CodeQueryFailed,
	}, nil, AuditEntry{
		Action: "query", OpID: "op-batch-fail", ServerID: "srv_1", DBName: "app", State: apperr.StateQueryFailed,
	}); err != nil {
		t.Fatal(err)
	}
	var cntFail int
	_ = st.readDB.QueryRow(`SELECT COUNT(*) FROM result_pages WHERE op_id = ?`, "op-batch-fail").Scan(&cntFail)
	if cntFail != 0 {
		t.Fatalf("expected 0 orphan pages for failed query, got %d", cntFail)
	}

	// 3. Crashed IN_FLIGHT query reconciled by ReconcileStaleInFlight leaves 0 orphan result_pages
	if err := st.InsertOperation(Operation{
		OpID: "op-batch-crash", ServerID: "srv_1", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "sha_b3", State: apperr.StateInFlight,
		OwnerPID: 99999999, OwnerStartedAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.FlushQueryPagesBatch("op-batch-crash", makeBatch("op-batch-crash", 0, QueryPageFlushBatchSize)); err != nil {
		t.Fatal(err)
	}
	st.ReconcileStaleInFlight()
	reconciledOp, err := st.GetOperation("op-batch-crash")
	if err != nil || reconciledOp.State != apperr.StateQueryFailed {
		t.Fatalf("expected crashed query reconciled to QUERY_FAILED, got %+v err=%v", reconciledOp, err)
	}
	var cntCrash int
	_ = st.readDB.QueryRow(`SELECT COUNT(*) FROM result_pages WHERE op_id = ?`, "op-batch-crash").Scan(&cntCrash)
	if cntCrash != 0 {
		t.Fatalf("expected 0 orphan pages for crashed query, got %d", cntCrash)
	}
}
