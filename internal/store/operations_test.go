package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/secret"
)

func TestSQLitePendingWriteExclusionAndCaseSensitivity(t *testing.T) {
	st, _, _ := openTestStore(t)

	for _, id := range []string{"OpCase1", "opcase1"} {
		if err := st.SaveOperation(Operation{
			OpID:               id,
			ServerID:           "srv_1",
			Env:                "test",
			DBName:             "AppDB",
			Action:             "exec",
			SQLText:            "UPDATE t SET a = 1 WHERE id = 1",
			SQLSha256:          "abc",
			State:              apperr.StatePlanned,
			ExecutionOutcome:   "not_started",
			TransactionOutcome: "not_started",
		}); err != nil {
			t.Fatalf("save %s failed: %v", id, err)
		}
	}

	pid := os.Getpid()
	op1, err := st.TransitionPlannedToInFlight("OpCase1", "srv_1", "AppDB", pid, 99, "127.0.0.1:3306")
	if err != nil || op1.ConnID != 99 {
		t.Fatalf("first transition failed: op=%+v err=%v", op1, err)
	}

	_, err = st.TransitionPlannedToInFlight("opcase1", "srv_1", "AppDB", pid, 100, "127.0.0.1:3306")
	var ae *apperr.AppError
	if !errors.As(err, &ae) || ae.Code != apperr.CodeWriteTargetPending {
		t.Fatalf("expected WRITE_TARGET_PENDING, got: %v", err)
	}

	if _, err := st.ResolveUnknownOperation("OpCase1"); err != nil {
		t.Fatalf("resolve failed: %v", err)
	}
	if _, err := st.TransitionPlannedToInFlight("opcase1", "srv_1", "AppDB", pid, 101, "127.0.0.1:3306"); err != nil {
		t.Fatalf("second transition after resolve failed: %v", err)
	}
}

func TestReconcileStaleInFlightAndRangePages(t *testing.T) {
	st, _, _ := openTestStore(t)

	// Use a high bogus PID that does not exist on the system.
	deadPID := 99999999
	if isProcessAlive(deadPID) {
		t.Skip("unexpectedly found live process with test PID")
	}

	// 1. Dead exec IN_FLIGHT -> OUTCOME_UNKNOWN, write lock preserved
	if err := st.SaveOperation(Operation{
		OpID: "op_dead_exec", ServerID: "srv_1", Env: "test", DBName: "app",
		Action: "exec", SQLText: "UPDATE t SET a = ? WHERE id = ?", SQLSha256: "s1",
		Params: []any{"18446744073709551615", int64(42)},
		State:  apperr.StateInFlight, ExecutionOutcome: "unknown", TransactionOutcome: "unknown",
		OwnerPID: deadPID,
	}); err != nil {
		t.Fatalf("save dead exec: %v", err)
	}
	if err := st.SaveOperation(Operation{
		OpID: "op_dead_query", ServerID: "srv_1", Env: "test", DBName: "app",
		Action: "query", SQLText: "SELECT 1", SQLSha256: "s2",
		State: apperr.StateInFlight, ExecutionOutcome: "unknown", TransactionOutcome: "not_started",
		OwnerPID: deadPID,
	}); err != nil {
		t.Fatalf("save dead query: %v", err)
	}

	gotExec, err := st.GetOperation("op_dead_exec")
	if err != nil || gotExec.State != apperr.StateOutcomeUnknown || gotExec.ErrorCode != apperr.CodeOutcomeUnknown {
		t.Fatalf("expected dead exec reconciled to OUTCOME_UNKNOWN, got %+v err=%v", gotExec, err)
	}
	if len(gotExec.Params) != 2 || gotExec.Params[0] != "18446744073709551615" || gotExec.Params[1] != int64(42) {
		t.Fatalf("expected lossless params round-trip, got %#v", gotExec.Params)
	}
	rec := gotExec.ToReceipt()
	if rec.State != apperr.StateOutcomeUnknown || rec.ErrorCode != apperr.CodeOutcomeUnknown {
		t.Fatalf("unexpected ToReceipt output: %+v", rec)
	}

	// Lock must remain held until operator resolves
	if err := st.SaveOperation(Operation{
		OpID: "op_blocked_new", ServerID: "srv_1", Env: "test", DBName: "app",
		Action: "exec", SQLText: "DELETE FROM t WHERE id = 1", SQLSha256: "s3",
		State: apperr.StateInFlight, ExecutionOutcome: "unknown", TransactionOutcome: "unknown",
		OwnerPID: os.Getpid(),
	}); err == nil {
		t.Fatalf("expected WRITE_TARGET_PENDING while reconciled OUTCOME_UNKNOWN lock is held")
	}

	gotQuery, err := st.GetOperation("op_dead_query")
	if err != nil || gotQuery.State != apperr.StateQueryFailed || gotQuery.ErrorCode != apperr.CodeQueryCancelled {
		t.Fatalf("expected dead query reconciled to QUERY_FAILED, got %+v err=%v", gotQuery, err)
	}

	// 2. FinalizeQuery + GetPageBundle range
	var rngPages []ResultPage
	for p := 0; p < 4; p++ {
		rngPages = append(rngPages, ResultPage{OpID: "op_rng", StmtIndex: 0, PageIndex: p, RowsJSON: "[[1]]"})
	}
	if err := st.FinalizeQuery(Operation{
		OpID: "op_rng", ServerID: "srv_1", Env: "test", DBName: "app",
		Action: "query", SQLText: "SELECT 1", SQLSha256: "s_rng",
		State: apperr.StateQuerySucceeded, ExecutionOutcome: "completed", TransactionOutcome: "not_started",
	}, rngPages, AuditEntry{Action: "query", OpID: "op_rng", State: apperr.StateQuerySucceeded}); err != nil {
		t.Fatalf("finalize op_rng: %v", err)
	}
	_, totalRng, pages, err := st.GetPageBundle("op_rng", 0, 1, 2)
	if err != nil || totalRng != 4 || len(pages) != 3 || pages[0].PageIndex != 1 || pages[1].PageIndex != 2 {
		t.Fatalf("unexpected range pages: total=%d pages=%+v err=%v", totalRng, pages, err)
	}
}

func TestInsertOperationRejectsOverwriteAndFullAuditDetectsOldTamper(t *testing.T) {
	st, _, _ := openTestStore(t)
	if err := st.InsertOperation(Operation{
		OpID: "op-lock-1", ServerID: "srv_1", Env: "test", DBName: "app",
		Action: "exec", SQLText: "DELETE FROM t WHERE id=1", SQLSha256: "s1",
		State: apperr.StateOutcomeUnknown, ExecutionOutcome: "unknown", TransactionOutcome: "unknown",
	}); err != nil {
		t.Fatalf("insert unknown op: %v", err)
	}
	err := st.InsertOperation(Operation{
		OpID: "op-lock-1", ServerID: "srv_1", Env: "test", DBName: "app",
		Action: "exec", SQLText: "DELETE FROM t WHERE id=1", SQLSha256: "s1",
		State: apperr.StatePlanned, ExecutionOutcome: "not_started", TransactionOutcome: "not_started",
	})
	var ae *apperr.AppError
	if !errors.As(err, &ae) || ae.Code != apperr.CodeWriteTargetPending {
		t.Fatalf("expected WRITE_TARGET_PENDING when reusing op_id, got %v", err)
	}

	for i := 0; i < 3; i++ {
		if _, err := st.AppendAudit(AuditEntry{Action: "exec", OpID: "op-a", ServerID: "srv_1", DBName: "app", State: apperr.StatePlanned}); err != nil {
			t.Fatalf("append audit %d: %v", i, err)
		}
	}
	if res, err := st.VerifyAuditChainIncremental(); err != nil || !res.Valid {
		t.Fatalf("expected valid incremental audit, got %+v err=%v", res, err)
	}
	if _, err := st.writeDB.Exec(`DROP TRIGGER trg_audit_no_update; UPDATE audit_log SET state = 'TAMPERED' WHERE seq = 1`); err != nil {
		t.Fatalf("tamper historical row: %v", err)
	}
	fullRes, err := st.VerifyAuditChainFull()
	if err != nil || fullRes.Valid || fullRes.BrokenAtSeq != 1 {
		t.Fatalf("expected VerifyAuditChainFull to catch seq 1 tamper, got %+v err=%v", fullRes, err)
	}
}

func TestPIDReuseDetectionAndIncrementalTamperDetect(t *testing.T) {
	if startTs := CurrentProcessStartTime(); startTs > 0 {
		if isProcessOwnerAlive(os.Getpid(), 1) {
			t.Fatalf("expected PID reuse check to return false for mismatched OwnerStartedAt")
		}
		if !isProcessOwnerAlive(os.Getpid(), startTs) {
			t.Fatalf("expected current process with matching OwnerStartedAt to be alive")
		}
	}

	st, _, _ := openTestStore(t)
	for i := 0; i < 3; i++ {
		if _, err := st.AppendAudit(AuditEntry{Action: "query", OpID: fmt.Sprintf("op-%d", i), ServerID: "srv_1", DBName: "app", State: apperr.StateQuerySucceeded}); err != nil {
			t.Fatalf("append audit %d: %v", i, err)
		}
	}
	res, err := st.VerifyAuditChainIncremental()
	if err != nil || !res.Valid || res.ChainLength != 3 {
		t.Fatalf("expected valid incremental audit, got %+v err=%v", res, err)
	}
	if _, err := st.writeDB.Exec(`DROP TRIGGER trg_audit_no_update; UPDATE audit_log SET state = 'TAMPERED' WHERE seq = 1`); err != nil {
		t.Fatalf("tamper seq 1: %v", err)
	}
	res2, err := st.VerifyAuditChainIncremental()
	if err != nil || res2.Valid || res2.BrokenAtSeq != 1 {
		t.Fatalf("expected VerifyAuditChainIncremental to detect historical tamper at seq 1, got %+v err=%v", res2, err)
	}
}

func TestListOperationsSinglePassTotalAndResolveNextAction(t *testing.T) {
	st, _, _ := openTestStore(t)
	for i := 0; i < 3; i++ {
		opID := fmt.Sprintf("op-list-%d", i)
		if err := st.InsertOperation(Operation{
			OpID: opID, ServerID: "srv_1", ServerAlias: "dev", DBName: "app", Action: "query",
			SQLText: fmt.Sprintf("SELECT %d AS target_col", i), SQLSha256: "sha", State: apperr.StateQuerySucceeded,
			ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		}); err != nil {
			t.Fatalf("InsertOperation %d: %v", i, err)
		}
	}
	items, total, _, err := st.ListOperationsWithStats(2, 0, "", "", "", "target_col")
	if err != nil || len(items) != 2 || total != 3 {
		t.Fatalf("offset=0: got len=%d total=%d err=%v", len(items), total, err)
	}
	items2, total2, _, err := st.ListOperationsWithStats(2, 10, "", "", "", "target_col")
	if err != nil || len(items2) != 0 || total2 != 3 {
		t.Fatalf("offset>=total: expected len=0 total=3, got len=%d total=%d err=%v", len(items2), total2, err)
	}
	items3, total3, _, err := st.ListOperationsWithStats(2, 0, "", "", "", "no-such-match")
	if err != nil || len(items3) != 0 || total3 != 0 {
		t.Fatalf("empty match: expected len=0 total=0, got len=%d total=%d err=%v", len(items3), total3, err)
	}

	if err := st.InsertOperation(Operation{
		OpID: "op-unk-1", ServerID: "srv_1", DBName: "app", Action: "exec",
		SQLText: "UPDATE t SET a=1 WHERE id=1", SQLSha256: "sha", State: apperr.StateOutcomeUnknown,
		ExecutionOutcome: "unknown", TransactionOutcome: "unknown",
		NextAction: "请先运行 resolve --accept-unknown",
	}); err != nil {
		t.Fatalf("InsertOperation unknown: %v", err)
	}
	resolved, err := st.ResolveUnknownOperation("op-unk-1")
	if err != nil {
		t.Fatalf("ResolveUnknownOperation: %v", err)
	}
	if strings.Contains(resolved.NextAction, "resolve --accept-unknown") {
		t.Fatalf("expected stale resolve NextAction cleared, got %q", resolved.NextAction)
	}
}

func TestAuditTruncationGuardConditionalTerminalAndCaseInsensitiveLock(t *testing.T) {
	st, _, _ := openTestStore(t)
	if _, err := st.AppendAudit(AuditEntry{Action: "test-1", OpID: "op-1", ServerID: "srv_1", DBName: "app", State: apperr.StatePlanned}); err != nil {
		t.Fatal(err)
	}
	res, err := st.VerifyAuditChainIncremental()
	if err != nil || !res.Valid || res.ChainLength != 1 {
		t.Fatalf("expected valid chain len=1, got %+v err=%v", res, err)
	}
	// Simulate external trigger drop + table truncation -> both Incremental & Full must detect AUDIT_LOG_TRUNCATED
	_, _ = st.writeDB.Exec(`DROP TRIGGER IF EXISTS trg_audit_no_delete; DELETE FROM audit_log;`)
	resInc, err := st.VerifyAuditChainIncremental()
	if err != nil || resInc.Valid || resInc.Reason != "AUDIT_LOG_TRUNCATED" {
		t.Fatalf("expected AUDIT_LOG_TRUNCATED on incremental verify, got %+v err=%v", resInc, err)
	}
	resFull, err := st.VerifyAuditChainFull()
	if err != nil || resFull.Valid || resFull.Reason != "AUDIT_LOG_TRUNCATED" {
		t.Fatalf("expected AUDIT_LOG_TRUNCATED on full verify, got %+v err=%v", resFull, err)
	}

	// Case-insensitive pending write lock must block AppDB vs appdb
	if err := st.InsertOperation(Operation{
		OpID: "op-ci-1", ServerID: "srv_ci", DBName: "AppDB", Action: "exec",
		SQLText: "UPDATE t SET a=1 WHERE id=1", SQLSha256: "s1", State: apperr.StatePlanned,
		ExecutionOutcome: "not_started", TransactionOutcome: "not_started",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TransitionPlannedToInFlight("op-ci-1", "srv_ci", "AppDB", os.Getpid(), 1, "127.0.0.1:3306"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertOperation(Operation{
		OpID: "op-ci-2", ServerID: "srv_ci", DBName: "appdb", Action: "exec",
		SQLText: "UPDATE t SET a=2 WHERE id=2", SQLSha256: "s2", State: apperr.StatePlanned,
		ExecutionOutcome: "not_started", TransactionOutcome: "not_started",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TransitionPlannedToInFlight("op-ci-2", "srv_ci", "appdb", os.Getpid(), 2, "127.0.0.1:3306"); err == nil {
		t.Fatal("expected case-insensitive pending write lock to block appdb while AppDB is IN_FLIGHT")
	}

	// ResolveUnknownOperation transitions op-ci-1 to BLOCKED; SaveExecTerminalFromInFlight must NOT overwrite it
	if _, err := st.ResolveUnknownOperation("op-ci-1"); err != nil {
		t.Fatal(err)
	}
	updated, err := st.SaveExecTerminalFromInFlight(Operation{
		OpID: "op-ci-1", ServerID: "srv_ci", DBName: "AppDB", Action: "exec",
		State: apperr.StateCommitted, ExecutionOutcome: "completed", TransactionOutcome: "committed",
	}, AuditEntry{Action: "exec", OpID: "op-ci-1", ServerID: "srv_ci", DBName: "AppDB", State: apperr.StateCommitted})
	if err != nil || updated {
		t.Fatalf("expected SaveExecTerminalFromInFlight updated=false after operator resolve, got updated=%v err=%v", updated, err)
	}
	got, err := st.GetOperation("op-ci-1")
	if err != nil || got.State != apperr.StateBlocked {
		t.Fatalf("expected op-ci-1 to stay BLOCKED, got %+v err=%v", got, err)
	}
}

func TestSaveExecTerminalLateAuditAndExportSnapshot(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("OpenWithDeps: %v", err)
	}
	defer st.Close()

	// 1. Late exec completion after ResolveUnknownOperation must append exec-late-terminal audit with intact HMAC chain.
	if err := st.InsertOperationWithAudit(Operation{
		OpID: "op-late-1", ServerID: "srv_1", DBName: "app", Action: "exec",
		SQLText: "UPDATE t SET a=1 WHERE id=1", SQLSha256: "sha1", State: apperr.StatePlanned,
		ExecutionOutcome: "not_started", TransactionOutcome: "not_started",
	}, AuditEntry{Action: "exec-preview", OpID: "op-late-1", ServerID: "srv_1", DBName: "app", State: apperr.StatePlanned, SQLSha256: "sha1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TransitionPlannedToInFlight("op-late-1", "srv_1", "app", os.Getpid(), 1, "127.0.0.1:3306"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ResolveUnknownOperation("op-late-1"); err != nil {
		t.Fatal(err)
	}
	updated, err := st.SaveExecTerminalFromInFlight(Operation{
		OpID: "op-late-1", ServerID: "srv_1", DBName: "app", Action: "exec",
		State: apperr.StateCommitted, ExecutionOutcome: "completed", TransactionOutcome: "committed",
	}, AuditEntry{Action: "exec", OpID: "op-late-1", ServerID: "srv_1", DBName: "app", State: apperr.StateCommitted, SQLSha256: "sha1"})
	if err != nil || updated {
		t.Fatalf("expected updated=false err=nil, got updated=%v err=%v", updated, err)
	}
	entries, err := st.ListAuditEntries(10)
	if err != nil {
		t.Fatal(err)
	}
	foundLate := false
	for _, e := range entries {
		if e.Action == "exec-late-terminal" && e.OpID == "op-late-1" && e.State == apperr.StateCommitted {
			foundLate = true
		}
	}
	if !foundLate {
		t.Fatalf("expected exec-late-terminal audit entry, got %+v", entries)
	}
	if vRes, err := st.VerifyAuditChainFull(); err != nil || !vRes.Valid {
		t.Fatalf("expected valid audit chain after late terminal audit, got %+v err=%v", vRes, err)
	}

	// 2. BeginExportSnapshot isolates multi-batch reads from concurrent CompactResultPages.
	if err := st.InsertOperation(Operation{
		OpID: "op-snap-1", ServerID: "srv_1", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "sha2", State: apperr.StateInFlight,
		ExecutionOutcome: "unknown", TransactionOutcome: "not_started",
	}); err != nil {
		t.Fatal(err)
	}
	var pages []ResultPage
	for i := 0; i < 4; i++ {
		pages = append(pages, ResultPage{OpID: "op-snap-1", StmtIndex: 0, PageIndex: i, RowsJSON: fmt.Sprintf(`[[%d]]`, i)})
	}
	if err := st.FinalizeQuery(Operation{
		OpID: "op-snap-1", ServerID: "srv_1", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "sha2", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "committed",
	}, pages, AuditEntry{Action: "query", OpID: "op-snap-1", ServerID: "srv_1", DBName: "app", State: apperr.StateQuerySucceeded}); err != nil {
		t.Fatal(err)
	}
	_, b1, fetchNext, closeSnap, err := st.BeginExportSnapshot(t.Context(), "op-snap-1", 0, 2)
	if err != nil {
		t.Fatalf("BeginExportSnapshot: %v", err)
	}
	defer closeSnap()
	if len(b1) != 2 {
		t.Fatalf("expected 2 pages in batch 1, got %d", len(b1))
	}
	// Delete all pages concurrently before fetching batch 2.
	if _, err := st.CompactResultPages("2099-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	b2, err := fetchNext(2)
	if err != nil || len(b2) != 2 {
		t.Fatalf("expected snapshot batch 2 to still return 2 pages despite concurrent Compact, got len=%d err=%v", len(b2), err)
	}
}

func TestRejectPlannedOperationLifecycleAndIdempotency(t *testing.T) {
	st, _, _ := openTestStore(t)

	// 1. PLANNED exec -> RejectPlannedOperation transitions to BLOCKED (POLICY_REJECTED) and appends exec-reject audit
	if err := st.InsertOperationWithAudit(Operation{
		OpID: "op-rej-1", ServerID: "srv_1", DBName: "app", Action: "exec",
		SQLText: "DELETE FROM t WHERE id=1", SQLSha256: "sha_rej", State: apperr.StatePlanned,
		ExecutionOutcome: "not_started", TransactionOutcome: "not_started",
	}, AuditEntry{Action: "exec-preview", OpID: "op-rej-1", ServerID: "srv_1", DBName: "app", State: apperr.StatePlanned, SQLSha256: "sha_rej"}); err != nil {
		t.Fatal(err)
	}
	rejOp, err := st.RejectPlannedOperation("op-rej-1", "人工复核不通过")
	if err != nil {
		t.Fatalf("RejectPlannedOperation failed: %v", err)
	}
	if rejOp.State != apperr.StateBlocked || rejOp.ErrorCode != apperr.CodePolicyRejected || rejOp.Message != "人工复核不通过" {
		t.Fatalf("unexpected rejected operation: %+v", rejOp)
	}
	// Idempotent repeat reject must succeed without duplicating audit entries
	entriesBefore, err := st.ListAuditEntries(50)
	if err != nil {
		t.Fatal(err)
	}
	rejOp2, err := st.RejectPlannedOperation("op-rej-1", "重复驳回")
	if err != nil || rejOp2.State != apperr.StateBlocked {
		t.Fatalf("repeat RejectPlannedOperation failed: op=%+v err=%v", rejOp2, err)
	}
	entriesAfter, err := st.ListAuditEntries(50)
	if err != nil || len(entriesAfter) != len(entriesBefore) {
		t.Fatalf("expected idempotent reject not to append duplicate audit, before=%d after=%d", len(entriesBefore), len(entriesAfter))
	}
	// TransitionPlannedToInFlight on rejected op must NOT transition to IN_FLIGHT
	afterTrans, err := st.TransitionPlannedToInFlight("op-rej-1", "srv_1", "app", 1, 1, "127.0.0.1:3306")
	if err != nil || afterTrans.State != apperr.StateBlocked {
		t.Fatalf("expected TransitionPlannedToInFlight on rejected op to stay BLOCKED, got %+v err=%v", afterTrans, err)
	}
	if vRes, err := st.VerifyAuditChainFull(); err != nil || !vRes.Valid {
		t.Fatalf("expected valid audit chain after reject, got %+v err=%v", vRes, err)
	}

	// 2. Non-exec operation and IN_FLIGHT operation must be rejected with INVALID_ARGUMENT / PLAN_STALE
	if err := st.InsertOperation(Operation{
		OpID: "op-rej-q", ServerID: "srv_1", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "sha_q", State: apperr.StateQuerySucceeded,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RejectPlannedOperation("op-rej-q", ""); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for query op reject, got %v", err)
	}
	if err := st.InsertOperation(Operation{
		OpID: "op-rej-inf", ServerID: "srv_1", DBName: "app", Action: "exec",
		SQLText: "DELETE FROM t WHERE id=2", SQLSha256: "sha_inf", State: apperr.StateInFlight,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RejectPlannedOperation("op-rej-inf", ""); err == nil || apperr.AsAppError(err).Code != apperr.CodePlanStale {
		t.Fatalf("expected PLAN_STALE for IN_FLIGHT op reject, got %v", err)
	}
}
