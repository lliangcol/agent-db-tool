package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/secret"
)

func TestAuditChainHMACAndTamperDetection(t *testing.T) {
	st, _, _ := openTestStore(t)

	for i := 0; i < 5; i++ {
		if _, err := st.AppendAudit(AuditEntry{
			Action:   "query",
			ServerID: "srv_1",
			DBName:   "app",
			State:    apperr.StateQuerySucceeded,
		}); err != nil {
			t.Fatalf("append audit %d: %v", i, err)
		}
	}

	res, err := st.VerifyAuditChainIncremental()
	if err != nil || !res.Valid || res.ChainLength != 5 {
		t.Fatalf("incremental verify failed: res=%+v err=%v", res, err)
	}

	// Triggers must block UPDATE and DELETE on audit_log.
	if _, err := st.writeDB.Exec(`DELETE FROM audit_log WHERE seq = 1`); err == nil {
		t.Fatalf("expected trigger to reject DELETE on audit_log")
	}
	if _, err := st.writeDB.Exec(`UPDATE audit_log SET state = 'TAMPERED' WHERE seq = 1`); err == nil {
		t.Fatalf("expected trigger to reject UPDATE on audit_log")
	}

	// Even if local attacker drops trigger and tampers row, HMAC-SHA256 verification detects it.
	if _, err := st.writeDB.Exec(`DROP TRIGGER trg_audit_no_update`); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if _, err := st.writeDB.Exec(`UPDATE audit_log SET state = 'TAMPERED' WHERE seq = 3`); err != nil {
		t.Fatalf("tamper row: %v", err)
	}
	fullRes, err := st.VerifyAuditChainFull()
	if err != nil || fullRes.Valid || fullRes.BrokenAtSeq != 3 {
		t.Fatalf("expected HMAC tamper detected at seq 3, got res=%+v err=%v", fullRes, err)
	}
}

func BenchmarkComputeAuditMAC(b *testing.B) {
	key := make([]byte, 32)
	entry := AuditEntry{
		Seq:        42,
		EventID:    "evt-12345678-1234-1234-1234-1234567890ab",
		ObservedAt: "2026-12-05T06:00:00.123456789Z",
		Action:     "exec",
		OpID:       "op-12345678-1234-1234-1234-1234567890ab",
		ServerID:   "server_0123456789abcdef01234567",
		DBName:     "app_prod_read",
		State:      apperr.StateCommitted,
		ErrorCode:  "",
		SQLSha256:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		PrevMAC:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		DetailJSON: `{"affectedRows":12,"durationMs":4}`,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = computeAuditMAC(key, entry)
	}
}

func BenchmarkVerifyAuditChainFull(b *testing.B) {
	home := b.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := OpenWithDeps(home, sec, cat)
	if err != nil {
		b.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	tx, err := st.writeDB.Begin()
	if err != nil {
		b.Fatalf("begin tx: %v", err)
	}
	for i := 0; i < 1000; i++ {
		if _, err := st.appendAuditTx(tx, AuditEntry{
			Action:     "exec",
			OpID:       "op-bench",
			ServerID:   "srv_bench",
			DBName:     "app",
			State:      apperr.StateCommitted,
			SQLSha256:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			DetailJSON: `{"rows":1}`,
		}); err != nil {
			_ = tx.Rollback()
			b.Fatalf("append audit %d: %v", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatalf("commit audit seed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := st.VerifyAuditChainFull()
		if err != nil || !res.Valid || res.ChainLength != 1000 {
			b.Fatalf("verify failed: res=%+v err=%v", res, err)
		}
	}
}

func TestComputeAuditMACGoldenCompatibilityAndListWithStats(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	entry := AuditEntry{
		Seq:        987654321,
		EventID:    "evt-中文-1",
		ObservedAt: "2026-12-05T06:00:00Z",
		Action:     "exec",
		OpID:       "op-1",
		ServerID:   "srv_1",
		DBName:     "app",
		State:      apperr.StateCommitted,
		ErrorCode:  "",
		SQLSha256:  "abc123",
		PrevMAC:    auditGenesis,
		DetailJSON: `{"note":"hello|world"}`,
	}
	mac := hmac.New(sha256.New, key)
	for _, f := range []string{strconv.FormatInt(entry.Seq, 10), entry.EventID, entry.ObservedAt, entry.Action, entry.OpID, entry.ServerID, entry.DBName, entry.State, entry.ErrorCode, entry.SQLSha256, entry.PrevMAC, entry.DetailJSON} {
		_, _ = fmt.Fprintf(mac, "%d:%s|", len(f), f)
	}
	legacy := hex.EncodeToString(mac.Sum(nil))
	if got := computeAuditMAC(key, entry); got != legacy {
		t.Fatalf("computeAuditMAC mismatch: got %q, want %q", got, legacy)
	}

	st, _, _ := openTestStore(t)
	if err := st.InsertOperation(Operation{
		OpID: "op-stats-1", ServerID: "srv_1", Env: "test", DBName: "app",
		Action: "query", SQLText: "SELECT 1", SQLSha256: "s1",
		State: apperr.StateQuerySucceeded, ExecutionOutcome: "completed", TransactionOutcome: "not_started",
	}); err != nil {
		t.Fatalf("insert op: %v", err)
	}
	items1, total1, stats1, err := st.ListOperationsWithStats(50, 0, "", "", "", "")
	if err != nil {
		t.Fatalf("ListOperationsWithStats: %v", err)
	}
	if total1 != int(stats1["total"]) || len(items1) != 1 || stats1["total"] != 1 || stats1["withPages"] != 1 {
		t.Fatalf("ListOperationsWithStats mismatch: total=%d len=%d stats=%v", total1, len(items1), stats1)
	}

	// LIKE wildcard escaping in ListOperationsWithStats
	_, totPct, _, err := st.ListOperationsWithStats(50, 0, "", "", "", "%")
	if err != nil || totPct != 0 {
		t.Fatalf("expected literal %% query to match 0 ops, got total=%d err=%v", totPct, err)
	}
}

func TestAuditKeyMissingWithExistingLogsFailsClosed(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := st.AppendAudit(AuditEntry{Action: "query", ServerID: "srv_1", DBName: "app", State: apperr.StateQuerySucceeded}); err != nil {
		t.Fatalf("append audit: %v", err)
	}
	_ = st.Close()

	// Remove audit HMAC key from secret store and reopen
	_ = sec.Delete(auditKeyRef)
	st2, err := OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer func() { _ = st2.Close() }()

	_, err = st2.VerifyAuditChainFull()
	var ae *apperr.AppError
	if !errors.As(err, &ae) || ae.Code != apperr.CodeAuditChainBroken {
		t.Fatalf("expected AUDIT_CHAIN_BROKEN when key missing with existing logs, got %v", err)
	}
}

func TestIncrementalVerifyStaysIncrementalAcrossNonAuditWrites(t *testing.T) {
	st, _, _ := openTestStore(t)
	for i := 1; i <= 2; i++ {
		if _, err := st.AppendAudit(AuditEntry{
			Action: "query", OpID: fmt.Sprintf("op-inc-keep-%d", i), ServerID: "srv_1", DBName: "app", State: apperr.StateQuerySucceeded,
		}); err != nil {
			t.Fatalf("append audit %d: %v", i, err)
		}
	}
	warm, err := st.VerifyAuditChainIncremental()
	if err != nil || !warm.Valid || warm.HeadSeq != 2 {
		t.Fatalf("warm incremental verify failed: res=%+v err=%v", warm, err)
	}
	// Perform in-process non-audit writes that modify state.db / WAL
	if err := st.InsertOperation(Operation{
		OpID: "op-non-audit-1", ServerID: "srv_1", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "sha1", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
	}); err != nil {
		t.Fatalf("InsertOperation: %v", err)
	}
	if err := st.SaveOperation(Operation{
		OpID: "op-non-audit-1", ServerID: "srv_1", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "sha1", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
	}); err != nil {
		t.Fatalf("SaveOperation: %v", err)
	}
	if err := st.SetSetting("ui_pref", `{"theme":"dark"}`); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	res, err := st.VerifyAuditChainIncremental()
	if err != nil || !res.Valid || !res.Incremental || res.HeadSeq != 2 {
		t.Fatalf("expected incremental verify to stay Valid+Incremental across non-audit writes, got res=%+v err=%v", res, err)
	}
}
