package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	"github.com/lliangcol/agent-db-tool/internal/sqlanalyze"
	"github.com/lliangcol/agent-db-tool/internal/store"
)

func TestRuleLoaderAndValidation(t *testing.T) {
	home := t.TempDir()
	loader := NewRuleLoader(home)

	// 1. Missing default sql-rules.json falls back to built-in default
	rs, err := loader("")
	if err != nil || rs.Profile != "default" {
		t.Fatalf("expected built-in default rule set, got rs=%+v err=%v", rs, err)
	}
	// Missing default with unknown profile fails closed
	if _, err := loader("custom"); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for unknown profile when default file missing, got %v", err)
	}

	// 2. Corrupted default sql-rules.json fails closed (never falls back silently)
	defPath := filepath.Join(home, "sql-rules.json")
	if err := os.WriteFile(defPath, []byte(`{"bad_field": "SECRET_TOKEN"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loader(""); err == nil || strings.Contains(err.Error(), "SECRET_TOKEN") {
		t.Fatalf("expected fail-closed without echoing content, got %v", err)
	}

	// 3. Valid multi-profile rules file
	validCfg := `{"profiles":{"prod":{"rules":{"NO_SELECT_STAR":{"severity":"high"}}}}}`
	if err := os.WriteFile(defPath, []byte(validCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	rsProd, err := loader("prod")
	if err != nil || rsProd.Profile != "prod" || rsProd.Rules[sqlanalyze.RuleNoSelectStar].Severity != sqlanalyze.RiskHigh {
		t.Fatalf("unexpected prod rule set: rs=%+v err=%v", rsProd, err)
	}

	// 4. Explicit missing --rules fails closed
	if _, err := LoadRuleSetFromFile(filepath.Join(home, "missing.json"), ""); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for missing explicit file, got %v", err)
	}

	// 5. > 64 KiB -> CodeInputBudget
	bigPath := filepath.Join(home, "big-rules.json")
	if err := os.WriteFile(bigPath, make([]byte, 64*1024+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRuleSetFromFile(bigPath, ""); err == nil || apperr.AsAppError(err).Code != apperr.CodeInputBudget {
		t.Fatalf("expected INPUT_BUDGET for >64KiB file, got %v", err)
	}

	// 6. UNC path rejected
	if _, err := LoadRuleSetFromFile(`\\server\share\rules.json`, ""); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for UNC path, got %v", err)
	}

	// 7. Symlink rejected (when supported)
	if runtime.GOOS != "windows" {
		symPath := filepath.Join(home, "sym-rules.json")
		if err := os.Symlink(defPath, symPath); err == nil {
			if _, err := LoadRuleSetFromFile(symPath, ""); err == nil || apperr.AsAppError(err).Code != apperr.CodePrivateRootInvalid {
				t.Fatalf("expected PRIVATE_ROOT_INVALID for symlink, got %v", err)
			}
		}
	}
}

func TestExecutorAnalyzeSQLAuditRedactionAndFallback(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	exec := NewExecutor(home, st, sec)
	t.Cleanup(exec.Close)
	// Also verify fallback when Core.RuleLoader is nil
	exec.Core.RuleLoader = nil

	secretSQL := "SELECT * FROM users WHERE secret_col LIKE '%SENSITIVE_VALUE_123'"
	rep, err := exec.AnalyzeSQL(t.Context(), AnalyzeOptions{
		SQL:    secretSQL,
		Params: nil,
	})
	if err != nil {
		t.Fatalf("Executor.AnalyzeSQL failed: %v", err)
	}
	if rep.RiskLevel != sqlanalyze.RiskHigh {
		t.Fatalf("expected high risk, got %s", rep.RiskLevel)
	}

	// Verify audit chain intact and sanitized entry written, with 0 operations written
	ver, err := st.VerifyAuditChainFull()
	if err != nil || !ver.Valid {
		t.Fatalf("VerifyAuditChainFull failed: ver=%+v err=%v", ver, err)
	}
	ops, total, _, err := st.ListOperationsWithStats(10, 0, "", "", "", "")
	if err != nil || total != 0 || len(ops) != 0 {
		t.Fatalf("expected 0 operations for analyze, got total=%d len=%d err=%v", total, len(ops), err)
	}
	audits, err := st.ListAuditEntries(10)
	if err != nil || len(audits) == 0 {
		t.Fatalf("ListAuditEntries failed: len=%d err=%v", len(audits), err)
	}
	last := audits[len(audits)-1]
	if last.Action != "analyze" || last.State != apperr.StateValidated || last.SQLSha256 == "" {
		t.Fatalf("unexpected audit entry: %+v", last)
	}
	if strings.Contains(last.DetailJSON, "SENSITIVE_VALUE_123") || strings.Contains(last.DetailJSON, "SELECT *") {
		t.Fatalf("audit DetailJSON leaked raw SQL or literal: %s", last.DetailJSON)
	}
	var det map[string]any
	if err := json.Unmarshal([]byte(last.DetailJSON), &det); err != nil {
		t.Fatalf("invalid DetailJSON: %v", err)
	}
	if det["mode"] != sqlanalyze.ModeStaticOnly || det["riskLevel"] != sqlanalyze.RiskHigh {
		t.Fatalf("unexpected DetailJSON fields: %+v", det)
	}
}
