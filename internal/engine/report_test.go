package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/dbcore"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	"github.com/lliangcol/agent-db-tool/internal/store"
	"github.com/lliangcol/agent-db-tool/internal/viz"
)

func newTestEngineForReport(t *testing.T) (*Executor, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("AGENT_DB_HOME", home)
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("OpenWithDeps failed: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ex := NewExecutor(home, st, sec)
	t.Cleanup(ex.Close)
	return ex, home
}

func TestBuildReportAndRenderHTMLFromStore(t *testing.T) {
	ex, _ := newTestEngineForReport(t)
	if err := ex.Catalog.Upsert(catalog.ServerSpec{
		ID: "srv_dev", Alias: "dev", Env: "development", Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "c1", TLSMode: "none",
	}, ""); err != nil {
		t.Fatal(err)
	}

	op1 := store.Operation{
		OpID: "op-orders-1", ServerID: "srv_dev", Env: "development", DBName: "app", Action: "query",
		SQLText: "SELECT id, mobile FROM orders", SQLSha256: "abc", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		StmtColumns: [][]store.ColumnMeta{
			{{Name: "id", Type: "BIGINT"}, {Name: "mobile", Type: "VARCHAR"}},
			{{Name: "cnt", Type: "INT"}},
		},
	}
	pages1 := []store.ResultPage{
		{OpID: op1.OpID, StmtIndex: 0, PageIndex: 0, RowsJSON: `[["9007199254740993","13812345678"]]`},
		{OpID: op1.OpID, StmtIndex: 1, PageIndex: 0, RowsJSON: `[[42]]`},
	}
	if err := ex.Store.FinalizeQuery(op1, pages1, store.AuditEntry{Action: "query", OpID: op1.OpID, ServerID: "srv_dev", State: apperr.StateQuerySucceeded}); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(t.TempDir(), "out.html")
	res, err := ex.RenderHTMLReport(context.Background(), ReportRequest{
		CallerSource:  CallerSourceCLI,
		OperationRefs: []string{"op-orders-1:0"},
		WriteFile:     true,
		OutPath:       outPath,
	})
	if err != nil {
		t.Fatalf("RenderHTMLReport failed: %v", err)
	}
	if !res.Contract.Redacted || res.Contract.Datasets[0].Rows[0][1] != "138****5678" {
		t.Fatalf("expected redacted mobile, got %+v", res.Contract.Datasets[0].Rows)
	}
	if res.Contract.Datasets[0].Rows[0][0] != "9007199254740993" {
		t.Fatalf("expected lossless 64-bit id, got %v", res.Contract.Datasets[0].Rows[0][0])
	}
	if len(res.Contract.Warnings) == 0 {
		t.Fatalf("expected multi-statement warning")
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected output HTML file at %s: %v", outPath, err)
	}

	// Expired pages -> CodePagesExpired
	opExp := op1
	opExp.OpID = "op-expired-1"
	opExp.PagesExpired = true
	if err := ex.Store.FinalizeQuery(opExp, nil, store.AuditEntry{Action: "query", OpID: opExp.OpID, ServerID: "srv_dev", State: apperr.StateQuerySucceeded}); err != nil {
		t.Fatal(err)
	}
	if _, err := ex.BuildReport(context.Background(), ReportRequest{CallerSource: CallerSourceCLI, OperationRefs: []string{"op-expired-1"}}); apperr.AsAppError(err).Code != apperr.CodePagesExpired {
		t.Fatalf("expected PAGES_EXPIRED, got %v", err)
	}
}

func TestReportProdRedactLockAndAuditFailClosed(t *testing.T) {
	ex, _ := newTestEngineForReport(t)
	if err := ex.Catalog.Upsert(catalog.ServerSpec{
		ID: "srv_prod", Alias: "prod", Env: "production", Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "c1", TLSMode: "none", AllowProdNonSSL: true,
	}, ""); err != nil {
		t.Fatal(err)
	}
	opProd := store.Operation{
		OpID: "op-prod-1", ServerID: "srv_prod", Env: "production", DBName: "app", Action: "query",
		SQLText: "SELECT id, mobile FROM users", SQLSha256: "xyz", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		StmtColumns: [][]store.ColumnMeta{{{Name: "id", Type: "BIGINT"}, {Name: "mobile", Type: "VARCHAR"}}},
	}
	if err := ex.Store.FinalizeQuery(opProd, []store.ResultPage{
		{OpID: opProd.OpID, StmtIndex: 0, PageIndex: 0, RowsJSON: `[[1,"13800001111"]]`},
	}, store.AuditEntry{Action: "query", OpID: opProd.OpID, ServerID: "srv_prod", State: apperr.StateQuerySucceeded}); err != nil {
		t.Fatal(err)
	}

	boolFalse := false
	outPath := filepath.Join(t.TempDir(), "should_not_exist.html")
	_, err := ex.RenderHTMLReport(context.Background(), ReportRequest{
		CallerSource:   CallerSourceCLI,
		OperationRefs:  []string{"op-prod-1"},
		Redact:         &boolFalse,
		ConfirmNonProd: true,
		WriteFile:      true,
		OutPath:        outPath,
	})
	if apperr.AsAppError(err).Code != apperr.CodePolicyRejected {
		t.Fatalf("expected POLICY_REJECTED on prod redact=false, got %v", err)
	}
	if _, sErr := os.Stat(outPath); !os.IsNotExist(sErr) {
		t.Fatalf("expected no file written on policy rejection")
	}

	// MCP/UI inline dataset with redact=false must be rejected
	_, err = ex.BuildReport(context.Background(), ReportRequest{
		CallerSource: CallerSourceMCP,
		Datasets: []viz.DatasetSource{{
			Alias: "inline", Columns: []viz.ColumnMeta{{Name: "mobile", Type: "VARCHAR"}}, Rows: [][]any{{"13800001111"}},
		}},
		Redact: &boolFalse,
	})
	if apperr.AsAppError(err).Code != apperr.CodePolicyRejected {
		t.Fatalf("expected POLICY_REJECTED for inline MCP redact=false, got %v", err)
	}

	// Close store to simulate audit append failure -> fail-closed on prod
	_ = ex.Store.Close()
	_, err = ex.RenderHTMLReport(context.Background(), ReportRequest{
		CallerSource:  CallerSourceCLI,
		OperationRefs: []string{"op-prod-1"},
		WriteFile:     true,
		OutPath:       outPath,
	})
	if err == nil {
		t.Fatalf("expected fail-closed error when store/audit fails")
	}
	if _, sErr := os.Stat(outPath); !os.IsNotExist(sErr) {
		t.Fatalf("expected no file written when audit fails")
	}
}

func TestValidateExportTargetHTMLAndUNC(t *testing.T) {
	ex, _ := newTestEngineForReport(t)
	// UNC mixed slash rejected
	for _, bad := range []string{`\\server\share\a.html`, `/\server\share\a.html`, `//server/share/a.html`, `\\?\C:\a.html`} {
		if _, _, _, err := ex.validateExportTargetWithRedact(bad, ExportFormatHTML, 0, false, false); apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
			t.Fatalf("expected UNC/device rejection for %q, got %v", bad, err)
		}
	}
	// HTML default maxRows=500, >2000 rejected
	dst := filepath.Join(t.TempDir(), "r.html")
	_, fmtOut, maxR, err := ex.validateExportTargetWithRedact(dst, "html", 0, false, false)
	if err != nil || fmtOut != ExportFormatHTML || maxR != DefaultHTMLMaxRows {
		t.Fatalf("expected html default maxRows=500, got fmt=%s maxR=%d err=%v", fmtOut, maxR, err)
	}
	if _, _, _, err := ex.validateExportTargetWithRedact(dst, "html", 2001, false, false); apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected >2000 rejected for html, got %v", err)
	}
	if _, _, _, err := ex.validateExportTargetWithRedact(filepath.Join(t.TempDir(), "r.txt"), "html", 10, false, false); !strings.Contains(err.Error(), ".html") {
		t.Fatalf("expected .html ext check, got %v", err)
	}
	// CSV rejects explicit --redact
	if _, _, _, err := ex.validateExportTargetWithRedact(filepath.Join(t.TempDir(), "r.csv"), "csv", 10, false, true); apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected csv to reject explicit --redact, got %v", err)
	}
}

func TestRenderReportForMCPGuards(t *testing.T) {
	ex, _ := newTestEngineForReport(t)
	res, err := ex.RenderReportForMCP(context.Background(), map[string]any{
		"datasets": []any{
			map[string]any{
				"alias":   "u",
				"columns": []any{"id", "mobile"},
				"rows":    []any{[]any{int64(9007199254740993), "13812345678"}},
			},
		},
		"fileName": "order_trace.html",
	})
	if err != nil {
		t.Fatalf("RenderReportForMCP failed: %v", err)
	}
	outPath, _ := res["path"].(string)
	if outPath == "" || !strings.HasSuffix(outPath, ".html") {
		t.Fatalf("expected sandbox html path, got %v", res)
	}
	if _, hasHTML := res["html"]; hasHTML {
		t.Fatal("MCP response must never include raw HTML")
	}

	// Traversal fileName rejected
	if _, err := ex.RenderReportForMCP(context.Background(), map[string]any{
		"datasets": []any{map[string]any{"alias": "u", "columns": []any{"id"}, "rows": []any{[]any{1}}}},
		"fileName": "../evil.html",
	}); apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for traversal fileName, got %v", err)
	}

	// Inline redact=false rejected
	if _, err := ex.RenderReportForMCP(context.Background(), map[string]any{
		"datasets": []any{map[string]any{"alias": "u", "columns": []any{"id"}, "rows": []any{[]any{1}}}},
		"redact":   false,
	}); apperr.AsAppError(err).Code != apperr.CodePolicyRejected {
		t.Fatalf("expected POLICY_REJECTED for inline redact=false, got %v", err)
	}

	// Mutual exclusion: both top-level datasets and viewSpec.datasets
	if _, err := ex.RenderReportForMCP(context.Background(), map[string]any{
		"datasets": []any{map[string]any{"alias": "u", "columns": []any{"id"}, "rows": []any{[]any{1}}}},
		"viewSpec": map[string]any{"datasets": []any{map[string]any{"alias": "v", "columns": []any{"id"}, "rows": []any{[]any{2}}}}},
	}); apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for mutually exclusive datasets, got %v", err)
	}

	// Negative maxRows rejected
	if _, err := ex.RenderReportForMCP(context.Background(), map[string]any{
		"datasets": []any{map[string]any{"alias": "u", "columns": []any{"id"}, "rows": []any{[]any{1}}}},
		"maxRows":  -5,
	}); apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for negative maxRows, got %v", err)
	}
}

func TestResolveReportOutputPathGuards(t *testing.T) {
	ex, home := newTestEngineForReport(t)
	inlineDS := []viz.DatasetSource{{Alias: "u", Columns: []viz.ColumnMeta{{Name: "id", Type: "INT"}}, Rows: [][]any{{1}}}}

	existing := filepath.Join(t.TempDir(), "exist.html")
	if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	badOutPaths := []string{
		`\\server\share\r.html`,
		`/\server\share\r.html`,
		filepath.Join(home, "leak.html"),
		filepath.Join(t.TempDir(), "bad.txt"),
		existing, // overwrite=false
	}
	for _, p := range badOutPaths {
		if _, err := ex.RenderHTMLReport(context.Background(), ReportRequest{
			CallerSource: CallerSourceCLI,
			Datasets:     inlineDS,
			WriteFile:    true,
			OutPath:      p,
		}); apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
			t.Fatalf("expected INVALID_ARGUMENT for OutPath=%q, got %v", p, err)
		}
	}
}

func TestBuildReportAutoInfersAliasesLinksTimelineAndLoadRelation(t *testing.T) {
	ex, _ := newTestEngineForReport(t)
	if err := ex.Catalog.Upsert(catalog.ServerSpec{
		ID: "srv_dev", Alias: "dev", Env: "development", Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "c1", TLSMode: "none",
	}, ""); err != nil {
		t.Fatal(err)
	}

	if got := inferPrimaryTableFromSQL("/* c */ SELECT id FROM `shop`.`orders` WHERE 1=1"); got != "shop.orders" {
		t.Fatalf("unexpected inferred table: %q", got)
	}
	if got := inferPrimaryTableFromSQL("SELECT * FROM (SELECT 1) t"); got != "" {
		t.Fatalf("expected empty table for subquery, got %q", got)
	}
	if got := inferTimeColFromColumns([]viz.ColumnMeta{{Name: "id", Type: "BIGINT"}, {Name: "created_at", Type: "DATETIME"}}); got != "created_at" {
		t.Fatalf("unexpected inferred timeCol: %q", got)
	}

	op1 := store.Operation{
		OpID: "op-ord-auto", ServerID: "srv_dev", Env: "development", DBName: "shop", Action: "query",
		SQLText: "SELECT id, created_at FROM orders", SQLSha256: "h1", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		StmtColumns: [][]store.ColumnMeta{{{Name: "id", Type: "BIGINT"}, {Name: "created_at", Type: "DATETIME"}}},
	}
	op2 := store.Operation{
		OpID: "op-pay-auto", ServerID: "srv_dev", Env: "development", DBName: "shop", Action: "query",
		SQLText: "SELECT id, order_id, paid_at FROM payments", SQLSha256: "h2", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		StmtColumns: [][]store.ColumnMeta{{{Name: "id", Type: "BIGINT"}, {Name: "order_id", Type: "BIGINT"}, {Name: "paid_at", Type: "DATETIME"}}},
	}
	if err := ex.Store.FinalizeQuery(op1, []store.ResultPage{{OpID: op1.OpID, StmtIndex: 0, PageIndex: 0, RowsJSON: `[[101,"2026-12-17T10:00:00Z"]]`}}, store.AuditEntry{Action: "query", OpID: op1.OpID, ServerID: "srv_dev", State: apperr.StateQuerySucceeded}); err != nil {
		t.Fatal(err)
	}
	if err := ex.Store.FinalizeQuery(op2, []store.ResultPage{{OpID: op2.OpID, StmtIndex: 0, PageIndex: 0, RowsJSON: `[[201,101,"2026-12-17T10:05:00Z"]]`}}, store.AuditEntry{Action: "query", OpID: op2.OpID, ServerID: "srv_dev", State: apperr.StateQuerySucceeded}); err != nil {
		t.Fatal(err)
	}

	res, err := ex.BuildReport(context.Background(), ReportRequest{
		CallerSource:  CallerSourceUI,
		OperationRefs: []string{op1.OpID, op2.OpID},
	})
	if err != nil {
		t.Fatalf("BuildReport failed: %v", err)
	}
	if len(res.Contract.Datasets) != 2 || res.Contract.Datasets[0].Alias != "orders" || res.Contract.Datasets[1].Alias != "payments" {
		t.Fatalf("expected auto-inferred aliases orders/payments, got %+v", res.Contract.Datasets)
	}
	if len(res.Contract.Links) != 1 || res.Contract.Links[0].From != "orders" || res.Contract.Links[0].To != "payments" || !res.Contract.Links[0].Inferred {
		t.Fatalf("expected inferred L3 link orders->payments, got %+v", res.Contract.Links)
	}
	if !res.Contract.Timeline.Enabled || len(res.Contract.Timeline.Events) != 2 {
		t.Fatalf("expected auto-inferred timeline with 2 events, got %+v", res.Contract.Timeline)
	}

	// Import and LoadRelation
	relFile := filepath.Join(t.TempDir(), "rel.json")
	if err := os.WriteFile(relFile, []byte(`{"links":[{"from":"orders","fromCol":"id","to":"payments","toCol":"order_id"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ex.ImportRelation("order_pay", relFile, false); err != nil {
		t.Fatalf("ImportRelation failed: %v", err)
	}
	rel, err := ex.LoadRelation("order_pay")
	if err != nil || len(rel.Links) != 1 || rel.Links[0].From != "orders" {
		t.Fatalf("LoadRelation unexpected: rel=%+v err=%v", rel, err)
	}
	if _, err := ex.LoadRelation("missing_rel"); apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for missing relation, got %v", err)
	}
}

func TestCollectL2ForeignKeysSkipsSingleAndCrossServerAndShortCircuitsOnConnFail(t *testing.T) {
	ctx := context.Background()

	t.Run("single dataset skipped", func(t *testing.T) {
		calls := 0
		var warns []string
		fks := collectL2ForeignKeysWith(ctx, []viz.DatasetInput{
			{ServerID: "srv_a", DBName: "shop", Source: viz.DatasetSource{Table: "shop.orders"}},
		}, &warns, func(context.Context, InspectOptions) (map[string]any, error) {
			calls++
			return nil, nil
		})
		if calls != 0 || len(warns) != 0 || len(fks) != 0 {
			t.Fatalf("expected no calls/warns/fks, got calls=%d warns=%v fks=%v", calls, warns, fks)
		}
	})

	t.Run("cross server skipped", func(t *testing.T) {
		calls := 0
		var warns []string
		fks := collectL2ForeignKeysWith(ctx, []viz.DatasetInput{
			{ServerID: "srv_a", DBName: "shop", Source: viz.DatasetSource{Table: "shop.orders"}},
			{ServerID: "srv_b", DBName: "shop", Source: viz.DatasetSource{Table: "shop.payments"}},
		}, &warns, func(context.Context, InspectOptions) (map[string]any, error) {
			calls++
			return nil, nil
		})
		if calls != 0 || len(warns) != 0 || len(fks) != 0 {
			t.Fatalf("expected no calls/warns/fks, got calls=%d warns=%v fks=%v", calls, warns, fks)
		}
	})

	t.Run("same server short-circuits on connection failed with deadline", func(t *testing.T) {
		calls := 0
		sawDeadline := false
		var warns []string
		fks := collectL2ForeignKeysWith(ctx, []viz.DatasetInput{
			{ServerID: "srv_a", DBName: "shop", Source: viz.DatasetSource{Table: "shop.orders"}},
			{ServerID: "srv_a", DBName: "shop", Source: viz.DatasetSource{Table: "shop.payments"}},
		}, &warns, func(callCtx context.Context, _ InspectOptions) (map[string]any, error) {
			calls++
			if _, ok := callCtx.Deadline(); ok {
				sawDeadline = true
			}
			return nil, apperr.New(apperr.CodeConnectionFailed, "dial timeout", 4)
		})
		if calls != 1 {
			t.Fatalf("expected 1 call due to short-circuit, got %d", calls)
		}
		if !sawDeadline {
			t.Fatalf("expected call context to carry a deadline")
		}
		if len(warns) != 1 || len(fks) != 0 {
			t.Fatalf("expected 1 warning and 0 fks, got warns=%v fks=%v", warns, fks)
		}
	})

	t.Run("same server collects foreign keys for unique tables", func(t *testing.T) {
		calls := 0
		var warns []string
		fks := collectL2ForeignKeysWith(ctx, []viz.DatasetInput{
			{ServerID: "srv_a", DBName: "shop", Source: viz.DatasetSource{Table: "shop.orders"}},
			{ServerID: "srv_a", DBName: "shop", Source: viz.DatasetSource{Table: "shop.payments"}},
		}, &warns, func(_ context.Context, opts InspectOptions) (map[string]any, error) {
			calls++
			if opts.Table == "payments" {
				return map[string]any{
					"matches": []dbcore.TableDesc{
						{
							Database: "shop",
							Table:    "payments",
							ForeignKeys: []dbcore.ForeignKeyDesc{
								{
									ConstraintName:    "fk_pay_order",
									Columns:           []string{"order_id"},
									ReferencedSchema:  "shop",
									ReferencedTable:   "orders",
									ReferencedColumns: []string{"id"},
								},
							},
						},
					},
				}, nil
			}
			return map[string]any{"matches": []dbcore.TableDesc{{Database: "shop", Table: opts.Table}}}, nil
		})
		if calls != 2 || len(warns) != 0 || len(fks) != 1 {
			t.Fatalf("expected 2 calls, 0 warns, 1 fk, got calls=%d warns=%v fks=%+v", calls, warns, fks)
		}
		if fks[0].ServerID != "srv_a" || fks[0].ConstraintName != "fk_pay_order" || fks[0].ReferencedTable != "orders" {
			t.Fatalf("unexpected fk: %+v", fks[0])
		}
	})
}
