package dbcore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	"github.com/lliangcol/agent-db-tool/internal/sqlanalyze"
)

func TestAnalyzeSQLOfflineAndAdmission(t *testing.T) {
	home := t.TempDir()
	cat := catalog.New(home)
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	srvID, credRef := catalog.DeriveServerIDAndCredRef("development", "127.0.0.1", 3306, "u")
	_ = sec.Set(credRef, "pw")
	if err := cat.Upsert(catalog.ServerSpec{
		ID: srvID, Alias: "dev", Env: "development", Host: "127.0.0.1", Port: 3306,
		User: "u", CredRef: credRef, TLSMode: "none", VerifiedAt: "2026-01-01T00:00:00Z", CatalogDBs: []string{"app"},
	}, ""); err != nil {
		t.Fatalf("cat.Upsert failed: %v", err)
	}
	eng := NewDirectEngine(cat, sec)
	defer eng.Close()

	// 1. Offline SELECT with static findings
	rep, err := eng.AnalyzeSQL(t.Context(), AnalyzeOptions{
		SQL: "SELECT * FROM orders WHERE name LIKE '%foo' ORDER BY id",
	})
	if err != nil {
		t.Fatalf("offline AnalyzeSQL failed: %v", err)
	}
	if rep.Mode != sqlanalyze.ModeStaticOnly || rep.Confidence != sqlanalyze.ConfidenceStaticOnly || rep.RiskLevel != sqlanalyze.RiskHigh {
		t.Fatalf("unexpected offline report: mode=%s conf=%s risk=%s", rep.Mode, rep.Confidence, rep.RiskLevel)
	}
	// Offline UPDATE without WHERE
	repUpd, err := eng.AnalyzeSQL(t.Context(), AnalyzeOptions{SQL: "UPDATE orders SET status = 1"})
	if err != nil || repUpd.CorrectnessRisk != sqlanalyze.RiskHigh {
		t.Fatalf("expected correctness=high for offline UPDATE without WHERE, got rep=%+v err=%v", repUpd, err)
	}

	// 2. Single server/database rejected (no DefaultDB fallback)
	if _, err := eng.AnalyzeSQL(t.Context(), AnalyzeOptions{ServerIDOrAlias: "dev", SQL: "SELECT 1"}); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT when only server is set, got %v", err)
	}
	if _, err := eng.AnalyzeSQL(t.Context(), AnalyzeOptions{Database: "app", SQL: "SELECT 1"}); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT when only database is set, got %v", err)
	}

	// 3. System database denied before connection
	if _, err := eng.AnalyzeSQL(t.Context(), AnalyzeOptions{ServerIDOrAlias: "dev", Database: "mysql", SQL: "SELECT 1"}); err == nil || apperr.AsAppError(err).Code != apperr.CodeSystemDatabaseDenied {
		t.Fatalf("expected SYSTEM_DATABASE_DENIED, got %v", err)
	}

	// 4. Online write/DDL converted to INVALID_ARGUMENT with guidance, while FOR UPDATE / dangerous func preserve native code
	if _, err := eng.AnalyzeSQL(t.Context(), AnalyzeOptions{ServerIDOrAlias: "dev", Database: "app", SQL: "UPDATE orders SET status = 1"}); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for online UPDATE, got %v", err)
	}
	if _, err := eng.AnalyzeSQL(t.Context(), AnalyzeOptions{ServerIDOrAlias: "dev", Database: "app", SQL: "WITH c AS (SELECT 1) DELETE FROM orders WHERE id = 1"}); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for online WITH+DELETE, got %v", err)
	}
	if _, err := eng.AnalyzeSQL(t.Context(), AnalyzeOptions{ServerIDOrAlias: "dev", Database: "app", SQL: "SELECT * FROM orders WHERE id = 1 FOR UPDATE"}); err == nil || apperr.AsAppError(err).Code != apperr.CodeProductionReadOnly {
		t.Fatalf("expected PRODUCTION_READ_ONLY for FOR UPDATE, got %v", err)
	}
	if _, err := eng.AnalyzeSQL(t.Context(), AnalyzeOptions{ServerIDOrAlias: "dev", Database: "app", SQL: "SELECT SLEEP(1)"}); err == nil || apperr.AsAppError(err).Code != apperr.CodeDangerousFunctionDenied {
		t.Fatalf("expected DANGEROUS_FUNCTION_DENIED, got %v", err)
	}

	// 5. Unknown rulesProfile fail-closed
	if _, err := eng.AnalyzeSQL(t.Context(), AnalyzeOptions{SQL: "SELECT 1", RulesProfile: "unknown_prof"}); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for unknown profile, got %v", err)
	}
}

func TestEffectiveCageLimitsDefaults(t *testing.T) {
	execMs, selLim, maxJoin := effectiveCageLimits(&catalog.ServerSpec{})
	if execMs != 10000 || selLim != 500 || maxJoin != 1000000 {
		t.Fatalf("unexpected defaults: execMs=%d selLim=%d maxJoin=%d", execMs, selLim, maxJoin)
	}
}

func TestRunExplainUnderCageMySQLMariaDBTimeoutAndRedaction(t *testing.T) {
	// 1. MariaDB 10-col EXPLAIN (no filtered col)
	dbMaria := sql.OpenDB(&schemaStubConnector{handler: func(q string) (driver.Rows, error) {
		return &matrixRows{
			cols: []string{"id", "select_type", "table", "type", "possible_keys", "key", "key_len", "ref", "rows", "Extra"},
			data: [][]driver.Value{{int64(1), "SIMPLE", "orders", "ALL", "idx_status", nil, nil, nil, int64(50), "Using where"}},
		}, nil
	}})
	defer dbMaria.Close()
	connMaria, err := dbMaria.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer connMaria.Close()

	plan, tainted, lims := runExplainUnderCage(t.Context(), connMaria, nil, 0, "mariadb", "SELECT id FROM orders WHERE status = 1", nil, 10000, nil)
	if !plan.Supported || tainted || len(plan.Rows) != 1 || plan.Rows[0].Filtered != nil {
		t.Fatalf("unexpected MariaDB plan: %+v tainted=%v", plan, tainted)
	}
	if len(lims) == 0 || !strings.Contains(lims[0], "filtered") {
		t.Fatalf("expected filtered limitation for MariaDB, got %v", lims)
	}

	// 2. Param error redaction (must never leak MySQL error message when params non-empty)
	dbErr := sql.OpenDB(&schemaStubConnector{handler: func(q string) (driver.Rows, error) {
		return nil, &mysql.MySQLError{Number: 1054, SQLState: [5]byte{'4', '2', 'S', '2', '2'}, Message: "Unknown column 'SENSITIVE_SECRET_TOKEN' in 'where clause'"}
	}})
	defer dbErr.Close()
	connErr, err := dbErr.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer connErr.Close()

	planErr, taintedErr, limsErr := runExplainUnderCage(t.Context(), connErr, nil, 0, "mysql", "SELECT id FROM orders WHERE col = ?", []any{"SENSITIVE_SECRET_TOKEN"}, 10000, nil)
	if planErr.Supported || taintedErr {
		t.Fatalf("expected unsupported plan and non-tainted conn for 1054, got %+v tainted=%v", planErr, taintedErr)
	}
	for _, l := range limsErr {
		if strings.Contains(l, "SENSITIVE_SECRET_TOKEN") {
			t.Fatalf("parameter error leaked sensitive literal: %q", l)
		}
	}
	if !strings.Contains(planErr.Reason, "mysqlErrno=1054") {
		t.Fatalf("expected mysqlErrno in sanitized reason, got %q", planErr.Reason)
	}

	// 3. Errno 1317 / ErrBadConn / context deadline marks tainted
	if !isTimeoutOrBadConn(context.DeadlineExceeded, nil) {
		t.Fatal("expected DeadlineExceeded to mark tainted")
	}
	if !isTimeoutOrBadConn(nil, &mysql.MySQLError{Number: 1317}) {
		t.Fatal("expected errno 1317 to mark tainted")
	}
	if !isTimeoutOrBadConn(nil, errors.Join(driver.ErrBadConn)) {
		t.Fatal("expected ErrBadConn to mark tainted")
	}
}

func TestCollectTableMetadataTruncationAndCap(t *testing.T) {
	db := sql.OpenDB(&schemaStubConnector{handler: func(q string) (driver.Rows, error) {
		switch {
		case strings.Contains(q, "information_schema.TABLES"):
			return &matrixRows{
				cols: []string{"TABLE_TYPE", "TABLE_ROWS", "DATA_LENGTH", "INDEX_LENGTH"},
				data: [][]driver.Value{{"BASE TABLE", int64(20), int64(16384), int64(8192)}},
			}, nil
		case strings.Contains(q, "information_schema.COLUMNS"):
			return &matrixRows{
				cols: []string{"COLUMN_NAME", "DATA_TYPE", "COLUMN_TYPE", "IS_NULLABLE", "COLUMN_KEY"},
				data: [][]driver.Value{
					{"id", "bigint", "bigint(20)", "NO", "PRI"},
					{"status", "tinyint", "tinyint(4)", "NO", ""},
				},
			}, nil
		case strings.Contains(q, "information_schema.STATISTICS"):
			return &matrixRows{
				cols: []string{"INDEX_NAME", "NON_UNIQUE", "COLUMN_NAME", "INDEX_TYPE", "CARDINALITY"},
				data: [][]driver.Value{{"PRIMARY", int64(0), "id", "BTREE", int64(20)}},
			}, nil
		default:
			return nil, errors.New("unexpected query")
		}
	}})
	defer db.Close()
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// effectiveSelectLimit = 2 => COLUMNS has 2 rows => metadataTruncated = true
	tables, trunc, limitExc, inc, _ := collectTableMetadata(t.Context(), conn, nil, 0, "app", []string{"app"}, []sqlanalyze.TableRef{{Schema: "app", Table: "orders"}}, 10000, 2, false, nil)
	if len(tables) != 1 || !trunc || limitExc || inc {
		t.Fatalf("expected truncated=true, got len=%d trunc=%v limitExc=%v inc=%v", len(tables), trunc, limitExc, inc)
	}
}
