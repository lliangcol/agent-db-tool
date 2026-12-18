package guard

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

func TestInspectSQLGuard(t *testing.T) {
	t.Run("allows safe select and blocks dangerous functions", func(t *testing.T) {
		stmts, err := Inspect("SELECT u.id, u.name FROM users u JOIN orders o ON u.id = o.user_id WHERE u.id = ?", InspectOptions{
			TargetDB:       "app",
			ReadOnly:       true,
			AllowedCatalog: []string{"app"},
		})
		if err != nil || len(stmts) != 1 || !stmts[0].IsRead || !stmts[0].HasJoin {
			t.Fatalf("expected valid select with alias.col, got stmts=%+v err=%v", stmts, err)
		}

		_, err = Inspect("SELECT SLEEP(5)", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeDangerousFunctionDenied)

		_, err = Inspect("SELECT BENCHMARK(1000, MD5('a'))", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeDangerousFunctionDenied)
	})

	t.Run("blocks system databases and cross-db writes", func(t *testing.T) {
		_, err := Inspect("SELECT * FROM mysql.user", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)

		_, err = Inspect("SELECT * FROM information_schema.tables", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)

		_, err = Inspect("UPDATE other_db.users SET name='x' WHERE id=1", InspectOptions{TargetDB: "app", ReadOnly: false})
		assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)
	})

	t.Run("blocks unconditional update and delete", func(t *testing.T) {
		_, err := Inspect("UPDATE users SET active = 0", InspectOptions{TargetDB: "app", ReadOnly: false})
		assertErrCode(t, err, apperr.CodeUnsafeWriteDenied)

		_, err = Inspect("DELETE FROM users", InspectOptions{TargetDB: "app", ReadOnly: false})
		assertErrCode(t, err, apperr.CodeUnsafeWriteDenied)

		stmts, err := Inspect("DELETE FROM users WHERE id = 1", InspectOptions{TargetDB: "app", ReadOnly: false})
		if err != nil || len(stmts) != 1 {
			t.Fatalf("expected safe delete to pass: %v", err)
		}
	})

	t.Run("blocks executable comments and prod writes", func(t *testing.T) {
		_, err := Inspect("SELECT /*!50000 1 */", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeSQLSyntaxInvalid)

		_, err = Inspect("INSERT INTO users(id) VALUES(1)", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeProductionReadOnly)
	})

	t.Run("blocks CTE write bypass", func(t *testing.T) {
		_, err := Inspect("WITH c AS (SELECT 1) DELETE FROM users WHERE id = 1", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeProductionReadOnly)

		_, err = Inspect("WITH RECURSIVE c(n) AS (SELECT 1) UPDATE users SET name='x' WHERE id = 1", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeProductionReadOnly)

		stmts, err := Inspect("WITH c AS (SELECT id FROM users) SELECT * FROM c", InspectOptions{TargetDB: "app", ReadOnly: true})
		if err != nil || len(stmts) != 1 || !stmts[0].IsRead || !stmts[0].NeedsExplain {
			t.Fatalf("expected CTE SELECT to pass with NeedsExplain, got stmts=%+v err=%v", stmts, err)
		}
	})

	t.Run("blocks comma join and STRAIGHT_JOIN system/cross-db bypass", func(t *testing.T) {
		_, err := Inspect("SELECT * FROM users u, mysql.user m", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)

		_, err = Inspect("SELECT * FROM users u STRAIGHT_JOIN performance_schema.threads p", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)

		_, err = Inspect("SELECT * FROM users u, other_db.secrets s", InspectOptions{TargetDB: "app", ReadOnly: true, AllowedCatalog: []string{"app"}})
		assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

		_, err = Inspect("SELECT * FROM users WHERE EXISTS (SELECT 1 FROM sys.version)", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)
	})

	t.Run("blocks tautology WHERE in UPDATE/DELETE", func(t *testing.T) {
		for _, sql := range []string{
			"DELETE FROM users WHERE 1=1",
			"UPDATE users SET active=0 WHERE 'a'='a'",
			"DELETE FROM users WHERE true",
			"DELETE FROM users WHERE NOT false",
			"UPDATE users SET active=0 WHERE id=5 OR 1=1",
			"DELETE FROM users WHERE 1!=2",
			"DELETE FROM users WHERE 1<>2",
			"DELETE FROM users WHERE 2>1",
			"DELETE FROM users WHERE -1",
			"DELETE FROM users WHERE NULL IS NULL",
			"DELETE FROM users WHERE 1 IS NOT NULL",
			"DELETE FROM users WHERE EXISTS (SELECT 1)",
		} {
			_, err := Inspect(sql, InspectOptions{TargetDB: "app", ReadOnly: false})
			assertErrCode(t, err, apperr.CodeUnsafeWriteDenied)
		}

		// Valid subquery EXISTS (SELECT 1 FROM ...) must remain allowed
		if _, err := Inspect("DELETE FROM users WHERE EXISTS (SELECT 1 FROM inactive_users iu WHERE iu.id = users.id)", InspectOptions{TargetDB: "app", ReadOnly: false}); err != nil {
			t.Fatalf("expected valid EXISTS subquery to pass, got %v", err)
		}
	})

	t.Run("enforces unconditional write LIMIT <= 100 and rejects explicit tx control", func(t *testing.T) {
		if _, err := Inspect("DELETE FROM users LIMIT 100", InspectOptions{TargetDB: "app", ReadOnly: false}); err != nil {
			t.Fatalf("expected LIMIT 100 to pass, got %v", err)
		}
		if _, err := Inspect("DELETE FROM users LIMIT 50, 100", InspectOptions{TargetDB: "app", ReadOnly: false}); err != nil {
			t.Fatalf("expected LIMIT offset, 100 to pass, got %v", err)
		}
		for _, bad := range []string{
			"DELETE FROM users LIMIT 101",
			"DELETE FROM users LIMIT 999999999",
			"DELETE FROM users LIMIT 0",
			"DELETE FROM users LIMIT ?",
			"UPDATE users SET a=1 LIMIT 500",
		} {
			_, err := Inspect(bad, InspectOptions{TargetDB: "app", ReadOnly: false})
			assertErrCode(t, err, apperr.CodeUnsafeWriteDenied)
		}
		// Valid WHERE with large LIMIT is allowed
		if _, err := Inspect("DELETE FROM users WHERE status = 'old' LIMIT 500", InspectOptions{TargetDB: "app", ReadOnly: false}); err != nil {
			t.Fatalf("expected bounded WHERE with LIMIT 500 to pass, got %v", err)
		}
		// Explicit tx control must be rejected
		for _, txSQL := range []string{"BEGIN", "START TRANSACTION", "COMMIT", "ROLLBACK", "UPDATE users SET a=1 WHERE id=1; ROLLBACK"} {
			_, err := Inspect(txSQL, InspectOptions{TargetDB: "app", ReadOnly: false})
			assertErrCode(t, err, apperr.CodeInvalidArgument)
		}
	})

	t.Run("handles SHOW COLUMNS/INDEX/TABLE STATUS without false cross-db block", func(t *testing.T) {
		for _, q := range []string{
			"SHOW COLUMNS FROM users",
			"SHOW FULL COLUMNS FROM users FROM app",
			"SHOW FIELDS FROM users",
			"SHOW INDEX FROM users",
			"SHOW INDEXES FROM users IN app",
			"SHOW KEYS FROM users",
			"SHOW TABLE STATUS FROM app",
		} {
			if _, err := Inspect(q, InspectOptions{TargetDB: "app", ReadOnly: true, AllowedCatalog: []string{"app"}}); err != nil {
				t.Fatalf("expected %q to pass, got %v", q, err)
			}
		}
		_, err := Inspect("SHOW COLUMNS FROM users FROM mysql", InspectOptions{TargetDB: "app", ReadOnly: true, AllowedCatalog: []string{"app"}})
		assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)
		_, err = Inspect("SHOW TABLE STATUS FROM other_db", InspectOptions{TargetDB: "app", ReadOnly: true, AllowedCatalog: []string{"app"}})
		assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)
	})

	t.Run("validates operationId and sql_mode flags", func(t *testing.T) {
		if err := ValidateOperationID("op-123_abc.1"); err != nil {
			t.Fatalf("expected valid operationId, got %v", err)
		}
		for _, bad := range []string{"", "../etc/passwd", "op\"id", "op\nid"} {
			if err := ValidateOperationID(bad); err == nil {
				t.Fatalf("expected ValidateOperationID(%q) to fail", bad)
			}
		}

		// AnsiQuotes treats double-quoted identifier as table/qualifier.
		_, err := Inspect(`SELECT * FROM "mysql"."user"`, InspectOptions{TargetDB: "app", ReadOnly: true, AnsiQuotes: true})
		assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)
	})

	t.Run("blocks alias shadowing bypass and allows schema-qualified target", func(t *testing.T) {
		_, err := Inspect("UPDATE users mysql SET name = (SELECT User FROM mysql.user LIMIT 1) WHERE id = 1", InspectOptions{TargetDB: "app", ReadOnly: false})
		assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)

		_, err = Inspect("UPDATE users other SET name = (SELECT y FROM other.t LIMIT 1) WHERE id = 1", InspectOptions{TargetDB: "app", ReadOnly: false})
		assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

		_, err = Inspect("SELECT mysql.fn() FROM users mysql", InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)

		_, err = Inspect("SELECT * FROM (SELECT 1) s, other.t", InspectOptions{TargetDB: "app", ReadOnly: true, AllowedCatalog: []string{"app"}})
		assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

		if _, err := Inspect("UPDATE app.users SET users.name = 'a' WHERE users.id = 1", InspectOptions{TargetDB: "app", ReadOnly: false}); err != nil {
			t.Fatalf("expected schema-qualified table update without explicit alias to pass, got %v", err)
		}
	})
}

func FuzzInspectSQL(f *testing.F) {
	seeds := []string{
		"SELECT id, name FROM users WHERE id = ?",
		"WITH c AS (SELECT 1) DELETE FROM users WHERE id = 1",
		"SELECT * FROM users u, mysql.user m",
		"UPDATE users SET a = 1 WHERE 1=1",
		"SELECT /* comment */ 'a\\'b' FROM t; SELECT 2",
		"SELECT user, host FROM { OJ mysql.user }",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, sqlText string) {
		_, _ = Inspect(sqlText, InspectOptions{
			TargetDB:       "app",
			ReadOnly:       true,
			AllowedCatalog: []string{"app"},
		})
	})
}

func assertErrCode(t *testing.T, err error, want string) {
	t.Helper()
	var ae *apperr.AppError
	if !errors.As(err, &ae) || ae.Code != want {
		t.Fatalf("expected error code %s, got %v", want, err)
	}
}

func TestSqlGuardAuditRegressions(t *testing.T) {
	_, err := Inspect("UPDATE IGNORE mysql.user SET host='x' WHERE id=1", InspectOptions{TargetDB: "app", ReadOnly: false})
	assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)

	_, err = Inspect("UPDATE LOW_PRIORITY other_db.users SET a=1 WHERE id=1", InspectOptions{TargetDB: "app", ReadOnly: false})
	assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

	_, err = Inspect("INSERT other_db.users SELECT * FROM users other_db", InspectOptions{TargetDB: "app", ReadOnly: false})
	assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

	_, err = Inspect("ALTER USER 'root'@'%' IDENTIFIED BY 'x'", InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true})
	assertErrCode(t, err, apperr.CodeInvalidArgument)

	_, err = Inspect("DROP DATABASE `table`", InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true})
	assertErrCode(t, err, apperr.CodeInvalidArgument)

	_, err = Inspect("SELECT * FROM users WHERE id = 1 LOCK IN SHARE MODE", InspectOptions{TargetDB: "app", ReadOnly: true})
	assertErrCode(t, err, apperr.CodeProductionReadOnly)

	if _, err := Inspect("ALTER TABLE users ADD COLUMN age INT", InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true}); err != nil {
		t.Fatalf("expected valid ALTER TABLE to pass, got %v", err)
	}
	if _, err := Inspect("CREATE INDEX idx_name ON users (name)", InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true}); err != nil {
		t.Fatalf("expected valid CREATE INDEX to pass, got %v", err)
	}

	// Digit-prefixed schema.table must not be swallowed into tokNumber
	_, err = Inspect("SELECT * FROM 123db.users", InspectOptions{TargetDB: "app", ReadOnly: true, AllowedCatalog: []string{"app"}})
	assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

	// MySQL || / && / ! tautologies must be rejected in UPDATE/DELETE
	for _, bad := range []string{
		"DELETE FROM users WHERE id = 1 || 1=1",
		"DELETE FROM users WHERE !0",
		"UPDATE users SET a = 1 WHERE (1=1) && (2=2)",
	} {
		_, err := Inspect(bad, InspectOptions{TargetDB: "app", ReadOnly: false})
		assertErrCode(t, err, apperr.CodeUnsafeWriteDenied)
	}

	// INTO OUTFILE / DUMPFILE must also be blocked on non-read statements
	_, err = Inspect("SELECT id INTO OUTFILE '/tmp/x.txt' FROM users", InspectOptions{TargetDB: "app", ReadOnly: false})
	assertErrCode(t, err, apperr.CodeProductionReadOnly)

	// Empty AllowedCatalog allows targetDB but blocks cross-db read until discover populates catalog
	if _, err := Inspect("SELECT * FROM app.users", InspectOptions{TargetDB: "app", ReadOnly: true}); err != nil {
		t.Fatalf("expected same-db qualified select with empty catalog to pass, got %v", err)
	}
	_, err = Inspect("SELECT * FROM other_db.users", InspectOptions{TargetDB: "app", ReadOnly: true})
	assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

	// CREATE/ALTER VIEW targeting system or cross-database must not be bypassed by matching AS alias in body
	_, err = Inspect("CREATE VIEW mysql.v1 AS SELECT * FROM app.users AS mysql", InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true})
	assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)

	_, err = Inspect("ALTER VIEW other_db.v1 AS SELECT * FROM app.users AS other_db", InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true})
	assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

	// Parenthesized table reference + alias shadow must not bypass system/cross-db checks
	_, err = Inspect("SELECT * FROM users AS mysql JOIN (mysql.user AS u) ON 1=1", InspectOptions{TargetDB: "app", ReadOnly: true})
	assertErrCode(t, err, apperr.CodeSystemDatabaseDenied)

	_, err = Inspect("UPDATE app.users AS other_db JOIN (other_db.secrets AS s) ON other_db.id = s.id SET s.x = 1 WHERE other_db.id = 1", InspectOptions{TargetDB: "app", ReadOnly: false})
	assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

	_, err = Inspect("SELECT * FROM ((other_db.t AS x))", InspectOptions{TargetDB: "app", ReadOnly: true})
	assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

	// Legitimate alias shadow on column access and derived tables remain allowed
	if _, err := Inspect("SELECT mysql.id FROM users AS mysql", InspectOptions{TargetDB: "app", ReadOnly: true}); err != nil {
		t.Fatalf("expected column alias shadow to remain allowed, got %v", err)
	}
	if _, err := Inspect("SELECT * FROM (SELECT id FROM users) AS sub", InspectOptions{TargetDB: "app", ReadOnly: true}); err != nil {
		t.Fatalf("expected derived table to remain allowed, got %v", err)
	}

	// DESC/DESCRIBE ANALYZE and EXPLAIN/DESC FOR CONNECTION must be rejected
	for _, bad := range []string{
		"DESC ANALYZE SELECT 1",
		"DESCRIBE ANALYZE SELECT 1",
		"EXPLAIN FOR CONNECTION 1",
		"DESC FOR CONNECTION 1",
	} {
		_, err := Inspect(bad, InspectOptions{TargetDB: "app", ReadOnly: true})
		assertErrCode(t, err, apperr.CodeInvalidArgument)
	}
	for _, ok := range []string{"DESC users", "EXPLAIN SELECT 1"} {
		if _, err := Inspect(ok, InspectOptions{TargetDB: "app", ReadOnly: true}); err != nil {
			t.Fatalf("expected %q to pass, got %v", ok, err)
		}
	}

	// Unquoted non-ASCII identifiers must still be checked for cross-db access
	_, err = Inspect("SELECT * FROM db_中.users", InspectOptions{TargetDB: "app", ReadOnly: true})
	assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

	_, err = Inspect("UPDATE other_中.users SET a=1 WHERE id=1", InspectOptions{TargetDB: "app", ReadOnly: false})
	assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)

	_, err = Inspect("SHOW TABLES FROM 秘密库", InspectOptions{TargetDB: "app", ReadOnly: true})
	assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)
}

func TestTautologyQuoteHexBinAndDeepParens(t *testing.T) {
	tautologies := []string{
		`DELETE FROM users WHERE 'a' = "a"`,
		`DELETE FROM users WHERE 'a' = 'A'`,
		`DELETE FROM users WHERE 'a' <= 'A'`,
		`DELETE FROM users WHERE 'B' > 'a'`,
		`DELETE FROM users WHERE 0x1 = 0x1`,
		`DELETE FROM users WHERE -0x1 = -0x1`,
		`DELETE FROM users WHERE 0b1 = 0b1`,
		`DELETE FROM users WHERE 0x1 != 0x2`,
		`DELETE FROM users WHERE NOT 0x0`,
	}
	for _, q := range tautologies {
		_, err := Inspect(q, InspectOptions{TargetDB: "app", ReadOnly: false})
		assertErrCode(t, err, apperr.CodeUnsafeWriteDenied)
	}
	if _, err := Inspect(`DELETE FROM users WHERE id = 0x1`, InspectOptions{TargetDB: "app", ReadOnly: false}); err != nil {
		t.Fatalf("expected valid hex predicate to pass, got %v", err)
	}

	// Verify O(n) stripOuterParens handles 20,000 nested parens rapidly without O(n^2) blowup.
	deep := "DELETE FROM users WHERE " + strings.Repeat("(", 20000) + "1=1" + strings.Repeat(")", 20000)
	start := time.Now()
	_, err := Inspect(deep, InspectOptions{TargetDB: "app", ReadOnly: false})
	assertErrCode(t, err, apperr.CodeUnsafeWriteDenied)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("deeply nested parens took too long: %v", elapsed)
	}
}

func TestODBCOuterJoinAndDotFollowedAliasBypassBlocked(t *testing.T) {
	// { OJ ... } ODBC escape bypasses must be rejected in both read and write modes.
	for _, tc := range []struct {
		sql      string
		readOnly bool
		allowDDL bool
	}{
		{"SELECT user, host FROM { OJ mysql.user }", true, false},
		{"SELECT user, host FROM { OJ mysql.user LEFT OUTER JOIN (SELECT 1) AS x ON 1=1 }", true, false},
		{"UPDATE { OJ other_db.users } SET name = 'x' WHERE id = 1", false, false},
	} {
		if _, err := Inspect(tc.sql, InspectOptions{TargetDB: "app", ReadOnly: tc.readOnly, AllowDDL: tc.allowDDL}); err == nil {
			t.Fatalf("expected ODBC escape SQL to be rejected: %s", tc.sql)
		}
	}
	// ALTER TABLE other_db FORCE, RENAME TO/AS other_db.t2 must not treat other_db before '.' as an alias
	for _, ddl := range []string{
		"ALTER TABLE other_db FORCE, RENAME TO other_db.t2",
		"ALTER TABLE other_db FORCE, RENAME AS other_db.t2",
		"ALTER TABLE other_db FORCE, RENAME other_db.t2",
		"ALTER TABLE other_db RENAME other_db.t2",
		"ALTER TABLE t1 RENAME TO other_db.t2",
	} {
		_, err := Inspect(ddl, InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true})
		assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)
	}
	for _, sysDDL := range []string{
		"ALTER TABLE mysql FORCE, RENAME AS mysql.user",
		"ALTER TABLE mysql RENAME mysql.user",
	} {
		_, sysErr := Inspect(sysDDL, InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true})
		assertErrCode(t, sysErr, apperr.CodeSystemDatabaseDenied)
	}
}

func TestCreateTableLikeAndTempTableDetection(t *testing.T) {
	// Cross-DB and system-DB CREATE TABLE ... LIKE must be blocked
	for _, ddl := range []string{
		"CREATE TABLE other_db (LIKE other_db.secrets)",
		"CREATE TABLE app.other_db (LIKE other_db.secrets)",
		"CREATE TABLE t1 LIKE other_db.secrets",
		"CREATE TEMPORARY TABLE IF NOT EXISTS t1 LIKE other_db.secrets",
		"CREATE TABLE IF NOT EXISTS other_db (id INT, FOREIGN KEY (id) REFERENCES other_db.t2)",
	} {
		_, err := Inspect(ddl, InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true})
		assertErrCode(t, err, apperr.CodeCrossDatabaseDenied)
	}
	_, sysErr := Inspect("CREATE TABLE mysql (LIKE mysql.user)", InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true})
	assertErrCode(t, sysErr, apperr.CodeSystemDatabaseDenied)

	// Valid CTAS and CREATE TABLE with ENGINE must pass without false positives
	for _, okSQL := range []string{
		"CREATE TABLE t1 AS SELECT a, t2.id FROM t2 WHERE t2.a LIKE t2.b",
		"CREATE TABLE t1 (id INT) AS SELECT a, t2.id FROM t2",
		"CREATE TABLE t1 (id INT) ENGINE=InnoDB",
	} {
		if _, err := Inspect(okSQL, InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true}); err != nil {
			t.Fatalf("expected valid DDL %q to pass, got %v", okSQL, err)
		}
	}

	stmts, err := Inspect("CREATE TEMPORARY TABLE tmp_u (id INT)", InspectOptions{TargetDB: "app", ReadOnly: false, AllowDDL: true})
	if err != nil || len(stmts) != 1 || !stmts[0].CreatesTempTable {
		t.Fatalf("expected CreatesTempTable=true, got err=%v stmts=%+v", err, stmts)
	}
}
