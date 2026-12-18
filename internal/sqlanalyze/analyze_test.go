package sqlanalyze

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func i64p(v int64) *int64     { return &v }
func f64p(v float64) *float64 { return &v }
func strp(v string) *string   { return &v }

func TestLexerSQLModesCTEsAndErrors(t *testing.T) {
	// NUL byte
	if _, err := ParseSQL("SELECT 1\x00", "app", LexOptions{}); err == nil {
		t.Fatal("expected SyntaxError for NUL byte")
	}
	// Unclosed quote / block comment / conditional comment
	for _, bad := range []string{
		"SELECT 'unclosed",
		"SELECT /* unclosed",
		"SELECT /*!50000 1 */",
		"SELECT /*+ NO_MERGE(t) */ 1",
		"SELECT /*M! 1 */ 1",
	} {
		var se *SyntaxError
		if _, err := ParseSQL(bad, "app", LexOptions{}); !errors.As(err, &se) {
			t.Fatalf("expected SyntaxError for %q, got %v", bad, err)
		}
	}
	// NoBackslashEscapes & AnsiQuotes
	p1, err := ParseSQL(`SELECT "col_a" FROM "orders" WHERE name = 'a\'`, "app", LexOptions{NoBackslashEscapes: true, AnsiQuotes: true})
	if err != nil {
		t.Fatalf("expected NoBackslashEscapes+AnsiQuotes to parse cleanly: %v", err)
	}
	if len(p1.BaseTables) != 1 || p1.BaseTables[0].Table != "orders" {
		t.Fatalf("unexpected base tables: %+v", p1.BaseTables)
	}
	// WITH CTE skipping & main action detection
	act, err := DetectMainAction("WITH cte1 AS (SELECT id FROM t1), cte2(a) AS (SELECT 1) UPDATE orders SET status = 1 WHERE id = ?", LexOptions{})
	if err != nil || act != "UPDATE" {
		t.Fatalf("expected main action UPDATE, got %q err=%v", act, err)
	}
	// CTE excluded from BaseTables, ambiguous alias flagged
	p2, err := ParseSQL("WITH c AS (SELECT id FROM users) SELECT * FROM c JOIN orders o ON c.id = o.user_id JOIN (SELECT * FROM invoices o) sub ON sub.id = o.id", "app", LexOptions{})
	if err != nil {
		t.Fatalf("ParseSQL failed: %v", err)
	}
	if !p2.AmbiguousAliases["o"] {
		t.Fatalf("expected alias 'o' to be flagged ambiguous, got %+v", p2.AmbiguousAliases)
	}
	for _, bt := range p2.BaseTables {
		if strings.EqualFold(bt.Table, "c") {
			t.Fatalf("CTE 'c' must not appear in BaseTables: %+v", p2.BaseTables)
		}
	}
}

func TestStaticRulesCoverageAndExclusions(t *testing.T) {
	tables := []TableMeta{
		{
			Database: "app", Table: "orders", TableType: "BASE TABLE",
			Columns: []ColumnMeta{
				{Name: "id", Type: "bigint"},
				{Name: "order_no", Type: "varchar"},
				{Name: "user_id", Type: "bigint"},
				{Name: "created_at", Type: "datetime"},
				{Name: "amount", Type: "decimal"},
				{Name: "status", Type: "tinyint"},
			},
		},
	}

	hasRule := func(fs []Finding, id string) (Finding, bool) {
		for _, f := range fs {
			if f.RuleID == id {
				return f, true
			}
		}
		return Finding{}, false
	}

	// 1. NO_SELECT_STAR positive & exclusions
	pStar, _ := ParseSQL("SELECT *, COUNT(*), amount * 2 FROM orders WHERE EXISTS (SELECT * FROM users)", "app", LexOptions{})
	fStar := RunStaticRules(pStar, nil, tables, DefaultRuleSet(), true)
	starCount := 0
	for _, f := range fStar {
		if f.RuleID == RuleNoSelectStar {
			starCount++
		}
	}
	if starCount != 1 {
		t.Fatalf("expected exactly 1 NO_SELECT_STAR finding, got %d: %+v", starCount, fStar)
	}

	// 2. LEADING_WILDCARD_LIKE (literal, CONCAT, bound param) + redaction
	pLike, _ := ParseSQL("SELECT id FROM orders WHERE order_no LIKE '%secret_val' OR order_no LIKE ?", "app", LexOptions{})
	fLike := RunStaticRules(pLike, []any{"_secret_param"}, tables, DefaultRuleSet(), true)
	for _, f := range fLike {
		if strings.Contains(f.Evidence, "secret_val") || strings.Contains(f.Evidence, "secret_param") {
			t.Fatalf("evidence leaked business literal: %q", f.Evidence)
		}
	}
	if _, ok := hasRule(fLike, RuleLeadingWildcardLike); !ok {
		t.Fatal("expected LEADING_WILDCARD_LIKE")
	}

	// 3. FUNC_ON_FILTER_COL positive & INTERVAL/CAST/NOW exclusions
	pFunc, _ := ParseSQL("SELECT id FROM orders WHERE YEAR(created_at) = 2026 AND created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) AND status = CAST(1 AS SIGNED)", "app", LexOptions{})
	fFunc := RunStaticRules(pFunc, nil, tables, DefaultRuleSet(), true)
	funcCount := 0
	for _, f := range fFunc {
		if f.RuleID == RuleFuncOnFilterCol {
			funcCount++
			if !strings.Contains(f.Evidence, "created_at") {
				t.Fatalf("unexpected FUNC_ON_FILTER_COL evidence: %+v", f)
			}
		}
	}
	if funcCount != 1 {
		t.Fatalf("expected 1 FUNC_ON_FILTER_COL, got %d: %+v", funcCount, fFunc)
	}

	// 4. OR_ACROSS_COLUMNS positive & same-column exclusion
	pOrSame, _ := ParseSQL("SELECT id FROM orders WHERE status = 1 OR status = 2", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pOrSame, nil, tables, DefaultRuleSet(), true), RuleOrAcrossColumns); ok {
		t.Fatal("same-column OR must not trigger OR_ACROSS_COLUMNS")
	}
	pOrDiff, _ := ParseSQL("SELECT id FROM orders WHERE user_id = 1 OR status = 2", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pOrDiff, nil, tables, DefaultRuleSet(), true), RuleOrAcrossColumns); !ok {
		t.Fatal("different-column OR should trigger OR_ACROSS_COLUMNS")
	}

	// 5. UNBOUNDED_ORDER_BY vs OVER() / subquery
	pOrderWin, _ := ParseSQL("SELECT ROW_NUMBER() OVER (ORDER BY id) FROM orders LIMIT 10", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pOrderWin, nil, tables, DefaultRuleSet(), true), RuleUnboundedOrderBy); ok {
		t.Fatal("OVER(ORDER BY) with LIMIT must not trigger UNBOUNDED_ORDER_BY")
	}
	pOrderUnb, _ := ParseSQL("SELECT id FROM orders ORDER BY id DESC", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pOrderUnb, nil, tables, DefaultRuleSet(), true), RuleUnboundedOrderBy); !ok {
		t.Fatal("expected UNBOUNDED_ORDER_BY")
	}

	// 6. DEEP_OFFSET_PAGINATION (both forms + bound param)
	pDeep1, _ := ParseSQL("SELECT id FROM orders LIMIT 20000, 20", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pDeep1, nil, tables, DefaultRuleSet(), true), RuleDeepOffsetPagination); !ok {
		t.Fatal("expected DEEP_OFFSET_PAGINATION for LIMIT offset, count")
	}
	pDeep2, _ := ParseSQL("SELECT id FROM orders LIMIT 20 OFFSET ?", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pDeep2, []any{int64(15000)}, tables, DefaultRuleSet(), true), RuleDeepOffsetPagination); !ok {
		t.Fatal("expected DEEP_OFFSET_PAGINATION for LIMIT count OFFSET ?")
	}

	// 7. IMPLICIT_TYPE_CAST_SUSPECT (equals & IN numeric)
	pCast, _ := ParseSQL("SELECT id FROM orders WHERE order_no = 12345 AND order_no IN (1, 2)", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pCast, nil, tables, DefaultRuleSet(), false), RuleImplicitTypeCastSuspect); !ok {
		t.Fatal("expected IMPLICIT_TYPE_CAST_SUSPECT")
	}

	// 8. ORDER_BY_RAND
	pRand, _ := ParseSQL("SELECT id FROM orders ORDER BY RAND() LIMIT 5", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pRand, nil, tables, DefaultRuleSet(), true), RuleOrderByRand); !ok {
		t.Fatal("expected ORDER_BY_RAND")
	}

	// 9. CARTESIAN_JOIN_SUSPECT (JOIN without ON, CROSS JOIN excluded, WHERE downgrades to medium)
	pJoinNoOn, _ := ParseSQL("SELECT id FROM orders JOIN users WHERE orders.status = 1", "app", LexOptions{})
	if f, ok := hasRule(RunStaticRules(pJoinNoOn, nil, tables, DefaultRuleSet(), true), RuleCartesianJoinSuspect); !ok || f.Severity != RiskMedium {
		t.Fatalf("expected medium CARTESIAN_JOIN_SUSPECT with WHERE, got %+v ok=%v", f, ok)
	}
	pCross, _ := ParseSQL("SELECT id FROM orders CROSS JOIN users", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pCross, nil, tables, DefaultRuleSet(), true), RuleCartesianJoinSuspect); ok {
		t.Fatal("CROSS JOIN must not trigger CARTESIAN_JOIN_SUSPECT")
	}
	pNatLeft, _ := ParseSQL("SELECT id FROM orders NATURAL LEFT JOIN users", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pNatLeft, nil, tables, DefaultRuleSet(), true), RuleCartesianJoinSuspect); ok {
		t.Fatal("NATURAL LEFT JOIN must not trigger CARTESIAN_JOIN_SUSPECT")
	}
	pJoinBeforeNat, _ := ParseSQL("SELECT id FROM orders JOIN users NATURAL JOIN items", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pJoinBeforeNat, nil, tables, DefaultRuleSet(), true), RuleCartesianJoinSuspect); !ok {
		t.Fatal("JOIN without ON/USING followed by NATURAL JOIN must still trigger CARTESIAN_JOIN_SUSPECT")
	}

	// 10. NOT_IN_SUBQUERY
	pNotIn, _ := ParseSQL("SELECT id FROM orders WHERE user_id NOT IN (SELECT id FROM users)", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pNotIn, nil, tables, DefaultRuleSet(), true), RuleNotInSubquery); !ok {
		t.Fatal("expected NOT_IN_SUBQUERY")
	}

	// 11. UPDATE_DELETE_WITHOUT_WHERE (offline only, 1=1 AND cond allowed, OR 1=1 rejected)
	pUpdNoWhere, _ := ParseSQL("UPDATE orders SET status = 2", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pUpdNoWhere, nil, nil, DefaultRuleSet(), true), RuleUpdateDeleteWithoutWhere); !ok {
		t.Fatal("expected UPDATE_DELETE_WITHOUT_WHERE")
	}
	pUpdTaut, _ := ParseSQL("DELETE FROM orders WHERE 1=1", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pUpdTaut, nil, nil, DefaultRuleSet(), true), RuleUpdateDeleteWithoutWhere); !ok {
		t.Fatal("expected UPDATE_DELETE_WITHOUT_WHERE for WHERE 1=1")
	}
	pUpdOrTaut, _ := ParseSQL("UPDATE orders SET status = 2 WHERE id = 1 OR 1=1", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pUpdOrTaut, nil, nil, DefaultRuleSet(), true), RuleUpdateDeleteWithoutWhere); !ok {
		t.Fatal("expected UPDATE_DELETE_WITHOUT_WHERE for OR 1=1")
	}
	pUpdValid, _ := ParseSQL("UPDATE orders SET status = 2 WHERE 1=1 AND id = 10", "app", LexOptions{})
	if _, ok := hasRule(RunStaticRules(pUpdValid, nil, nil, DefaultRuleSet(), true), RuleUpdateDeleteWithoutWhere); ok {
		t.Fatal("WHERE 1=1 AND id = 10 must be allowed")
	}

	// 12. Parenthesized filter/sort expressions must inherit enclosing clause
	pParen, _ := ParseSQL("SELECT id FROM orders WHERE status = 1 AND (user_id = 1 OR status = 2) AND (order_no LIKE '%abc') AND (YEAR(created_at) = 2026) AND (order_no = 123) ORDER BY (RAND()) LIMIT 10", "app", LexOptions{})
	fParen := RunStaticRules(pParen, nil, tables, DefaultRuleSet(), false)
	for _, wantRule := range []string{RuleOrAcrossColumns, RuleLeadingWildcardLike, RuleFuncOnFilterCol, RuleImplicitTypeCastSuspect, RuleOrderByRand} {
		if _, ok := hasRule(fParen, wantRule); !ok {
			t.Fatalf("expected parenthesized expression to trigger %s, got %+v", wantRule, fParen)
		}
	}

	// 13. WITH CTE body must be scanned by static rules without false-positive UNBOUNDED_ORDER_BY
	pCTE, _ := ParseSQL("WITH active_orders AS (SELECT * FROM orders WHERE order_no LIKE '%alice' ORDER BY id) SELECT id FROM active_orders LIMIT 10", "app", LexOptions{})
	fCTE := RunStaticRules(pCTE, nil, tables, DefaultRuleSet(), false)
	for _, wantRule := range []string{RuleNoSelectStar, RuleLeadingWildcardLike} {
		if _, ok := hasRule(fCTE, wantRule); !ok {
			t.Fatalf("expected CTE body to trigger %s, got %+v", wantRule, fCTE)
		}
	}
	if _, ok := hasRule(fCTE, RuleUnboundedOrderBy); ok {
		t.Fatalf("CTE internal ORDER BY must not trigger UNBOUNDED_ORDER_BY when top-level has LIMIT, got %+v", fCTE)
	}
}

func TestDecodeRuleSetStrictValidation(t *testing.T) {
	valid := `{
		"thresholds": {"smallTableRows": 5000, "deepOffsetThreshold": 2000},
		"rules": {"NO_SELECT_STAR": {"enabled": false}},
		"profiles": {
			"strict": {
				"rules": {"NO_SELECT_STAR": {"enabled": true, "severity": "high"}}
			}
		}
	}`
	rs, err := DecodeRuleSet(strings.NewReader(valid), "strict")
	if err != nil {
		t.Fatalf("DecodeRuleSet failed: %v", err)
	}
	if rs.Profile != "strict" || rs.Thresholds.SmallTableRows != 5000 || !rs.Rules[RuleNoSelectStar].Enabled || rs.Rules[RuleNoSelectStar].Severity != RiskHigh {
		t.Fatalf("unexpected decoded RuleSet: %+v", rs)
	}

	// Unknown profile
	if _, err := DecodeRuleSet(strings.NewReader(valid), "nonexistent"); err == nil {
		t.Fatal("expected unknown profile error")
	}
	// Unknown field & trailing token & secret echo check
	badJSON := `{"unknownSecretField": "TOP_SECRET_VALUE"}`
	if _, err := DecodeRuleSet(strings.NewReader(badJSON), ""); err == nil || strings.Contains(err.Error(), "TOP_SECRET_VALUE") {
		t.Fatalf("expected error without echoing content, got %v", err)
	}
	if _, err := DecodeRuleSet(strings.NewReader(`{} {"extra": 1}`), ""); err == nil {
		t.Fatal("expected trailing token error")
	}
	if _, err := DecodeRuleSet(strings.NewReader(`{"rules":{"BAD_RULE":{"enabled":true}}}`), ""); err == nil {
		t.Fatal("expected unknown ruleId error")
	}
	if _, err := DecodeRuleSet(strings.NewReader(`{"thresholds":{"smallTableRows":0}}`), ""); err == nil {
		t.Fatal("expected threshold bounds error")
	}
}

func TestExplainSaturatingMathAndFiveGuardDowngrade(t *testing.T) {
	// Overflow saturation test
	expOverflow, _ := AnalyzeExplain([]ExplainRow{
		{ID: i64p(1), SelectType: "SIMPLE", Table: strp("a"), Type: strp("ALL"), Rows: i64p(math.MaxInt64 / 2), Filtered: f64p(100)},
		{ID: i64p(1), SelectType: "SIMPLE", Table: strp("b"), Type: strp("ALL"), Rows: i64p(100), Filtered: f64p(100)},
	})
	if expOverflow.EstimatedScanRows != math.MaxInt64 || !expOverflow.EstimatedScanRowsCapped {
		t.Fatalf("expected capped MaxInt64, got %d capped=%v", expOverflow.EstimatedScanRows, expOverflow.EstimatedScanRowsCapped)
	}

	// UNION RESULT (id == nil) & rows == nil skipped
	expUnion, _ := AnalyzeExplain([]ExplainRow{
		{ID: i64p(1), SelectType: "PRIMARY", Table: strp("a"), Type: strp("ref"), Rows: i64p(10), Filtered: f64p(100)},
		{ID: nil, SelectType: "UNION RESULT", Table: strp("<union1,2>"), Type: strp("ALL"), Rows: nil},
	})
	if expUnion.EstimatedScanRows != 10 {
		t.Fatalf("expected 10 scan rows, got %d", expUnion.EstimatedScanRows)
	}

	// 5-guard small table downgrade
	p, _ := ParseSQL("SELECT id FROM small_tbl WHERE status = 1", "app", LexOptions{})
	expSmall, _ := AnalyzeExplain([]ExplainRow{
		{ID: i64p(1), SelectType: "SIMPLE", Table: strp("small_tbl"), Type: strp("ALL"), PossibleKeys: strp("idx_status"), Rows: i64p(50), Filtered: f64p(100)},
	})
	baseTable := TableMeta{
		Database: "app", Table: "small_tbl", TableType: "BASE TABLE",
		EstimatedRows: i64p(50), DataBytes: i64p(16384),
	}
	rep := Evaluate(EvaluateInput{
		Mode: ModeOnline, Database: "app", TargetScale: "auto", MaxJoinSize: 1_000_000,
		Parsed: p, Tables: []TableMeta{baseTable}, Explain: expSmall, Rules: DefaultRuleSet(),
	})
	if rep.PerformanceRisk != RiskLow || rep.ExplainPerformanceRisk != RiskMedium || rep.DowngradedFrom != RiskMedium {
		t.Fatalf("expected downgrade medium->low, got perf=%s explainPerf=%s downgradedFrom=%s", rep.PerformanceRisk, rep.ExplainPerformanceRisk, rep.DowngradedFrom)
	}

	// When staticPerformanceRisk is high, DowngradedFrom must be omitted because final performanceRisk stays high
	pLike, _ := ParseSQL("SELECT id FROM small_tbl WHERE name LIKE '%abc'", "app", LexOptions{})
	repStaticHigh := Evaluate(EvaluateInput{
		Mode: ModeOnline, Database: "app", TargetScale: "auto", MaxJoinSize: 1_000_000,
		Parsed: pLike, Tables: []TableMeta{baseTable}, Explain: expSmall, Rules: DefaultRuleSet(),
	})
	if repStaticHigh.PerformanceRisk != RiskHigh || repStaticHigh.DowngradedFrom != "" {
		t.Fatalf("expected perf=high and empty DowngradedFrom, got perf=%s downgradedFrom=%s", repStaticHigh.PerformanceRisk, repStaticHigh.DowngradedFrom)
	}

	// Guard 1: targetScale=production blocks downgrade and emits cost-model hint
	repProd := Evaluate(EvaluateInput{
		Mode: ModeOnline, Database: "app", TargetScale: "production", MaxJoinSize: 1_000_000,
		Parsed: p, Tables: []TableMeta{baseTable}, Explain: expSmall, Rules: DefaultRuleSet(),
	})
	if repProd.PerformanceRisk != RiskMedium || repProd.DowngradedFrom != "" {
		t.Fatalf("expected no downgrade for targetScale=production, got perf=%s", repProd.PerformanceRisk)
	}
	foundHint := false
	for _, c := range repProd.Calibrations {
		if c.Type == "small_table_cost_model_hint" {
			foundHint = true
		}
	}
	if !foundHint {
		t.Fatal("expected small_table_cost_model_hint calibration in production targetScale")
	}

	// Guard 2: VIEW blocks downgrade
	viewTable := baseTable
	viewTable.TableType = "VIEW"
	repView := Evaluate(EvaluateInput{
		Mode: ModeOnline, Database: "app", TargetScale: "auto", MaxJoinSize: 1_000_000,
		Parsed: p, Tables: []TableMeta{viewTable}, Explain: expSmall, Rules: DefaultRuleSet(),
	})
	if repView.PerformanceRisk != RiskMedium {
		t.Fatalf("expected VIEW to block small-table downgrade, got %s", repView.PerformanceRisk)
	}

	// Low-selectivity index calibration with index_merge comma-split
	pBig, _ := ParseSQL("SELECT id FROM big_tbl WHERE status = 1 OR flag = 2", "app", LexOptions{})
	expBig, _ := AnalyzeExplain([]ExplainRow{
		{ID: i64p(1), SelectType: "SIMPLE", Table: strp("big_tbl"), Type: strp("index_merge"), Key: strp("idx_status,idx_flag"), Rows: i64p(30000), Filtered: f64p(100)},
	})
	bigTbl := TableMeta{
		Database: "app", Table: "big_tbl", TableType: "BASE TABLE",
		EstimatedRows: i64p(100000), DataBytes: i64p(16 * 1024 * 1024),
		Indexes: []IndexMeta{
			{Name: "idx_status", Columns: []string{"status"}, ColumnCardinalities: []*int64{i64p(2)}},
		},
	}
	repLowSel := Evaluate(EvaluateInput{
		Mode: ModeOnline, Database: "app", TargetScale: "auto", MaxJoinSize: 1_000_000,
		Parsed: pBig, Tables: []TableMeta{bigTbl}, Explain: expBig, Rules: DefaultRuleSet(),
	})
	foundLowSel := false
	for _, c := range repLowSel.Calibrations {
		if c.Type == "low_selectivity_index" {
			foundLowSel = true
		}
	}
	if !foundLowSel {
		t.Fatal("expected low_selectivity_index calibration for index_merge")
	}
}

func FuzzAnalyzeSQL(f *testing.F) {
	seeds := []string{
		"SELECT * FROM orders WHERE name LIKE '%abc' AND YEAR(created_at) = 2026",
		"WITH cte AS (SELECT id FROM t1) SELECT id FROM cte WHERE a = 1 OR b = 2 ORDER BY id",
		"UPDATE users SET status = 1 WHERE 1=1",
		"SELECT id FROM orders LIMIT 10000, 20",
		"SELECT 'unterminated",
	}
	for _, s := range seeds {
		f.Add(s, false, false)
	}
	f.Fuzz(func(t *testing.T, sqlText string, noBackslash, ansiQuotes bool) {
		if len(sqlText) > 8192 {
			return
		}
		parsed, err := ParseSQL(sqlText, "app", LexOptions{NoBackslashEscapes: noBackslash, AnsiQuotes: ansiQuotes})
		if err != nil {
			return
		}
		rep := Evaluate(EvaluateInput{
			Mode:   ModeStaticOnly,
			Parsed: parsed,
			Rules:  DefaultRuleSet(),
		})
		if rep == nil || !rep.OK {
			t.Fatalf("unexpected invalid report: %+v", rep)
		}
	})
}
