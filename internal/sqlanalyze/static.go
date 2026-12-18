package sqlanalyze

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

type clauseState string

const (
	clauseOther  clauseState = "OTHER"
	clauseSelect clauseState = "SELECT"
	clauseFrom   clauseState = "FROM"
	clauseJoin   clauseState = "JOIN"
	clauseOn     clauseState = "ON"
	clauseWhere  clauseState = "WHERE"
	clauseGroup  clauseState = "GROUP"
	clauseHaving clauseState = "HAVING"
	clauseOrder  clauseState = "ORDER"
	clauseLimit  clauseState = "LIMIT"
	clauseSet    clauseState = "SET"
)

type scopeFrame struct {
	clause       clauseState
	isSubquery   bool
	isExistsSubq bool
	hasWhere     bool
	commaFrom    bool
	joinPending  bool
	joinHasCond  bool
	joinIsCross  bool
}

var excludedFilterFuncs = map[string]bool{
	"IN": true, "EXISTS": true, "CASE": true, "MATCH": true, "ISNULL": true,
	"NOT": true, "AND": true, "OR": true, "XOR": true, "VALUES": true,
}

var intervalUnits = map[string]bool{
	"MICROSECOND": true, "SECOND": true, "MINUTE": true, "HOUR": true,
	"DAY": true, "WEEK": true, "MONTH": true, "QUARTER": true, "YEAR": true,
	"SECOND_MICROSECOND": true, "MINUTE_MICROSECOND": true, "MINUTE_SECOND": true,
	"HOUR_MICROSECOND": true, "HOUR_SECOND": true, "HOUR_MINUTE": true,
	"DAY_MICROSECOND": true, "DAY_SECOND": true, "DAY_MINUTE": true, "DAY_HOUR": true,
	"YEAR_MONTH": true,
}

var castTypeKeywords = map[string]bool{
	"SIGNED": true, "UNSIGNED": true, "CHAR": true, "NCHAR": true, "BINARY": true,
	"DATE": true, "DATETIME": true, "TIME": true, "DECIMAL": true, "JSON": true,
	"INTEGER": true, "INT": true, "FLOAT": true, "DOUBLE": true, "REAL": true,
}

var nonColKeywords = map[string]bool{
	"AS": true, "FROM": true, "FOR": true, "IN": true, "IS": true, "NULL": true,
	"TRUE": true, "FALSE": true, "NOT": true, "AND": true, "OR": true, "INTERVAL": true,
	"SEPARATOR": true, "DISTINCT": true, "ALL": true, "USING": true, "CASE": true,
	"WHEN": true, "THEN": true, "ELSE": true, "END": true, "CAST": true, "CONVERT": true,
	"CHARSET": true, "COLLATE": true, "ASC": true, "DESC": true,
}

var comparisonOps = map[string]bool{
	"=": true, "!=": true, "<>": true, "<": true, "<=": true, ">": true, ">=": true, "<=>": true,
}

type colTypeLookup struct {
	byQualified map[string]string
	byBare      map[string]string
	ambiguous   map[string]bool
	knownCols   map[string]bool
	hasAllMeta  bool
}

func buildColTypeLookup(parsed *ParsedSQL, tables []TableMeta) colTypeLookup {
	l := colTypeLookup{
		byQualified: make(map[string]string),
		byBare:      make(map[string]string),
		ambiguous:   make(map[string]bool),
		knownCols:   make(map[string]bool),
		hasAllMeta:  len(tables) > 0,
	}
	tableMetaByKey := make(map[string]TableMeta, len(tables))
	for _, t := range tables {
		k := strings.ToLower(t.Database) + "\x00" + strings.ToLower(t.Table)
		tableMetaByKey[k] = t
		for _, c := range t.Columns {
			l.knownCols[strings.ToLower(c.Name)] = true
			dt := strings.ToLower(c.Type)
			if dt == "" {
				dt = strings.ToLower(c.ColumnType)
			}
			qk := strings.ToLower(t.Table) + "." + strings.ToLower(c.Name)
			l.byQualified[qk] = dt
			bk := strings.ToLower(c.Name)
			if !l.ambiguous[bk] {
				if prev, ok := l.byBare[bk]; ok && prev != dt {
					delete(l.byBare, bk)
					l.ambiguous[bk] = true
				} else {
					l.byBare[bk] = dt
				}
			}
		}
	}
	if parsed != nil {
		for alias, ref := range parsed.AliasMap {
			k := strings.ToLower(ref.Schema) + "\x00" + strings.ToLower(ref.Table)
			if tm, ok := tableMetaByKey[k]; ok {
				for _, c := range tm.Columns {
					dt := strings.ToLower(c.Type)
					if dt == "" {
						dt = strings.ToLower(c.ColumnType)
					}
					l.byQualified[strings.ToLower(alias)+"."+strings.ToLower(c.Name)] = dt
				}
			}
		}
	}
	return l
}

func isCharType(dt string) bool {
	return dt == "char" || dt == "varchar" || strings.HasPrefix(dt, "char(") || strings.HasPrefix(dt, "varchar(")
}

func isNumericParam(v any) bool {
	switch v.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return true
	default:
		return false
	}
}

func paramAsInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case uint64:
		if x <= math.MaxInt64 {
			return int64(x), true
		}
		return math.MaxInt64, true
	case float64:
		if !math.IsNaN(x) && !math.IsInf(x, 0) && math.Trunc(x) == x && x >= 0 && x <= float64(math.MaxInt64) {
			return int64(x), true
		}
	}
	return 0, false
}

// RunStaticRules runs all 11 static SQL rules against parsed tokens and optional table metadata.
func RunStaticRules(parsed *ParsedSQL, params []any, tables []TableMeta, rules *RuleSet, offline bool) []Finding {
	if parsed == nil || len(parsed.Tokens) == 0 {
		return nil
	}
	if rules == nil {
		rules = DefaultRuleSet()
	}
	tokens := parsed.Tokens
	_, startIdx := parseCTEHeader(tokens)

	// Precompute param index for each token position.
	paramAt := make([]int, len(tokens))
	pCursor := 0
	for i, tok := range tokens {
		if tok.Raw == "?" {
			paramAt[i] = pCursor
			pCursor++
		} else {
			paramAt[i] = -1
		}
	}

	colLookup := buildColTypeLookup(parsed, tables)

	var findings []Finding
	seen := make(map[string]bool)
	emit := func(ruleID, msg, evidence, suggestion string, overrideSeverity string) {
		cfg, ok := rules.Rules[ruleID]
		if !ok || !cfg.Enabled {
			return
		}
		spec := builtinRules[ruleID]
		sev := cfg.Severity
		if sev == "" {
			sev = spec.Severity
		}
		if overrideSeverity != "" {
			sev = overrideSeverity
		}
		key := ruleID + "\x00" + evidence
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, Finding{
			RuleID:     ruleID,
			Category:   spec.Category,
			Severity:   sev,
			Message:    msg,
			Evidence:   evidence,
			Suggestion: suggestion,
		})
	}

	// Track scopes
	stack := []*scopeFrame{{clause: clauseOther}}
	cur := func() *scopeFrame { return stack[len(stack)-1] }

	// Track pending joins per scope to emit CARTESIAN_JOIN_SUSPECT when scope/FROM closes.
	checkJoinCompletion := func(f *scopeFrame) {
		if f.joinPending {
			if !f.joinHasCond && !f.joinIsCross {
				sev := ""
				if f.hasWhere {
					sev = RiskMedium
				}
				emit(RuleCartesianJoinSuspect,
					"显式 JOIN 缺少 ON 或 USING 关联条件，可能导致笛卡尔积",
					"JOIN without ON/USING",
					"补充明确的 ON 或 USING 关联条件；若确需交叉连接请显式使用 CROSS JOIN",
					sev)
			}
			f.joinPending = false
			f.joinHasCond = false
			f.joinIsCross = false
		}
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]

		// Handle parenthesis push/pop & subquery scope stack.
		if tok.Raw == "(" {
			isSubq := i+1 < len(tokens) && tokens[i+1].Kind == TokWord && (tokens[i+1].Upper == "SELECT" || tokens[i+1].Upper == "WITH")
			isExists := isSubq && i > 0 && tokens[i-1].Kind == TokWord && tokens[i-1].Upper == "EXISTS"
			inheritedClause := cur().clause
			if isSubq {
				inheritedClause = clauseSelect
			}
			frame := &scopeFrame{clause: inheritedClause, isSubquery: isSubq, isExistsSubq: isExists}
			stack = append(stack, frame)
			continue
		}
		if tok.Raw == ")" {
			if len(stack) > 1 {
				top := stack[len(stack)-1]
				checkJoinCompletion(top)
				if top.commaFrom && !top.hasWhere {
					emit(RuleCartesianJoinSuspect,
						"FROM 逗号连接缺少 WHERE 关联条件，可能导致笛卡尔积",
						"FROM ..., ... without WHERE",
						"改用显式 JOIN ... ON 语法或补充 WHERE 关联条件",
						"")
				}
				stack = stack[:len(stack)-1]
			}
			continue
		}

		f := cur()

		if tok.Kind == TokWord {
			switch tok.Upper {
			case "UNION", "INTERSECT", "EXCEPT":
				checkJoinCompletion(f)
				if f.commaFrom && !f.hasWhere {
					emit(RuleCartesianJoinSuspect,
						"FROM 逗号连接缺少 WHERE 关联条件，可能导致笛卡尔积",
						"FROM ..., ... without WHERE",
						"改用显式 JOIN ... ON 语法或补充 WHERE 关联条件",
						"")
				}
				f.clause = clauseSelect
				f.hasWhere = false
				f.commaFrom = false
				continue
			case "SELECT":
				f.clause = clauseSelect
				continue
			case "FROM":
				if f.clause == clauseSelect || f.clause == clauseOther {
					f.clause = clauseFrom
				}
				continue
			case "JOIN":
				checkJoinCompletion(f)
				f.clause = clauseJoin
				f.joinPending = true
				f.joinHasCond = false
				f.joinIsCross = isCrossOrNaturalJoin(tokens, i)
				continue
			case "ON":
				if f.clause == clauseJoin || f.clause == clauseFrom {
					f.clause = clauseOn
					f.joinHasCond = true
				}
				continue
			case "USING":
				if f.clause == clauseJoin || f.clause == clauseFrom {
					f.joinHasCond = true
				}
				continue
			case "WHERE":
				f.hasWhere = true
				checkJoinCompletion(f)
				f.clause = clauseWhere
				continue
			case "GROUP":
				if i+1 < len(tokens) && tokens[i+1].Upper == "BY" {
					checkJoinCompletion(f)
					f.clause = clauseGroup
				}
				continue
			case "HAVING":
				checkJoinCompletion(f)
				f.clause = clauseHaving
				continue
			case "ORDER":
				if i+1 < len(tokens) && tokens[i+1].Upper == "BY" {
					checkJoinCompletion(f)
					f.clause = clauseOrder
					// UNBOUNDED_ORDER_BY: top-level scope only (len(stack) == 1) and no top-level LIMIT.
					if len(stack) == 1 && !parsed.HasTopLevelLimit && (parsed.MainAction == "SELECT" || parsed.MainAction == "") {
						emit(RuleUnboundedOrderBy,
							"顶层 ORDER BY 缺少 LIMIT 限制，可能引发全量排序",
							"ORDER BY without LIMIT",
							"若业务仅需前 N 条记录，请补充 LIMIT N；否则核实排序字段是否有序索引覆盖",
							"")
					}
				}
				continue
			case "LIMIT":
				checkJoinCompletion(f)
				f.clause = clauseLimit
				checkDeepOffset(tokens, i, paramAt, params, rules.Thresholds.DeepOffsetThreshold, emit)
				continue
			case "SET":
				if f.clause == clauseOther {
					f.clause = clauseSet
				}
				continue
			}
		}

		// Comma join in FROM clause
		if tok.Raw == "," && f.clause == clauseFrom {
			f.commaFrom = true
			continue
		}

		// 1. NO_SELECT_STAR
		if f.clause == clauseSelect && tok.Raw == "*" && !f.isExistsSubq {
			if isSelectStar(tokens, i) {
				ev := "SELECT *"
				if i >= 2 && tokens[i-1].Raw == "." {
					ev = tokens[i-2].Raw + ".*"
				}
				emit(RuleNoSelectStar,
					"禁止使用 SELECT *，应显式列出所需字段",
					ev,
					"将 * 替换为实际需要的列名，减少网络传输与回表开销并避免表结构变更风险",
					"")
			}
		}

		// 2. LEADING_WILDCARD_LIKE (WHERE / ON / HAVING)
		if (f.clause == clauseWhere || f.clause == clauseOn || f.clause == clauseHaving) && tok.Kind == TokWord && tok.Upper == "LIKE" {
			if ev, hit := checkLeadingWildcardLike(tokens, i, paramAt, params); hit {
				emit(RuleLeadingWildcardLike,
					"LIKE 条件以通配符开头，B-Tree 索引将失效并导致全表/全索引扫描",
					ev,
					"改用前缀匹配（去掉前导 %/_）、全文索引（FULLTEXT）或倒排/搜索引擎",
					"")
			}
		}

		// 3. FUNC_ON_FILTER_COL (WHERE / ON)
		if (f.clause == clauseWhere || f.clause == clauseOn) && tok.Kind == TokWord && i+1 < len(tokens) && tokens[i+1].Raw == "(" {
			fnUpper := tok.Upper
			if !excludedFilterFuncs[fnUpper] {
				endParen := skipParenBlock(tokens, i+1)
				if colEv, hit := funcArgHasColumn(tokens[i+2:maxInt(i+2, endParen-1)], colLookup); hit {
					emit(RuleFuncOnFilterCol,
						fmt.Sprintf("过滤条件中对列使用了函数 %s(...)，可能导致索引失效", fnUpper),
						fmt.Sprintf("%s(%s)", fnUpper, colEv),
						"将函数计算或类型转换移至等号右侧常量/参数端，或改写为范围条件（>= AND <）",
						"")
				}
			}
		}

		// 4. OR_ACROSS_COLUMNS (WHERE / ON)
		if (f.clause == clauseWhere || f.clause == clauseOn) && tok.Kind == TokWord && tok.Upper == "OR" {
			if ev, hit := checkOrAcrossColumns(tokens, i); hit {
				emit(RuleOrAcrossColumns,
					"WHERE/ON 中跨不同列使用 OR 条件，可能导致无法有效利用单列索引",
					ev,
					"评估是否可改写为 UNION ALL，或确认优化器是否能触发 index_merge",
					"")
			}
		}

		// 7. IMPLICIT_TYPE_CAST_SUSPECT (WHERE / ON / HAVING)
		if len(tables) > 0 && (f.clause == clauseWhere || f.clause == clauseOn || f.clause == clauseHaving) {
			if ev, hit := checkImplicitTypeCast(tokens, i, paramAt, params, colLookup); hit {
				emit(RuleImplicitTypeCastSuspect,
					"字符类型列与纯数字字面量/参数比较，存在隐式类型转换导致索引失效风险",
					ev,
					"将比较值转为字符串类型（加引号或传入字符串参数）以匹配列定义",
					"")
			}
		}

		// 8. ORDER_BY_RAND
		if f.clause == clauseOrder && tok.Kind == TokWord && tok.Upper == "RAND" && i+1 < len(tokens) && tokens[i+1].Raw == "(" {
			emit(RuleOrderByRand,
				"ORDER BY RAND() 会触发全表扫描与临时表排序，性能开销极高",
				"ORDER BY RAND()",
				"改为应用层随机生成主键范围或使用基于主键偏移的随机抽样方案",
				"")
		}

		// 10. NOT_IN_SUBQUERY
		if tok.Kind == TokWord && tok.Upper == "NOT" && i+3 < len(tokens) &&
			tokens[i+1].Kind == TokWord && tokens[i+1].Upper == "IN" &&
			tokens[i+2].Raw == "(" && tokens[i+3].Kind == TokWord && tokens[i+3].Upper == "SELECT" {
			emit(RuleNotInSubquery,
				"NOT IN (SELECT ...) 在子查询返回 NULL 时会导致整体结果为空，且常引发低效执行计划",
				"NOT IN (SELECT ...)",
				"改写为 NOT EXISTS 或 LEFT JOIN ... WHERE right.key IS NULL",
				"")
		}
	}

	// Finalize top-level frame joins & comma joins.
	top := stack[0]
	checkJoinCompletion(top)
	if top.commaFrom && !top.hasWhere {
		emit(RuleCartesianJoinSuspect,
			"FROM 逗号连接缺少 WHERE 关联条件，可能导致笛卡尔积",
			"FROM ..., ... without WHERE",
			"改用显式 JOIN ... ON 语法或补充 WHERE 关联条件",
			"")
	}

	// 11. UPDATE_DELETE_WITHOUT_WHERE (offline only)
	if offline && (parsed.MainAction == "UPDATE" || parsed.MainAction == "DELETE") {
		if ev, hit := checkUpdateDeleteWithoutWhere(tokens, startIdx); hit {
			emit(RuleUpdateDeleteWithoutWhere,
				fmt.Sprintf("%s 语句缺少有效的顶层 WHERE 条件，存在全表误更新/删除风险", parsed.MainAction),
				ev,
				"补充明确的主键或索引过滤条件；若确需全表操作请分批处理",
				"")
		}
	}

	return findings
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func isCrossOrNaturalJoin(tokens []Token, joinIdx int) bool {
	for k := joinIdx - 1; k >= 0 && k >= joinIdx-3; k-- {
		if tokens[k].Kind != TokWord {
			break
		}
		switch tokens[k].Upper {
		case "CROSS", "NATURAL":
			return true
		case "LEFT", "RIGHT", "OUTER", "INNER":
			continue
		default:
			return false
		}
	}
	return false
}

func isSelectStar(tokens []Token, starIdx int) bool {
	if starIdx == 0 {
		return true
	}
	prev := tokens[starIdx-1]
	// alias.*
	if prev.Raw == "." {
		return true
	}
	// Inside COUNT(*) or func(*): preceded by '('
	if prev.Raw == "(" {
		return false
	}
	// Binary multiplication: expr * expr (preceded by number, string, quoted ident, word ident not a keyword, or ')')
	if prev.Kind == TokNumber || prev.Kind == TokString || prev.Kind == TokQuotedIdent || prev.Raw == ")" {
		return false
	}
	if prev.Kind == TokWord {
		switch prev.Upper {
		case "SELECT", "DISTINCT", "ALL", "DISTINCTROW", "SQL_CALC_FOUND_ROWS":
			return true
		default:
			return false
		}
	}
	// Preceded by ',' in SELECT list
	if prev.Raw == "," {
		return true
	}
	return true
}

func checkLeadingWildcardLike(tokens []Token, likeIdx int, paramAt []int, params []any) (string, bool) {
	if likeIdx+1 >= len(tokens) {
		return "", false
	}
	colEv := "<col>"
	if likeIdx > 0 && (tokens[likeIdx-1].Kind == TokWord || tokens[likeIdx-1].Kind == TokQuotedIdent) {
		colEv = tokens[likeIdx-1].Raw
		if likeIdx >= 3 && tokens[likeIdx-2].Raw == "." {
			colEv = tokens[likeIdx-3].Raw + "." + colEv
		}
	}
	rhs := tokens[likeIdx+1]
	if rhs.Kind == TokString {
		if strings.HasPrefix(rhs.Raw, "%") || strings.HasPrefix(rhs.Raw, "_") {
			return fmt.Sprintf("%s LIKE '%c...'", colEv, rhs.Raw[0]), true
		}
	} else if rhs.Raw == "?" {
		pIdx := paramAt[likeIdx+1]
		if pIdx >= 0 && pIdx < len(params) {
			if s, ok := params[pIdx].(string); ok && (strings.HasPrefix(s, "%") || strings.HasPrefix(s, "_")) {
				return fmt.Sprintf("%s LIKE ? ('%c...')", colEv, s[0]), true
			}
		}
	} else if rhs.Kind == TokWord && rhs.Upper == "CONCAT" && likeIdx+3 < len(tokens) && tokens[likeIdx+2].Raw == "(" {
		firstArg := tokens[likeIdx+3]
		if firstArg.Kind == TokString && (strings.HasPrefix(firstArg.Raw, "%") || strings.HasPrefix(firstArg.Raw, "_")) {
			return fmt.Sprintf("%s LIKE CONCAT('%c...', ...)", colEv, firstArg.Raw[0]), true
		}
	}
	return "", false
}

func funcArgHasColumn(args []Token, lookup colTypeLookup) (string, bool) {
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t.Kind != TokWord && t.Kind != TokQuotedIdent {
			continue
		}
		// Skip nested function names: word followed by '('
		if i+1 < len(args) && args[i+1].Raw == "(" {
			continue
		}
		// Skip INTERVAL <n> <UNIT>
		if i > 0 && t.Kind == TokWord && intervalUnits[t.Upper] {
			continue
		}
		// Skip CAST/CONVERT type keywords
		if t.Kind == TokWord && castTypeKeywords[t.Upper] {
			continue
		}
		if t.Kind == TokWord && nonColKeywords[t.Upper] {
			continue
		}
		// Check table.col
		if i+2 < len(args) && args[i+1].Raw == "." && (args[i+2].Kind == TokWord || args[i+2].Kind == TokQuotedIdent) {
			colName := args[i+2].Raw
			if !lookup.hasAllMeta || lookup.knownCols[strings.ToLower(colName)] {
				return t.Raw + "." + colName, true
			}
			i += 2
			continue
		}
		if t.Kind == TokQuotedIdent || !lookup.hasAllMeta || lookup.knownCols[strings.ToLower(t.Raw)] {
			return t.Raw, true
		}
	}
	return "", false
}

func extractLeftColNear(tokens []Token, idx int) (string, bool) {
	// Walk backwards over a single comparison operand (up to ~6 tokens) to find column on LHS of comparison.
	for j := idx - 1; j >= 0 && j >= idx-8; j-- {
		t := tokens[j]
		if t.Kind == TokWord && (t.Upper == "OR" || t.Upper == "AND" || t.Upper == "WHERE" || t.Upper == "ON") {
			break
		}
		if comparisonOps[t.Raw] || (t.Kind == TokWord && (t.Upper == "IN" || t.Upper == "LIKE" || t.Upper == "IS" || t.Upper == "BETWEEN")) {
			if j > 0 && (tokens[j-1].Kind == TokWord || tokens[j-1].Kind == TokQuotedIdent) {
				col := tokens[j-1].Raw
				if j >= 3 && tokens[j-2].Raw == "." {
					return strings.ToLower(tokens[j-3].Raw + "." + col), true
				}
				return strings.ToLower(col), true
			}
		}
	}
	return "", false
}

func extractRightColNear(tokens []Token, idx int) (string, bool) {
	for j := idx + 1; j < len(tokens) && j <= idx+6; j++ {
		t := tokens[j]
		if t.Kind == TokWord && (t.Upper == "OR" || t.Upper == "AND" || t.Upper == "ORDER" || t.Upper == "GROUP" || t.Upper == "LIMIT") {
			break
		}
		if comparisonOps[t.Raw] || (t.Kind == TokWord && (t.Upper == "IN" || t.Upper == "LIKE" || t.Upper == "IS" || t.Upper == "BETWEEN")) {
			if j > idx+1 && (tokens[j-1].Kind == TokWord || tokens[j-1].Kind == TokQuotedIdent) {
				col := tokens[j-1].Raw
				if j >= idx+3 && tokens[j-2].Raw == "." {
					return strings.ToLower(tokens[j-3].Raw + "." + col), true
				}
				return strings.ToLower(col), true
			}
		}
	}
	return "", false
}

func checkOrAcrossColumns(tokens []Token, orIdx int) (string, bool) {
	lCol, okL := extractLeftColNear(tokens, orIdx)
	rCol, okR := extractRightColNear(tokens, orIdx)
	if !okL || !okR || lCol == rCol {
		return "", false
	}
	return fmt.Sprintf("%s ... OR %s ...", lCol, rCol), true
}

func checkDeepOffset(tokens []Token, limitIdx int, paramAt []int, params []any, threshold int64, emit func(string, string, string, string, string)) {
	resolveInt := func(tokIdx int) (int64, bool) {
		if tokIdx >= len(tokens) {
			return 0, false
		}
		t := tokens[tokIdx]
		if t.Kind == TokNumber {
			n, err := strconv.ParseInt(t.Raw, 10, 64)
			return n, err == nil
		}
		if t.Raw == "?" {
			pIdx := paramAt[tokIdx]
			if pIdx >= 0 && pIdx < len(params) {
				return paramAsInt64(params[pIdx])
			}
		}
		return 0, false
	}

	if limitIdx+3 < len(tokens) && tokens[limitIdx+2].Raw == "," {
		// LIMIT offset, count
		if off, ok := resolveInt(limitIdx + 1); ok && off >= threshold {
			emit(RuleDeepOffsetPagination,
				fmt.Sprintf("存在深分页 LIMIT offset, count（offset >= %d），扫描与丢弃行开销大", threshold),
				fmt.Sprintf("LIMIT <offset>=%d>, <count>", threshold),
				"改用基于主键/游标的延迟关联或 Seek 分页（WHERE id > last_id LIMIT N）",
				"")
		}
		return
	}
	if limitIdx+3 < len(tokens) && tokens[limitIdx+2].Kind == TokWord && tokens[limitIdx+2].Upper == "OFFSET" {
		// LIMIT count OFFSET offset
		if off, ok := resolveInt(limitIdx + 3); ok && off >= threshold {
			emit(RuleDeepOffsetPagination,
				fmt.Sprintf("存在深分页 LIMIT count OFFSET offset（offset >= %d），扫描与丢弃行开销大", threshold),
				fmt.Sprintf("LIMIT <count> OFFSET >= %d", threshold),
				"改用基于主键/游标的延迟关联或 Seek 分页（WHERE id > last_id LIMIT N）",
				"")
		}
	}
}

func checkImplicitTypeCast(tokens []Token, idx int, paramAt []int, params []any, lookup colTypeLookup) (string, bool) {
	t := tokens[idx]
	if t.Kind != TokWord && t.Kind != TokQuotedIdent {
		return "", false
	}
	// Resolve column name & optional qualifier
	var qual, bare string
	nextIdx := idx + 1
	if idx+2 < len(tokens) && tokens[idx+1].Raw == "." && (tokens[idx+2].Kind == TokWord || tokens[idx+2].Kind == TokQuotedIdent) {
		qual = strings.ToLower(t.Raw) + "." + strings.ToLower(tokens[idx+2].Raw)
		bare = strings.ToLower(tokens[idx+2].Raw)
		nextIdx = idx + 3
	} else {
		// Avoid matching the right side of a dot
		if idx > 0 && tokens[idx-1].Raw == "." {
			return "", false
		}
		bare = strings.ToLower(t.Raw)
	}
	var dt string
	if qual != "" {
		dt = lookup.byQualified[qual]
	} else if !lookup.ambiguous[bare] {
		dt = lookup.byBare[bare]
	}
	if !isCharType(dt) || nextIdx >= len(tokens) {
		return "", false
	}

	colLabel := bare
	if qual != "" {
		colLabel = qual
	}

	op := tokens[nextIdx]
	if comparisonOps[op.Raw] && nextIdx+1 < len(tokens) {
		rhs := tokens[nextIdx+1]
		if rhs.Kind == TokNumber {
			return fmt.Sprintf("%s %s <number>", colLabel, op.Raw), true
		}
		if rhs.Raw == "?" {
			pIdx := paramAt[nextIdx+1]
			if pIdx >= 0 && pIdx < len(params) && isNumericParam(params[pIdx]) {
				return fmt.Sprintf("%s %s ? (<number>)", colLabel, op.Raw), true
			}
		}
	}
	if op.Kind == TokWord && op.Upper == "IN" && nextIdx+1 < len(tokens) && tokens[nextIdx+1].Raw == "(" {
		end := skipParenBlock(tokens, nextIdx+1)
		inner := tokens[nextIdx+2 : maxInt(nextIdx+2, end-1)]
		if len(inner) > 0 && isPureNumericInList(inner, nextIdx+2, paramAt, params) {
			return fmt.Sprintf("%s IN (<numbers>)", colLabel), true
		}
	}
	return "", false
}

func isPureNumericInList(inner []Token, baseIdx int, paramAt []int, params []any) bool {
	hasItem := false
	for i, t := range inner {
		if t.Raw == "," {
			continue
		}
		hasItem = true
		if t.Kind == TokNumber {
			continue
		}
		if t.Raw == "?" {
			pIdx := paramAt[baseIdx+i]
			if pIdx >= 0 && pIdx < len(params) && isNumericParam(params[pIdx]) {
				continue
			}
		}
		return false
	}
	return hasItem
}

func checkUpdateDeleteWithoutWhere(tokens []Token, startIdx int) (string, bool) {
	depth := 0
	whereIdx := -1
	for i := startIdx; i < len(tokens); i++ {
		if tokens[i].Raw == "(" {
			depth++
			continue
		}
		if tokens[i].Raw == ")" {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 && tokens[i].Kind == TokWord && tokens[i].Upper == "WHERE" {
			whereIdx = i
			break
		}
	}
	if whereIdx < 0 {
		return "missing WHERE", true
	}
	// Collect top-level WHERE predicate tokens until ORDER / LIMIT / ; / end
	var pred []Token
	depth = 0
	for i := whereIdx + 1; i < len(tokens); i++ {
		t := tokens[i]
		if t.Raw == "(" {
			depth++
		} else if t.Raw == ")" && depth > 0 {
			depth--
		} else if depth == 0 && t.Kind == TokWord && (t.Upper == "ORDER" || t.Upper == "LIMIT") {
			break
		}
		pred = append(pred, t)
	}
	if len(pred) == 0 {
		return "empty WHERE", true
	}
	// Check if predicate is solely 1=1 or TRUE
	if isTautologyOnly(pred) {
		return "WHERE <tautology>", true
	}
	// Check top-level OR 1=1 or OR TRUE
	depth = 0
	for i := 0; i < len(pred); i++ {
		if pred[i].Raw == "(" {
			depth++
			continue
		}
		if pred[i].Raw == ")" && depth > 0 {
			depth--
			continue
		}
		if depth == 0 && pred[i].Kind == TokWord && pred[i].Upper == "OR" {
			if isTautologyPrefix(pred[i+1:]) {
				return "WHERE ... OR <tautology>", true
			}
		}
	}
	return "", false
}

func isTautologyOnly(pred []Token) bool {
	if len(pred) == 1 && pred[0].Kind == TokWord && pred[0].Upper == "TRUE" {
		return true
	}
	if len(pred) == 3 && pred[0].Kind == TokNumber && pred[1].Raw == "=" && pred[2].Kind == TokNumber && pred[0].Raw == pred[2].Raw {
		return true
	}
	return false
}

func isTautologyPrefix(rest []Token) bool {
	if len(rest) == 0 {
		return false
	}
	if rest[0].Kind == TokWord && rest[0].Upper == "TRUE" {
		return len(rest) == 1 || (rest[1].Kind == TokWord && (rest[1].Upper == "OR" || rest[1].Upper == "AND"))
	}
	if len(rest) >= 3 && rest[0].Kind == TokNumber && rest[1].Raw == "=" && rest[2].Kind == TokNumber && rest[0].Raw == rest[2].Raw {
		return len(rest) == 3 || (rest[3].Kind == TokWord && (rest[3].Upper == "OR" || rest[3].Upper == "AND"))
	}
	return false
}
