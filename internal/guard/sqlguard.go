package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

const (
	MaxSQLBytes                = 256 * 1024
	MaxStatements              = 128
	MaxUnconditionalWriteLimit = 100
)

var (
	opIDPattern     = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	systemDatabases = map[string]bool{"information_schema": true, "mysql": true, "performance_schema": true, "sys": true}
	dangerousFuncs  = map[string]bool{
		"SLEEP": true, "BENCHMARK": true, "GET_LOCK": true, "RELEASE_LOCK": true, "RELEASE_ALL_LOCKS": true,
		"IS_FREE_LOCK": true, "IS_USED_LOCK": true, "LOAD_FILE": true, "MASTER_POS_WAIT": true, "SOURCE_POS_WAIT": true,
		"WAIT_FOR_EXECUTED_GTID_SET": true, "MASTER_GTID_WAIT": true, "WSREP_SYNC_WAIT_UPTO_GTID": true,
		"WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS": true, "SYS_EXEC": true, "SYS_EVAL": true,
	}
	sqlClauseStopWords = map[string]bool{
		"WHERE": true, "SET": true, "ON": true, "USING": true, "GROUP": true, "ORDER": true, "HAVING": true,
		"LIMIT": true, "UNION": true, "INTERSECT": true, "EXCEPT": true, "VALUES": true, "VALUE": true, "SELECT": true,
		"JOIN": true, "INNER": true, "LEFT": true, "RIGHT": true, "CROSS": true, "STRAIGHT_JOIN": true, "NATURAL": true,
		"OUTER": true, "FOR": true, "LOCK": true, "INTO": true, "AS": true, "FORCE": true, "USE": true, "IGNORE": true, "RENAME": true, "LIKE": true,
	}
)

// ValidateOperationID enforces strict safe characters for operationId across CLI, MCP, and AdminUI.
func ValidateOperationID(id string) error {
	if !opIDPattern.MatchString(id) {
		return apperr.New(apperr.CodeInvalidArgument, "operationId 格式非法，仅允许 1..64 位字母、数字、点、下划线与连字符", 2)
	}
	return nil
}

type Statement struct {
	SQL              string `json:"sql"`
	Kind             string `json:"kind"`
	IsRead           bool   `json:"isRead"`
	IsDDL            bool   `json:"isDdl"`
	CreatesTempTable bool   `json:"createsTempTable,omitempty"`
	HasJoin          bool   `json:"hasJoin"`
	NeedsExplain     bool   `json:"needsExplain"`
}

type InspectOptions struct {
	TargetDB           string
	ReadOnly           bool
	AllowDDL           bool
	AllowedCatalog     []string
	NoBackslashEscapes bool
	AnsiQuotes         bool
}

type tokenKind int

const (
	tokWord tokenKind = iota
	tokQuotedIdent
	tokString
	tokSymbol
	tokNumber
)

type token struct {
	kind       tokenKind
	raw, upper string
}

type parsedStmt struct {
	sql    string
	tokens []token
}

func SQLSha256(sqlText string) string {
	sum := sha256.Sum256([]byte(sqlText))
	return hex.EncodeToString(sum[:])
}

// ParamsSha256 returns the SHA-256 hex digest of JSON-encoded query/exec parameters, or "" when empty.
func ParamsSha256(params []any) string {
	if len(params) == 0 {
		return ""
	}
	b, err := json.Marshal(params)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func Inspect(sqlText string, opts InspectOptions) ([]Statement, error) {
	if len(sqlText) > MaxSQLBytes {
		return nil, apperr.New(apperr.CodeInputBudget, "SQL 文本超过 256 KiB 上限", 2)
	}
	if strings.ContainsRune(sqlText, '\x00') {
		return nil, apperr.New(apperr.CodeSQLSyntaxInvalid, "SQL 包含非法 NUL 字节", 2)
	}
	parsed, err := scanStatements(sqlText, opts.NoBackslashEscapes, opts.AnsiQuotes)
	if err != nil {
		return nil, err
	}
	if len(parsed) == 0 || len(parsed) > MaxStatements {
		return nil, apperr.New(apperr.CodeSQLSyntaxInvalid, fmt.Sprintf("语句数量必须在 1..%d 之间", MaxStatements), 2)
	}
	catalogSet := make(map[string]bool, len(opts.AllowedCatalog))
	for _, db := range opts.AllowedCatalog {
		catalogSet[strings.ToLower(db)] = true
	}
	out := make([]Statement, 0, len(parsed))
	for _, ps := range parsed {
		if len(ps.tokens) == 0 {
			continue
		}
		st, err := classifyAndCheck(ps.sql, ps.tokens, opts, catalogSet)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	if len(out) == 0 {
		return nil, apperr.New(apperr.CodeSQLSyntaxInvalid, "未检测到有效 SQL 语句", 2)
	}
	return out, nil
}

// scanStatements performs a single-pass lexical scan that splits statements on top-level ';'
// while respecting string/identifier quotes, comments, NoBackslashEscapes, and AnsiQuotes.
func scanStatements(sqlText string, noBackslashEscapes, ansiQuotes bool) ([]parsedStmt, error) {
	var stmts []parsedStmt
	var curTokens []token
	n, stmtStart, depth := len(sqlText), 0, 0

	for i := 0; i < n; {
		c := sqlText[i]
		if isASCIISpace(c) {
			i++
			continue
		}
		next := byte(0)
		if i+1 < n {
			next = sqlText[i+1]
		}
		// Block comments
		if c == '/' && next == '*' {
			if i+2 < n && (sqlText[i+2] == '!' || sqlText[i+2] == '+' || (sqlText[i+2] == 'M' && i+3 < n && sqlText[i+3] == '!')) {
				return nil, apperr.New(apperr.CodeSQLSyntaxInvalid, "禁止使用可执行条件注释 /*!...*/", 2)
			}
			i += 2
			closed := false
			for i < n {
				if sqlText[i] == '*' && i+1 < n && sqlText[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, apperr.New(apperr.CodeSQLSyntaxInvalid, "SQL 存在未闭合的字符串或注释", 2)
			}
			continue
		}
		// Line comments: -- <space> or #
		if c == '-' && next == '-' {
			if i+2 >= n || !isASCIISpace(sqlText[i+2]) {
				return nil, apperr.New(apperr.CodeSQLSyntaxInvalid, "SQL '--' 注释后必须跟空白字符", 2)
			}
			for i += 2; i < n && sqlText[i] != '\n' && sqlText[i] != '\r'; i++ {
			}
			continue
		}
		if c == '#' {
			for i++; i < n && sqlText[i] != '\n' && sqlText[i] != '\r'; i++ {
			}
			continue
		}
		// Quoted strings and identifiers
		if c == '\'' || c == '"' || c == '`' {
			q := c
			isIdentQuote := c == '`' || (c == '"' && ansiQuotes)
			start := i
			closed := false
			for i++; i < n; {
				ch := sqlText[i]
				if !noBackslashEscapes && !isIdentQuote && ch == '\\' {
					if i+1 < n {
						i += 2
						continue
					}
					i++
					break
				}
				if ch == q {
					if i+1 < n && sqlText[i+1] == q {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, apperr.New(apperr.CodeSQLSyntaxInvalid, "SQL 存在未闭合的字符串或注释", 2)
			}
			raw, kind, upper := sqlText[start:i], tokString, ""
			if isIdentQuote {
				kind = tokQuotedIdent
				if len(raw) >= 2 {
					raw = strings.ReplaceAll(raw[1:len(raw)-1], string(q)+string(q), string(q))
				}
				upper = strings.ToUpper(raw)
			}
			curTokens = append(curTokens, token{kind: kind, raw: raw, upper: upper})
			continue
		}
		// Statement separator
		if c == ';' && depth == 0 {
			if len(curTokens) > 0 {
				if trimmed := strings.TrimSpace(sqlText[stmtStart:i]); trimmed != "" {
					stmts = append(stmts, parsedStmt{sql: trimmed, tokens: curTokens})
				}
				curTokens = nil
			}
			i++
			stmtStart = i
			continue
		}
		// Words
		if isIdentStart(c) {
			start := i
			for i++; i < n && (isIdentStart(sqlText[i]) || (sqlText[i] >= '0' && sqlText[i] <= '9')); i++ {
			}
			raw := sqlText[start:i]
			curTokens = append(curTokens, token{kind: tokWord, raw: raw, upper: strings.ToUpper(raw)})
			continue
		}
		// Numbers or digit-prefixed identifiers (e.g. 123db.users)
		if c >= '0' && c <= '9' {
			tok, nextIdx := scanNumberOrDigitIdent(sqlText, i)
			curTokens = append(curTokens, tok)
			i = nextIdx
			continue
		}
		// Multi-character operators
		if i+2 < n && sqlText[i:i+3] == "<=>" {
			curTokens = append(curTokens, token{kind: tokSymbol, raw: "<=>", upper: "<=>"})
			i += 3
			continue
		}
		if i+1 < n {
			two := sqlText[i : i+2]
			if two == "!=" || two == "<>" || two == "<=" || two == ">=" || two == ":=" || two == "||" || two == "&&" {
				curTokens = append(curTokens, token{kind: tokSymbol, raw: two, upper: two})
				i += 2
				continue
			}
		}
		if c == '(' {
			depth++
		} else if c == ')' && depth > 0 {
			depth--
		}
		sym := sqlText[i : i+1]
		curTokens = append(curTokens, token{kind: tokSymbol, raw: sym, upper: sym})
		i++
	}

	if len(curTokens) > 0 {
		if tail := strings.TrimSpace(sqlText[stmtStart:]); tail != "" {
			stmts = append(stmts, parsedStmt{sql: tail, tokens: curTokens})
		}
	}
	return stmts, nil
}

func isASCIISpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$' || c >= 0x80
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isHexDigit(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func scanNumberOrDigitIdent(sqlText string, start int) (token, int) {
	n, i := len(sqlText), start
	for i < n && isDigit(sqlText[i]) {
		i++
	}
	if i == start+1 && sqlText[start] == '0' && i < n && (sqlText[i] == 'x' || sqlText[i] == 'X' || sqlText[i] == 'b' || sqlText[i] == 'B') {
		isHex := sqlText[i] == 'x' || sqlText[i] == 'X'
		j := i + 1
		if isHex {
			for j < n && isHexDigit(sqlText[j]) {
				j++
			}
		} else {
			for j < n && (sqlText[j] == '0' || sqlText[j] == '1') {
				j++
			}
		}
		if j > i+1 && (j >= n || (!isIdentStart(sqlText[j]) && !isDigit(sqlText[j]))) {
			raw := sqlText[start:j]
			return token{kind: tokNumber, raw: raw, upper: raw}, j
		}
	}
	if i < n && sqlText[i] == '.' && i+1 < n && isDigit(sqlText[i+1]) {
		i++
		for i < n && isDigit(sqlText[i]) {
			i++
		}
	}
	if i < n && (sqlText[i] == 'e' || sqlText[i] == 'E') {
		expPos := i + 1
		if expPos < n && (sqlText[expPos] == '+' || sqlText[expPos] == '-') {
			expPos++
		}
		if expPos < n && isDigit(sqlText[expPos]) {
			for i = expPos; i < n && isDigit(sqlText[i]); i++ {
			}
			raw := sqlText[start:i]
			return token{kind: tokNumber, raw: raw, upper: raw}, i
		}
	}
	if i < n && isIdentStart(sqlText[i]) {
		for i < n && (isIdentStart(sqlText[i]) || isDigit(sqlText[i])) {
			i++
		}
		raw := sqlText[start:i]
		return token{kind: tokWord, raw: raw, upper: strings.ToUpper(raw)}, i
	}
	raw := sqlText[start:i]
	return token{kind: tokNumber, raw: raw, upper: raw}, i
}

func parseCTEHeader(toks []token) ([]string, int) {
	if len(toks) < 2 || toks[0].kind != tokWord || toks[0].upper != "WITH" {
		return nil, 0
	}
	var names []string
	i := 1
	if i < len(toks) && toks[i].kind == tokWord && toks[i].upper == "RECURSIVE" {
		i++
	}
	for i < len(toks) {
		if toks[i].kind != tokWord && toks[i].kind != tokQuotedIdent {
			return names, -1
		}
		names = append(names, strings.ToLower(toks[i].raw))
		i++
		if i < len(toks) && toks[i].raw == "(" {
			if i = skipBalancedParens(toks, i); i < 0 {
				return names, -1
			}
		}
		if i >= len(toks) || toks[i].kind != tokWord || toks[i].upper != "AS" {
			return names, -1
		}
		i++
		if i >= len(toks) || toks[i].raw != "(" {
			return names, -1
		}
		if i = skipBalancedParens(toks, i); i < 0 {
			return names, -1
		}
		if i < len(toks) && toks[i].raw == "," {
			i++
			continue
		}
		break
	}
	return names, i
}

func resolveMainVerb(toks []token) (string, int) {
	if len(toks) == 0 {
		return "", 0
	}
	if toks[0].upper == "(" {
		for idx, t := range toks {
			if t.kind == tokWord {
				return t.upper, idx
			}
		}
		return "SELECT", 0
	}
	if toks[0].upper != "WITH" {
		return toks[0].upper, 0
	}
	_, i := parseCTEHeader(toks)
	if i < 0 {
		return "", len(toks)
	}
	if i < len(toks) && toks[i].raw == "(" {
		for idx := i; idx < len(toks); idx++ {
			if toks[idx].kind == tokWord {
				return toks[idx].upper, idx
			}
		}
	}
	if i < len(toks) && toks[i].kind == tokWord {
		return toks[i].upper, i
	}
	return "", i
}

func skipBalancedParens(toks []token, start int) int {
	if start >= len(toks) || toks[start].raw != "(" {
		return -1
	}
	depth := 0
	for i := start; i < len(toks); i++ {
		if toks[i].raw == "(" {
			depth++
		} else if toks[i].raw == ")" {
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

func isTableFirstShow(toks []token) bool {
	if len(toks) < 2 {
		return false
	}
	switch toks[1].upper {
	case "COLUMNS", "FIELDS", "INDEX", "INDEXES", "KEYS":
		return true
	case "FULL":
		return len(toks) >= 3 && (toks[2].upper == "COLUMNS" || toks[2].upper == "FIELDS")
	default:
		return false
	}
}

func classifyAndCheck(stmtSQL string, toks []token, opts InspectOptions, catalogSet map[string]bool) (Statement, error) {
	first, verbIdx := resolveMainVerb(toks)
	if first == "" {
		return Statement{SQL: stmtSQL}, apperr.New(apperr.CodeSQLSyntaxInvalid, "无法识别 WITH/CTE 后的主 SQL 动作", 2)
	}
	st := Statement{SQL: stmtSQL}
	switch first {
	case "SELECT":
		st.Kind, st.IsRead = "select", true
	case "SHOW":
		st.Kind, st.IsRead = "show", true
		if err := validateShow(toks); err != nil {
			return st, err
		}
	case "DESC", "DESCRIBE", "EXPLAIN":
		if first == "EXPLAIN" {
			st.Kind, st.IsRead = "explain", true
		} else {
			st.Kind, st.IsRead = "desc", true
		}
		if len(toks) > 1 && toks[1].upper == "ANALYZE" {
			return st, apperr.New(apperr.CodeInvalidArgument, "禁止执行 EXPLAIN/DESC ANALYZE，请使用普通 EXPLAIN", 2)
		}
		for i := 1; i+1 < len(toks); i++ {
			if toks[i].kind == tokWord && toks[i].upper == "FOR" && toks[i+1].kind == tokWord && toks[i+1].upper == "CONNECTION" {
				return st, apperr.New(apperr.CodeInvalidArgument, "禁止执行 EXPLAIN/DESC FOR CONNECTION", 2)
			}
		}
	case "INSERT", "REPLACE":
		st.Kind = strings.ToLower(first)
	case "UPDATE", "DELETE":
		st.Kind = strings.ToLower(first)
		if !hasEffectiveTopLevelWhereOrLimit(toks, verbIdx, opts.NoBackslashEscapes) {
			return st, apperr.New(apperr.CodeUnsafeWriteDenied, fmt.Sprintf("%s 语句必须包含有效的顶层非恒真 WHERE 条件或不超过 %d 行的 LIMIT", first, MaxUnconditionalWriteLimit), 3)
		}
	case "CREATE", "ALTER", "DROP", "TRUNCATE":
		st.Kind, st.IsDDL = "ddl", true
		if !opts.ReadOnly && !opts.AllowDDL {
			return st, apperr.New(apperr.CodeDDLNotEnabled, "当前实例未开启 DDL 写入授权", 3)
		}
		createsTemp, err := validateDDL(toks)
		if err != nil {
			return st, err
		}
		st.CreatesTempTable = createsTemp
	case "BEGIN", "START", "COMMIT", "ROLLBACK":
		return st, apperr.New(apperr.CodeInvalidArgument, "受控写入由引擎自动管理事务边界，禁止在脚本内混入显式事务控制语句", 2)
	default:
		return st, apperr.New(apperr.CodeInvalidArgument, "不支持的 SQL 操作类型: "+first, 2)
	}
	if opts.ReadOnly && !st.IsRead {
		return st, apperr.New(apperr.CodeProductionReadOnly, "只读模式禁止执行写入或事务变更语句: "+first, 3)
	}

	aliasSet, tablePos := collectAliasesAndTablePositions(toks)
	hasFrom := false
	showTableFirst := st.Kind == "show" && isTableFirstShow(toks)
	showFromCount, showDepth := 0, 0
	for i, t := range toks {
		if t.raw == "(" {
			showDepth++
		} else if t.raw == ")" && showDepth > 0 {
			showDepth--
		}
		if (t.kind == tokWord || t.kind == tokQuotedIdent) && i+1 < len(toks) && toks[i+1].raw == "(" && dangerousFuncs[t.upper] {
			return st, apperr.New(apperr.CodeDangerousFunctionDenied, "禁止调用危险函数: "+t.upper, 3)
		}
		if t.kind == tokWord && t.upper == "INTO" && i+1 < len(toks) && (toks[i+1].upper == "OUTFILE" || toks[i+1].upper == "DUMPFILE") {
			code := apperr.CodeUnsafeWriteDenied
			if st.IsRead {
				code = apperr.CodeProductionReadOnly
			}
			return st, apperr.New(code, "禁止使用 INTO OUTFILE / DUMPFILE", 3)
		}
		if st.IsRead && t.kind == tokWord {
			if t.upper == "FOR" && i+1 < len(toks) && (toks[i+1].upper == "UPDATE" || toks[i+1].upper == "SHARE") {
				return st, apperr.New(apperr.CodeProductionReadOnly, "只读查询禁止使用 FOR UPDATE / FOR SHARE", 3)
			}
			if t.upper == "LOCK" && i+3 < len(toks) && toks[i+1].upper == "IN" && toks[i+2].upper == "SHARE" && toks[i+3].upper == "MODE" {
				return st, apperr.New(apperr.CodeProductionReadOnly, "只读查询禁止使用 LOCK IN SHARE MODE", 3)
			}
			if t.upper == "JOIN" || t.upper == "STRAIGHT_JOIN" {
				st.HasJoin = true
			}
			if t.upper == "FROM" {
				hasFrom = true
			}
		}
		if t.raw == "@" || t.raw == ":=" {
			return st, apperr.New(apperr.CodeInvalidArgument, "禁止在受控 SQL 中使用用户变量赋值", 2)
		}
		if t.raw == "{" || t.raw == "}" {
			return st, apperr.New(apperr.CodeInvalidArgument, "禁止在受控 SQL 中使用花括号或 ODBC 转义语法", 2)
		}
		if (t.kind == tokWord || t.kind == tokQuotedIdent) && i+2 < len(toks) && toks[i+1].raw == "." {
			isSchemaPos := tablePos[i] || (i+4 < len(toks) && toks[i+3].raw == ".") || (i+3 < len(toks) && toks[i+3].raw == "(")
			if isSchemaPos || !aliasSet[strings.ToLower(t.raw)] {
				if err := checkDatabaseAccess(t.raw, st.IsRead, opts.TargetDB, catalogSet); err != nil {
					return st, err
				}
			}
		}
		if st.Kind == "show" && showDepth == 0 && t.kind == tokWord && (t.upper == "FROM" || t.upper == "IN") && i+1 < len(toks) {
			showFromCount++
			checkDB := (!showTableFirst && showFromCount == 1) || (showTableFirst && showFromCount == 2)
			if checkDB {
				if next := toks[i+1]; (next.kind == tokWord || next.kind == tokQuotedIdent) && (i+2 >= len(toks) || toks[i+2].raw != ".") {
					if err := checkDatabaseAccess(next.raw, true, opts.TargetDB, catalogSet); err != nil {
						return st, err
					}
				}
			}
		}
	}
	if st.Kind == "select" && (st.HasJoin || hasFrom) {
		st.NeedsExplain = true
	}
	return st, nil
}

func collectAliasesAndTablePositions(toks []token) (map[string]bool, map[int]bool) {
	aliases, tablePos := make(map[string]bool), make(map[int]bool)
	cteNames, _ := parseCTEHeader(toks)
	for _, n := range cteNames {
		aliases[n] = true
	}
	// Stack per parenthesis depth keeps outer FROM/JOIN context intact across derived tables.
	inTable, expectTable := []bool{false}, []bool{false}
	isCreateTable := len(toks) >= 2 && toks[0].kind == tokWord && toks[0].upper == "CREATE"
	inCreateTarget := false
	createTargetEndIdx := -1
	for i := 0; i < len(toks); i++ {
		t, d := toks[i], len(inTable)-1
		if t.raw == "(" {
			inCreateTarget = false
			pushTable := false
			if inTable[d] && expectTable[d] {
				j := i + 1
				for j < len(toks) && toks[j].raw == "(" {
					j++
				}
				if j < len(toks) && !(toks[j].kind == tokWord && (toks[j].upper == "SELECT" || toks[j].upper == "WITH" || toks[j].upper == "VALUES" || toks[j].upper == "TABLE")) {
					pushTable = true
				}
			}
			inTable = append(inTable, pushTable)
			expectTable = append(expectTable, pushTable)
			continue
		}
		if t.raw == ")" {
			if len(inTable) > 1 {
				inTable, expectTable = inTable[:d], expectTable[:d]
				d = len(inTable) - 1
			}
			expectTable[d] = false
			// Derived table optional alias: (...) [AS] alias
			if inTable[d] && i+1 < len(toks) {
				if toks[i+1].kind == tokWord && toks[i+1].upper == "AS" && i+2 < len(toks) && (toks[i+2].kind == tokWord || toks[i+2].kind == tokQuotedIdent) {
					aliases[strings.ToLower(toks[i+2].raw)] = true
					i += 2
				} else if (toks[i+1].kind == tokWord && !sqlClauseStopWords[toks[i+1].upper]) || toks[i+1].kind == tokQuotedIdent {
					aliases[strings.ToLower(toks[i+1].raw)] = true
					i++
				}
			}
			continue
		}
		if t.kind == tokWord {
			switch t.upper {
			case "TABLE":
				if isCreateTable && d == 0 && createTargetEndIdx < 0 {
					inCreateTarget = true
				}
				inTable[d], expectTable[d] = true, true
				continue
			case "FROM", "JOIN", "STRAIGHT_JOIN", "UPDATE", "INSERT", "REPLACE", "INTO", "VIEW", "TRUNCATE", "DESC", "DESCRIBE", "EXISTS":
				inTable[d], expectTable[d] = true, true
				continue
			case "LIKE":
				if isCreateTable && createTargetEndIdx >= 0 &&
					((d == 0 && i == createTargetEndIdx+1) || (d == 1 && i == createTargetEndIdx+2 && toks[i-1].raw == "(")) {
					inTable[d], expectTable[d] = true, true
					continue
				}
			case "RENAME":
				if i+1 < len(toks) {
					switch toks[i+1].upper {
					case "TO", "AS":
						inTable[d], expectTable[d] = true, true
						i++
					case "COLUMN", "INDEX", "KEY", "PARTITION":
						// Non-table RENAME sub-clause; do not expect a table name.
					default:
						inTable[d], expectTable[d] = true, true
					}
				}
				continue
			case "USING":
				if i+1 < len(toks) && toks[i+1].raw != "(" {
					inTable[d], expectTable[d] = true, true
				} else {
					inTable[d], expectTable[d] = false, false
				}
				continue
			case "WHERE", "SET", "ON", "GROUP", "ORDER", "HAVING", "LIMIT", "UNION", "INTERSECT", "EXCEPT", "VALUES", "VALUE", "SELECT", "FOR", "LOCK":
				inCreateTarget = false
				inTable[d], expectTable[d] = false, false
				continue
			}
		}
		if inTable[d] {
			if t.raw == "," {
				expectTable[d] = true
				continue
			}
			if expectTable[d] && (t.kind == tokWord || t.kind == tokQuotedIdent) {
				if t.kind == tokWord {
					switch t.upper {
					case "LOW_PRIORITY", "QUICK", "IGNORE", "HIGH_PRIORITY", "DELAYED", "INTO":
						continue
					case "IF", "NOT", "EXISTS":
						if inCreateTarget {
							continue
						}
					}
				}
				tablePos[i] = true
				expectTable[d] = false
				tblIdx := i
				if i+2 < len(toks) && toks[i+1].raw == "." && (toks[i+2].kind == tokWord || toks[i+2].kind == tokQuotedIdent) {
					tblIdx = i + 2
					i += 2
				}
				if inCreateTarget {
					inCreateTarget = false
					inTable[d] = false
					createTargetEndIdx = i
					continue
				}
				hasExplicitAlias := false
				if i+1 < len(toks) && toks[i+1].kind == tokWord && toks[i+1].upper == "AS" {
					if i+2 < len(toks) && (toks[i+2].kind == tokWord || toks[i+2].kind == tokQuotedIdent) {
						aliases[strings.ToLower(toks[i+2].raw)] = true
						hasExplicitAlias = true
						i += 2
					}
				} else if i+1 < len(toks) && (toks[i+1].kind == tokWord || toks[i+1].kind == tokQuotedIdent) && !(i+2 < len(toks) && toks[i+2].raw == ".") {
					if toks[i+1].kind == tokQuotedIdent || !sqlClauseStopWords[toks[i+1].upper] {
						aliases[strings.ToLower(toks[i+1].raw)] = true
						hasExplicitAlias = true
						i++
					}
				}
				if !hasExplicitAlias {
					aliases[strings.ToLower(toks[tblIdx].raw)] = true
				}
			}
		}
	}
	return aliases, tablePos
}

func checkDatabaseAccess(schema string, isRead bool, targetDB string, catalogSet map[string]bool) error {
	lower := strings.ToLower(schema)
	if systemDatabases[lower] {
		return apperr.New(apperr.CodeSystemDatabaseDenied, "禁止访问系统库: "+schema, 3)
	}
	if targetDB != "" && strings.EqualFold(schema, targetDB) {
		return nil
	}
	if !isRead {
		return apperr.New(apperr.CodeCrossDatabaseDenied, "写操作禁止跨库引用: "+schema, 3)
	}
	if len(catalogSet) == 0 {
		return apperr.New(apperr.CodeCrossDatabaseDenied, "实例尚未完成目录探测（discover），禁止跨库只读引用: "+schema, 3)
	}
	if !catalogSet[lower] {
		return apperr.New(apperr.CodeCrossDatabaseDenied, "跨库只读目标不在当前服务器可见目录中: "+schema, 3)
	}
	return nil
}

func hasEffectiveTopLevelWhereOrLimit(toks []token, startIdx int, noBackslashEscapes bool) bool {
	depth, whereIdx, limitIdx := 0, -1, -1
	for i := startIdx; i < len(toks); i++ {
		if toks[i].raw == "(" {
			depth++
		} else if toks[i].raw == ")" && depth > 0 {
			depth--
		} else if depth == 0 && toks[i].kind == tokWord {
			if toks[i].upper == "LIMIT" && limitIdx < 0 {
				limitIdx = i
			}
			if toks[i].upper == "WHERE" && whereIdx < 0 {
				whereIdx = i
			}
		}
	}
	if whereIdx >= 0 && whereIdx+1 < len(toks) {
		endIdx, depth := len(toks), 0
		for i := whereIdx + 1; i < len(toks); i++ {
			if toks[i].raw == "(" {
				depth++
			} else if toks[i].raw == ")" && depth > 0 {
				depth--
			} else if depth == 0 && toks[i].kind == tokWord {
				switch toks[i].upper {
				case "ORDER", "GROUP", "HAVING", "LIMIT", "FOR", "LOCK":
					endIdx, i = i, len(toks)
				}
			}
		}
		whereToks := toks[whereIdx+1 : endIdx]
		if len(whereToks) > 0 && !isTautologyExpr(whereToks, noBackslashEscapes) {
			return true
		}
	}
	if limitIdx >= 0 && limitIdx+1 < len(toks) {
		return isBoundedWriteLimit(toks[limitIdx+1:])
	}
	return false
}

func isBoundedWriteLimit(afterLimit []token) bool {
	if len(afterLimit) == 0 || afterLimit[0].kind != tokNumber {
		return false
	}
	first, err := strconv.ParseInt(afterLimit[0].raw, 10, 64)
	if err != nil || first < 0 {
		return false
	}
	// LIMIT offset, row_count
	if len(afterLimit) >= 3 && afterLimit[1].raw == "," {
		if afterLimit[2].kind != tokNumber {
			return false
		}
		cnt, err := strconv.ParseInt(afterLimit[2].raw, 10, 64)
		return err == nil && cnt >= 1 && cnt <= MaxUnconditionalWriteLimit
	}
	// LIMIT row_count [OFFSET offset]
	return first >= 1 && first <= MaxUnconditionalWriteLimit
}

func isTautologyExpr(toks []token, noBackslashEscapes bool) bool {
	toks = stripOuterParens(toks)
	if len(toks) == 0 {
		return false
	}
	if parts := splitTopLevelLogical(toks, "OR"); len(parts) > 1 {
		for _, p := range parts {
			if isTautologyExpr(p, noBackslashEscapes) {
				return true
			}
		}
		return false
	}
	if parts := splitTopLevelLogical(toks, "AND"); len(parts) > 1 {
		for _, p := range parts {
			if !isTautologyExpr(p, noBackslashEscapes) {
				return false
			}
		}
		return true
	}
	if len(toks) >= 2 && ((toks[0].kind == tokWord && toks[0].upper == "NOT") || (toks[0].kind == tokSymbol && toks[0].raw == "!")) {
		inner := stripOuterParens(toks[1:])
		return len(inner) == 1 && ((inner[0].kind == tokWord && inner[0].upper == "FALSE") || (inner[0].kind == tokNumber && isZeroNum(inner[0].raw)))
	}
	if len(toks) == 1 {
		return (toks[0].kind == tokWord && toks[0].upper == "TRUE") || (toks[0].kind == tokNumber && !isZeroNum(toks[0].raw))
	}
	if len(toks) == 2 && (toks[0].raw == "+" || toks[0].raw == "-") && toks[1].kind == tokNumber {
		return !isZeroNum(toks[1].raw)
	}
	// Constant EXISTS (SELECT 1) without FROM clause
	if len(toks) >= 4 && toks[0].kind == tokWord && toks[0].upper == "EXISTS" && toks[1].raw == "(" && toks[len(toks)-1].raw == ")" {
		inner := toks[2 : len(toks)-1]
		if !hasTopLevelWord(inner, "FROM") {
			return true
		}
		return false
	}
	// NULL IS NULL / <non-null literal> IS NOT NULL
	if len(toks) == 3 && toks[0].kind == tokWord && toks[0].upper == "NULL" && toks[1].upper == "IS" && toks[2].upper == "NULL" {
		return true
	}
	if len(toks) == 4 && toks[1].upper == "IS" && toks[2].upper == "NOT" && toks[3].upper == "NULL" {
		if _, _, _, ok := parseLiteralOperand(toks[:1], noBackslashEscapes); ok {
			return true
		}
	}
	if len(toks) == 5 && toks[2].upper == "IS" && toks[3].upper == "NOT" && toks[4].upper == "NULL" {
		if _, _, _, ok := parseLiteralOperand(toks[:2], noBackslashEscapes); ok {
			return true
		}
	}
	// Literal comparison: <lit> op <lit>
	for i := 1; i < len(toks)-1; i++ {
		if toks[i].kind != tokSymbol {
			continue
		}
		switch toks[i].raw {
		case "=", "!=", "<>", "<=>", "<", "<=", ">", ">=":
			if lv, lnum, lkind, lok := parseLiteralOperand(toks[:i], noBackslashEscapes); lok {
				if rv, rnum, rkind, rok := parseLiteralOperand(toks[i+1:], noBackslashEscapes); rok {
					return evalLiteralCmp(toks[i].raw, lv, lnum, lkind, rv, rnum, rkind)
				}
			}
		}
	}
	return false
}

func hasTopLevelWord(toks []token, word string) bool {
	depth := 0
	for _, t := range toks {
		if t.raw == "(" {
			depth++
		} else if t.raw == ")" && depth > 0 {
			depth--
		} else if depth == 0 && t.kind == tokWord && t.upper == word {
			return true
		}
	}
	return false
}

func parseLiteralOperand(toks []token, noBackslashEscapes bool) (strVal string, numVal float64, kind string, ok bool) {
	toks = stripOuterParens(toks)
	if len(toks) == 2 && (toks[0].raw == "+" || toks[0].raw == "-") && toks[1].kind == tokNumber {
		f, ok := parseSQLNumber(toks[1].raw)
		if !ok {
			return "", 0, "", false
		}
		if toks[0].raw == "-" {
			f = -f
		}
		return "", f, "num", true
	}
	if len(toks) != 1 {
		return "", 0, "", false
	}
	t := toks[0]
	switch t.kind {
	case tokNumber:
		f, ok := parseSQLNumber(t.raw)
		if !ok {
			return "", 0, "", false
		}
		return "", f, "num", true
	case tokString:
		return unquoteSQLString(t.raw, noBackslashEscapes), 0, "str", true
	case tokWord:
		if t.upper == "TRUE" {
			return "", 1, "num", true
		}
		if t.upper == "FALSE" {
			return "", 0, "num", true
		}
	}
	return "", 0, "", false
}

// parseSQLNumber parses decimal/float, 0x-hex, and 0b-binary SQL numeric literals.
func parseSQLNumber(raw string) (float64, bool) {
	base := 0
	digits := ""
	switch {
	case strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X"):
		base, digits = 16, raw[2:]
	case strings.HasPrefix(raw, "0b") || strings.HasPrefix(raw, "0B"):
		base, digits = 2, raw[2:]
	}
	if base != 0 {
		if digits == "" {
			return 0, false
		}
		if u, err := strconv.ParseUint(digits, base, 64); err == nil {
			return float64(u), true
		}
		bi, ok := new(big.Int).SetString(digits, base)
		if !ok {
			return 0, false
		}
		f, _ := new(big.Float).SetInt(bi).Float64()
		return f, true
	}
	f, err := strconv.ParseFloat(raw, 64)
	return f, err == nil
}

// unquoteSQLString strips outer single/double quotes and unescapes doubled quotes / backslashes.
func unquoteSQLString(raw string, noBackslashEscapes bool) string {
	if len(raw) < 2 {
		return raw
	}
	q := raw[0]
	if (q != '\'' && q != '"') || raw[len(raw)-1] != q {
		return raw
	}
	body := raw[1 : len(raw)-1]
	var sb strings.Builder
	sb.Grow(len(body))
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !noBackslashEscapes && c == '\\' && i+1 < len(body) {
			i++
			switch body[i] {
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case '0':
				sb.WriteByte(0)
			default:
				sb.WriteByte(body[i])
			}
			continue
		}
		if c == q && i+1 < len(body) && body[i+1] == q {
			sb.WriteByte(q)
			i++
			continue
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

func evalLiteralCmp(op, ls string, ln float64, lk, rs string, rn float64, rk string) bool {
	if lk == "num" && rk == "num" {
		switch op {
		case "=", "<=>":
			return ln == rn
		case "!=", "<>":
			return ln != rn
		case "<":
			return ln < rn
		case "<=":
			return ln <= rn
		case ">":
			return ln > rn
		case ">=":
			return ln >= rn
		}
		return false
	}
	if lk == "str" && rk == "str" {
		lFold, rFold := strings.ToLower(ls), strings.ToLower(rs)
		switch op {
		case "=", "<=>":
			return strings.EqualFold(ls, rs)
		case "!=", "<>":
			return !strings.EqualFold(ls, rs)
		case "<":
			return ls < rs || lFold < rFold
		case "<=":
			return ls <= rs || lFold <= rFold
		case ">":
			return ls > rs || lFold > rFold
		case ">=":
			return ls >= rs || lFold >= rFold
		}
	}
	return false
}

func isZeroNum(raw string) bool {
	if strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X") || strings.HasPrefix(raw, "0b") || strings.HasPrefix(raw, "0B") {
		digits := raw[2:]
		if digits == "" {
			return false
		}
		for i := 0; i < len(digits); i++ {
			if digits[i] != '0' {
				return false
			}
		}
		return true
	}
	f, err := strconv.ParseFloat(raw, 64)
	return err == nil && f == 0
}

func stripOuterParens(toks []token) []token {
	k := 0
	for 2*(k+1) <= len(toks) && toks[k].raw == "(" && toks[len(toks)-1-k].raw == ")" {
		k++
	}
	if k == 0 {
		return toks
	}
	stack := make([]int, 0, k)
	for i, t := range toks {
		if t.raw == "(" {
			stack = append(stack, i)
		} else if t.raw == ")" {
			if len(stack) == 0 {
				return toks
			}
			openIdx := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if openIdx < k && i != len(toks)-1-openIdx {
				k = openIdx
			}
		}
	}
	if len(stack) != 0 {
		return toks
	}
	return toks[k : len(toks)-k]
}

func splitTopLevelLogical(toks []token, op string) [][]token {
	var parts [][]token
	depth, start := 0, 0
	for i, t := range toks {
		if t.raw == "(" {
			depth++
		} else if t.raw == ")" && depth > 0 {
			depth--
		} else if depth == 0 && ((t.kind == tokWord && t.upper == op) || (t.kind == tokSymbol && ((op == "OR" && t.raw == "||") || (op == "AND" && t.raw == "&&")))) {
			parts, start = append(parts, toks[start:i]), i+1
		}
	}
	if start > 0 {
		parts = append(parts, toks[start:])
	}
	return parts
}

func validateShow(toks []token) error {
	if len(toks) < 2 {
		return apperr.New(apperr.CodeSQLSyntaxInvalid, "SHOW 语句不完整", 2)
	}
	switch toks[1].upper {
	case "TABLES", "COLUMNS", "FIELDS", "INDEX", "INDEXES", "KEYS", "STATUS":
		return nil
	case "TABLE":
		if len(toks) >= 3 && toks[2].upper == "STATUS" {
			return nil
		}
	case "FULL":
		if len(toks) >= 3 && (toks[2].upper == "COLUMNS" || toks[2].upper == "FIELDS" || toks[2].upper == "TABLES") {
			return nil
		}
	case "CREATE":
		if len(toks) >= 3 && (toks[2].upper == "TABLE" || toks[2].upper == "VIEW") {
			return nil
		}
	}
	return apperr.New(apperr.CodeInvalidArgument, "不支持的 SHOW 子命令: "+toks[1].upper, 2)
}

func validateDDL(toks []token) (bool, error) {
	if len(toks) < 2 {
		return false, apperr.New(apperr.CodeSQLSyntaxInvalid, "DDL 语句不完整", 2)
	}
	createsTemp := false
	switch toks[0].upper {
	case "CREATE", "DROP":
		objType := ""
		hasTemp := false
		for i := 1; i < len(toks); i++ {
			if toks[i].kind != tokWord {
				break
			}
			switch toks[i].upper {
			case "TEMPORARY":
				hasTemp = true
				continue
			case "OR", "REPLACE", "UNIQUE", "FULLTEXT", "SPATIAL", "IF", "NOT", "EXISTS":
				continue
			default:
				objType = toks[i].upper
			}
			break
		}
		if objType != "TABLE" && objType != "INDEX" && objType != "VIEW" {
			return false, apperr.New(apperr.CodeInvalidArgument, "仅允许对 TABLE/INDEX/VIEW 执行 CREATE/DROP", 2)
		}
		if toks[0].upper == "CREATE" && hasTemp && objType == "TABLE" {
			createsTemp = true
		}
	case "ALTER":
		objType := ""
		for i := 1; i < len(toks); i++ {
			if toks[i].kind != tokWord {
				break
			}
			switch toks[i].upper {
			case "ONLINE", "OFFLINE", "IGNORE":
				continue
			default:
				objType = toks[i].upper
			}
			break
		}
		if objType != "TABLE" && objType != "VIEW" {
			return false, apperr.New(apperr.CodeInvalidArgument, "仅允许对 TABLE/VIEW 执行 ALTER", 2)
		}
	}
	for _, t := range toks {
		if t.upper == "DEFINER" {
			return false, apperr.New(apperr.CodeInvalidArgument, "禁止在 DDL 中指定 DEFINER", 2)
		}
	}
	return createsTemp, nil
}
