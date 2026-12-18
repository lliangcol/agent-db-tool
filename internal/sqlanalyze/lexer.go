package sqlanalyze

import "strings"

var aliasStopWords = map[string]bool{
	"WHERE": true, "ON": true, "USING": true, "JOIN": true, "INNER": true,
	"LEFT": true, "RIGHT": true, "CROSS": true, "STRAIGHT_JOIN": true, "NATURAL": true,
	"OUTER": true, "FULL": true, "GROUP": true, "ORDER": true, "HAVING": true,
	"LIMIT": true, "UNION": true, "INTERSECT": true, "EXCEPT": true, "SET": true,
	"FOR": true, "LOCK": true, "INTO": true, "FORCE": true, "USE": true, "IGNORE": true,
	"PARTITION": true, "WINDOW": true, "VALUES": true, "VALUE": true, "SELECT": true,
	"FROM": true, "AS": true, "OFFSET": true, "FETCH": true,
}

func isASCIISpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func isWordStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$' || b >= 0x80
}

func isWordPart(b byte) bool {
	return isWordStart(b) || (b >= '0' && b <= '9')
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// tokenizeStatements performs a single-pass lexical scan, splitting top-level ';' statements
// and validating quotes/comments/conditional comments.
func tokenizeStatements(sqlText string, opts LexOptions) ([][]Token, error) {
	if strings.ContainsRune(sqlText, '\x00') {
		return nil, &SyntaxError{Message: "SQL 包含非法 NUL 字节"}
	}
	var stmts [][]Token
	var cur []Token
	n, depth := len(sqlText), 0

	for i := 0; i < n; {
		c := sqlText[i]
		if isASCIISpace(c) {
			i++
			continue
		}
		var next byte
		if i+1 < n {
			next = sqlText[i+1]
		}
		// Block comments /* ... */
		if c == '/' && next == '*' {
			if i+2 < n && (sqlText[i+2] == '!' || sqlText[i+2] == '+' || (sqlText[i+2] == 'M' && i+3 < n && sqlText[i+3] == '!')) {
				return nil, &SyntaxError{Message: "禁止使用可执行条件注释 /*!...*/"}
			}
			end := strings.Index(sqlText[i+2:], "*/")
			if end < 0 {
				return nil, &SyntaxError{Message: "SQL 存在未闭合的块注释 /*"}
			}
			i = i + 2 + end + 2
			continue
		}
		// Line comments: -- <space|tab|CR|LF|EOF> or #
		if (c == '-' && next == '-' && (i+2 >= n || isASCIISpace(sqlText[i+2]))) || c == '#' {
			nl := strings.IndexByte(sqlText[i:], '\n')
			if nl < 0 {
				break
			}
			i += nl + 1
			continue
		}
		// Backtick quoted identifier
		if c == '`' {
			val, nextIdx, ok := scanQuoted(sqlText, i, '`', false)
			if !ok {
				return nil, &SyntaxError{Message: "SQL 存在未闭合的反引号标识符"}
			}
			cur = append(cur, Token{Kind: TokQuotedIdent, Raw: val, Upper: strings.ToUpper(val)})
			i = nextIdx
			continue
		}
		// Single-quoted string literal
		if c == '\'' {
			val, nextIdx, ok := scanQuoted(sqlText, i, '\'', !opts.NoBackslashEscapes)
			if !ok {
				return nil, &SyntaxError{Message: "SQL 存在未闭合的单引号字符串"}
			}
			cur = append(cur, Token{Kind: TokString, Raw: val})
			i = nextIdx
			continue
		}
		// Double-quoted identifier (if AnsiQuotes) or string literal
		if c == '"' {
			val, nextIdx, ok := scanQuoted(sqlText, i, '"', !opts.NoBackslashEscapes && !opts.AnsiQuotes)
			if !ok {
				return nil, &SyntaxError{Message: "SQL 存在未闭合的双引号"}
			}
			if opts.AnsiQuotes {
				cur = append(cur, Token{Kind: TokQuotedIdent, Raw: val, Upper: strings.ToUpper(val)})
			} else {
				cur = append(cur, Token{Kind: TokString, Raw: val})
			}
			i = nextIdx
			continue
		}
		// Numbers
		if isDigit(c) || (c == '.' && i+1 < n && isDigit(sqlText[i+1])) {
			j := i
			hasDot := c == '.'
			if hasDot {
				j++
			}
			for j < n && isDigit(sqlText[j]) {
				j++
			}
			if !hasDot && j < n && sqlText[j] == '.' {
				j++
				for j < n && isDigit(sqlText[j]) {
					j++
				}
			}
			if j < n && (sqlText[j] == 'e' || sqlText[j] == 'E') {
				k := j + 1
				if k < n && (sqlText[k] == '+' || sqlText[k] == '-') {
					k++
				}
				if k < n && isDigit(sqlText[k]) {
					for k < n && isDigit(sqlText[k]) {
						k++
					}
					j = k
				}
			}
			raw := sqlText[i:j]
			cur = append(cur, Token{Kind: TokNumber, Raw: raw, Upper: raw})
			i = j
			continue
		}
		// Words / keywords / unquoted identifiers
		if isWordStart(c) {
			j := i + 1
			for j < n && isWordPart(sqlText[j]) {
				j++
			}
			raw := sqlText[i:j]
			cur = append(cur, Token{Kind: TokWord, Raw: raw, Upper: strings.ToUpper(raw)})
			i = j
			continue
		}
		// Multi-char operators
		if i+2 < n && sqlText[i:i+3] == "<=>" {
			cur = append(cur, Token{Kind: TokSymbol, Raw: "<=>", Upper: "<=>"})
			i += 3
			continue
		}
		if i+1 < n {
			two := sqlText[i : i+2]
			if two == "!=" || two == "<>" || two == "<=" || two == ">=" {
				cur = append(cur, Token{Kind: TokSymbol, Raw: two, Upper: two})
				i += 2
				continue
			}
		}
		// Single-char symbol
		if c == '(' {
			depth++
		} else if c == ')' && depth > 0 {
			depth--
		} else if c == ';' && depth == 0 {
			if len(cur) > 0 {
				stmts = append(stmts, cur)
				cur = nil
			}
			i++
			continue
		}
		s := sqlText[i : i+1]
		cur = append(cur, Token{Kind: TokSymbol, Raw: s, Upper: s})
		i++
	}
	if len(cur) > 0 {
		stmts = append(stmts, cur)
	}
	return stmts, nil
}

func scanQuoted(s string, start int, quote byte, allowBackslash bool) (string, int, bool) {
	var b strings.Builder
	n := len(s)
	for i := start + 1; i < n; i++ {
		ch := s[i]
		if allowBackslash && ch == '\\' {
			if i+1 >= n {
				return "", 0, false
			}
			b.WriteByte(s[i+1])
			i++
			continue
		}
		if ch == quote {
			if i+1 < n && s[i+1] == quote {
				b.WriteByte(quote)
				i++
				continue
			}
			return b.String(), i + 1, true
		}
		b.WriteByte(ch)
	}
	return "", 0, false
}

// skipParenBlock advances idx past a matching '( ... )' starting at idx (where tokens[idx].Raw == "(").
func skipParenBlock(tokens []Token, idx int) int {
	if idx >= len(tokens) || tokens[idx].Raw != "(" {
		return idx
	}
	depth := 0
	for i := idx; i < len(tokens); i++ {
		if tokens[i].Raw == "(" {
			depth++
		} else if tokens[i].Raw == ")" {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(tokens)
}

// parseCTEHeader parses a leading WITH [RECURSIVE] ... block, returning CTE names and the index of the main statement action.
func parseCTEHeader(tokens []Token) (map[string]bool, int) {
	ctes := make(map[string]bool)
	if len(tokens) == 0 || tokens[0].Kind != TokWord || tokens[0].Upper != "WITH" {
		return ctes, 0
	}
	i := 1
	if i < len(tokens) && tokens[i].Kind == TokWord && tokens[i].Upper == "RECURSIVE" {
		i++
	}
	for i < len(tokens) {
		if tokens[i].Kind != TokWord && tokens[i].Kind != TokQuotedIdent {
			break
		}
		ctes[strings.ToLower(tokens[i].Raw)] = true
		i++
		// Optional column list: cte_name(c1, c2)
		if i < len(tokens) && tokens[i].Raw == "(" {
			i = skipParenBlock(tokens, i)
		}
		if i < len(tokens) && tokens[i].Kind == TokWord && tokens[i].Upper == "AS" {
			i++
		}
		// Optional NOT MATERIALIZED / MATERIALIZED
		if i < len(tokens) && tokens[i].Kind == TokWord && tokens[i].Upper == "NOT" {
			i++
		}
		if i < len(tokens) && tokens[i].Kind == TokWord && tokens[i].Upper == "MATERIALIZED" {
			i++
		}
		if i < len(tokens) && tokens[i].Raw == "(" {
			i = skipParenBlock(tokens, i)
		}
		if i < len(tokens) && tokens[i].Raw == "," {
			i++
			continue
		}
		break
	}
	return ctes, i
}

// DetectMainAction returns the uppercased primary SQL verb after skipping any WITH CTE header.
func DetectMainAction(sqlText string, opts LexOptions) (string, error) {
	stmts, err := tokenizeStatements(sqlText, opts)
	if err != nil {
		return "", err
	}
	if len(stmts) == 0 {
		return "", &SyntaxError{Message: "未检测到有效 SQL 语句"}
	}
	tokens := stmts[0]
	_, mainIdx := parseCTEHeader(tokens)
	for mainIdx < len(tokens) && tokens[mainIdx].Raw == "(" {
		mainIdx++
	}
	if mainIdx >= len(tokens) {
		return "", &SyntaxError{Message: "无法识别 SQL 主动作"}
	}
	return tokens[mainIdx].Upper, nil
}

// ParseSQL lexes sqlText, extracts CTEs, base tables, aliases, placeholders, and top-level LIMIT presence.
func ParseSQL(sqlText, defaultDB string, opts LexOptions) (*ParsedSQL, error) {
	stmts, err := tokenizeStatements(sqlText, opts)
	if err != nil {
		return nil, err
	}
	if len(stmts) == 0 {
		return nil, &SyntaxError{Message: "未检测到有效 SQL 语句"}
	}
	tokens := stmts[0]
	ctes, mainIdx := parseCTEHeader(tokens)
	actionIdx := mainIdx
	for actionIdx < len(tokens) && tokens[actionIdx].Raw == "(" {
		actionIdx++
	}
	mainAction := ""
	if actionIdx < len(tokens) {
		mainAction = tokens[actionIdx].Upper
	}

	p := &ParsedSQL{
		StatementCount:   len(stmts),
		MainAction:       mainAction,
		CTENames:         ctes,
		AliasMap:         make(map[string]TableRef),
		AmbiguousAliases: make(map[string]bool),
		Tokens:           tokens,
	}

	seenBase := make(map[string]bool)
	addTable := func(ref TableRef) {
		if ref.Table == "" {
			return
		}
		if ref.Schema == "" && ctes[strings.ToLower(ref.Table)] {
			return
		}
		if ref.Schema == "" {
			ref.Schema = defaultDB
		}
		baseKey := strings.ToLower(ref.Schema) + "\x00" + strings.ToLower(ref.Table)
		if !seenBase[baseKey] {
			seenBase[baseKey] = true
			p.BaseTables = append(p.BaseTables, TableRef{Schema: ref.Schema, Table: ref.Table})
		}
		aliasKey := strings.ToLower(ref.Alias)
		if aliasKey == "" {
			aliasKey = strings.ToLower(ref.Table)
		}
		if p.AmbiguousAliases[aliasKey] {
			return
		}
		if prev, exists := p.AliasMap[aliasKey]; exists {
			prevKey := strings.ToLower(prev.Schema) + "\x00" + strings.ToLower(prev.Table)
			if prevKey != baseKey {
				delete(p.AliasMap, aliasKey)
				p.AmbiguousAliases[aliasKey] = true
			}
			return
		}
		p.AliasMap[aliasKey] = ref
	}

	// Count placeholders, detect top-level LIMIT, and extract FROM / JOIN / UPDATE / DELETE tables.
	depth := 0
	inFromComma := false
	fromDepth := -1
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.Raw == "?" {
			p.PlaceholderCount++
			continue
		}
		if tok.Raw == "(" {
			depth++
			continue
		}
		if tok.Raw == ")" {
			if depth > 0 {
				if inFromComma && depth == fromDepth {
					inFromComma = false
				}
				depth--
			}
			continue
		}
		if tok.Kind == TokWord && tok.Upper == "LIMIT" && depth == 0 {
			p.HasTopLevelLimit = true
		}

		// Reset comma-join tracking when leaving FROM clause
		if inFromComma && depth == fromDepth && tok.Kind == TokWord {
			switch tok.Upper {
			case "WHERE", "GROUP", "ORDER", "HAVING", "LIMIT", "UNION", "INTERSECT", "EXCEPT", "FOR", "LOCK", "WINDOW", "SET":
				inFromComma = false
			}
		}

		isTableIntro := false
		if tok.Kind == TokWord {
			switch tok.Upper {
			case "FROM", "JOIN":
				isTableIntro = true
				if tok.Upper == "FROM" {
					inFromComma = true
					fromDepth = depth
				}
			case "UPDATE":
				isTableIntro = true
			}
		} else if tok.Raw == "," && inFromComma && depth == fromDepth {
			isTableIntro = true
		}

		if !isTableIntro {
			continue
		}
		nextIdx := i + 1
		// Handle DELETE FROM or DELETE alias FROM
		if nextIdx >= len(tokens) {
			continue
		}
		// Skip derived tables FROM (SELECT ...)
		if tokens[nextIdx].Raw == "(" {
			continue
		}
		ref, endIdx, ok := parseTableRef(tokens, nextIdx)
		if ok {
			addTable(ref)
			i = endIdx - 1
		}
	}
	return p, nil
}

func isIdentToken(t Token) bool {
	return t.Kind == TokQuotedIdent || (t.Kind == TokWord && !aliasStopWords[t.Upper])
}

func parseTableRef(tokens []Token, idx int) (TableRef, int, bool) {
	if idx >= len(tokens) || !isIdentToken(tokens[idx]) {
		return TableRef{}, idx, false
	}
	var ref TableRef
	first := tokens[idx].Raw
	i := idx + 1
	if i+1 < len(tokens) && tokens[i].Raw == "." && (tokens[i+1].Kind == TokWord || tokens[i+1].Kind == TokQuotedIdent) {
		ref.Schema = first
		ref.Table = tokens[i+1].Raw
		i += 2
	} else {
		ref.Table = first
	}
	// Optional PARTITION (...)
	if i < len(tokens) && tokens[i].Kind == TokWord && tokens[i].Upper == "PARTITION" && i+1 < len(tokens) && tokens[i+1].Raw == "(" {
		i = skipParenBlock(tokens, i+1)
	}
	// Optional [AS] alias
	if i < len(tokens) && tokens[i].Kind == TokWord && tokens[i].Upper == "AS" {
		if i+1 < len(tokens) && isIdentToken(tokens[i+1]) {
			ref.Alias = tokens[i+1].Raw
			i += 2
		}
	} else if i < len(tokens) && isIdentToken(tokens[i]) {
		ref.Alias = tokens[i].Raw
		i++
	}
	return ref, i, true
}
