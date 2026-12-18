package dbcore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"

	"github.com/go-sql-driver/mysql"
)

type Role string

const (
	RoleRead  Role = "ro"
	RoleWrite Role = "rw"
)

type ServerIdentity struct {
	Engine             string `json:"engine"`
	Version            string `json:"version"`
	Comment            string `json:"versionComment"`
	CurrentUser        string `json:"currentUser"`
	ReadOnly           bool   `json:"readOnly"`
	SQLMode            string `json:"sqlMode"`
	NoBackslashEscapes bool   `json:"noBackslashEscapes"`
	AnsiQuotes         bool   `json:"ansiQuotes"`
	ConnID             int64  `json:"connectionId"`
}

type cagedConnector struct {
	base driver.Connector
	role Role
	srv  *catalog.ServerSpec
}

func (c *cagedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	raw, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	ident, err := initPhysicalConn(ctx, raw, c.role, c.srv)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	tc := &trackedConn{Conn: raw, ident: ident}
	tc.freshReadOnly.Store(true)
	return tc, nil
}

func (c *cagedConnector) Driver() driver.Driver { return c.base.Driver() }

type trackedConn struct {
	driver.Conn
	ident         *ServerIdentity
	tainted       atomic.Bool
	freshReadOnly atomic.Bool
}

func (t *trackedConn) Ping(ctx context.Context) error {
	if p, ok := t.Conn.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (t *trackedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if e, ok := t.Conn.(driver.ExecerContext); ok {
		return e.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (t *trackedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if q, ok := t.Conn.(driver.QueryerContext); ok {
		return q.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (t *trackedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if p, ok := t.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return t.Conn.Prepare(query)
}

func (t *trackedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := t.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return t.Conn.Begin()
}

func (t *trackedConn) ResetSession(ctx context.Context) error {
	t.freshReadOnly.Store(false)
	if t.tainted.Load() {
		return driver.ErrBadConn
	}
	if r, ok := t.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (t *trackedConn) IsValid() bool {
	if t.tainted.Load() {
		return false
	}
	if v, ok := t.Conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

// TaintConn marks the underlying pooled connection so database/sql discards it instead of reusing it.
func TaintConn(conn *sql.Conn) {
	if conn == nil {
		return
	}
	_ = conn.Raw(func(dc any) error {
		if tc, ok := dc.(*trackedConn); ok {
			tc.tainted.Store(true)
		}
		return nil
	})
}

// RefreshConnReadOnly queries @@read_only on the live connection and returns a shallow copy of ident.
// On a freshly handshaken connection, it consumes the dial-time @@read_only check once with 0 RTT.
func RefreshConnReadOnly(ctx context.Context, conn *sql.Conn, ident *ServerIdentity) (*ServerIdentity, error) {
	if conn == nil || ident == nil {
		return ident, nil
	}
	var skip bool
	_ = conn.Raw(func(dc any) error {
		if tc, ok := dc.(*trackedConn); ok {
			skip = tc.freshReadOnly.CompareAndSwap(true, false)
		}
		return nil
	})
	if skip {
		cp := *ident
		return &cp, nil
	}
	var ro int64
	if err := conn.QueryRowContext(ctx, "SELECT @@read_only").Scan(&ro); err != nil {
		return nil, apperr.AsAppError(err)
	}
	cp := *ident
	cp.ReadOnly = ro != 0
	return &cp, nil
}

func (t *trackedConn) CheckNamedValue(nv *driver.NamedValue) error {
	if c, ok := t.Conn.(driver.NamedValueChecker); ok {
		return c.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

// ConnIdentity extracts the cached ServerIdentity (including ConnID and sql_mode) with 0 RTT.
func ConnIdentity(_ context.Context, conn *sql.Conn) (*ServerIdentity, error) {
	var ident *ServerIdentity
	err := conn.Raw(func(dc any) error {
		if tc, ok := dc.(*trackedConn); ok {
			ident = tc.ident
			return nil
		}
		return apperr.New(apperr.CodeInternalError, "底层连接未经过 cagedConnector 包装", 4)
	})
	if err != nil {
		return nil, err
	}
	if ident == nil {
		return nil, apperr.New(apperr.CodeInternalError, "连接缺少握手身份缓存", 4)
	}
	cp := *ident
	return &cp, nil
}

func initPhysicalConn(ctx context.Context, raw driver.Conn, role Role, srv *catalog.ServerSpec) (*ServerIdentity, error) {
	qc, ok := raw.(driver.QueryerContext)
	ec, eok := raw.(driver.ExecerContext)
	if !ok || !eok {
		return nil, apperr.New(apperr.CodeInternalError, "驱动未实现 QueryerContext/ExecerContext", 4)
	}
	rows, err := qc.QueryContext(ctx, `SELECT CURRENT_USER(), VERSION(), @@version_comment, @@read_only, @@sql_mode, CONNECTION_ID()`, nil)
	if err != nil {
		return nil, apperr.AsAppError(err)
	}
	vals := make([]driver.Value, 6)
	err = rows.Next(vals)
	_ = rows.Close()
	if err != nil {
		return nil, apperr.AsAppError(err)
	}
	version, comment, sqlMode := valToString(vals[1]), valToString(vals[2]), valToString(vals[4])
	eng := "mysql"
	if strings.Contains(strings.ToLower(version+" "+comment), "mariadb") {
		eng = "mariadb"
	}
	upperMode := strings.ToUpper(sqlMode)
	ident := &ServerIdentity{
		Engine: eng, Version: version, Comment: comment, CurrentUser: valToString(vals[0]),
		ReadOnly: valToInt64(vals[3]) != 0, SQLMode: sqlMode,
		NoBackslashEscapes: strings.Contains(upperMode, "NO_BACKSLASH_ESCAPES"),
		AnsiQuotes:         strings.Contains(upperMode, "ANSI_QUOTES"),
		ConnID:             valToInt64(vals[5]),
	}
	if err := verifyGrantsRaw(ctx, qc); err != nil {
		return nil, err
	}
	if err := applyCageRaw(ctx, ec, role, eng, srv); err != nil {
		return nil, err
	}
	return ident, nil
}

var dangerousGrantPrivs = map[string]bool{
	"FILE":                    true,
	"SUPER":                   true,
	"SHUTDOWN":                true,
	"SYSTEM_VARIABLES_ADMIN":  true,
	"SESSION_VARIABLES_ADMIN": true,
	"CONNECTION_ADMIN":        true,
	"BACKUP_ADMIN":            true,
	"CLONE_ADMIN":             true,
	"BINLOG_ADMIN":            true,
	"ROLE_ADMIN":              true,
	"SYSTEM_USER":             true,
}

func verifyGrantsRaw(ctx context.Context, qc driver.QueryerContext) error {
	rows, err := qc.QueryContext(ctx, `SHOW GRANTS`, nil)
	if err != nil {
		return apperr.AsAppError(err)
	}
	var roleExprs []string
	seenRoles := make(map[string]bool)
	vals := make([]driver.Value, 1)
	for {
		err := rows.Next(vals)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = rows.Close()
			return apperr.AsAppError(err)
		}
		line := valToString(vals[0])
		if err := checkGrantLine(line); err != nil {
			_ = rows.Close()
			return err
		}
		roles, rExtractErr := extractGrantedRoles(line)
		if rExtractErr != nil {
			_ = rows.Close()
			return rExtractErr
		}
		for _, role := range roles {
			if !seenRoles[role] {
				seenRoles[role] = true
				roleExprs = append(roleExprs, role)
			}
		}
	}
	_ = rows.Close()
	if len(roleExprs) == 0 {
		return nil
	}
	rRows, rErr := qc.QueryContext(ctx, "SHOW GRANTS FOR CURRENT_USER() USING "+strings.Join(roleExprs, ", "), nil)
	if rErr != nil {
		// MariaDB / older MySQL without USING clause: errno 1064 fallback to per-role SHOW GRANTS FOR <role>.
		var myErr *mysql.MySQLError
		if errors.As(rErr, &myErr) && myErr.Number == 1064 {
			return verifyRolesFallback(ctx, qc, roleExprs, seenRoles)
		}
		return apperr.AsAppError(rErr)
	}
	defer rRows.Close()
	for {
		err := rRows.Next(vals)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return apperr.AsAppError(err)
		}
		if err := checkGrantLine(valToString(vals[0])); err != nil {
			return err
		}
	}
}

func verifyRolesFallback(ctx context.Context, qc driver.QueryerContext, queue []string, seenRoles map[string]bool) error {
	const maxExpandedRoles = 64
	vals := make([]driver.Value, 1)
	for i := 0; i < len(queue); i++ {
		if i >= maxExpandedRoles {
			return apperr.New(apperr.CodeAccountPrivilegesDenied, "账号角色展开层级过多，拒绝连接", 3)
		}
		role := queue[i]
		rRows, err := qc.QueryContext(ctx, "SHOW GRANTS FOR "+role, nil)
		if err != nil {
			return apperr.AsAppError(err)
		}
		for {
			nErr := rRows.Next(vals)
			if errors.Is(nErr, io.EOF) {
				break
			}
			if nErr != nil {
				_ = rRows.Close()
				return apperr.AsAppError(nErr)
			}
			line := valToString(vals[0])
			if cErr := checkGrantLine(line); cErr != nil {
				_ = rRows.Close()
				return cErr
			}
			nested, rErr := extractGrantedRoles(line)
			if rErr != nil {
				_ = rRows.Close()
				return rErr
			}
			for _, nr := range nested {
				if !seenRoles[nr] {
					seenRoles[nr] = true
					queue = append(queue, nr)
				}
			}
		}
		_ = rRows.Close()
	}
	return nil
}

func isSafeRoleToken(role string) bool {
	if role == "" || len(role) > 128 {
		return false
	}
	for _, bad := range []string{";", "\r", "\n", "--", "/*"} {
		if strings.Contains(role, bad) {
			return false
		}
	}
	return true
}

func asciiUpper(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

// indexOutsideQuotes finds the first occurrence of needle in s outside backtick and single-quoted literals.
func indexOutsideQuotes(s, needle string) int {
	if needle == "" {
		return 0
	}
	inBacktick, inSingle := false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inBacktick {
			if ch == '`' {
				if i+1 < len(s) && s[i+1] == '`' {
					i++
					continue
				}
				inBacktick = false
			}
			continue
		}
		if inSingle {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if ch == '`' {
			inBacktick = true
			continue
		}
		if ch == '\'' {
			inSingle = true
			continue
		}
		if i+len(needle) <= len(s) && s[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func extractGrantedRoles(line string) ([]string, error) {
	trimmed := strings.TrimSpace(line)
	upper := asciiUpper(trimmed)
	if !strings.HasPrefix(upper, "GRANT ") || indexOutsideQuotes(upper, " ON ") >= 0 {
		return nil, nil
	}
	toIdx := indexOutsideQuotes(upper, " TO ")
	if toIdx <= 6 {
		return nil, nil
	}
	rolesPart := trimmed[6:toIdx]
	var roles []string
	var cur strings.Builder
	inBacktick, inSingle := false, false
	for i := 0; i < len(rolesPart); i++ {
		ch := rolesPart[i]
		if ch == '`' && !inSingle {
			if inBacktick && i+1 < len(rolesPart) && rolesPart[i+1] == '`' {
				cur.WriteString("``")
				i++
				continue
			}
			inBacktick = !inBacktick
			cur.WriteByte(ch)
			continue
		}
		if ch == '\'' && !inBacktick {
			if inSingle && i+1 < len(rolesPart) && rolesPart[i+1] == '\'' {
				cur.WriteString("''")
				i++
				continue
			}
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '\\' && inSingle && i+1 < len(rolesPart) {
			cur.WriteByte(ch)
			i++
			cur.WriteByte(rolesPart[i])
			continue
		}
		if ch == ',' && !inBacktick && !inSingle {
			role := strings.TrimSpace(cur.String())
			cur.Reset()
			if !isSafeRoleToken(role) {
				return nil, apperr.New(apperr.CodeAccountPrivilegesDenied, "无法安全解析数据库账号角色授权", 3)
			}
			roles = append(roles, role)
			continue
		}
		cur.WriteByte(ch)
	}
	if inBacktick || inSingle {
		return nil, apperr.New(apperr.CodeAccountPrivilegesDenied, "无法安全解析数据库账号角色授权", 3)
	}
	role := strings.TrimSpace(cur.String())
	if role != "" {
		if !isSafeRoleToken(role) {
			return nil, apperr.New(apperr.CodeAccountPrivilegesDenied, "无法安全解析数据库账号角色授权", 3)
		}
		roles = append(roles, role)
	}
	return roles, nil
}

func checkGrantLine(line string) error {
	upper := asciiUpper(strings.TrimSpace(line))
	if indexOutsideQuotes(upper, "WITH GRANT OPTION") >= 0 {
		return apperr.New(apperr.CodeAccountPrivilegesDenied, "禁止使用带有 WITH GRANT OPTION 的数据库账号", 3)
	}
	gIdx := strings.Index(upper, "GRANT ")
	if gIdx < 0 {
		return nil
	}
	rest := upper[gIdx+6:]
	onIdx := indexOutsideQuotes(rest, " ON ")
	if onIdx <= 0 {
		return nil
	}
	privsPart := rest[:onIdx]
	scopePart := strings.TrimSpace(rest[onIdx+4:])
	isGlobal := strings.HasPrefix(scopePart, "*.*")
	for _, rawPriv := range strings.Split(privsPart, ",") {
		priv := strings.TrimSpace(rawPriv)
		if dangerousGrantPrivs[priv] {
			return apperr.New(apperr.CodeAccountPrivilegesDenied, fmt.Sprintf("禁止使用具备 %s 权限的数据库账号", priv), 3)
		}
		if isGlobal && (priv == "ALL" || priv == "ALL PRIVILEGES") {
			return apperr.New(apperr.CodeAccountPrivilegesDenied, "禁止使用全局 ALL PRIVILEGES 账号", 3)
		}
	}
	return nil
}

func effectiveCageLimits(srv *catalog.ServerSpec) (execMs, selectLimit, maxJoin int64) {
	if srv != nil {
		execMs, selectLimit, maxJoin = srv.MaxExecMs, srv.SelectLimit, srv.MaxJoinSize
	}
	if execMs <= 0 {
		execMs = 10000
	}
	if selectLimit <= 0 {
		selectLimit = 500
	}
	if maxJoin <= 0 {
		maxJoin = 1000000
	}
	return execMs, selectLimit, maxJoin
}

func applyCageRaw(ctx context.Context, ec driver.ExecerContext, role Role, engine string, srv *catalog.ServerSpec) error {
	execMs, selectLimit, maxJoin := effectiveCageLimits(srv)
	timeoutVar := fmt.Sprintf("max_execution_time = %d", execMs)
	if engine == "mariadb" {
		timeoutVar = fmt.Sprintf("max_statement_time = %d", int64(math.Max(1, math.Ceil(float64(execMs)/1000.0))))
	}
	var primary, fallback string
	if role == RoleRead {
		primary = fmt.Sprintf("SET SESSION transaction_read_only = 1, sql_select_limit = %d, max_join_size = %d, %s", selectLimit, maxJoin, timeoutVar)
		fallback = fmt.Sprintf("SET SESSION transaction_read_only = 1, sql_select_limit = %d, max_join_size = %d", selectLimit, maxJoin)
	} else {
		primary = fmt.Sprintf("SET SESSION transaction_read_only = 0, sql_select_limit = DEFAULT, max_join_size = %d, %s", maxJoin, timeoutVar)
		fallback = fmt.Sprintf("SET SESSION transaction_read_only = 0, sql_select_limit = DEFAULT, max_join_size = %d", maxJoin)
	}
	if _, err := ec.ExecContext(ctx, primary, nil); err != nil {
		if _, fErr := ec.ExecContext(ctx, fallback, nil); fErr != nil {
			return apperr.AsAppError(fErr)
		}
	}
	return nil
}

func valToString(v driver.Value) string {
	switch x := v.(type) {
	case nil:
		return ""
	case []byte:
		return string(x)
	case string:
		return x
	default:
		return fmt.Sprint(x)
	}
}

func valToInt64(v driver.Value) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case uint64:
		return int64(x)
	case []byte:
		n, _ := strconv.ParseInt(string(x), 10, 64)
		return n
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	default:
		return 0
	}
}

func CheckReplicaLag(ctx context.Context, conn *sql.Conn, engine string, readOnly bool, maxLagSeconds int64) (int64, error) {
	q := "SHOW REPLICA STATUS"
	if engine == "mariadb" {
		q = "SHOW SLAVE STATUS"
	}
	rows, err := conn.QueryContext(ctx, q)
	if err != nil && engine != "mariadb" {
		rows, err = conn.QueryContext(ctx, "SHOW SLAVE STATUS")
	}
	if err != nil {
		return -1, apperr.New(apperr.CodeReplicaLagExceeded, fmt.Sprintf("无法读取从库复制状态: %v", err), 4)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return -1, apperr.New(apperr.CodeReplicaLagExceeded, fmt.Sprintf("读取从库复制状态失败: %v", err), 4)
		}
		if !readOnly {
			return -1, apperr.New(apperr.CodeReplicaLagExceeded, "节点未处于从库复制状态，无法满足最大延迟约束", 4)
		}
		return 0, nil
	}
	cols, err := rows.Columns()
	if err != nil {
		return -1, apperr.New(apperr.CodeReplicaLagExceeded, err.Error(), 4)
	}
	vals := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return -1, apperr.New(apperr.CodeReplicaLagExceeded, err.Error(), 4)
	}
	var ioRun, sqlRun, lagStr string
	for i, name := range cols {
		switch strings.ToLower(name) {
		case "replica_io_running", "slave_io_running":
			ioRun = string(vals[i])
		case "replica_sql_running", "slave_sql_running":
			sqlRun = string(vals[i])
		case "seconds_behind_source", "seconds_behind_master", "slave_seconds_behind_master":
			lagStr = string(vals[i])
		}
	}
	if !strings.EqualFold(ioRun, "Yes") || !strings.EqualFold(sqlRun, "Yes") {
		return -1, apperr.New(apperr.CodeReplicaLagExceeded, "从库复制线程未运行", 4)
	}
	lag, err := strconv.ParseInt(lagStr, 10, 64)
	if err != nil {
		return -1, apperr.New(apperr.CodeReplicaLagExceeded, "无法解析从库延迟秒数", 4)
	}
	if lag > maxLagSeconds {
		return lag, apperr.New(apperr.CodeReplicaLagExceeded, fmt.Sprintf("从库延迟 %ds 超过阈值 %ds", lag, maxLagSeconds), 4)
	}
	return lag, nil
}

func WaitCausalGTID(ctx context.Context, conn *sql.Conn, engine, gtid string) error {
	q := "SELECT WAIT_FOR_EXECUTED_GTID_SET(?, 3)"
	if engine == "mariadb" {
		q = "SELECT MASTER_GTID_WAIT(?, 3)"
	}
	var res sql.NullInt64
	if err := conn.QueryRowContext(ctx, q, gtid).Scan(&res); err != nil {
		return apperr.New(apperr.CodeCausalWaitTimeout, fmt.Sprintf("GTID 因果等待失败: %v", err), 4)
	}
	if !res.Valid || res.Int64 != 0 {
		return apperr.New(apperr.CodeCausalWaitTimeout, "从库在 3s 内未能追平写操作 GTID 水位", 4)
	}
	return nil
}

type ExplainSummary struct {
	EstimatedRows int64    `json:"estimatedRows"`
	AccessTypes   []string `json:"accessTypes"`
}

type explainRow struct {
	id         string
	accessType string
	rows       int64
	hasRows    bool
}

func summarizeExplainRows(expRows []explainRow, budget int64) (*ExplainSummary, error) {
	if budget <= 0 {
		return &ExplainSummary{}, apperr.New(apperr.CodeExplainBudgetExceeded, fmt.Sprintf("EXPLAIN 行数预算配置无效 (%d)", budget), 3)
	}
	var idOrder []string
	idProducts := make(map[string]int64)
	types := make([]string, 0, len(expRows))
	for _, er := range expRows {
		if er.accessType != "" {
			types = append(types, er.accessType)
		}
		if !er.hasRows || er.rows <= 0 {
			continue
		}
		if cur, ok := idProducts[er.id]; !ok {
			idProducts[er.id] = er.rows
			idOrder = append(idOrder, er.id)
		} else {
			if cur > budget/er.rows {
				idProducts[er.id] = budget + 1
			} else {
				idProducts[er.id] = cur * er.rows
			}
		}
	}
	var totalEstimated int64
	for _, idKey := range idOrder {
		p := idProducts[idKey]
		if totalEstimated > budget-p {
			totalEstimated = budget + 1
			break
		}
		totalEstimated += p
	}
	summary := &ExplainSummary{EstimatedRows: totalEstimated, AccessTypes: types}
	if totalEstimated > budget {
		return summary, apperr.WithDetails(apperr.CodeExplainBudgetExceeded, fmt.Sprintf("EXPLAIN 预估扫描行数 (%d) 超出预算 (%d)", totalEstimated, budget), 3, map[string]any{"explain": summary})
	}
	return summary, nil
}

func CheckExplainBudget(ctx context.Context, conn *sql.Conn, sqlText string, params []any, budget int64) (*ExplainSummary, error) {
	rows, err := conn.QueryContext(ctx, "EXPLAIN "+sqlText, params...)
	if err != nil {
		return nil, apperr.AsAppError(err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, apperr.AsAppError(err)
	}
	idIdx, typeIdx, rowsIdx := -1, -1, -1
	for i, c := range cols {
		switch strings.ToLower(c) {
		case "id":
			idIdx = i
		case "type":
			typeIdx = i
		case "rows":
			rowsIdx = i
		}
	}
	vals := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	var expRows []explainRow
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return nil, apperr.AsAppError(err)
		}
		var er explainRow
		if idIdx >= 0 {
			er.id = string(vals[idIdx])
		}
		if typeIdx >= 0 {
			er.accessType = string(vals[typeIdx])
		}
		if rowsIdx >= 0 && len(vals[rowsIdx]) > 0 {
			if r, err := strconv.ParseInt(string(vals[rowsIdx]), 10, 64); err == nil {
				er.rows, er.hasRows = r, true
			}
		}
		expRows = append(expRows, er)
	}
	if err := rows.Err(); err != nil {
		return nil, apperr.AsAppError(err)
	}
	return summarizeExplainRows(expRows, budget)
}

func KillQuery(ctx context.Context, db *sql.DB, connID int64) error {
	if connID <= 0 || db == nil {
		return nil
	}
	_, err := db.ExecContext(ctx, fmt.Sprintf("KILL QUERY %d", connID))
	return err
}

func ReadGTIDToken(ctx context.Context, conn *sql.Conn, engine string) string {
	q := "SELECT @@global.gtid_executed"
	if engine == "mariadb" {
		q = "SELECT @@gtid_binlog_pos"
	}
	var val sql.NullString
	if err := conn.QueryRowContext(ctx, q).Scan(&val); err == nil && val.Valid {
		if t := strings.TrimSpace(val.String); len(t) <= 4096 {
			return t
		}
	}
	return ""
}
