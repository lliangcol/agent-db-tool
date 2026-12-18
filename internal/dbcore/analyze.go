package dbcore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/sqlanalyze"
)

const maxAnalyzeBaseTables = 16

type AnalyzeOptions struct {
	ServerIDOrAlias    string
	Database           string
	SQL                string
	Params             []any
	ReadPreference     string
	RulesProfile       string
	TargetScale        string
	IncludeTableSchema *bool
	RuleSet            *sqlanalyze.RuleSet
}

var systemDBSet = map[string]bool{
	"information_schema": true,
	"mysql":              true,
	"performance_schema": true,
	"sys":                true,
}

var writeOrDDLActions = map[string]bool{
	"UPDATE": true, "DELETE": true, "INSERT": true, "REPLACE": true,
	"CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true,
	"RENAME": true, "GRANT": true, "REVOKE": true,
}

func (d *DirectEngine) AnalyzeSQL(ctx context.Context, opts AnalyzeOptions) (*sqlanalyze.AnalyzeReport, error) {
	srvArg := strings.TrimSpace(opts.ServerIDOrAlias)
	dbArg := strings.TrimSpace(opts.Database)
	readPref := strings.ToLower(strings.TrimSpace(opts.ReadPreference))
	if readPref == "" {
		readPref = "auto"
	}
	if readPref != "auto" && readPref != "replica" && readPref != "primary" {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("readPreference 仅支持 auto / replica / primary，收到: %q", opts.ReadPreference), 2)
	}
	targetScale := strings.ToLower(strings.TrimSpace(opts.TargetScale))
	if targetScale == "" {
		targetScale = "auto"
	}
	if targetScale != "auto" && targetScale != "production" {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("targetScale 仅支持 auto / production，收到: %q", opts.TargetScale), 2)
	}
	profile := strings.TrimSpace(opts.RulesProfile)
	if profile != "" {
		if err := sqlanalyze.ValidateProfileName(profile); err != nil {
			return nil, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
		}
	}

	var params []any
	if len(opts.Params) > 0 {
		params, _ = apperr.NormalizeJSONNumbers(opts.Params, true).([]any)
	}

	// Shared pre-checks
	if len(opts.SQL) > guard.MaxSQLBytes {
		return nil, apperr.New(apperr.CodeInputBudget, "SQL 文本超过 256 KiB 上限", 2)
	}
	if strings.ContainsRune(opts.SQL, '\x00') {
		return nil, apperr.New(apperr.CodeSQLSyntaxInvalid, "SQL 包含非法 NUL 字节", 2)
	}
	if strings.TrimSpace(opts.SQL) == "" {
		return nil, apperr.New(apperr.CodeInvalidArgument, "sql 不能为空", 2)
	}

	// Resolve RuleSet
	rules := opts.RuleSet
	if rules == nil {
		if d.RuleLoader != nil {
			var rErr error
			rules, rErr = d.RuleLoader(profile)
			if rErr != nil {
				return nil, rErr
			}
		} else if profile != "" && profile != "default" {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("未找到指定的规则集 profile: %q", profile), 2)
		} else {
			rules = sqlanalyze.DefaultRuleSet()
		}
	}

	// Pair check: both empty => static_only; one empty => error
	if (srvArg == "") != (dbArg == "") {
		return nil, apperr.New(apperr.CodeInvalidArgument, "server 与 database 必须同时指定，或同时省略以进入离线静态分析模式", 2)
	}

	if srvArg == "" && dbArg == "" {
		return analyzeOffline(opts.SQL, params, rules, targetScale)
	}

	// Online mode: system DB check first
	if systemDBSet[strings.ToLower(dbArg)] {
		return nil, apperr.New(apperr.CodeSystemDatabaseDenied, "禁止对系统库执行 SQL 诊断", 3)
	}

	srv, err := d.Catalog.Get(srvArg)
	if err != nil {
		return nil, err
	}
	if srv.RetiredAt != "" {
		return nil, apperr.New(apperr.CodeServerRetired, "服务器已退役", 3)
	}
	if srv.VerifiedAt == "" {
		if srv, err = d.Discover(ctx, srv.ID); err != nil {
			return nil, err
		}
	}

	stmts, preErr := guard.Inspect(opts.SQL, guard.InspectOptions{
		TargetDB:       dbArg,
		ReadOnly:       true,
		AllowedCatalog: srv.CatalogDBs,
	})
	if preErr != nil && !maybeSQLModeSensitivePreErr(opts.SQL, preErr) {
		return nil, convertWriteGuardErr(opts.SQL, preErr, sqlanalyze.LexOptions{})
	}

	mp, conn, ident, release, err := d.Pool.AcquireConn(ctx, srv, dbArg, RoleRead, readPref)
	if err != nil {
		return nil, err
	}
	defer release()

	lexOpts := sqlanalyze.LexOptions{
		NoBackslashEscapes: ident.NoBackslashEscapes,
		AnsiQuotes:         ident.AnsiQuotes,
	}
	if preErr != nil || ident.NoBackslashEscapes || ident.AnsiQuotes {
		stmts, err = guard.Inspect(opts.SQL, guard.InspectOptions{
			TargetDB:           dbArg,
			ReadOnly:           true,
			AllowedCatalog:     srv.CatalogDBs,
			NoBackslashEscapes: ident.NoBackslashEscapes,
			AnsiQuotes:         ident.AnsiQuotes,
		})
		if err != nil {
			return nil, convertWriteGuardErr(opts.SQL, err, lexOpts)
		}
	}

	if len(stmts) != 1 || stmts[0].Kind != "select" {
		return nil, apperr.New(apperr.CodeInvalidArgument, "在线诊断仅支持单条只读 SELECT（含 WITH ... SELECT / UNION）语句；写语句请转为等价 SELECT 或省略 server/database 走离线静态检查", 2)
	}

	parsed, err := sqlanalyze.ParseSQL(stmts[0].SQL, dbArg, lexOpts)
	if err != nil {
		var se *sqlanalyze.SyntaxError
		if errors.As(err, &se) {
			return nil, apperr.New(apperr.CodeSQLSyntaxInvalid, se.Message, 2)
		}
		return nil, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	if len(params) > 0 && len(params) != parsed.PlaceholderCount {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("绑定参数数量 (%d) 与 SQL 占位符数量 (%d) 不一致", len(params), parsed.PlaceholderCount), 2)
	}

	effectiveExecMs, effectiveSelectLimit, effectiveMaxJoin := effectiveCageLimits(srv)
	var limitations []string
	if !parsed.HasTopLevelLimit {
		limitations = append(limitations, fmt.Sprintf("只读连接会话受 sql_select_limit = %d 限制；若 SQL 无顶层 LIMIT，优化器选路或 Using filesort 可能受该上限影响", effectiveSelectLimit))
	}

	var explainPlan sqlanalyze.ExplainPlan
	connTainted := false
	metadataIncomplete := false

	if parsed.PlaceholderCount > 0 && len(params) == 0 {
		explainPlan = sqlanalyze.ExplainPlan{
			Supported: false,
			Reason:    "SQL 包含 ? 占位符但未提供 params，已跳过真实 EXPLAIN，仅执行静态规则与表结构分析",
		}
		limitations = append(limitations, explainPlan.Reason)
	} else {
		explainPlan, connTainted, limitations = runExplainUnderCage(ctx, conn, mp.ControlDB(), ident.ConnID, ident.Engine, stmts[0].SQL, params, effectiveExecMs, limitations)
		if connTainted {
			metadataIncomplete = true
		}
	}

	includeSchema := true
	if opts.IncludeTableSchema != nil {
		includeSchema = *opts.IncludeTableSchema
	}

	var tables []sqlanalyze.TableMeta
	var metadataTruncated, tablesLimitExceeded bool
	if includeSchema && !connTainted && len(parsed.BaseTables) > 0 {
		tables, metadataTruncated, tablesLimitExceeded, metadataIncomplete, limitations = collectTableMetadata(
			ctx, conn, mp.ControlDB(), ident.ConnID, dbArg, srv.CatalogDBs,
			parsed.BaseTables, effectiveExecMs, effectiveSelectLimit, metadataIncomplete, limitations,
		)
	} else if !includeSchema {
		limitations = append(limitations, "includeTableSchema=false：已跳过表结构与索引基数采集，IMPLICIT_TYPE_CAST_SUSPECT 与小表降级未生效")
		metadataIncomplete = true
	}

	return sqlanalyze.Evaluate(sqlanalyze.EvaluateInput{
		Mode:                sqlanalyze.ModeOnline,
		ServerID:            srv.ID,
		ServerEnv:           srv.Env,
		Database:            dbArg,
		Engine:              ident.Engine,
		Version:             ident.Version,
		TargetScale:         targetScale,
		MaxJoinSize:         effectiveMaxJoin,
		Parsed:              parsed,
		Params:              params,
		Tables:              tables,
		Explain:             explainPlan,
		Rules:               rules,
		MetadataTruncated:   metadataTruncated,
		TablesLimitExceeded: tablesLimitExceeded,
		MetadataIncomplete:  metadataIncomplete,
		Limitations:         limitations,
	}), nil
}

func analyzeOffline(sqlText string, params []any, rules *sqlanalyze.RuleSet, targetScale string) (*sqlanalyze.AnalyzeReport, error) {
	parsed, err := sqlanalyze.ParseSQL(sqlText, "", sqlanalyze.LexOptions{})
	if err != nil {
		var se *sqlanalyze.SyntaxError
		if errors.As(err, &se) {
			return nil, apperr.New(apperr.CodeSQLSyntaxInvalid, se.Message, 2)
		}
		return nil, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	if parsed.StatementCount != 1 {
		return nil, apperr.New(apperr.CodeInvalidArgument, "离线诊断仅支持单条 SQL 语句", 2)
	}
	if parsed.MainAction != "SELECT" && parsed.MainAction != "UPDATE" && parsed.MainAction != "DELETE" {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("离线诊断仅支持 SELECT / UPDATE / DELETE，收到: %s", parsed.MainAction), 2)
	}
	if len(params) > 0 && len(params) != parsed.PlaceholderCount {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("绑定参数数量 (%d) 与 SQL 占位符数量 (%d) 不一致", len(params), parsed.PlaceholderCount), 2)
	}
	limitations := []string{
		"离线静态分析模式（static_only）：无数据库连接，未执行真实 EXPLAIN 与表/索引统计采集",
		"因缺少表结构元数据，IMPLICIT_TYPE_CAST_SUSPECT 未生效",
	}
	return sqlanalyze.Evaluate(sqlanalyze.EvaluateInput{
		Mode:        sqlanalyze.ModeStaticOnly,
		TargetScale: targetScale,
		Parsed:      parsed,
		Params:      params,
		Explain:     sqlanalyze.ExplainPlan{Supported: false, Reason: "离线静态分析模式不支持 EXPLAIN"},
		Rules:       rules,
		Limitations: limitations,
	}), nil
}

func convertWriteGuardErr(sqlText string, err error, lexOpts sqlanalyze.LexOptions) error {
	ae := apperr.AsAppError(err)
	if ae.Code == apperr.CodeUnsafeWriteDenied {
		return apperr.New(apperr.CodeInvalidArgument, "在线诊断仅支持只读 SELECT；写语句请转为等价 SELECT，或省略 server/database 走离线静态检查", 2)
	}
	if ae.Code == apperr.CodeProductionReadOnly {
		if act, dErr := sqlanalyze.DetectMainAction(sqlText, lexOpts); dErr == nil && writeOrDDLActions[act] {
			return apperr.New(apperr.CodeInvalidArgument, "在线诊断仅支持只读 SELECT；写/DDL 语句请转为等价 SELECT，或省略 server/database 走离线静态检查", 2)
		}
	}
	return err
}

func isTimeoutOrBadConn(ctxErr error, err error) bool {
	if ctxErr != nil {
		return true
	}
	if err == nil {
		return false
	}
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, mysql.ErrInvalidConn) || errors.Is(err, io.EOF) {
		return true
	}
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		if me.Number == 1317 || me.Number == 3024 || me.Number == 1969 {
			return true
		}
	}
	return false
}

func runExplainUnderCage(
	ctx context.Context,
	conn *sql.Conn,
	controlDB *sql.DB,
	connID int64,
	engineName string,
	sqlText string,
	params []any,
	effectiveExecMs int64,
	limitations []string,
) (sqlanalyze.ExplainPlan, bool, []string) {
	explainCtx, explainCancel := context.WithTimeout(ctx, time.Duration(effectiveExecMs)*time.Millisecond)
	stopKill := WatchKillQuery(explainCtx, controlDB, connID)

	rows, err := conn.QueryContext(explainCtx, "EXPLAIN "+sqlText, params...)
	if err != nil {
		tainted := isTimeoutOrBadConn(explainCtx.Err(), err)
		if tainted {
			TaintConn(conn)
		}
		stopKill()
		explainCancel()

		reason := sanitizeExplainError(err, len(params) > 0)
		limitations = append(limitations, reason)
		return sqlanalyze.ExplainPlan{Supported: false, Reason: reason}, tainted, limitations
	}

	cols, colErr := rows.Columns()
	var expRows []sqlanalyze.ExplainRow
	var scanErr error
	hasFilteredCol := false
	if colErr == nil {
		for _, c := range cols {
			if strings.EqualFold(c, "filtered") {
				hasFilteredCol = true
				break
			}
		}
		expRows, scanErr = scanExplainRows(rows, cols)
	} else {
		scanErr = colErr
	}
	_ = rows.Close()
	if scanErr == nil {
		scanErr = rows.Err()
	}

	tainted := isTimeoutOrBadConn(explainCtx.Err(), scanErr)
	if tainted {
		TaintConn(conn)
	}
	stopKill()
	explainCancel()

	if scanErr != nil {
		reason := sanitizeExplainError(scanErr, len(params) > 0)
		limitations = append(limitations, reason)
		return sqlanalyze.ExplainPlan{Supported: false, Reason: reason}, tainted, limitations
	}

	if !hasFilteredCol {
		limitations = append(limitations, "当前引擎（如 MariaDB）EXPLAIN 未返回 filtered 列，扇出估算按 filtered = 100.0 保守计算")
	} else if engineName == "mariadb" {
		limitations = append(limitations, "MariaDB EXPLAIN 列布局已按列名动态映射")
	}

	plan, approxNotes := sqlanalyze.AnalyzeExplain(expRows)
	limitations = append(limitations, approxNotes...)
	return plan, tainted, limitations
}

func sanitizeExplainError(err error, hasParams bool) string {
	var me *mysql.MySQLError
	if hasParams {
		if errors.As(err, &me) {
			return fmt.Sprintf("EXPLAIN 执行失败（mysqlErrno=%d, sqlState=%s，含绑定参数已脱敏）", me.Number, string(me.SQLState[:]))
		}
		return "EXPLAIN 执行失败（含绑定参数，错误详情已脱敏）"
	}
	return "EXPLAIN 执行失败: " + apperr.AsAppError(err).Message
}

func scanExplainRows(rows *sql.Rows, cols []string) ([]sqlanalyze.ExplainRow, error) {
	colIdx := make(map[string]int, len(cols))
	for i, c := range cols {
		colIdx[strings.ToLower(c)] = i
	}
	vals := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}

	getStr := func(name string) *string {
		idx, ok := colIdx[name]
		if !ok || vals[idx] == nil {
			return nil
		}
		s := string(vals[idx])
		return &s
	}
	getInt64 := func(name string) *int64 {
		idx, ok := colIdx[name]
		if !ok || vals[idx] == nil {
			return nil
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(vals[idx])), 10, 64)
		if err != nil {
			return nil
		}
		return &n
	}
	getFloat64 := func(name string) *float64 {
		idx, ok := colIdx[name]
		if !ok || vals[idx] == nil {
			return nil
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(string(vals[idx])), 64)
		if err != nil {
			return nil
		}
		return &f
	}

	var out []sqlanalyze.ExplainRow
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		er := sqlanalyze.ExplainRow{
			ID:           getInt64("id"),
			Table:        getStr("table"),
			Partitions:   getStr("partitions"),
			Type:         getStr("type"),
			PossibleKeys: getStr("possible_keys"),
			Key:          getStr("key"),
			KeyLen:       getStr("key_len"),
			Ref:          getStr("ref"),
			Rows:         getInt64("rows"),
			Filtered:     getFloat64("filtered"),
			Extra:        getStr("extra"),
		}
		if st := getStr("select_type"); st != nil {
			er.SelectType = *st
		}
		if er.Rows != nil && *er.Rows < 0 {
			z := int64(0)
			er.Rows = &z
		}
		out = append(out, er)
	}
	return out, rows.Err()
}

func collectTableMetadata(
	ctx context.Context,
	conn *sql.Conn,
	controlDB *sql.DB,
	connID int64,
	targetDB string,
	catalogDBs []string,
	refs []sqlanalyze.TableRef,
	effectiveExecMs int64,
	effectiveSelectLimit int64,
	metadataIncomplete bool,
	limitations []string,
) ([]sqlanalyze.TableMeta, bool, bool, bool, []string) {
	allowedDBs := map[string]bool{strings.ToLower(targetDB): true}
	for _, cdb := range catalogDBs {
		allowedDBs[strings.ToLower(cdb)] = true
	}

	var filtered []sqlanalyze.TableRef
	for _, r := range refs {
		schema := r.Schema
		if schema == "" {
			schema = targetDB
		}
		ls := strings.ToLower(schema)
		if systemDBSet[ls] || !allowedDBs[ls] {
			continue
		}
		filtered = append(filtered, sqlanalyze.TableRef{Schema: schema, Table: r.Table})
	}

	tablesLimitExceeded := false
	if len(filtered) > maxAnalyzeBaseTables {
		tablesLimitExceeded = true
		filtered = filtered[:maxAnalyzeBaseTables]
		limitations = append(limitations, fmt.Sprintf("涉及基表数量超过上限 (%d)，仅采集前 %d 张表元数据并禁用小表降级", maxAnalyzeBaseTables, maxAnalyzeBaseTables))
	}

	var tables []sqlanalyze.TableMeta
	var metadataTruncated bool

	for _, ref := range filtered {
		metaCtx, metaCancel := context.WithTimeout(ctx, time.Duration(effectiveExecMs)*time.Millisecond)
		stopMetaKill := WatchKillQuery(metaCtx, controlDB, connID)

		tm, trunc, err := querySingleTableMeta(metaCtx, conn, ref.Schema, ref.Table, int(effectiveSelectLimit))
		tainted := isTimeoutOrBadConn(metaCtx.Err(), err)
		if tainted {
			TaintConn(conn)
		}
		stopMetaKill()
		metaCancel()

		if err != nil {
			metadataIncomplete = true
			limitations = append(limitations, fmt.Sprintf("采集表 %s.%s 元数据失败，部分规则或小表降级已禁用", ref.Schema, ref.Table))
			if tainted {
				break
			}
			continue
		}
		if trunc {
			metadataTruncated = true
		}
		tables = append(tables, tm)
	}
	if metadataTruncated {
		limitations = append(limitations, fmt.Sprintf("单表 COLUMNS/STATISTICS 元数据行数达到 sql_select_limit (%d) 上限，存在截断风险，已禁用小表降级", effectiveSelectLimit))
	}
	return tables, metadataTruncated, tablesLimitExceeded, metadataIncomplete, limitations
}

func querySingleTableMeta(ctx context.Context, conn *sql.Conn, schema, table string, selectLimit int) (sqlanalyze.TableMeta, bool, error) {
	tm := sqlanalyze.TableMeta{Database: schema, Table: table}

	// 1. TABLES (at most 1 row)
	var tType sql.NullString
	var estRows, dataBytes, idxBytes sql.NullInt64
	tblQ := "SELECT COALESCE(TABLE_TYPE, ''), TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? LIMIT 1"
	err := conn.QueryRowContext(ctx, tblQ, schema, table).Scan(&tType, &estRows, &dataBytes, &idxBytes)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return tm, false, err
	}
	if err == nil {
		if tType.Valid {
			tm.TableType = tType.String
		}
		if estRows.Valid {
			v := estRows.Int64
			tm.EstimatedRows = &v
		}
		if dataBytes.Valid {
			v := dataBytes.Int64
			tm.DataBytes = &v
		}
		if idxBytes.Valid {
			v := idxBytes.Int64
			tm.IndexBytes = &v
		}
	}

	// 2. COLUMNS
	colQ := "SELECT COLUMN_NAME, DATA_TYPE, COALESCE(COLUMN_TYPE, ''), IS_NULLABLE, COLUMN_KEY FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION"
	cRows, err := conn.QueryContext(ctx, colQ, schema, table)
	if err != nil {
		return tm, false, err
	}
	colCount := 0
	for cRows.Next() {
		var cName, dType, colType, nullable, key string
		if err := cRows.Scan(&cName, &dType, &colType, &nullable, &key); err != nil {
			_ = cRows.Close()
			return tm, false, err
		}
		colCount++
		tm.Columns = append(tm.Columns, sqlanalyze.ColumnMeta{
			Name:       cName,
			Type:       dType,
			ColumnType: colType,
			Nullable:   nullable,
			Key:        key,
		})
	}
	if err := cRows.Err(); err != nil {
		_ = cRows.Close()
		return tm, false, err
	}
	_ = cRows.Close()

	// 3. STATISTICS
	idxQ := "SELECT INDEX_NAME, NON_UNIQUE, COALESCE(COLUMN_NAME, '<expr>'), COALESCE(INDEX_TYPE, ''), CARDINALITY FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY NON_UNIQUE ASC, INDEX_NAME ASC, SEQ_IN_INDEX ASC"
	iRows, err := conn.QueryContext(ctx, idxQ, schema, table)
	if err != nil {
		return tm, false, err
	}
	statCount := 0
	idxMap := make(map[string]*sqlanalyze.IndexMeta)
	for iRows.Next() {
		var idxName, colName, idxType string
		var nonUnique int
		var card sql.NullInt64
		if err := iRows.Scan(&idxName, &nonUnique, &colName, &idxType, &card); err != nil {
			_ = iRows.Close()
			return tm, false, err
		}
		statCount++
		im := idxMap[idxName]
		if im == nil {
			tm.Indexes = append(tm.Indexes, sqlanalyze.IndexMeta{
				Name:      idxName,
				Unique:    nonUnique == 0,
				IndexType: idxType,
			})
			im = &tm.Indexes[len(tm.Indexes)-1]
			idxMap[idxName] = im
		}
		im.Columns = append(im.Columns, colName)
		if card.Valid {
			v := card.Int64
			im.ColumnCardinalities = append(im.ColumnCardinalities, &v)
		} else {
			im.ColumnCardinalities = append(im.ColumnCardinalities, nil)
		}
	}
	if err := iRows.Err(); err != nil {
		_ = iRows.Close()
		return tm, false, err
	}
	_ = iRows.Close()

	truncated := selectLimit > 0 && (colCount >= selectLimit || statCount >= selectLimit)
	return tm, truncated, nil
}
