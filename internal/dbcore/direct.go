package dbcore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/netpin"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	"github.com/lliangcol/agent-db-tool/internal/sqlanalyze"
)

const (
	PageRowLimit         = 100
	MaxPagesPerOp        = 480
	MaxTotalResultBytes  = 32 * 1024 * 1024
	CompactFormat        = "compact"
	DefaultFormat        = "default"
	TSVFormat            = "tsv"
	InspectDetailTables  = "tables"
	InspectDetailColumns = "columns"
	InspectDetailFull    = "full"
	CallerSourceCLI      = "cli"
	CallerSourceUI       = "ui"
	CallerSourceMCP      = "mcp"
	maxInspectTables     = 5000
	maxInspectColumns    = 2000
)

type InspectOptions struct {
	ServerIDOrAlias string
	Database        string
	Table           string
	LikePattern     string
	ReadPref        string
	Detail          string
}

type TableSummary struct {
	Database string `json:"database"`
	Table    string `json:"table"`
	Comment  string `json:"comment,omitempty"`
}

type ColumnDesc struct {
	Name       string  `json:"name"`
	Type       string  `json:"type"`
	ColumnType string  `json:"columnType,omitempty"`
	Nullable   string  `json:"nullable"`
	Key        string  `json:"key"`
	Default    *string `json:"default,omitempty"`
	Extra      string  `json:"extra,omitempty"`
	Comment    string  `json:"comment,omitempty"`
}

type IndexDesc struct {
	Name                string   `json:"name"`
	Unique              bool     `json:"unique"`
	IndexType           string   `json:"type,omitempty"`
	Columns             []string `json:"columns"`
	ColumnCardinalities []*int64 `json:"columnCardinalities,omitempty"`
}

type ForeignKeyDesc struct {
	ConstraintName    string   `json:"constraintName"`
	Columns           []string `json:"columns"`
	ReferencedSchema  string   `json:"referencedSchema"`
	ReferencedTable   string   `json:"referencedTable"`
	ReferencedColumns []string `json:"referencedColumns"`
}

type TableDesc struct {
	Database      string           `json:"database"`
	Table         string           `json:"table"`
	TableType     string           `json:"tableType,omitempty"`
	EstimatedRows *int64           `json:"estimatedRows,omitempty"`
	DataBytes     *int64           `json:"dataBytes,omitempty"`
	IndexBytes    *int64           `json:"indexBytes,omitempty"`
	TableComment  string           `json:"tableComment,omitempty"`
	Columns       []ColumnDesc     `json:"columns"`
	Indexes       []IndexDesc      `json:"indexes,omitempty"`
	ForeignKeys   []ForeignKeyDesc `json:"foreignKeys,omitempty"`
}

type ColumnMeta struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type TypedCell struct {
	Type  string `json:"type"`
	Value any    `json:"value"`
}

type StreamFrame struct {
	Type        string          `json:"type"`
	OperationID string          `json:"operationId,omitempty"`
	ServerID    string          `json:"serverId,omitempty"`
	Database    string          `json:"database,omitempty"`
	StmtIndex   int             `json:"statementIndex,omitempty"`
	Page        int             `json:"page,omitempty"`
	Columns     []ColumnMeta    `json:"columns,omitempty"`
	Rows        any             `json:"rows,omitempty"`
	Receipt     *apperr.Receipt `json:"receipt,omitempty"`
}

type QueryOptions struct {
	OperationID, ServerIDOrAlias, Database, SQL, ReadPreference, AfterOperation, Format string
	Params                                                                              []any
	MaxLagSeconds                                                                       *int64
	MaxRowsLimit                                                                        int64
	MaxBytesLimit                                                                       int64
	SingleStatementOnly                                                                 bool
	OnFrame                                                                             func(StreamFrame) error
}

type ExecOptions struct {
	OperationID, ServerIDOrAlias, Database, SQL, CallerSource string
	Params                                                    []any
}

type QueryHooks struct {
	BeforeAcquire func(opID string, srv *catalog.ServerSpec) (causalGTID string, err error)
	OnStart       func(opID string, srv *catalog.ServerSpec, ident *ServerIdentity, endpointAddr string) error
	OnPage        func(stmtIdx, pageIdx int, cols []ColumnMeta, pageRows [][]any) error
	OnDone        func(rec *apperr.Receipt, opID string, srv *catalog.ServerSpec, ident *ServerIdentity, stmtCols [][]ColumnMeta, err error)
}

type DirectEngine struct {
	Catalog    *catalog.Catalog
	Pool       *Pool
	RuleLoader func(profile string) (*sqlanalyze.RuleSet, error)
}

func NewDirectEngine(cat *catalog.Catalog, sec secret.Store) *DirectEngine {
	return &DirectEngine{Catalog: cat, Pool: NewPool(cat, sec)}
}

func (d *DirectEngine) Close() {
	if d.Pool != nil {
		d.Pool.Close()
	}
}

func (d *DirectEngine) ListServers(includeRetired bool) ([]catalog.ServerSpec, error) {
	return d.Catalog.List(includeRetired)
}

func (d *DirectEngine) QueryForMCP(ctx context.Context, opts QueryOptions) apperr.Receipt {
	if opts.Format == "" || opts.Format == TSVFormat {
		opts.Format = CompactFormat
	}
	rec, _ := d.QueryDirect(ctx, opts)
	return rec
}

func (d *DirectEngine) PinEgress(serverIDOrAlias, nicID, sourceIP string, disable bool) (*catalog.ServerSpec, error) {
	srv, err := d.Catalog.Get(serverIDOrAlias)
	if err != nil {
		return nil, err
	}
	if disable {
		srv.NICID, srv.SourceIP = "", ""
	} else {
		iface, _, err := netpin.ResolveActiveInterface(nicID, sourceIP)
		if err != nil {
			return nil, err
		}
		srv.NICID, srv.SourceIP = iface.ID, sourceIP
	}
	if err := d.Catalog.Upsert(*srv, ""); err != nil {
		return nil, err
	}
	d.Pool.InvalidateServer(srv.ID)
	return d.Catalog.Get(srv.ID)
}

func (d *DirectEngine) Discover(ctx context.Context, serverIDOrAlias string) (*catalog.ServerSpec, error) {
	srv, err := d.Catalog.Get(serverIDOrAlias)
	if err != nil {
		return nil, err
	}
	if srv.RetiredAt != "" {
		return nil, apperr.New(apperr.CodeServerRetired, "服务器已退役", 3)
	}
	_, conn, ident, release, err := d.Pool.AcquireConn(ctx, srv, "", RoleRead, "primary")
	if err != nil {
		return nil, err
	}
	defer func() {
		if release != nil {
			release()
		}
	}()
	rows, err := conn.QueryContext(ctx, "SHOW DATABASES")
	if err != nil {
		return nil, apperr.AsAppError(err)
	}
	defer rows.Close()
	var dbs []string
	sys := map[string]bool{"information_schema": true, "mysql": true, "performance_schema": true, "sys": true}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, apperr.AsAppError(err)
		}
		if !sys[strings.ToLower(name)] {
			dbs = append(dbs, name)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, apperr.AsAppError(err)
	}
	release()
	release = nil
	return d.Catalog.UpdateDiscoveryMetadata(srv.ID, ident.Engine, ident.Version, dbs, time.Now().UTC().Format(apperr.TSFormat))
}

// ListTables returns table names in a schema without scanning information_schema.COLUMNS.
func (d *DirectEngine) ListTables(ctx context.Context, serverIDOrAlias, database, readPref string) (map[string]any, error) {
	return d.InspectSchema(ctx, InspectOptions{
		ServerIDOrAlias: serverIDOrAlias,
		Database:        database,
		ReadPref:        readPref,
		Detail:          InspectDetailTables,
	})
}

func (d *DirectEngine) InspectTable(ctx context.Context, serverIDOrAlias, database, table, likePattern, readPref string) (map[string]any, error) {
	return d.InspectSchema(ctx, InspectOptions{
		ServerIDOrAlias: serverIDOrAlias,
		Database:        database,
		Table:           table,
		LikePattern:     likePattern,
		ReadPref:        readPref,
		Detail:          InspectDetailColumns,
	})
}

// InspectSchema inspects database tables, column precision/comments, and composite indexes at the requested detail level.
func (d *DirectEngine) InspectSchema(ctx context.Context, opts InspectOptions) (map[string]any, error) {
	detail := strings.ToLower(strings.TrimSpace(opts.Detail))
	if detail == "" {
		detail = InspectDetailColumns
	}
	if detail != InspectDetailTables && detail != InspectDetailColumns && detail != InspectDetailFull {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("detail 仅支持 tables / columns / full，收到: %q", opts.Detail), 2)
	}
	readPref := strings.TrimSpace(opts.ReadPref)
	if readPref == "" {
		readPref = "auto"
	}
	srv, err := d.Catalog.Get(opts.ServerIDOrAlias)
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
	_, conn, _, release, err := d.Pool.AcquireConn(ctx, srv, "", RoleRead, readPref)
	if err != nil {
		return nil, err
	}
	defer release()
	return inspectSchemaOnConn(ctx, conn, srv.ID, opts, detail)
}

func buildSchemaTableFilter(opts InspectOptions, requireTableFilter bool) (string, []any) {
	conds := []string{"TABLE_SCHEMA NOT IN ('information_schema','mysql','performance_schema','sys')"}
	var args []any
	if opts.LikePattern != "" {
		conds = append(conds, "TABLE_NAME LIKE ?")
		args = append(args, opts.LikePattern)
	} else if opts.Table != "" || requireTableFilter {
		conds = append(conds, "TABLE_NAME = ?")
		args = append(args, opts.Table)
	}
	if opts.Database != "" {
		conds = append(conds, "TABLE_SCHEMA = ?")
		args = append(args, opts.Database)
	}
	return strings.Join(conds, " AND "), args
}

func inspectSchemaOnConn(ctx context.Context, conn *sql.Conn, serverID string, opts InspectOptions, detail string) (map[string]any, error) {
	if detail == InspectDetailTables {
		where, args := buildSchemaTableFilter(opts, false)
		q := fmt.Sprintf("SELECT TABLE_SCHEMA, TABLE_NAME, COALESCE(TABLE_COMMENT, '') FROM information_schema.TABLES WHERE %s ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT %d", where, maxInspectTables+1)
		rows, err := conn.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, apperr.AsAppError(err)
		}
		defer rows.Close()
		matches := make([]TableSummary, 0)
		truncated := false
		for rows.Next() {
			var sName, tName, comment string
			if err := rows.Scan(&sName, &tName, &comment); err != nil {
				return nil, apperr.AsAppError(err)
			}
			if len(matches) >= maxInspectTables {
				truncated = true
				break
			}
			matches = append(matches, TableSummary{Database: sName, Table: tName, Comment: comment})
		}
		if err := rows.Err(); err != nil {
			return nil, apperr.AsAppError(err)
		}
		return map[string]any{"serverId": serverID, "detail": InspectDetailTables, "truncated": truncated, "matches": matches}, nil
	}

	where, args := buildSchemaTableFilter(opts, true)
	colQ := fmt.Sprintf("SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE, COALESCE(COLUMN_TYPE, ''), IS_NULLABLE, COLUMN_KEY, COLUMN_DEFAULT, COALESCE(EXTRA, ''), COALESCE(COLUMN_COMMENT, '') FROM information_schema.COLUMNS WHERE %s ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION LIMIT %d", where, maxInspectColumns+1)
	rows, err := conn.QueryContext(ctx, colQ, args...)
	if err != nil {
		return nil, apperr.AsAppError(err)
	}
	defer rows.Close()

	grouped, order := make(map[string]*TableDesc), []string(nil)
	colCount, truncated := 0, false
	for rows.Next() {
		var sName, tName, cName, dType, colType, nullable, key, extra, comment string
		var defVal sql.NullString
		if err := rows.Scan(&sName, &tName, &cName, &dType, &colType, &nullable, &key, &defVal, &extra, &comment); err != nil {
			return nil, apperr.AsAppError(err)
		}
		if colCount >= maxInspectColumns {
			truncated = true
			break
		}
		colCount++
		k := sName + "\x00" + tName
		entry := grouped[k]
		if entry == nil {
			entry = &TableDesc{Database: sName, Table: tName}
			grouped[k], order = entry, append(order, k)
		}
		col := ColumnDesc{Name: cName, Type: dType, ColumnType: colType, Nullable: nullable, Key: key, Extra: extra, Comment: comment}
		if defVal.Valid {
			s := defVal.String
			col.Default = &s
		}
		entry.Columns = append(entry.Columns, col)
	}
	if err := rows.Err(); err != nil {
		return nil, apperr.AsAppError(err)
	}
	_ = rows.Close()

	if detail == InspectDetailFull && len(order) > 0 {
		tblQ := fmt.Sprintf("SELECT TABLE_SCHEMA, TABLE_NAME, COALESCE(TABLE_COMMENT, ''), COALESCE(TABLE_TYPE, ''), TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH FROM information_schema.TABLES WHERE %s ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT %d", where, maxInspectTables)
		tRows, err := conn.QueryContext(ctx, tblQ, args...)
		if err != nil {
			return nil, apperr.AsAppError(err)
		}
		for tRows.Next() {
			var sName, tName, comment, tType string
			var estRows, dataLen, idxLen sql.NullInt64
			if err := tRows.Scan(&sName, &tName, &comment, &tType, &estRows, &dataLen, &idxLen); err != nil {
				_ = tRows.Close()
				return nil, apperr.AsAppError(err)
			}
			if entry := grouped[sName+"\x00"+tName]; entry != nil {
				if comment != "" {
					entry.TableComment = comment
				}
				if tType != "" {
					entry.TableType = tType
				}
				if estRows.Valid {
					v := estRows.Int64
					entry.EstimatedRows = &v
				}
				if dataLen.Valid {
					v := dataLen.Int64
					entry.DataBytes = &v
				}
				if idxLen.Valid {
					v := idxLen.Int64
					entry.IndexBytes = &v
				}
			}
		}
		if err := tRows.Err(); err != nil {
			_ = tRows.Close()
			return nil, apperr.AsAppError(err)
		}
		_ = tRows.Close()

		idxQ := fmt.Sprintf("SELECT TABLE_SCHEMA, TABLE_NAME, INDEX_NAME, NON_UNIQUE, SEQ_IN_INDEX, COALESCE(COLUMN_NAME, '<expr>'), COALESCE(INDEX_TYPE, ''), CARDINALITY FROM information_schema.STATISTICS WHERE %s ORDER BY TABLE_SCHEMA, TABLE_NAME, NON_UNIQUE ASC, INDEX_NAME ASC, SEQ_IN_INDEX ASC LIMIT %d", where, maxInspectTables)
		iRows, err := conn.QueryContext(ctx, idxQ, args...)
		if err != nil {
			return nil, apperr.AsAppError(err)
		}
		idxByTable := make(map[string]map[string]*IndexDesc)
		for iRows.Next() {
			var sName, tName, idxName, colName, idxType string
			var nonUnique, seq int
			var card sql.NullInt64
			if err := iRows.Scan(&sName, &tName, &idxName, &nonUnique, &seq, &colName, &idxType, &card); err != nil {
				_ = iRows.Close()
				return nil, apperr.AsAppError(err)
			}
			k := sName + "\x00" + tName
			entry := grouped[k]
			if entry == nil {
				continue
			}
			tIdxs := idxByTable[k]
			if tIdxs == nil {
				tIdxs = make(map[string]*IndexDesc)
				idxByTable[k] = tIdxs
			}
			idxDesc := tIdxs[idxName]
			if idxDesc == nil {
				entry.Indexes = append(entry.Indexes, IndexDesc{Name: idxName, Unique: nonUnique == 0, IndexType: idxType})
				idxDesc = &entry.Indexes[len(entry.Indexes)-1]
				tIdxs[idxName] = idxDesc
			}
			idxDesc.Columns = append(idxDesc.Columns, colName)
			if card.Valid {
				v := card.Int64
				idxDesc.ColumnCardinalities = append(idxDesc.ColumnCardinalities, &v)
			} else {
				idxDesc.ColumnCardinalities = append(idxDesc.ColumnCardinalities, nil)
			}
		}
		if err := iRows.Err(); err != nil {
			_ = iRows.Close()
			return nil, apperr.AsAppError(err)
		}
		_ = iRows.Close()

		fkQ := fmt.Sprintf("SELECT TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, COLUMN_NAME, COALESCE(REFERENCED_TABLE_SCHEMA, ''), REFERENCED_TABLE_NAME, COALESCE(REFERENCED_COLUMN_NAME, '') FROM information_schema.KEY_COLUMN_USAGE WHERE %s AND REFERENCED_TABLE_NAME IS NOT NULL ORDER BY TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION ASC LIMIT %d", where, maxInspectTables)
		fRows, err := conn.QueryContext(ctx, fkQ, args...)
		if err != nil {
			return nil, apperr.AsAppError(err)
		}
		fkByTable := make(map[string]map[string]*ForeignKeyDesc)
		for fRows.Next() {
			var sName, tName, cName, colName, refSchema, refTable, refCol string
			if err := fRows.Scan(&sName, &tName, &cName, &colName, &refSchema, &refTable, &refCol); err != nil {
				_ = fRows.Close()
				return nil, apperr.AsAppError(err)
			}
			k := sName + "\x00" + tName
			entry := grouped[k]
			if entry == nil {
				continue
			}
			tFKs := fkByTable[k]
			if tFKs == nil {
				tFKs = make(map[string]*ForeignKeyDesc)
				fkByTable[k] = tFKs
			}
			fkDesc := tFKs[cName]
			if fkDesc == nil {
				entry.ForeignKeys = append(entry.ForeignKeys, ForeignKeyDesc{
					ConstraintName:   cName,
					ReferencedSchema: refSchema,
					ReferencedTable:  refTable,
				})
				fkDesc = &entry.ForeignKeys[len(entry.ForeignKeys)-1]
				tFKs[cName] = fkDesc
			}
			fkDesc.Columns = append(fkDesc.Columns, colName)
			fkDesc.ReferencedColumns = append(fkDesc.ReferencedColumns, refCol)
		}
		if err := fRows.Err(); err != nil {
			_ = fRows.Close()
			return nil, apperr.AsAppError(err)
		}
		_ = fRows.Close()
	}

	matches := make([]TableDesc, 0, len(order))
	for _, k := range order {
		matches = append(matches, *grouped[k])
	}
	return map[string]any{"serverId": serverID, "detail": detail, "truncated": truncated, "matches": matches}, nil
}

func (d *DirectEngine) QueryDirect(ctx context.Context, opts QueryOptions) (apperr.Receipt, string) {
	if opts.Format == "" {
		opts.Format = TSVFormat
	}
	return d.ExecuteQuery(ctx, opts, QueryHooks{})
}

func (d *DirectEngine) ExecuteQuery(ctx context.Context, opts QueryOptions, hooks QueryHooks) (apperr.Receipt, string) {
	started := time.Now()
	opID := opts.OperationID
	if opID == "" {
		opID = uuid.NewString()
	} else if err := guard.ValidateOperationID(opID); err != nil {
		return apperr.ReceiptFromError(err, opID, opts.ServerIDOrAlias, opts.Database, 0), ""
	}
	format := opts.Format
	if format == "" {
		format = DefaultFormat
	}
	if format != DefaultFormat && format != CompactFormat && format != TSVFormat {
		return apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("format 仅支持 default / compact / tsv，收到: %q", format), 2), opID, opts.ServerIDOrAlias, opts.Database, time.Since(started).Milliseconds()), ""
	}
	failPre := func(err error, srvID string) (apperr.Receipt, string) {
		return apperr.ReceiptFromError(err, opID, srvID, opts.Database, time.Since(started).Milliseconds()), ""
	}

	srv, err := d.Catalog.Get(opts.ServerIDOrAlias)
	if err != nil {
		return failPre(err, opts.ServerIDOrAlias)
	}
	if srv.RetiredAt != "" {
		return failPre(apperr.New(apperr.CodeServerRetired, "服务器已退役", 3), srv.ID)
	}
	if opts.Database == "" {
		return failPre(apperr.New(apperr.CodeInvalidArgument, "必须显式指定 --database", 2), srv.ID)
	}
	stmts, preErr := guard.Inspect(opts.SQL, guard.InspectOptions{TargetDB: opts.Database, ReadOnly: true, AllowedCatalog: srv.CatalogDBs})
	if preErr != nil && !maybeSQLModeSensitivePreErr(opts.SQL, preErr) {
		return failPre(preErr, srv.ID)
	}
	if preErr == nil && opts.SingleStatementOnly && len(stmts) != 1 {
		return failPre(apperr.New(apperr.CodeInvalidArgument, "export 仅支持单条只读查询语句", 2), srv.ID)
	}
	if preErr == nil && len(stmts) > 1 && len(opts.Params) > 0 {
		return failPre(apperr.New(apperr.CodeInvalidArgument, "多语句脚本禁止携带参数", 2), srv.ID)
	}
	var causalGTID string
	if hooks.BeforeAcquire != nil {
		if causalGTID, err = hooks.BeforeAcquire(opID, srv); err != nil {
			return failPre(err, srv.ID)
		}
	}
	mp, conn, ident, release, err := d.Pool.AcquireConn(ctx, srv, opts.Database, RoleRead, opts.ReadPreference)
	if err != nil {
		return failPre(err, srv.ID)
	}
	defer release()
	if preErr != nil || ident.NoBackslashEscapes || ident.AnsiQuotes {
		stmts, err = guard.Inspect(opts.SQL, guard.InspectOptions{
			TargetDB: opts.Database, ReadOnly: true, AllowedCatalog: srv.CatalogDBs,
			NoBackslashEscapes: ident.NoBackslashEscapes, AnsiQuotes: ident.AnsiQuotes,
		})
		if err != nil {
			return failPre(err, srv.ID)
		}
		if opts.SingleStatementOnly && len(stmts) != 1 {
			return failPre(apperr.New(apperr.CodeInvalidArgument, "export 仅支持单条只读查询语句", 2), srv.ID)
		}
		if len(stmts) > 1 && len(opts.Params) > 0 {
			return failPre(apperr.New(apperr.CodeInvalidArgument, "多语句脚本禁止携带参数", 2), srv.ID)
		}
	}
	if opts.MaxLagSeconds != nil {
		if opts.ReadPreference != "replica" {
			ident, err = RefreshConnReadOnly(ctx, conn, ident)
			if err != nil {
				return failPre(err, srv.ID)
			}
		}
		if _, err := CheckReplicaLag(ctx, conn, ident.Engine, ident.ReadOnly, *opts.MaxLagSeconds); err != nil {
			return failPre(err, srv.ID)
		}
	}
	if causalGTID != "" {
		if err := WaitCausalGTID(ctx, conn, ident.Engine, causalGTID); err != nil {
			return failPre(err, srv.ID)
		}
	}
	if opts.OnFrame != nil {
		if err := opts.OnFrame(StreamFrame{Type: "start", OperationID: opID, ServerID: srv.ID, Database: opts.Database}); err != nil {
			return failPre(apperr.New(apperr.CodeQueryCancelled, "输出流已关闭", 5), srv.ID)
		}
	}
	if hooks.OnStart != nil {
		if err := hooks.OnStart(opID, srv, ident, mp.Addr); err != nil {
			return failPre(err, srv.ID)
		}
	}

	stopKill := WatchKillQuery(ctx, mp.ControlDB(), ident.ConnID)
	defer stopKill()

	var totalRows, totalBytes int64
	var totalPages, stmt0Pages int
	var firstCols []ColumnMeta
	var firstRows any
	var firstCompact [][]any
	type tsvBlock struct {
		cols []ColumnMeta
		rows [][]any
	}
	var tsvBlocks []tsvBlock
	var truncated bool
	stmtCols := make([][]ColumnMeta, len(stmts))

	failRun := func(err error) (apperr.Receipt, string) {
		r := apperr.ReceiptFromError(err, opID, srv.ID, opts.Database, time.Since(started).Milliseconds())
		r.ServerAlias = srv.Alias
		if r.ErrorCode == apperr.CodeQueryCancelled {
			r.State = apperr.StateQueryCancelled
		} else {
			r.State = apperr.StateQueryFailed
		}
		if hooks.OnDone != nil {
			hooks.OnDone(&r, opID, srv, ident, stmtCols, err)
		}
		return r, ""
	}

	for idx, st := range stmts {
		var stmtParams []any
		if len(stmts) == 1 {
			stmtParams = opts.Params
		}
		if st.NeedsExplain {
			if len(stmtParams) == 0 {
				sqlHash := guard.SQLSha256(st.SQL)
				if _, ok := mp.GetCachedExplain(sqlHash); !ok {
					exp, err := CheckExplainBudget(ctx, conn, st.SQL, nil, srv.MaxJoinSize)
					if err != nil {
						return failRun(err)
					}
					mp.PutCachedExplain(sqlHash, exp)
				}
			} else {
				if _, err := CheckExplainBudget(ctx, conn, st.SQL, stmtParams, srv.MaxJoinSize); err != nil {
					return failRun(err)
				}
			}
		}
		rows, err := conn.QueryContext(ctx, st.SQL, stmtParams...)
		if err != nil {
			return failRun(err)
		}
		colTypes, err := rows.ColumnTypes()
		if err != nil {
			_ = rows.Close()
			return failRun(err)
		}
		cols := make([]ColumnMeta, len(colTypes))
		for i, ct := range colTypes {
			cols[i] = ColumnMeta{Name: ct.Name(), Type: ct.DatabaseTypeName()}
		}
		stmtCols[idx] = cols
		if idx == 0 {
			firstCols = cols
		}

		var stmtTSVRows [][]any
		pageRows := make([][]any, 0)
		pageIdx := 0
		flushPage := func() error {
			if hooks.OnPage != nil {
				if err := hooks.OnPage(idx, pageIdx, cols, pageRows); err != nil {
					return err
				}
			}
			var formatted any = pageRows
			if format == DefaultFormat && ((idx == 0 && pageIdx == 0) || opts.OnFrame != nil) {
				formatted = RehydrateTypedRows(cols, pageRows)
			}
			if idx == 0 && pageIdx == 0 {
				firstRows, firstCompact = formatted, pageRows
			}
			if format == TSVFormat {
				stmtTSVRows = append(stmtTSVRows, pageRows...)
			}
			if opts.OnFrame != nil {
				if err := opts.OnFrame(StreamFrame{Type: "data", OperationID: opID, StmtIndex: idx, Page: pageIdx, Columns: cols, Rows: formatted}); err != nil {
					return apperr.New(apperr.CodeQueryCancelled, "流式下游关闭", 5)
				}
			}
			pageIdx++
			totalPages++
			if idx == 0 {
				stmt0Pages++
			}
			pageRows = make([][]any, 0)
			return nil
		}

		cellKinds := precomputeCellKinds(cols)
		raws := make([]sql.RawBytes, len(cols))
		ptrs := make([]any, len(cols))
		for i := range raws {
			ptrs[i] = &raws[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				_ = rows.Close()
				return failRun(err)
			}
			row := make([]any, len(cols))
			for i, raw := range raws {
				totalBytes += int64(len(raw))
				row[i] = encodeCompactCellWithKind(raw, cellKinds[i])
			}
			if shouldTruncateQuery(opts, totalRows, totalBytes, totalPages) {
				truncated = true
				break
			}
			pageRows = append(pageRows, row)
			totalRows++
			if len(pageRows) >= PageRowLimit {
				if err := flushPage(); err != nil {
					_ = rows.Close()
					return failRun(err)
				}
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return failRun(err)
		}
		_ = rows.Close()
		if len(pageRows) > 0 || pageIdx == 0 {
			if err := flushPage(); err != nil {
				return failRun(err)
			}
		}
		if format == TSVFormat {
			tsvBlocks = append(tsvBlocks, tsvBlock{cols: cols, rows: stmtTSVRows})
		}
		if truncated {
			break
		}
	}

	r := apperr.NewReceipt(apperr.StateQuerySucceeded)
	if truncated {
		r.State, r.ErrorCode = apperr.StateQueryPartial, apperr.CodeQueryPartial
	}
	r.OperationID, r.ServerID, r.ServerAlias, r.Database = opID, srv.ID, srv.Alias, opts.Database
	r.ExecutionOutcome, r.DurationMs, r.Truncated = "completed", time.Since(started).Milliseconds(), truncated
	r.RowCount = fmt.Sprintf("%d", totalRows)
	rc := totalRows
	r.RowCountNumber = &rc
	if firstRows == nil {
		firstRows = firstCompact
	}
	r.Data = map[string]any{"columns": firstCols, "rows": firstRows}
	r.Verification = map[string]any{
		"page": 0, "pageCount": stmt0Pages, "pagesAvailable": stmt0Pages, "hasMore": stmt0Pages > 1,
		"totalPages": totalPages, "statementCount": len(stmts),
		"engine": ident.Engine, "version": ident.Version, "resultFormat": format,
	}
	if hooks.OnDone != nil {
		hooks.OnDone(&r, opID, srv, ident, stmtCols, nil)
	}
	var tsvOut string
	if format == TSVFormat {
		var sb strings.Builder
		for i, blk := range tsvBlocks {
			if i > 0 {
				sb.WriteByte('\n')
			}
			sb.WriteString(FormatTSV(blk.cols, blk.rows))
		}
		tsvOut = sb.String()
	}
	return r, tsvOut
}

func WatchKillQuery(ctx context.Context, db *sql.DB, connID int64) func() {
	if connID <= 0 || db == nil {
		return func() {}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		kCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = KillQuery(kCtx, db, connID)
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
			}
		})
	}
}

func RunWriteStatements(ctx context.Context, conn *sql.Conn, stmts []guard.Statement, params []any) (totalAffected int64, hasDDL bool, rolledBackErr error, unknownErr error) {
	for _, st := range stmts {
		if st.IsDDL {
			hasDDL = true
		}
	}
	var tx *sql.Tx
	var err error
	if !hasDDL {
		if err = ctx.Err(); err != nil {
			return 0, false, err, nil
		}
		if tx, err = conn.BeginTx(context.Background(), nil); err != nil {
			return 0, false, err, nil
		}
	}
	for _, st := range stmts {
		var stmtParams []any
		if len(stmts) == 1 {
			stmtParams = params
		}
		var res sql.Result
		if tx != nil {
			res, err = tx.ExecContext(ctx, st.SQL, stmtParams...)
		} else {
			res, err = conn.ExecContext(ctx, st.SQL, stmtParams...)
		}
		if err != nil {
			if tx != nil {
				if rbErr := tx.Rollback(); rbErr != nil {
					return 0, hasDDL, nil, fmt.Errorf("execute failed (%v) and rollback failed (%v)", err, rbErr)
				}
				return 0, hasDDL, err, nil
			}
			return 0, hasDDL, nil, err
		}
		if aff, aErr := res.RowsAffected(); aErr == nil {
			totalAffected += aff
		}
	}
	if tx != nil {
		if cErr := ctx.Err(); cErr != nil {
			if rbErr := tx.Rollback(); rbErr != nil {
				return 0, hasDDL, nil, fmt.Errorf("cancelled before commit (%v) and rollback failed (%v)", cErr, rbErr)
			}
			return 0, hasDDL, cErr, nil
		}
		if err := tx.Commit(); err != nil {
			return totalAffected, hasDDL, nil, err
		}
	}
	return totalAffected, hasDDL, nil, nil
}

// ValidateWriteServerPolicy checks server write-eligibility and target database presence before acquiring a write connection.
func ValidateWriteServerPolicy(srv *catalog.ServerSpec, database string) error {
	if srv == nil {
		return apperr.New(apperr.CodeServerNotFound, "未找到服务器", 3)
	}
	if srv.RetiredAt != "" {
		return apperr.New(apperr.CodeServerRetired, "服务器已退役", 3)
	}
	if srv.IsProdLike() {
		return apperr.New(apperr.CodeProductionReadOnly, "生产/预生产环境严禁执行写入操作", 3)
	}
	if database == "" {
		return apperr.New(apperr.CodeInvalidArgument, "必须显式指定 --database", 2)
	}
	return nil
}

// ValidateAndExplainWrite enforces the shared pre-write security pipeline (policy, read_only, SQL guard, multi-stmt params, EXPLAIN budget).
func ValidateAndExplainWrite(ctx context.Context, conn *sql.Conn, srv *catalog.ServerSpec, ident *ServerIdentity, database, sqlText string, params []any) ([]guard.Statement, []ExplainSummary, error) {
	if err := ValidateWriteServerPolicy(srv, database); err != nil {
		return nil, nil, err
	}
	if ident != nil && ident.ReadOnly {
		return nil, nil, apperr.New(apperr.CodeProductionReadOnly, "目标数据库节点处于 read_only 状态", 3)
	}
	var noBackslash, ansiQuotes bool
	if ident != nil {
		noBackslash, ansiQuotes = ident.NoBackslashEscapes, ident.AnsiQuotes
	}
	stmts, err := guard.Inspect(sqlText, guard.InspectOptions{
		TargetDB: database, ReadOnly: false, AllowDDL: srv.AllowWriteDDL,
		NoBackslashEscapes: noBackslash, AnsiQuotes: ansiQuotes,
	})
	if err != nil {
		return nil, nil, err
	}
	if len(stmts) > 1 && len(params) > 0 {
		return nil, nil, apperr.New(apperr.CodeInvalidArgument, "多语句脚本禁止携带参数", 2)
	}
	explains, err := explainWriteStatements(ctx, conn, srv, stmts, params)
	if err != nil {
		return nil, nil, err
	}
	return stmts, explains, nil
}

func explainWriteStatements(ctx context.Context, conn *sql.Conn, srv *catalog.ServerSpec, stmts []guard.Statement, params []any) ([]ExplainSummary, error) {
	var explains []ExplainSummary
	for _, st := range stmts {
		if st.Kind == "update" || st.Kind == "delete" || st.Kind == "select" {
			var sp []any
			if len(stmts) == 1 {
				sp = params
			}
			exp, err := CheckExplainBudget(ctx, conn, st.SQL, sp, srv.MaxJoinSize)
			if err != nil {
				return nil, err
			}
			explains = append(explains, *exp)
		}
	}
	return explains, nil
}

func maybeSQLModeSensitivePreErr(sqlText string, err error) bool {
	code := apperr.AsAppError(err).Code
	if code == apperr.CodeSQLSyntaxInvalid {
		return strings.ContainsRune(sqlText, '\\') || strings.ContainsRune(sqlText, '"')
	}
	if code == apperr.CodeUnsafeWriteDenied {
		return strings.ContainsRune(sqlText, '"')
	}
	return false
}

// PrepareWriteConn validates write preconditions, acquires a RoleWrite connection, and runs EXPLAIN budgets.
func (d *DirectEngine) PrepareWriteConn(ctx context.Context, opts ExecOptions) (*catalog.ServerSpec, *ManagedPool, *sql.Conn, *ServerIdentity, []guard.Statement, []ExplainSummary, func(), error) {
	srv, err := d.Catalog.Get(opts.ServerIDOrAlias)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	if err := ValidateWriteServerPolicy(srv, opts.Database); err != nil {
		return srv, nil, nil, nil, nil, nil, nil, err
	}
	stmts, preErr := guard.Inspect(opts.SQL, guard.InspectOptions{TargetDB: opts.Database, ReadOnly: false, AllowDDL: srv.AllowWriteDDL})
	if preErr != nil && !maybeSQLModeSensitivePreErr(opts.SQL, preErr) {
		return srv, nil, nil, nil, nil, nil, nil, preErr
	}
	if preErr == nil && len(stmts) > 1 && len(opts.Params) > 0 {
		return srv, nil, nil, nil, nil, nil, nil, apperr.New(apperr.CodeInvalidArgument, "多语句脚本禁止携带参数", 2)
	}
	mp, conn, ident, release, err := d.Pool.AcquireConn(ctx, srv, opts.Database, RoleWrite, "primary")
	if err != nil {
		return srv, nil, nil, nil, nil, nil, nil, err
	}
	var explains []ExplainSummary
	if preErr != nil || (ident != nil && (ident.NoBackslashEscapes || ident.AnsiQuotes)) {
		stmts, explains, err = ValidateAndExplainWrite(ctx, conn, srv, ident, opts.Database, opts.SQL, opts.Params)
	} else if ident != nil && ident.ReadOnly {
		err = apperr.New(apperr.CodeProductionReadOnly, "目标数据库节点处于 read_only 状态", 3)
	} else {
		explains, err = explainWriteStatements(ctx, conn, srv, stmts, opts.Params)
	}
	if err != nil {
		release()
		return srv, nil, nil, nil, nil, nil, nil, err
	}
	return srv, mp, conn, ident, stmts, explains, release, nil
}

// WriteHooks decouples stateful control-plane lifecycle callbacks from dbcore write execution.
type WriteHooks struct {
	BeforeAcquire func() error
	AfterAcquire  func(srv *catalog.ServerSpec, mp *ManagedPool, ident *ServerIdentity) (sqlText string, params []any, earlyReceipt *apperr.Receipt, err error)
	OnTerminal    func(r *apperr.Receipt, srv *catalog.ServerSpec, ident *ServerIdentity)
}

// ExecuteWrite runs the shared write execution pipeline (policy, connection, read_only, guard+EXPLAIN, KILL watcher, write statements, GTID).
func (d *DirectEngine) ExecuteWrite(ctx context.Context, opts ExecOptions, hooks WriteHooks) apperr.Receipt {
	started := time.Now()
	opID := opts.OperationID
	if opID == "" {
		opID = uuid.NewString()
	} else if err := guard.ValidateOperationID(opID); err != nil {
		return apperr.ReceiptFromError(err, opID, opts.ServerIDOrAlias, opts.Database, 0)
	}
	failPre := func(err error, srvID string) apperr.Receipt {
		return apperr.ReceiptFromError(err, opID, srvID, opts.Database, time.Since(started).Milliseconds())
	}
	if hooks.BeforeAcquire != nil {
		if err := hooks.BeforeAcquire(); err != nil {
			return failPre(err, opts.ServerIDOrAlias)
		}
	}
	srv, err := d.Catalog.Get(opts.ServerIDOrAlias)
	if err != nil {
		return failPre(err, opts.ServerIDOrAlias)
	}
	if err := ValidateWriteServerPolicy(srv, opts.Database); err != nil {
		return failPre(err, srv.ID)
	}
	if opts.CallerSource == CallerSourceMCP && srv.RequireHumanCommit {
		return failPre(apperr.New(apperr.CodeHumanApprovalRequired, "该实例已开启人工签批门禁（requireHumanCommit=true），禁止 MCP 自动提交写入", 3), srv.ID)
	}
	mp, conn, ident, release, err := d.Pool.AcquireConn(ctx, srv, opts.Database, RoleWrite, "primary")
	if err != nil {
		return failPre(err, srv.ID)
	}
	defer release()
	if ident.ReadOnly {
		return failPre(apperr.New(apperr.CodeProductionReadOnly, "目标数据库节点处于 read_only 状态", 3), srv.ID)
	}
	sqlText, params := opts.SQL, opts.Params
	if hooks.AfterAcquire != nil {
		var early *apperr.Receipt
		sqlText, params, early, err = hooks.AfterAcquire(srv, mp, ident)
		if err != nil {
			return failPre(err, srv.ID)
		}
		if early != nil {
			return *early
		}
	}
	stmts, _, err := ValidateAndExplainWrite(ctx, conn, srv, ident, opts.Database, sqlText, params)
	if err != nil {
		r := failPre(err, srv.ID)
		r.ServerAlias = srv.Alias
		if hooks.OnTerminal != nil {
			hooks.OnTerminal(&r, srv, ident)
		}
		return r
	}
	stopKill := WatchKillQuery(ctx, mp.ControlDB(), ident.ConnID)
	defer stopKill()

	for _, st := range stmts {
		if st.CreatesTempTable {
			defer TaintConn(conn)
			break
		}
	}
	aff, hasDDL, rbErr, unkErr := RunWriteStatements(ctx, conn, stmts, params)
	stopKill()
	if rbErr != nil {
		r := failPre(rbErr, srv.ID)
		r.ServerAlias, r.State, r.ExecutionOutcome, r.TransactionOutcome = srv.Alias, apperr.StateRolledBack, "completed", "rolled_back"
		if hooks.OnTerminal != nil {
			hooks.OnTerminal(&r, srv, ident)
		}
		return r
	}
	if unkErr != nil {
		TaintConn(conn)
		r := apperr.NewReceipt(apperr.StateOutcomeUnknown)
		r.OperationID, r.ServerID, r.ServerAlias, r.Database = opID, srv.ID, srv.Alias, opts.Database
		r.ExecutionOutcome, r.TransactionOutcome = "unknown", "unknown"
		r.ErrorCode, r.Message = apperr.CodeOutcomeUnknown, apperr.SanitizeMessage(unkErr.Error())
		r.NextAction, r.DurationMs = apperr.DefaultNextAction(apperr.CodeOutcomeUnknown), time.Since(started).Milliseconds()
		if hooks.OnTerminal != nil {
			hooks.OnTerminal(&r, srv, ident)
		}
		return r
	}
	finalState, txOutcome := apperr.StateCommitted, "committed"
	if hasDDL {
		finalState, txOutcome = apperr.StateDDLApplied, "not_started"
	}
	gtidCtx, gtidCancel := context.WithTimeout(context.Background(), 2*time.Second)
	gtid := ReadGTIDToken(gtidCtx, conn, ident.Engine)
	gtidCancel()
	r := apperr.NewReceipt(finalState)
	r.OperationID, r.ServerID, r.ServerAlias, r.Database = opID, srv.ID, srv.Alias, opts.Database
	r.ExecutionOutcome, r.TransactionOutcome, r.DurationMs = "completed", txOutcome, time.Since(started).Milliseconds()
	r.Verification = map[string]any{"affectedRows": aff, "gtidToken": gtid, "engine": ident.Engine, "version": ident.Version}
	if hooks.OnTerminal != nil {
		hooks.OnTerminal(&r, srv, ident)
	}
	return r
}

func (d *DirectEngine) ExecDirect(ctx context.Context, opts ExecOptions) apperr.Receipt {
	r := d.ExecuteWrite(ctx, opts, WriteHooks{})
	if r.Verification == nil {
		r.Verification = map[string]any{}
	}
	r.Verification["untracked"] = true
	return r
}

type compactCellKind uint8

const (
	cellKindString compactCellKind = iota
	cellKindSmallInt
	cellKindBinary
)

func classifyCompactKind(dbType string) compactCellKind {
	upper := strings.ToUpper(dbType)
	switch {
	case strings.Contains(upper, "BIGINT"):
		return cellKindString
	case isSmallIntegerType(upper):
		return cellKindSmallInt
	case isBinaryType(upper):
		return cellKindBinary
	default:
		return cellKindString
	}
}

func precomputeCellKinds(cols []ColumnMeta) []compactCellKind {
	kinds := make([]compactCellKind, len(cols))
	for i, c := range cols {
		kinds[i] = classifyCompactKind(c.Type)
	}
	return kinds
}

func encodeCompactCellWithKind(raw sql.RawBytes, kind compactCellKind) any {
	if raw == nil {
		return nil
	}
	switch kind {
	case cellKindSmallInt:
		if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
			return n
		}
		return string(raw)
	case cellKindBinary:
		return base64.StdEncoding.EncodeToString(raw)
	default:
		return string(raw)
	}
}

func EncodeCompactCell(raw sql.RawBytes, dbType string) any {
	return encodeCompactCellWithKind(raw, classifyCompactKind(dbType))
}

func RehydrateTypedRows(cols []ColumnMeta, compactRows [][]any) [][]TypedCell {
	colUpper := make([]string, len(cols))
	colTypeNames := make([]string, len(cols))
	for i, c := range cols {
		u := strings.ToUpper(c.Type)
		colUpper[i] = u
		colTypeNames[i] = cellTypeName(u)
	}
	out := make([][]TypedCell, len(compactRows))
	for rIdx, row := range compactRows {
		tRow := make([]TypedCell, len(row))
		for cIdx, v := range row {
			if v == nil {
				tRow[cIdx] = TypedCell{Type: "null"}
				continue
			}
			dbType, typeName := "", "text"
			if cIdx < len(colUpper) {
				dbType, typeName = colUpper[cIdx], colTypeNames[cIdx]
			}
			tRow[cIdx] = TypedCell{Type: typeName, Value: formatTypedValue(v, dbType)}
		}
		out[rIdx] = tRow
	}
	return out
}

func formatTypedValue(v any, upperType string) any {
	switch x := v.(type) {
	case float64:
		if isSmallIntegerType(upperType) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(x, 10)
	case string:
		return x
	default:
		return fmt.Sprint(x)
	}
}

func cellTypeName(upper string) string {
	switch {
	case strings.Contains(upper, "BIGINT") || isSmallIntegerType(upper):
		return "integer"
	case strings.Contains(upper, "DECIMAL") || strings.Contains(upper, "NUMERIC"):
		return "decimal"
	case strings.Contains(upper, "FLOAT") || strings.Contains(upper, "DOUBLE"):
		return "number"
	case isBinaryType(upper):
		return "binary"
	case upper == "DATE":
		return "date"
	case upper == "DATETIME":
		return "datetime"
	case upper == "TIMESTAMP":
		return "timestamp"
	case upper == "TIME":
		return "time"
	default:
		return "text"
	}
}

func isSmallIntegerType(upper string) bool {
	switch strings.TrimSpace(strings.ReplaceAll(upper, "UNSIGNED", "")) {
	case "TINYINT", "SMALLINT", "MEDIUMINT", "INT", "INTEGER", "YEAR":
		return true
	default:
		return false
	}
}

func isBinaryType(upper string) bool {
	switch upper {
	case "BIT", "BLOB", "TINYBLOB", "MEDIUMBLOB", "LONGBLOB", "BINARY", "VARBINARY":
		return true
	default:
		return false
	}
}

var tsvReplacer = strings.NewReplacer("\r", "\\r", "\n", "\\n", "\t", "\\t")

func formatTSVCell(v any) string {
	switch x := v.(type) {
	case string:
		return tsvReplacer.Replace(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case []byte:
		return tsvReplacer.Replace(string(x))
	default:
		return tsvReplacer.Replace(fmt.Sprint(x))
	}
}

func FormatTSV(cols []ColumnMeta, rows [][]any) string {
	var b strings.Builder
	for i, c := range cols {
		if i > 0 {
			b.WriteByte('\t')
		}
		b.WriteString(tsvReplacer.Replace(c.Name))
	}
	b.WriteByte('\n')
	for _, row := range rows {
		for i, v := range row {
			if i > 0 {
				b.WriteByte('\t')
			}
			if v == nil {
				b.WriteString("NULL")
			} else {
				b.WriteString(formatTSVCell(v))
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func shouldTruncateQuery(opts QueryOptions, totalRows, totalBytes int64, totalPages int) bool {
	if opts.MaxBytesLimit > 0 && totalBytes > opts.MaxBytesLimit {
		return true
	}
	if opts.MaxRowsLimit > 0 {
		return totalRows >= opts.MaxRowsLimit
	}
	return totalBytes > MaxTotalResultBytes || totalPages >= MaxPagesPerOp
}
