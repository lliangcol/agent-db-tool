package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/dbcore"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/sqlanalyze"
)

const maxConcurrentToolCalls = 8

type LiteBackend interface {
	ListServers(includeRetired bool) ([]catalog.ServerSpec, error)
	Discover(ctx context.Context, serverIDOrAlias string) (*catalog.ServerSpec, error)
	InspectTable(ctx context.Context, serverIDOrAlias, database, table, likePattern, readPref string) (map[string]any, error)
	QueryForMCP(ctx context.Context, opts dbcore.QueryOptions) apperr.Receipt
}

type SchemaInspector interface {
	InspectSchema(ctx context.Context, opts dbcore.InspectOptions) (map[string]any, error)
}

type ReportRenderer interface {
	RenderReportForMCP(ctx context.Context, args map[string]any) (map[string]any, error)
}

type SQLAnalyzer interface {
	AnalyzeSQL(ctx context.Context, opts dbcore.AnalyzeOptions) (*sqlanalyze.AnalyzeReport, error)
}

type FullBackend interface {
	LiteBackend
	PreviewExec(ctx context.Context, opts dbcore.ExecOptions) apperr.Receipt
	CommitExec(ctx context.Context, opts dbcore.ExecOptions) apperr.Receipt
	Status(opID string) apperr.Receipt
	Page(opID string, stmtIndex, pageIndex, count int, format string) apperr.Receipt
	Cancel(ctx context.Context, opID string) apperr.Receipt
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type ToolHandler func(ctx context.Context, args map[string]any) map[string]any

type Registry struct {
	Backend  LiteBackend
	Tools    []toolDef
	Handlers map[string]ToolHandler
}

func objSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func propT(t string) map[string]any { return map[string]any{"type": t} }

var liteToolDefs = []toolDef{
	{Name: "db_list_servers", Description: "列出当前已导入的 MySQL/MariaDB 服务器实例（脱敏，不含密码）。", InputSchema: objSchema(map[string]any{"includeRetired": propT("boolean")})},
	{Name: "db_discover", Description: "连接服务器采集引擎版本、权限校验并更新可见业务库目录。", InputSchema: objSchema(map[string]any{"server": map[string]any{"type": "string", "description": "服务器 ID 或别名"}}, "server")},
	{Name: "db_inspect_table", Description: "分层检索库表结构与复合索引，支持 detail=tables（仅表名目录，省上下文）、columns（默认字段精度与注释）或 full（含表注释、复合索引顺序与 foreignKeys 外键）。", InputSchema: objSchema(map[string]any{
		"server":         propT("string"),
		"database":       propT("string"),
		"table":          propT("string"),
		"like":           propT("string"),
		"detail":         map[string]any{"type": "string", "enum": []string{"tables", "columns", "full"}},
		"readPreference": map[string]any{"type": "string", "enum": []string{"auto", "replica", "primary"}},
	}, "server")},
	{Name: "db_query", Description: "在只读事务铁笼与 EXPLAIN 预算保护下执行只读 SQL 查询，支持大整数无损字符串（无状态模式）。", InputSchema: objSchema(map[string]any{
		"server": propT("string"), "database": propT("string"), "sql": propT("string"), "params": propT("array"),
		"readPreference": map[string]any{"type": "string", "enum": []string{"auto", "replica", "primary"}},
		"maxLagSeconds":  propT("integer"),
		"format":         map[string]any{"type": "string", "enum": []string{"default", "compact"}},
	}, "server", "database", "sql")},
	{Name: "db_analyze_sql", Description: "确定性 SQL 调优诊断与静态规范检查（支持在线真实 EXPLAIN + 表/索引统计，以及省略 server/database 的离线 static_only 静态分析）。", InputSchema: objSchema(map[string]any{
		"sql":                propT("string"),
		"server":             propT("string"),
		"database":           propT("string"),
		"params":             propT("array"),
		"readPreference":     map[string]any{"type": "string", "enum": []string{"auto", "replica", "primary"}},
		"rulesProfile":       propT("string"),
		"targetScale":        map[string]any{"type": "string", "enum": []string{"auto", "production"}},
		"includeTableSchema": propT("boolean"),
	}, "sql")},
}

var fullOnlyToolDefs = []toolDef{
	{Name: "db_preview_write", Description: "两阶段受控写入第 1 步（仅限开发/测试库）：校验 SQL 与 EXPLAIN 成本并冻结计划，返回 operationId。", InputSchema: objSchema(map[string]any{"server": propT("string"), "database": propT("string"), "sql": propT("string"), "params": propT("array"), "operationId": propT("string")}, "server", "database", "sql")},
	{Name: "db_commit_write", Description: "两阶段受控写入第 2 步：按已冻结的 operationId 提交事务（禁止更换 ID 重放）。", InputSchema: objSchema(map[string]any{"server": propT("string"), "database": propT("string"), "operationId": propT("string")}, "server", "database", "operationId")},
	{Name: "db_operation_status", Description: "按 operationId 读取操作权威状态与回执。", InputSchema: objSchema(map[string]any{"operationId": propT("string")}, "operationId")},
	{Name: "db_operation_page", Description: "分页读取历史查询结果集，支持批量拉取多页。", InputSchema: objSchema(map[string]any{"operationId": propT("string"), "statementIndex": propT("integer"), "page": propT("integer"), "count": propT("integer"), "format": map[string]any{"type": "string", "enum": []string{"default", "compact"}}}, "operationId")},
	{Name: "db_operation_cancel", Description: "按 operationId 取消在途查询或写操作（同进程直接取消上下文，跨进程自动下发 KILL QUERY）。", InputSchema: objSchema(map[string]any{"operationId": propT("string")}, "operationId")},
	{Name: "db_render_report", Description: "将历史查询 operationIds（支持 <opId>:<stmtIdx>）或内联数据集渲染为脱敏、零外链离线交互式 HTML 报告并写入受控沙箱目录，返回文件路径与摘要统计（不返回 HTML 原文）。", InputSchema: objSchema(map[string]any{
		"operationIds": propT("array"),
		"datasets":     propT("array"),
		"viewSpec":     propT("object"),
		"fileName":     propT("string"),
		"maxRows":      propT("integer"),
		"redact":       propT("boolean"),
	})},
}

func NewLiteRegistry(b LiteBackend) *Registry {
	return newBaseRegistry(b, false)
}

func newBaseRegistry(b LiteBackend, allowAfterOp bool) *Registry {
	reg := &Registry{Backend: b, Tools: append([]toolDef(nil), liteToolDefs...), Handlers: make(map[string]ToolHandler, 4)}
	reg.Handlers["db_list_servers"] = func(_ context.Context, args map[string]any) map[string]any {
		list, err := b.ListServers(argBool(args, "includeRetired"))
		if err != nil {
			return wrapResult(apperr.ReceiptFromError(err, "", "", "", 0), true)
		}
		return wrapResult(map[string]any{"servers": list}, false)
	}
	reg.Handlers["db_discover"] = func(ctx context.Context, args map[string]any) map[string]any {
		srv, err := b.Discover(ctx, argStr(args, "server"))
		if err != nil {
			return wrapResult(apperr.ReceiptFromError(err, "", argStr(args, "server"), "", 0), true)
		}
		return wrapResult(srv, false)
	}
	reg.Handlers["db_inspect_table"] = func(ctx context.Context, args map[string]any) map[string]any {
		srvArg, dbArg := argStr(args, "server"), argStr(args, "database")
		table, like := argStr(args, "table"), argStr(args, "like")
		detail := strings.ToLower(argStr(args, "detail"))
		if detail == "" {
			detail = dbcore.InspectDetailColumns
		}
		if detail != dbcore.InspectDetailTables && detail != dbcore.InspectDetailColumns && detail != dbcore.InspectDetailFull {
			return wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("detail 仅支持 tables / columns / full，收到: %q", detail), 2), "", srvArg, dbArg, 0), true)
		}
		readPref := strings.ToLower(argStr(args, "readPreference"))
		if readPref == "" {
			readPref = "auto"
		}
		if readPref != "auto" && readPref != "replica" && readPref != "primary" {
			return wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("readPreference 仅支持 auto / replica / primary，收到: %q", readPref), 2), "", srvArg, dbArg, 0), true)
		}
		if table == "" && like == "" && detail != dbcore.InspectDetailTables {
			like = "%"
		}
		var res map[string]any
		var err error
		if si, ok := b.(SchemaInspector); ok {
			res, err = si.InspectSchema(ctx, dbcore.InspectOptions{
				ServerIDOrAlias: srvArg, Database: dbArg, Table: table, LikePattern: like, ReadPref: readPref, Detail: detail,
			})
		} else {
			res, err = b.InspectTable(ctx, srvArg, dbArg, table, like, readPref)
		}
		if err != nil {
			return wrapResult(apperr.ReceiptFromError(err, "", srvArg, dbArg, 0), true)
		}
		return wrapResult(res, false)
	}
	reg.Handlers["db_query"] = func(ctx context.Context, args map[string]any) map[string]any {
		params, pErr := parseParamsArg(args)
		if pErr != nil {
			return wrapResult(apperr.ReceiptFromError(pErr, "", argStr(args, "server"), argStr(args, "database"), 0), true)
		}
		var maxLag *int64
		if rawLag, exists := args["maxLagSeconds"]; exists && rawLag != nil {
			switch v := rawLag.(type) {
			case int64:
				if v < 0 {
					return wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "maxLagSeconds 必须为非负整数", 2), "", argStr(args, "server"), argStr(args, "database"), 0), true)
				}
				n := v
				maxLag = &n
			case float64:
				if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v >= float64(math.MaxInt64) {
					return wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "maxLagSeconds 必须为非负整数", 2), "", argStr(args, "server"), argStr(args, "database"), 0), true)
				}
				n := int64(v)
				maxLag = &n
			default:
				return wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "maxLagSeconds 必须为非负整数", 2), "", argStr(args, "server"), argStr(args, "database"), 0), true)
			}
		}
		afterOp := argStr(args, "afterOperation")
		if !allowAfterOp && strings.TrimSpace(afterOp) != "" {
			return wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "--lite 无状态模式不支持 afterOperation 因果读", 2), "", argStr(args, "server"), argStr(args, "database"), 0), true)
		}
		format := strings.TrimSpace(argStr(args, "format"))
		if format != "" && format != dbcore.DefaultFormat && format != dbcore.CompactFormat {
			return wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("format 仅支持 default / compact，收到: %q", format), 2), "", argStr(args, "server"), argStr(args, "database"), 0), true)
		}
		rec := b.QueryForMCP(ctx, dbcore.QueryOptions{
			ServerIDOrAlias: argStr(args, "server"), Database: argStr(args, "database"), SQL: argStr(args, "sql"),
			Params: params, ReadPreference: argStr(args, "readPreference"), MaxLagSeconds: maxLag,
			AfterOperation: afterOp, Format: format,
		})
		return wrapResult(rec, rec.ErrorCode != "")
	}
	reg.Handlers["db_analyze_sql"] = func(ctx context.Context, args map[string]any) map[string]any {
		srvArg, dbArg := argStr(args, "server"), argStr(args, "database")
		sa, ok := b.(SQLAnalyzer)
		if !ok {
			return wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "当前后端不支持 db_analyze_sql", 2), "", srvArg, dbArg, 0), true)
		}
		params, pErr := parseParamsArg(args)
		if pErr != nil {
			return wrapResult(apperr.ReceiptFromError(pErr, "", srvArg, dbArg, 0), true)
		}
		var incSchema *bool
		if rawInc, exists := args["includeTableSchema"]; exists && rawInc != nil {
			v, ok := rawInc.(bool)
			if !ok {
				return wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "includeTableSchema 必须为布尔值", 2), "", srvArg, dbArg, 0), true)
			}
			incSchema = &v
		}
		rep, err := sa.AnalyzeSQL(ctx, dbcore.AnalyzeOptions{
			ServerIDOrAlias:    srvArg,
			Database:           dbArg,
			SQL:                argStr(args, "sql"),
			Params:             params,
			ReadPreference:     argStr(args, "readPreference"),
			RulesProfile:       argStr(args, "rulesProfile"),
			TargetScale:        argStr(args, "targetScale"),
			IncludeTableSchema: incSchema,
		})
		if err != nil {
			return wrapResult(apperr.ReceiptFromError(err, "", srvArg, dbArg, 0), true)
		}
		return wrapResult(rep, false)
	}
	return reg
}

func NewFullRegistry(b FullBackend) *Registry {
	reg := newBaseRegistry(b, true)
	for i, td := range reg.Tools {
		if td.Name == "db_query" {
			props := maps.Clone(td.InputSchema["properties"].(map[string]any))
			props["afterOperation"] = propT("string")
			schema := maps.Clone(td.InputSchema)
			schema["properties"] = props
			reg.Tools[i].Description = "在只读事务铁笼与 EXPLAIN 预算保护下执行只读 SQL 查询，支持大整数无损字符串、afterOperation 因果读与历史结果分页。"
			reg.Tools[i].InputSchema = schema
		}
	}
	reg.Tools = append(reg.Tools, fullOnlyToolDefs...)
	reg.Handlers["db_preview_write"] = func(ctx context.Context, args map[string]any) map[string]any {
		opID := argStr(args, "operationId")
		if opID != "" {
			if err := guard.ValidateOperationID(opID); err != nil {
				return wrapResult(apperr.ReceiptFromError(err, opID, argStr(args, "server"), argStr(args, "database"), 0), true)
			}
		}
		params, pErr := parseParamsArg(args)
		if pErr != nil {
			return wrapResult(apperr.ReceiptFromError(pErr, opID, argStr(args, "server"), argStr(args, "database"), 0), true)
		}
		rec := b.PreviewExec(ctx, dbcore.ExecOptions{OperationID: opID, ServerIDOrAlias: argStr(args, "server"), Database: argStr(args, "database"), SQL: argStr(args, "sql"), Params: params, CallerSource: dbcore.CallerSourceMCP})
		return wrapResult(rec, rec.State != apperr.StatePlanned)
	}
	reg.Handlers["db_commit_write"] = func(ctx context.Context, args map[string]any) map[string]any {
		opID := argStr(args, "operationId")
		if err := guard.ValidateOperationID(opID); err != nil {
			return wrapResult(apperr.ReceiptFromError(err, opID, argStr(args, "server"), argStr(args, "database"), 0), true)
		}
		rec := b.CommitExec(ctx, dbcore.ExecOptions{OperationID: opID, ServerIDOrAlias: argStr(args, "server"), Database: argStr(args, "database"), CallerSource: dbcore.CallerSourceMCP})
		return wrapResult(rec, rec.State != apperr.StateCommitted && rec.State != apperr.StateDDLApplied)
	}
	reg.Handlers["db_operation_status"] = func(_ context.Context, args map[string]any) map[string]any {
		opID := argStr(args, "operationId")
		if err := guard.ValidateOperationID(opID); err != nil {
			return wrapResult(apperr.ReceiptFromError(err, opID, "", "", 0), true)
		}
		rec := b.Status(opID)
		isErr := rec.ErrorCode == apperr.CodeOperationNotFound || rec.ErrorCode == apperr.CodeInvalidArgument || rec.ErrorCode == apperr.CodeInternalError
		return wrapResult(rec, isErr)
	}
	reg.Handlers["db_operation_page"] = func(_ context.Context, args map[string]any) map[string]any {
		opID := argStr(args, "operationId")
		if err := guard.ValidateOperationID(opID); err != nil {
			return wrapResult(apperr.ReceiptFromError(err, opID, "", "", 0), true)
		}
		stmtIdx, err := parseArgInt(args, "statementIndex", 0)
		if err != nil {
			return wrapResult(apperr.ReceiptFromError(err, opID, "", "", 0), true)
		}
		pageIdx, err := parseArgInt(args, "page", 0)
		if err != nil {
			return wrapResult(apperr.ReceiptFromError(err, opID, "", "", 0), true)
		}
		cnt, err := parseArgInt(args, "count", 1)
		if err != nil {
			return wrapResult(apperr.ReceiptFromError(err, opID, "", "", 0), true)
		}
		rec := b.Page(opID, stmtIdx, pageIdx, cnt, argStr(args, "format"))
		return wrapResult(rec, rec.ErrorCode != "")
	}
	reg.Handlers["db_operation_cancel"] = func(ctx context.Context, args map[string]any) map[string]any {
		opID := argStr(args, "operationId")
		if err := guard.ValidateOperationID(opID); err != nil {
			return wrapResult(apperr.ReceiptFromError(err, opID, "", "", 0), true)
		}
		rec := b.Cancel(ctx, opID)
		return wrapResult(rec, rec.ErrorCode != "" && rec.State == apperr.StateBlocked)
	}
	reg.Handlers["db_render_report"] = func(ctx context.Context, args map[string]any) map[string]any {
		rr, ok := b.(ReportRenderer)
		if !ok {
			return wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "当前后端不支持 db_render_report", 2), "", "", "", 0), true)
		}
		res, err := rr.RenderReportForMCP(ctx, args)
		if err != nil {
			return wrapResult(apperr.ReceiptFromError(err, "", "", "", 0), true)
		}
		return wrapResult(res, false)
	}
	return reg
}

func ServeStdio(ctx context.Context, backend FullBackend, r io.Reader, w io.Writer) error {
	return ServeStdioWithRegistry(ctx, NewFullRegistry(backend), r, w)
}

func canonicalRPCID(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return ""
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		if x == "" {
			return ""
		}
		return "s:" + x
	case json.Number:
		if i64, err := x.Int64(); err == nil {
			return "n:" + strconv.FormatInt(i64, 10)
		}
		return "n:" + x.String()
	default:
		return ""
	}
}

func ServeStdioWithRegistry(ctx context.Context, reg *Registry, r io.Reader, w io.Writer) error {
	reader := bufio.NewReader(r)
	sem := make(chan struct{}, maxConcurrentToolCalls)
	var writeMu sync.Mutex
	var writeErr error
	var wg sync.WaitGroup
	var inFlightMu sync.Mutex
	var inFlightSeq uint64
	inFlight := make(map[string]map[uint64]context.CancelFunc)
	registerInFlight := func(key string, cancel context.CancelFunc) uint64 {
		if key == "" {
			return 0
		}
		inFlightMu.Lock()
		inFlightSeq++
		tok := inFlightSeq
		if inFlight[key] == nil {
			inFlight[key] = make(map[uint64]context.CancelFunc)
		}
		inFlight[key][tok] = cancel
		inFlightMu.Unlock()
		return tok
	}
	unregisterInFlight := func(key string, tok uint64) {
		if key == "" || tok == 0 {
			return
		}
		inFlightMu.Lock()
		if m, ok := inFlight[key]; ok {
			delete(m, tok)
			if len(m) == 0 {
				delete(inFlight, key)
			}
		}
		inFlightMu.Unlock()
	}
	cancelInFlight := func(key string) {
		if key == "" {
			return
		}
		inFlightMu.Lock()
		m := inFlight[key]
		fns := make([]context.CancelFunc, 0, len(m))
		for _, fn := range m {
			fns = append(fns, fn)
		}
		inFlightMu.Unlock()
		for _, fn := range fns {
			fn()
		}
	}
	sendResp := func(framed bool, resp rpcResponse) error {
		writeMu.Lock()
		err := writeMessage(w, framed, resp)
		if err != nil && writeErr == nil {
			writeErr = err
		}
		writeMu.Unlock()
		return err
	}
	hasWriteErr := func() error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeErr
	}
	type readResult struct {
		payload []byte
		framed  bool
		err     error
	}
	readCh := make(chan readResult, 1)
	stopRead := make(chan struct{})
	defer close(stopRead)
	go func() {
		for {
			payload, framed, err := readMessage(reader)
			select {
			case readCh <- readResult{payload: payload, framed: framed, err: err}:
			case <-stopRead:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		if wErr := hasWriteErr(); wErr != nil {
			wg.Wait()
			return wErr
		}
		var res readResult
		select {
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		case res = <-readCh:
		}
		if res.err != nil {
			wg.Wait()
			if res.err == io.EOF {
				return hasWriteErr()
			}
			return res.err
		}
		payload, framed := res.payload, res.framed
		if len(payload) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			if wErr := sendResp(framed, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "Parse error"}}); wErr != nil {
				wg.Wait()
				return wErr
			}
			continue
		}
		if req.Method == "notifications/cancelled" {
			var cp struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			if err := json.Unmarshal(req.Params, &cp); err == nil {
				if key := canonicalRPCID(cp.RequestID); key != "" {
					cancelInFlight(key)
				}
			}
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		if req.Method == "tools/call" {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				wg.Wait()
				return ctx.Err()
			}
			reqCtx, reqCancel := context.WithCancel(ctx)
			reqKey := canonicalRPCID(req.ID)
			tok := registerInFlight(reqKey, reqCancel)
			wg.Add(1)
			go func(cCtx context.Context, cCancel context.CancelFunc, rKey string, rTok uint64, rReq rpcRequest, isFramed bool) {
				defer func() {
					unregisterInFlight(rKey, rTok)
					cCancel()
					<-sem
					wg.Done()
				}()
				_ = sendResp(isFramed, handleRequest(cCtx, reg, rReq))
			}(reqCtx, reqCancel, reqKey, tok, req, framed)
			continue
		}
		if wErr := sendResp(framed, handleRequest(ctx, reg, req)); wErr != nil {
			wg.Wait()
			return wErr
		}
	}
}

const (
	maxMCPMessageBytes = 16 * 1024 * 1024
	maxMCPHeaders      = 32
)

func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			return "", fmt.Errorf("MCP message exceeds %d bytes", maxBytes)
		}
		buf = append(buf, frag...)
		if err != bufio.ErrBufferFull {
			return string(buf), err
		}
	}
}

func readMessage(r *bufio.Reader) ([]byte, bool, error) {
	for {
		line, err := readBoundedLine(r, maxMCPMessageBytes)
		if err != nil && len(line) == 0 {
			return nil, false, err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if err != nil {
				return nil, false, err
			}
			continue
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return []byte(trimmed), false, nil
		}
		lowerTrimmed := strings.ToLower(trimmed)
		if strings.HasPrefix(lowerTrimmed, "content-length:") || strings.HasPrefix(lowerTrimmed, "content-type:") {
			contentLength := -1
			hdrLine := trimmed
			for hdrCount := 0; ; hdrCount++ {
				if hdrCount >= maxMCPHeaders {
					return nil, true, fmt.Errorf("too many MCP headers")
				}
				if strings.HasPrefix(strings.ToLower(hdrLine), "content-length:") {
					lengthStr := strings.TrimSpace(hdrLine[len("content-length:"):])
					n, convErr := strconv.Atoi(lengthStr)
					if convErr != nil || n < 0 || n > maxMCPMessageBytes {
						return nil, true, fmt.Errorf("invalid Content-Length: %s", lengthStr)
					}
					contentLength = n
				}
				nextHdr, hErr := readBoundedLine(r, 64*1024)
				if hErr != nil {
					return nil, true, hErr
				}
				hdrLine = strings.TrimSpace(nextHdr)
				if hdrLine == "" {
					break
				}
			}
			if contentLength < 0 {
				return nil, true, fmt.Errorf("missing Content-Length header")
			}
			buf := make([]byte, contentLength)
			if _, err := io.ReadFull(r, buf); err != nil {
				return nil, true, err
			}
			return buf, true, nil
		}
		return []byte(trimmed), false, nil
	}
}

func writeMessage(w io.Writer, framed bool, resp rpcResponse) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if framed {
		_, err = fmt.Fprintf(w, "Content-Length: %d\r\n\r\n%s", len(b), b)
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

func handleRequest(ctx context.Context, reg *Registry, req rpcRequest) (resp rpcResponse) {
	defer func() {
		if r := recover(); r != nil {
			resp = rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32603, Message: "Internal error"}}
		}
	}()
	resp = rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}, "resources": map[string]any{}}, "serverInfo": map[string]any{"name": "agent-db-tool", "version": "2.1.0"}}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": reg.Tools}
	case "resources/list":
		resources := make([]map[string]any, 0)
		if reg.Backend != nil {
			resources = append(resources, map[string]any{
				"uri":         "db://servers",
				"name":        "Configured Database Servers",
				"description": "当前已托管的脱敏数据库服务器实例列表（不含密码）。",
				"mimeType":    "application/json",
			})
			if srvs, err := reg.Backend.ListServers(false); err == nil {
				for _, s := range srvs {
					label := s.Alias
					if label == "" {
						label = s.ID
					}
					resources = append(resources, map[string]any{
						"uri":         "db://servers/" + s.ID + "/databases",
						"name":        label + " Databases",
						"description": "最近一次 discover 缓存的可见业务数据库目录（零网络拨号只读）。",
						"mimeType":    "application/json",
					})
				}
			}
		}
		resp.Result = map[string]any{"resources": resources}
	case "resources/templates/list":
		resp.Result = map[string]any{
			"resourceTemplates": []map[string]any{
				{
					"uriTemplate": "db://servers/{serverId}/databases",
					"name":        "Server Cached Databases",
					"description": "按服务器 ID 或别名读取缓存库目录。",
					"mimeType":    "application/json",
				},
			},
		}
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.URI) == "" || reg.Backend == nil {
			resp.Error = &rpcError{Code: -32602, Message: "Invalid resource URI"}
			return resp
		}
		uri := strings.TrimSpace(p.URI)
		if uri == "db://servers" {
			srvs, err := reg.Backend.ListServers(false)
			if err != nil {
				resp.Error = &rpcError{Code: -32603, Message: apperr.SanitizeMessage(err.Error())}
				return resp
			}
			resp.Result = map[string]any{
				"contents": []map[string]any{{"uri": uri, "mimeType": "application/json", "text": apperr.MarshalJSON(map[string]any{"servers": srvs})}},
			}
			return resp
		}
		if strings.HasPrefix(uri, "db://servers/") && strings.HasSuffix(uri, "/databases") {
			srvKey := strings.TrimSuffix(strings.TrimPrefix(uri, "db://servers/"), "/databases")
			if srvKey == "" || strings.Contains(srvKey, "/") {
				resp.Error = &rpcError{Code: -32602, Message: "Invalid resource URI"}
				return resp
			}
			srvs, err := reg.Backend.ListServers(true)
			if err != nil {
				resp.Error = &rpcError{Code: -32603, Message: apperr.SanitizeMessage(err.Error())}
				return resp
			}
			var hit *catalog.ServerSpec
			for i := range srvs {
				if srvs[i].ID == srvKey || (srvs[i].Alias != "" && srvs[i].Alias == srvKey) {
					hit = &srvs[i]
					break
				}
			}
			if hit == nil {
				resp.Error = &rpcError{Code: -32602, Message: "Resource server not found: " + srvKey}
				return resp
			}
			dbs := hit.CatalogDBs
			if dbs == nil {
				dbs = []string{}
			}
			payload := map[string]any{
				"serverId":        hit.ID,
				"alias":           hit.Alias,
				"env":             hit.Env,
				"defaultDatabase": hit.DefaultDB,
				"verifiedAt":      hit.VerifiedAt,
				"databases":       dbs,
			}
			resp.Result = map[string]any{
				"contents": []map[string]any{{"uri": uri, "mimeType": "application/json", "text": apperr.MarshalJSON(payload)}},
			}
			return resp
		}
		resp.Error = &rpcError{Code: -32602, Message: "Unknown resource URI: " + uri}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		dec := json.NewDecoder(bytes.NewReader(req.Params))
		dec.UseNumber()
		if err := dec.Decode(&p); err != nil {
			resp.Error = &rpcError{Code: -32602, Message: "Invalid params"}
			return resp
		}
		if p.Arguments != nil {
			p.Arguments, _ = apperr.NormalizeJSONNumbers(p.Arguments, true).(map[string]any)
		}
		h, ok := reg.Handlers[p.Name]
		if !ok {
			resp.Result = wrapResult(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "未知工具: "+p.Name, 2), "", "", "", 0), true)
			return resp
		}
		callCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		resp.Result = h(callCtx, p.Arguments)
	default:
		resp.Error = &rpcError{Code: -32601, Message: "Method not found: " + req.Method}
	}
	return resp
}

func argStr(args map[string]any, k string) string {
	v, _ := args[k].(string)
	return strings.TrimSpace(v)
}

func parseParamsArg(args map[string]any) ([]any, error) {
	raw, exists := args["params"]
	if !exists || raw == nil {
		return nil, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, apperr.New(apperr.CodeInvalidArgument, "params 必须为数组", 2)
	}
	return arr, nil
}
func argBool(args map[string]any, k string) bool { v, _ := args[k].(bool); return v }
func parseArgInt(args map[string]any, k string, def int) (int, error) {
	raw, exists := args[k]
	if !exists || raw == nil {
		return def, nil
	}
	switch v := raw.(type) {
	case int64:
		if v < math.MinInt || v > math.MaxInt {
			return 0, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("%s 超出整数范围", k), 2)
		}
		return int(v), nil
	case int:
		return v, nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v < float64(math.MinInt) || v >= float64(math.MaxInt) {
			return 0, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("%s 必须为整数", k), 2)
		}
		return int(v), nil
	default:
		return 0, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("%s 必须为整数", k), 2)
	}
}

func wrapResult(v any, isErr bool) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": apperr.MarshalJSON(v)}}, "isError": isErr}
}
