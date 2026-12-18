package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/dbcore"
	"github.com/lliangcol/agent-db-tool/internal/engine"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	"github.com/lliangcol/agent-db-tool/internal/store"
)

func TestMCPInitializeAndToolsList(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	exec := engine.NewExecutor(home, st, sec)
	t.Cleanup(exec.Close)

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"db_list_servers","arguments":{}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := ServeStdio(context.Background(), exec, strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses, got %d: %s", len(lines), out.String())
	}
	var initResp struct {
		Result struct {
			Capabilities map[string]any `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("decode initialize response: %v", err)
	}
	if _, ok := initResp.Result.Capabilities["resources"]; !ok {
		t.Fatalf("expected initialize capabilities to advertise resources, got %+v", initResp.Result.Capabilities)
	}
	var toolsResp struct {
		Result struct {
			Tools []toolDef `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &toolsResp); err != nil {
		t.Fatalf("decode tools/list response: %v", err)
	}
	if len(toolsResp.Result.Tools) != 11 {
		t.Fatalf("expected 11 MCP tools, got %d", len(toolsResp.Result.Tools))
	}
	for _, td := range toolsResp.Result.Tools {
		if td.Name == "db_query" {
			props := td.InputSchema["properties"].(map[string]any)
			if _, ok := props["afterOperation"]; !ok {
				t.Fatalf("expected full db_query schema to include afterOperation")
			}
		}
	}
}

func TestMCPLiteRegistryAndConcurrentDispatch(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	core := dbcore.NewDirectEngine(cat, sec)
	t.Cleanup(core.Close)

	reg := NewLiteRegistry(core)
	if len(reg.Tools) != 5 {
		t.Fatalf("expected 5 lite tools, got %d", len(reg.Tools))
	}
	for _, td := range reg.Tools {
		if td.Name == "db_query" {
			props := td.InputSchema["properties"].(map[string]any)
			if _, ok := props["afterOperation"]; ok {
				t.Fatalf("expected lite db_query schema to omit afterOperation")
			}
		}
	}

	// Replace db_list_servers handler with a sleeping one to verify concurrent dispatch.
	reg.Handlers["db_list_servers"] = func(_ context.Context, _ map[string]any) map[string]any {
		time.Sleep(120 * time.Millisecond)
		return wrapResult(map[string]any{"ok": true}, false)
	}

	var reqs []string
	for i := 1; i <= 4; i++ {
		reqs = append(reqs, `{"jsonrpc":"2.0","id":`+string(rune('0'+i))+`,"method":"tools/call","params":{"name":"db_list_servers","arguments":{}}}`)
	}
	start := time.Now()
	var out bytes.Buffer
	if err := ServeStdioWithRegistry(context.Background(), reg, strings.NewReader(strings.Join(reqs, "\n")+"\n"), &out); err != nil {
		t.Fatalf("ServeStdioWithRegistry: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed >= 380*time.Millisecond {
		t.Fatalf("expected concurrent execution (<380ms for 4x120ms), took %v", elapsed)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 responses, got %d", len(lines))
	}
	_ = apperr.StateValidated
}

func TestMCPPrecisionFramingAndQueryError(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	core := dbcore.NewDirectEngine(cat, sec)
	t.Cleanup(core.Close)

	reg := NewLiteRegistry(core)
	var capturedParam any
	reg.Handlers["db_query"] = func(ctx context.Context, args map[string]any) map[string]any {
		if p, ok := args["params"].([]any); ok && len(p) > 0 {
			capturedParam = p[0]
		}
		return wrapResult(apperr.Receipt{State: apperr.StateQueryFailed, ErrorCode: apperr.CodeQueryFailed}, true)
	}

	payload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"db_query","arguments":{"server":"dev","database":"app","sql":"SELECT ?","params":[9007199254740993]}}}`
	framed := "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: " +
		strconv.Itoa(len(payload)) + "\r\n\r\n" + payload

	var out bytes.Buffer
	if err := ServeStdioWithRegistry(context.Background(), reg, strings.NewReader(framed), &out); err != nil {
		t.Fatalf("ServeStdioWithRegistry: %v", err)
	}
	if n, ok := capturedParam.(int64); !ok || n != 9007199254740993 {
		t.Fatalf("expected lossless int64 9007199254740993, got %T (%v)", capturedParam, capturedParam)
	}
	if !strings.Contains(out.String(), `"isError":true`) {
		t.Fatalf("expected isError:true in response, got %s", out.String())
	}

	// Verify real LiteRegistry db_query sets isError:true on non-BLOCKED errors (e.g., SERVER_NOT_FOUND -> BLOCKED or QUERY_FAILED).
	realReg := NewLiteRegistry(core)
	resp := handleRequest(context.Background(), realReg, rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`2`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"db_query","arguments":{"server":"missing","database":"app","sql":"SELECT 1"}}`),
	})
	resMap := resp.Result.(map[string]any)
	if isErr, _ := resMap["isError"].(bool); !isErr {
		t.Fatalf("expected isError:true on db_query failure, got %+v", resMap)
	}
}

func TestMCPToolContractGolden(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	exec := engine.NewExecutor(home, st, sec)
	t.Cleanup(exec.Close)

	type toolContract struct {
		name     string
		required []string
	}
	wantLite := []toolContract{
		{name: "db_list_servers", required: nil},
		{name: "db_discover", required: []string{"server"}},
		{name: "db_inspect_table", required: []string{"server"}},
		{name: "db_query", required: []string{"server", "database", "sql"}},
		{name: "db_analyze_sql", required: []string{"sql"}},
	}
	wantFull := append(append([]toolContract(nil), wantLite...),
		toolContract{name: "db_preview_write", required: []string{"server", "database", "sql"}},
		toolContract{name: "db_commit_write", required: []string{"server", "database", "operationId"}},
		toolContract{name: "db_operation_status", required: []string{"operationId"}},
		toolContract{name: "db_operation_page", required: []string{"operationId"}},
		toolContract{name: "db_operation_cancel", required: []string{"operationId"}},
		toolContract{name: "db_render_report", required: nil},
	)

	assertContract := func(t *testing.T, label string, tools []toolDef, want []toolContract) {
		t.Helper()
		if len(tools) != len(want) {
			t.Fatalf("%s: got %d tools, want %d", label, len(tools), len(want))
		}
		for i, w := range want {
			got := tools[i]
			if got.Name != w.name {
				t.Fatalf("%s[%d]: got tool name %q, want %q", label, i, got.Name, w.name)
			}
			var gotReq []string
			if rawReq, ok := got.InputSchema["required"]; ok {
				switch v := rawReq.(type) {
				case []string:
					gotReq = v
				case []any:
					for _, item := range v {
						gotReq = append(gotReq, item.(string))
					}
				default:
					t.Fatalf("%s[%s]: unexpected required type %T", label, got.Name, rawReq)
				}
			}
			if !slices.Equal(gotReq, w.required) {
				t.Fatalf("%s[%s]: required = %v, want %v", label, got.Name, gotReq, w.required)
			}
		}
	}

	assertContract(t, "lite", NewLiteRegistry(exec.Core).Tools, wantLite)
	assertContract(t, "full", NewFullRegistry(exec).Tools, wantFull)
}

func TestMCPToolPanicRecoveredAndServerContinues(t *testing.T) {
	reg := &Registry{
		Handlers: map[string]ToolHandler{
			"boom": func(context.Context, map[string]any) map[string]any {
				panic("boom")
			},
		},
	}
	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"boom","arguments":{}}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n",
	)
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := ServeStdioWithRegistry(ctx, reg, in, &out); err != nil {
		t.Fatalf("ServeStdioWithRegistry failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d: %s", len(lines), out.String())
	}
	var gotBoom, gotPing bool
	for _, line := range lines {
		var resp rpcResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("unmarshal response %q: %v", line, err)
		}
		if string(resp.ID) == "1" {
			gotBoom = true
			if resp.Error == nil || resp.Error.Code != -32603 {
				t.Fatalf("expected -32603 internal error for panicking tool, got %+v", resp.Error)
			}
		} else if string(resp.ID) == "2" {
			gotPing = true
			if resp.Error != nil {
				t.Fatalf("expected ping to succeed after panic, got %+v", resp.Error)
			}
		}
	}
	if !gotBoom || !gotPing {
		t.Fatalf("missing expected responses: boom=%v ping=%v", gotBoom, gotPing)
	}
}

func TestMCPFullQueryValidationAndDescription(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	exec := engine.NewExecutor(home, st, sec)
	t.Cleanup(exec.Close)

	reg := NewFullRegistry(exec)
	for _, td := range reg.Tools {
		if td.Name == "db_query" && strings.Contains(td.Description, "无状态模式") {
			t.Fatalf("full registry db_query description should not claim 无状态模式: %q", td.Description)
		}
	}
	for _, badLag := range []any{int64(-1), float64(-2), float64(1.5), float64(9223372036854775808), float64(1e20), "abc"} {
		res := reg.Handlers["db_query"](context.Background(), map[string]any{
			"server": "dev", "database": "app", "sql": "SELECT 1", "maxLagSeconds": badLag,
		})
		if isErr, _ := res["isError"].(bool); !isErr {
			t.Fatalf("expected error for maxLagSeconds=%v, got %+v", badLag, res)
		}
		content, _ := res["content"].([]map[string]any)
		if len(content) == 0 {
			t.Fatalf("expected non-empty content for maxLagSeconds=%v, got %+v", badLag, res)
		}
		text, _ := content[0]["text"].(string)
		if !strings.Contains(text, apperr.CodeInvalidArgument) {
			t.Fatalf("expected INVALID_ARGUMENT for maxLagSeconds=%v, got %s", badLag, text)
		}
	}

	liteReg := NewLiteRegistry(exec)
	liteRes := liteReg.Handlers["db_query"](context.Background(), map[string]any{
		"server": "dev", "database": "app", "sql": "SELECT 1", "afterOperation": "op-123",
	})
	if isErr, _ := liteRes["isError"].(bool); !isErr {
		t.Fatalf("expected lite db_query with afterOperation to fail, got %+v", liteRes)
	}
	liteContent, _ := liteRes["content"].([]map[string]any)
	if len(liteContent) == 0 || !strings.Contains(liteContent[0]["text"].(string), apperr.CodeInvalidArgument) {
		t.Fatalf("expected INVALID_ARGUMENT from lite db_query afterOperation, got %+v", liteRes)
	}

	// db_operation_page rejects non-integer / float arguments
	for _, badArg := range []any{float64(1.5), "abc", float64(1e20)} {
		pageRes := reg.Handlers["db_operation_page"](context.Background(), map[string]any{
			"operationId": "op-1", "page": badArg,
		})
		if isErr, _ := pageRes["isError"].(bool); !isErr {
			t.Fatalf("expected db_operation_page error for page=%v", badArg)
		}
	}

	// db_inspect_table defaults like="%" when both table and like are omitted
	var gotLike string
	inspectStub := stubLiteBackend{inspectFn: func(_ context.Context, _, _, table, like, _ string) (map[string]any, error) {
		gotLike = like
		return map[string]any{"matches": []any{}}, nil
	}}
	inspectReg := NewLiteRegistry(inspectStub)
	inspectRes := inspectReg.Handlers["db_inspect_table"](context.Background(), map[string]any{
		"server": "dev", "database": "app",
	})
	if isErr, _ := inspectRes["isError"].(bool); isErr || gotLike != "%" {
		t.Fatalf("expected db_inspect_table to default like='%%', got like=%q res=%+v", gotLike, inspectRes)
	}

	// JSON-RPC protocol error codes (-32700, -32601, -32602)
	in := strings.NewReader("{bad-json\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"unknown/method\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":\"bad\"}\n")
	var out bytes.Buffer
	if err := ServeStdioWithRegistry(context.Background(), inspectReg, in, &out); err != nil {
		t.Fatalf("ServeStdioWithRegistry: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC error responses, got %d: %s", len(lines), out.String())
	}
	wantCodes := []int{-32700, -32601, -32602}
	for i, line := range lines {
		var resp rpcResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("unmarshal line %d: %v", i, err)
		}
		if resp.Error == nil || resp.Error.Code != wantCodes[i] {
			t.Fatalf("line %d: expected error code %d, got %+v", i, wantCodes[i], resp.Error)
		}
	}
}

type stubLiteBackend struct {
	inspectFn func(ctx context.Context, server, database, table, like, readPref string) (map[string]any, error)
}

func (s stubLiteBackend) ListServers(bool) ([]store.Server, error) { return nil, nil }
func (s stubLiteBackend) Discover(context.Context, string) (*store.Server, error) {
	return &store.Server{ID: "srv_1", Alias: "dev"}, nil
}
func (s stubLiteBackend) InspectTable(ctx context.Context, srv, db, tbl, like, pref string) (map[string]any, error) {
	return s.inspectFn(ctx, srv, db, tbl, like, pref)
}
func (s stubLiteBackend) QueryForMCP(context.Context, dbcore.QueryOptions) apperr.Receipt {
	return apperr.NewReceipt(apperr.StateQuerySucceeded)
}

func TestMCPContextCancelUnblocksStdinAndColonNDJSONSurvives(t *testing.T) {
	// 1. Malformed NDJSON line containing ':' must return -32700 and NOT kill the session for the next ping
	in := strings.NewReader("bad:json\n" + `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n")
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := ServeStdioWithRegistry(ctx, &Registry{Handlers: map[string]ToolHandler{}}, in, &out); err != nil {
		t.Fatalf("ServeStdioWithRegistry failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d: %s", len(lines), out.String())
	}

	// 2. Context cancellation must unblock ServeStdioWithRegistry even when stdin pipe stays open
	pr, pw := io.Pipe()
	defer pw.Close()
	ctx2, cancel2 := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ServeStdioWithRegistry(ctx2, &Registry{Handlers: map[string]ToolHandler{}}, pr, &bytes.Buffer{})
	}()
	cancel2()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ServeStdioWithRegistry hung on blocked stdin after ctx cancel")
	}

	// 3. Non-array params must be rejected with INVALID_ARGUMENT
	if _, err := parseParamsArg(map[string]any{"params": "not-an-array"}); err == nil {
		t.Fatal("expected non-array params to be rejected")
	}

	// 4. db_query must reject unsupported format values (e.g., json/tsv) matching its schema
	reg := NewLiteRegistry(nil)
	for _, badFmt := range []string{"json", "tsv", "xml"} {
		res := reg.Handlers["db_query"](context.Background(), map[string]any{
			"server": "s1", "database": "d1", "sql": "SELECT 1", "format": badFmt,
		})
		isErr, _ := res["isError"].(bool)
		raw, _ := json.Marshal(res)
		if !isErr || !strings.Contains(string(raw), "INVALID_ARGUMENT") {
			t.Fatalf("expected INVALID_ARGUMENT for db_query format=%q, got %s", badFmt, string(raw))
		}
	}
}

func FuzzReadMCPMessage(f *testing.F) {
	f.Add([]byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"))
	f.Add([]byte("Content-Length: 2\r\n\r\n{}"))
	f.Add([]byte("Content-Length: -1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = readMessage(bufio.NewReader(bytes.NewReader(data)))
	})
}

type stubSchemaInspector struct {
	stubLiteBackend
	schemaFn func(ctx context.Context, opts dbcore.InspectOptions) (map[string]any, error)
}

func (s stubSchemaInspector) InspectSchema(ctx context.Context, opts dbcore.InspectOptions) (map[string]any, error) {
	return s.schemaFn(ctx, opts)
}

func TestMCPInspectTableDetailAndValidation(t *testing.T) {
	var gotOpts dbcore.InspectOptions
	reg := NewLiteRegistry(stubSchemaInspector{
		schemaFn: func(_ context.Context, opts dbcore.InspectOptions) (map[string]any, error) {
			gotOpts = opts
			return map[string]any{"detail": opts.Detail, "matches": []any{}}, nil
		},
	})

	// detail="tables" must NOT force like="%"
	resTables := reg.Handlers["db_inspect_table"](context.Background(), map[string]any{
		"server": "dev", "database": "app", "detail": "tables",
	})
	if isErr, _ := resTables["isError"].(bool); isErr || gotOpts.Detail != dbcore.InspectDetailTables || gotOpts.LikePattern != "" {
		t.Fatalf("expected detail=tables without like='%%', got opts=%+v res=%+v", gotOpts, resTables)
	}

	// detail="full" with readPreference="replica"
	resFull := reg.Handlers["db_inspect_table"](context.Background(), map[string]any{
		"server": "dev", "database": "app", "table": "orders", "detail": "full", "readPreference": "replica",
	})
	if isErr, _ := resFull["isError"].(bool); isErr || gotOpts.Detail != dbcore.InspectDetailFull || gotOpts.ReadPref != "replica" || gotOpts.Table != "orders" {
		t.Fatalf("expected detail=full readPref=replica, got opts=%+v res=%+v", gotOpts, resFull)
	}

	// Invalid detail and readPreference must be rejected with INVALID_ARGUMENT
	for _, tc := range []map[string]any{
		{"server": "dev", "detail": "bogus"},
		{"server": "dev", "readPreference": "nearest"},
	} {
		res := reg.Handlers["db_inspect_table"](context.Background(), tc)
		isErr, _ := res["isError"].(bool)
		raw, _ := json.Marshal(res)
		if !isErr || !strings.Contains(string(raw), "INVALID_ARGUMENT") {
			t.Fatalf("expected INVALID_ARGUMENT for %+v, got %s", tc, string(raw))
		}
	}
}

type stubCommitBackend struct {
	stubLiteBackend
	commitFn func(ctx context.Context, opts dbcore.ExecOptions) apperr.Receipt
}

func (s stubCommitBackend) PreviewExec(_ context.Context, opts dbcore.ExecOptions) apperr.Receipt {
	r := apperr.NewReceipt(apperr.StatePlanned)
	r.OperationID = opts.OperationID
	return r
}
func (s stubCommitBackend) CommitExec(ctx context.Context, opts dbcore.ExecOptions) apperr.Receipt {
	return s.commitFn(ctx, opts)
}
func (s stubCommitBackend) Status(string) apperr.Receipt { return apperr.Receipt{} }
func (s stubCommitBackend) Page(string, int, int, int, string) apperr.Receipt {
	return apperr.Receipt{}
}
func (s stubCommitBackend) Cancel(context.Context, string) apperr.Receipt {
	return apperr.NewReceipt(apperr.StateValidated)
}

func TestMCPCommitWriteSetsCallerSourceMCP(t *testing.T) {
	var gotSource string
	reg := NewFullRegistry(stubCommitBackend{
		commitFn: func(_ context.Context, opts dbcore.ExecOptions) apperr.Receipt {
			gotSource = opts.CallerSource
			return apperr.ReceiptFromError(apperr.New(apperr.CodeHumanApprovalRequired, "blocked", 3), opts.OperationID, opts.ServerIDOrAlias, opts.Database, 0)
		},
	})
	res := reg.Handlers["db_commit_write"](context.Background(), map[string]any{
		"server": "dev", "database": "app", "operationId": "op-1",
	})
	if isErr, _ := res["isError"].(bool); !isErr || gotSource != dbcore.CallerSourceMCP {
		t.Fatalf("expected CallerSource=%q and isError=true, got source=%q res=%+v", dbcore.CallerSourceMCP, gotSource, res)
	}
}

func TestMCPCancellationNotificationOperationCancelAndResources(t *testing.T) {
	// 1. Real-time notifications/cancelled penetrates both numeric and string requestIds without type collision
	started99 := make(chan struct{})
	startedStr := make(chan struct{})
	cancelled := make(chan string, 2)
	reg := &Registry{
		Handlers: map[string]ToolHandler{
			"slow_op": func(ctx context.Context, args map[string]any) map[string]any {
				tag, _ := args["tag"].(string)
				if tag == "num" {
					close(started99)
				} else {
					close(startedStr)
				}
				<-ctx.Done()
				cancelled <- tag + ":" + ctx.Err().Error()
				return wrapResult(apperr.ReceiptFromError(ctx.Err(), "", "", "", 0), true)
			},
		},
	}
	pr, pw := io.Pipe()
	var out bytes.Buffer
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- ServeStdioWithRegistry(context.Background(), reg, pr, &out)
	}()

	writeLine := func(s string) {
		t.Helper()
		if _, err := io.WriteString(pw, s+"\n"); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
	}

	writeLine(`{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"slow_op","arguments":{"tag":"num"}}}`)
	<-started99
	// String "99" must NOT cancel numeric 99
	writeLine(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"99"}}`)
	select {
	case got := <-cancelled:
		t.Fatalf("string requestId \"99\" must not cancel numeric id 99, got %s", got)
	case <-time.After(40 * time.Millisecond):
	}
	// Numeric 99 cancels numeric 99
	writeLine(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}`)
	select {
	case got := <-cancelled:
		if !strings.HasPrefix(got, "num:") {
			t.Fatalf("expected num cancellation, got %s", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for numeric notifications/cancelled")
	}

	// String "req-str" cancels string "req-str"
	writeLine(`{"jsonrpc":"2.0","id":"req-str","method":"tools/call","params":{"name":"slow_op","arguments":{"tag":"str"}}}`)
	<-startedStr
	writeLine(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"req-str"}}`)
	select {
	case got := <-cancelled:
		if !strings.HasPrefix(got, "str:") {
			t.Fatalf("expected str cancellation, got %s", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for string notifications/cancelled")
	}

	// Unknown/completed requestId, null requestId, and malformed params must not panic or emit responses
	writeLine(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"nonexistent-id"}}`)
	writeLine(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":null}}`)
	writeLine(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":"not-an-object"}`)

	writeLine(`{"jsonrpc":"2.0","id":"ping-end","method":"ping"}`)
	_ = pw.Close()
	if err := <-srvDone; err != nil {
		t.Fatalf("ServeStdioWithRegistry failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected exactly 3 responses (2 cancelled calls + 1 ping, 0 for notifications), got %d: %s", len(lines), out.String())
	}

	// 2. db_operation_cancel validation and delegation
	var cancelledOp string
	fullReg := NewFullRegistry(&cancelStubBackend{
		stubCommitBackend: stubCommitBackend{},
		cancelFn: func(_ context.Context, opID string) apperr.Receipt {
			cancelledOp = opID
			r := apperr.NewReceipt(apperr.StateValidated)
			r.OperationID = opID
			return r
		},
	})
	badCancel := fullReg.Handlers["db_operation_cancel"](context.Background(), map[string]any{"operationId": "bad id!"})
	if isErr, _ := badCancel["isError"].(bool); !isErr {
		t.Fatalf("expected invalid operationId rejected by db_operation_cancel")
	}
	okCancel := fullReg.Handlers["db_operation_cancel"](context.Background(), map[string]any{"operationId": "op-cancel-99"})
	if isErr, _ := okCancel["isError"].(bool); isErr || cancelledOp != "op-cancel-99" {
		t.Fatalf("expected db_operation_cancel to delegate op-cancel-99, got err=%v op=%q", isErr, cancelledOp)
	}

	// 3. Read-only MCP resources/list, resources/templates/list, resources/read
	home := t.TempDir()
	cat := catalog.New(home)
	if err := cat.Upsert(catalog.ServerSpec{
		ID: "srv_shop", Alias: "shop-dev", Env: "development", Host: "127.0.0.1", Port: 3306, User: "ro",
		CredRef: "server_cred_0123456789abcdef01234567", TLSMode: "none", CatalogDBs: []string{"orders_db", "inventory_db"},
	}, ""); err != nil {
		t.Fatal(err)
	}
	resReg := NewLiteRegistry(dbcore.NewDirectEngine(cat, secret.NewFileStore(filepath.Join(home, "kr.json"))))
	listResp := handleRequest(context.Background(), resReg, rpcRequest{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "resources/list"})
	if listResp.Error != nil || !strings.Contains(apperr.MarshalJSON(listResp.Result), "db://servers/srv_shop/databases") {
		t.Fatalf("unexpected resources/list response: %+v", listResp)
	}
	tmplResp := handleRequest(context.Background(), resReg, rpcRequest{JSONRPC: "2.0", ID: json.RawMessage(`2`), Method: "resources/templates/list"})
	if tmplResp.Error != nil || !strings.Contains(apperr.MarshalJSON(tmplResp.Result), "db://servers/{serverId}/databases") {
		t.Fatalf("unexpected resources/templates/list response: %+v", tmplResp)
	}
	readServers := handleRequest(context.Background(), resReg, rpcRequest{
		JSONRPC: "2.0", ID: json.RawMessage(`3`), Method: "resources/read", Params: json.RawMessage(`{"uri":"db://servers"}`),
	})
	if readServers.Error != nil || !strings.Contains(apperr.MarshalJSON(readServers.Result), "shop-dev") {
		t.Fatalf("unexpected resources/read db://servers: %+v", readServers)
	}
	readDBs := handleRequest(context.Background(), resReg, rpcRequest{
		JSONRPC: "2.0", ID: json.RawMessage(`4`), Method: "resources/read", Params: json.RawMessage(`{"uri":"db://servers/shop-dev/databases"}`),
	})
	if readDBs.Error != nil || !strings.Contains(apperr.MarshalJSON(readDBs.Result), "orders_db") {
		t.Fatalf("unexpected resources/read databases: %+v", readDBs)
	}
	readBad := handleRequest(context.Background(), resReg, rpcRequest{
		JSONRPC: "2.0", ID: json.RawMessage(`5`), Method: "resources/read", Params: json.RawMessage(`{"uri":"db://unknown"}`),
	})
	if readBad.Error == nil || readBad.Error.Code != -32602 {
		t.Fatalf("expected -32602 for unknown resource URI, got %+v", readBad)
	}
}

type cancelStubBackend struct {
	stubCommitBackend
	cancelFn func(ctx context.Context, opID string) apperr.Receipt
}

func (c *cancelStubBackend) Cancel(ctx context.Context, opID string) apperr.Receipt {
	return c.cancelFn(ctx, opID)
}

type reportStubBackend struct {
	stubCommitBackend
	fn func(ctx context.Context, args map[string]any) (map[string]any, error)
}

func (r *reportStubBackend) RenderReportForMCP(ctx context.Context, args map[string]any) (map[string]any, error) {
	return r.fn(ctx, args)
}

func TestMCPRenderReportRegistrationAndDelegation(t *testing.T) {
	liteReg := NewLiteRegistry(stubLiteBackend{})
	if len(liteReg.Tools) != 5 {
		t.Fatalf("expected 5 lite tools, got %d", len(liteReg.Tools))
	}
	if _, ok := liteReg.Handlers["db_render_report"]; ok {
		t.Fatal("lite registry must not expose db_render_report")
	}

	fullNoRR := NewFullRegistry(stubCommitBackend{})
	resNoRR := fullNoRR.Handlers["db_render_report"](context.Background(), map[string]any{})
	if isErr, _ := resNoRR["isError"].(bool); !isErr {
		t.Fatal("expected error when backend does not implement ReportRenderer")
	}

	var gotArgs map[string]any
	fullRR := NewFullRegistry(&reportStubBackend{
		fn: func(_ context.Context, args map[string]any) (map[string]any, error) {
			gotArgs = args
			return map[string]any{"path": "/tmp/r.html", "fileName": "r.html"}, nil
		},
	})
	resp := handleRequest(context.Background(), fullRR, rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`10`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"db_render_report","arguments":{"datasets":[{"alias":"u","columns":["id"],"rows":[[9007199254740993]]}]}}`),
	})
	if resp.Error != nil {
		t.Fatalf("unexpected rpc error: %+v", resp.Error)
	}
	dsArr, _ := gotArgs["datasets"].([]any)
	ds0, _ := dsArr[0].(map[string]any)
	rows, _ := ds0["rows"].([][]any)
	if len(rows) == 0 {
		// NormalizeJSONNumbers turns [][]any from generic JSON into []any of []any
		r0, _ := ds0["rows"].([]any)
		row0, _ := r0[0].([]any)
		if idVal, ok := row0[0].(int64); !ok || idVal != 9007199254740993 {
			t.Fatalf("expected lossless int64 9007199254740993, got %T %v", row0[0], row0[0])
		}
	}
}

func TestMCPAnalyzeSQLOfflineAndUnsupportedBackend(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	core := dbcore.NewDirectEngine(cat, sec)
	t.Cleanup(core.Close)

	liteReg := NewLiteRegistry(core)
	resp := handleRequest(context.Background(), liteReg, rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`11`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"db_analyze_sql","arguments":{"sql":"SELECT * FROM users WHERE name LIKE '%foo'"}}`),
	})
	resMap := resp.Result.(map[string]any)
	if isErr, _ := resMap["isError"].(bool); isErr {
		t.Fatalf("expected offline db_analyze_sql to succeed, got %+v", resMap)
	}

	// Backend without SQLAnalyzer returns INVALID_ARGUMENT
	noAnalyzerReg := NewLiteRegistry(&reportStubBackend{})
	respNoSA := handleRequest(context.Background(), noAnalyzerReg, rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`12`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"db_analyze_sql","arguments":{"sql":"SELECT 1"}}`),
	})
	resNoSA := respNoSA.Result.(map[string]any)
	if isErr, _ := resNoSA["isError"].(bool); !isErr {
		t.Fatalf("expected isError:true when backend does not implement SQLAnalyzer, got %+v", resNoSA)
	}
}
