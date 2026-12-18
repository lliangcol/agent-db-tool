package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/adminui"
	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/dbcore"
	"github.com/lliangcol/agent-db-tool/internal/engine"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/mcp"
	"github.com/lliangcol/agent-db-tool/internal/paths"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	"github.com/lliangcol/agent-db-tool/internal/store"
	"github.com/lliangcol/agent-db-tool/internal/viz"
)

var version = "2.1.0"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) > 0 && args[0] == "db" {
		args = args[1:]
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printHelp()
		return 0
	}
	if args[0] == "version" || args[0] == "--version" || args[0] == "interfaces" {
		_, code := handleCommonCLI(context.Background(), args[0], args[1:], nil, version)
		return code
	}

	home, err := paths.ResolveHome()
	if err != nil {
		return exitReceipt(args[0], apperr.ReceiptFromError(err, "", "", "", 0))
	}
	secStore, err := secret.DefaultStore()
	if err != nil {
		return exitReceipt(args[0], apperr.ReceiptFromError(err, "", "", "", 0))
	}
	cat := catalog.New(home)
	core := dbcore.NewDirectEngine(cat, secStore)
	core.RuleLoader = engine.NewRuleLoader(home)
	defer core.Close()

	openStoreLazy := func() (*store.Store, *engine.Executor, error) {
		st, err := store.OpenWithDeps(home, secStore, cat)
		if err != nil {
			return nil, nil, err
		}
		ex := &engine.Executor{Home: home, Catalog: cat, Store: st, Secrets: secStore, Core: core}
		return st, ex, nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd, rest := args[0], args[1:]
	if ok, code := handleCommonCLI(ctx, cmd, rest, core, version); ok {
		return code
	}
	switch cmd {
	case "query":
		return handleQuery(ctx, core, openStoreLazy, rest)
	case "analyze":
		return handleAnalyze(ctx, core, openStoreLazy, rest)
	case "export":
		return handleExport(ctx, openStoreLazy, rest)
	case "report":
		return handleReport(ctx, home, openStoreLazy, rest)
	case "relations":
		return handleRelations(home, rest)
	case "exec":
		return handleExec(ctx, core, openStoreLazy, rest)
	case "reject":
		return handleReject(openStoreLazy, rest)
	case "discover":
		fs := newFlagSet("discover")
		srvID := fs.String("server", "", "")
		stateless := fs.Bool("stateless", false, "")
		if err := parseFlagsStrict(fs, rest); err != nil {
			return failArg(err.Error())
		}
		if *srvID == "" {
			return failArg("discover 需要 --server <id|alias>")
		}
		var srv *store.Server
		var err error
		if *stateless {
			srv, err = core.Discover(ctx, *srvID)
		} else {
			st, execEngine, oErr := openStoreLazy()
			if oErr != nil {
				return exitReceipt("discover", apperr.ReceiptFromError(oErr, "", *srvID, "", 0))
			}
			defer func() { _ = st.Close() }()
			srv, err = execEngine.Discover(ctx, *srvID)
		}
		if err != nil {
			return exitReceipt("discover", apperr.ReceiptFromError(err, "", *srvID, "", 0))
		}
		r := apperr.NewReceipt(apperr.StateValidated)
		r.ServerID, r.ServerAlias, r.Data = srv.ID, srv.Alias, map[string]any{"catalog": srv}
		return exitReceipt("discover", r)
	case "mcp":
		fs := newFlagSet("mcp")
		lite := fs.Bool("lite", false, "")
		if err := parseFlagsStrict(fs, rest); err != nil {
			return failArg(err.Error())
		}
		if *lite {
			if err := mcp.ServeStdioWithRegistry(ctx, mcp.NewLiteRegistry(core), os.Stdin, os.Stdout); err != nil && err != context.Canceled {
				fmt.Fprintln(os.Stderr, err)
				return 4
			}
			return 0
		}
		st, execEngine, err := openStoreLazy()
		if err != nil {
			return exitReceipt("mcp", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		defer func() { _ = st.Close() }()
		if err := mcp.ServeStdio(ctx, execEngine, os.Stdin, os.Stdout); err != nil && err != context.Canceled {
			fmt.Fprintln(os.Stderr, err)
			return 4
		}
		return 0
	case "server":
		if len(rest) == 0 {
			return failArg("server 子命令需要 list | add | pin-egress | update")
		}
		if rest[0] == "list" {
			_, code := handleCommonCLI(ctx, "servers", rest[1:], core, version)
			return code
		}
		switch rest[0] {
		case "add", "pin-egress", "update":
		default:
			return failArg("未知 server 子命令: " + rest[0])
		}
		st, execEngine, err := openStoreLazy()
		if err != nil {
			return exitReceipt("server", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		defer func() { _ = st.Close() }()
		switch rest[0] {
		case "add":
			return handleServerAdd(execEngine, rest[1:])
		case "pin-egress":
			return handlePinEgress(execEngine, rest[1:])
		case "update":
			return handleServerUpdate(execEngine, rest[1:])
		}
	}

	switch cmd {
	case "doctor":
		if len(rest) > 0 {
			return failArg("doctor 不接受额外参数")
		}
	case "setup":
		if len(rest) == 0 || rest[0] != "import-server" {
			return failArg("未知 setup 子命令")
		}
	case "audit":
		if len(rest) != 1 || rest[0] != "verify" {
			return failArg("audit 仅支持 verify")
		}
	case "direct":
		if len(rest) == 0 || (rest[0] != "compact" && rest[0] != "resolve") {
			return failArg("direct 仅支持 resolve 或 compact")
		}
	case "status", "page", "cancel", "resolve", "compact", "ui":
	default:
		return failArg("未知命令: " + cmd)
	}

	st, execEngine, err := openStoreLazy()
	if err != nil {
		return exitReceipt(cmd, apperr.ReceiptFromError(err, "", "", "", 0))
	}
	defer func() { _ = st.Close() }()

	switch cmd {
	case "doctor":
		rep := execEngine.Doctor()
		r := apperr.NewReceipt(apperr.StateValidated)
		r.Verification = map[string]any{
			"home": rep.Home, "sqlitePath": rep.SQLitePath, "serverCount": rep.ServerCount,
			"catalogError": rep.CatalogError, "auditChain": rep.AuditChain, "auditError": rep.AuditError, "goVersion": rep.GoVersion,
		}
		if !rep.AuditValid {
			r.State, r.ErrorCode = apperr.StateBlocked, apperr.CodeAuditChainBroken
			r.Message = rep.AuditError
		} else if rep.CatalogError != "" {
			r.State, r.ErrorCode = apperr.StateBlocked, apperr.CodeInternalError
			r.Message = rep.CatalogError
		}
		return exitReceipt("doctor", r)
	case "setup":
		if len(rest) > 0 && rest[0] == "import-server" {
			return handleServerAdd(execEngine, rest[1:])
		}
		return failArg("未知 setup 子命令")
	case "status":
		opID := parseOpIDFlag("status", rest)
		if opID == "" {
			return 2
		}
		return exitReceipt("status", execEngine.Status(opID))
	case "page":
		fs := newFlagSet("page")
		opID, stmtIdx, pageIdx, count, format := fs.String("operation-id", "", ""), fs.Int("statement-index", 0, ""), fs.Int("page", 0, ""), fs.Int("count", 1, ""), fs.String("format", "default", "")
		if err := parseFlagsStrict(fs, rest); err != nil {
			return failArg(err.Error())
		}
		if *opID == "" {
			return failArg("page 需要 --operation-id <id>")
		}
		if err := guard.ValidateOperationID(*opID); err != nil {
			return failArg(err.Error())
		}
		return exitReceipt("page", execEngine.Page(*opID, *stmtIdx, *pageIdx, *count, *format))
	case "cancel":
		opID := parseOpIDFlag("cancel", rest)
		if opID == "" {
			return 2
		}
		return exitReceipt("cancel", execEngine.Cancel(ctx, opID))
	case "resolve", "direct":
		if cmd == "direct" && len(rest) > 0 && rest[0] == "compact" {
			return handleCompact(execEngine, rest[1:])
		}
		if cmd == "direct" {
			if len(rest) == 0 || rest[0] != "resolve" {
				return failArg("direct 仅支持 resolve 或 compact")
			}
			rest = rest[1:]
		}
		fs := newFlagSet("resolve")
		opID, accept := fs.String("operation-id", "", ""), fs.Bool("accept-unknown", false, "")
		if err := parseFlagsStrict(fs, rest); err != nil {
			return failArg(err.Error())
		}
		if *opID == "" || !*accept {
			return failArg("resolve 需要 --operation-id <id> --accept-unknown")
		}
		if err := guard.ValidateOperationID(*opID); err != nil {
			return failArg(err.Error())
		}
		op, err := execEngine.ResolveOperation(*opID)
		if err != nil {
			return exitReceipt("resolve", apperr.ReceiptFromError(err, *opID, "", "", 0))
		}
		r := apperr.NewReceipt(apperr.StateValidated)
		r.OperationID, r.ServerID, r.Database = op.OpID, op.ServerID, op.DBName
		r.Verification = map[string]any{"closedForNewOperation": true}
		return exitReceipt("resolve", r)
	case "compact":
		return handleCompact(execEngine, rest)
	case "audit":
		if len(rest) != 1 || rest[0] != "verify" {
			return failArg("audit 仅支持 verify")
		}
		res, err := st.VerifyAuditChainFull()
		if err != nil {
			return exitReceipt("audit", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		r := apperr.NewReceipt(apperr.StateValidated)
		if !res.Valid {
			r.State, r.ErrorCode = apperr.StateBlocked, apperr.CodeAuditChainBroken
		}
		r.Verification = map[string]any{"auditChain": res}
		return exitReceipt("audit", r)
	case "ui":
		fs := newFlagSet("ui")
		port, noOpen := fs.Int("port", 0, ""), fs.Bool("no-open", false, "")
		if err := parseFlagsStrict(fs, rest); err != nil {
			return failArg(err.Error())
		}
		uiSrv, err := adminui.Start(execEngine, *port, 30*time.Minute)
		if err != nil {
			return exitReceipt("ui", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		printJSON(map[string]any{"ok": true, "port": uiSrv.Port, "url": uiSrv.BootstrapURL})
		if !*noOpen {
			openBrowser(uiSrv.BootstrapURL)
		}
		select {
		case <-ctx.Done():
			_ = uiSrv.Close()
		case <-uiSrv.Closed():
		}
		return 0
	default:
		return failArg("未知命令: " + cmd)
	}
}

func exitReceipt(action string, r apperr.Receipt) int {
	printJSON(r)
	return apperr.ExitCodeForReceipt(action, r)
}

func parseOpIDFlag(name string, args []string) string {
	fs := newFlagSet(name)
	opID := fs.String("operation-id", "", "")
	_ = fs.Bool("direct", true, "")
	if err := parseFlagsStrict(fs, args); err != nil {
		failArg(err.Error())
		return ""
	}
	if *opID == "" {
		failArg(name + " 需要 --operation-id <id>")
		return ""
	}
	if err := guard.ValidateOperationID(*opID); err != nil {
		failArg(err.Error())
		return ""
	}
	return *opID
}

func handleServerAdd(execEngine *engine.Executor, args []string) int {
	fs := newFlagSet("server add")
	fromEnv, file, stdinJSON, alias, update := fs.String("from-env", "", ""), fs.String("file", "", ""), fs.Bool("stdin-json", false, ""), fs.String("alias", "", ""), fs.Bool("update", false, "")
	if err := parseFlagsStrict(fs, args); err != nil {
		return failArg(err.Error())
	}
	var raw []byte
	var baseDir string
	if *stdinJSON {
		b, err := readLimitedBytes(os.Stdin, maxStdinJSONBytes)
		if err != nil {
			return exitReceipt("server", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		var payload struct {
			Env   string `json:"env"`
			Alias string `json:"alias"`
		}
		if err := json.Unmarshal(b, &payload); err != nil || payload.Env == "" {
			return failArg("--stdin-json 需要包含 env 字段的 JSON")
		}
		raw, baseDir = []byte(payload.Env), execEngine.Home
		if *alias == "" {
			*alias = payload.Alias
		}
	} else {
		envPath := *fromEnv
		if envPath == "" {
			envPath = *file
		}
		if envPath == "" {
			return failArg("server add 需要 --from-env <file> 或 --stdin-json")
		}
		abs, err := filepath.Abs(envPath)
		if err != nil {
			return failArg(err.Error())
		}
		f, err := os.Open(abs)
		if err != nil {
			return failArg(err.Error())
		}
		b, err := readLimitedBytes(f, 64*1024)
		_ = f.Close()
		if err != nil {
			if _, ok := err.(*apperr.AppError); ok {
				return exitReceipt("server", apperr.ReceiptFromError(err, "", "", "", 0))
			}
			return failArg(err.Error())
		}
		raw, baseDir = b, filepath.Dir(abs)
	}
	srv, err := execEngine.ImportServerFromEnv(raw, baseDir, *alias, *update)
	if err != nil {
		return exitReceipt("server", apperr.ReceiptFromError(err, "", "", "", 0))
	}
	r := apperr.NewReceipt(apperr.StateValidated)
	r.ServerID, r.ServerAlias, r.Data = srv.ID, srv.Alias, map[string]any{"server": srv}
	return exitReceipt("server", r)
}

func handlePinEgress(execEngine *engine.Executor, args []string) int {
	fs := newFlagSet("pin-egress")
	srvID, nic, srcIP, disable := fs.String("server", "", ""), fs.String("nic", "", ""), fs.String("source-ip", "", ""), fs.Bool("disable", false, "")
	if err := parseFlagsStrict(fs, args); err != nil {
		return failArg(err.Error())
	}
	if *srvID == "" {
		return failArg("pin-egress 需要 --server <id|alias>")
	}
	srv, err := execEngine.PinEgress(*srvID, *nic, *srcIP, *disable)
	if err != nil {
		return exitReceipt("pin-egress", apperr.ReceiptFromError(err, "", *srvID, "", 0))
	}
	r := apperr.NewReceipt(apperr.StateValidated)
	r.ServerID, r.Data = srv.ID, map[string]any{"server": srv}
	return exitReceipt("pin-egress", r)
}

func handleServerUpdate(execEngine *engine.Executor, args []string) int {
	fs := newFlagSet("server update")
	srvID, allowDDL, reqHuman := fs.String("server", "", ""), fs.String("allow-ddl", "", ""), fs.String("require-human-commit", "", "")
	maxJoin, selLimit, maxExec := fs.Int64("max-join-size", 0, ""), fs.Int64("select-limit", 0, ""), fs.Int64("max-exec-ms", 0, "")
	retire, restore := fs.Bool("retire", false, ""), fs.Bool("restore", false, "")
	if err := parseFlagsStrict(fs, args); err != nil {
		return failArg(err.Error())
	}
	if *srvID == "" {
		return failArg("server update 需要 --server <id|alias>")
	}
	in := engine.ServerUpdateInput{ServerID: *srvID, Retire: *retire, Restore: *restore}
	if *allowDDL != "" {
		v, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(*allowDDL)))
		if err != nil {
			return failArg("--allow-ddl 必须为 true/false 或 1/0")
		}
		in.AllowWriteDDL = &v
	}
	if *reqHuman != "" {
		v, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(*reqHuman)))
		if err != nil {
			return failArg("--require-human-commit 必须为 true/false 或 1/0")
		}
		in.RequireHumanCommit = &v
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if visited["max-join-size"] {
		if *maxJoin <= 0 {
			return failArg("--max-join-size 必须为正整数（不能为负数或 0）")
		}
		in.MaxJoinSize = maxJoin
	}
	if visited["select-limit"] {
		if *selLimit <= 0 {
			return failArg("--select-limit 必须为正整数（不能为负数或 0）")
		}
		in.SelectLimit = selLimit
	}
	if visited["max-exec-ms"] {
		if *maxExec <= 0 {
			return failArg("--max-exec-ms 必须为正整数（不能为负数或 0）")
		}
		in.MaxExecMs = maxExec
	}
	saved, err := execEngine.UpdateServer(in)
	if err != nil {
		return exitReceipt("server", apperr.ReceiptFromError(err, "", *srvID, "", 0))
	}
	r := apperr.NewReceipt(apperr.StateValidated)
	r.ServerID, r.Data = saved.ID, map[string]any{"server": saved}
	return exitReceipt("server", r)
}

func resolveQueryFormat(explicitFormat string, stateless bool) string {
	if explicitFormat != "" {
		return explicitFormat
	}
	if stateless {
		return dbcore.TSVFormat
	}
	return dbcore.DefaultFormat
}

func hasStreamFlag(args []string) bool {
	want := false
	for _, a := range args {
		if a == "--" {
			break
		}
		switch strings.ToLower(a) {
		case "--stream", "-stream", "--stream=true", "-stream=true", "--stream=1", "-stream=1":
			want = true
		case "--stream=false", "-stream=false", "--stream=0", "-stream=0":
			want = false
		}
	}
	return want
}

func handleQuery(ctx context.Context, core *dbcore.DirectEngine, openLazy func() (*store.Store, *engine.Executor, error), args []string) int {
	fs := newFlagSet("query")
	srvID, dbName, file, paramsFile := fs.String("server", "", ""), fs.String("database", "", ""), fs.String("file", "", ""), fs.String("params", "", "")
	stdinJSON, readPref, maxLagStr := fs.Bool("stdin-json", false, ""), fs.String("read-preference", "auto", ""), fs.String("max-lag-seconds", "", "")
	afterOp, format, stream, opID := fs.String("after-operation", "", ""), fs.String("format", "", ""), fs.Bool("stream", false, ""), fs.String("operation-id", "", "")
	stateless := fs.Bool("stateless", false, "")
	failQuery := func(err error) int {
		r := apperr.ReceiptFromError(err, *opID, *srvID, *dbName, 0)
		if *stream || hasStreamFlag(args) {
			printJSON(engine.StreamFrame{Type: "terminal", Receipt: &r})
			return apperr.ExitCodeForReceipt("query", r)
		}
		return exitReceipt("query", r)
	}
	failQueryArg := func(msg string) int {
		return failQuery(apperr.New(apperr.CodeInvalidArgument, msg, 2))
	}
	if err := parseFlagsStrict(fs, args); err != nil {
		return failQueryArg(err.Error())
	}
	if *srvID == "" || *dbName == "" {
		return failQueryArg("query 需要 --server 与 --database")
	}
	var maxLag *int64
	if *maxLagStr != "" {
		v, err := strconv.ParseInt(*maxLagStr, 10, 64)
		if err != nil || v < 0 {
			return failQueryArg("--max-lag-seconds 必须为非负整数")
		}
		maxLag = &v
	}
	if *stateless && strings.TrimSpace(*afterOp) != "" {
		return failQueryArg("--stateless 模式不支持 --after-operation 因果读")
	}
	chosenFmt := resolveQueryFormat(*format, *stateless)
	if *stream && *format == "" {
		chosenFmt = dbcore.DefaultFormat
	}
	if chosenFmt != dbcore.DefaultFormat && chosenFmt != dbcore.CompactFormat && chosenFmt != dbcore.TSVFormat {
		return failQueryArg("--format 仅支持 default / compact / tsv")
	}
	if *stream && chosenFmt == dbcore.TSVFormat {
		return failQueryArg("--stream 模式仅支持 --format default 或 compact")
	}
	sqlText, params, err := readSQLAndParams(*file, *paramsFile, *stdinJSON)
	if err != nil {
		return failQuery(err)
	}
	var onFrame func(engine.StreamFrame) error
	if *stream {
		onFrame = func(frame engine.StreamFrame) error {
			_, err := fmt.Fprintln(os.Stdout, apperr.MarshalJSON(frame))
			return err
		}
	}
	opts := engine.QueryOptions{
		OperationID: *opID, ServerIDOrAlias: *srvID, Database: *dbName, SQL: sqlText, Params: params,
		ReadPreference: *readPref, MaxLagSeconds: maxLag, AfterOperation: *afterOp, Format: chosenFmt, OnFrame: onFrame,
	}
	var r apperr.Receipt
	var tsvOut string
	if *stateless {
		r, tsvOut = core.QueryDirect(ctx, opts)
	} else {
		st, execEngine, err := openLazy()
		if err != nil {
			return failQuery(err)
		}
		defer func() { _ = st.Close() }()
		r, tsvOut = execEngine.QueryWithTSV(ctx, opts)
	}
	if *stream {
		printJSON(engine.StreamFrame{Type: "terminal", Receipt: &r})
		return apperr.ExitCodeForReceipt("query", r)
	}
	if chosenFmt == dbcore.TSVFormat && (r.State == apperr.StateQuerySucceeded || r.State == apperr.StateQueryPartial) {
		fmt.Fprint(os.Stdout, tsvOut)
		return apperr.ExitCodeForReceipt("query", r)
	}
	return exitReceipt("query", r)
}

func handleExec(ctx context.Context, core *dbcore.DirectEngine, openLazy func() (*store.Store, *engine.Executor, error), args []string) int {
	fs := newFlagSet("exec")
	srvID, dbName, file, paramsFile := fs.String("server", "", ""), fs.String("database", "", ""), fs.String("file", "", ""), fs.String("params", "", "")
	stdinJSON, opID, preview := fs.Bool("stdin-json", false, ""), fs.String("operation-id", "", ""), fs.Bool("preview", false, "")
	_ = fs.String("format", "default", "")
	commit := fs.Bool("commit", false, "")
	stateless := fs.Bool("stateless", false, "")
	if err := parseFlagsStrict(fs, args); err != nil {
		return failArg(err.Error())
	}
	if *srvID == "" || *dbName == "" {
		return failArg("exec 需要 --server 与 --database")
	}
	modeCount := 0
	for _, b := range []bool{*preview, *commit, *stateless} {
		if b {
			modeCount++
		}
	}
	if modeCount == 0 {
		return failArg("exec 必须指定 --preview、--commit 或 --stateless 之一")
	}
	if modeCount > 1 {
		return failArg("--preview、--commit 与 --stateless 互斥")
	}
	if *stateless {
		if os.Getenv("AGENT_DB_ALLOW_STATELESS_WRITE") != "1" {
			return exitReceipt("exec", apperr.ReceiptFromError(apperr.New(apperr.CodeStatelessWriteBlocked, "exec --stateless 会绕过两阶段冻结与审计链；如确需无状态写入，请显式设置环境变量 AGENT_DB_ALLOW_STATELESS_WRITE=1", 3), *opID, *srvID, *dbName, 0))
		}
		sqlText, params, err := readSQLAndParams(*file, *paramsFile, *stdinJSON)
		if err != nil {
			return exitReceipt("exec", apperr.ReceiptFromError(err, *opID, *srvID, *dbName, 0))
		}
		return exitReceipt("exec", core.ExecDirect(ctx, engine.ExecOptions{
			OperationID: *opID, ServerIDOrAlias: *srvID, Database: *dbName, SQL: sqlText, Params: params,
		}))
	}
	st, execEngine, err := openLazy()
	if err != nil {
		return exitReceipt("exec", apperr.ReceiptFromError(err, *opID, *srvID, *dbName, 0))
	}
	defer func() { _ = st.Close() }()
	if *preview {
		sqlText, params, err := readSQLAndParams(*file, *paramsFile, *stdinJSON)
		if err != nil {
			return exitReceipt("exec", apperr.ReceiptFromError(err, *opID, *srvID, *dbName, 0))
		}
		return exitReceipt("exec", execEngine.PreviewExec(ctx, engine.ExecOptions{
			OperationID: *opID, ServerIDOrAlias: *srvID, Database: *dbName, SQL: sqlText, Params: params, CallerSource: engine.CallerSourceCLI,
		}))
	}
	return exitReceipt("exec", execEngine.CommitExec(ctx, engine.ExecOptions{OperationID: *opID, ServerIDOrAlias: *srvID, Database: *dbName, CallerSource: engine.CallerSourceCLI}))
}

func handleReject(openLazy func() (*store.Store, *engine.Executor, error), args []string) int {
	fs := newFlagSet("reject")
	opID, reason := fs.String("operation-id", "", ""), fs.String("reason", "", "")
	if err := parseFlagsStrict(fs, args); err != nil {
		return failArg(err.Error())
	}
	if *opID == "" {
		return failArg("reject 需要 --operation-id <id>")
	}
	if err := guard.ValidateOperationID(*opID); err != nil {
		return failArg(err.Error())
	}
	st, execEngine, err := openLazy()
	if err != nil {
		return exitReceipt("reject", apperr.ReceiptFromError(err, *opID, "", "", 0))
	}
	defer func() { _ = st.Close() }()
	op, err := execEngine.RejectOperation(*opID, *reason)
	if err != nil {
		return exitReceipt("reject", apperr.ReceiptFromError(err, *opID, "", "", 0))
	}
	r := apperr.NewReceipt(apperr.StateValidated)
	r.OperationID, r.ServerID, r.Database = op.OpID, op.ServerID, op.DBName
	r.Verification = map[string]any{"rejected": true, "operationState": op.State}
	return exitReceipt("reject", r)
}

func handleExport(ctx context.Context, openLazy func() (*store.Store, *engine.Executor, error), args []string) int {
	fs := newFlagSet("export")
	srvID, dbName, file, paramsFile := fs.String("server", "", ""), fs.String("database", "", ""), fs.String("file", "", ""), fs.String("params", "", "")
	stdinJSON, readPref, maxLagStr := fs.Bool("stdin-json", false, ""), fs.String("read-preference", "auto", ""), fs.String("max-lag-seconds", "", "")
	afterOp, outPath, format := fs.String("after-operation", "", ""), fs.String("out", "", ""), fs.String("format", engine.ExportFormatCSV, "")
	maxRows, overwrite, opID := fs.Int64("max-rows", 0, ""), fs.Bool("overwrite", false, ""), fs.String("operation-id", "", "")
	redact := fs.Bool("redact", true, "")
	confirmNonProd := fs.Bool("i-confirm-non-prod", false, "")
	if err := parseFlagsStrict(fs, args); err != nil {
		return failArg(err.Error())
	}
	explicitMaxRows, explicitRedact := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "max-rows":
			explicitMaxRows = true
		case "redact":
			explicitRedact = true
		}
	})
	if *srvID == "" || *dbName == "" || strings.TrimSpace(*outPath) == "" {
		return failArg("export 需要 --server、--database 与 --out <path>")
	}
	expFmt := strings.ToLower(strings.TrimSpace(*format))
	if expFmt != engine.ExportFormatCSV && expFmt != engine.ExportFormatTSV && expFmt != engine.ExportFormatJSONL && expFmt != engine.ExportFormatHTML {
		return failArg("export --format 仅支持 csv / tsv / jsonl / html")
	}
	if expFmt != engine.ExportFormatHTML && explicitRedact {
		return failArg("--redact 仅支持 --format html")
	}
	chosenMaxRows := *maxRows
	if expFmt == engine.ExportFormatHTML {
		if !explicitMaxRows {
			chosenMaxRows = engine.DefaultHTMLMaxRows
		} else if chosenMaxRows <= 0 || chosenMaxRows > engine.MaxHTMLMaxRows {
			return failArg(fmt.Sprintf("export --format html 的 --max-rows 必须在 1..%d 之间", engine.MaxHTMLMaxRows))
		}
	} else {
		if !explicitMaxRows {
			chosenMaxRows = engine.DefaultExportMaxRows
		} else if chosenMaxRows <= 0 || chosenMaxRows > engine.MaxExportMaxRows {
			return failArg(fmt.Sprintf("export --max-rows 必须在 1..%d 之间", engine.MaxExportMaxRows))
		}
	}
	var maxLag *int64
	if *maxLagStr != "" {
		v, err := strconv.ParseInt(*maxLagStr, 10, 64)
		if err != nil || v < 0 {
			return failArg("--max-lag-seconds 必须为非负整数")
		}
		maxLag = &v
	}
	sqlText, params, err := readSQLAndParams(*file, *paramsFile, *stdinJSON)
	if err != nil {
		return exitReceipt("export", apperr.ReceiptFromError(err, *opID, *srvID, *dbName, 0))
	}
	st, execEngine, err := openLazy()
	if err != nil {
		return exitReceipt("export", apperr.ReceiptFromError(err, *opID, *srvID, *dbName, 0))
	}
	defer func() { _ = st.Close() }()
	var redactPtr *bool
	if explicitRedact {
		v := *redact
		redactPtr = &v
	}
	return exitReceipt("export", execEngine.ExportReadOnly(ctx, engine.ExportOptions{
		OperationID: *opID, ServerIDOrAlias: *srvID, Database: *dbName, SQL: sqlText, Params: params,
		ReadPreference: *readPref, MaxLagSeconds: maxLag, AfterOperation: *afterOp,
		OutPath: *outPath, Format: expFmt, MaxRows: chosenMaxRows, Overwrite: *overwrite,
		Redact: redactPtr, ConfirmNonProd: *confirmNonProd, ExplicitRedact: explicitRedact,
	}))
}

func readSafeInputFile(rawPath string, maxBytes int64, label string) ([]byte, error) {
	trimmed := strings.TrimSpace(rawPath)
	if err := paths.RejectUNCOrDevicePath(trimmed); err != nil {
		return nil, err
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	if err := paths.RejectUNCOrDevicePath(absPath); err != nil {
		return nil, err
	}
	if err := paths.RejectSymlinks(absPath); err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("读取 %s 文件失败: %v", label, err), 2)
	}
	if info.IsDir() {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("%s 不能是目录", label), 2)
	}
	if info.Size() > maxBytes {
		return nil, apperr.New(apperr.CodeInputBudget, fmt.Sprintf("%s 超过 %d 字节上限", label, maxBytes), 2)
	}
	b, err := os.ReadFile(absPath)
	if err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("读取 %s 文件失败: %v", label, err), 2)
	}
	if int64(len(b)) > maxBytes {
		return nil, apperr.New(apperr.CodeInputBudget, fmt.Sprintf("%s 超过 %d 字节上限", label, maxBytes), 2)
	}
	return b, nil
}

func handleReport(ctx context.Context, home string, openLazy func() (*store.Store, *engine.Executor, error), args []string) int {
	fs := newFlagSet("report")
	opsFlag := fs.String("ops", "", "")
	fromFile := fs.String("from-file", "", "")
	specFile := fs.String("spec", "", "")
	relFile := fs.String("relations", "", "")
	outPath := fs.String("out", "", "")
	overwrite := fs.Bool("overwrite", false, "")
	maxRows := fs.Int("max-rows", 0, "")
	redact := fs.Bool("redact", true, "")
	confirmNonProd := fs.Bool("i-confirm-non-prod", false, "")
	openFlag := fs.Bool("open", false, "")
	stateless := fs.Bool("stateless", false, "")
	if err := parseFlagsStrict(fs, args); err != nil {
		return failArg(err.Error())
	}
	explicitRedact := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "redact" {
			explicitRedact = true
		}
	})
	if *maxRows < 0 || *maxRows > viz.HardMaxRows {
		return failArg(fmt.Sprintf("--max-rows 必须在 1..%d 之间", viz.HardMaxRows))
	}

	var opRefs []string
	if strings.TrimSpace(*opsFlag) != "" {
		for _, part := range strings.Split(*opsFlag, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				opRefs = append(opRefs, p)
			}
		}
	}
	var datasets []viz.DatasetSource
	if strings.TrimSpace(*fromFile) != "" {
		if len(opRefs) > 0 {
			return failArg("--ops 与 --from-file 不能同时指定")
		}
		raw, err := readSafeInputFile(*fromFile, 16*1024*1024, "--from-file")
		if err != nil {
			return exitReceipt("report", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		ds, err := viz.DecodeFromFileJSON(strings.NewReader(string(raw)))
		if err != nil {
			return exitReceipt("report", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		datasets = ds
	}

	var viewSpec viz.ViewSpec
	if strings.TrimSpace(*specFile) != "" {
		raw, err := readSafeInputFile(*specFile, 1024*1024, "--spec")
		if err != nil {
			return exitReceipt("report", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		vs, err := viz.DecodeViewSpecJSON(strings.NewReader(string(raw)))
		if err != nil {
			return exitReceipt("report", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		viewSpec = vs
	}

	var relCfg *viz.RelationsConfig
	if strings.TrimSpace(*relFile) != "" {
		raw, err := readSafeInputFile(*relFile, 1024*1024, "--relations")
		if err != nil {
			return exitReceipt("report", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		rc, err := viz.DecodeRelationsJSON(strings.NewReader(string(raw)))
		if err != nil {
			return exitReceipt("report", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		relCfg = &rc
	}

	if *stateless && len(opRefs) > 0 {
		return failArg("--stateless 模式不支持 --ops（请改用 --from-file 或内联 --spec）")
	}

	var redactPtr *bool
	if explicitRedact {
		v := *redact
		redactPtr = &v
	}

	var execEngine *engine.Executor
	if *stateless {
		execEngine = &engine.Executor{Home: home}
	} else {
		st, ex, err := openLazy()
		if err != nil {
			return exitReceipt("report", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		defer func() { _ = st.Close() }()
		execEngine = ex
	}

	res, err := execEngine.RenderHTMLReport(ctx, engine.ReportRequest{
		CallerSource:   engine.CallerSourceCLI,
		OperationRefs:  opRefs,
		Datasets:       datasets,
		ViewSpec:       viewSpec,
		Relations:      relCfg,
		MaxRows:        *maxRows,
		Redact:         redactPtr,
		ConfirmNonProd: *confirmNonProd,
		Stateless:      *stateless,
		WriteFile:      true,
		OutPath:        *outPath,
		Overwrite:      *overwrite,
	})
	if err != nil {
		return exitReceipt("report", apperr.ReceiptFromError(err, "", "", "", 0))
	}

	if *openFlag {
		if err := openSafeLocalReport(res.OutPath); err != nil {
			return exitReceipt("report", apperr.ReceiptFromError(err, "", "", "", 0))
		}
	}

	r := apperr.NewReceipt(apperr.StateValidated)
	r.Verification = map[string]any{
		"outPath":      res.OutPath,
		"fileName":     res.FileName,
		"redacted":     res.Contract.Redacted,
		"redactedCols": res.Contract.RedactedColumns,
		"summary":      res.Summary,
		"warnings":     res.Contract.Warnings,
		"auditSkipped": res.AuditSkipped,
	}
	return exitReceipt("report", r)
}

func handleRelations(home string, args []string) int {
	if len(args) == 0 {
		return failArg("relations 子命令需要 list | import | export | delete")
	}
	ex := &engine.Executor{Home: home}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		if len(rest) > 0 {
			return failArg("relations list 不接受额外参数")
		}
		names, err := ex.ListRelations()
		if err != nil {
			return exitReceipt("relations", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		r := apperr.NewReceipt(apperr.StateValidated)
		r.Data = map[string]any{"relations": names}
		return exitReceipt("relations", r)
	case "import":
		fs := newFlagSet("relations import")
		name, file, overwrite := fs.String("name", "", ""), fs.String("file", "", ""), fs.Bool("overwrite", false, "")
		if err := parseFlagsStrict(fs, rest); err != nil {
			return failArg(err.Error())
		}
		if *name == "" || *file == "" {
			return failArg("relations import 需要 --name <name> 与 --file <path>")
		}
		dst, err := ex.ImportRelation(*name, *file, *overwrite)
		if err != nil {
			return exitReceipt("relations", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		r := apperr.NewReceipt(apperr.StateValidated)
		r.Verification = map[string]any{"name": *name, "path": dst}
		return exitReceipt("relations", r)
	case "export":
		fs := newFlagSet("relations export")
		name, outPath, overwrite := fs.String("name", "", ""), fs.String("out", "", ""), fs.Bool("overwrite", false, "")
		if err := parseFlagsStrict(fs, rest); err != nil {
			return failArg(err.Error())
		}
		if *name == "" || *outPath == "" {
			return failArg("relations export 需要 --name <name> 与 --out <path>")
		}
		dst, err := ex.ExportRelation(*name, *outPath, *overwrite)
		if err != nil {
			return exitReceipt("relations", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		r := apperr.NewReceipt(apperr.StateValidated)
		r.Verification = map[string]any{"name": *name, "outPath": dst}
		return exitReceipt("relations", r)
	case "delete":
		fs := newFlagSet("relations delete")
		name := fs.String("name", "", "")
		if err := parseFlagsStrict(fs, rest); err != nil {
			return failArg(err.Error())
		}
		if *name == "" {
			return failArg("relations delete 需要 --name <name>")
		}
		if err := ex.DeleteRelation(*name); err != nil {
			return exitReceipt("relations", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		r := apperr.NewReceipt(apperr.StateValidated)
		r.Verification = map[string]any{"name": *name, "deleted": true}
		return exitReceipt("relations", r)
	default:
		return failArg("未知 relations 子命令: " + sub)
	}
}

func openSafeLocalReport(outPath string) error {
	trimmed := strings.TrimSpace(outPath)
	if err := paths.RejectUNCOrDevicePath(trimmed); err != nil {
		return err
	}
	absOut, err := filepath.Abs(trimmed)
	if err != nil {
		return apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	if err := paths.RejectUNCOrDevicePath(absOut); err != nil {
		return err
	}
	if err := paths.RejectSymlinks(absOut); err != nil {
		return apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	ext := strings.ToLower(filepath.Ext(absOut))
	if ext != ".html" && ext != ".htm" {
		return apperr.New(apperr.CodeInvalidArgument, "仅允许打开 .html/.htm 本地报告文件", 2)
	}
	info, err := os.Lstat(absOut)
	if err != nil || !info.Mode().IsRegular() {
		return apperr.New(apperr.CodeInvalidArgument, "目标报告不是有效的本地常规文件", 2)
	}
	fileURL := (&url.URL{
		Scheme: "file",
		Path:   "/" + strings.TrimPrefix(filepath.ToSlash(absOut), "/"),
	}).String()
	openBrowser(fileURL)
	return nil
}

func handleCompact(execEngine *engine.Executor, args []string) int {
	fs := newFlagSet("compact")
	preview := fs.Bool("preview", false, "")
	days := fs.Int("days", 7, "")
	if err := parseFlagsStrict(fs, args); err != nil {
		return failArg(err.Error())
	}
	if *days < 0 || *days > engine.MaxCompactDays {
		return failArg(fmt.Sprintf("--days 必须在 0 到 %d 之间", engine.MaxCompactDays))
	}
	res, err := execEngine.Compact(*days, *preview)
	if err != nil {
		return exitReceipt("compact", apperr.ReceiptFromError(err, "", "", "", 0))
	}
	r := apperr.NewReceipt(apperr.StateValidated)
	if res.Preview {
		r.Verification = map[string]any{"preview": true, "previewPages": res.PreviewPages, "before": res.Before}
	} else {
		r.Verification = map[string]any{"compactedPages": res.CompactedPages, "before": res.Before}
	}
	return exitReceipt("compact", r)
}

func handleAnalyze(ctx context.Context, core *dbcore.DirectEngine, openStoreLazy func() (*store.Store, *engine.Executor, error), args []string) int {
	fs := newFlagSet("analyze")
	srvID := fs.String("server", "", "")
	dbName := fs.String("database", "", "")
	stdinJSON := fs.Bool("stdin-json", false, "")
	file := fs.String("file", "", "")
	paramsFile := fs.String("params", "", "")
	rulesPath := fs.String("rules", "", "")
	rulesProfile := fs.String("rules-profile", "", "")
	readPref := fs.String("read-preference", "auto", "")
	targetScale := fs.String("target-scale", "auto", "")
	incSchema := fs.Bool("include-table-schema", true, "")
	stateless := fs.Bool("stateless", false, "")
	if err := parseFlagsStrict(fs, args); err != nil {
		return failArg(err.Error())
	}
	sqlText, params, err := readSQLAndParams(*file, *paramsFile, *stdinJSON)
	if err != nil {
		return exitReceipt("analyze", apperr.ReceiptFromError(err, "", *srvID, *dbName, 0))
	}
	opts := dbcore.AnalyzeOptions{
		ServerIDOrAlias:    *srvID,
		Database:           *dbName,
		SQL:                sqlText,
		Params:             params,
		ReadPreference:     *readPref,
		RulesProfile:       *rulesProfile,
		TargetScale:        *targetScale,
		IncludeTableSchema: incSchema,
	}
	if strings.TrimSpace(*rulesPath) != "" {
		rs, rErr := engine.LoadRuleSetFromFile(*rulesPath, *rulesProfile)
		if rErr != nil {
			return exitReceipt("analyze", apperr.ReceiptFromError(rErr, "", *srvID, *dbName, 0))
		}
		opts.RuleSet = rs
	}
	var rep any
	if *stateless {
		out, aErr := core.AnalyzeSQL(ctx, opts)
		if aErr != nil {
			return exitReceipt("analyze", apperr.ReceiptFromError(aErr, "", *srvID, *dbName, 0))
		}
		rep = out
	} else {
		st, execEngine, oErr := openStoreLazy()
		if oErr != nil {
			return exitReceipt("analyze", apperr.ReceiptFromError(oErr, "", *srvID, *dbName, 0))
		}
		defer func() { _ = st.Close() }()
		out, aErr := execEngine.AnalyzeSQL(ctx, opts)
		if aErr != nil {
			return exitReceipt("analyze", apperr.ReceiptFromError(aErr, "", *srvID, *dbName, 0))
		}
		rep = out
	}
	r := apperr.NewReceipt(apperr.StateValidated)
	r.ServerID, r.Database, r.Data = *srvID, *dbName, rep
	return exitReceipt("analyze", r)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if cmd != nil && cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}

func printHelp() {
	fmt.Println(`agent-db-tool (Go Single Binary)
用法: agent-db <command> [options]
命令:
  version | interfaces | servers [--all] | server {list|add|pin-egress|update [--require-human-commit true|false]} | discover [--stateless] | inspect-table [--detail tables|columns|full] [--read-preference auto|replica|primary]
  query --server <id> --database <db> (--stdin-json | --file <sql|->) [--params <json|->] [--operation-id <id>] [--read-preference auto|replica|primary] [--max-lag-seconds <n>] [--after-operation <id>] [--format default|compact|tsv] [--stateless] [--stream]
  analyze [--server <id> --database <db>] (--stdin-json | --file <sql|->) [--params <json|->] [--rules <path>] [--rules-profile <name>] [--read-preference auto|replica|primary] [--target-scale auto|production] [--stateless]
  export --server <id> --database <db> (--stdin-json | --file <sql|->) [--params <json|->] --out <path> [--format csv|tsv|jsonl|html] [--max-rows 100000] [--overwrite] [--redact] [--i-confirm-non-prod] [--read-preference auto|replica|primary] [--max-lag-seconds <n>] [--after-operation <id>] [--operation-id <id>]
  report (--ops <id[:stmtIdx],...> | --from-file <data.json> | --spec <spec.json>) [--relations <rel.json>] [--out <report.html>] [--overwrite] [--max-rows 500] [--redact] [--i-confirm-non-prod] [--open] [--stateless]
  relations {list | import --name <name> --file <rel.json> [--overwrite] | export --name <name> --out <path> [--overwrite] | delete --name <name>}
  exec --server <id> --database <db> (--stdin-json | --file <sql|->) [--params <json|->] (--preview [--operation-id <id>] | --operation-id <id> --commit | --stateless)  # --stateless 需 AGENT_DB_ALLOW_STATELESS_WRITE=1
  status --operation-id <id> | page --operation-id <id> [--statement-index 0] [--page 0] [--count 1] [--format default|compact]
  cancel --operation-id <id> | reject --operation-id <id> [--reason <text>] | resolve --operation-id <id> --accept-unknown | compact [--preview] [--days 7] | audit verify | mcp [--lite] | ui [--port <port>] [--no-open] | doctor`)
}
