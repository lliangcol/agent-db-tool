package engine

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/dbcore"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/paths"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	"github.com/lliangcol/agent-db-tool/internal/sqlanalyze"
	"github.com/lliangcol/agent-db-tool/internal/store"
	"github.com/lliangcol/agent-db-tool/internal/viz"
)

const (
	CompactFormat        = dbcore.CompactFormat
	DefaultFormat        = dbcore.DefaultFormat
	InspectDetailTables  = dbcore.InspectDetailTables
	InspectDetailColumns = dbcore.InspectDetailColumns
	InspectDetailFull    = dbcore.InspectDetailFull
	CallerSourceCLI      = dbcore.CallerSourceCLI
	CallerSourceUI       = dbcore.CallerSourceUI
	CallerSourceMCP      = dbcore.CallerSourceMCP
)

type StreamFrame = dbcore.StreamFrame
type QueryOptions = dbcore.QueryOptions
type ExecOptions = dbcore.ExecOptions
type InspectOptions = dbcore.InspectOptions
type AnalyzeOptions = dbcore.AnalyzeOptions

type Executor struct {
	Home          string
	Catalog       *catalog.Catalog
	Store         *store.Store
	Secrets       secret.Store
	Core          *dbcore.DirectEngine
	cancelMu      sync.Mutex
	activeCancels map[string]map[uint64]context.CancelFunc
	cancelSeq     atomic.Uint64
}

func (e *Executor) registerCancel(opID string, cancel context.CancelFunc) uint64 {
	tok := e.cancelSeq.Add(1)
	e.cancelMu.Lock()
	if e.activeCancels == nil {
		e.activeCancels = make(map[string]map[uint64]context.CancelFunc)
	}
	if e.activeCancels[opID] == nil {
		e.activeCancels[opID] = make(map[uint64]context.CancelFunc)
	}
	e.activeCancels[opID][tok] = cancel
	e.cancelMu.Unlock()
	return tok
}

func (e *Executor) unregisterCancel(opID string, tok uint64) {
	e.cancelMu.Lock()
	if m, ok := e.activeCancels[opID]; ok {
		delete(m, tok)
		if len(m) == 0 {
			delete(e.activeCancels, opID)
		}
	}
	e.cancelMu.Unlock()
}

func (e *Executor) lookupCancels(opID string) []context.CancelFunc {
	e.cancelMu.Lock()
	m := e.activeCancels[opID]
	out := make([]context.CancelFunc, 0, len(m))
	for _, fn := range m {
		out = append(out, fn)
	}
	e.cancelMu.Unlock()
	return out
}

func NewExecutor(home string, st *store.Store, sec secret.Store) *Executor {
	cat := catalog.New(home)
	core := dbcore.NewDirectEngine(cat, sec)
	core.RuleLoader = NewRuleLoader(home)
	return &Executor{Home: home, Catalog: cat, Store: st, Secrets: sec, Core: core}
}

func (e *Executor) Close() {
	if e.Core != nil {
		e.Core.Close()
	}
}

func warnAuditErr(action string, err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent-db] audit append failed (%s): %v\n", action, err)
	}
}

func (e *Executor) ImportServerFromEnv(envBytes []byte, baseDir, aliasOverride string, update bool) (*store.Server, error) {
	type prevSnapshot struct {
		srv   store.Server
		caPEM string
	}
	parsed, err := secret.ParseEnvBytes(envBytes, baseDir)
	if err != nil {
		return nil, err
	}
	targetID, plannedCredRef, plannedReadCredRef := catalog.DeriveEnvCredRefs(parsed)
	var prevWrittenPwd, prevWrittenReadPwd string
	var hadWrittenPwd, hadWrittenReadPwd bool
	if parsed.HasPassword && plannedCredRef != "" {
		if p, gErr := e.Secrets.Get(plannedCredRef); gErr == nil {
			prevWrittenPwd, hadWrittenPwd = p, true
		}
	}
	if parsed.HasReadPassword && plannedReadCredRef != "" && plannedReadCredRef != plannedCredRef {
		if rp, gErr := e.Secrets.Get(plannedReadCredRef); gErr == nil {
			prevWrittenReadPwd, hadWrittenReadPwd = rp, true
		}
	}

	prevList, _ := e.Catalog.List(true)
	prevByID := make(map[string]prevSnapshot)
	if update {
		for _, s := range prevList {
			if s.ID != targetID {
				continue
			}
			snap := prevSnapshot{srv: s}
			if s.TLSCaFile != "" {
				snap.caPEM, _ = e.Catalog.ReadCAPEM(&s)
			}
			prevByID[s.ID] = snap
		}
	}
	srv, err := e.Catalog.ImportParsedEnv(e.Secrets, parsed, aliasOverride, update)
	if err != nil {
		return nil, err
	}
	e.Core.Pool.InvalidateServer(srv.ID)
	_, err = e.Store.AppendAudit(store.AuditEntry{Action: "server-import", ServerID: srv.ID, State: apperr.StateValidated})
	snap, existed := prevByID[srv.ID]
	envDowngraded := existed && snap.srv.IsProdLike() && !srv.IsProdLike()
	humanGateDisabled := existed && snap.srv.RequireHumanCommit && !srv.RequireHumanCommit
	if err != nil && (srv.AllowWriteDDL || srv.AllowProdNonSSL || envDowngraded || humanGateDisabled) {
		if existed {
			_ = e.Catalog.Upsert(snap.srv, snap.caPEM)
		} else {
			_, _ = e.Catalog.Delete(srv.ID)
		}
		if parsed.HasPassword && srv.CredRef != "" {
			if hadWrittenPwd {
				_ = e.Secrets.Set(srv.CredRef, prevWrittenPwd)
			} else if catalog.CountCredRefUses(prevList, srv.ID, srv.CredRef) == 0 && (!existed || (srv.CredRef != snap.srv.CredRef && srv.CredRef != snap.srv.ReadCredRef)) {
				_ = e.Secrets.Delete(srv.CredRef)
			}
		}
		if parsed.HasReadPassword && srv.ReadCredRef != "" && srv.ReadCredRef != srv.CredRef {
			if hadWrittenReadPwd {
				_ = e.Secrets.Set(srv.ReadCredRef, prevWrittenReadPwd)
			} else if catalog.CountCredRefUses(prevList, srv.ID, srv.ReadCredRef) == 0 && (!existed || (srv.ReadCredRef != snap.srv.CredRef && srv.ReadCredRef != snap.srv.ReadCredRef)) {
				_ = e.Secrets.Delete(srv.ReadCredRef)
			}
		}
		e.Core.Pool.InvalidateServer(srv.ID)
		return nil, err
	}
	warnAuditErr("server-import", err)
	return srv, nil
}

func (e *Executor) SaveServer(srv store.Server, caPEM string) (*store.Server, error) {
	if normEnv, err := catalog.NormalizeEnv(srv.Env); err == nil {
		srv.Env = normEnv
	}
	prevSrv, prevErr := e.Catalog.Get(srv.ID)
	var prevCA string
	if prevErr == nil && prevSrv != nil && prevSrv.TLSCaFile != "" {
		prevCA, _ = e.Catalog.ReadCAPEM(prevSrv)
	}
	if err := e.Catalog.Upsert(srv, caPEM); err != nil {
		return nil, err
	}
	e.Core.Pool.InvalidateServer(srv.ID)
	_, err := e.Store.AppendAudit(store.AuditEntry{Action: "server-save", ServerID: srv.ID, State: apperr.StateValidated})
	envDowngraded := prevErr == nil && prevSrv != nil && prevSrv.IsProdLike() && !srv.IsProdLike()
	humanGateDisabled := prevErr == nil && prevSrv != nil && prevSrv.RequireHumanCommit && !srv.RequireHumanCommit
	if err != nil && (srv.AllowWriteDDL || srv.AllowProdNonSSL || envDowngraded || humanGateDisabled) {
		if prevErr == nil && prevSrv != nil {
			_ = e.Catalog.Upsert(*prevSrv, prevCA)
		} else {
			_, _ = e.Catalog.Delete(srv.ID)
		}
		e.Core.Pool.InvalidateServer(srv.ID)
		return nil, err
	}
	warnAuditErr("server-save", err)
	return e.Catalog.Get(srv.ID)
}

type ServerSaveInput struct {
	ServerID           string
	Alias              string
	Env                string
	Host               string
	Port               int
	User               string
	Password           string
	DefaultDatabase    string
	TLSMode            string
	TLSServerName      string
	TLSCaPEM           string
	SelectLimit        int64
	MaxExecMs          int64
	MaxJoinSize        int64
	AllowWriteDDL      bool
	RequireHumanCommit bool
	AllowProdNonSSL    bool
}

func (e *Executor) SaveServerWithPassword(in ServerSaveInput) (*store.Server, error) {
	envNorm, err := catalog.NormalizeEnv(in.Env)
	if err != nil {
		return nil, err
	}
	host, user := strings.TrimSpace(in.Host), strings.TrimSpace(in.User)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSpace(host[1 : len(host)-1])
	}
	alias := strings.TrimSpace(in.Alias)
	defaultDB := strings.TrimSpace(in.DefaultDatabase)
	for _, s := range []string{host, user, alias, defaultDB} {
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				return nil, apperr.New(apperr.CodeInvalidArgument, "实例配置包含非法控制字符", 2)
			}
		}
	}
	if host == "" || user == "" || in.Port < 1 || in.Port > 65535 {
		return nil, apperr.New(apperr.CodeInvalidArgument, "host、port (1..65535) 与 user 均为必填项", 2)
	}
	if in.MaxJoinSize < 0 || in.SelectLimit < 0 || in.MaxExecMs < 0 {
		return nil, apperr.New(apperr.CodeInvalidArgument, "selectLimit、maxExecMs 与 maxJoinSize 不能为负数", 2)
	}
	var srv store.Server
	if sid := strings.TrimSpace(in.ServerID); sid != "" {
		existing, err := e.Catalog.Get(sid)
		if err != nil {
			return nil, err
		}
		srv = *existing
		if existing.Host != host || existing.Port != in.Port {
			srv.VerifiedAt, srv.Engine, srv.Version, srv.CatalogDBs = "", "", "", nil
		}
	} else {
		if in.Password == "" {
			return nil, apperr.New(apperr.CodeInvalidArgument, "新增实例必须提供密码", 2)
		}
		srv.ID, srv.CredRef = catalog.DeriveServerIDAndCredRef(envNorm, host, in.Port, user)
		if _, err := e.Catalog.Get(srv.ID); err == nil {
			return nil, apperr.New(apperr.CodeInvalidArgument, "相同环境、主机、端口与用户的实例已存在，请在编辑模式修改", 3)
		}
	}
	srv.Alias, srv.Env, srv.Host, srv.Port, srv.User = alias, envNorm, host, in.Port, user
	srv.DefaultDB, srv.TLSMode, srv.TLSServerName = defaultDB, strings.TrimSpace(in.TLSMode), strings.TrimSpace(in.TLSServerName)
	srv.AllowProdNonSSL = in.AllowProdNonSSL
	srv.AllowWriteDDL = in.AllowWriteDDL
	srv.RequireHumanCommit = in.RequireHumanCommit
	if in.MaxJoinSize > 0 {
		srv.MaxJoinSize = in.MaxJoinSize
	}
	if in.SelectLimit > 0 {
		srv.SelectLimit = in.SelectLimit
	}
	if in.MaxExecMs > 0 {
		srv.MaxExecMs = in.MaxExecMs
	}
	var oldPwd string
	var hasOldPwd, isNewRef bool
	if in.Password != "" {
		if prev, err := e.Secrets.Get(srv.CredRef); err == nil {
			oldPwd, hasOldPwd = prev, true
		} else if secret.IsNotFound(err) {
			isNewRef = true
		} else {
			return nil, err
		}
		if err := e.Secrets.Set(srv.CredRef, in.Password); err != nil {
			return nil, err
		}
	}
	saved, err := e.SaveServer(srv, strings.TrimSpace(in.TLSCaPEM))
	if err != nil {
		if isNewRef {
			_ = e.Secrets.Delete(srv.CredRef)
		} else if hasOldPwd {
			_ = e.Secrets.Set(srv.CredRef, oldPwd)
		}
		return nil, err
	}
	return saved, nil
}

type ServerUpdateInput struct {
	ServerID           string
	AllowWriteDDL      *bool
	RequireHumanCommit *bool
	MaxJoinSize        *int64
	SelectLimit        *int64
	MaxExecMs          *int64
	Retire             bool
	Restore            bool
}

func (e *Executor) UpdateServer(in ServerUpdateInput) (*store.Server, error) {
	if strings.TrimSpace(in.ServerID) == "" {
		return nil, apperr.New(apperr.CodeInvalidArgument, "serverId 不能为空", 2)
	}
	if in.Retire && in.Restore {
		return nil, apperr.New(apperr.CodeInvalidArgument, "--retire 与 --restore 不能同时指定", 2)
	}
	srv, err := e.Catalog.Get(in.ServerID)
	if err != nil {
		return nil, err
	}
	if in.AllowWriteDDL != nil {
		srv.AllowWriteDDL = *in.AllowWriteDDL
	}
	if in.RequireHumanCommit != nil {
		srv.RequireHumanCommit = *in.RequireHumanCommit
	}
	if in.MaxJoinSize != nil {
		if *in.MaxJoinSize <= 0 {
			return nil, apperr.New(apperr.CodeInvalidArgument, "maxJoinSize 必须为正整数", 2)
		}
		srv.MaxJoinSize = *in.MaxJoinSize
	}
	if in.SelectLimit != nil {
		if *in.SelectLimit <= 0 {
			return nil, apperr.New(apperr.CodeInvalidArgument, "selectLimit 必须为正整数", 2)
		}
		srv.SelectLimit = *in.SelectLimit
	}
	if in.MaxExecMs != nil {
		if *in.MaxExecMs <= 0 {
			return nil, apperr.New(apperr.CodeInvalidArgument, "maxExecMs 必须为正整数", 2)
		}
		srv.MaxExecMs = *in.MaxExecMs
	}
	if in.Retire {
		srv.RetiredAt = time.Now().UTC().Format(apperr.TSFormat)
	} else if in.Restore {
		srv.RetiredAt = ""
	}
	return e.SaveServer(*srv, "")
}

type DoctorReport struct {
	Home         string                   `json:"home"`
	SQLitePath   string                   `json:"sqlitePath"`
	SQLiteBytes  int64                    `json:"sqliteBytes"`
	ServerCount  int                      `json:"serverCount"`
	CatalogError string                   `json:"catalogError,omitempty"`
	AuditValid   bool                     `json:"auditValid"`
	AuditError   string                   `json:"auditError,omitempty"`
	AuditChain   *store.AuditVerifyResult `json:"auditChain"`
	GoVersion    string                   `json:"goVersion"`
	OS           string                   `json:"os"`
	CheckedAt    string                   `json:"checkedAt"`
}

func (e *Executor) Doctor() *DoctorReport {
	auditRes, aErr := e.Store.VerifyAuditChainIncremental()
	var auditErrMsg string
	if aErr != nil {
		auditErrMsg = apperr.SanitizeMessage(aErr.Error())
	}
	srvs, catErr := e.Catalog.List(true)
	var catErrMsg string
	if catErr != nil {
		catErrMsg = apperr.SanitizeMessage(catErr.Error())
	}
	dbPath := e.Store.DBPath()
	var dbSize int64
	if st, err := os.Stat(dbPath); err == nil {
		dbSize = st.Size()
	}
	return &DoctorReport{
		Home:         e.Home,
		SQLitePath:   dbPath,
		SQLiteBytes:  dbSize,
		ServerCount:  len(srvs),
		CatalogError: catErrMsg,
		AuditValid:   aErr == nil && auditRes != nil && auditRes.Valid,
		AuditError:   auditErrMsg,
		AuditChain:   auditRes,
		GoVersion:    runtime.Version(),
		OS:           runtime.GOOS,
		CheckedAt:    time.Now().UTC().Format(time.RFC3339),
	}
}

const MaxCompactDays = 36500

type CompactResult struct {
	Preview        bool   `json:"preview"`
	PreviewPages   int64  `json:"previewPages,omitempty"`
	CompactedPages int64  `json:"compactedPages,omitempty"`
	Before         string `json:"before"`
	Days           int    `json:"days"`
}

func (e *Executor) Compact(days int, preview bool) (*CompactResult, error) {
	if days < 0 || days > MaxCompactDays {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("days 必须在 0 到 %d 之间", MaxCompactDays), 2)
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format(apperr.TSFormat)
	res := &CompactResult{Preview: preview, Before: cutoff, Days: days}
	if preview {
		cnt, err := e.Store.PreviewCompactResultPages(cutoff)
		if err != nil {
			return nil, err
		}
		res.PreviewPages = cnt
		return res, nil
	}
	deleted, err := e.Store.CompactResultPages(cutoff)
	if err != nil {
		return nil, err
	}
	res.CompactedPages = deleted
	return res, nil
}

func (e *Executor) DeleteServer(idOrAlias string) (*store.Server, error) {
	prevSrv, prevErr := e.Catalog.Get(idOrAlias)
	var prevCA, prevPwd, prevReadPwd string
	var hasPwd, hasReadPwd bool
	if prevErr == nil && prevSrv != nil {
		if prevSrv.TLSCaFile != "" {
			prevCA, _ = e.Catalog.ReadCAPEM(prevSrv)
		}
		if prevSrv.CredRef != "" {
			if p, gErr := e.Secrets.Get(prevSrv.CredRef); gErr == nil {
				prevPwd, hasPwd = p, true
			}
		}
		if prevSrv.ReadCredRef != "" {
			if rp, gErr := e.Secrets.Get(prevSrv.ReadCredRef); gErr == nil {
				prevReadPwd, hasReadPwd = rp, true
			}
		}
	}
	srv, err := e.Catalog.DeleteWithSecrets(e.Secrets, idOrAlias)
	if err != nil {
		return nil, err
	}
	e.Core.Pool.InvalidateServer(srv.ID)
	_, auditErr := e.Store.AppendAudit(store.AuditEntry{Action: "server-delete", ServerID: srv.ID, State: apperr.StateValidated})
	if auditErr != nil {
		if prevErr == nil && prevSrv != nil {
			_ = e.Catalog.Upsert(*prevSrv, prevCA)
			if hasPwd {
				_ = e.Secrets.Set(prevSrv.CredRef, prevPwd)
			}
			if hasReadPwd {
				_ = e.Secrets.Set(prevSrv.ReadCredRef, prevReadPwd)
			}
			e.Core.Pool.InvalidateServer(prevSrv.ID)
		}
		return nil, auditErr
	}
	return srv, nil
}

func (e *Executor) PinEgress(serverIDOrAlias, nicID, sourceIP string, disable bool) (*store.Server, error) {
	srv, err := e.Core.PinEgress(serverIDOrAlias, nicID, sourceIP, disable)
	if err != nil {
		return nil, err
	}
	_, auditErr := e.Store.AppendAudit(store.AuditEntry{Action: "server-pin-egress", ServerID: srv.ID, State: apperr.StateValidated})
	warnAuditErr("server-pin-egress", auditErr)
	return srv, nil
}

func (e *Executor) ResolveOperation(opID string) (*store.Operation, error) {
	return e.Store.ResolveUnknownOperation(opID)
}

func (e *Executor) RejectOperation(opID, reason string) (*store.Operation, error) {
	if err := guard.ValidateOperationID(opID); err != nil {
		return nil, err
	}
	return e.Store.RejectPlannedOperation(opID, reason)
}

func (e *Executor) DeleteOperations(opIDs []string) (int64, error) {
	return e.Store.DeleteOperationsWithAudit(opIDs)
}

func (e *Executor) ListServers(includeRetired bool) ([]store.Server, error) {
	return e.Catalog.List(includeRetired)
}

func (e *Executor) QueryForMCP(ctx context.Context, opts QueryOptions) apperr.Receipt {
	if opts.Format == "" || opts.Format == dbcore.TSVFormat {
		opts.Format = CompactFormat
	}
	return e.Query(ctx, opts)
}

func (e *Executor) Discover(ctx context.Context, serverIDOrAlias string) (*store.Server, error) {
	srv, err := e.Core.Discover(ctx, serverIDOrAlias)
	if err != nil {
		return nil, err
	}
	_, auditErr := e.Store.AppendAudit(store.AuditEntry{Action: "server-discover", ServerID: srv.ID, State: apperr.StateValidated})
	warnAuditErr("server-discover", auditErr)
	return srv, nil
}

func (e *Executor) InspectTable(ctx context.Context, serverIDOrAlias, database, table, likePattern, readPref string) (map[string]any, error) {
	return e.Core.InspectTable(ctx, serverIDOrAlias, database, table, likePattern, readPref)
}

func (e *Executor) InspectSchema(ctx context.Context, opts InspectOptions) (map[string]any, error) {
	return e.Core.InspectSchema(ctx, opts)
}

func (e *Executor) ListTables(ctx context.Context, serverIDOrAlias, database, readPref string) (map[string]any, error) {
	return e.Core.ListTables(ctx, serverIDOrAlias, database, readPref)
}

func (e *Executor) Query(ctx context.Context, opts QueryOptions) apperr.Receipt {
	rec, _ := e.QueryWithTSV(ctx, opts)
	return rec
}

func (e *Executor) QueryWithTSV(ctx context.Context, opts QueryOptions) (apperr.Receipt, string) {
	if opts.Format == "" {
		opts.Format = DefaultFormat
	}
	if opts.OperationID == "" {
		opts.OperationID = uuid.NewString()
	} else if err := guard.ValidateOperationID(opts.OperationID); err != nil {
		return apperr.ReceiptFromError(err, opts.OperationID, opts.ServerIDOrAlias, opts.Database, 0), ""
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cTok := e.registerCancel(opts.OperationID, cancel)
	defer e.unregisterCancel(opts.OperationID, cTok)

	sqlSha := guard.SQLSha256(opts.SQL)
	var buffered []store.ResultPage
	var startedAt, usedEndpoint string

	return e.Core.ExecuteQuery(runCtx, opts, dbcore.QueryHooks{
		BeforeAcquire: func(_ string, srv *catalog.ServerSpec) (string, error) {
			if opts.AfterOperation == "" {
				return "", nil
			}
			if err := guard.ValidateOperationID(opts.AfterOperation); err != nil {
				return "", err
			}
			srcOp, err := e.Store.GetOperation(opts.AfterOperation)
			if err != nil || srcOp.ServerID != srv.ID || srcOp.GTIDToken == "" {
				return "", apperr.New(apperr.CodeCausalWaitTimeout, "源操作不存在或无可用 GTID 令牌", 3)
			}
			return srcOp.GTIDToken, nil
		},
		OnStart: func(opID string, srv *catalog.ServerSpec, ident *dbcore.ServerIdentity, endpointAddr string) error {
			startedAt = time.Now().UTC().Format(apperr.TSFormat)
			usedEndpoint = endpointAddr
			return e.Store.InsertOperation(store.Operation{
				OpID: opID, ServerID: srv.ID, ServerAlias: srv.Alias, Env: srv.Env, DBName: opts.Database,
				Action: "query", SQLText: opts.SQL, SQLSha256: sqlSha, Params: opts.Params,
				State: apperr.StateInFlight, ExecutionOutcome: "unknown", TransactionOutcome: "not_started",
				StartedAt: startedAt, OwnerPID: os.Getpid(), ConnID: ident.ConnID, EndpointAddr: endpointAddr,
			})
		},
		OnPage: func(stmtIdx, pageIdx int, _ []dbcore.ColumnMeta, pageRows [][]any) error {
			if pageRows == nil {
				pageRows = [][]any{}
			}
			rowsJSON, err := json.Marshal(pageRows)
			if err != nil {
				return apperr.New(apperr.CodeInternalError, fmt.Sprintf("序列化结果页失败: %v", err), 4)
			}
			buffered = append(buffered, store.ResultPage{OpID: opts.OperationID, StmtIndex: stmtIdx, PageIndex: pageIdx, RowsJSON: string(rowsJSON)})
			if len(buffered) >= store.QueryPageFlushBatchSize {
				if err := e.Store.FlushQueryPagesBatch(opts.OperationID, buffered); err != nil {
					return err
				}
				buffered = buffered[:0]
			}
			return nil
		},
		OnDone: func(r *apperr.Receipt, opID string, srv *catalog.ServerSpec, ident *dbcore.ServerIdentity, stmtCols [][]dbcore.ColumnMeta, runErr error) {
			sCols := make([][]store.ColumnMeta, len(stmtCols))
			for i, sc := range stmtCols {
				sCols[i] = make([]store.ColumnMeta, len(sc))
				for j, c := range sc {
					sCols[i][j] = store.ColumnMeta{Name: c.Name, Type: c.Type}
				}
			}
			var pages []store.ResultPage
			if runErr == nil {
				pages = buffered
			}
			var rowCnt int64
			if r.RowCountNumber != nil {
				rowCnt = *r.RowCountNumber
			}
			if fErr := e.Store.FinalizeQuery(store.Operation{
				OpID: opID, ServerID: srv.ID, ServerAlias: srv.Alias, Env: srv.Env, DBName: opts.Database,
				Action: "query", SQLText: opts.SQL, SQLSha256: sqlSha, Params: opts.Params,
				State: r.State, ExecutionOutcome: r.ExecutionOutcome, TransactionOutcome: r.TransactionOutcome,
				ErrorCode: r.ErrorCode, Message: r.Message, NextAction: r.NextAction, StartedAt: startedAt, DurationMs: r.DurationMs,
				RowCount: rowCnt, Truncated: r.Truncated,
				StmtColumns: sCols, Verification: r.Verification, OwnerPID: os.Getpid(), ConnID: ident.ConnID, EndpointAddr: usedEndpoint,
			}, pages, store.AuditEntry{
				Action: "query", OpID: opID, ServerID: srv.ID, DBName: opts.Database,
				State: r.State, ErrorCode: r.ErrorCode, SQLSha256: sqlSha,
			}); fErr != nil {
				if r.Verification == nil {
					r.Verification = map[string]any{}
				}
				r.Verification["storeWarning"] = apperr.SanitizeMessage(fErr.Error())
			}
		},
	})
}

func (e *Executor) PreviewExec(ctx context.Context, opts ExecOptions) apperr.Receipt {
	started := time.Now()
	opID := opts.OperationID
	if opID == "" {
		opID = uuid.NewString()
	} else if err := guard.ValidateOperationID(opID); err != nil {
		return apperr.ReceiptFromError(err, opID, opts.ServerIDOrAlias, opts.Database, 0)
	}
	srv, _, _, _, stmts, explains, release, err := e.Core.PrepareWriteConn(ctx, opts)
	if err != nil {
		srvID := opts.ServerIDOrAlias
		if srv != nil {
			srvID = srv.ID
		}
		return apperr.ReceiptFromError(err, opID, srvID, opts.Database, time.Since(started).Milliseconds())
	}
	release()
	sqlSha := guard.SQLSha256(opts.SQL)
	r := apperr.NewReceipt(apperr.StatePlanned)
	r.OperationID, r.ServerID, r.ServerAlias, r.Database, r.DurationMs = opID, srv.ID, srv.Alias, opts.Database, time.Since(started).Milliseconds()
	r.Verification = map[string]any{"statementsCount": len(stmts), "sqlSha256": sqlSha, "explains": explains, "inputFrozen": true}
	if srv.RequireHumanCommit {
		r.Verification["requireHumanCommit"] = true
		r.NextAction = apperr.DefaultNextAction(apperr.CodeHumanApprovalRequired)
	}
	if err := e.Store.InsertOperationWithAudit(store.Operation{
		OpID: opID, ServerID: srv.ID, ServerAlias: srv.Alias, Env: srv.Env, DBName: opts.Database,
		Action: "exec", SQLText: opts.SQL, SQLSha256: sqlSha, Params: opts.Params,
		State: apperr.StatePlanned, ExecutionOutcome: "not_started", TransactionOutcome: "not_started",
		DurationMs: r.DurationMs, Explains: explains, Verification: r.Verification, OwnerPID: os.Getpid(),
	}, store.AuditEntry{
		Action: "exec-preview", OpID: opID, ServerID: srv.ID, DBName: opts.Database,
		State: apperr.StatePlanned, SQLSha256: sqlSha,
		DetailJSON: fmt.Sprintf(`{"paramsSha256":%q}`, guard.ParamsSha256(opts.Params)),
	}); err != nil {
		return apperr.ReceiptFromError(err, opID, srv.ID, opts.Database, time.Since(started).Milliseconds())
	}
	return r
}

func (e *Executor) CommitExec(ctx context.Context, opts ExecOptions) apperr.Receipt {
	started := time.Now()
	if opts.OperationID == "" {
		return apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "提交写入必须提供 --operation-id", 2), "", opts.ServerIDOrAlias, opts.Database, 0)
	}
	if err := guard.ValidateOperationID(opts.OperationID); err != nil {
		return apperr.ReceiptFromError(err, opts.OperationID, opts.ServerIDOrAlias, opts.Database, 0)
	}
	if opts.CallerSource == CallerSourceMCP {
		srv, err := e.Catalog.Get(opts.ServerIDOrAlias)
		if err != nil {
			return apperr.ReceiptFromError(err, opts.OperationID, opts.ServerIDOrAlias, opts.Database, time.Since(started).Milliseconds())
		}
		if err := dbcore.ValidateWriteServerPolicy(srv, opts.Database); err != nil {
			r := apperr.ReceiptFromError(err, opts.OperationID, srv.ID, opts.Database, time.Since(started).Milliseconds())
			r.ServerAlias = srv.Alias
			return r
		}
		if srv.RequireHumanCommit {
			if auditRes, err := e.Store.VerifyAuditChainIncremental(); err != nil || !auditRes.Valid {
				return apperr.ReceiptFromError(apperr.New(apperr.CodeAuditChainBroken, "审计链完整性校验未通过，禁止执行写入", 7), opts.OperationID, srv.ID, opts.Database, time.Since(started).Milliseconds())
			}
			if _, aErr := e.Store.AppendAudit(store.AuditEntry{
				Action: "exec-mcp-blocked", OpID: opts.OperationID, ServerID: srv.ID, DBName: opts.Database,
				State: apperr.StateBlocked, ErrorCode: apperr.CodeHumanApprovalRequired,
			}); aErr != nil {
				return apperr.ReceiptFromError(aErr, opts.OperationID, srv.ID, opts.Database, time.Since(started).Milliseconds())
			}
			r := apperr.ReceiptFromError(apperr.New(apperr.CodeHumanApprovalRequired, "该实例已开启人工签批门禁（requireHumanCommit=true），禁止 MCP 自动提交写入", 3), opts.OperationID, srv.ID, opts.Database, time.Since(started).Milliseconds())
			r.ServerAlias = srv.Alias
			return r
		}
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cTok := e.registerCancel(opts.OperationID, cancel)
	defer e.unregisterCancel(opts.OperationID, cTok)

	var op *store.Operation
	return e.Core.ExecuteWrite(runCtx, opts, dbcore.WriteHooks{
		BeforeAcquire: func() error {
			if auditRes, err := e.Store.VerifyAuditChainIncremental(); err != nil || !auditRes.Valid {
				return apperr.New(apperr.CodeAuditChainBroken, "审计链完整性校验未通过，禁止执行写入", 7)
			}
			return nil
		},
		AfterAcquire: func(srv *catalog.ServerSpec, mp *dbcore.ManagedPool, ident *dbcore.ServerIdentity) (string, []any, *apperr.Receipt, error) {
			var err error
			op, err = e.Store.TransitionPlannedToInFlight(opts.OperationID, srv.ID, opts.Database, os.Getpid(), ident.ConnID, mp.Addr)
			if err != nil {
				return "", nil, nil, err
			}
			if op.State != apperr.StateInFlight {
				early := op.ToReceipt()
				return "", nil, &early, nil
			}
			if err := e.verifyFrozenPlanHash(op); err != nil {
				early := e.saveExecTerminal(op, apperr.StateBlocked, "not_started", "not_started", err, started)
				return "", nil, &early, nil
			}
			op.EndpointAddr = mp.Addr
			return op.SQLText, op.Params, nil, nil
		},
		OnTerminal: func(r *apperr.Receipt, srv *catalog.ServerSpec, _ *dbcore.ServerIdentity) {
			if op == nil {
				return
			}
			op.State, op.ExecutionOutcome, op.TransactionOutcome = r.State, r.ExecutionOutcome, r.TransactionOutcome
			op.ErrorCode, op.Message, op.NextAction, op.DurationMs, op.Verification = r.ErrorCode, r.Message, r.NextAction, r.DurationMs, r.Verification
			if r.State == apperr.StateCommitted || r.State == apperr.StateDDLApplied {
				if v, ok := r.Verification["affectedRows"].(int64); ok {
					op.AffectedRows = v
				}
				if g, ok := r.Verification["gtidToken"].(string); ok {
					op.GTIDToken = g
				}
			}
			updated, err := e.saveExecTerminalWithRetry(*op, store.AuditEntry{
				Action: "exec", OpID: op.OpID, ServerID: srv.ID, DBName: op.DBName,
				State: r.State, ErrorCode: r.ErrorCode, SQLSha256: op.SQLSha256,
			})
			if err != nil {
				if r.Verification == nil {
					r.Verification = map[string]any{}
				}
				r.Verification["storeWarning"] = apperr.SanitizeMessage(err.Error())
				r.Verification["lockHeld"] = true
				r.NextAction = "数据库已执行但本地状态落库失败，写锁仍处于 IN_FLIGHT；请先通过 status 核对后按需执行 resolve --accept-unknown。"
			} else if !updated {
				if r.Verification == nil {
					r.Verification = map[string]any{}
				}
				r.Verification["storeWarning"] = "操作已被人工提前 resolve 关闭，本地终态未覆盖人工决策"
			}
		},
	})
}

func (e *Executor) saveExecTerminalWithRetry(op store.Operation, audit store.AuditEntry) (bool, error) {
	backoffs := []time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond}
	var lastErr error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		updated, err := e.Store.SaveExecTerminalFromInFlight(op, audit)
		if err == nil {
			return updated, nil
		}
		lastErr = err
		if attempt < len(backoffs) {
			time.Sleep(backoffs[attempt])
		}
	}
	return false, lastErr
}

func (e *Executor) verifyFrozenPlanHash(op *store.Operation) error {
	actualSha := guard.SQLSha256(op.SQLText)
	if actualSha != op.SQLSha256 {
		return apperr.New(apperr.CodeAuditChainBroken, "冻结计划 SQL 哈希校验不匹配", 7)
	}
	auditSha, detailJSON, auditServerID, auditDBName, found, err := e.Store.GetPreviewAuditPlan(op.OpID)
	if err != nil {
		return err
	}
	if !found || auditSha == "" || auditSha != actualSha {
		return apperr.New(apperr.CodeAuditChainBroken, "冻结计划缺少有效 exec-preview 审计记录或 SQL 哈希不一致", 7)
	}
	if auditServerID != op.ServerID || auditDBName != op.DBName {
		return apperr.New(apperr.CodeAuditChainBroken, "冻结计划目标服务器或库名与审计记录不一致", 7)
	}
	actualParamsSha := guard.ParamsSha256(op.Params)
	var meta map[string]string
	if strings.TrimSpace(detailJSON) != "" {
		if err := json.Unmarshal([]byte(detailJSON), &meta); err != nil {
			return apperr.New(apperr.CodeAuditChainBroken, "冻结计划审计元数据解析失败", 7)
		}
	}
	if auditParamsSha, hasKey := meta["paramsSha256"]; hasKey {
		if auditParamsSha != actualParamsSha {
			return apperr.New(apperr.CodeAuditChainBroken, "冻结计划参数哈希与审计记录不一致", 7)
		}
	} else if len(op.Params) > 0 {
		return apperr.New(apperr.CodeAuditChainBroken, "冻结计划缺少参数哈希审计绑定", 7)
	}
	return nil
}

func (e *Executor) saveExecTerminal(op *store.Operation, state, execOut, txOut string, err error, started time.Time) apperr.Receipt {
	r := apperr.ReceiptFromError(err, op.OpID, op.ServerID, op.DBName, time.Since(started).Milliseconds())
	r.ServerAlias, r.State = op.ServerAlias, state
	r.ExecutionOutcome, r.TransactionOutcome = execOut, txOut
	op.State, op.ExecutionOutcome, op.TransactionOutcome, op.ErrorCode, op.Message, op.NextAction, op.DurationMs, op.Verification = state, execOut, txOut, r.ErrorCode, r.Message, r.NextAction, r.DurationMs, r.Verification
	updated, sErr := e.saveExecTerminalWithRetry(*op, store.AuditEntry{
		Action: "exec", OpID: op.OpID, ServerID: op.ServerID, DBName: op.DBName,
		State: r.State, ErrorCode: r.ErrorCode, SQLSha256: op.SQLSha256,
	})
	if sErr != nil {
		if r.Verification == nil {
			r.Verification = map[string]any{}
		}
		r.Verification["storeWarning"] = apperr.SanitizeMessage(sErr.Error())
		r.Verification["lockHeld"] = true
	} else if !updated {
		if r.Verification == nil {
			r.Verification = map[string]any{}
		}
		r.Verification["storeWarning"] = "操作已被人工提前 resolve 关闭，本地终态未覆盖人工决策"
	}
	return r
}

func (e *Executor) Status(opID string) apperr.Receipt {
	if err := guard.ValidateOperationID(opID); err != nil {
		return apperr.ReceiptFromError(err, opID, "", "", 0)
	}
	op, err := e.Store.GetOperation(opID)
	if err != nil {
		return apperr.ReceiptFromError(err, opID, "", "", 0)
	}
	return op.ToReceipt()
}

func (e *Executor) Page(opID string, stmtIndex, pageIndex, count int, format string) apperr.Receipt {
	if err := guard.ValidateOperationID(opID); err != nil {
		return apperr.ReceiptFromError(err, opID, "", "", 0)
	}
	if stmtIndex < 0 || pageIndex < 0 {
		return apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "statementIndex 与 page 不能为负数", 2), opID, "", "", 0)
	}
	if format == "" {
		format = DefaultFormat
	} else if format != DefaultFormat && format != CompactFormat {
		return apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "format 仅支持 default 或 compact", 2), opID, "", "", 0)
	}
	if count == 0 {
		count = 1
	} else if count < 0 || count > 50 {
		return apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "count 必须在 1..50 之间", 2), opID, "", "", 0)
	}
	op, total, pagesList, err := e.Store.GetPageBundle(opID, stmtIndex, pageIndex, count)
	if err != nil {
		return apperr.ReceiptFromError(err, opID, "", "", 0)
	}
	if op.PagesExpired {
		return apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, "该操作的结果页已压缩清理", 3), opID, op.ServerID, op.DBName, 0)
	}
	if len(pagesList) == 0 {
		return apperr.ReceiptFromError(apperr.New(apperr.CodeOperationNotFound, "未找到对应的结果页", 3), opID, op.ServerID, op.DBName, 0)
	}
	hasMore := len(pagesList) > count
	var nextPage any
	if hasMore {
		nextPage = pagesList[count].PageIndex
		pagesList = pagesList[:count]
	}
	var cols []dbcore.ColumnMeta
	if stmtIndex >= 0 && stmtIndex < len(op.StmtColumns) {
		for _, sc := range op.StmtColumns[stmtIndex] {
			cols = append(cols, dbcore.ColumnMeta{Name: sc.Name, Type: sc.Type})
		}
	}
	formatPageRows := func(rowsJSON string) (any, error) {
		if format == CompactFormat {
			trimmed := strings.TrimSpace(rowsJSON)
			if trimmed == "" || trimmed == "null" {
				return json.RawMessage("[]"), nil
			}
			raw := []byte(trimmed)
			if !json.Valid(raw) {
				return nil, apperr.New(apperr.CodeInternalError, "解码结果页失败: invalid JSON", 4)
			}
			return json.RawMessage(raw), nil
		}
		var rawRows [][]any
		dec := json.NewDecoder(strings.NewReader(rowsJSON))
		dec.UseNumber()
		if err := dec.Decode(&rawRows); err != nil {
			return nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("解码结果页失败: %v", err), 4)
		}
		rawRows, _ = apperr.NormalizeJSONNumbers(rawRows, false).([][]any)
		return dbcore.RehydrateTypedRows(cols, rawRows), nil
	}
	r := apperr.NewReceipt(apperr.StateQuerySucceeded)
	r.OperationID, r.ServerID, r.Database, r.ExecutionOutcome = opID, op.ServerID, op.DBName, "completed"
	if count == 1 {
		rows, fErr := formatPageRows(pagesList[0].RowsJSON)
		if fErr != nil {
			return apperr.ReceiptFromError(fErr, opID, op.ServerID, op.DBName, 0)
		}
		r.Data = map[string]any{"columns": cols, "rows": rows}
		r.Verification = map[string]any{"page": pagesList[0].PageIndex, "pageCount": total, "hasMore": hasMore, "resultFormat": format}
		return r
	}
	type batchEntry struct {
		Page int `json:"page"`
		Rows any `json:"rows"`
	}
	pages := make([]batchEntry, 0, len(pagesList))
	for _, pg := range pagesList {
		rows, fErr := formatPageRows(pg.RowsJSON)
		if fErr != nil {
			return apperr.ReceiptFromError(fErr, opID, op.ServerID, op.DBName, 0)
		}
		pages = append(pages, batchEntry{Page: pg.PageIndex, Rows: rows})
	}
	r.Data = map[string]any{"columns": cols, "pages": pages, "returnedCount": len(pages), "nextPage": nextPage}
	r.Verification = map[string]any{"page": pagesList[0].PageIndex, "pageCount": total, "hasMore": hasMore, "resultFormat": format}
	return r
}

func (e *Executor) Cancel(ctx context.Context, opID string) apperr.Receipt {
	if err := guard.ValidateOperationID(opID); err != nil {
		return apperr.ReceiptFromError(err, opID, "", "", 0)
	}
	if cancels := e.lookupCancels(opID); len(cancels) > 0 {
		for _, fn := range cancels {
			fn()
		}
		var srvID, dbName string
		if op, err := e.Store.GetOperation(opID); err == nil && op != nil {
			srvID, dbName = op.ServerID, op.DBName
		}
		_, aErr := e.Store.AppendAudit(store.AuditEntry{
			Action: "cancel", OpID: opID, ServerID: srvID, DBName: dbName, State: apperr.StateValidated,
		})
		warnAuditErr("cancel", aErr)
		r := apperr.NewReceipt(apperr.StateValidated)
		r.OperationID, r.ServerID, r.Database = opID, srvID, dbName
		r.Verification = map[string]any{"cancelRequested": true, "mode": "in_process"}
		return r
	}
	op, err := e.Store.GetOperation(opID)
	if err != nil {
		return apperr.ReceiptFromError(err, opID, "", "", 0)
	}
	if op.State != apperr.StateInFlight || op.ConnID <= 0 {
		return op.ToReceipt()
	}
	srv, err := e.Catalog.Get(op.ServerID)
	if err != nil {
		return apperr.ReceiptFromError(err, opID, op.ServerID, op.DBName, 0)
	}
	role := dbcore.RoleRead
	if op.Action == "exec" {
		role = dbcore.RoleWrite
	}
	mp, release, err := e.Core.Pool.AcquirePoolByAddr(ctx, srv, op.DBName, role, op.EndpointAddr)
	if err != nil {
		return apperr.ReceiptFromError(err, opID, op.ServerID, op.DBName, 0)
	}
	defer release()
	if err := dbcore.KillQuery(ctx, mp.ControlDB(), op.ConnID); err != nil {
		return apperr.ReceiptFromError(err, opID, op.ServerID, op.DBName, 0)
	}
	_, aErr := e.Store.AppendAudit(store.AuditEntry{
		Action: "cancel", OpID: opID, ServerID: op.ServerID, DBName: op.DBName, State: apperr.StateValidated,
	})
	warnAuditErr("cancel", aErr)
	r := apperr.NewReceipt(apperr.StateValidated)
	r.OperationID, r.ServerID, r.Database = opID, op.ServerID, op.DBName
	r.Verification = map[string]any{"cancelRequested": true, "connId": op.ConnID, "endpointAddr": mp.Addr}
	return r
}

// SetSetting persists a control-plane setting via Store through Executor.
func (e *Executor) SetSetting(key, valueJSON string) error {
	return e.Store.SetSetting(key, valueJSON)
}

const (
	DefaultExportMaxRows = 100000
	MaxExportMaxRows     = 1000000
	DefaultHTMLMaxRows   = 500
	MaxHTMLMaxRows       = 2000
	ExportFormatCSV      = "csv"
	ExportFormatTSV      = "tsv"
	ExportFormatJSONL    = "jsonl"
	ExportFormatHTML     = "html"
)

type ExportOptions struct {
	OperationID, ServerIDOrAlias, Database, SQL, ReadPreference, AfterOperation, OutPath, Format string
	Params                                                                                       []any
	MaxLagSeconds                                                                                *int64
	MaxRows                                                                                      int64
	Overwrite                                                                                    bool
	Redact                                                                                       *bool
	ConfirmNonProd                                                                               bool
	ExplicitRedact                                                                               bool
}

func (e *Executor) validateExportTarget(outPath, format string, maxRows int64, overwrite bool) (string, string, int64, error) {
	return e.validateExportTargetWithRedact(outPath, format, maxRows, overwrite, false)
}

func (e *Executor) validateExportTargetWithRedact(outPath, format string, maxRows int64, overwrite, explicitRedact bool) (string, string, int64, error) {
	expFmt := strings.ToLower(strings.TrimSpace(format))
	if expFmt == "" {
		expFmt = ExportFormatCSV
	}
	if expFmt != ExportFormatCSV && expFmt != ExportFormatTSV && expFmt != ExportFormatJSONL && expFmt != ExportFormatHTML {
		return "", "", 0, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("export --format 仅支持 csv / tsv / jsonl / html，收到: %q", format), 2)
	}
	if expFmt != ExportFormatHTML && explicitRedact {
		return "", "", 0, apperr.New(apperr.CodeInvalidArgument, "--redact 仅支持 --format html", 2)
	}
	if expFmt == ExportFormatHTML {
		if maxRows == 0 {
			maxRows = DefaultHTMLMaxRows
		} else if maxRows < 0 || maxRows > MaxHTMLMaxRows {
			return "", "", 0, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("export --format html 的 --max-rows 必须在 1..%d 之间", MaxHTMLMaxRows), 2)
		}
	} else {
		if maxRows == 0 {
			maxRows = DefaultExportMaxRows
		} else if maxRows < 0 || maxRows > MaxExportMaxRows {
			return "", "", 0, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("export --max-rows 必须在 1..%d 之间", MaxExportMaxRows), 2)
		}
	}
	trimmed := strings.TrimSpace(outPath)
	if trimmed == "" {
		return "", "", 0, apperr.New(apperr.CodeInvalidArgument, "export 需要 --out <path>", 2)
	}
	if err := paths.RejectUNCOrDevicePath(trimmed); err != nil {
		return "", "", 0, err
	}
	absOut, err := filepath.Abs(trimmed)
	if err != nil {
		return "", "", 0, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	if err := paths.RejectUNCOrDevicePath(absOut); err != nil {
		return "", "", 0, err
	}
	if err := paths.RejectSymlinks(absOut); err != nil {
		return "", "", 0, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	if expFmt == ExportFormatHTML {
		ext := strings.ToLower(filepath.Ext(absOut))
		if ext != ".html" && ext != ".htm" {
			return "", "", 0, apperr.New(apperr.CodeInvalidArgument, "export --format html 的 --out 必须以 .html 或 .htm 结尾", 2)
		}
	}
	homeCmp, outCmp := filepath.Clean(e.Home), absOut
	if runtime.GOOS == "windows" {
		homeCmp, outCmp = strings.ToLower(homeCmp), strings.ToLower(outCmp)
	}
	if rel, rErr := filepath.Rel(homeCmp, outCmp); rErr == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
		return "", "", 0, apperr.New(apperr.CodeInvalidArgument, "导出文件路径禁止位于 AGENT_DB_HOME 数据目录内", 2)
	}
	if pInfo, pErr := os.Stat(filepath.Dir(absOut)); pErr != nil || !pInfo.IsDir() {
		return "", "", 0, apperr.New(apperr.CodeInvalidArgument, "导出目标父目录不存在", 2)
	}
	if info, lErr := os.Lstat(absOut); lErr == nil {
		if info.IsDir() {
			return "", "", 0, apperr.New(apperr.CodeInvalidArgument, "导出目标路径不能是目录", 2)
		}
		if !overwrite {
			return "", "", 0, apperr.New(apperr.CodeInvalidArgument, "目标导出文件已存在；如需覆盖请显式指定 --overwrite", 2)
		}
	} else if !os.IsNotExist(lErr) {
		return "", "", 0, apperr.New(apperr.CodeInvalidArgument, lErr.Error(), 2)
	}
	return absOut, expFmt, maxRows, nil
}

// ExportReadOnly streams a single read-only query under full cage/guardrail protection directly to a local file in O(1) memory.
func (e *Executor) ExportReadOnly(ctx context.Context, opts ExportOptions) apperr.Receipt {
	if opts.OperationID == "" {
		opts.OperationID = uuid.NewString()
	} else if err := guard.ValidateOperationID(opts.OperationID); err != nil {
		return apperr.ReceiptFromError(err, opts.OperationID, opts.ServerIDOrAlias, opts.Database, 0)
	}
	absOut, expFmt, maxRows, err := e.validateExportTargetWithRedact(opts.OutPath, opts.Format, opts.MaxRows, opts.Overwrite, opts.ExplicitRedact)
	if err != nil {
		return apperr.ReceiptFromError(err, opts.OperationID, opts.ServerIDOrAlias, opts.Database, 0)
	}
	effectiveRedact := true
	if opts.Redact != nil {
		effectiveRedact = *opts.Redact
	}
	var maxBytesLimit int64
	if expFmt == ExportFormatHTML {
		maxBytesLimit = dbcore.MaxTotalResultBytes
		srv, sErr := e.Catalog.Get(opts.ServerIDOrAlias)
		if sErr != nil {
			return apperr.ReceiptFromError(sErr, opts.OperationID, opts.ServerIDOrAlias, opts.Database, 0)
		}
		if !effectiveRedact {
			if srv.IsProdLike() {
				return apperr.ReceiptFromError(apperr.New(apperr.CodePolicyRejected, "生产/预生产环境严禁关闭 HTML 导出脱敏（redact=true 硬锁定）", 3), opts.OperationID, srv.ID, opts.Database, 0)
			}
			if !opts.ConfirmNonProd {
				return apperr.ReceiptFromError(apperr.New(apperr.CodePolicyRejected, "非生产环境关闭 HTML 导出脱敏须显式传 --i-confirm-non-prod", 3), opts.OperationID, srv.ID, opts.Database, 0)
			}
		}
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cTok := e.registerCancel(opts.OperationID, cancel)
	defer e.unregisterCancel(opts.OperationID, cTok)

	sqlSha := guard.SQLSha256(opts.SQL)
	var startedAt, usedEndpoint, tmpPath string
	var tmpFile *os.File
	var bw *bufio.Writer
	var cw *csv.Writer
	var htmlCols []dbcore.ColumnMeta
	var htmlRows [][]any
	cleanupTmp := func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
			tmpFile = nil
		}
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
			tmpPath = ""
		}
	}

	rec, _ := e.Core.ExecuteQuery(runCtx, QueryOptions{
		OperationID: opts.OperationID, ServerIDOrAlias: opts.ServerIDOrAlias, Database: opts.Database,
		SQL: opts.SQL, Params: opts.Params, ReadPreference: opts.ReadPreference,
		MaxLagSeconds: opts.MaxLagSeconds, AfterOperation: opts.AfterOperation,
		Format: CompactFormat, MaxRowsLimit: maxRows, MaxBytesLimit: maxBytesLimit, SingleStatementOnly: true,
	}, dbcore.QueryHooks{
		BeforeAcquire: func(_ string, srv *catalog.ServerSpec) (string, error) {
			if opts.AfterOperation == "" {
				return "", nil
			}
			if err := guard.ValidateOperationID(opts.AfterOperation); err != nil {
				return "", err
			}
			srcOp, err := e.Store.GetOperation(opts.AfterOperation)
			if err != nil || srcOp.ServerID != srv.ID || srcOp.GTIDToken == "" {
				return "", apperr.New(apperr.CodeCausalWaitTimeout, "源操作不存在或无可用 GTID 令牌", 3)
			}
			return srcOp.GTIDToken, nil
		},
		OnStart: func(opID string, srv *catalog.ServerSpec, ident *dbcore.ServerIdentity, endpointAddr string) error {
			startedAt, usedEndpoint = time.Now().UTC().Format(apperr.TSFormat), endpointAddr
			f, err := os.CreateTemp(filepath.Dir(absOut), ".agent-db-export-*")
			if err != nil {
				return apperr.New(apperr.CodeInternalError, err.Error(), 4)
			}
			tmpFile, tmpPath = f, f.Name()
			bw = bufio.NewWriterSize(f, 64*1024)
			if expFmt != ExportFormatJSONL && expFmt != ExportFormatHTML {
				cw = csv.NewWriter(bw)
				if expFmt == ExportFormatTSV {
					cw.Comma = '\t'
				}
			}
			if err := e.Store.InsertOperation(store.Operation{
				OpID: opID, ServerID: srv.ID, ServerAlias: srv.Alias, Env: srv.Env, DBName: opts.Database,
				Action: "export", SQLText: opts.SQL, SQLSha256: sqlSha, Params: opts.Params,
				State: apperr.StateInFlight, ExecutionOutcome: "unknown", TransactionOutcome: "not_started",
				StartedAt: startedAt, OwnerPID: os.Getpid(), ConnID: ident.ConnID, EndpointAddr: endpointAddr,
			}); err != nil {
				cleanupTmp()
				return err
			}
			return nil
		},
		OnPage: func(_ int, pageIdx int, cols []dbcore.ColumnMeta, pageRows [][]any) error {
			if expFmt == ExportFormatHTML {
				if htmlCols == nil {
					htmlCols = cols
				}
				for _, row := range pageRows {
					if int64(len(htmlRows)) >= maxRows {
						break
					}
					htmlRows = append(htmlRows, row)
				}
				return nil
			}
			return writeExportPage(expFmt, pageIdx, cols, pageRows, bw, cw)
		},
		OnDone: func(r *apperr.Receipt, opID string, srv *catalog.ServerSpec, ident *dbcore.ServerIdentity, stmtCols [][]dbcore.ColumnMeta, runErr error) {
			var redactedCols []string
			var htmlBytes []byte
			if runErr != nil {
				cleanupTmp()
			} else if expFmt == ExportFormatHTML && tmpFile != nil {
				vCols := make([]viz.ColumnMeta, len(htmlCols))
				for i, c := range htmlCols {
					vCols[i] = viz.ColumnMeta{Name: c.Name, Type: c.Type}
				}
				if htmlRows == nil {
					htmlRows = [][]any{}
				}
				var totalRows int64
				if r.RowCountNumber != nil {
					totalRows = *r.RowCountNumber
				} else {
					totalRows = int64(len(htmlRows))
				}
				contract, bErr := viz.BuildReport(viz.BuildInput{
					Spec: viz.ViewSpec{Title: fmt.Sprintf("%s.%s 查询导出报告", srv.ID, opts.Database), MaxRows: int(maxRows)},
					Datasets: []viz.DatasetInput{{
						Source:            viz.DatasetSource{Alias: "ds_0", Columns: vCols, Rows: htmlRows},
						ServerID:          srv.ID,
						DBName:            opts.Database,
						Env:               srv.Env,
						TotalRows:         totalRows,
						TruncatedUpstream: r.Truncated,
					}},
					Redact: effectiveRedact,
				})
				if bErr == nil {
					redactedCols = contract.RedactedColumns
					htmlBytes, bErr = viz.RenderHTML(contract)
				}
				if bErr != nil {
					cleanupTmp()
					fail := apperr.ReceiptFromError(bErr, opID, srv.ID, opts.Database, r.DurationMs)
					fail.ServerAlias, fail.State = srv.Alias, apperr.StateQueryFailed
					*r = fail
				} else {
					var ioErr error
					if _, wErr := tmpFile.Write(htmlBytes); wErr != nil {
						ioErr = wErr
					}
					if ioErr == nil {
						ioErr = tmpFile.Chmod(0o600)
					}
					if ioErr == nil {
						ioErr = tmpFile.Sync()
					}
					if closeErr := tmpFile.Close(); ioErr == nil {
						ioErr = closeErr
					}
					tmpFile = nil
					if ioErr != nil {
						cleanupTmp()
						fail := apperr.ReceiptFromError(apperr.New(apperr.CodeInternalError, fmt.Sprintf("写入 HTML 导出文件失败: %v", ioErr), 4), opID, srv.ID, opts.Database, r.DurationMs)
						fail.ServerAlias, fail.State = srv.Alias, apperr.StateQueryFailed
						*r = fail
					}
				}
			} else if tmpFile != nil {
				var ioErr error
				if cw != nil {
					cw.Flush()
					ioErr = cw.Error()
				}
				if ioErr == nil && bw != nil {
					ioErr = bw.Flush()
				}
				if ioErr == nil {
					ioErr = tmpFile.Sync()
				}
				if closeErr := tmpFile.Close(); ioErr == nil {
					ioErr = closeErr
				}
				tmpFile = nil
				if ioErr == nil {
					for i := 0; i < 5; i++ {
						if ioErr = os.Rename(tmpPath, absOut); ioErr == nil {
							tmpPath = ""
							break
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
				if ioErr != nil {
					cleanupTmp()
					fail := apperr.ReceiptFromError(apperr.New(apperr.CodeInternalError, fmt.Sprintf("写入导出文件失败: %v", ioErr), 4), opID, srv.ID, opts.Database, r.DurationMs)
					fail.ServerAlias, fail.State = srv.Alias, apperr.StateQueryFailed
					*r = fail
				}
			}
			r.Data = nil
			if r.State == apperr.StateQuerySucceeded || r.State == apperr.StateQueryPartial {
				if r.Verification == nil {
					r.Verification = map[string]any{}
				}
				r.Verification["exportPath"] = absOut
				r.Verification["exportFormat"] = expFmt
				r.Verification["maxRows"] = maxRows
				if expFmt == ExportFormatHTML {
					r.Verification["redacted"] = effectiveRedact
					r.Verification["redactedCols"] = redactedCols
				}
			}
			sCols := make([][]store.ColumnMeta, len(stmtCols))
			for i, sc := range stmtCols {
				sCols[i] = make([]store.ColumnMeta, len(sc))
				for j, c := range sc {
					sCols[i][j] = store.ColumnMeta{Name: c.Name, Type: c.Type}
				}
			}
			var rowCnt int64
			if r.RowCountNumber != nil {
				rowCnt = *r.RowCountNumber
			}
			detailJSON := ""
			if expFmt == ExportFormatHTML {
				db, _ := json.Marshal(map[string]any{
					"format":       ExportFormatHTML,
					"redacted":     effectiveRedact,
					"redactedCols": redactedCols,
					"rowCount":     rowCnt,
				})
				detailJSON = string(db)
			}
			fErr := e.Store.FinalizeQuery(store.Operation{
				OpID: opID, ServerID: srv.ID, ServerAlias: srv.Alias, Env: srv.Env, DBName: opts.Database,
				Action: "export", SQLText: opts.SQL, SQLSha256: sqlSha, Params: opts.Params,
				State: r.State, ExecutionOutcome: r.ExecutionOutcome, TransactionOutcome: r.TransactionOutcome,
				ErrorCode: r.ErrorCode, Message: r.Message, NextAction: r.NextAction, StartedAt: startedAt, DurationMs: r.DurationMs,
				RowCount: rowCnt, Truncated: r.Truncated,
				StmtColumns: sCols, Verification: r.Verification, OwnerPID: os.Getpid(), ConnID: ident.ConnID, EndpointAddr: usedEndpoint,
			}, nil, store.AuditEntry{
				Action: "export", OpID: opID, ServerID: srv.ID, DBName: opts.Database,
				State: r.State, ErrorCode: r.ErrorCode, SQLSha256: sqlSha, DetailJSON: detailJSON,
			})
			if fErr != nil {
				if expFmt == ExportFormatHTML && (srv.IsProdLike() || !effectiveRedact) {
					cleanupTmp()
					fail := apperr.ReceiptFromError(apperr.New(apperr.CodeAuditChainBroken, fmt.Sprintf("高敏 HTML 导出审计入链失败（fail-closed）: %v", fErr), 7), opID, srv.ID, opts.Database, r.DurationMs)
					fail.ServerAlias = srv.Alias
					*r = fail
					return
				}
				if r.Verification == nil {
					r.Verification = map[string]any{}
				}
				r.Verification["storeWarning"] = apperr.SanitizeMessage(fErr.Error())
			}
			if expFmt == ExportFormatHTML && tmpPath != "" {
				var renErr error
				for i := 0; i < 5; i++ {
					if renErr = os.Rename(tmpPath, absOut); renErr == nil {
						tmpPath = ""
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if renErr != nil {
					cleanupTmp()
					fail := apperr.ReceiptFromError(apperr.New(apperr.CodeInternalError, fmt.Sprintf("写入导出文件失败: %v", renErr), 4), opID, srv.ID, opts.Database, r.DurationMs)
					fail.ServerAlias, fail.State = srv.Alias, apperr.StateQueryFailed
					*r = fail
				}
			}
		},
	})
	return rec
}

func writeExportPage(expFmt string, pageIdx int, cols []dbcore.ColumnMeta, pageRows [][]any, bw *bufio.Writer, cw *csv.Writer) error {
	if expFmt == ExportFormatJSONL {
		for _, row := range pageRows {
			if err := bw.WriteByte('{'); err != nil {
				return err
			}
			for i, c := range cols {
				if i > 0 {
					if err := bw.WriteByte(','); err != nil {
						return err
					}
				}
				kb, _ := json.Marshal(c.Name)
				var val any
				if i < len(row) {
					val = row[i]
				}
				vb, err := json.Marshal(val)
				if err != nil {
					return err
				}
				if _, err := bw.Write(kb); err != nil {
					return err
				}
				if err := bw.WriteByte(':'); err != nil {
					return err
				}
				if _, err := bw.Write(vb); err != nil {
					return err
				}
			}
			if _, err := bw.WriteString("}\n"); err != nil {
				return err
			}
		}
		return nil
	}
	if pageIdx == 0 {
		hdr := make([]string, len(cols))
		for i, c := range cols {
			hdr[i] = apperr.SanitizeFormulaCell(c.Name)
		}
		if err := cw.Write(hdr); err != nil {
			return err
		}
	}
	recRow := make([]string, len(cols))
	for _, row := range pageRows {
		for i := range cols {
			if i >= len(row) || row[i] == nil {
				recRow[i] = ""
			} else if b, ok := row[i].(bool); ok {
				if b {
					recRow[i] = "true"
				} else {
					recRow[i] = "false"
				}
			} else {
				recRow[i] = apperr.SanitizeFormulaCell(fmt.Sprint(row[i]))
			}
		}
		if err := cw.Write(recRow); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// AnalyzeSQL runs SQL tuning diagnostics via Core.AnalyzeSQL and records a sanitized audit entry.
func (e *Executor) AnalyzeSQL(ctx context.Context, opts AnalyzeOptions) (*sqlanalyze.AnalyzeReport, error) {
	if opts.RuleSet == nil && e.Core.RuleLoader == nil {
		rs, err := NewRuleLoader(e.Home)(opts.RulesProfile)
		if err != nil {
			return nil, err
		}
		opts.RuleSet = rs
	}
	rep, err := e.Core.AnalyzeSQL(ctx, opts)
	if err != nil {
		return nil, err
	}
	ruleIDs := make([]string, 0, len(rep.StaticFindings))
	seenRule := make(map[string]bool, len(rep.StaticFindings))
	for _, f := range rep.StaticFindings {
		if !seenRule[f.RuleID] {
			seenRule[f.RuleID] = true
			ruleIDs = append(ruleIDs, f.RuleID)
		}
	}
	detail := map[string]any{
		"paramsSha256":       guard.ParamsSha256(opts.Params),
		"mode":               rep.Mode,
		"riskLevel":          rep.RiskLevel,
		"performanceRisk":    rep.PerformanceRisk,
		"complianceRisk":     rep.ComplianceRisk,
		"correctnessRisk":    rep.CorrectnessRisk,
		"rulesProfile":       rep.RulesProfile,
		"ruleIds":            ruleIDs,
		"exceedsQueryBudget": rep.ExceedsQueryBudget,
		"downgraded":         rep.DowngradedFrom != "",
	}
	detailBytes, _ := json.Marshal(detail)
	_, auditErr := e.Store.AppendAudit(store.AuditEntry{
		Action:     "analyze",
		ServerID:   rep.ServerID,
		DBName:     rep.Database,
		State:      apperr.StateValidated,
		SQLSha256:  guard.SQLSha256(opts.SQL),
		DetailJSON: string(detailBytes),
	})
	warnAuditErr("analyze", auditErr)
	return rep, nil
}
