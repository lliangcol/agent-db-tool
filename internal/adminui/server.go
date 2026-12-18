package adminui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/engine"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/netpin"
	"github.com/lliangcol/agent-db-tool/internal/store"
	"github.com/lliangcol/agent-db-tool/internal/viz"
)

//go:embed static/*
var staticFS embed.FS

type Server struct {
	Exec                 *engine.Executor
	BootstrapTicket      string
	BootstrapURL         string
	Port                 int
	mu                   sync.Mutex
	ticketConsumed       bool
	ticketExpires        time.Time
	sessionID, csrfToken string
	httpServer           *http.Server
	idleTimer            *time.Timer
	idleTimeout          time.Duration
	closed               bool
	closedCh             chan struct{}
	closeOnce            sync.Once
}

func Start(exec *engine.Executor, port int, idleTimeout time.Duration) (*Server, error) {
	if idleTimeout <= 0 {
		idleTimeout = 30 * time.Minute
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, err
	}
	actualPort, ticket := ln.Addr().(*net.TCPAddr).Port, randomHex(32)
	s := &Server{
		Exec: exec, BootstrapTicket: ticket, BootstrapURL: fmt.Sprintf("http://127.0.0.1:%d/#ticket=%s", actualPort, ticket),
		Port: actualPort, ticketExpires: time.Now().Add(60 * time.Second),
		sessionID: randomHex(32), csrfToken: randomHex(32), idleTimeout: idleTimeout, closedCh: make(chan struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleIndex)
	mux.HandleFunc("GET /static/", s.handleStatic)
	mux.HandleFunc("POST /api/auth/exchange", s.handleExchange)
	mux.HandleFunc("GET /api/interfaces", s.requireAuth(s.handleInterfaces))
	mux.HandleFunc("GET /api/servers", s.requireAuth(s.handleServers))
	mux.HandleFunc("POST /api/servers/import-env", s.requireAuth(postJSON(65536, s.handleImportEnv)))
	mux.HandleFunc("POST /api/servers/pin-egress", s.requireAuth(postJSON(8192, s.handlePinEgress)))
	mux.HandleFunc("POST /api/servers/discover", s.requireAuth(postJSON(4096, s.handleDiscover)))
	mux.HandleFunc("POST /api/servers/save", s.requireAuth(postJSON(327680, s.handleServerSave)))
	mux.HandleFunc("POST /api/servers/update", s.requireAuth(postJSON(8192, s.handleServerUpdate)))
	mux.HandleFunc("POST /api/servers/delete", s.requireAuth(postJSON(4096, s.handleServerDelete)))
	mux.HandleFunc("POST /api/inspect-table", s.requireAuth(postJSON(8192, s.handleInspectTable)))
	mux.HandleFunc("POST /api/query", s.requireAuth(postJSON(262144, s.handleQuery)))
	mux.HandleFunc("POST /api/analyze", s.requireAuth(postJSON(327680, s.handleAnalyze)))
	mux.HandleFunc("GET /api/history", s.requireAuth(s.handleHistory))
	mux.HandleFunc("GET /api/history/compact-preview", s.requireAuth(s.handleHistoryCompactPreview))
	mux.HandleFunc("POST /api/history/delete", s.requireAuth(postJSON(65536, s.handleHistoryDelete)))
	mux.HandleFunc("GET /api/history/export", s.requireAuth(s.handleHistoryExport))
	mux.HandleFunc("GET /api/operations/page", s.requireAuth(s.handleOperationPage))
	mux.HandleFunc("GET /api/relations", s.requireAuth(s.handleRelationsList))
	mux.HandleFunc("POST /api/reports/render", s.requireAuth(postJSON(16<<20, s.handleReportRender)))
	mux.HandleFunc("POST /api/reports/download", s.requireAuth(postJSON(16<<20, s.handleReportDownload)))
	mux.HandleFunc("POST /api/operations/cancel", s.requireAuth(postJSON(4096, s.handleOperationCancel)))
	mux.HandleFunc("POST /api/operations/commit", s.requireAuth(postJSON(4096, s.handleOperationCommit)))
	mux.HandleFunc("POST /api/operations/reject", s.requireAuth(postJSON(8192, s.handleOperationReject)))
	mux.HandleFunc("POST /api/operations/resolve", s.requireAuth(postJSON(4096, s.handleResolve)))
	mux.HandleFunc("GET /api/audit/verify", s.requireAuth(s.handleAuditVerify))
	mux.HandleFunc("GET /api/audit/entries", s.requireAuth(s.handleAuditEntries))
	mux.HandleFunc("GET /api/doctor", s.requireAuth(s.handleDoctor))
	mux.HandleFunc("POST /api/compact", s.requireAuth(postJSON(4096, s.handleCompact)))
	mux.HandleFunc("GET /api/projects", s.requireAuth(s.handleProjects))
	mux.HandleFunc("POST /api/projects/sync", s.requireAuth(postJSON(16384, s.handleProjectSync)))
	mux.HandleFunc("POST /api/projects/sync-global", s.requireAuth(postJSON(8192, s.handleProjectsSyncGlobal)))
	mux.HandleFunc("POST /api/projects/rollback-rules", s.requireAuth(postJSON(8192, s.handleProjectsRollbackRules)))
	mux.HandleFunc("POST /api/projects/remove", s.requireAuth(postJSON(8192, s.handleProjectsRemove)))
	mux.HandleFunc("POST /api/shutdown", s.requireAuth(s.handleShutdown))

	s.httpServer = &http.Server{Handler: s.securityMiddleware(mux), ReadHeaderTimeout: 10 * time.Second}
	s.resetIdle()
	go func() { _ = s.httpServer.Serve(ln) }()
	return s, nil
}

func postJSON[Req any](maxBytes int64, fn func(http.ResponseWriter, *http.Request, Req)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body Req
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
		dec.UseNumber()
		if err := dec.Decode(&body); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
				return
			}
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		fn(w, r, body)
	}
}

func (s *Server) Closed() <-chan struct{} { return s.closedCh }

func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	srv := s.httpServer
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := srv.Shutdown(ctx)
	s.closeOnce.Do(func() { close(s.closedCh) })
	return err
}

func (s *Server) resetIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.idleTimer = time.AfterFunc(s.idleTimeout, func() { _ = s.Close() })
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	expectedHost := fmt.Sprintf("127.0.0.1:%d", s.Port)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		if r.Host != expectedHost {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "errorCode": "INVALID_HOST"})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if secFetch := r.Header.Get("Sec-Fetch-Site"); secFetch != "" && secFetch != "same-origin" {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "errorCode": "CROSS_ORIGIN_FORBIDDEN"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	expectedOrigin, cookieName := fmt.Sprintf("http://127.0.0.1:%d", s.Port), fmt.Sprintf("alt_ui_sid_%d", s.Port)
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil || !safeEqual(c.Value, s.sessionID) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "errorCode": "SESSION_REQUIRED", "message": "会话未初始化或已失效，请重新打开管理页面"})
			return
		}
		if r.Method == http.MethodPost {
			if r.Header.Get("Origin") != expectedOrigin {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "errorCode": "INVALID_ORIGIN", "message": fmt.Sprintf("来源校验失败，请使用 %s 访问管理页面", expectedOrigin)})
				return
			}
			if !safeEqual(r.Header.Get("X-UI-CSRF"), s.csrfToken) {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "errorCode": "CSRF_INVALID", "message": "CSRF 令牌已失效（服务可能已重启），请重新打开管理页面"})
				return
			}
		}
		s.resetIdle()
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	b, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b)
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	ct := map[string]string{
		"/static/styles.css": "text/css; charset=utf-8",
		"/static/app.js":     "application/javascript; charset=utf-8",
		"/static/report.css": "text/css; charset=utf-8",
		"/static/report.js":  "application/javascript; charset=utf-8",
	}[r.URL.Path]
	if ct == "" {
		http.NotFound(w, r)
		return
	}
	b, err := staticFS.ReadFile("static/" + strings.TrimPrefix(r.URL.Path, "/static/"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", ct)
	_, _ = w.Write(b)
}

func (s *Server) handleExchange(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != fmt.Sprintf("http://127.0.0.1:%d", s.Port) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "errorCode": "INVALID_ORIGIN"})
		return
	}
	var body struct {
		Ticket string `json:"ticket"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "errorCode": "INVALID_JSON"})
		return
	}
	s.mu.Lock()
	valid := !s.ticketConsumed && !time.Now().After(s.ticketExpires) && safeEqual(body.Ticket, s.BootstrapTicket)
	if valid {
		s.ticketConsumed = true
	}
	s.mu.Unlock()
	if !valid {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "errorCode": "TICKET_INVALID_OR_EXPIRED"})
		return
	}
	s.resetIdle()
	http.SetCookie(w, &http.Cookie{Name: fmt.Sprintf("alt_ui_sid_%d", s.Port), Value: s.sessionID, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "csrfToken": s.csrfToken, "port": s.Port, "idleTimeoutSec": int(s.idleTimeout.Seconds())})
}

func (s *Server) handleInterfaces(w http.ResponseWriter, _ *http.Request) {
	ifaces, err := netpin.ListInterfaces()
	if err != nil {
		writeAppErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "interfaces": ifaces})
}

func (s *Server) handleServers(w http.ResponseWriter, r *http.Request) {
	list, err := s.Exec.ListServers(r.URL.Query().Get("includeRetired") == "1")
	if err != nil {
		writeAppErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "servers": list})
}

func (s *Server) handleImportEnv(w http.ResponseWriter, _ *http.Request, body struct {
	EnvText string `json:"envText"`
	Alias   string `json:"alias"`
	Update  bool   `json:"update"`
}) {
	srv, err := s.Exec.ImportServerFromEnv([]byte(body.EnvText), s.Exec.Home, body.Alias, body.Update)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "server": srv})
}

func (s *Server) handlePinEgress(w http.ResponseWriter, _ *http.Request, body struct {
	ServerID string `json:"serverId"`
	NICID    string `json:"nicId"`
	SourceIP string `json:"sourceIp"`
	Disable  bool   `json:"disable"`
}) {
	srv, err := s.Exec.PinEgress(body.ServerID, body.NICID, body.SourceIP, body.Disable)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "server": srv})
}

func (s *Server) handleDiscover(w http.ResponseWriter, r *http.Request, body struct {
	ServerID string `json:"serverId"`
}) {
	srv, err := s.Exec.Discover(r.Context(), body.ServerID)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "server": srv})
}

func (s *Server) handleServerSave(w http.ResponseWriter, _ *http.Request, body struct {
	ServerID           string `json:"serverId"`
	Alias              string `json:"alias"`
	Env                string `json:"env"`
	Host               string `json:"host"`
	User               string `json:"user"`
	Password           string `json:"password"`
	DefaultDatabase    string `json:"defaultDatabase"`
	TLSMode            string `json:"tlsMode"`
	TLSServerName      string `json:"tlsServerName"`
	TLSCaPEM           string `json:"tlsCaPem"`
	Port               int    `json:"port"`
	SelectLimit        int64  `json:"selectLimit"`
	MaxExecMs          int64  `json:"maxExecMs"`
	MaxJoinSize        int64  `json:"maxJoinSize"`
	AllowWriteDDL      bool   `json:"allowWriteDdl"`
	RequireHumanCommit bool   `json:"requireHumanCommit"`
	AllowProdNonSSL    bool   `json:"allowProdNonSsl"`
}) {
	saved, err := s.Exec.SaveServerWithPassword(engine.ServerSaveInput{
		ServerID: body.ServerID, Alias: body.Alias, Env: body.Env, Host: body.Host, Port: body.Port,
		User: body.User, Password: body.Password, DefaultDatabase: body.DefaultDatabase,
		TLSMode: body.TLSMode, TLSServerName: body.TLSServerName, TLSCaPEM: body.TLSCaPEM,
		SelectLimit: body.SelectLimit, MaxExecMs: body.MaxExecMs, MaxJoinSize: body.MaxJoinSize,
		AllowWriteDDL: body.AllowWriteDDL, RequireHumanCommit: body.RequireHumanCommit, AllowProdNonSSL: body.AllowProdNonSSL,
	})
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "server": saved})
}

func (s *Server) handleServerUpdate(w http.ResponseWriter, _ *http.Request, body struct {
	ServerID           string `json:"serverId"`
	AllowWriteDDL      *bool  `json:"allowWriteDdl"`
	RequireHumanCommit *bool  `json:"requireHumanCommit"`
	MaxJoinSize        *int64 `json:"maxJoinSize"`
	SelectLimit        *int64 `json:"selectLimit"`
	MaxExecMs          *int64 `json:"maxExecMs"`
	Retire             bool   `json:"retire"`
	Restore            bool   `json:"restore"`
}) {
	saved, err := s.Exec.UpdateServer(engine.ServerUpdateInput{
		ServerID: body.ServerID, AllowWriteDDL: body.AllowWriteDDL, RequireHumanCommit: body.RequireHumanCommit,
		MaxJoinSize: body.MaxJoinSize, SelectLimit: body.SelectLimit, MaxExecMs: body.MaxExecMs,
		Retire: body.Retire, Restore: body.Restore,
	})
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "server": saved})
}

func (s *Server) handleServerDelete(w http.ResponseWriter, _ *http.Request, body struct {
	ServerID string `json:"serverId"`
}) {
	if strings.TrimSpace(body.ServerID) == "" {
		writeErr(w, http.StatusBadRequest, "serverId 不能为空")
		return
	}
	deleted, err := s.Exec.DeleteServer(body.ServerID)
	if err != nil {
		writeAppErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deletedId": deleted.ID})
}

func (s *Server) handleInspectTable(w http.ResponseWriter, r *http.Request, body struct {
	ServerID       string `json:"serverId"`
	Database       string `json:"database"`
	Table          string `json:"table"`
	Like           string `json:"like"`
	ReadPreference string `json:"readPreference"`
	Detail         string `json:"detail"`
	TablesOnly     bool   `json:"tablesOnly"`
}) {
	pref, like := strings.TrimSpace(body.ReadPreference), body.Like
	if pref == "" {
		pref = "auto"
	}
	detail := strings.ToLower(strings.TrimSpace(body.Detail))
	if detail == "" {
		if body.TablesOnly && strings.TrimSpace(body.Table) == "" && strings.TrimSpace(like) == "" {
			detail = engine.InspectDetailTables
		} else {
			detail = engine.InspectDetailColumns
		}
	}
	if detail != engine.InspectDetailTables && strings.TrimSpace(body.Table) == "" && strings.TrimSpace(like) == "" {
		like = "%"
	}
	res, err := s.Exec.InspectSchema(r.Context(), engine.InspectOptions{
		ServerIDOrAlias: body.ServerID,
		Database:        body.Database,
		Table:           body.Table,
		LikePattern:     like,
		ReadPref:        pref,
		Detail:          detail,
	})
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

func (s *Server) handleQuery(w http.ResponseWriter, r *http.Request, body struct {
	ServerID       string `json:"serverId"`
	Database       string `json:"database"`
	SQL            string `json:"sql"`
	ReadPreference string `json:"readPreference"`
	Format         string `json:"format"`
	Params         []any  `json:"params"`
}) {
	pref, format := strings.TrimSpace(body.ReadPreference), strings.TrimSpace(body.Format)
	if pref == "" {
		pref = "auto"
	}
	if format == "" {
		format = engine.DefaultFormat
	}
	if format != engine.DefaultFormat && format != engine.CompactFormat {
		writeAppErr(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("format 仅支持 default / compact，收到: %q", format), 2))
		return
	}
	var params []any
	if len(body.Params) > 0 {
		params, _ = apperr.NormalizeJSONNumbers(body.Params, true).([]any)
	}
	rec := s.Exec.Query(r.Context(), engine.QueryOptions{
		ServerIDOrAlias: body.ServerID, Database: body.Database, SQL: body.SQL,
		Params: params, ReadPreference: pref, Format: format,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": isSuccessState(rec.State), "receipt": rec})
}

func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request, body struct {
	ServerID           string `json:"serverId"`
	Database           string `json:"database"`
	SQL                string `json:"sql"`
	Params             []any  `json:"params"`
	ReadPreference     string `json:"readPreference"`
	RulesProfile       string `json:"rulesProfile"`
	TargetScale        string `json:"targetScale"`
	IncludeTableSchema *bool  `json:"includeTableSchema"`
}) {
	var params []any
	if len(body.Params) > 0 {
		params, _ = apperr.NormalizeJSONNumbers(body.Params, true).([]any)
	}
	rep, err := s.Exec.AnalyzeSQL(r.Context(), engine.AnalyzeOptions{
		ServerIDOrAlias:    body.ServerID,
		Database:           body.Database,
		SQL:                body.SQL,
		Params:             params,
		ReadPreference:     body.ReadPreference,
		RulesProfile:       body.RulesProfile,
		TargetScale:        body.TargetScale,
		IncludeTableSchema: body.IncludeTableSchema,
	})
	if err != nil {
		ae := apperr.AsAppError(err)
		status := http.StatusBadRequest
		switch ae.Code {
		case apperr.CodeServerNotFound:
			status = http.StatusNotFound
		case apperr.CodeSystemDatabaseDenied, apperr.CodeProductionReadOnly, apperr.CodeServerRetired:
			status = http.StatusForbidden
		case apperr.CodeInternalError, apperr.CodeConnectionFailed:
			status = http.StatusInternalServerError
		}
		writeAppErr(w, status, ae)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": rep})
}

func parseOptionalNonNegInt(q url.Values, key string, def int) (int, error) {
	raw := strings.TrimSpace(q.Get(key))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("查询参数 %s 必须为非负整数", key), 2)
	}
	return v, nil
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := parseOptionalNonNegInt(q, "limit", 0)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	offset, err := parseOptionalNonNegInt(q, "offset", 0)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	items, total, stats, err := s.Exec.Store.ListOperationsWithStats(limit, offset, q.Get("serverId"), q.Get("database"), q.Get("state"), q.Get("query"))
	if err != nil {
		writeAppErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "items": items, "total": total, "stats": stats})
}

func (s *Server) handleHistoryCompactPreview(w http.ResponseWriter, r *http.Request) {
	days, err := parseCompactDays(r.URL.Query().Get("days"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.Exec.Compact(days, true)
	if err != nil {
		status := http.StatusInternalServerError
		var ae *apperr.AppError
		if errors.As(err, &ae) && ae.Code == apperr.CodeInvalidArgument {
			status = http.StatusBadRequest
		}
		writeAppErr(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "previewPages": res.PreviewPages, "before": res.Before, "days": res.Days})
}

func (s *Server) handleHistoryDelete(w http.ResponseWriter, _ *http.Request, body struct {
	OperationIDs []string `json:"operationIds"`
}) {
	deleted, err := s.Exec.DeleteOperations(body.OperationIDs)
	if err != nil {
		ae := apperr.AsAppError(err)
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":         false,
			"message":    apperr.SanitizeMessage(ae.Message),
			"errorCode":  ae.Code,
			"nextAction": ae.NextAction,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": deleted})
}

func SanitizeFormulaCell(text string) string {
	return apperr.SanitizeFormulaCell(text)
}

func decodeCompactRows(rowsJSON string) ([][]any, error) {
	var rows [][]any
	dec := json.NewDecoder(strings.NewReader(rowsJSON))
	dec.UseNumber()
	if err := dec.Decode(&rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func (s *Server) handleHistoryExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opID := q.Get("operationId")
	if err := guard.ValidateOperationID(opID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "json" && format != "csv" && format != "tsv" {
		writeAppErr(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "导出格式仅支持 json、csv 或 tsv", 2))
		return
	}
	stmtParam := "stmtIndex"
	if q.Has("statementIndex") {
		stmtParam = "statementIndex"
	}
	stmtIndex, err := parseOptionalNonNegInt(q, stmtParam, 0)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	op, firstBatch, fetchNext, closeSnap, err := s.Exec.Store.BeginExportSnapshot(r.Context(), opID, stmtIndex, 64)
	if err != nil {
		status := http.StatusInternalServerError
		if apperr.AsAppError(err).Code == apperr.CodeOperationNotFound {
			status = http.StatusNotFound
		}
		writeAppErr(w, status, err)
		return
	}
	defer closeSnap()
	if op.PagesExpired {
		writeErr(w, http.StatusBadRequest, "该操作的结果页已压缩清理")
		return
	}
	if len(firstBatch) == 0 {
		writeErr(w, http.StatusNotFound, "未找到对应的结果页")
		return
	}
	if len(op.StmtColumns) > 0 && (stmtIndex < 0 || stmtIndex >= len(op.StmtColumns)) {
		writeErr(w, http.StatusBadRequest, "statementIndex 越界")
		return
	}
	var cols []store.ColumnMeta
	if stmtIndex >= 0 && stmtIndex < len(op.StmtColumns) {
		cols = op.StmtColumns[stmtIndex]
	}
	if len(cols) == 0 {
		if sampleRows, dErr := decodeCompactRows(firstBatch[0].RowsJSON); dErr == nil && len(sampleRows) > 0 {
			cols = make([]store.ColumnMeta, len(sampleRows[0]))
			for i := range cols {
				cols[i] = store.ColumnMeta{Name: fmt.Sprintf("col_%d", i)}
			}
		}
	}
	if cols == nil {
		cols = []store.ColumnMeta{}
	}
	colNames := make([]string, len(cols))
	for i, c := range cols {
		colNames[i] = c.Name
	}
	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.json"`, opID))
		w.WriteHeader(http.StatusOK)
		bw := bufio.NewWriterSize(w, 32*1024)
		opJSON, _ := json.Marshal(opID)
		colsJSON, _ := json.Marshal(cols)
		encodedKeys := make([][]byte, len(colNames))
		for i, name := range colNames {
			encodedKeys[i], _ = json.Marshal(name)
		}
		_, _ = fmt.Fprintf(bw, `{"operationId":%s,"columns":%s,"rows":[`, opJSON, colsJSON)
		firstRow := true
		var rowBuf bytes.Buffer
		rowBuf.Grow(256)
		s.forEachResultPageBatch(firstBatch, fetchNext, func(pg store.ResultPage) {
			rows, dErr := decodeCompactRows(pg.RowsJSON)
			if dErr != nil {
				panic(http.ErrAbortHandler)
			}
			for _, row := range rows {
				rowBuf.Reset()
				rowBuf.WriteByte('{')
				wroteField := false
				for i := range colNames {
					if i >= len(row) {
						continue
					}
					if wroteField {
						rowBuf.WriteByte(',')
					}
					wroteField = true
					rowBuf.Write(encodedKeys[i])
					rowBuf.WriteByte(':')
					if mErr := appendCompactJSONValue(&rowBuf, row[i]); mErr != nil {
						panic(http.ErrAbortHandler)
					}
				}
				rowBuf.WriteByte('}')
				if !firstRow {
					if err := bw.WriteByte(','); err != nil {
						panic(http.ErrAbortHandler)
					}
				}
				firstRow = false
				if _, wErr := bw.Write(rowBuf.Bytes()); wErr != nil {
					panic(http.ErrAbortHandler)
				}
			}
		})
		_, _ = bw.WriteString("]}\n")
		if fErr := bw.Flush(); fErr != nil {
			panic(http.ErrAbortHandler)
		}
		return
	}
	sep, ext := ',', "csv"
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	if format == "tsv" {
		sep, ext = '\t', "tsv"
		w.Header().Set("Content-Type", "text/tab-separated-values; charset=utf-8")
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.%s"`, opID, ext))
	bw := bufio.NewWriterSize(w, 32*1024)
	cw := csv.NewWriter(bw)
	cw.Comma = sep
	hdr := make([]string, len(colNames))
	for i, n := range colNames {
		hdr[i] = SanitizeFormulaCell(n)
	}
	_ = cw.Write(hdr)
	rec := make([]string, len(colNames))
	s.forEachResultPageBatch(firstBatch, fetchNext, func(pg store.ResultPage) {
		rows, dErr := decodeCompactRows(pg.RowsJSON)
		if dErr != nil {
			panic(http.ErrAbortHandler)
		}
		for _, row := range rows {
			for i := range colNames {
				if i < len(row) && row[i] != nil {
					rec[i] = SanitizeFormulaCell(formatExportCell(row[i]))
				} else {
					rec[i] = ""
				}
			}
			_ = cw.Write(rec)
		}
	})
	cw.Flush()
	if cw.Error() != nil {
		panic(http.ErrAbortHandler)
	}
	if fErr := bw.Flush(); fErr != nil {
		panic(http.ErrAbortHandler)
	}
}

func appendCompactJSONValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case json.Number:
		s := x.String()
		if s == "" {
			buf.WriteString("null")
		} else {
			buf.WriteString(s)
		}
		return nil
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		for i := 0; i < len(x); i++ {
			b := x[i]
			if b < 0x20 || b == '"' || b == '\\' || b == '<' || b == '>' || b == '&' || b >= 0x80 {
				raw, err := json.Marshal(x)
				if err != nil {
					return err
				}
				buf.Write(raw)
				return nil
			}
		}
		buf.WriteByte('"')
		buf.WriteString(x)
		buf.WriteByte('"')
		return nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(raw)
		return nil
	}
}

func formatExportCell(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprint(v)
	}
}

func (s *Server) forEachResultPageBatch(firstBatch []store.ResultPage, fetchNext func(int) ([]store.ResultPage, error), fn func(store.ResultPage)) {
	pages := firstBatch
	for {
		for _, pg := range pages {
			fn(pg)
		}
		if len(pages) < 64 {
			break
		}
		nextPage := pages[len(pages)-1].PageIndex + 1
		var err error
		pages, err = fetchNext(nextPage)
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		if len(pages) == 0 {
			break
		}
	}
}

type opIDReq struct {
	OperationID string `json:"operationId"`
}

func (s *Server) handleResolve(w http.ResponseWriter, _ *http.Request, body opIDReq) {
	if err := guard.ValidateOperationID(body.OperationID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	op, err := s.Exec.ResolveOperation(body.OperationID)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "operation": op})
}

func (s *Server) handleOperationPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opID := q.Get("operationId")
	if err := guard.ValidateOperationID(opID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	stmtIdx, err := parseOptionalNonNegInt(q, "statementIndex", 0)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	pageIdx, err := parseOptionalNonNegInt(q, "page", 0)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	count, err := parseOptionalNonNegInt(q, "count", 1)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	format := strings.TrimSpace(q.Get("format"))
	if count <= 0 {
		count = 1
	}
	if format == "" {
		format = engine.DefaultFormat
	}
	if format != engine.DefaultFormat && format != engine.CompactFormat {
		writeAppErr(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("format 仅支持 default / compact，收到: %q", format), 2))
		return
	}
	rec := s.Exec.Page(opID, stmtIdx, pageIdx, count, format)
	writeReceiptEnvelope(w, isSuccessState(rec.State), rec)
}

func (s *Server) handleOperationCancel(w http.ResponseWriter, r *http.Request, body opIDReq) {
	if err := guard.ValidateOperationID(body.OperationID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rec := s.Exec.Cancel(r.Context(), body.OperationID)
	writeReceiptEnvelope(w, isSuccessState(rec.State) || rec.State == apperr.StateQueryCancelled, rec)
}

type commitOpReq struct {
	OperationID string `json:"operationId"`
	ServerID    string `json:"serverId"`
	Database    string `json:"database"`
}

func (s *Server) handleOperationCommit(w http.ResponseWriter, r *http.Request, body commitOpReq) {
	if err := guard.ValidateOperationID(body.OperationID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	srvID, dbName := strings.TrimSpace(body.ServerID), strings.TrimSpace(body.Database)
	if srvID == "" || dbName == "" {
		if op, err := s.Exec.Store.GetOperation(body.OperationID); err == nil && op != nil {
			if srvID == "" {
				srvID = op.ServerID
			}
			if dbName == "" {
				dbName = op.DBName
			}
		}
	}
	rec := s.Exec.CommitExec(r.Context(), engine.ExecOptions{
		OperationID:     body.OperationID,
		ServerIDOrAlias: srvID,
		Database:        dbName,
		CallerSource:    engine.CallerSourceUI,
	})
	writeReceiptEnvelope(w, rec.State == apperr.StateCommitted || rec.State == apperr.StateDDLApplied, rec)
}

type rejectOpReq struct {
	OperationID string `json:"operationId"`
	Reason      string `json:"reason"`
}

func (s *Server) handleOperationReject(w http.ResponseWriter, _ *http.Request, body rejectOpReq) {
	if err := guard.ValidateOperationID(body.OperationID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	op, err := s.Exec.RejectOperation(body.OperationID, body.Reason)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "operation": op})
}

func writeReceiptEnvelope(w http.ResponseWriter, ok bool, rec apperr.Receipt) {
	resp := map[string]any{"ok": ok, "receipt": rec}
	if !ok {
		if rec.Message != "" {
			resp["message"] = apperr.SanitizeMessage(rec.Message)
		}
		if rec.ErrorCode != "" {
			resp["errorCode"] = rec.ErrorCode
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func isSuccessState(state string) bool {
	switch state {
	case apperr.StateValidated, apperr.StateQuerySucceeded, apperr.StateQueryPartial, apperr.StateCommitted, apperr.StateDDLApplied:
		return true
	default:
		return false
	}
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, _ *http.Request) {
	res, err := s.Exec.Store.VerifyAuditChainFull()
	if err != nil {
		writeAppErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auditChain": res})
}

func (s *Server) handleAuditEntries(w http.ResponseWriter, r *http.Request) {
	limit, err := parseOptionalNonNegInt(r.URL.Query(), "limit", 0)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	entries, err := s.Exec.Store.ListAuditEntries(limit)
	if err != nil {
		writeAppErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entries": entries})
}

func (s *Server) handleDoctor(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "doctor": s.Exec.Doctor()})
}

func (s *Server) handleCompact(w http.ResponseWriter, _ *http.Request, body struct {
	Days *int `json:"days"`
}) {
	days := 7
	if body.Days != nil {
		days = *body.Days
	}
	res, err := s.Exec.Compact(days, false)
	if err != nil {
		status := http.StatusInternalServerError
		var ae *apperr.AppError
		if errors.As(err, &ae) && ae.Code == apperr.CodeInvalidArgument {
			status = http.StatusBadRequest
		}
		writeAppErr(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "compactedPages": res.CompactedPages, "before": res.Before})
}

func writeProjectErr(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	var ae *apperr.AppError
	if errors.As(err, &ae) && (ae.Code == apperr.CodeInvalidArgument || ae.Code == apperr.CodePrivateRootInvalid) {
		status = http.StatusBadRequest
	}
	writeAppErr(w, status, err)
}

func (s *Server) handleProjects(w http.ResponseWriter, _ *http.Request) {
	res, err := ListProjectsAndSkills(s.Exec.Store, s.Exec.Home)
	if err != nil {
		writeAppErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleProjectSync(w http.ResponseWriter, _ *http.Request, req ProjectSyncRequest) {
	res, err := SyncProjectWithSkills(s.Exec, s.Exec.Home, req)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleProjectsSyncGlobal(w http.ResponseWriter, _ *http.Request, body struct {
	Clients []string `json:"clients"`
}) {
	res, err := SyncGlobalSkills(body.Clients)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleProjectsRollbackRules(w http.ResponseWriter, _ *http.Request, body struct {
	ProjectRoot  string `json:"projectRoot"`
	RuleFileName string `json:"ruleFileName"`
}) {
	res, err := RollbackProjectRules(s.Exec.Home, body.ProjectRoot, body.RuleFileName)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleProjectsRemove(w http.ResponseWriter, _ *http.Request, body struct {
	ProjectRoot string `json:"projectRoot"`
}) {
	if strings.TrimSpace(body.ProjectRoot) == "" {
		writeAppErr(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "projectRoot 不能为空", 2))
		return
	}
	if err := RemoveManagedProject(s.Exec, body.ProjectRoot); err != nil {
		writeProjectErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "shuttingDown": true})
	go func() { time.Sleep(50 * time.Millisecond); _ = s.Close() }()
}

func parseCompactDays(raw string) (int, error) {
	if raw == "" {
		return 7, nil
	}
	d, err := strconv.Atoi(raw)
	if err != nil || d < 0 || d > engine.MaxCompactDays {
		return 0, fmt.Errorf("days 必须在 0 到 %d 之间", engine.MaxCompactDays)
	}
	return d, nil
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "message": apperr.SanitizeMessage(msg)})
}

func writeAppErr(w http.ResponseWriter, fallbackStatus int, err error) {
	ae := apperr.AsAppError(err)
	status := fallbackStatus
	switch ae.Code {
	case apperr.CodeServerNotFound, apperr.CodeOperationNotFound:
		status = http.StatusNotFound
	case apperr.CodeInvalidArgument, apperr.CodeSQLSyntaxInvalid, apperr.CodeInputBudget, apperr.CodePagesExpired:
		status = http.StatusBadRequest
	case apperr.CodePolicyRejected:
		status = http.StatusForbidden
	case apperr.CodeConnectionFailed, apperr.CodeCredentialUnavailable, apperr.CodeEgressPathUnavailable, apperr.CodeEgressPathMismatch:
		status = http.StatusBadGateway
	case apperr.CodeAuditChainBroken, apperr.CodeWriteTargetPending:
		status = http.StatusConflict
	case apperr.CodeInternalError:
		status = http.StatusInternalServerError
	}
	payload := map[string]any{
		"ok":      false,
		"message": apperr.SanitizeMessage(ae.Message),
	}
	if ae.Code != "" {
		payload["errorCode"] = ae.Code
	}
	if ae.NextAction != "" {
		payload["nextAction"] = ae.NextAction
	}
	writeJSON(w, status, payload)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func randomHex(bytesLen int) string {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand.Read failed: %v", err))
	}
	return hex.EncodeToString(b)
}

func safeEqual(a, b string) bool {
	return len(a) > 0 && len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

type RenderReportRequest struct {
	OperationIDs []string            `json:"operationIds,omitempty"`
	Datasets     []viz.DatasetSource `json:"datasets,omitempty"`
	ViewSpec     *viz.ViewSpec       `json:"viewSpec,omitempty"`
	RelationName string              `json:"relationName,omitempty"`
	MaxRows      int                 `json:"maxRows,omitempty"`
	Redact       *bool               `json:"redact,omitempty"`
}

func (s *Server) handleRelationsList(w http.ResponseWriter, _ *http.Request) {
	names, err := s.Exec.ListRelations()
	if err != nil {
		writeAppErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "names": names})
}

func (s *Server) toEngineReportReq(body RenderReportRequest) (engine.ReportRequest, error) {
	var spec viz.ViewSpec
	if body.ViewSpec != nil {
		spec = *body.ViewSpec
	}
	var rel *viz.RelationsConfig
	if name := strings.TrimSpace(body.RelationName); name != "" {
		loaded, err := s.Exec.LoadRelation(name)
		if err != nil {
			return engine.ReportRequest{}, err
		}
		rel = loaded
	}
	return engine.ReportRequest{
		CallerSource:  engine.CallerSourceUI,
		OperationRefs: body.OperationIDs,
		Datasets:      body.Datasets,
		ViewSpec:      spec,
		Relations:     rel,
		MaxRows:       body.MaxRows,
		Redact:        body.Redact,
		WriteFile:     false,
	}, nil
}

func (s *Server) handleReportRender(w http.ResponseWriter, r *http.Request, body RenderReportRequest) {
	req, err := s.toEngineReportReq(body)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.Exec.BuildReport(r.Context(), req)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": res.Contract})
}

func (s *Server) handleReportDownload(w http.ResponseWriter, r *http.Request, body RenderReportRequest) {
	req, err := s.toEngineReportReq(body)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.Exec.RenderHTMLReport(r.Context(), req)
	if err != nil {
		writeAppErr(w, http.StatusBadRequest, err)
		return
	}
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="report.html"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.HTML)
}
