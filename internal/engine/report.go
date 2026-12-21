package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/dbcore"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/paths"
	"github.com/lliangcol/agent-db-tool/internal/store"
	"github.com/lliangcol/agent-db-tool/internal/viz"
)

type ReportRequest struct {
	CallerSource   string
	OperationRefs  []string
	Datasets       []viz.DatasetSource
	ViewSpec       viz.ViewSpec
	Relations      *viz.RelationsConfig
	MaxRows        int
	Redact         *bool
	ConfirmNonProd bool
	Stateless      bool
	WriteFile      bool
	OutPath        string
	FileName       string
	Overwrite      bool
}

type ReportSummary struct {
	DatasetCount int  `json:"datasetCount"`
	LinkCount    int  `json:"linkCount"`
	MissingCount int  `json:"missingCount"`
	AnomalyCount int  `json:"anomalyCount"`
	Truncated    bool `json:"truncated"`
}

type ReportResult struct {
	Contract     *viz.ReportContract `json:"contract"`
	HTML         []byte              `json:"-"`
	OutPath      string              `json:"outPath,omitempty"`
	FileName     string              `json:"fileName,omitempty"`
	AuditSkipped bool                `json:"auditSkipped,omitempty"`
	Summary      ReportSummary       `json:"summary"`
}

// ParseOpRef parses "<opId>" or "<opId>:<stmtIdx>".
func ParseOpRef(ref string) (string, int, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return "", 0, apperr.New(apperr.CodeInvalidArgument, "operationId 不能为空", 2)
	}
	opID := trimmed
	stmtIdx := 0
	if colon := strings.LastIndexByte(trimmed, ':'); colon >= 0 {
		opID = strings.TrimSpace(trimmed[:colon])
		idxStr := strings.TrimSpace(trimmed[colon+1:])
		if idxStr == "" {
			return "", 0, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("无效的 statementIndex: %q", ref), 2)
		}
		v, err := strconv.Atoi(idxStr)
		if err != nil || v < 0 {
			return "", 0, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("statementIndex 必须为非负整数: %q", ref), 2)
		}
		stmtIdx = v
	}
	if err := guard.ValidateOperationID(opID); err != nil {
		return "", 0, err
	}
	return opID, stmtIdx, nil
}

func (e *Executor) BuildReport(ctx context.Context, req ReportRequest) (*ReportResult, error) {
	caller := strings.TrimSpace(req.CallerSource)
	if caller == "" {
		caller = CallerSourceCLI
	}
	spec := req.ViewSpec
	if req.Relations != nil {
		viz.MergeRelationsConfig(&spec, req.Relations)
	}
	if req.MaxRows != 0 {
		spec.MaxRows = req.MaxRows
	}
	if spec.MaxRows < 0 || spec.MaxRows > viz.HardMaxRows {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("maxRows 必须在 1..%d 之间", viz.HardMaxRows), 2)
	}
	maxRows := spec.MaxRows
	if maxRows == 0 {
		maxRows = viz.DefaultMaxRows
	}

	hasTopSources := len(req.OperationRefs) > 0 || len(req.Datasets) > 0
	hasSpecSources := len(spec.Datasets) > 0
	if hasTopSources && hasSpecSources {
		return nil, apperr.New(apperr.CodeInvalidArgument, "顶层 operationIds/datasets 与 viewSpec.datasets 互斥，不能同时指定", 2)
	}
	if !hasTopSources && !hasSpecSources {
		return nil, apperr.New(apperr.CodeInvalidArgument, "必须提供 operationIds、datasets 或 viewSpec.datasets", 2)
	}

	var sources []viz.DatasetSource
	if hasTopSources {
		for _, ref := range req.OperationRefs {
			opID, stmtIdx, err := ParseOpRef(ref)
			if err != nil {
				return nil, err
			}
			sources = append(sources, viz.DatasetSource{
				OperationID:    opID,
				StatementIndex: stmtIdx,
			})
		}
		sources = append(sources, req.Datasets...)
	} else {
		sources = spec.Datasets
	}

	autoAlias := make([]bool, len(sources))
	for i := range sources {
		if strings.TrimSpace(sources[i].Alias) == "" {
			autoAlias[i] = true
		}
	}

	effectiveRedact := true
	if req.Redact != nil {
		effectiveRedact = *req.Redact
	} else if spec.Redact != nil {
		effectiveRedact = *spec.Redact
	}

	var (
		dsInputs      = make([]viz.DatasetInput, 0, len(sources))
		warnings      []string
		opIDs         []string
		serverIDSet   = make(map[string]struct{})
		envSet        = make(map[string]struct{})
		prodLocked    bool
		unknownSource bool
		totalRowsSum  int64
	)

	for _, src := range sources {
		if strings.TrimSpace(src.OperationID) != "" {
			if e.Store == nil {
				return nil, apperr.New(apperr.CodeInvalidArgument, "无状态模式下无法按 operationId 读取历史操作", 2)
			}
			if err := guard.ValidateOperationID(src.OperationID); err != nil {
				return nil, err
			}
			op, firstBatch, fetchNext, cleanup, err := e.Store.BeginExportSnapshot(ctx, src.OperationID, src.StatementIndex, 64)
			if err != nil {
				return nil, err
			}
			di, opProd, opEnv, opWarns, loadErr := loadOpDataset(op, src, firstBatch, fetchNext, maxRows, e.Catalog)
			cleanup()
			if loadErr != nil {
				return nil, loadErr
			}
			warnings = append(warnings, opWarns...)
			if opProd {
				prodLocked = true
			}
			opIDs = append(opIDs, op.OpID)
			if op.ServerID != "" {
				serverIDSet[op.ServerID] = struct{}{}
			}
			if opEnv != "" {
				envSet[opEnv] = struct{}{}
			}
			totalRowsSum += int64(len(di.Source.Rows))
			dsInputs = append(dsInputs, di)
		} else {
			if err := viz.ValidateInlineDataset(&src); err != nil {
				return nil, err
			}
			unknownSource = true
			totalRowsSum += int64(len(src.Rows))
			dsInputs = append(dsInputs, viz.DatasetInput{
				Source:    src,
				TotalRows: int64(len(src.Rows)),
			})
		}
	}

	assignAutoAliases(dsInputs, autoAlias, &spec)

	auditServerID := resolveAuditServerID(serverIDSet)
	if !effectiveRedact {
		var rejectReason string
		if prodLocked {
			rejectReason = "生产/预生产或未知环境操作严禁关闭脱敏（redact=true 硬锁定）"
		} else if unknownSource && (caller == CallerSourceMCP || caller == CallerSourceUI) {
			rejectReason = "MCP/AdminUI 对内联或未知来源数据集强制开启脱敏（redact=true）"
		} else if caller == CallerSourceCLI && (!req.ConfirmNonProd || req.Stateless) {
			rejectReason = "CLI 关闭脱敏须显式传 --i-confirm-non-prod 且不可与 --stateless 联用"
		}
		if rejectReason != "" {
			if e.Store != nil && !req.Stateless {
				detailJSON := marshalReportAuditDetail(caller, opIDs, serverIDSet, envSet, totalRowsSum, effectiveRedact, nil, req.FileName)
				if _, aErr := e.Store.AppendAudit(store.AuditEntry{
					Action:     "report-render",
					ServerID:   auditServerID,
					State:      apperr.StateBlocked,
					ErrorCode:  apperr.CodePolicyRejected,
					DetailJSON: detailJSON,
				}); aErr != nil {
					return nil, apperr.New(apperr.CodeAuditChainBroken, fmt.Sprintf("策略阻断且审计写入失败: %v", aErr), 7)
				}
			}
			return nil, apperr.New(apperr.CodePolicyRejected, rejectReason, 3)
		}
	}

	// Best-effort L2 foreign key collection (same non-empty ServerID only)
	fks := e.collectL2ForeignKeys(ctx, dsInputs, &warnings)

	contract, err := viz.BuildReport(viz.BuildInput{
		Spec:        spec,
		Datasets:    dsInputs,
		ForeignKeys: fks,
		Warnings:    warnings,
		Redact:      effectiveRedact,
	})
	if err != nil {
		return nil, err
	}

	outFileName := strings.TrimSpace(req.FileName)
	if outFileName == "" && req.OutPath != "" {
		outFileName = filepath.Base(req.OutPath)
	}
	auditSkipped := false
	if caller == CallerSourceCLI && req.Stateless && effectiveRedact {
		auditSkipped = true
	} else {
		if e.Store == nil {
			return nil, apperr.New(apperr.CodeInternalError, "报告审计要求本地 Store 可用", 4)
		}
		detailJSON := marshalReportAuditDetail(caller, opIDs, serverIDSet, envSet, totalRowsSum, contract.Redacted, contract.RedactedColumns, outFileName)
		if _, aErr := e.Store.AppendAudit(store.AuditEntry{
			Action:     "report-render",
			ServerID:   auditServerID,
			State:      apperr.StateValidated,
			DetailJSON: detailJSON,
		}); aErr != nil {
			if prodLocked || !effectiveRedact {
				return nil, apperr.New(apperr.CodeAuditChainBroken, fmt.Sprintf("高敏报告审计入链失败（fail-closed）: %v", aErr), 7)
			}
			warnAuditErr("report-render", aErr)
		}
	}

	missingSum := 0
	for _, dm := range contract.DiffMatrices {
		missingSum += dm.MissingCount
	}
	return &ReportResult{
		Contract:     contract,
		FileName:     outFileName,
		AuditSkipped: auditSkipped,
		Summary: ReportSummary{
			DatasetCount: len(contract.Datasets),
			LinkCount:    len(contract.Links),
			MissingCount: missingSum,
			AnomalyCount: len(contract.Anomalies),
			Truncated:    contract.Truncated,
		},
	}, nil
}

func (e *Executor) RenderHTMLReport(ctx context.Context, req ReportRequest) (*ReportResult, error) {
	var targetPath, resolvedFileName string
	if req.WriteFile {
		var err error
		targetPath, resolvedFileName, err = e.resolveReportOutputPath(req.OutPath, req.FileName, req.Overwrite)
		if err != nil {
			return nil, err
		}
		req.FileName = resolvedFileName
	}

	res, err := e.BuildReport(ctx, req)
	if err != nil {
		return nil, err
	}
	htmlBytes, err := viz.RenderHTML(res.Contract)
	if err != nil {
		return nil, err
	}
	res.HTML = htmlBytes

	if req.WriteFile {
		if err := paths.WriteAtomicFile(targetPath, ".agent-db-report-*", htmlBytes, 0o600, apperr.CodeInternalError); err != nil {
			return nil, err
		}
		res.OutPath = targetPath
		res.FileName = resolvedFileName
	}
	return res, nil
}

func (e *Executor) resolveReportOutputPath(outPath, fileName string, overwrite bool) (string, string, error) {
	trimmedOut := strings.TrimSpace(outPath)
	if trimmedOut != "" {
		if err := paths.RejectUNCOrDevicePath(trimmedOut); err != nil {
			return "", "", err
		}
		absOut, err := filepath.Abs(trimmedOut)
		if err != nil {
			return "", "", apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
		}
		if err := paths.RejectUNCOrDevicePath(absOut); err != nil {
			return "", "", err
		}
		if err := paths.RejectSymlinks(absOut); err != nil {
			return "", "", apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
		}
		if paths.IsInsideDir(absOut, e.Home) {
			return "", "", apperr.New(apperr.CodeInvalidArgument, "报告文件路径禁止位于 AGENT_DB_HOME 数据目录内", 2)
		}
		ext := strings.ToLower(filepath.Ext(absOut))
		if ext != ".html" && ext != ".htm" {
			return "", "", apperr.New(apperr.CodeInvalidArgument, "HTML 报告输出路径必须以 .html 或 .htm 结尾", 2)
		}
		if pInfo, pErr := os.Stat(filepath.Dir(absOut)); pErr != nil || !pInfo.IsDir() {
			return "", "", apperr.New(apperr.CodeInvalidArgument, "报告输出父目录不存在", 2)
		}
		if info, lErr := os.Lstat(absOut); lErr == nil {
			if info.IsDir() {
				return "", "", apperr.New(apperr.CodeInvalidArgument, "报告输出路径不能是目录", 2)
			}
			if !overwrite {
				return "", "", apperr.New(apperr.CodeInvalidArgument, "目标报告文件已存在；如需覆盖请显式指定 --overwrite", 2)
			}
		} else if !os.IsNotExist(lErr) {
			return "", "", apperr.New(apperr.CodeInvalidArgument, lErr.Error(), 2)
		}
		return absOut, filepath.Base(absOut), nil
	}

	sandboxDir, err := paths.ResolveReportSandboxDir(e.Home)
	if err != nil {
		return "", "", err
	}
	base := "report"
	if strings.TrimSpace(fileName) != "" {
		validName, err := paths.ValidateSafeFileName(fileName, ".html")
		if err != nil {
			return "", "", err
		}
		base = strings.TrimSuffix(validName, filepath.Ext(validName))
	}
	var rnd [3]byte
	_, _ = rand.Read(rnd[:])
	finalName := fmt.Sprintf("%s-%s-%s.html", base, time.Now().UTC().Format("20060102-150405"), hex.EncodeToString(rnd[:]))
	dst := filepath.Join(sandboxDir, finalName)
	if _, err := os.Lstat(dst); err == nil {
		return "", "", apperr.New(apperr.CodeInternalError, "沙箱报告文件名碰撞，请重试", 4)
	}
	return dst, finalName, nil
}

func loadOpDataset(op *store.Operation, src viz.DatasetSource, firstBatch []store.ResultPage, fetchNext func(int) ([]store.ResultPage, error), maxRows int, cat *catalog.Catalog) (viz.DatasetInput, bool, string, []string, error) {
	if op.Action != "query" {
		return viz.DatasetInput{}, false, "", nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("操作 %s 类型为 %s，仅支持 query 操作生成报告", op.OpID, op.Action), 2)
	}
	if op.State != apperr.StateQuerySucceeded && op.State != apperr.StateQueryPartial {
		return viz.DatasetInput{}, false, "", nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("操作 %s 状态为 %s，仅支持 QUERY_SUCCEEDED/QUERY_PARTIAL", op.OpID, op.State), 2)
	}
	if op.PagesExpired {
		return viz.DatasetInput{}, false, "", nil, apperr.New(apperr.CodePagesExpired, fmt.Sprintf("操作 %s 的结果分页已过期", op.OpID), 3)
	}
	if src.StatementIndex < 0 || src.StatementIndex >= len(op.StmtColumns) {
		return viz.DatasetInput{}, false, "", nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("操作 %s 的 statementIndex=%d 越界（共 %d 条语句）", op.OpID, src.StatementIndex, len(op.StmtColumns)), 2)
	}
	cols := op.StmtColumns[src.StatementIndex]
	if op.Truncated && len(cols) == 0 {
		return viz.DatasetInput{}, false, "", nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("操作 %s 的第 %d 条语句因上游截断未执行", op.OpID, src.StatementIndex), 2)
	}

	var warns []string
	if len(op.StmtColumns) > 1 {
		warns = append(warns, fmt.Sprintf("操作 %s 包含 %d 条语句，当前展示 statementIndex=%d", op.OpID, len(op.StmtColumns), src.StatementIndex))
	}

	vCols := make([]viz.ColumnMeta, len(cols))
	for i, c := range cols {
		vCols[i] = viz.ColumnMeta{Name: c.Name, Type: c.Type}
	}
	ci := viz.BuildColumnIndex(vCols)

	// Precompute exact single-col key sets up to MaxExactIndexKeys while keeping <= maxRows embedded rows
	preKeys := make(map[string]map[string]struct{}, len(ci.Columns))
	preOver := make(map[string]bool, len(ci.Columns))
	preNulls := make(map[string]int, len(ci.Columns))
	for _, c := range ci.Columns {
		preKeys[c.DisplayName] = make(map[string]struct{})
	}

	var embeddedRows [][]any
	var totalRows int64
	batch := firstBatch
	for len(batch) > 0 {
		for _, pg := range batch {
			var pageRows [][]any
			dec := json.NewDecoder(strings.NewReader(pg.RowsJSON))
			dec.UseNumber()
			if err := dec.Decode(&pageRows); err != nil {
				return viz.DatasetInput{}, false, "", nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("解码操作 %s 分页失败: %v", op.OpID, err), 4)
			}
			normRows, _ := apperr.NormalizeJSONNumbers(pageRows, false).([][]any)
			for _, row := range normRows {
				totalRows++
				if len(embeddedRows) < maxRows {
					embeddedRows = append(embeddedRows, row)
				}
				for cIdx, c := range ci.Columns {
					if cIdx >= len(row) {
						preNulls[c.DisplayName]++
						continue
					}
					if k, ok := viz.CanonicalValueKey(row[cIdx]); ok {
						if preOver[c.DisplayName] {
							continue
						}
						set := preKeys[c.DisplayName]
						if _, exists := set[k]; !exists {
							if len(set) >= viz.MaxExactIndexKeys {
								preOver[c.DisplayName] = true
								continue
							}
							set[k] = struct{}{}
						}
					} else {
						preNulls[c.DisplayName]++
					}
				}
			}
		}
		lastPage := batch[len(batch)-1].PageIndex
		var err error
		batch, err = fetchNext(lastPage + 1)
		if err != nil {
			return viz.DatasetInput{}, false, "", nil, err
		}
	}
	if embeddedRows == nil {
		embeddedRows = [][]any{}
	}

	prodLocked := false
	effEnv := strings.TrimSpace(op.Env)
	if (catalog.ServerSpec{Env: effEnv}).IsProdLike() {
		prodLocked = true
	}
	if cat != nil && op.ServerID != "" {
		if srv, err := cat.Get(op.ServerID); err == nil && srv != nil {
			if srv.IsProdLike() {
				prodLocked = true
			}
			if effEnv == "" {
				effEnv = srv.Env
			}
		} else if effEnv == "" {
			prodLocked = true
		}
	} else if effEnv == "" {
		prodLocked = true
	}

	outSrc := src
	outSrc.Columns = vCols
	outSrc.Rows = embeddedRows
	if strings.TrimSpace(outSrc.Table) == "" {
		outSrc.Table = inferPrimaryTableFromSQL(op.SQLText)
	}
	if strings.TrimSpace(outSrc.TimeCol) == "" {
		outSrc.TimeCol = inferTimeColFromColumns(vCols)
	}

	return viz.DatasetInput{
		Source:            outSrc,
		ServerID:          op.ServerID,
		DBName:            op.DBName,
		Env:               effEnv,
		TotalRows:         totalRows,
		TruncatedUpstream: op.Truncated,
		PrecomputedKeys:   preKeys,
		PrecomputedOver:   preOver,
		PrecomputedNulls:  preNulls,
	}, prodLocked, effEnv, warns, nil
}

var l2FKInspectTimeout = 3 * time.Second

func (e *Executor) collectL2ForeignKeys(ctx context.Context, dsInputs []viz.DatasetInput, warnings *[]string) []viz.ForeignKey {
	if e.Core == nil {
		return nil
	}
	return collectL2ForeignKeysWith(ctx, dsInputs, warnings, e.Core.InspectSchema)
}

func collectL2ForeignKeysWith(
	ctx context.Context,
	dsInputs []viz.DatasetInput,
	warnings *[]string,
	inspect func(context.Context, InspectOptions) (map[string]any, error),
) []viz.ForeignKey {
	if inspect == nil || len(dsInputs) < 2 {
		return nil
	}
	srvCounts := make(map[string]int, len(dsInputs))
	for _, di := range dsInputs {
		if di.ServerID == "" || di.Source.Table == "" {
			continue
		}
		if _, tbl := splitTableRef(di.Source.Table); tbl == "" {
			continue
		}
		srvCounts[di.ServerID]++
	}
	type tblReq struct {
		srvID, db, tbl string
	}
	seen := make(map[tblReq]struct{})
	failedSrv := make(map[string]bool)
	var out []viz.ForeignKey
	for _, di := range dsInputs {
		if di.ServerID == "" || srvCounts[di.ServerID] < 2 || failedSrv[di.ServerID] || di.Source.Table == "" {
			continue
		}
		db, tbl := splitTableRef(di.Source.Table)
		if tbl == "" {
			continue
		}
		if db == "" {
			db = di.DBName
		}
		req := tblReq{srvID: di.ServerID, db: db, tbl: tbl}
		if _, ok := seen[req]; ok {
			continue
		}
		seen[req] = struct{}{}
		callCtx, cancel := context.WithTimeout(ctx, l2FKInspectTimeout)
		res, err := inspect(callCtx, InspectOptions{
			ServerIDOrAlias: di.ServerID,
			Database:        db,
			Table:           tbl,
			Detail:          InspectDetailFull,
		})
		cancel()
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("L2 外键采集跳过（%s.%s）: %s", db, tbl, apperr.SanitizeMessage(err.Error())))
			if ae := apperr.AsAppError(err); ae.Code == apperr.CodeConnectionFailed || ae.Code == apperr.CodeQueryCancelled || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				failedSrv[di.ServerID] = true
			}
			continue
		}
		matches, _ := res["matches"].([]dbcore.TableDesc)
		for _, m := range matches {
			for _, fk := range m.ForeignKeys {
				out = append(out, viz.ForeignKey{
					ServerID:          di.ServerID,
					Schema:            m.Database,
					Table:             m.Table,
					ConstraintName:    fk.ConstraintName,
					Columns:           fk.Columns,
					ReferencedSchema:  fk.ReferencedSchema,
					ReferencedTable:   fk.ReferencedTable,
					ReferencedColumns: fk.ReferencedColumns,
				})
			}
		}
	}
	return out
}

func splitTableRef(ref string) (string, string) {
	if idx := strings.IndexByte(ref, '.'); idx >= 0 {
		return strings.TrimSpace(ref[:idx]), strings.TrimSpace(ref[idx+1:])
	}
	return "", strings.TrimSpace(ref)
}

func resolveAuditServerID(serverIDs map[string]struct{}) string {
	if len(serverIDs) == 0 {
		return ""
	}
	if len(serverIDs) == 1 {
		for k := range serverIDs {
			return k
		}
	}
	return "multi"
}

func marshalReportAuditDetail(caller string, opIDs []string, serverIDSet, envSet map[string]struct{}, rowCount int64, redacted bool, redactedCols []string, outFileName string) string {
	srvs := make([]string, 0, len(serverIDSet))
	for k := range serverIDSet {
		srvs = append(srvs, k)
	}
	envs := make([]string, 0, len(envSet))
	for k := range envSet {
		envs = append(envs, k)
	}
	b, _ := json.Marshal(map[string]any{
		"callerSource": caller,
		"opIds":        opIDs,
		"serverIds":    srvs,
		"envs":         envs,
		"rowCount":     rowCount,
		"redacted":     redacted,
		"redactedCols": redactedCols,
		"outFileName":  outFileName,
	})
	return string(b)
}

// RenderReportForMCP implements mcp.ReportRenderer without coupling internal/mcp to internal/engine.
func (e *Executor) RenderReportForMCP(ctx context.Context, args map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("参数序列化失败: %v", err), 2)
	}
	var in struct {
		OperationIDs []string            `json:"operationIds"`
		Datasets     []viz.DatasetSource `json:"datasets"`
		ViewSpec     viz.ViewSpec        `json:"viewSpec"`
		FileName     string              `json:"fileName"`
		MaxRows      int                 `json:"maxRows"`
		Redact       *bool               `json:"redact"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&in); err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("解析 db_render_report 参数失败: %v", err), 2)
	}
	res, err := e.RenderHTMLReport(ctx, ReportRequest{
		CallerSource:  CallerSourceMCP,
		OperationRefs: in.OperationIDs,
		Datasets:      in.Datasets,
		ViewSpec:      in.ViewSpec,
		MaxRows:       in.MaxRows,
		Redact:        in.Redact,
		WriteFile:     true,
		FileName:      in.FileName,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"path":            res.OutPath,
		"fileName":        res.FileName,
		"summary":         res.Summary,
		"redacted":        res.Contract.Redacted,
		"redactedColumns": res.Contract.RedactedColumns,
		"truncated":       res.Contract.Truncated,
		"warnings":        res.Contract.Warnings,
	}, nil
}

var (
	sqlBlockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	sqlLineCommentRe  = regexp.MustCompile(`(?m)(?:--|#)[^\r\n]*`)
	sqlFromTableRe    = regexp.MustCompile("(?i)\\bFROM\\s+(?:`?([A-Za-z_][A-Za-z0-9_$]*)`?\\.)?`?([A-Za-z_][A-Za-z0-9_$]*)`?")
)

func inferPrimaryTableFromSQL(sqlText string) string {
	cleaned := sqlBlockCommentRe.ReplaceAllString(sqlText, " ")
	cleaned = sqlLineCommentRe.ReplaceAllString(cleaned, " ")
	m := sqlFromTableRe.FindStringSubmatch(cleaned)
	if len(m) < 3 {
		return ""
	}
	schema := strings.TrimSpace(m[1])
	table := strings.TrimSpace(m[2])
	if table == "" {
		return ""
	}
	if schema != "" {
		return schema + "." + table
	}
	return table
}

func inferTimeColFromColumns(cols []viz.ColumnMeta) string {
	preferred := []string{"created_at", "paid_at", "occurred_at", "event_time", "updated_at", "timestamp", "ts"}
	isDateTime := func(typ string) bool {
		u := strings.ToUpper(strings.TrimSpace(typ))
		if idx := strings.IndexByte(u, '('); idx > 0 {
			u = u[:idx]
		}
		return u == "DATETIME" || u == "TIMESTAMP"
	}
	isDate := func(typ string) bool {
		u := strings.ToUpper(strings.TrimSpace(typ))
		if idx := strings.IndexByte(u, '('); idx > 0 {
			u = u[:idx]
		}
		return u == "DATE"
	}
	for _, pref := range preferred {
		for _, c := range cols {
			if (isDateTime(c.Type) || isDate(c.Type)) && strings.EqualFold(c.Name, pref) {
				return c.Name
			}
		}
	}
	for _, c := range cols {
		if isDateTime(c.Type) {
			return c.Name
		}
	}
	for _, c := range cols {
		if isDate(c.Type) {
			return c.Name
		}
	}
	return ""
}

func assignAutoAliases(dsInputs []viz.DatasetInput, autoAlias []bool, spec *viz.ViewSpec) {
	referenced := make(map[string]struct{})
	if spec != nil {
		for _, l := range spec.Links {
			referenced[l.From] = struct{}{}
			referenced[l.To] = struct{}{}
		}
		for _, r := range spec.AnomalyRules {
			referenced[r.Dataset] = struct{}{}
		}
		for _, f := range spec.FoldRules {
			referenced[f.Dataset] = struct{}{}
		}
		for k := range spec.Dicts {
			if dot := strings.IndexByte(k, '.'); dot > 0 {
				referenced[k[:dot]] = struct{}{}
			}
		}
	}
	used := make(map[string]struct{}, len(dsInputs))
	for i := range dsInputs {
		if !autoAlias[i] && strings.TrimSpace(dsInputs[i].Source.Alias) != "" {
			used[dsInputs[i].Source.Alias] = struct{}{}
		}
	}
	for i := range dsInputs {
		if !autoAlias[i] {
			continue
		}
		fallback := fmt.Sprintf("ds_%d", i)
		candidate := fallback
		if _, keepFallback := referenced[fallback]; !keepFallback {
			_, tbl := splitTableRef(dsInputs[i].Source.Table)
			if tbl != "" {
				candidate = tbl
			}
		}
		alias := candidate
		if _, exists := used[alias]; exists {
			for n := 2; ; n++ {
				try := fmt.Sprintf("%s_%d", candidate, n)
				if _, taken := used[try]; !taken {
					alias = try
					break
				}
			}
		}
		used[alias] = struct{}{}
		dsInputs[i].Source.Alias = alias
	}
}
