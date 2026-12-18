package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

const (
	insertOpSQL = `INSERT INTO operations (op_id, server_id, server_alias, db_name, action, state, pages_expired, updated_at, meta_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	upsertOpSQL = `INSERT INTO operations (op_id, server_id, server_alias, db_name, action, state, pages_expired, updated_at, meta_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(op_id) DO UPDATE SET
server_alias=excluded.server_alias, state=excluded.state, pages_expired=excluded.pages_expired, updated_at=excluded.updated_at, meta_json=excluded.meta_json`
)

func encodeOp(op *Operation) (string, error) {
	b, err := json.Marshal(op)
	if err != nil {
		return "", apperr.New(apperr.CodeInternalError, fmt.Sprintf("序列化操作元数据失败: %v", err), 4)
	}
	return string(b), nil
}

func decodeOp(opID, serverID, serverAlias, dbName, action, state string, pagesExpired int, updatedAt, metaJSON string) Operation {
	var op Operation
	if metaJSON != "" {
		dec := json.NewDecoder(strings.NewReader(metaJSON))
		dec.UseNumber()
		if err := dec.Decode(&op); err != nil {
			fmt.Fprintf(os.Stderr, "[agent-db] warning: decode operation %s meta_json failed: %v\n", opID, err)
		}
		if len(op.Params) > 0 {
			op.Params, _ = apperr.NormalizeJSONNumbers(op.Params, true).([]any)
		}
		if len(op.Verification) > 0 {
			op.Verification, _ = apperr.NormalizeJSONNumbers(op.Verification, false).(map[string]any)
		}
	}
	op.OpID, op.ServerID, op.ServerAlias, op.DBName = opID, serverID, serverAlias, dbName
	op.Action, op.State, op.PagesExpired, op.UpdatedAt = action, state, pagesExpired != 0, updatedAt
	return op
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func prepareOpForWrite(op *Operation) {
	now := time.Now().UTC().Format(apperr.TSFormat)
	if op.StartedAt == "" {
		op.StartedAt = now
	}
	if op.OwnerPID == os.Getpid() && op.OwnerStartedAt == 0 {
		op.OwnerStartedAt = CurrentProcessStartTime()
	}
	op.UpdatedAt = now
}

func mapOpWriteErr(err error) error {
	if strings.Contains(err.Error(), "idx_operations_target_pending") || strings.Contains(err.Error(), "UNIQUE") {
		return apperr.New(apperr.CodeWriteTargetPending, "目标库存在未决写入或操作 ID 冲突", 3)
	}
	return apperr.New(apperr.CodeInternalError, err.Error(), 4)
}

func (s *Store) InsertOperation(op Operation) error {
	prepareOpForWrite(&op)
	metaJSON, err := encodeOp(&op)
	if err != nil {
		return err
	}
	if _, err := s.writeDB.Exec(insertOpSQL, op.OpID, op.ServerID, op.ServerAlias, op.DBName, op.Action, op.State, boolToInt(op.PagesExpired), op.UpdatedAt, metaJSON); err != nil {
		return mapOpWriteErr(err)
	}
	return nil
}

func (s *Store) SaveOperation(op Operation) error {
	prepareOpForWrite(&op)
	metaJSON, err := encodeOp(&op)
	if err != nil {
		return err
	}
	if _, err := s.writeDB.Exec(upsertOpSQL, op.OpID, op.ServerID, op.ServerAlias, op.DBName, op.Action, op.State, boolToInt(op.PagesExpired), op.UpdatedAt, metaJSON); err != nil {
		return mapOpWriteErr(err)
	}
	return nil
}

// InsertOperationWithAudit atomically inserts an operation and appends its audit entry in one transaction.
func (s *Store) InsertOperationWithAudit(op Operation, audit AuditEntry) error {
	return s.execOpWithAudit(insertOpSQL, op, audit)
}

// SaveExecTerminalFromInFlight atomically persists terminal exec state only if the operation is still IN_FLIGHT.
func (s *Store) SaveExecTerminalFromInFlight(op Operation, audit AuditEntry) (bool, error) {
	prepareOpForWrite(&op)
	metaJSON, err := encodeOp(&op)
	if err != nil {
		return false, err
	}
	updated := false
	err = s.withAuditedTx(context.Background(), func(tx *sql.Tx, appendAudit func(AuditEntry) (AuditEntry, error)) (bool, error) {
		res, err := tx.Exec(`UPDATE operations SET server_alias = ?, pages_expired = ?, state = ?, updated_at = ?, meta_json = ? WHERE op_id = ? AND state = ?`,
			op.ServerAlias, boolToInt(op.PagesExpired), op.State, op.UpdatedAt, metaJSON, op.OpID, apperr.StateInFlight)
		if err != nil {
			return false, mapOpWriteErr(err)
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			if audit.Action != "" {
				lateAudit := audit
				lateAudit.Action = "exec-late-terminal"
				if strings.TrimSpace(lateAudit.DetailJSON) == "" {
					lateAudit.DetailJSON = `{"overriddenByResolve":true}`
				}
				if _, aErr := appendAudit(lateAudit); aErr != nil {
					return false, aErr
				}
				return true, nil
			}
			return false, nil
		}
		updated = true
		if audit.Action != "" {
			if _, aErr := appendAudit(audit); aErr != nil {
				return false, aErr
			}
		}
		return true, nil
	})
	if err != nil {
		return false, err
	}
	return updated, nil
}

func (s *Store) execOpWithAudit(stmtSQL string, op Operation, audit AuditEntry) error {
	prepareOpForWrite(&op)
	metaJSON, err := encodeOp(&op)
	if err != nil {
		return err
	}
	return s.withAuditedTx(context.Background(), func(tx *sql.Tx, appendAudit func(AuditEntry) (AuditEntry, error)) (bool, error) {
		if _, err := tx.Exec(stmtSQL, op.OpID, op.ServerID, op.ServerAlias, op.DBName, op.Action, op.State, boolToInt(op.PagesExpired), op.UpdatedAt, metaJSON); err != nil {
			return false, mapOpWriteErr(err)
		}
		if audit.Action != "" {
			if _, err := appendAudit(audit); err != nil {
				return false, err
			}
		}
		return true, nil
	})
}

func (s *Store) ReconcileStaleInFlight() {
	if s == nil || s.readDB == nil || s.writeDB == nil {
		return
	}
	rows, err := s.readDB.Query(`SELECT op_id, server_id, server_alias, db_name, action, state, pages_expired, updated_at, meta_json FROM operations WHERE state = ?`, apperr.StateInFlight)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent-db] warning: reconcile query failed: %v\n", err)
		return
	}
	var stale []Operation
	for rows.Next() {
		var opID, srvID, srvAlias, dbN, act, st, upd, metaJSON string
		var exp int
		if sErr := rows.Scan(&opID, &srvID, &srvAlias, &dbN, &act, &st, &exp, &upd, &metaJSON); sErr != nil {
			fmt.Fprintf(os.Stderr, "[agent-db] warning: reconcile scan failed: %v\n", sErr)
			continue
		}
		op := decodeOp(opID, srvID, srvAlias, dbN, act, st, exp, upd, metaJSON)
		if op.OwnerPID > 0 && (op.OwnerPID != os.Getpid() || op.OwnerStartedAt > 0) && !isProcessOwnerAlive(op.OwnerPID, op.OwnerStartedAt) {
			stale = append(stale, op)
		}
	}
	_ = rows.Close()
	for _, cand := range stale {
		s.reconcileOneStale(cand.OpID)
	}
}

func (s *Store) reconcileOneStale(opID string) {
	err := s.withAuditedTx(context.Background(), func(tx *sql.Tx, appendAudit func(AuditEntry) (AuditEntry, error)) (bool, error) {
		op, err := getOperationTx(tx, opID)
		if err != nil || op.State != apperr.StateInFlight || op.OwnerPID <= 0 || isProcessOwnerAlive(op.OwnerPID, op.OwnerStartedAt) {
			return false, nil
		}
		now := time.Now().UTC().Format(apperr.TSFormat)
		op.UpdatedAt = now
		if op.Action == "exec" {
			op.State = apperr.StateOutcomeUnknown
			op.ExecutionOutcome = "unknown"
			op.TransactionOutcome = "unknown"
			op.ErrorCode = apperr.CodeOutcomeUnknown
			op.Message = fmt.Sprintf("持有写锁的进程 (PID %d) 已异常退出，事务结果未知", op.OwnerPID)
			op.NextAction = apperr.DefaultNextAction(apperr.CodeOutcomeUnknown)
			if _, aErr := appendAudit(AuditEntry{
				Action: "reconcile-stale", OpID: op.OpID, ServerID: op.ServerID,
				DBName: op.DBName, State: op.State, ErrorCode: op.ErrorCode, SQLSha256: op.SQLSha256,
			}); aErr != nil {
				fmt.Fprintf(os.Stderr, "[agent-db] warning: reconcile audit (%s) failed: %v\n", opID, aErr)
				return false, nil
			}
		} else {
			if _, dErr := tx.Exec(`DELETE FROM result_pages WHERE op_id = ?`, op.OpID); dErr != nil {
				fmt.Fprintf(os.Stderr, "[agent-db] warning: reconcile cleanup pages (%s) failed: %v\n", opID, dErr)
				return false, nil
			}
			op.State = apperr.StateQueryFailed
			op.ExecutionOutcome = "failed"
			op.ErrorCode = apperr.CodeQueryCancelled
			op.Message = fmt.Sprintf("查询进程 (PID %d) 已异常退出", op.OwnerPID)
		}
		metaJSON, mErr := encodeOp(op)
		if mErr != nil {
			fmt.Fprintf(os.Stderr, "[agent-db] warning: reconcile encode (%s) failed: %v\n", opID, mErr)
			return false, nil
		}
		res, err := tx.Exec(`UPDATE operations SET state = ?, updated_at = ?, meta_json = ? WHERE op_id = ? AND state = ?`, op.State, now, metaJSON, op.OpID, apperr.StateInFlight)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[agent-db] warning: reconcile update (%s) failed: %v\n", opID, err)
			return false, nil
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agent-db] warning: reconcile tx (%s) failed: %v\n", opID, err)
	}
}

func (s *Store) TransitionPlannedToInFlight(opID, serverID, dbName string, pid int, connID int64, endpointAddr string) (*Operation, error) {
	s.ReconcileStaleInFlight()
	tx, err := s.writeDB.BeginTx(context.Background(), nil)
	if err != nil {
		return nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	defer func() { _ = tx.Rollback() }()
	op, err := getOperationTx(tx, opID)
	if err != nil {
		return nil, err
	}
	if op.Action != "exec" || op.ServerID != serverID || op.DBName != dbName {
		return nil, apperr.New(apperr.CodePlanStale, "操作 ID 对应的目标服务器或库名与预览计划不一致", 3)
	}
	if op.State != apperr.StatePlanned {
		if op.State == apperr.StateInFlight || op.State == apperr.StateOutcomeUnknown {
			return nil, apperr.New(apperr.CodeOutcomeUnknown, "该写操作已处于在途或未知状态，禁止重放", 6)
		}
		return op, nil
	}
	now := time.Now().UTC().Format(apperr.TSFormat)
	ownerStarted := int64(0)
	if pid == os.Getpid() {
		ownerStarted = CurrentProcessStartTime()
	}
	op.State, op.ExecutionOutcome, op.TransactionOutcome, op.OwnerPID, op.OwnerStartedAt, op.ConnID, op.EndpointAddr, op.UpdatedAt = apperr.StateInFlight, "unknown", "unknown", pid, ownerStarted, connID, endpointAddr, now
	metaJSON, err := encodeOp(op)
	if err != nil {
		return nil, err
	}
	res, err := tx.Exec(`UPDATE operations SET state = ?, updated_at = ?, meta_json = ? WHERE op_id = ? AND state = ?`, apperr.StateInFlight, now, metaJSON, opID, apperr.StatePlanned)
	if err != nil {
		if strings.Contains(err.Error(), "idx_operations_target_pending") || strings.Contains(err.Error(), "UNIQUE") {
			return nil, apperr.New(apperr.CodeWriteTargetPending, "同一目标库存在未决写入（IN_FLIGHT 或 OUTCOME_UNKNOWN）", 3)
		}
		return nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, apperr.New(apperr.CodePlanStale, "操作状态已发生变化，禁止并发重放", 3)
	}
	if err := tx.Commit(); err != nil {
		return nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	return op, nil
}

func (s *Store) GetOperation(opID string) (*Operation, error) {
	s.ReconcileStaleInFlight()
	return getOperationTx(s.readDB, opID)
}

func getOperationTx(qr interface{ QueryRow(string, ...any) *sql.Row }, opID string) (*Operation, error) {
	var serverID, serverAlias, dbName, action, state, updatedAt, metaJSON string
	var expired int
	err := qr.QueryRow(`SELECT server_id, server_alias, db_name, action, state, pages_expired, updated_at, meta_json FROM operations WHERE op_id = ? LIMIT 1`, opID).Scan(&serverID, &serverAlias, &dbName, &action, &state, &expired, &updatedAt, &metaJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, apperr.New(apperr.CodeOperationNotFound, "未找到操作记录: "+opID, 3)
	}
	if err != nil {
		return nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	op := decodeOp(opID, serverID, serverAlias, dbName, action, state, expired, updatedAt, metaJSON)
	return &op, nil
}

func (s *Store) ListOperationsWithStats(limit, offset int, serverID, dbName, state, query string) ([]Operation, int, map[string]int64, error) {
	s.ReconcileStaleInFlight()
	unfiltered := serverID == "" && dbName == "" && state == "" && query == ""
	items, total, err := s.listOperationsNoReconcile(limit, offset, serverID, dbName, state, query, !unfiltered)
	if err != nil {
		return nil, 0, nil, err
	}
	stats, err := s.getOperationStatsNoReconcile()
	if err == nil && unfiltered {
		total = int(stats["total"])
	}
	return items, total, stats, err
}

func (s *Store) listOperationsNoReconcile(limit, offset int, serverID, dbName, state, query string, needCount bool) ([]Operation, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var conds []string
	var args []any
	if serverID != "" {
		conds = append(conds, "(server_id = ? OR server_alias = ?)")
		args = append(args, serverID, serverID)
	}
	if dbName != "" {
		conds, args = append(conds, "db_name = ?"), append(args, dbName)
	}
	if state != "" {
		conds, args = append(conds, "state = ?"), append(args, state)
	}
	if query != "" {
		esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query)
		q := "%" + esc + "%"
		conds, args = append(conds, `(op_id LIKE ? ESCAPE '\' OR db_name LIKE ? ESCAPE '\' OR server_alias LIKE ? ESCAPE '\' OR meta_json LIKE ? ESCAPE '\')`), append(args, q, q, q, q)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	rows, err := s.readDB.Query(`SELECT op_id, server_id, server_alias, db_name, action, state, pages_expired, updated_at, meta_json FROM operations`+where+` ORDER BY updated_at DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	defer rows.Close()
	var list []Operation
	for rows.Next() {
		var opID, srvID, srvAlias, dbN, act, st, upd, metaJSON string
		var exp int
		if err := rows.Scan(&opID, &srvID, &srvAlias, &dbN, &act, &st, &exp, &upd, &metaJSON); err != nil {
			return nil, 0, apperr.New(apperr.CodeInternalError, err.Error(), 4)
		}
		list = append(list, decodeOp(opID, srvID, srvAlias, dbN, act, st, exp, upd, metaJSON))
	}
	if err := rows.Err(); err != nil {
		return nil, 0, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	var total int
	if needCount {
		if err := s.readDB.QueryRow("SELECT COUNT(*) FROM operations"+where, args...).Scan(&total); err != nil {
			return nil, 0, apperr.New(apperr.CodeInternalError, err.Error(), 4)
		}
	}
	return list, total, nil
}

func (s *Store) ResolveUnknownOperation(opID string) (*Operation, error) {
	var resOp *Operation
	err := s.withAuditedTx(context.Background(), func(tx *sql.Tx, appendAudit func(AuditEntry) (AuditEntry, error)) (bool, error) {
		op, err := getOperationTx(tx, opID)
		if err != nil {
			return false, err
		}
		if op.State != apperr.StateOutcomeUnknown && op.State != apperr.StateInFlight {
			return false, apperr.New(apperr.CodeInvalidArgument, "仅 IN_FLIGHT 或 OUTCOME_UNKNOWN 状态的操作需要人工 resolve", 3)
		}
		now := time.Now().UTC().Format(apperr.TSFormat)
		op.State, op.ErrorCode, op.NextAction, op.UpdatedAt = apperr.StateBlocked, "UNKNOWN_CLOSED_BY_OPERATOR", "操作已由人工确认关闭，可按需重新发起新操作", now
		metaJSON, err := encodeOp(op)
		if err != nil {
			return false, err
		}
		if _, err := tx.Exec(`UPDATE operations SET state = ?, updated_at = ?, meta_json = ? WHERE op_id = ?`, op.State, now, metaJSON, opID); err != nil {
			return false, apperr.New(apperr.CodeInternalError, err.Error(), 4)
		}
		if _, err := appendAudit(AuditEntry{Action: "resolve-unknown", OpID: op.OpID, ServerID: op.ServerID, DBName: op.DBName, State: op.State, ErrorCode: op.ErrorCode, SQLSha256: op.SQLSha256}); err != nil {
			return false, err
		}
		resOp = op
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return resOp, nil
}

// RejectPlannedOperation transitions a PLANNED exec operation to BLOCKED (POLICY_REJECTED) within the audited transaction funnel.
func (s *Store) RejectPlannedOperation(opID, reason string) (*Operation, error) {
	s.ReconcileStaleInFlight()
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "写计划已被人工驳回作废"
	} else {
		reason = apperr.SanitizeMessage(reason)
	}
	var resOp *Operation
	err := s.withAuditedTx(context.Background(), func(tx *sql.Tx, appendAudit func(AuditEntry) (AuditEntry, error)) (bool, error) {
		op, err := getOperationTx(tx, opID)
		if err != nil {
			return false, err
		}
		if op.Action != "exec" {
			return false, apperr.New(apperr.CodeInvalidArgument, "仅两阶段写操作（action=exec）支持驳回", 2)
		}
		if op.State == apperr.StateBlocked && op.ErrorCode == apperr.CodePolicyRejected {
			resOp = op
			return false, nil
		}
		if op.State != apperr.StatePlanned {
			return false, apperr.New(apperr.CodePlanStale, fmt.Sprintf("仅 PLANNED 状态的写计划可驳回，当前状态为 %s", op.State), 3)
		}
		now := time.Now().UTC().Format(apperr.TSFormat)
		op.State = apperr.StateBlocked
		op.ExecutionOutcome = "not_started"
		op.TransactionOutcome = "not_started"
		op.ErrorCode = apperr.CodePolicyRejected
		op.Message = reason
		op.NextAction = "冻结写计划已驳回作废；如需写入请重新发起 preview。"
		op.UpdatedAt = now
		metaJSON, err := encodeOp(op)
		if err != nil {
			return false, err
		}
		res, err := tx.Exec(`UPDATE operations SET state = ?, updated_at = ?, meta_json = ? WHERE op_id = ? AND state = ?`, op.State, now, metaJSON, opID, apperr.StatePlanned)
		if err != nil {
			return false, apperr.New(apperr.CodeInternalError, err.Error(), 4)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return false, apperr.New(apperr.CodePlanStale, "操作状态已发生变化，无法驳回", 3)
		}
		detailBytes, _ := json.Marshal(map[string]string{"reason": reason})
		if _, err := appendAudit(AuditEntry{
			Action:     "exec-reject",
			OpID:       op.OpID,
			ServerID:   op.ServerID,
			DBName:     op.DBName,
			State:      op.State,
			ErrorCode:  op.ErrorCode,
			SQLSha256:  op.SQLSha256,
			DetailJSON: string(detailBytes),
		}); err != nil {
			return false, err
		}
		resOp = op
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return resOp, nil
}

func (s *Store) getOperationStatsNoReconcile() (map[string]int64, error) {
	rows, err := s.readDB.Query(`SELECT state, action, pages_expired, COUNT(*) FROM operations GROUP BY state, action, pages_expired`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stats := map[string]int64{"total": 0, "succeeded": 0, "failed": 0, "unknown": 0, "inFlight": 0, "planned": 0, "withPages": 0}
	for rows.Next() {
		var st, act string
		var expired int
		var cnt int64
		if err := rows.Scan(&st, &act, &expired, &cnt); err != nil {
			return nil, err
		}
		stats["total"] += cnt
		switch st {
		case "QUERY_SUCCEEDED", "QUERY_PARTIAL", "COMMITTED", "DDL_APPLIED", "VALIDATED":
			stats["succeeded"] += cnt
		case "OUTCOME_UNKNOWN":
			stats["unknown"] += cnt
		case "IN_FLIGHT":
			stats["inFlight"] += cnt
		case "PLANNED":
			stats["planned"] += cnt
		case "BLOCKED", "QUERY_FAILED", "ROLLED_BACK", "QUERY_CANCELLED":
			stats["failed"] += cnt
		}
		if act == "query" && expired == 0 && (st == "QUERY_SUCCEEDED" || st == "QUERY_PARTIAL") {
			stats["withPages"] += cnt
		}
	}
	return stats, rows.Err()
}

func (s *Store) DeleteOperationsWithAudit(opIDs []string) (int64, error) {
	if len(opIDs) == 0 {
		return 0, nil
	}
	var deleted int64
	err := s.withAuditedTx(context.Background(), func(tx *sql.Tx, appendAudit func(AuditEntry) (AuditEntry, error)) (bool, error) {
		for _, id := range opIDs {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			var st string
			if err := tx.QueryRow(`SELECT state FROM operations WHERE op_id = ?`, id).Scan(&st); errors.Is(err, sql.ErrNoRows) {
				continue
			} else if err != nil {
				return false, err
			}
			if st == "IN_FLIGHT" || st == "OUTCOME_UNKNOWN" {
				return false, apperr.New(apperr.CodeWriteTargetPending, fmt.Sprintf("操作 %s 处于 %s 状态，禁止删除", id, st), 6)
			}
			if _, err := tx.Exec(`DELETE FROM result_pages WHERE op_id = ?`, id); err != nil {
				return false, err
			}
			res, err := tx.Exec(`DELETE FROM operations WHERE op_id = ?`, id)
			if err != nil {
				return false, err
			}
			n, _ := res.RowsAffected()
			deleted += n
		}
		if _, err := appendAudit(AuditEntry{
			Action: "history-delete", State: apperr.StateValidated, DetailJSON: fmt.Sprintf(`{"deleted":%d}`, deleted),
		}); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}
