package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

const QueryPageFlushBatchSize = 16

// FlushQueryPagesBatch persists an intermediate batch of result pages to cap in-memory query buffering.
func (s *Store) FlushQueryPagesBatch(opID string, pages []ResultPage) error {
	if opID == "" || len(pages) == 0 {
		return nil
	}
	tx, err := s.writeDB.BeginTx(context.Background(), nil)
	if err != nil {
		return apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT OR REPLACE INTO result_pages (op_id, stmt_index, page_index, rows_json, created_at) VALUES (?, ?, ?, ?, ?)`)
	if err != nil {
		return apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	defer stmt.Close()
	now := time.Now().UTC().Format(apperr.TSFormat)
	for _, p := range pages {
		targetOp := p.OpID
		if targetOp == "" {
			targetOp = opID
		}
		ts := p.CreatedAt
		if ts == "" {
			ts = now
		}
		if _, err := stmt.Exec(targetOp, p.StmtIndex, p.PageIndex, p.RowsJSON, ts); err != nil {
			return apperr.New(apperr.CodeInternalError, err.Error(), 4)
		}
	}
	if err := tx.Commit(); err != nil {
		return apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	return nil
}

func (s *Store) FinalizeQuery(op Operation, pages []ResultPage, audit AuditEntry) error {
	return s.withAuditedTx(context.Background(), func(tx *sql.Tx, appendAudit func(AuditEntry) (AuditEntry, error)) (bool, error) {
		now := time.Now().UTC().Format(apperr.TSFormat)
		if op.StartedAt == "" {
			op.StartedAt = now
		}
		op.UpdatedAt = now
		metaJSON, err := encodeOp(&op)
		if err != nil {
			return false, err
		}
		if _, err := tx.Exec(upsertOpSQL, op.OpID, op.ServerID, op.ServerAlias, op.DBName, op.Action, op.State, boolToInt(op.PagesExpired), op.UpdatedAt, metaJSON); err != nil {
			return false, apperr.New(apperr.CodeInternalError, err.Error(), 4)
		}
		if op.State != apperr.StateQuerySucceeded && op.State != apperr.StateQueryPartial {
			if _, err := tx.Exec(`DELETE FROM result_pages WHERE op_id = ?`, op.OpID); err != nil {
				return false, apperr.New(apperr.CodeInternalError, err.Error(), 4)
			}
		} else if len(pages) > 0 {
			stmt, err := tx.Prepare(`INSERT OR REPLACE INTO result_pages (op_id, stmt_index, page_index, rows_json, created_at) VALUES (?, ?, ?, ?, ?)`)
			if err != nil {
				return false, apperr.New(apperr.CodeInternalError, err.Error(), 4)
			}
			defer stmt.Close()
			for _, p := range pages {
				targetOp := p.OpID
				if targetOp == "" {
					targetOp = op.OpID
				}
				ts := p.CreatedAt
				if ts == "" {
					ts = now
				}
				if _, err := stmt.Exec(targetOp, p.StmtIndex, p.PageIndex, p.RowsJSON, ts); err != nil {
					return false, apperr.New(apperr.CodeInternalError, err.Error(), 4)
				}
			}
		}
		if audit.Action != "" {
			if _, err := appendAudit(audit); err != nil {
				return false, err
			}
		}
		return true, nil
	})
}

// GetPageBundle reads the operation metadata, total page count, and up to limit+1 pages in a single read-only snapshot.
func (s *Store) GetPageBundle(opID string, stmtIndex, startPage, limit int) (*Operation, int, []ResultPage, error) {
	if limit <= 0 {
		limit = 1
	}
	tx, err := s.readDB.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	defer func() { _ = tx.Rollback() }()
	op, err := getOperationTx(tx, opID)
	if err != nil {
		return nil, 0, nil, err
	}
	var total int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM result_pages WHERE op_id = ? AND stmt_index = ?`, opID, stmtIndex).Scan(&total); err != nil {
		return nil, 0, nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	rows, err := tx.Query(`SELECT op_id, stmt_index, page_index, rows_json, created_at FROM result_pages WHERE op_id = ? AND stmt_index = ? AND page_index >= ? ORDER BY page_index ASC LIMIT ?`, opID, stmtIndex, startPage, limit+1)
	if err != nil {
		return nil, 0, nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	defer rows.Close()
	var pages []ResultPage
	for rows.Next() {
		var p ResultPage
		if err := rows.Scan(&p.OpID, &p.StmtIndex, &p.PageIndex, &p.RowsJSON, &p.CreatedAt); err != nil {
			return nil, 0, nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
		}
		pages = append(pages, p)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	return op, total, pages, nil
}

// BeginExportSnapshot opens a single read-only WAL transaction for consistent multi-batch result_pages export.
func (s *Store) BeginExportSnapshot(ctx context.Context, opID string, stmtIndex, batchSize int) (*Operation, []ResultPage, func(nextPage int) ([]ResultPage, error), func(), error) {
	if batchSize <= 0 {
		batchSize = 64
	}
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, nil, nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	cleanup := func() { _ = tx.Rollback() }
	op, err := getOperationTx(tx, opID)
	if err != nil {
		cleanup()
		return nil, nil, nil, nil, err
	}
	fetchRange := func(startPage int) ([]ResultPage, error) {
		rows, qErr := tx.QueryContext(ctx, `SELECT op_id, stmt_index, page_index, rows_json, created_at FROM result_pages WHERE op_id = ? AND stmt_index = ? AND page_index >= ? ORDER BY page_index ASC LIMIT ?`, opID, stmtIndex, startPage, batchSize)
		if qErr != nil {
			return nil, apperr.New(apperr.CodeInternalError, qErr.Error(), 4)
		}
		defer rows.Close()
		var pages []ResultPage
		for rows.Next() {
			var p ResultPage
			if sErr := rows.Scan(&p.OpID, &p.StmtIndex, &p.PageIndex, &p.RowsJSON, &p.CreatedAt); sErr != nil {
				return nil, apperr.New(apperr.CodeInternalError, sErr.Error(), 4)
			}
			pages = append(pages, p)
		}
		if rErr := rows.Err(); rErr != nil {
			return nil, apperr.New(apperr.CodeInternalError, rErr.Error(), 4)
		}
		return pages, nil
	}
	firstBatch, err := fetchRange(0)
	if err != nil {
		cleanup()
		return nil, nil, nil, nil, err
	}
	return op, firstBatch, fetchRange, cleanup, nil
}

func (s *Store) CompactResultPages(beforeTime string) (int64, error) {
	if beforeTime == "" {
		return 0, nil
	}
	tx, err := s.writeDB.BeginTx(context.Background(), nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`UPDATE operations SET pages_expired = 1 WHERE action = 'query' AND state IN ('QUERY_SUCCEEDED', 'QUERY_PARTIAL') AND pages_expired = 0 AND op_id IN (SELECT DISTINCT op_id FROM result_pages WHERE created_at < ?) AND NOT EXISTS (SELECT 1 FROM result_pages rp WHERE rp.op_id = operations.op_id AND rp.created_at >= ?)`, beforeTime, beforeTime); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`DELETE FROM result_pages WHERE created_at < ?`, beforeTime)
	if err != nil {
		return 0, err
	}
	deleted, _ := res.RowsAffected()
	return deleted, tx.Commit()
}

func (s *Store) PreviewCompactResultPages(beforeTime string) (int64, error) {
	if beforeTime == "" {
		return 0, nil
	}
	var count int64
	return count, s.readDB.QueryRow(`SELECT COUNT(*) FROM result_pages WHERE created_at < ?`, beforeTime).Scan(&count)
}
