package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
)

const (
	schemaVersionV = 3
	schemaV3Drop   = `DROP TRIGGER IF EXISTS trg_audit_no_update; DROP TRIGGER IF EXISTS trg_audit_no_delete;
DROP TABLE IF EXISTS servers; DROP TABLE IF EXISTS operations; DROP TABLE IF EXISTS result_pages; DROP TABLE IF EXISTS audit_log;`
	schemaV4DDL = `
CREATE TABLE IF NOT EXISTS operations (op_id TEXT PRIMARY KEY, server_id TEXT NOT NULL, server_alias TEXT NOT NULL DEFAULT '', db_name TEXT NOT NULL, action TEXT NOT NULL, state TEXT NOT NULL, pages_expired INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL, meta_json TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_operations_updated ON operations(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_operations_state_updated ON operations(state, updated_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_operations_target_pending ON operations(server_id, LOWER(db_name)) WHERE action = 'exec' AND state IN ('IN_FLIGHT', 'OUTCOME_UNKNOWN');
CREATE INDEX IF NOT EXISTS idx_operations_stats ON operations(state, action, pages_expired);
CREATE TABLE IF NOT EXISTS result_pages (op_id TEXT NOT NULL, stmt_index INTEGER NOT NULL, page_index INTEGER NOT NULL, rows_json TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (op_id, stmt_index, page_index)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_result_pages_created ON result_pages(created_at);
CREATE TABLE IF NOT EXISTS audit_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, observed_at TEXT NOT NULL, action TEXT NOT NULL, op_id TEXT NOT NULL DEFAULT '', server_id TEXT NOT NULL DEFAULT '', db_name TEXT NOT NULL DEFAULT '', state TEXT NOT NULL, error_code TEXT NOT NULL DEFAULT '', sql_sha256 TEXT NOT NULL DEFAULT '', prev_mac TEXT NOT NULL, entry_mac TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_audit_log_op_action ON audit_log(op_id, action, seq DESC);
CREATE TRIGGER IF NOT EXISTS trg_audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TABLE IF NOT EXISTS kv_settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
PRAGMA user_version = 3;`
)

func (s *Store) migrate() error {
	var ver int
	if err := s.writeDB.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil {
		return apperr.New(apperr.CodeInternalError, fmt.Sprintf("读取 SQLite user_version 失败: %v", err), 4)
	}
	if ver >= schemaVersionV {
		var idxCnt int
		if err := s.writeDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name IN ('idx_result_pages_created', 'idx_audit_log_op_action', 'idx_operations_state_updated')`).Scan(&idxCnt); err != nil {
			return apperr.New(apperr.CodeInternalError, fmt.Sprintf("检查 SQLite 索引失败: %v", err), 4)
		}
		if idxCnt < 3 {
			if _, err := s.writeDB.Exec(`CREATE INDEX IF NOT EXISTS idx_result_pages_created ON result_pages(created_at); CREATE INDEX IF NOT EXISTS idx_audit_log_op_action ON audit_log(op_id, action, seq DESC); CREATE INDEX IF NOT EXISTS idx_operations_state_updated ON operations(state, updated_at DESC);`); err != nil {
				return apperr.New(apperr.CodeInternalError, fmt.Sprintf("补充 SQLite 索引失败: %v", err), 4)
			}
		}
		var pendingIdxSQL string
		idxErr := s.writeDB.QueryRow(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type='index' AND name='idx_operations_target_pending'`).Scan(&pendingIdxSQL)
		if idxErr != nil && !errors.Is(idxErr, sql.ErrNoRows) {
			return apperr.New(apperr.CodeInternalError, fmt.Sprintf("检查写锁索引失败: %v", idxErr), 4)
		}
		if !strings.Contains(strings.ToLower(pendingIdxSQL), "lower(db_name)") {
			tx, err := s.writeDB.BeginTx(context.Background(), nil)
			if err != nil {
				return apperr.New(apperr.CodeInternalError, fmt.Sprintf("开启写锁索引迁移事务失败: %v", err), 4)
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.Exec(`DROP INDEX IF EXISTS idx_operations_target_pending; CREATE UNIQUE INDEX IF NOT EXISTS idx_operations_target_pending ON operations(server_id, LOWER(db_name)) WHERE action = 'exec' AND state IN ('IN_FLIGHT', 'OUTCOME_UNKNOWN');`); err != nil {
				if strings.Contains(err.Error(), "UNIQUE") {
					return apperr.New(apperr.CodeWriteTargetPending, "迁移大小写无关写锁索引失败：存在仅库名大小写不同的未决写入，请先人工 resolve 后重试", 3)
				}
				return apperr.New(apperr.CodeInternalError, fmt.Sprintf("重建写锁索引失败: %v", err), 4)
			}
			if err := tx.Commit(); err != nil {
				return apperr.New(apperr.CodeInternalError, fmt.Sprintf("提交写锁索引迁移事务失败: %v", err), 4)
			}
		}
		return nil
	}
	tx, err := s.writeDB.BeginTx(context.Background(), nil)
	if err != nil {
		return apperr.New(apperr.CodeInternalError, fmt.Sprintf("开启 SQLite 迁移事务失败: %v", err), 4)
	}
	defer func() { _ = tx.Rollback() }()
	var txVer int
	if err := tx.QueryRow(`PRAGMA user_version`).Scan(&txVer); err != nil {
		return apperr.New(apperr.CodeInternalError, fmt.Sprintf("事务内读取 SQLite user_version 失败: %v", err), 4)
	}
	if txVer >= schemaVersionV {
		return nil
	}
	if txVer < 3 {
		if err := s.exportV1ServersIfNeeded(tx); err != nil {
			return err
		}
	}
	var legacyServers string
	hasLegacy := txVer > 0 || tx.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='servers'`).Scan(&legacyServers) == nil
	if hasLegacy {
		if _, err := tx.Exec(schemaV3Drop); err != nil {
			return apperr.New(apperr.CodeInternalError, fmt.Sprintf("清理旧版 SQLite 表失败: %v", err), 4)
		}
	}
	if _, err := tx.Exec(schemaV4DDL); err != nil {
		return apperr.New(apperr.CodeInternalError, fmt.Sprintf("SQLite v4 建表失败: %v", err), 4)
	}
	if err := tx.Commit(); err != nil {
		return apperr.New(apperr.CodeInternalError, fmt.Sprintf("提交 SQLite 迁移事务失败: %v", err), 4)
	}
	return nil
}

func (s *Store) exportV1ServersIfNeeded(tx *sql.Tx) error {
	if s.catalog == nil || s.catalog.Exists() {
		return nil
	}
	var tbl string
	if err := tx.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='servers'`).Scan(&tbl); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	rows, err := tx.Query(`SELECT id, COALESCE(alias,''), env, host, port, user_name, default_db, cred_ref, read_endpoints_json, read_user, read_cred_ref, tls_mode, tls_server_name, tls_ca_pem, read_tls_server, nic_id, source_ip, max_join_size, select_limit, max_exec_ms, allow_write_ddl, allow_prod_non_ssl, retired_at, verified_at, engine, version, catalog_json, created_at, updated_at FROM servers`)
	if err != nil {
		return apperr.New(apperr.CodeInternalError, fmt.Sprintf("读取旧版 servers 表失败: %v", err), 4)
	}
	defer rows.Close()
	var entries []catalog.BatchServerEntry
	for rows.Next() {
		var srv catalog.ServerSpec
		var readEpsJSON, catalogJSON, caPEM string
		var allowDDL, allowNonSSL int
		if err := rows.Scan(&srv.ID, &srv.Alias, &srv.Env, &srv.Host, &srv.Port, &srv.User, &srv.DefaultDB, &srv.CredRef, &readEpsJSON, &srv.ReadUser, &srv.ReadCredRef, &srv.TLSMode, &srv.TLSServerName, &caPEM, &srv.ReadTLSServer, &srv.NICID, &srv.SourceIP, &srv.MaxJoinSize, &srv.SelectLimit, &srv.MaxExecMs, &allowDDL, &allowNonSSL, &srv.RetiredAt, &srv.VerifiedAt, &srv.Engine, &srv.Version, &catalogJSON, &srv.CreatedAt, &srv.UpdatedAt); err != nil {
			return apperr.New(apperr.CodeInternalError, fmt.Sprintf("解析旧版 servers 记录失败: %v", err), 4)
		}
		normEnv, envErr := catalog.NormalizeEnv(srv.Env)
		if envErr != nil {
			return envErr
		}
		srv.Env = normEnv
		srv.AllowWriteDDL = allowDDL != 0 && !srv.IsProdLike()
		srv.AllowProdNonSSL = allowNonSSL != 0
		if srv.IsProdLike() && srv.TLSMode != "verify-identity" {
			srv.AllowProdNonSSL = true
		}
		if readEpsJSON != "" {
			_ = json.Unmarshal([]byte(readEpsJSON), &srv.ReadEndpoints)
		}
		if catalogJSON != "" {
			_ = json.Unmarshal([]byte(catalogJSON), &srv.CatalogDBs)
		}
		entries = append(entries, catalog.BatchServerEntry{Spec: srv, CAPEM: caPEM})
	}
	if err := rows.Err(); err != nil {
		return apperr.New(apperr.CodeInternalError, fmt.Sprintf("遍历旧版 servers 表失败: %v", err), 4)
	}
	if len(entries) == 0 {
		return nil
	}
	return s.catalog.ExportInitial(entries)
}
