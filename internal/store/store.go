package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	_ "modernc.org/sqlite"
)

type dbVersion struct {
	dataVer   int64
	schemaVer int64
}

type Store struct {
	writeDB, readDB *sql.DB
	dbPath          string
	secrets         secret.Store
	catalog         *catalog.Catalog
	macMu           sync.Mutex
	hmacKey         []byte
	verifiedSeq     int64
	verifiedHeadMAC string
	verifiedDBVer   dbVersion
	hasVerifiedVer  bool
}

func OpenWithDeps(homeDir string, sec secret.Store, cat *catalog.Catalog) (*Store, error) {
	dbPath := filepath.Join(homeDir, "state.db")
	escapedPath := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(filepath.ToSlash(dbPath))
	base := "file:" + escapedPath
	wdb, err := sql.Open("sqlite", base+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)&_txlock=immediate")
	if err != nil {
		return nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("打开 SQLite 失败: %v", err), 4)
	}
	wdb.SetMaxOpenConns(1)
	if err := wdb.Ping(); err != nil {
		_ = wdb.Close()
		return nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("初始化 SQLite 写连接失败: %v", err), 4)
	}
	s := &Store{writeDB: wdb, dbPath: dbPath, secrets: sec, catalog: cat}
	if err := s.migrate(); err != nil {
		_ = wdb.Close()
		return nil, err
	}
	rdb, err := sql.Open("sqlite", base+"?_pragma=busy_timeout(5000)&_pragma=query_only(ON)")
	if err != nil {
		_ = wdb.Close()
		return nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("打开 SQLite 读连接池失败: %v", err), 4)
	}
	rdb.SetMaxOpenConns(4)
	if err := rdb.Ping(); err != nil {
		_ = rdb.Close()
		_ = wdb.Close()
		return nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("初始化 SQLite 读连接池失败: %v", err), 4)
	}
	s.readDB = rdb
	return s, nil
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var err error
	if s.readDB != nil {
		err = s.readDB.Close()
	}
	if s.writeDB != nil {
		if wErr := s.writeDB.Close(); wErr != nil && err == nil {
			err = wErr
		}
	}
	return err
}

func (s *Store) DBPath() string { return s.dbPath }

func (s *Store) withAuditedTx(ctx context.Context, fn func(tx *sql.Tx, appendAudit func(AuditEntry) (AuditEntry, error)) (commit bool, err error)) error {
	preVer, preErr := s.readDBVersion()
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	defer func() { _ = tx.Rollback() }()
	var appended *AuditEntry
	appendAudit := func(entry AuditEntry) (AuditEntry, error) {
		out, aErr := s.appendAuditTx(tx, entry)
		if aErr != nil {
			return AuditEntry{}, aErr
		}
		appended = &out
		return out, nil
	}
	commit, err := fn(tx, appendAudit)
	if err != nil {
		return err
	}
	if !commit {
		return nil
	}
	if err := tx.Commit(); err != nil {
		return apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	if appended != nil {
		s.advanceWatermark(appended.Seq, appended.EntryMAC, preVer, preErr == nil)
	}
	return nil
}
