package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/secret"
)

const (
	auditGenesis = "GENESIS"
	auditKeyRef  = "audit_hmac_key_v2"
)

func (s *Store) ensureHMACKey(qr interface{ QueryRow(string, ...any) *sql.Row }, createIfMissing bool) ([]byte, error) {
	s.macMu.Lock()
	defer s.macMu.Unlock()
	if len(s.hmacKey) == 32 {
		return s.hmacKey, nil
	}
	if s.secrets != nil {
		raw, err := s.secrets.Get(auditKeyRef)
		if err == nil {
			decoded, decErr := hex.DecodeString(strings.TrimSpace(raw))
			if decErr != nil || len(decoded) != 32 {
				return nil, apperr.New(apperr.CodeAuditChainBroken, "审计 HMAC 密钥格式损坏", 7)
			}
			s.hmacKey = decoded
			return s.hmacKey, nil
		}
		if !secret.IsNotFound(err) {
			return nil, apperr.New(apperr.CodeAuditChainBroken, fmt.Sprintf("读取审计 HMAC 密钥失败: %v", err), 7)
		}
		var cnt int64
		if qErr := qr.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&cnt); qErr != nil {
			return nil, apperr.New(apperr.CodeAuditChainBroken, fmt.Sprintf("检查审计日志状态失败: %v", qErr), 7)
		}
		if cnt > 0 {
			return nil, apperr.New(apperr.CodeAuditChainBroken, "审计密钥缺失但存在历史审计记录，拒绝自动重建密钥", 7)
		}
		if !createIfMissing {
			return nil, nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, apperr.New(apperr.CodeAuditChainBroken, fmt.Sprintf("生成审计 HMAC 密钥失败: %v", err), 7)
	}
	if s.secrets != nil {
		if err := s.secrets.Set(auditKeyRef, hex.EncodeToString(key)); err != nil {
			return nil, apperr.New(apperr.CodeAuditChainBroken, fmt.Sprintf("保存审计 HMAC 密钥至凭据库失败: %v", err), 7)
		}
	}
	s.hmacKey = key
	return s.hmacKey, nil
}

func (s *Store) readDBVersion() (dbVersion, error) {
	var v dbVersion
	if err := s.writeDB.QueryRow(`PRAGMA data_version`).Scan(&v.dataVer); err != nil {
		return dbVersion{}, err
	}
	if err := s.writeDB.QueryRow(`PRAGMA schema_version`).Scan(&v.schemaVer); err != nil {
		return dbVersion{}, err
	}
	return v, nil
}

func (s *Store) advanceWatermark(seq int64, mac string, preVer dbVersion, preOK bool) {
	postVer, postErr := s.readDBVersion()
	s.macMu.Lock()
	defer s.macMu.Unlock()
	if (s.verifiedSeq == 0 && seq == 1 && postErr == nil) || (seq == s.verifiedSeq+1 && s.hasVerifiedVer && preOK && s.verifiedDBVer == preVer && postErr == nil && postVer == preVer) {
		s.verifiedSeq, s.verifiedHeadMAC, s.verifiedDBVer, s.hasVerifiedVer = seq, mac, postVer, true
		return
	}
	// If an external write or schema change occurred before or during our commit, clear the watermark so the next check runs full verification.
	if s.verifiedSeq > 0 && (!preOK || !s.hasVerifiedVer || preVer != s.verifiedDBVer || postErr != nil || postVer != preVer) {
		s.verifiedSeq, s.verifiedHeadMAC, s.verifiedDBVer, s.hasVerifiedVer = 0, "", dbVersion{}, false
	}
}

func (s *Store) AppendAudit(entry AuditEntry) (AuditEntry, error) {
	var out AuditEntry
	err := s.withAuditedTx(context.Background(), func(_ *sql.Tx, appendAudit func(AuditEntry) (AuditEntry, error)) (bool, error) {
		var aErr error
		out, aErr = appendAudit(entry)
		if aErr != nil {
			return false, aErr
		}
		return true, nil
	})
	if err != nil {
		return AuditEntry{}, err
	}
	return out, nil
}

func (s *Store) appendAuditTx(tx *sql.Tx, entry AuditEntry) (AuditEntry, error) {
	key, err := s.ensureHMACKey(tx, true)
	if err != nil {
		return AuditEntry{}, err
	}
	if entry.EventID == "" {
		entry.EventID = uuid.NewString()
	}
	if entry.ObservedAt == "" {
		entry.ObservedAt = time.Now().UTC().Format(apperr.TSFormat)
	}
	var lastSeq int64
	var prevMAC string
	err = tx.QueryRow(`SELECT seq, entry_mac FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&lastSeq, &prevMAC)
	if errors.Is(err, sql.ErrNoRows) {
		lastSeq, prevMAC = 0, auditGenesis
	} else if err != nil {
		return AuditEntry{}, apperr.New(apperr.CodeAuditChainBroken, err.Error(), 7)
	}
	entry.Seq, entry.PrevMAC = lastSeq+1, prevMAC
	entry.EntryMAC = computeAuditMAC(key, entry)
	if _, err = tx.Exec(`INSERT INTO audit_log (seq, event_id, observed_at, action, op_id, server_id, db_name, state, error_code, sql_sha256, prev_mac, entry_mac, detail_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		entry.Seq, entry.EventID, entry.ObservedAt, entry.Action, entry.OpID, entry.ServerID, entry.DBName, entry.State, entry.ErrorCode, entry.SQLSha256, entry.PrevMAC, entry.EntryMAC, entry.DetailJSON); err != nil {
		return AuditEntry{}, apperr.New(apperr.CodeAuditChainBroken, err.Error(), 7)
	}
	return entry, nil
}

func appendAuditField(buf []byte, s string) []byte {
	buf = strconv.AppendInt(buf, int64(len(s)), 10)
	buf = append(buf, ':')
	buf = append(buf, s...)
	return append(buf, '|')
}

func writeAuditMAC(mac hash.Hash, buf []byte, e *AuditEntry, hexOut *[64]byte) []byte {
	buf = buf[:0]
	var seqBuf [24]byte
	seqBytes := strconv.AppendInt(seqBuf[:0], e.Seq, 10)
	buf = strconv.AppendInt(buf, int64(len(seqBytes)), 10)
	buf = append(buf, ':')
	buf = append(buf, seqBytes...)
	buf = append(buf, '|')
	buf = appendAuditField(buf, e.EventID)
	buf = appendAuditField(buf, e.ObservedAt)
	buf = appendAuditField(buf, e.Action)
	buf = appendAuditField(buf, e.OpID)
	buf = appendAuditField(buf, e.ServerID)
	buf = appendAuditField(buf, e.DBName)
	buf = appendAuditField(buf, e.State)
	buf = appendAuditField(buf, e.ErrorCode)
	buf = appendAuditField(buf, e.SQLSha256)
	buf = appendAuditField(buf, e.PrevMAC)
	buf = appendAuditField(buf, e.DetailJSON)
	_, _ = mac.Write(buf)
	var sumBuf [sha256.Size]byte
	hex.Encode(hexOut[:], mac.Sum(sumBuf[:0]))
	return buf
}

func computeAuditMAC(key []byte, e AuditEntry) string {
	mac := hmac.New(sha256.New, key)
	var hexOut [64]byte
	var stackBuf [512]byte
	_ = writeAuditMAC(mac, stackBuf[:0], &e, &hexOut)
	return string(hexOut[:])
}

func (s *Store) VerifyAuditChainIncremental() (*AuditVerifyResult, error) {
	s.macMu.Lock()
	prevVerifiedSeq, anchorSeq, anchorMAC, anchorVer, anchorHasVer := s.verifiedSeq, s.verifiedSeq, s.verifiedHeadMAC, s.verifiedDBVer, s.hasVerifiedVer
	s.macMu.Unlock()

	verBefore, vErr1 := s.readDBVersion()
	tx, err := s.readDB.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, apperr.New(apperr.CodeAuditChainBroken, err.Error(), 7)
	}
	defer func() { _ = tx.Rollback() }()

	key, err := s.ensureHMACKey(tx, false)
	if err != nil {
		return nil, err
	}
	var count, maxSeq int64
	if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM audit_log`).Scan(&count, &maxSeq); err != nil {
		return nil, apperr.New(apperr.CodeAuditChainBroken, err.Error(), 7)
	}
	if prevVerifiedSeq > 0 && (count == 0 || maxSeq < prevVerifiedSeq) {
		return &AuditVerifyResult{Valid: false, ChainLength: count, BrokenAtSeq: prevVerifiedSeq, Reason: "AUDIT_LOG_TRUNCATED"}, nil
	}
	if count == 0 {
		verAfter, vErr2 := s.readDBVersion()
		if vErr1 == nil && vErr2 == nil && verBefore == verAfter {
			s.macMu.Lock()
			s.verifiedSeq, s.verifiedHeadMAC, s.verifiedDBVer, s.hasVerifiedVer = 0, auditGenesis, verAfter, true
			s.macMu.Unlock()
		}
		return &AuditVerifyResult{Valid: true, ChainLength: 0, HeadSeq: 0, Incremental: true}, nil
	}
	if key == nil {
		return nil, apperr.New(apperr.CodeAuditChainBroken, "审计密钥缺失但存在历史审计记录，拒绝自动重建密钥", 7)
	}
	if count != maxSeq || vErr1 != nil || !anchorHasVer || anchorVer != verBefore {
		return s.verifyFullTx(tx, key, count, verBefore, vErr1)
	}
	if anchorSeq > 0 && anchorSeq <= maxSeq {
		var dbAnchorMAC string
		if err := tx.QueryRow(`SELECT entry_mac FROM audit_log WHERE seq = ?`, anchorSeq).Scan(&dbAnchorMAC); err != nil {
			return &AuditVerifyResult{Valid: false, ChainLength: count, BrokenAtSeq: anchorSeq, Reason: "ANCHOR_MISSING"}, nil
		}
		if !hmac.Equal([]byte(dbAnchorMAC), []byte(anchorMAC)) {
			return &AuditVerifyResult{Valid: false, ChainLength: count, BrokenAtSeq: anchorSeq, Reason: "ANCHOR_MAC_MISMATCH"}, nil
		}
		if anchorSeq == maxSeq {
			verAfter, vErr2 := s.readDBVersion()
			if vErr1 == nil && vErr2 == nil && verBefore == verAfter {
				return &AuditVerifyResult{Valid: true, ChainLength: count, HeadSeq: maxSeq, HeadMAC: anchorMAC, Incremental: true}, nil
			}
			return s.verifyFullTx(tx, key, count, verBefore, vErr1)
		}
		return s.verifyRangeTx(tx, key, anchorSeq, anchorMAC, count, true, verBefore, vErr1)
	}
	return s.verifyFullTx(tx, key, count, verBefore, vErr1)
}

func (s *Store) VerifyAuditChainFull() (*AuditVerifyResult, error) {
	s.macMu.Lock()
	prevVerifiedSeq := s.verifiedSeq
	s.macMu.Unlock()

	verBefore, vErr1 := s.readDBVersion()
	tx, err := s.readDB.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, apperr.New(apperr.CodeAuditChainBroken, err.Error(), 7)
	}
	defer func() { _ = tx.Rollback() }()

	key, err := s.ensureHMACKey(tx, false)
	if err != nil {
		return nil, err
	}
	var count, maxSeq int64
	if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM audit_log`).Scan(&count, &maxSeq); err != nil {
		return nil, apperr.New(apperr.CodeAuditChainBroken, err.Error(), 7)
	}
	if prevVerifiedSeq > 0 && (count == 0 || maxSeq < prevVerifiedSeq) {
		return &AuditVerifyResult{Valid: false, ChainLength: count, BrokenAtSeq: prevVerifiedSeq, Reason: "AUDIT_LOG_TRUNCATED"}, nil
	}
	if count == 0 && key == nil {
		return &AuditVerifyResult{Valid: true, ChainLength: 0, HeadSeq: 0, Incremental: false}, nil
	}
	if key == nil {
		return nil, apperr.New(apperr.CodeAuditChainBroken, "审计密钥缺失但存在历史审计记录，拒绝自动重建密钥", 7)
	}
	return s.verifyFullTx(tx, key, count, verBefore, vErr1)
}

func (s *Store) verifyFullTx(tx *sql.Tx, key []byte, totalCount int64, verBefore dbVersion, vErr1 error) (*AuditVerifyResult, error) {
	return s.verifyRangeTx(tx, key, 0, auditGenesis, totalCount, false, verBefore, vErr1)
}

func (s *Store) GetPreviewAuditPlan(opID string) (sha, detail, serverID, dbName string, found bool, err error) {
	qErr := s.readDB.QueryRow(`SELECT sql_sha256, detail_json, server_id, db_name FROM audit_log WHERE op_id = ? AND action = 'exec-preview' ORDER BY seq DESC LIMIT 1`, opID).Scan(&sha, &detail, &serverID, &dbName)
	if errors.Is(qErr, sql.ErrNoRows) {
		return "", "", "", "", false, nil
	}
	if qErr != nil {
		return "", "", "", "", false, apperr.New(apperr.CodeAuditChainBroken, qErr.Error(), 7)
	}
	return sha, detail, serverID, dbName, true, nil
}

func scanAuditRow(rows *sql.Rows) (AuditEntry, error) {
	var e AuditEntry
	err := rows.Scan(&e.Seq, &e.EventID, &e.ObservedAt, &e.Action, &e.OpID, &e.ServerID, &e.DBName, &e.State, &e.ErrorCode, &e.SQLSha256, &e.PrevMAC, &e.EntryMAC, &e.DetailJSON)
	return e, err
}

func (s *Store) verifyRangeTx(tx *sql.Tx, key []byte, afterSeq int64, expectedPrev string, totalCount int64, incremental bool, verBefore dbVersion, vErr1 error) (*AuditVerifyResult, error) {
	rows, err := tx.Query(`SELECT seq, event_id, observed_at, action, op_id, server_id, db_name, state, error_code, sql_sha256, prev_mac, entry_mac, detail_json FROM audit_log WHERE seq > ? ORDER BY seq ASC`, afterSeq)
	if err != nil {
		return nil, apperr.New(apperr.CodeAuditChainBroken, err.Error(), 7)
	}
	defer rows.Close()
	expectedSeq, headSeq, headMAC := afterSeq+1, afterSeq, expectedPrev
	if afterSeq == 0 {
		headMAC = ""
	}
	mac := hmac.New(sha256.New, key)
	buf := make([]byte, 0, 512)
	var hexOut [64]byte
	var scanned int64
	for rows.Next() {
		e, err := scanAuditRow(rows)
		if err != nil {
			return nil, apperr.New(apperr.CodeAuditChainBroken, err.Error(), 7)
		}
		scanned++
		if e.Seq != expectedSeq {
			return &AuditVerifyResult{Valid: false, ChainLength: totalCount, BrokenAtSeq: expectedSeq, Reason: "SEQUENCE_GAP"}, nil
		}
		if e.PrevMAC != expectedPrev {
			return &AuditVerifyResult{Valid: false, ChainLength: totalCount, BrokenAtSeq: e.Seq, Reason: "PREV_MAC_MISMATCH"}, nil
		}
		mac.Reset()
		buf = writeAuditMAC(mac, buf, &e, &hexOut)
		if !hmac.Equal(hexOut[:], []byte(e.EntryMAC)) {
			return &AuditVerifyResult{Valid: false, ChainLength: totalCount, BrokenAtSeq: e.Seq, Reason: "ENTRY_MAC_MISMATCH"}, nil
		}
		expectedSeq, expectedPrev, headMAC, headSeq = expectedSeq+1, e.EntryMAC, e.EntryMAC, e.Seq
	}
	if err := rows.Err(); err != nil {
		return nil, apperr.New(apperr.CodeAuditChainBroken, err.Error(), 7)
	}
	if afterSeq+scanned != totalCount {
		return &AuditVerifyResult{Valid: false, ChainLength: totalCount, BrokenAtSeq: afterSeq + scanned + 1, Reason: "COUNT_MISMATCH"}, nil
	}
	verAfter, vErr2 := s.readDBVersion()
	if vErr1 == nil && vErr2 == nil && verBefore == verAfter {
		s.macMu.Lock()
		s.verifiedSeq, s.verifiedHeadMAC, s.verifiedDBVer, s.hasVerifiedVer = headSeq, headMAC, verAfter, true
		s.macMu.Unlock()
	}
	return &AuditVerifyResult{Valid: true, ChainLength: totalCount, HeadSeq: headSeq, HeadMAC: headMAC, Incremental: incremental}, nil
}

func (s *Store) ListAuditEntries(limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 20
	} else if limit > 200 {
		limit = 200
	}
	rows, err := s.readDB.Query(`SELECT seq, event_id, observed_at, action, op_id, server_id, db_name, state, error_code, sql_sha256, prev_mac, entry_mac, detail_json FROM audit_log ORDER BY seq DESC LIMIT ?`, limit)
	if err != nil {
		return nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	defer rows.Close()
	var list []AuditEntry
	for rows.Next() {
		e, err := scanAuditRow(rows)
		if err != nil {
			return nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
		}
		list = append(list, e)
	}
	if err := rows.Err(); err != nil {
		return nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	return list, nil
}
