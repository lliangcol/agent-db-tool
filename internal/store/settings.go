package store

import (
	"database/sql"
	"errors"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

func (s *Store) GetSetting(key string) (string, bool, error) {
	var val string
	err := s.readDB.QueryRow(`SELECT value_json FROM kv_settings WHERE key = ? LIMIT 1`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return val, err == nil, err
}

func (s *Store) SetSetting(key, valueJSON string) error {
	_, err := s.writeDB.Exec(`INSERT INTO kv_settings (key, value_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at`, key, valueJSON, time.Now().UTC().Format(apperr.TSFormat))
	return err
}
