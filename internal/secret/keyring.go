package secret

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/paths"
	"github.com/zalando/go-keyring"
)

const keyringService = "agent-db-tool"

// Store abstracts credential persistence so production uses OS Keyring while tests stay isolated.
type Store interface {
	Set(ref, password string) error
	Get(ref string) (string, error)
	Delete(ref string) error
}

// DefaultStore returns the file-backed test store when AGENT_DB_TEST_KEYRING_FILE is set,
// otherwise the OS-native keyring (Windows Credential Manager / Keychain / Secret Service).
func DefaultStore() (Store, error) {
	if testFile := strings.TrimSpace(os.Getenv("AGENT_DB_TEST_KEYRING_FILE")); testFile != "" {
		if !filepath.IsAbs(testFile) {
			return nil, apperr.New(apperr.CodeCredentialUnavailable, "AGENT_DB_TEST_KEYRING_FILE 必须是绝对路径", 4)
		}
		if err := paths.RejectSymlinks(testFile); err != nil {
			return nil, err
		}
		if err := paths.AssertOutsideRepo(testFile); err != nil {
			return nil, err
		}
		return &FileStore{path: filepath.Clean(testFile)}, nil
	}
	return OSKeyringStore{}, nil
}

type OSKeyringStore struct{}

func validateCredRef(ref string) error {
	if strings.TrimSpace(ref) == "" {
		return apperr.New(apperr.CodeInvalidArgument, "凭据引用不能为空", 2)
	}
	return nil
}

func (OSKeyringStore) Set(ref, password string) error {
	if err := validateCredRef(ref); err != nil {
		return err
	}
	if err := keyring.Set(keyringService, ref, password); err != nil {
		return apperr.New(apperr.CodeCredentialUnavailable, fmt.Sprintf("写入系统凭据库失败: %v", err), 4)
	}
	return nil
}

func IsNotFound(err error) bool {
	var ae *apperr.AppError
	if !errors.As(err, &ae) || ae.Code != apperr.CodeCredentialUnavailable || ae.Details == nil {
		return false
	}
	nf, _ := ae.Details["notFound"].(bool)
	return nf
}

func (OSKeyringStore) Get(ref string) (string, error) {
	if err := validateCredRef(ref); err != nil {
		return "", err
	}
	val, err := keyring.Get(keyringService, ref)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return "", apperr.WithDetails(apperr.CodeCredentialUnavailable, "凭据不存在: "+ref, 4, map[string]any{"notFound": true})
		}
		return "", apperr.New(apperr.CodeCredentialUnavailable, fmt.Sprintf("读取系统凭据库失败: %v", err), 4)
	}
	return val, nil
}

func (OSKeyringStore) Delete(ref string) error {
	if err := validateCredRef(ref); err != nil {
		return err
	}
	if err := keyring.Delete(keyringService, ref); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return apperr.New(apperr.CodeCredentialUnavailable, fmt.Sprintf("删除系统凭据失败: %v", err), 4)
	}
	return nil
}

type FileStore struct {
	mu   sync.Mutex
	path string
}

func NewFileStore(filePath string) *FileStore { return &FileStore{path: filePath} }

func (f *FileStore) lockPath() string { return f.path + ".lock" }

func (f *FileStore) Set(ref, password string) error {
	if err := validateCredRef(ref); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return paths.WithFileLock(f.lockPath(), 5*time.Second, func() error {
		m, err := f.load()
		if err != nil {
			return err
		}
		m[ref] = password
		return f.save(m)
	})
}

func (f *FileStore) Get(ref string) (string, error) {
	if err := validateCredRef(ref); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := paths.RejectSymlinks(f.path); err != nil {
		return "", err
	}
	if _, err := os.Lstat(f.path); os.IsNotExist(err) {
		return "", apperr.WithDetails(apperr.CodeCredentialUnavailable, "测试凭据不存在: "+ref, 4, map[string]any{"notFound": true})
	}
	var val string
	var found bool
	if err := paths.WithFileLock(f.lockPath(), 5*time.Second, func() error {
		m, err := f.load()
		if err != nil {
			return err
		}
		val, found = m[ref]
		return nil
	}); err != nil {
		return "", err
	}
	if !found {
		return "", apperr.WithDetails(apperr.CodeCredentialUnavailable, "测试凭据不存在: "+ref, 4, map[string]any{"notFound": true})
	}
	return val, nil
}

func (f *FileStore) Delete(ref string) error {
	if err := validateCredRef(ref); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return paths.WithFileLock(f.lockPath(), 5*time.Second, func() error {
		m, err := f.load()
		if err != nil {
			return err
		}
		delete(m, ref)
		return f.save(m)
	})
}

func (f *FileStore) load() (map[string]string, error) {
	if err := paths.RejectSymlinks(f.path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(f.path)
	if os.IsNotExist(err) || (err == nil && len(b) == 0) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, apperr.New(apperr.CodeCredentialUnavailable, err.Error(), 4)
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, apperr.New(apperr.CodeCredentialUnavailable, "凭据文件格式损坏", 4)
	}
	if m == nil {
		m = map[string]string{}
	}
	return m, nil
}

func (f *FileStore) save(m map[string]string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return apperr.New(apperr.CodeCredentialUnavailable, err.Error(), 4)
	}
	return paths.WriteAtomicFile(f.path, ".keyring-*.tmp", b, 0o600, apperr.CodeCredentialUnavailable)
}
