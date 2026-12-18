package paths

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

const aclMarkerFile = ".acl_initialized"

// ResolveHome determines and initializes the private state directory outside any git/go repository.
func ResolveHome() (string, error) {
	home := strings.TrimSpace(os.Getenv("AGENT_DB_HOME"))
	if home == "" {
		base, err := defaultAppBaseDir()
		if err != nil {
			return "", apperr.New(apperr.CodePrivateRootInvalid, err.Error(), 3)
		}
		home = filepath.Join(base, "agent-db-tool")
	}
	if !filepath.IsAbs(home) {
		return "", apperr.New(apperr.CodePrivateRootInvalid, "AGENT_DB_HOME 必须是绝对路径", 3)
	}
	clean := filepath.Clean(home)
	if err := RejectSymlinks(clean); err != nil {
		return "", err
	}
	if err := AssertOutsideRepo(clean); err != nil {
		return "", err
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return "", apperr.New(apperr.CodePrivateRootInvalid, fmt.Sprintf("创建数据目录失败: %v", err), 3)
	}
	marker := filepath.Join(clean, aclMarkerFile)
	if err := RejectSymlinks(marker); err != nil {
		return "", err
	}
	if !pathExists(marker) {
		lockPath := filepath.Join(clean, ".acl.lock")
		if err := WithFileLock(lockPath, 5*time.Second, func() error {
			if pathExists(marker) {
				return nil
			}
			if runtime.GOOS == "windows" {
				if err := hardenWindowsACL(clean); err != nil {
					return err
				}
			} else if err := os.Chmod(clean, 0o700); err != nil {
				return apperr.New(apperr.CodePrivateRootInvalid, err.Error(), 3)
			}
			if err := os.WriteFile(marker, []byte("ok\n"), 0o600); err != nil {
				return apperr.New(apperr.CodePrivateRootInvalid, fmt.Sprintf("写入 ACL 标记失败: %v", err), 3)
			}
			return nil
		}); err != nil {
			return "", err
		}
	}
	return clean, nil
}

func defaultAppBaseDir() (string, error) {
	if runtime.GOOS == "windows" {
		if dir := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); dir != "" {
			return dir, nil
		}
	}
	return os.UserConfigDir()
}

func isAllowedDarwinRootSymlink(cur, linkTarget string) bool {
	switch cur {
	case "/var":
		return linkTarget == "private/var" || linkTarget == "/private/var"
	case "/tmp":
		return linkTarget == "private/tmp" || linkTarget == "/private/tmp"
	case "/etc":
		return linkTarget == "private/etc" || linkTarget == "/private/etc"
	default:
		return false
	}
}

func isDarwinSystemSymlink(cur string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	target, err := os.Readlink(cur)
	return err == nil && isAllowedDarwinRootSymlink(cur, target)
}

// RejectSymlinks verifies that no existing component in target is a symbolic link or Windows junction.
func RejectSymlinks(target string) error {
	for cur := filepath.Clean(target); ; {
		if info, err := os.Lstat(cur); err == nil {
			if IsSymlinkOrJunction(cur, info) && !isDarwinSystemSymlink(cur) {
				return apperr.New(apperr.CodePrivateRootInvalid, "数据路径禁止包含符号链接: "+cur, 3)
			}
		} else if !os.IsNotExist(err) {
			return apperr.New(apperr.CodePrivateRootInvalid, err.Error(), 3)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

// AssertOutsideRepo ensures private data is never stored inside a repository checkout.
func AssertOutsideRepo(target string) error {
	cur := filepath.Clean(target)
	if resolved, err := filepath.EvalSymlinks(cur); err == nil {
		cur = resolved
	}
	stopAtHome := ""
	if base, err := defaultAppBaseDir(); err == nil && base != "" {
		cleanBase, cmpCur := filepath.Clean(base), cur
		if runtime.GOOS == "windows" {
			cleanBase, cmpCur = strings.ToLower(cleanBase), strings.ToLower(cmpCur)
		}
		if rel, rErr := filepath.Rel(cleanBase, cmpCur); rErr == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
			if home, hErr := os.UserHomeDir(); hErr == nil && home != "" {
				stopAtHome = filepath.Clean(home)
			}
		}
	}
	for {
		if stopAtHome != "" {
			same := cur == stopAtHome
			if runtime.GOOS == "windows" {
				same = strings.EqualFold(cur, stopAtHome)
			}
			if same {
				return nil
			}
		}
		if pathExists(filepath.Join(cur, ".git")) || pathExists(filepath.Join(cur, "go.mod")) {
			return apperr.New(apperr.CodePrivateRootInvalid, "私有数据目录禁止位于代码仓库内: "+cur, 3)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

func pathExists(p string) bool { _, err := os.Lstat(p); return err == nil }

var safeFileNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

// RejectUNCOrDevicePath rejects UNC, mixed-slash network, and Windows device namespace paths before any filesystem call.
func RejectUNCOrDevicePath(raw string) error {
	p := strings.TrimSpace(raw)
	if len(p) >= 2 && (p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') {
		return apperr.New(apperr.CodeInvalidArgument, "禁止使用 UNC 网络路径或设备命名空间路径", 2)
	}
	return nil
}

// ValidateSafeFileName validates a single-segment file name without directory separators or traversal.
func ValidateSafeFileName(name, requiredExt string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.Contains(trimmed, "..") {
		return "", apperr.New(apperr.CodeInvalidArgument, "文件名非法，禁止包含路径穿越或空名", 2)
	}
	if strings.ContainsAny(trimmed, `/\`) || !safeFileNameRe.MatchString(trimmed) {
		return "", apperr.New(apperr.CodeInvalidArgument, "文件名仅允许字母、数字、点、下划线与连字符，且须以字母或数字开头", 2)
	}
	if requiredExt != "" && !strings.EqualFold(filepath.Ext(trimmed), requiredExt) {
		return "", apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("文件名必须以 %s 结尾", requiredExt), 2)
	}
	return trimmed, nil
}

// ResolveReportSandboxDir returns a controlled 0700 sandbox directory outside repos and AGENT_DB_HOME.
func ResolveReportSandboxDir(home string) (string, error) {
	var candidates []string
	if cacheDir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheDir) != "" {
		candidates = append(candidates, filepath.Join(cacheDir, "agent-db-reports"))
	}
	if tmpDir := strings.TrimSpace(os.TempDir()); tmpDir != "" {
		candidates = append(candidates, filepath.Join(tmpDir, "agent-db-reports"))
	}
	var lastErr error
	for _, cand := range candidates {
		if err := RejectUNCOrDevicePath(cand); err != nil {
			lastErr = err
			continue
		}
		absDir, err := filepath.Abs(cand)
		if err != nil {
			lastErr = err
			continue
		}
		if err := RejectSymlinks(absDir); err != nil {
			lastErr = err
			continue
		}
		if err := AssertOutsideRepo(absDir); err != nil {
			lastErr = err
			continue
		}
		if IsInsideDir(absDir, home) {
			lastErr = apperr.New(apperr.CodePrivateRootInvalid, "报告沙箱目录禁止位于 AGENT_DB_HOME 内", 3)
			continue
		}
		if err := os.MkdirAll(absDir, 0o700); err != nil {
			lastErr = apperr.New(apperr.CodePrivateRootInvalid, fmt.Sprintf("创建报告沙箱目录失败: %v", err), 3)
			continue
		}
		if err := verifySandboxDirPerms(absDir); err != nil {
			lastErr = err
			continue
		}
		return absDir, nil
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", apperr.New(apperr.CodePrivateRootInvalid, "无法解析受控报告输出目录", 3)
}

// IsInsideDir reports whether target equals or is a subdirectory of baseDir.
func IsInsideDir(target, baseDir string) bool {
	if strings.TrimSpace(baseDir) == "" || strings.TrimSpace(target) == "" {
		return false
	}
	baseCmp, tgtCmp := filepath.Clean(baseDir), filepath.Clean(target)
	if runtime.GOOS == "windows" {
		baseCmp, tgtCmp = strings.ToLower(baseCmp), strings.ToLower(tgtCmp)
	}
	rel, err := filepath.Rel(baseCmp, tgtCmp)
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

func hardenWindowsACL(dir string) error {
	u, err := user.Current()
	if err != nil {
		return apperr.New(apperr.CodePrivateRootInvalid, fmt.Sprintf("获取当前用户失败: %v", err), 3)
	}
	principal := u.Username
	if strings.HasPrefix(u.Uid, "S-1-") {
		principal = "*" + u.Uid
	}
	icaclsPath := filepath.Join(`C:\Windows`, "System32", "icacls.exe")
	if sysRoot := strings.TrimSpace(os.Getenv("SystemRoot")); sysRoot != "" {
		icaclsPath = filepath.Join(sysRoot, "System32", "icacls.exe")
	}
	out, err := exec.Command(icaclsPath, dir, "/inheritance:r", "/grant:r", principal+":(OI)(CI)F", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F").CombinedOutput()
	if err != nil {
		return apperr.New(apperr.CodePrivateRootInvalid, fmt.Sprintf("加固目录 ACL 失败: %v (%s)", err, strings.TrimSpace(string(out))), 3)
	}
	return nil
}

// WithFileLock acquires an exclusive cross-process lock on lockPath before running fn.
func WithFileLock(lockPath string, timeout time.Duration, fn func() error) error {
	cleanLock := filepath.Clean(lockPath)
	if err := RejectSymlinks(cleanLock); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cleanLock), 0o700); err != nil {
		return apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	f, err := os.OpenFile(cleanLock, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return apperr.New(apperr.CodeInternalError, fmt.Sprintf("获取文件锁失败: %v", err), 4)
	}
	defer func() { _ = f.Close() }()

	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		locked, lockErr := tryLockFile(f)
		if lockErr != nil {
			return apperr.New(apperr.CodeInternalError, fmt.Sprintf("获取文件锁失败: %v", lockErr), 4)
		}
		if locked {
			defer func() { _ = unlockFile(f) }()
			return fn()
		}
		if time.Now().After(deadline) {
			return apperr.New(apperr.CodeInternalError, fmt.Sprintf("等待 %s 超时", filepath.Base(cleanLock)), 4)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// WriteAtomicFile writes data to a temporary file in dst's directory, fsyncs, and atomically renames it to dst.
func WriteAtomicFile(dst, pattern string, data []byte, perm os.FileMode, errCode string) error {
	if errCode == "" {
		errCode = apperr.CodeInternalError
	}
	if err := RejectSymlinks(dst); err != nil {
		return err
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return apperr.New(errCode, err.Error(), 4)
	}
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return apperr.New(errCode, err.Error(), 4)
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return apperr.New(errCode, err.Error(), 4)
	}
	if err := f.Chmod(perm); err != nil {
		cleanup()
		return apperr.New(errCode, err.Error(), 4)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return apperr.New(errCode, err.Error(), 4)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return apperr.New(errCode, err.Error(), 4)
	}
	for i := 0; i < 5; i++ {
		if err = os.Rename(tmp, dst); err == nil {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = os.Remove(tmp)
	return apperr.New(errCode, err.Error(), 4)
}
