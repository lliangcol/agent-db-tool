//go:build !windows

package paths

import (
	"fmt"
	"os"
	"syscall"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

func verifySandboxDirPerms(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return apperr.New(apperr.CodePrivateRootInvalid, err.Error(), 3)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return apperr.New(apperr.CodePrivateRootInvalid, "报告沙箱路径必须是普通目录", 3)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return apperr.New(apperr.CodePrivateRootInvalid, fmt.Sprintf("报告沙箱目录属主非当前用户: %s", dir), 3)
		}
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return apperr.New(apperr.CodePrivateRootInvalid, fmt.Sprintf("加固报告沙箱目录权限失败: %v", err), 3)
		}
	}
	return nil
}
