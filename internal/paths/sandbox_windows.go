//go:build windows

package paths

import (
	"os"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

func verifySandboxDirPerms(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return apperr.New(apperr.CodePrivateRootInvalid, err.Error(), 3)
	}
	if !info.IsDir() || IsSymlinkOrJunction(dir, info) {
		return apperr.New(apperr.CodePrivateRootInvalid, "报告沙箱路径必须是普通目录", 3)
	}
	return nil
}
