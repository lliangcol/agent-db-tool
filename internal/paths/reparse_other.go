//go:build !windows

package paths

import "os"

// IsSymlinkOrJunction detects symbolic links on non-Windows platforms.
func IsSymlinkOrJunction(_ string, info os.FileInfo) bool {
	return info != nil && info.Mode()&os.ModeSymlink != 0
}
