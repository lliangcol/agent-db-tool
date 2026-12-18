//go:build windows

package paths

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ioReparseTagSymlink    uint32 = 0xA000000C
	ioReparseTagMountPoint uint32 = 0xA0000003
)

type fileAttributeTagInfo struct {
	FileAttributes uint32
	ReparseTag     uint32
}

// IsSymlinkOrJunction detects symlinks and NTFS directory junctions on Windows.
func IsSymlinkOrJunction(path string, info os.FileInfo) bool {
	if info == nil {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if info.Mode()&os.ModeIrregular == 0 {
		return false
	}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	h, err := windows.CreateFile(
		p16,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return true // fail-closed
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var tagInfo fileAttributeTagInfo
	if err := windows.GetFileInformationByHandleEx(
		h,
		windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&tagInfo)),
		uint32(unsafe.Sizeof(tagInfo)),
	); err != nil {
		return true // fail-closed
	}
	return tagInfo.ReparseTag == ioReparseTagSymlink || tagInfo.ReparseTag == ioReparseTagMountPoint
}
