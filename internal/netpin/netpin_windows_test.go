//go:build windows

package netpin

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestBindSocketFDWindowsHostOrderVerify(t *testing.T) {
	fd, err := windows.Socket(windows.AF_INET, windows.SOCK_STREAM, windows.IPPROTO_TCP)
	if err != nil {
		t.Fatalf("create tcp socket: %v", err)
	}
	defer func() { _ = windows.Closesocket(fd) }()

	if err := bindSocketFD(uintptr(fd), InterfaceInfo{Index: 1}); err != nil {
		t.Fatalf("bindSocketFD(index=1) failed: %v", err)
	}

	ifaces, err := ListInterfaces()
	if err != nil {
		t.Fatalf("ListInterfaces: %v", err)
	}
	for _, it := range ifaces {
		if it.Up && !it.Loopback && it.Index > 0 {
			if err := bindSocketFD(uintptr(fd), it); err != nil {
				t.Fatalf("bindSocketFD(index=%d, id=%s) failed: %v", it.Index, it.ID, err)
			}
			break
		}
	}
}
