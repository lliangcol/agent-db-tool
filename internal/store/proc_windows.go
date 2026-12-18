//go:build windows

package store

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

const stillActiveExitCode = 259

func CurrentProcessStartTime() int64 {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getpid()))
	if err != nil {
		return 0
	}
	defer func() { _ = windows.CloseHandle(h) }()
	ts, _ := processStartTime(h)
	return ts
}

func processStartTime(h windows.Handle) (int64, bool) {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	return creation.Nanoseconds(), true
}

func isProcessAlive(pid int) bool {
	return isProcessOwnerAlive(pid, 0)
}

func isProcessOwnerAlive(pid int, expectedStart int64) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	if code != stillActiveExitCode {
		return false
	}
	if expectedStart > 0 {
		if ts, ok := processStartTime(h); ok && ts != expectedStart {
			return false
		}
	}
	return true
}
