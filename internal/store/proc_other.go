//go:build !windows

package store

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func CurrentProcessStartTime() int64 {
	if runtime.GOOS != "linux" {
		return 0
	}
	ts, _, _ := readLinuxProcStartTicks(os.Getpid())
	return ts
}

func readLinuxProcStartTicks(pid int) (int64, bool, bool) {
	if runtime.GOOS != "linux" || pid <= 0 {
		return 0, false, false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false, false
	}
	raw := string(b)
	rparen := strings.LastIndexByte(raw, ')')
	if rparen < 0 || rparen+2 >= len(raw) {
		return 0, false, false
	}
	fields := strings.Fields(raw[rparen+2:])
	// Field index 0 is state ('Z'/'X' = zombie/dead); index 19 is starttime (col 22).
	if len(fields) <= 19 {
		return 0, false, false
	}
	if fields[0] == "Z" || fields[0] == "X" {
		return 0, true, false
	}
	v, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil || v <= 0 {
		return 0, false, false
	}
	return v, false, true
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func isProcessOwnerAlive(pid int, expectedStart int64) bool {
	if !isProcessAlive(pid) {
		return false
	}
	if runtime.GOOS == "linux" {
		ts, dead, ok := readLinuxProcStartTicks(pid)
		if dead {
			return false
		}
		if expectedStart > 0 && ok && ts != expectedStart {
			return false
		}
	}
	return true
}
