//go:build !windows && !linux && !darwin

package netpin

const (
	hasPlatformBind    = false
	bindSocketErrLabel = ""
)

func bindSocketFD(uintptr, InterfaceInfo) error { return nil }
