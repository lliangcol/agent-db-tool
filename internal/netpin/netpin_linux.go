//go:build linux

package netpin

import "golang.org/x/sys/unix"

const (
	hasPlatformBind    = true
	bindSocketErrLabel = "绑定网卡出口 (SO_BINDTODEVICE) 失败"
)

func bindSocketFD(fd uintptr, iface InterfaceInfo) error {
	return unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface.Name)
}
