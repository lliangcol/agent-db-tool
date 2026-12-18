//go:build darwin

package netpin

import "golang.org/x/sys/unix"

const (
	hasPlatformBind    = true
	bindSocketErrLabel = "绑定网卡出口 (IP_BOUND_IF) 失败"
)

func bindSocketFD(fd uintptr, iface InterfaceInfo) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
}
