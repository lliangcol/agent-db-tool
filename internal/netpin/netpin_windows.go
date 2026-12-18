//go:build windows

package netpin

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ipv4UnicastInterface = 31 // IP_UNICAST_IF on Windows IPPROTO_IP
	hasPlatformBind      = true
	bindSocketErrLabel   = "绑定网卡出口失败"
)

func listInterfacesRaw() ([]InterfaceInfo, error) {
	var size uint32 = 15000
	var buf []byte
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_PREFIX, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, err
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	var out []InterfaceInfo
	for cur := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); cur != nil; cur = cur.Next {
		var ipv4s []string
		for ua := cur.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if ua.Address.Sockaddr == nil {
				continue
			}
			if sa, err := ua.Address.Sockaddr.Sockaddr(); err == nil {
				if sa4, ok := sa.(*syscall.SockaddrInet4); ok {
					ipv4s = append(ipv4s, net.IPv4(sa4.Addr[0], sa4.Addr[1], sa4.Addr[2], sa4.Addr[3]).String())
				}
			}
		}
		out = append(out, InterfaceInfo{
			ID: windows.BytePtrToString(cur.AdapterName), Name: windows.UTF16PtrToString(cur.FriendlyName),
			Index: int(cur.IfIndex), Up: cur.OperStatus == windows.IfOperStatusUp,
			Loopback: cur.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK, IPv4: ipv4s,
		})
	}
	return out, nil
}

func bindSocketFD(fd uintptr, iface InterfaceInfo) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(iface.Index))
	ifIndexNetOrder := int(int32(binary.NativeEndian.Uint32(b[:])))
	if err := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipv4UnicastInterface, ifIndexNetOrder); err != nil {
		return err
	}
	got, err := windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipv4UnicastInterface)
	if err != nil {
		return err
	}
	if got != iface.Index {
		return fmt.Errorf("IP_UNICAST_IF verify mismatch: got=%d want=%d", got, iface.Index)
	}
	return nil
}
