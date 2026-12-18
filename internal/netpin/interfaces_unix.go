//go:build !windows

package netpin

import "net"

func listInterfacesRaw() ([]InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []InterfaceInfo
	for _, item := range ifaces {
		addrs, err := item.Addrs()
		if err != nil {
			continue
		}
		var ipv4s []string
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if v4 := ipNet.IP.To4(); v4 != nil {
					ipv4s = append(ipv4s, v4.String())
				}
			}
		}
		out = append(out, InterfaceInfo{
			ID: item.Name, Name: item.Name, Index: item.Index,
			Up: item.Flags&net.FlagUp != 0, Loopback: item.Flags&net.FlagLoopback != 0, IPv4: ipv4s,
		})
	}
	return out, nil
}
