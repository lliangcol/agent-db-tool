package netpin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

type InterfaceInfo struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Index    int      `json:"index"`
	Up       bool     `json:"up"`
	Loopback bool     `json:"loopback"`
	IPv4     []string `json:"ipv4"`
}

type PinConfig struct {
	NICID    string
	SourceIP string
}

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

const (
	ifaceCacheTTL      = 3 * time.Second
	maxDNSCacheEntries = 256
)

var (
	ifaceCacheMu     sync.Mutex
	ifaceCacheItems  []InterfaceInfo
	ifaceCacheExpiry time.Time
	dnsCacheMu       sync.Mutex
	dnsCache         = make(map[string]dnsCacheEntry)
)

type dnsCacheEntry struct {
	ip        string
	expiresAt time.Time
	staleAt   time.Time
}

func cloneInterfaces(items []InterfaceInfo) []InterfaceInfo {
	if items == nil {
		return nil
	}
	cp := make([]InterfaceInfo, len(items))
	for i, it := range items {
		if it.IPv4 != nil {
			it.IPv4 = append([]string(nil), it.IPv4...)
		}
		cp[i] = it
	}
	return cp
}

// ListInterfaces returns network interfaces with a 3-second in-memory TTL cache.
func ListInterfaces() ([]InterfaceInfo, error) {
	ifaceCacheMu.Lock()
	if time.Now().Before(ifaceCacheExpiry) && ifaceCacheItems != nil {
		cp := cloneInterfaces(ifaceCacheItems)
		ifaceCacheMu.Unlock()
		return cp, nil
	}
	ifaceCacheMu.Unlock()
	return RefreshInterfaces()
}

// RefreshInterfaces bypasses the TTL cache and queries OS network adapters immediately.
func RefreshInterfaces() ([]InterfaceInfo, error) {
	items, err := listInterfacesRaw()
	if err != nil {
		return nil, err
	}
	ifaceCacheMu.Lock()
	ifaceCacheItems = cloneInterfaces(items)
	ifaceCacheExpiry = time.Now().Add(ifaceCacheTTL)
	ifaceCacheMu.Unlock()
	return cloneInterfaces(items), nil
}

func ValidatePinConfig(nicID, sourceIP string) error {
	if nicID == "" && sourceIP == "" {
		return nil
	}
	if nicID == "" || sourceIP == "" {
		return apperr.New(apperr.CodeInvalidArgument, "绑定出口路径必须同时指定网卡标识（nic）与源 IP（source-ip）", 2)
	}
	ip := net.ParseIP(sourceIP)
	if ip == nil || ip.To4() == nil {
		return apperr.New(apperr.CodeInvalidArgument, "source-ip 必须是合法的 IPv4 地址", 2)
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return apperr.New(apperr.CodeInvalidArgument, "source-ip 必须是可路由的业务网卡 IPv4 地址", 2)
	}
	return nil
}

func ResolveActiveInterface(nicID, sourceIP string) (*InterfaceInfo, net.IP, error) {
	if strings.TrimSpace(nicID) == "" || strings.TrimSpace(sourceIP) == "" {
		return nil, nil, apperr.New(apperr.CodeInvalidArgument, "绑定出口路径必须同时指定网卡标识（nic）与源 IP（source-ip）", 2)
	}
	if err := ValidatePinConfig(nicID, sourceIP); err != nil {
		return nil, nil, err
	}
	srcIP := net.ParseIP(sourceIP).To4()
	ifaces, err := ListInterfaces()
	if err != nil {
		return nil, nil, apperr.New(apperr.CodeEgressPathUnavailable, fmt.Sprintf("枚举本机网卡失败: %v", err), 4)
	}
	if iface, ip, matchErr := matchActiveInterface(ifaces, nicID, srcIP); matchErr == nil {
		return iface, ip, nil
	}
	ifaces, err = RefreshInterfaces()
	if err != nil {
		return nil, nil, apperr.New(apperr.CodeEgressPathUnavailable, fmt.Sprintf("枚举本机网卡失败: %v", err), 4)
	}
	return matchActiveInterface(ifaces, nicID, srcIP)
}

func matchActiveInterface(ifaces []InterfaceInfo, nicID string, srcIP net.IP) (*InterfaceInfo, net.IP, error) {
	targetNorm := strings.TrimSpace(nicID)
	for i := range ifaces {
		item := &ifaces[i]
		if !strings.EqualFold(item.ID, targetNorm) && !strings.EqualFold(item.Name, targetNorm) {
			continue
		}
		if !item.Up || item.Loopback || item.Index <= 0 {
			return nil, nil, apperr.New(apperr.CodeEgressPathUnavailable, fmt.Sprintf("网卡 %s (%s) 未处于 UP 状态", item.Name, item.ID), 4)
		}
		for _, ipStr := range item.IPv4 {
			if ipStr == srcIP.String() {
				return item, srcIP, nil
			}
		}
		return nil, nil, apperr.New(apperr.CodeEgressPathUnavailable, fmt.Sprintf("网卡 %s 当前未绑定源 IP %s", item.Name, srcIP.String()), 4)
	}
	return nil, nil, apperr.New(apperr.CodeEgressPathUnavailable, fmt.Sprintf("未找到匹配的网卡: %s", nicID), 4)
}

func verifyBoundConn(conn net.Conn, sourceIP string, srcIP net.IP) (net.Conn, error) {
	localTCP, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || localTCP.IP.To4() == nil || !localTCP.IP.To4().Equal(srcIP) {
		_ = conn.Close()
		return nil, apperr.New(apperr.CodeEgressPathMismatch, fmt.Sprintf("实际源 IP (%v) 与预期 (%s) 不一致", conn.LocalAddr(), sourceIP), 4)
	}
	return conn, nil
}

func DefaultDialer() DialFunc {
	return (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext
}

// NewPinnedDialer returns a DialFunc bound to the configured NIC / source IP.
func NewPinnedDialer(cfg PinConfig) (DialFunc, error) {
	if cfg.NICID == "" && cfg.SourceIP == "" {
		return DefaultDialer(), nil
	}
	if err := ValidatePinConfig(cfg.NICID, cfg.SourceIP); err != nil {
		return nil, err
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		iface, srcIP, err := ResolveActiveInterface(cfg.NICID, cfg.SourceIP)
		if err != nil {
			return nil, err
		}
		var sockErr error
		dialer := &net.Dialer{
			Timeout: 15 * time.Second, KeepAlive: 30 * time.Second, LocalAddr: &net.TCPAddr{IP: srcIP},
		}
		if hasPlatformBind {
			dialer.Control = func(network, address string, c syscall.RawConn) error {
				if err := c.Control(func(fd uintptr) {
					if bErr := bindSocketFD(fd, *iface); bErr != nil {
						sockErr = bErr
					}
				}); err != nil {
					return err
				}
				return sockErr
			}
		}
		targetAddr, rErr := resolveIPv4Cached(ctx, addr)
		if rErr != nil {
			return nil, rErr
		}
		conn, err := dialer.DialContext(ctx, "tcp4", targetAddr)
		if err != nil {
			if sockErr != nil {
				return nil, apperr.New(apperr.CodeEgressPathMismatch, fmt.Sprintf("%s: %v", bindSocketErrLabel, sockErr), 4)
			}
			if shouldInvalidateDNSCacheOnDialErr(ctx, sockErr) {
				invalidateDNSCache(addr)
			}
			return nil, err
		}
		if sockErr != nil {
			_ = conn.Close()
			return nil, apperr.New(apperr.CodeEgressPathMismatch, fmt.Sprintf("%s: %v", bindSocketErrLabel, sockErr), 4)
		}
		return verifyBoundConn(conn, cfg.SourceIP, srcIP)
	}, nil
}

func shouldInvalidateDNSCacheOnDialErr(ctx context.Context, sockErr error) bool {
	return sockErr == nil && (ctx == nil || !errors.Is(ctx.Err(), context.Canceled))
}

func invalidateDNSCache(addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return
	}
	dnsCacheMu.Lock()
	delete(dnsCache, strings.ToLower(host))
	dnsCacheMu.Unlock()
}

func resolveIPv4Cached(ctx context.Context, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return "", apperr.New(apperr.CodeEgressPathUnavailable, "出口绑定仅支持 IPv4 地址: "+host, 4)
		}
		return addr, nil
	}
	cacheKey := strings.ToLower(host)
	now := time.Now()
	dnsCacheMu.Lock()
	entry, ok := dnsCache[cacheKey]
	dnsCacheMu.Unlock()
	if ok && now.Before(entry.expiresAt) {
		return net.JoinHostPort(entry.ip, port), nil
	}
	var ips []net.IP
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			err = ctx.Err()
			break
		}
		rCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		ips, err = net.DefaultResolver.LookupIP(rCtx, "ip4", host)
		cancel()
		if err == nil && len(ips) > 0 {
			resolved := ips[0].String()
			dnsCacheMu.Lock()
			if _, exists := dnsCache[cacheKey]; !exists && len(dnsCache) >= maxDNSCacheEntries {
				for k, v := range dnsCache {
					if now.After(v.staleAt) {
						delete(dnsCache, k)
					}
				}
				if len(dnsCache) >= maxDNSCacheEntries {
					var oldestKey string
					var oldestExp time.Time
					for k, v := range dnsCache {
						if oldestKey == "" || v.expiresAt.Before(oldestExp) {
							oldestKey, oldestExp = k, v.expiresAt
						}
					}
					if oldestKey != "" {
						delete(dnsCache, oldestKey)
					}
				}
			}
			dnsCache[cacheKey] = dnsCacheEntry{ip: resolved, expiresAt: now.Add(5 * time.Minute), staleAt: now.Add(15 * time.Minute)}
			dnsCacheMu.Unlock()
			return net.JoinHostPort(resolved, port), nil
		}
	}
	if ok && now.Before(entry.staleAt) {
		return net.JoinHostPort(entry.ip, port), nil
	}
	if err != nil {
		return "", err
	}
	return "", fmt.Errorf("未解析到 %s 的 IPv4 地址", host)
}
