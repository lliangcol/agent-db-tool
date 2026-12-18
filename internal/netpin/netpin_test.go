package netpin

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

func TestValidatePinConfig(t *testing.T) {
	if err := ValidatePinConfig("", ""); err != nil {
		t.Fatalf("empty pin config should be valid: %v", err)
	}
	if err := ValidatePinConfig("eth0", ""); err == nil {
		t.Fatalf("expected error when sourceIP missing")
	}
	if err := ValidatePinConfig("eth0", "127.0.0.1"); err == nil {
		t.Fatalf("expected error for loopback sourceIP")
	}
	if err := ValidatePinConfig("eth0", "10.20.30.40"); err != nil {
		t.Fatalf("valid pin config rejected: %v", err)
	}
}

func TestListInterfaces(t *testing.T) {
	ifaces, err := ListInterfaces()
	if err != nil {
		t.Fatalf("ListInterfaces failed: %v", err)
	}
	if len(ifaces) == 0 {
		t.Fatalf("expected at least one network interface")
	}
}

func TestMatchActiveInterfaceAndVerifyBoundConn(t *testing.T) {
	ifaces := []InterfaceInfo{
		{ID: "eth0", Name: "Ethernet0", Index: 2, Up: true, Loopback: false, IPv4: []string{"10.20.30.40"}},
		{ID: "eth1", Name: "DownNIC", Index: 3, Up: false, Loopback: false, IPv4: []string{"10.20.30.41"}},
	}
	srcIP := net.ParseIP("10.20.30.40").To4()
	if got, ip, err := matchActiveInterface(ifaces, "eth0", srcIP); err != nil || got.ID != "eth0" || !ip.Equal(srcIP) {
		t.Fatalf("expected eth0 match, got iface=%+v ip=%v err=%v", got, ip, err)
	}
	if _, _, err := matchActiveInterface(ifaces, "eth1", net.ParseIP("10.20.30.41").To4()); err == nil {
		t.Fatal("expected down interface to be rejected")
	}
	if _, _, err := matchActiveInterface(ifaces, "eth0", net.ParseIP("10.20.30.99").To4()); err == nil {
		t.Fatal("expected unbound IP to be rejected")
	}
	if _, _, err := matchActiveInterface(ifaces, "missing", srcIP); err == nil {
		t.Fatal("expected unknown interface to be rejected")
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if _, err := verifyBoundConn(c1, "10.20.30.40", srcIP); err == nil {
		t.Fatal("expected non-TCPAddr net.Pipe to fail verifyBoundConn")
	}

	gotAddr, err := resolveIPv4Cached(context.Background(), "127.0.0.1:3306")
	if err != nil || gotAddr != "127.0.0.1:3306" {
		t.Fatalf("expected literal IPv4 passthrough, got %q err=%v", gotAddr, err)
	}

	if _, _, err := ResolveActiveInterface("nonexistent-nic-xyz", "10.20.30.40"); err == nil {
		t.Fatal("expected ResolveActiveInterface to fail for nonexistent NIC")
	}
	if _, _, err := ResolveActiveInterface("", ""); err == nil || apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for ResolveActiveInterface(\"\", \"\"), got %v", err)
	}
}

func TestDNSCacheCaseInsensitiveAndInvalidate(t *testing.T) {
	dnsCacheMu.Lock()
	dnsCache = make(map[string]dnsCacheEntry)
	dnsCache["db.example.internal"] = dnsCacheEntry{
		ip:        "10.0.0.5",
		expiresAt: time.Now().Add(5 * time.Minute),
		staleAt:   time.Now().Add(15 * time.Minute),
	}
	dnsCacheMu.Unlock()
	t.Cleanup(func() {
		dnsCacheMu.Lock()
		dnsCache = make(map[string]dnsCacheEntry)
		dnsCacheMu.Unlock()
	})

	got, err := resolveIPv4Cached(context.Background(), "DB.Example.Internal:3306")
	if err != nil || got != "10.0.0.5:3306" {
		t.Fatalf("expected case-insensitive DNS cache hit 10.0.0.5:3306, got %q err=%v", got, err)
	}

	invalidateDNSCache("DB.Example.Internal:3306")
	dnsCacheMu.Lock()
	_, stillExists := dnsCache["db.example.internal"]
	dnsCacheMu.Unlock()
	if stillExists {
		t.Fatal("expected invalidateDNSCache to delete cached host")
	}

	dlCtx, dlCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer dlCancel()
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	if !shouldInvalidateDNSCacheOnDialErr(context.Background(), nil) {
		t.Fatal("expected active ctx dial error to invalidate DNS cache")
	}
	if !shouldInvalidateDNSCacheOnDialErr(dlCtx, nil) {
		t.Fatal("expected per-dial DeadlineExceeded to invalidate stale blackholed DNS cache")
	}
	if shouldInvalidateDNSCacheOnDialErr(cCtx, nil) {
		t.Fatal("expected explicit context.Canceled not to invalidate DNS cache")
	}
	if shouldInvalidateDNSCacheOnDialErr(context.Background(), errors.New("bind fail")) {
		t.Fatal("expected local socket bind error not to invalidate DNS cache")
	}
}
