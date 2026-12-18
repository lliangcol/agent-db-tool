package dbcore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/netpin"
	"github.com/lliangcol/agent-db-tool/internal/secret"
)

const (
	explainCacheMaxEntries = 256
	explainCacheTTL        = 60 * time.Second
	unhealthyCooldown      = 15 * time.Second
	agentDBDialNet         = "agentdb_tcp"
)

var registerDialOnce sync.Once

func ensureAgentDBDialer() {
	registerDialOnce.Do(func() {
		mysql.RegisterDialContext(agentDBDialNet, func(dCtx context.Context, encodedAddr string) (net.Conn, error) {
			parts := strings.SplitN(encodedAddr, "\t", 3)
			if len(parts) != 3 {
				return netpin.DefaultDialer()(dCtx, "tcp", encodedAddr)
			}
			nicID, sourceIP, hostPort := parts[0], parts[1], parts[2]
			if nicID == "" && sourceIP == "" {
				return netpin.DefaultDialer()(dCtx, "tcp", hostPort)
			}
			dialFn, err := netpin.NewPinnedDialer(netpin.PinConfig{NICID: nicID, SourceIP: sourceIP})
			if err != nil {
				return nil, err
			}
			return dialFn(dCtx, "tcp4", hostPort)
		})
	})
}

type explainCacheEntry struct {
	summary   *ExplainSummary
	expiresAt time.Time
}

type ManagedPool struct {
	Key          string
	ServerID     string
	Addr         string
	DBName       string
	Role         Role
	DB           *sql.DB
	KillDB       *sql.DB
	tlsName      string
	stateMu      sync.Mutex
	inFlight     int64
	retired      bool
	closeOnce    sync.Once
	explainMu    sync.Mutex
	explainCache map[string]explainCacheEntry
}

func (mp *ManagedPool) tryAcquire() bool {
	if mp == nil {
		return false
	}
	mp.stateMu.Lock()
	defer mp.stateMu.Unlock()
	if mp.retired {
		return false
	}
	mp.inFlight++
	return true
}

func (mp *ManagedPool) Release() {
	if mp == nil {
		return
	}
	mp.stateMu.Lock()
	if mp.inFlight > 0 {
		mp.inFlight--
	}
	shouldClose := mp.retired && mp.inFlight == 0
	mp.stateMu.Unlock()
	if shouldClose {
		mp.closeOnce.Do(func() { closeManagedPool(mp) })
	}
}

func retireManagedPool(mp *ManagedPool) {
	if mp == nil {
		return
	}
	mp.stateMu.Lock()
	mp.retired = true
	shouldClose := mp.inFlight == 0
	mp.stateMu.Unlock()
	if shouldClose {
		mp.closeOnce.Do(func() { closeManagedPool(mp) })
	}
}

func (mp *ManagedPool) GetCachedExplain(sqlHash string) (*ExplainSummary, bool) {
	if mp == nil || mp.Role != RoleRead {
		return nil, false
	}
	now := time.Now()
	mp.explainMu.Lock()
	defer mp.explainMu.Unlock()
	if mp.explainCache == nil {
		return nil, false
	}
	ent, ok := mp.explainCache[sqlHash]
	if !ok || now.After(ent.expiresAt) {
		if ok {
			delete(mp.explainCache, sqlHash)
		}
		return nil, false
	}
	return ent.summary, true
}

func (mp *ManagedPool) PutCachedExplain(sqlHash string, s *ExplainSummary) {
	if mp == nil || mp.Role != RoleRead || s == nil {
		return
	}
	now := time.Now()
	mp.explainMu.Lock()
	defer mp.explainMu.Unlock()
	if mp.explainCache == nil {
		mp.explainCache = make(map[string]explainCacheEntry, 32)
	}
	if len(mp.explainCache) >= explainCacheMaxEntries {
		for k, v := range mp.explainCache {
			if now.After(v.expiresAt) {
				delete(mp.explainCache, k)
			}
		}
		if len(mp.explainCache) >= explainCacheMaxEntries {
			for k := range mp.explainCache {
				delete(mp.explainCache, k)
				break
			}
		}
	}
	mp.explainCache[sqlHash] = explainCacheEntry{summary: s, expiresAt: now.Add(explainCacheTTL)}
}

func (mp *ManagedPool) ControlDB() *sql.DB {
	if mp != nil && mp.KillDB != nil {
		return mp.KillDB
	}
	if mp != nil {
		return mp.DB
	}
	return nil
}

func closeManagedPool(mp *ManagedPool) {
	if mp == nil {
		return
	}
	if mp.DB != nil {
		_ = mp.DB.Close()
	}
	if mp.KillDB != nil {
		_ = mp.KillDB.Close()
	}
	if mp.tlsName != "" {
		mysql.DeregisterTLSConfig(mp.tlsName)
	}
}

var globalTLSSeq atomic.Uint64

type Pool struct {
	Catalog   *catalog.Catalog
	Secrets   secret.Store
	mu        sync.Mutex
	closed    bool
	entries   map[string]*ManagedPool
	unhealthy map[string]time.Time
	serverGen map[string]uint64
	rrCounter atomic.Uint64
}

func NewPool(cat *catalog.Catalog, sec secret.Store) *Pool {
	return &Pool{
		Catalog:   cat,
		Secrets:   sec,
		entries:   make(map[string]*ManagedPool),
		unhealthy: make(map[string]time.Time),
		serverGen: make(map[string]uint64),
	}
}

func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	toClose := make([]*ManagedPool, 0, len(p.entries))
	for k, mp := range p.entries {
		toClose = append(toClose, mp)
		delete(p.entries, k)
	}
	p.mu.Unlock()
	for _, mp := range toClose {
		retireManagedPool(mp)
	}
}

func (p *Pool) InvalidateServer(serverID string) {
	p.mu.Lock()
	if p.serverGen == nil {
		p.serverGen = make(map[string]uint64)
	}
	p.serverGen[serverID]++
	var toClose []*ManagedPool
	for k, mp := range p.entries {
		if mp.ServerID == serverID {
			toClose = append(toClose, mp)
			delete(p.entries, k)
		}
	}
	p.mu.Unlock()
	for _, mp := range toClose {
		retireManagedPool(mp)
	}
}

func (p *Pool) evictKey(key string, target *ManagedPool) {
	p.mu.Lock()
	var victim *ManagedPool
	if cur, ok := p.entries[key]; ok && cur == target {
		victim = cur
		delete(p.entries, key)
	}
	p.mu.Unlock()
	if victim != nil {
		retireManagedPool(victim)
	}
}

func (p *Pool) markUnhealthy(candKey string) {
	p.mu.Lock()
	p.unhealthy[candKey] = time.Now().Add(unhealthyCooldown)
	p.mu.Unlock()
}

type endpointCandidate struct {
	Host, User, CredRef, TLSServer string
	Port                           int
}

func (c endpointCandidate) addrKey(serverID string) string {
	return fmt.Sprintf("%s|%s:%d", serverID, c.Host, c.Port)
}

func (p *Pool) buildReadCandidates(srv *catalog.ServerSpec, readPref string) ([]endpointCandidate, error) {
	if readPref == "" {
		readPref = "auto"
	}
	if readPref != "auto" && readPref != "replica" && readPref != "primary" {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("readPreference 仅支持 auto / replica / primary，收到: %q", readPref), 2)
	}
	if readPref == "replica" && len(srv.ReadEndpoints) == 0 {
		// Still inspect primary below; AcquireConn will reject if ident.ReadOnly is false.
		return []endpointCandidate{{Host: srv.Host, Port: srv.Port, User: srv.User, CredRef: srv.CredRef, TLSServer: srv.TLSServerName}}, nil
	}
	primary := endpointCandidate{Host: srv.Host, Port: srv.Port, User: srv.User, CredRef: srv.CredRef, TLSServer: srv.TLSServerName}
	if readPref == "primary" || len(srv.ReadEndpoints) == 0 {
		return []endpointCandidate{primary}, nil
	}
	n := len(srv.ReadEndpoints)
	start := int(p.rrCounter.Add(1)-1) % n
	now := time.Now()
	p.mu.Lock()
	healthy := make([]endpointCandidate, 0, n)
	cooling := make([]endpointCandidate, 0, n)
	for off := 0; off < n; off++ {
		ep := srv.ReadEndpoints[(start+off)%n]
		cand := endpointCandidate{Host: ep.Host, Port: ep.Port, User: srv.User, CredRef: srv.CredRef, TLSServer: srv.TLSServerName}
		if srv.ReadUser != "" {
			cand.User = srv.ReadUser
		}
		if srv.ReadCredRef != "" {
			cand.CredRef = srv.ReadCredRef
		}
		if srv.ReadTLSServer != "" {
			cand.TLSServer = srv.ReadTLSServer
		}
		ck := cand.addrKey(srv.ID)
		if exp, bad := p.unhealthy[ck]; bad {
			if now.Before(exp) {
				cooling = append(cooling, cand)
				continue
			}
			delete(p.unhealthy, ck)
		}
		healthy = append(healthy, cand)
	}
	p.mu.Unlock()
	return append(healthy, cooling...), nil
}

func (p *Pool) acquirePoolWithFlight(ctx context.Context, srv *catalog.ServerSpec, dbName string, role Role, cand endpointCandidate) (*ManagedPool, error) {
	for attempt := 0; attempt < 2; attempt++ {
		mp, err := p.getSinglePool(ctx, srv, dbName, role, cand)
		if err != nil {
			return nil, err
		}
		if mp.tryAcquire() {
			return mp, nil
		}
	}
	return nil, apperr.New(apperr.CodeConnectionFailed, "连接池正在轮换，请重试", 4)
}

func isContextCancelErr(ctx context.Context, _ error) bool {
	return ctx != nil && ctx.Err() != nil
}

func cancelAppErr(ctx context.Context, err error) *apperr.AppError {
	var ae *apperr.AppError
	if errors.As(err, &ae) && ae.Code == apperr.CodeQueryCancelled {
		return ae
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return apperr.AsAppError(err)
	}
	if ctx != nil && ctx.Err() != nil {
		return apperr.AsAppError(ctx.Err())
	}
	return apperr.AsAppError(err)
}

// AcquireConn returns a pooled connection, identity, and release callback that closes conn before releasing pool flight count.
func (p *Pool) AcquireConn(ctx context.Context, srv *catalog.ServerSpec, dbName string, role Role, readPref string) (*ManagedPool, *sql.Conn, *ServerIdentity, func(), error) {
	if role == RoleWrite {
		mp, err := p.acquirePoolWithFlight(ctx, srv, dbName, RoleWrite, endpointCandidate{Host: srv.Host, Port: srv.Port, User: srv.User, CredRef: srv.CredRef, TLSServer: srv.TLSServerName})
		if err != nil {
			return nil, nil, nil, nil, err
		}
		conn, err := mp.DB.Conn(ctx)
		if err != nil {
			mp.Release()
			if isContextCancelErr(ctx, err) {
				return nil, nil, nil, nil, cancelAppErr(ctx, err)
			}
			p.evictKey(mp.Key, mp)
			var ae *apperr.AppError
			if errors.As(err, &ae) {
				return nil, nil, nil, nil, ae
			}
			return nil, nil, nil, nil, apperr.New(apperr.CodeConnectionFailed, apperr.SanitizeMessage(err.Error()), 4)
		}
		release := func() {
			_ = conn.Close()
			mp.Release()
		}
		ident, err := ConnIdentity(ctx, conn)
		if err != nil {
			release()
			if isContextCancelErr(ctx, err) {
				return nil, nil, nil, nil, cancelAppErr(ctx, err)
			}
			return nil, nil, nil, nil, err
		}
		ident, err = RefreshConnReadOnly(ctx, conn, ident)
		if err != nil {
			release()
			if isContextCancelErr(ctx, err) {
				return nil, nil, nil, nil, cancelAppErr(ctx, err)
			}
			return nil, nil, nil, nil, err
		}
		return mp, conn, ident, release, nil
	}

	cands, err := p.buildReadCandidates(srv, readPref)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var lastErr error
	for _, cand := range cands {
		mp, err := p.acquirePoolWithFlight(ctx, srv, dbName, RoleRead, cand)
		if err != nil {
			if isContextCancelErr(ctx, err) {
				return nil, nil, nil, nil, cancelAppErr(ctx, err)
			}
			p.markUnhealthy(cand.addrKey(srv.ID))
			lastErr = err
			continue
		}
		conn, err := mp.DB.Conn(ctx)
		if err != nil {
			mp.Release()
			if isContextCancelErr(ctx, err) {
				return nil, nil, nil, nil, cancelAppErr(ctx, err)
			}
			var ae *apperr.AppError
			if errors.As(err, &ae) && ae.Code == apperr.CodeAccountPrivilegesDenied {
				return nil, nil, nil, nil, ae
			}
			p.evictKey(mp.Key, mp)
			p.markUnhealthy(cand.addrKey(srv.ID))
			lastErr = err
			continue
		}
		release := func() {
			_ = conn.Close()
			mp.Release()
		}
		ident, err := ConnIdentity(ctx, conn)
		if err != nil {
			release()
			if isContextCancelErr(ctx, err) {
				return nil, nil, nil, nil, cancelAppErr(ctx, err)
			}
			p.evictKey(mp.Key, mp)
			p.markUnhealthy(cand.addrKey(srv.ID))
			lastErr = err
			continue
		}
		if readPref == "replica" {
			ident, err = RefreshConnReadOnly(ctx, conn, ident)
			if err != nil {
				release()
				if isContextCancelErr(ctx, err) {
					return nil, nil, nil, nil, cancelAppErr(ctx, err)
				}
				p.evictKey(mp.Key, mp)
				p.markUnhealthy(cand.addrKey(srv.ID))
				lastErr = err
				continue
			}
			if len(srv.ReadEndpoints) == 0 && !ident.ReadOnly {
				release()
				return nil, nil, nil, nil, apperr.New(apperr.CodeInvalidArgument, "该服务器未配置只读副本节点（readEndpoints）且主库非只读（@@read_only=0），无法满足 readPreference=replica", 2)
			}
		}
		return mp, conn, ident, release, nil
	}
	if lastErr != nil {
		var ae *apperr.AppError
		if errors.As(lastErr, &ae) {
			return nil, nil, nil, nil, ae
		}
		return nil, nil, nil, nil, apperr.New(apperr.CodeConnectionFailed, fmt.Sprintf("所有只读节点不可用: %s", apperr.SanitizeMessage(lastErr.Error())), 4)
	}
	return nil, nil, nil, nil, apperr.New(apperr.CodeConnectionFailed, "无可用只读节点", 4)
}

func (p *Pool) resolveEndpointByAddr(srv *catalog.ServerSpec, role Role, addr string) (endpointCandidate, error) {
	primary := endpointCandidate{Host: srv.Host, Port: srv.Port, User: srv.User, CredRef: srv.CredRef, TLSServer: srv.TLSServerName}
	if addr == "" {
		if role == RoleWrite || len(srv.ReadEndpoints) == 0 {
			return primary, nil
		}
		return endpointCandidate{}, apperr.New(apperr.CodeInvalidArgument, "缺少执行节点地址，无法精确路由", 2)
	}
	if net.JoinHostPort(primary.Host, fmt.Sprintf("%d", primary.Port)) == addr {
		return primary, nil
	}
	for _, ep := range srv.ReadEndpoints {
		cand := endpointCandidate{Host: ep.Host, Port: ep.Port, User: srv.User, CredRef: srv.CredRef, TLSServer: srv.TLSServerName}
		if srv.ReadUser != "" {
			cand.User = srv.ReadUser
		}
		if srv.ReadCredRef != "" {
			cand.CredRef = srv.ReadCredRef
		}
		if srv.ReadTLSServer != "" {
			cand.TLSServer = srv.ReadTLSServer
		}
		if net.JoinHostPort(cand.Host, fmt.Sprintf("%d", cand.Port)) == addr {
			return cand, nil
		}
	}
	return endpointCandidate{}, apperr.New(apperr.CodeConnectionFailed, fmt.Sprintf("未找到匹配的执行节点 %s", addr), 4)
}

// AcquirePoolByAddr returns a ManagedPool pinned with an in-flight lease and a release callback
// so concurrent pool retirement defers closing underlying DB handles until the caller finishes.
func (p *Pool) AcquirePoolByAddr(ctx context.Context, srv *catalog.ServerSpec, dbName string, role Role, addr string) (*ManagedPool, func(), error) {
	cand, err := p.resolveEndpointByAddr(srv, role, addr)
	if err != nil {
		return nil, nil, err
	}
	mp, err := p.acquirePoolWithFlight(ctx, srv, dbName, role, cand)
	if err != nil {
		return nil, nil, err
	}
	return mp, mp.Release, nil
}

func poolKey(srv *catalog.ServerSpec, dbName string, role Role, cand endpointCandidate) string {
	return fmt.Sprintf("%s|%s|%s|%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%t|%d|%d|%d|%t|%s",
		role, srv.ID, cand.Host, cand.Port, cand.User, cand.CredRef, cand.TLSServer,
		dbName, srv.NICID, srv.SourceIP, srv.Env, srv.TLSMode, srv.TLSCaFile,
		srv.AllowProdNonSSL, srv.SelectLimit, srv.MaxExecMs, srv.MaxJoinSize, srv.AllowWriteDDL, srv.UpdatedAt)
}

func (p *Pool) getSinglePool(_ context.Context, srv *catalog.ServerSpec, dbName string, role Role, cand endpointCandidate) (*ManagedPool, error) {
	key := poolKey(srv, dbName, role, cand)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, apperr.New(apperr.CodeConnectionFailed, "连接池已关闭", 4)
	}
	if existing, ok := p.entries[key]; ok {
		p.mu.Unlock()
		return existing, nil
	}
	gen := p.serverGen[srv.ID]
	p.mu.Unlock()

	pwd, err := p.Secrets.Get(cand.CredRef)
	if err != nil {
		return nil, err
	}
	if srv.NICID != "" || srv.SourceIP != "" {
		if _, _, err := netpin.ResolveActiveInterface(srv.NICID, srv.SourceIP); err != nil {
			return nil, err
		}
	}
	ensureAgentDBDialer()

	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net = cand.User, pwd, agentDBDialNet
	cfg.Addr = srv.NICID + "\t" + srv.SourceIP + "\t" + net.JoinHostPort(cand.Host, fmt.Sprintf("%d", cand.Port))
	cfg.DBName = dbName
	readTimeout := 30 * time.Second
	if srv.MaxExecMs > 0 {
		if execTimeout := time.Duration(srv.MaxExecMs)*time.Millisecond + 5*time.Second; execTimeout > readTimeout {
			readTimeout = execTimeout
		}
	}
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = 10*time.Second, readTimeout, 30*time.Second
	cfg.ParseTime, cfg.InterpolateParams, cfg.MultiStatements = false, true, false
	cfg.Collation = "utf8mb4_unicode_ci"

	var tlsName string
	switch srv.TLSMode {
	case "verify-identity":
		if strings.TrimSpace(cand.TLSServer) == "" {
			return nil, apperr.New(apperr.CodeInvalidArgument, "启用 verify-identity 时必须提供 tlsServerName", 2)
		}
		caPEM, err := p.Catalog.ReadCAPEM(srv)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(caPEM) == "" {
			return nil, apperr.New(apperr.CodeInvalidArgument, "TLS verify-identity 缺少 CA 证书", 3)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, apperr.New(apperr.CodeInvalidArgument, "无法解析实例 CA PEM 证书", 3)
		}
		tlsCfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: cand.TLSServer}
		tlsName = fmt.Sprintf("agentdb_%d", globalTLSSeq.Add(1))
		if err := mysql.RegisterTLSConfig(tlsName, tlsCfg); err != nil {
			return nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("注册 TLS 配置失败: %v", err), 4)
		}
		cfg.TLSConfig = tlsName
	case "", "none":
		if srv.IsProdLike() && !srv.AllowProdNonSSL {
			return nil, apperr.New(apperr.CodeInvalidArgument, "生产/预发实例未启用 TLS 且未显式确认允许非 SSL", 3)
		}
	default:
		return nil, apperr.New(apperr.CodeInvalidArgument, "不支持的 tlsMode: "+srv.TLSMode, 2)
	}

	baseConn, err := mysql.NewConnector(cfg)
	if err != nil {
		if tlsName != "" {
			mysql.DeregisterTLSConfig(tlsName)
		}
		return nil, apperr.New(apperr.CodeConnectionFailed, fmt.Sprintf("构建数据库驱动连接器失败: %v", err), 4)
	}
	db := sql.OpenDB(&cagedConnector{base: baseConn, role: role, srv: srv})
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxIdleTime(5 * time.Minute)
	db.SetConnMaxLifetime(30 * time.Minute)

	// Dedicated control pool for KILL QUERY: uses raw connector (no read-cage handshake RTTs) so cancellation fits inside 2s budget.
	killDB := sql.OpenDB(baseConn)
	killDB.SetMaxOpenConns(2)
	killDB.SetMaxIdleConns(0)
	killDB.SetConnMaxIdleTime(30 * time.Second)
	killDB.SetConnMaxLifetime(5 * time.Minute)

	mp := &ManagedPool{Key: key, ServerID: srv.ID, Addr: net.JoinHostPort(cand.Host, fmt.Sprintf("%d", cand.Port)), DBName: dbName, Role: role, DB: db, KillDB: killDB, tlsName: tlsName}

	var stalePools []*ManagedPool
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		closeManagedPool(mp)
		return nil, apperr.New(apperr.CodeConnectionFailed, "连接池已关闭", 4)
	}
	if p.serverGen[srv.ID] != gen {
		p.mu.Unlock()
		closeManagedPool(mp)
		return nil, apperr.New(apperr.CodeConnectionFailed, "服务器配置已变更，请重试", 4)
	}
	if existing, ok := p.entries[key]; ok {
		p.mu.Unlock()
		closeManagedPool(mp)
		return existing, nil
	}
	for k, old := range p.entries {
		if k != key && old.ServerID == srv.ID && old.Role == role && old.Addr == mp.Addr && old.DBName == dbName {
			stalePools = append(stalePools, old)
			delete(p.entries, k)
		}
	}
	p.entries[key] = mp
	p.mu.Unlock()
	for _, old := range stalePools {
		retireManagedPool(old)
	}
	return mp, nil
}
