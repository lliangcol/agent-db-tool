package dbcore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/secret"
)

func TestBuildReadCandidatesRotationAndCooldown(t *testing.T) {
	p := NewPool(nil, nil)
	srv := &catalog.ServerSpec{
		ID:            "srv_1",
		Host:          "primary.local",
		Port:          3306,
		User:          "rw",
		CredRef:       "cred_rw",
		TLSServerName: "primary.tls",
		ReadUser:      "ro",
		ReadCredRef:   "cred_ro",
		ReadTLSServer: "replica.tls",
		ReadEndpoints: []secret.Endpoint{
			{Host: "rep1.local", Port: 3307},
			{Host: "rep2.local", Port: 3308},
		},
	}

	// Primary preference returns only primary
	prim, err := p.buildReadCandidates(srv, "primary")
	if err != nil || len(prim) != 1 || prim[0].Host != "primary.local" {
		t.Fatalf("primary pref: got %+v err=%v", prim, err)
	}

	// Auto rotates between replicas and applies ReadUser/ReadCredRef/ReadTLSServer
	c1, err := p.buildReadCandidates(srv, "auto")
	if err != nil || len(c1) != 2 || c1[0].User != "ro" || c1[0].CredRef != "cred_ro" || c1[0].TLSServer != "replica.tls" {
		t.Fatalf("auto first: got %+v err=%v", c1, err)
	}
	c2, err := p.buildReadCandidates(srv, "auto")
	if err != nil || len(c2) != 2 || c2[0].Host == c1[0].Host {
		t.Fatalf("expected round-robin rotation, c1[0]=%s c2[0]=%s err=%v", c1[0].Host, c2[0].Host, err)
	}

	// Unhealthy endpoint is demoted behind healthy ones until cooldown expires
	p.mu.Lock()
	p.unhealthy[c1[0].addrKey(srv.ID)] = time.Now().Add(time.Minute)
	p.mu.Unlock()
	c3, err := p.buildReadCandidates(srv, "auto")
	if err != nil || len(c3) != 2 || c3[0].Host == c1[0].Host || c3[1].Host != c1[0].Host {
		t.Fatalf("expected unhealthy %s demoted to tail, got %+v err=%v", c1[0].Host, c3, err)
	}

	// Expired cooldown recovers and cleans map entry
	p.mu.Lock()
	p.unhealthy[c1[0].addrKey(srv.ID)] = time.Now().Add(-time.Second)
	p.mu.Unlock()
	_, _ = p.buildReadCandidates(srv, "auto")
	p.mu.Lock()
	_, stillPresent := p.unhealthy[c1[0].addrKey(srv.ID)]
	p.mu.Unlock()
	if stillPresent {
		t.Fatalf("expected expired unhealthy entry cleaned up")
	}
}

func TestManagedPoolExplainCache(t *testing.T) {
	writePool := &ManagedPool{Role: RoleWrite}
	writePool.PutCachedExplain("h1", &ExplainSummary{EstimatedRows: 10})
	if _, ok := writePool.GetCachedExplain("h1"); ok {
		t.Fatalf("RoleWrite pool must bypass explain cache")
	}

	readPool := &ManagedPool{Role: RoleRead}
	readPool.PutCachedExplain("h1", &ExplainSummary{EstimatedRows: 42})
	got, ok := readPool.GetCachedExplain("h1")
	if !ok || got.EstimatedRows != 42 {
		t.Fatalf("expected cached EstimatedRows=42, got %+v ok=%v", got, ok)
	}

	// Expired entry is evicted on read
	readPool.explainMu.Lock()
	readPool.explainCache["expired"] = explainCacheEntry{summary: &ExplainSummary{EstimatedRows: 1}, expiresAt: time.Now().Add(-time.Second)}
	readPool.explainMu.Unlock()
	if _, ok := readPool.GetCachedExplain("expired"); ok {
		t.Fatalf("expected expired entry not returned")
	}

	// Eviction caps size at explainCacheMaxEntries
	for i := 0; i < explainCacheMaxEntries+10; i++ {
		readPool.PutCachedExplain(fmt.Sprintf("k_%d", i), &ExplainSummary{EstimatedRows: int64(i)})
	}
	readPool.explainMu.Lock()
	sz := len(readPool.explainCache)
	readPool.explainMu.Unlock()
	if sz > explainCacheMaxEntries {
		t.Fatalf("expected cache bounded to %d, got %d", explainCacheMaxEntries, sz)
	}
}

func TestManagedPoolRetireDefersCloseAndRejectsEmptyTLSServer(t *testing.T) {
	// Retire must defer closing KillDB until in-flight releases
	killDB, _ := sql.Open("stub_cage", "")
	mp := &ManagedPool{Key: "k1", ServerID: "srv_1", KillDB: killDB}
	if !mp.tryAcquire() {
		t.Fatal("expected tryAcquire to succeed")
	}
	retireManagedPool(mp)
	if mp.tryAcquire() {
		t.Fatal("expected tryAcquire on retired pool to fail")
	}
	if err := killDB.Ping(); err != nil {
		t.Fatalf("expected KillDB to stay open while in-flight=1, got %v", err)
	}
	mp.Release()
	if err := killDB.Ping(); err == nil {
		t.Fatal("expected KillDB to close once in-flight reaches 0")
	}

	// verify-identity with empty TLSServer must fail closed instead of leaking cfg.Addr
	sec := secret.NewFileStore(filepath.Join(t.TempDir(), "kr.json"))
	if sErr := sec.Set("c", "pw"); sErr != nil {
		t.Fatal(sErr)
	}
	p := NewPool(nil, sec)
	_, err := p.getSinglePool(context.Background(), &catalog.ServerSpec{
		ID: "srv_tls", Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "c", TLSMode: "verify-identity",
	}, "app", RoleRead, endpointCandidate{Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "c", TLSServer: ""})
	var ae *apperr.AppError
	if !errors.As(err, &ae) || ae.Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for empty TLSServer, got %v", err)
	}
}

func TestAcquirePoolByAddrDefersRetireCloseAndValidatesReadPreference(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	if err := sec.Set("cred_1", "pw"); err != nil {
		t.Fatal(err)
	}
	p := NewPool(nil, sec)
	defer p.Close()

	srv := &catalog.ServerSpec{
		ID: "srv_1", Env: "test", Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "cred_1",
		ReadEndpoints: []secret.Endpoint{{Host: "127.0.0.2", Port: 3307}},
	}
	mp, release, err := p.AcquirePoolByAddr(context.Background(), srv, "app", RoleRead, "127.0.0.2:3307")
	if err != nil {
		t.Fatalf("AcquirePoolByAddr failed: %v", err)
	}
	// Replace KillDB with stub_cage to observe deferred close across concurrent InvalidateServer.
	stubKill, err := sql.Open("stub_cage", "")
	if err != nil {
		t.Fatal(err)
	}
	origKill := mp.KillDB
	mp.KillDB = stubKill
	defer func() {
		if origKill != nil {
			_ = origKill.Close()
		}
	}()

	p.InvalidateServer(srv.ID)
	if err := stubKill.Ping(); err != nil {
		t.Fatalf("expected KillDB to stay open while AcquirePoolByAddr lease is held, got %v", err)
	}
	release()
	if err := stubKill.Ping(); err == nil {
		t.Fatal("expected KillDB to close after AcquirePoolByAddr release")
	}

	// Invalid readPreference must fail with INVALID_ARGUMENT instead of silently falling back to auto.
	for _, badPref := range []string{"master", "PRIMARY", "replicas"} {
		if _, err := p.buildReadCandidates(srv, badPref); err == nil {
			t.Fatalf("expected buildReadCandidates(%q) to fail", badPref)
		}
		if _, _, _, _, err := p.AcquireConn(context.Background(), srv, "app", RoleRead, badPref); err == nil {
			t.Fatalf("expected AcquireConn(%q) to fail", badPref)
		}
	}
}

type blockingSecretStore struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingSecretStore) Set(string, string) error { return nil }
func (b *blockingSecretStore) Delete(string) error      { return nil }
func (b *blockingSecretStore) Get(string) (string, error) {
	close(b.entered)
	<-b.release
	return "pw", nil
}

func TestPoolAcquireConnCancelAndCloseGenSafety(t *testing.T) {
	p := NewPool(catalog.New(t.TempDir()), stubSecretStore{})
	defer p.Close()
	srv := &catalog.ServerSpec{
		ID: "srv_cancel", Env: "test", Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "cred_1",
		ReadEndpoints: []secret.Endpoint{{Host: "127.0.0.2", Port: 3307}, {Host: "127.0.0.3", Port: 3308}},
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, _, _, err := p.AcquireConn(ctx, srv, "app", RoleRead, "auto")
	ae := apperr.AsAppError(err)
	if ae.Code != apperr.CodeQueryCancelled || ae.ExitCode != 5 {
		t.Fatalf("expected QUERY_CANCELLED (exit 5), got code=%s exit=%d err=%v", ae.Code, ae.ExitCode, err)
	}
	p.mu.Lock()
	unhealthyCount := len(p.unhealthy)
	p.mu.Unlock()
	if unhealthyCount != 0 {
		t.Fatalf("expected cancelled AcquireConn not to mark replicas unhealthy, got %d", unhealthyCount)
	}

	// Concurrent InvalidateServer while getSinglePool is unlocked inside Secrets.Get must reject stale pool insert.
	bInv := &blockingSecretStore{entered: make(chan struct{}), release: make(chan struct{})}
	pInv := NewPool(catalog.New(t.TempDir()), bInv)
	defer pInv.Close()
	invErrCh := make(chan error, 1)
	go func() {
		_, gErr := pInv.getSinglePool(context.Background(), srv, "app", RoleRead, endpointCandidate{Host: srv.Host, Port: srv.Port, User: srv.User, CredRef: srv.CredRef})
		invErrCh <- gErr
	}()
	<-bInv.entered
	pInv.InvalidateServer(srv.ID)
	close(bInv.release)
	if gErr := <-invErrCh; gErr == nil {
		t.Fatal("expected GetPool racing with InvalidateServer to fail")
	}
	pInv.mu.Lock()
	invEntries := len(pInv.entries)
	pInv.mu.Unlock()
	if invEntries != 0 {
		t.Fatalf("expected 0 entries after concurrent InvalidateServer, got %d", invEntries)
	}

	// Concurrent Close while getSinglePool is unlocked inside Secrets.Get must reject pool insert.
	bClose := &blockingSecretStore{entered: make(chan struct{}), release: make(chan struct{})}
	pClose := NewPool(catalog.New(t.TempDir()), bClose)
	closeErrCh := make(chan error, 1)
	go func() {
		_, gErr := pClose.getSinglePool(context.Background(), srv, "app", RoleRead, endpointCandidate{Host: srv.Host, Port: srv.Port, User: srv.User, CredRef: srv.CredRef})
		closeErrCh <- gErr
	}()
	<-bClose.entered
	pClose.Close()
	close(bClose.release)
	if gErr := <-closeErrCh; gErr == nil {
		t.Fatal("expected GetPool racing with Close to fail")
	}
	pClose.mu.Lock()
	entriesAfterClose := len(pClose.entries)
	pClose.mu.Unlock()
	if entriesAfterClose != 0 {
		t.Fatalf("expected 0 entries after concurrent Close, got %d", entriesAfterClose)
	}
}

type errConnector struct {
	fn func(context.Context) error
}

func (c errConnector) Connect(ctx context.Context) (driver.Conn, error) {
	return nil, c.fn(ctx)
}
func (c errConnector) Driver() driver.Driver { return nil }

func TestPoolAcquireConnPerEndpointTimeoutFailsOver(t *testing.T) {
	dlCtx, dlCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer dlCancel()
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()

	if isContextCancelErr(context.Background(), context.DeadlineExceeded) {
		t.Fatal("expected per-endpoint DeadlineExceeded with active caller ctx not to be treated as caller cancel")
	}
	if isContextCancelErr(context.Background(), apperr.New(apperr.CodeQueryCancelled, "srv timeout", 5)) {
		t.Fatal("expected server-side CodeQueryCancelled with active caller ctx not to be treated as caller cancel")
	}
	if !isContextCancelErr(dlCtx, nil) || !isContextCancelErr(cCtx, nil) {
		t.Fatal("expected done caller ctx to be treated as caller cancel")
	}

	p := NewPool(catalog.New(t.TempDir()), stubSecretStore{})
	defer p.Close()
	srv := &catalog.ServerSpec{
		ID: "srv_failover", Env: "test", Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "cred_1",
		ReadEndpoints: []secret.Endpoint{{Host: "127.0.0.2", Port: 3307}, {Host: "127.0.0.3", Port: 3308}},
	}
	key1 := poolKey(srv, "app", RoleRead, endpointCandidate{Host: "127.0.0.2", Port: 3307, User: srv.User, CredRef: srv.CredRef})
	key2 := poolKey(srv, "app", RoleRead, endpointCandidate{Host: "127.0.0.3", Port: 3308, User: srv.User, CredRef: srv.CredRef})

	cand2Tried := false
	mp1 := &ManagedPool{
		Key: key1, ServerID: srv.ID, Addr: "127.0.0.2:3307", DBName: "app", Role: RoleRead,
		DB: sql.OpenDB(errConnector{fn: func(context.Context) error { return context.DeadlineExceeded }}),
	}
	mp2 := &ManagedPool{
		Key: key2, ServerID: srv.ID, Addr: "127.0.0.3:3308", DBName: "app", Role: RoleRead,
		DB: sql.OpenDB(errConnector{fn: func(context.Context) error { cand2Tried = true; return errors.New("cand2 dialed") }}),
	}
	p.mu.Lock()
	p.entries[key1] = mp1
	p.entries[key2] = mp2
	p.mu.Unlock()

	_, _, _, _, err := p.AcquireConn(context.Background(), srv, "app", RoleRead, "auto")
	if !cand2Tried {
		t.Fatal("expected AcquireConn to fail over to candidate 2 when candidate 1 hit per-endpoint DeadlineExceeded")
	}
	ae := apperr.AsAppError(err)
	if ae.Code != apperr.CodeConnectionFailed || ae.ExitCode != 4 {
		t.Fatalf("expected CONNECTION_FAILED (exit 4), got code=%s exit=%d err=%v", ae.Code, ae.ExitCode, err)
	}
	p.mu.Lock()
	_, hasCand1Pool := p.entries[key1]
	_, hasCand1Unhealthy := p.unhealthy[srv.ID+"|127.0.0.2:3307"]
	p.mu.Unlock()
	if hasCand1Pool || !hasCand1Unhealthy {
		t.Fatalf("expected candidate 1 evicted and marked unhealthy, hasCand1Pool=%v hasCand1Unhealthy=%v", hasCand1Pool, hasCand1Unhealthy)
	}
}

func TestPoolKeyReusesMetadataOnlyUpdatesAndSplitsConfigChanges(t *testing.T) {
	home := t.TempDir()
	cat := catalog.New(home)
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	if err := sec.Set("c1", "pw"); err != nil {
		t.Fatal(err)
	}
	p := NewPool(cat, sec)
	defer p.Close()

	srv := &catalog.ServerSpec{
		ID: "srv_k", Env: "dev", Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "c1",
		TLSMode: "none", MaxExecMs: 1000, SelectLimit: 100, UpdatedAt: "2026-12-01T00:00:00Z",
	}
	cand := endpointCandidate{Host: srv.Host, Port: srv.Port, User: srv.User, CredRef: srv.CredRef}
	mp1, err := p.getSinglePool(context.Background(), srv, "app", RoleRead, cand)
	if err != nil {
		t.Fatal(err)
	}
	// Discovery-only update (VerifiedAt, Engine, Version, CatalogDBs with unchanged UpdatedAt) must reuse the exact same ManagedPool
	srvMeta := *srv
	srvMeta.VerifiedAt = "2026-12-10T00:00:00Z"
	srvMeta.Engine = "mariadb"
	srvMeta.Version = "11.4.0"
	srvMeta.CatalogDBs = []string{"app"}
	mp2, err := p.getSinglePool(context.Background(), &srvMeta, "app", RoleRead, cand)
	if err != nil {
		t.Fatal(err)
	}
	if mp1 != mp2 {
		t.Fatalf("expected discovery-only update to reuse ManagedPool, got %p vs %p", mp1, mp2)
	}
	// Cross-process secret/CA rotation (UpdatedAt bump) or config change (MaxExecMs) must produce a distinct ManagedPool
	srvRot := *srv
	srvRot.UpdatedAt = "2026-12-10T01:00:00Z"
	mpRot, err := p.getSinglePool(context.Background(), &srvRot, "app", RoleRead, cand)
	if err != nil {
		t.Fatal(err)
	}
	if mp1 == mpRot {
		t.Fatalf("expected UpdatedAt rotation to create a new ManagedPool")
	}
	srvCfg := *srv
	srvCfg.MaxExecMs = 5000
	mp3, err := p.getSinglePool(context.Background(), &srvCfg, "app", RoleRead, cand)
	if err != nil {
		t.Fatal(err)
	}
	if mp1 == mp3 {
		t.Fatalf("expected MaxExecMs change to create a new ManagedPool")
	}
}

type countingROConnector struct {
	queries *int
	roVal   int64
}

func (c *countingROConnector) Connect(context.Context) (driver.Conn, error) {
	tc := &trackedConn{
		Conn:  &countingROConn{queries: c.queries, roVal: c.roVal},
		ident: &ServerIdentity{Engine: "mysql", ReadOnly: true},
	}
	tc.freshReadOnly.Store(true)
	return tc, nil
}
func (c *countingROConnector) Driver() driver.Driver { return nil }

type countingROConn struct {
	queries *int
	roVal   int64
}

func (c *countingROConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *countingROConn) Close() error                        { return nil }
func (c *countingROConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *countingROConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	*c.queries++
	return &singleCellRows{col: "@@read_only", val: c.roVal}, nil
}

func TestRefreshConnReadOnlySkipsFreshOnce(t *testing.T) {
	queries := 0
	db := sql.OpenDB(&countingROConnector{queries: &queries, roVal: 0})
	defer db.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	ident, err := ConnIdentity(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	// First refresh on freshly handshaken trackedConn must be 0 RTT
	id1, err := RefreshConnReadOnly(context.Background(), conn, ident)
	if err != nil {
		t.Fatal(err)
	}
	if queries != 0 || !id1.ReadOnly {
		t.Fatalf("expected 0 RTT and ReadOnly=true on fresh conn, got queries=%d ro=%v", queries, id1.ReadOnly)
	}
	// Second refresh on same conn must hit live SELECT @@read_only
	id2, err := RefreshConnReadOnly(context.Background(), conn, ident)
	if err != nil {
		t.Fatal(err)
	}
	if queries != 1 || id2.ReadOnly {
		t.Fatalf("expected 1 live query and ReadOnly=false on reused conn, got queries=%d ro=%v", queries, id2.ReadOnly)
	}

	// Idle pool reuse after a plain query (no RefreshConnReadOnly on first checkout) must also clear freshReadOnly via ResetSession
	queriesIdle := 0
	dbIdle := sql.OpenDB(&countingROConnector{queries: &queriesIdle, roVal: 0})
	defer dbIdle.Close()
	dbIdle.SetMaxIdleConns(1)
	c1, err := dbIdle.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}
	c2, err := dbIdle.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	identIdle, err := ConnIdentity(context.Background(), c2)
	if err != nil {
		t.Fatal(err)
	}
	idIdle, err := RefreshConnReadOnly(context.Background(), c2, identIdle)
	if err != nil {
		t.Fatal(err)
	}
	if queriesIdle != 1 || idIdle.ReadOnly {
		t.Fatalf("expected ResetSession to clear freshReadOnly on idle pool reuse, got queries=%d ro=%v", queriesIdle, idIdle.ReadOnly)
	}
}
