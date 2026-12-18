package test_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/dbcore"
	"github.com/lliangcol/agent-db-tool/internal/engine"
	"github.com/lliangcol/agent-db-tool/internal/mcp"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	"github.com/lliangcol/agent-db-tool/internal/store"
)

func findMariaDBBins() (installBin, daemonBin string, ok bool) {
	candidates := []string{}
	if envDir := strings.TrimSpace(os.Getenv("AGENT_DB_MARIADB_BIN_DIR")); envDir != "" {
		candidates = append(candidates, envDir)
	}
	candidates = append(candidates,
		`/usr/sbin`,
		`/usr/bin`,
		`/usr/local/bin`,
		`/usr/local/mysql/bin`,
	)
	daemonNames := []string{"mariadbd.exe", "mariadbd", "mysqld.exe", "mysqld"}
	installNames := []string{"mariadb-install-db.exe", "mariadb-install-db", "mysql_install_db"}

	var foundDaemon, foundInstall string
	for _, binName := range []string{"mariadbd", "mysqld"} {
		if p, err := exec.LookPath(binName); err == nil {
			foundDaemon = p
			break
		}
	}
	for _, binName := range []string{"mariadb-install-db", "mysql_install_db"} {
		if p, err := exec.LookPath(binName); err == nil {
			foundInstall = p
			break
		}
	}
	for _, dir := range candidates {
		if foundDaemon == "" {
			for _, dn := range daemonNames {
				p := filepath.Join(dir, dn)
				if _, err := os.Stat(p); err == nil {
					foundDaemon = p
					break
				}
			}
		}
		if foundInstall == "" {
			for _, in := range installNames {
				p := filepath.Join(dir, in)
				if _, err := os.Stat(p); err == nil {
					foundInstall = p
					break
				}
			}
		}
		if foundDaemon != "" && foundInstall != "" {
			return foundInstall, foundDaemon, true
		}
	}
	return "", "", false
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startTempMariaDB(t *testing.T) (port int, cleanup func()) {
	t.Helper()
	installBin, daemonBin, ok := findMariaDBBins()
	if !ok {
		if os.Getenv("AGENT_DB_REQUIRE_MARIADB_E2E") == "1" {
			t.Fatalf("AGENT_DB_REQUIRE_MARIADB_E2E=1 set but mariadbd / mariadb-install-db not found")
		}
		t.Skip("mariadbd / mariadb-install-db not found")
	}

	tmpRoot := t.TempDir()
	dataDir := filepath.Join(tmpRoot, "datadir")
	port = freeTCPPort(t)

	var initArgs []string
	if runtime.GOOS == "windows" {
		initArgs = []string{"--datadir=" + dataDir, "--default-user"}
	} else {
		initArgs = []string{"--no-defaults", "--datadir=" + dataDir, "--auth-root-authentication-method=normal", "--skip-test-db"}
	}
	initCmd := exec.Command(installBin, initArgs...)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("mariadb-install-db failed: %v\n%s", err, string(out))
	}

	ctx, cancel := context.WithCancel(context.Background())
	srvArgs := []string{
		"--no-defaults",
		"--datadir=" + dataDir,
		fmt.Sprintf("--port=%d", port),
		"--bind-address=127.0.0.1",
		"--console",
	}
	if runtime.GOOS != "windows" {
		srvArgs = append(srvArgs,
			"--socket="+filepath.Join(tmpRoot, "mariadbd.sock"),
			"--pid-file="+filepath.Join(tmpRoot, "mariadbd.pid"),
		)
	}
	srvCmd := exec.CommandContext(ctx, daemonBin, srvArgs...)
	var logBuf bytes.Buffer
	srvCmd.Stdout = &logBuf
	srvCmd.Stderr = &logBuf
	if err := srvCmd.Start(); err != nil {
		cancel()
		t.Fatalf("start mariadbd failed: %v", err)
	}

	dsn := fmt.Sprintf("root@tcp(127.0.0.1:%d)/", port)
	deadline := time.Now().Add(20 * time.Second)
	var ready bool
	for time.Now().Before(deadline) {
		db, err := sql.Open("mysql", dsn)
		if err == nil {
			if pErr := db.Ping(); pErr == nil {
				_, _ = db.Exec(`CREATE DATABASE IF NOT EXISTS app`)
				_, _ = db.Exec(`CREATE TABLE IF NOT EXISTS app.items (id BIGINT UNSIGNED PRIMARY KEY, name VARCHAR(64) NOT NULL, amount DECIMAL(18,4) NOT NULL) ENGINE=InnoDB`)
				_, _ = db.Exec(`INSERT INTO app.items (id, name, amount) VALUES (18446744073709551615, 'omega-max', 99.9900), (9007199254740993, 'alpha', 12345.6789), (2, 'beta', 0.0001)`)
				_, _ = db.Exec(`CREATE TABLE IF NOT EXISTS app.src_rows (id INT PRIMARY KEY) ENGINE=InnoDB`)
				_, _ = db.Exec(`CREATE TABLE IF NOT EXISTS app.dst_rows (id INT PRIMARY KEY) ENGINE=InnoDB`)
				_, _ = db.Exec(`INSERT INTO app.src_rows (id) WITH RECURSIVE s(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM s WHERE n < 600) SELECT n FROM s`)
				_, _ = db.Exec(`CREATE USER IF NOT EXISTS 'agent_ro'@'127.0.0.1' IDENTIFIED BY 'ro_pass'`)
				_, _ = db.Exec(`GRANT SELECT, SHOW VIEW ON app.* TO 'agent_ro'@'127.0.0.1'`)
				_, _ = db.Exec(`CREATE USER IF NOT EXISTS 'agent_rw'@'127.0.0.1' IDENTIFIED BY 'rw_pass'`)
				_, _ = db.Exec(`GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER ON app.* TO 'agent_rw'@'127.0.0.1'`)
				_, _ = db.Exec(`FLUSH PRIVILEGES`)
				_ = db.Close()
				ready = true
				break
			}
			_ = db.Close()
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !ready {
		cancel()
		_ = srvCmd.Wait()
		t.Fatalf("mariadbd did not become ready in time:\n%s", logBuf.String())
	}

	return port, func() {
		cancel()
		_ = srvCmd.Wait()
	}
}

func TestE2EMariaDBFullWorkflowAndRegressions(t *testing.T) {
	port, stopDB := startTempMariaDB(t)
	defer stopDB()

	home := t.TempDir()
	krFile := filepath.Join(home, "keyring.json")
	sec := secret.NewFileStore(krFile)
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	execEngine := engine.NewExecutor(home, st, sec)
	defer execEngine.Close()

	// 1. Import production (read-only) and dev (read-write) servers
	prodEnv := fmt.Sprintf("AGENT_DB_ENV=prod\nAGENT_DB_ALIAS=shop-prod\nAGENT_DB_PRODUCTION_READONLY=true\nAGENT_DB_PROD_READONLY_ALLOW_NON_SSL=true\nDB_HOST=127.0.0.1\nDB_PORT=%d\nDB_USER=agent_ro\nDB_PASSWORD=ro_pass\nDB_SSL=0\n", port)
	prodSrv, err := execEngine.ImportServerFromEnv([]byte(prodEnv), home, "", false)
	if err != nil {
		t.Fatalf("import prod: %v", err)
	}

	// Dev server with 1 dead read endpoint + 1 live read endpoint for failover testing
	deadPort := freeTCPPort(t)
	devEnv := fmt.Sprintf("AGENT_DB_ENV=dev\nAGENT_DB_ALIAS=shop-dev\nDB_HOST=127.0.0.1\nDB_PORT=%d\nDB_USER=agent_rw\nDB_PASSWORD=rw_pass\nDB_READ_ENDPOINTS=127.0.0.1:%d,127.0.0.1:%d\nDB_READ_USER=agent_ro\nDB_READ_PASSWORD=ro_pass\nDB_SSL=0\n", port, deadPort, port)
	devSrv, err := execEngine.ImportServerFromEnv([]byte(devEnv), home, "", false)
	if err != nil {
		t.Fatalf("import dev: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 2. Discover & InspectTable
	disc, err := execEngine.Discover(ctx, "shop-prod")
	if err != nil || disc.Engine != "mariadb" || len(disc.CatalogDBs) == 0 {
		t.Fatalf("discover failed: disc=%+v err=%v", disc, err)
	}
	insp, err := execEngine.InspectTable(ctx, "shop-prod", "app", "items", "", "auto")
	if err != nil || !strings.Contains(apperr.MarshalJSON(insp), "amount") {
		t.Fatalf("inspect-table failed: insp=%+v err=%v", insp, err)
	}
	inspTables, err := execEngine.InspectSchema(ctx, engine.InspectOptions{
		ServerIDOrAlias: "shop-prod", Database: "app", Detail: engine.InspectDetailTables,
	})
	if err != nil || !strings.Contains(apperr.MarshalJSON(inspTables), "items") {
		t.Fatalf("inspect-schema(tables) failed: insp=%+v err=%v", inspTables, err)
	}
	inspFull, err := execEngine.InspectSchema(ctx, engine.InspectOptions{
		ServerIDOrAlias: "shop-prod", Database: "app", Table: "items", Detail: engine.InspectDetailFull,
	})
	fullJSON := apperr.MarshalJSON(inspFull)
	if err != nil || !strings.Contains(fullJSON, "PRIMARY") || !strings.Contains(strings.ToLower(fullJSON), "decimal") {
		t.Fatalf("inspect-schema(full) failed: insp=%s err=%v", fullJSON, err)
	}

	// 3. Query lossless UNSIGNED BIGINT & BIGINT (> 2^53) & DECIMAL + compact format + streaming
	var frames []engine.StreamFrame
	qRec := execEngine.Query(ctx, engine.QueryOptions{
		ServerIDOrAlias: prodSrv.ID,
		Database:        "app",
		SQL:             "SELECT id, name, amount FROM items WHERE id IN (?, ?) ORDER BY id DESC",
		Params:          []any{"18446744073709551615", "9007199254740993"},
		Format:          "compact",
		OnFrame: func(f engine.StreamFrame) error {
			frames = append(frames, f)
			return nil
		},
	})
	if qRec.State != apperr.StateQuerySucceeded || qRec.RowCount != "2" {
		t.Fatalf("query failed: %+v", qRec)
	}
	if len(frames) < 2 {
		t.Fatalf("expected start + data stream frames, got %d", len(frames))
	}
	rawData := apperr.MarshalJSON(qRec.Data)
	if !strings.Contains(rawData, `"18446744073709551615"`) || !strings.Contains(rawData, `"9007199254740993"`) || !strings.Contains(rawData, `"12345.6789"`) {
		t.Fatalf("expected lossless unsigned/signed bigint and decimal strings, got: %s", rawData)
	}

	// 3b. Read-only streaming export (csv + formula sanitization, jsonl lossless bigint, max-rows partial truncation, 0 result_pages)
	csvOut := filepath.Join(t.TempDir(), "items.csv")
	expCSV := execEngine.ExportReadOnly(ctx, engine.ExportOptions{
		ServerIDOrAlias: prodSrv.ID,
		Database:        "app",
		SQL:             "SELECT id, '=CMD()' AS formula, amount FROM items WHERE id = ?",
		Params:          []any{"18446744073709551615"},
		OutPath:         csvOut,
		Format:          engine.ExportFormatCSV,
	})
	if expCSV.State != apperr.StateQuerySucceeded || expCSV.Data != nil {
		t.Fatalf("export csv failed: %+v", expCSV)
	}
	csvBytes, err := os.ReadFile(csvOut)
	if err != nil || !strings.Contains(string(csvBytes), "'=CMD()") || !strings.Contains(string(csvBytes), "18446744073709551615") {
		t.Fatalf("unexpected exported csv content (%v): %s", err, string(csvBytes))
	}
	jsonlOut := filepath.Join(t.TempDir(), "items.jsonl")
	expJSONL := execEngine.ExportReadOnly(ctx, engine.ExportOptions{
		ServerIDOrAlias: prodSrv.ID,
		Database:        "app",
		SQL:             "SELECT id, amount FROM items ORDER BY id DESC",
		OutPath:         jsonlOut,
		Format:          engine.ExportFormatJSONL,
		MaxRows:         1,
	})
	if expJSONL.State != apperr.StateQueryPartial || !expJSONL.Truncated {
		t.Fatalf("expected QUERY_PARTIAL/Truncated for MaxRows=1 export, got %+v", expJSONL)
	}
	jsonlBytes, err := os.ReadFile(jsonlOut)
	if err != nil || !strings.Contains(string(jsonlBytes), `"18446744073709551615"`) {
		t.Fatalf("unexpected exported jsonl content (%v): %s", err, string(jsonlBytes))
	}
	if pgRec := execEngine.Page(expCSV.OperationID, 0, 0, 1, "compact"); pgRec.ErrorCode != apperr.CodeOperationNotFound {
		t.Fatalf("expected 0 result_pages stored for export op, got %+v", pgRec)
	}

	// 4. Multi-replica failover & strict replica preference on primary
	for i := 0; i < 3; i++ {
		rrRec := execEngine.Query(ctx, engine.QueryOptions{
			ServerIDOrAlias: "shop-dev",
			Database:        "app",
			SQL:             "SELECT COUNT(*) AS c FROM items",
			ReadPreference:  "replica",
			Format:          "compact",
		})
		if rrRec.State != apperr.StateQuerySucceeded {
			t.Fatalf("replica failover query %d failed: %+v", i, rrRec)
		}
	}
	strictReplicaErr := execEngine.Query(ctx, engine.QueryOptions{
		ServerIDOrAlias: "shop-prod",
		Database:        "app",
		SQL:             "SELECT 1",
		ReadPreference:  "replica",
	})
	if strictReplicaErr.ErrorCode != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for replica preference without replicas on writable primary, got %+v", strictReplicaErr)
	}

	// 5. Multi-statement with params must be rejected
	multiParam := execEngine.Query(ctx, engine.QueryOptions{
		ServerIDOrAlias: "shop-prod",
		Database:        "app",
		SQL:             "SELECT ?; SELECT 2",
		Params:          []any{1},
	})
	if multiParam.ErrorCode != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for multi-stmt with params, got %+v", multiParam)
	}

	// 6. RoleRead query then RoleWrite INSERT ... SELECT > 500 rows must NOT be truncated by sql_select_limit
	prevIns := execEngine.PreviewExec(ctx, engine.ExecOptions{
		OperationID:     "op-e2e-insert-600",
		ServerIDOrAlias: devSrv.ID,
		Database:        "app",
		SQL:             "INSERT INTO dst_rows (id) SELECT id FROM src_rows",
	})
	if prevIns.State != apperr.StatePlanned {
		t.Fatalf("preview insert 600 failed: %+v", prevIns)
	}
	commIns := execEngine.CommitExec(ctx, engine.ExecOptions{
		OperationID:     "op-e2e-insert-600",
		ServerIDOrAlias: "shop-dev",
		Database:        "app",
	})
	if commIns.State != apperr.StateCommitted {
		t.Fatalf("commit insert 600 failed: %+v", commIns)
	}
	if aff, _ := commIns.Verification["affectedRows"].(int64); aff != 600 {
		t.Fatalf("expected 600 inserted rows (no 500 select_limit truncation), got %v", commIns.Verification["affectedRows"])
	}

	// 7. In-flight write KILL QUERY cancellation
	prevLongWrite := execEngine.PreviewExec(ctx, engine.ExecOptions{
		OperationID:     "op-e2e-write-kill",
		ServerIDOrAlias: devSrv.ID,
		Database:        "app",
		SQL:             "UPDATE dst_rows SET id = id + 10000 WHERE id = (SELECT COUNT(SHA2(REPEAT(CONCAT(a1.id, '-', a2.id), 40), 512)) FROM src_rows a1 JOIN src_rows a2 ON a1.id >= a2.id LIMIT 1)",
	})
	if prevLongWrite.State == apperr.StatePlanned {
		wCtx, wCancel := context.WithTimeout(ctx, 80*time.Millisecond)
		defer wCancel()
		commKill := execEngine.CommitExec(wCtx, engine.ExecOptions{
			OperationID:     "op-e2e-write-kill",
			ServerIDOrAlias: devSrv.ID,
			Database:        "app",
		})
		if commKill.State != apperr.StateRolledBack && commKill.State != apperr.StateOutcomeUnknown {
			t.Fatalf("expected cancelled write to roll back or become unknown, got %+v", commKill)
		}
		if commKill.State == apperr.StateOutcomeUnknown {
			_, _ = st.ResolveUnknownOperation("op-e2e-write-kill")
		}
	} else {
		t.Fatalf("expected PLANNED for long write preview, got %+v", prevLongWrite)
	}

	// 8. Two-phase normal write + MCP tools/call
	prev := execEngine.PreviewExec(ctx, engine.ExecOptions{
		OperationID:     "op-e2e-write-1",
		ServerIDOrAlias: devSrv.ID,
		Database:        "app",
		SQL:             "UPDATE items SET name = ? WHERE id = ?",
		Params:          []any{"beta-updated", 2},
	})
	if prev.State != apperr.StatePlanned {
		t.Fatalf("preview failed: %+v", prev)
	}
	comm := execEngine.CommitExec(ctx, engine.ExecOptions{
		OperationID:     "op-e2e-write-1",
		ServerIDOrAlias: "shop-dev",
		Database:        "app",
	})
	if comm.State != apperr.StateCommitted {
		t.Fatalf("commit failed: %+v", comm)
	}

	mcpReq := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"db_query","arguments":{"server":"shop-prod","database":"app","sql":"SELECT name FROM items WHERE id = 2","format":"compact"}}}` + "\n"
	var mcpOut bytes.Buffer
	if err := mcp.ServeStdio(ctx, execEngine, strings.NewReader(mcpReq), &mcpOut); err != nil {
		t.Fatalf("MCP ServeStdio failed: %v", err)
	}
	var mcpResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpOut.Bytes(), &mcpResp); err != nil || mcpResp.Result.IsError || !strings.Contains(mcpResp.Result.Content[0].Text, "beta-updated") {
		t.Fatalf("unexpected MCP query result: %s err=%v", mcpOut.String(), err)
	}

	// 9. Hot query benchmark (50 iterations)
	benchStart := time.Now()
	for i := 0; i < 50; i++ {
		r := execEngine.Query(ctx, engine.QueryOptions{
			ServerIDOrAlias: "shop-prod",
			Database:        "app",
			SQL:             "SELECT id, name FROM items WHERE id = ?",
			Params:          []any{2},
			Format:          "compact",
		})
		if r.State != apperr.StateQuerySucceeded {
			t.Fatalf("bench query %d failed: %+v", i, r)
		}
	}
	benchDur := time.Since(benchStart)
	t.Logf("BENCH_HOT_QUERY_50_TOTAL=%v AVG=%.2fms", benchDur, float64(benchDur.Microseconds())/50000.0)

	// 10. Verify O(1) incremental & full tamper-evident HMAC audit chain
	auditRes, err := st.VerifyAuditChainIncremental()
	if err != nil || !auditRes.Valid || auditRes.ChainLength < 5 {
		t.Fatalf("incremental audit verify failed: res=%+v err=%v", auditRes, err)
	}
	fullAudit, err := st.VerifyAuditChainFull()
	if err != nil || !fullAudit.Valid {
		t.Fatalf("full audit verify failed: res=%+v err=%v", fullAudit, err)
	}

	// 11. Build single binary in TempDir and verify stateful, --stateless, mcp --lite, and compact --preview
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	binName := "agent-db"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	builtBin := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.CommandContext(ctx, "go", "build", "-o", builtBin, "./cmd/agent-db")
	buildCmd.Dir = repoRoot
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if bOut, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("go build agent-db failed: %v\n%s", bErr, string(bOut))
	}

	runCLI := func(targetHome, stdin string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, builtBin, args...)
		cmd.Env = append(os.Environ(),
			"AGENT_DB_HOME="+targetHome,
			"AGENT_DB_TEST_KEYRING_FILE="+krFile,
		)
		cmd.Stdin = strings.NewReader(stdin)
		b, err := cmd.CombinedOutput()
		return string(b), err
	}

	// 11a. Stateful query --format compact
	resFull, err := runCLI(home, `{"sql":"SELECT id, name FROM items WHERE id = 18446744073709551615"}`, "query", "--server", "shop-prod", "--database", "app", "--stdin-json", "--format", "compact")
	if err != nil || !strings.Contains(resFull, "18446744073709551615") {
		t.Fatalf("stateful CLI query failed: err=%v out=%s", err, resFull)
	}

	// Copy servers.json to fresh homes for stateless & mcp --lite checks
	serversBytes, err := os.ReadFile(filepath.Join(home, "servers.json"))
	if err != nil {
		t.Fatalf("read servers.json: %v", err)
	}

	// 11b. Stateless query --stateless --format tsv must NOT create state.db
	statelessHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(statelessHome, "servers.json"), serversBytes, 0o600); err != nil {
		t.Fatalf("seed stateless servers.json: %v", err)
	}
	resStateless, err := runCLI(statelessHome, `{"sql":"SELECT id, name FROM items WHERE id = 18446744073709551615"}`, "query", "--server", "shop-prod", "--database", "app", "--stdin-json", "--stateless", "--format", "tsv")
	if err != nil || !strings.Contains(resStateless, "18446744073709551615\tomega-max") {
		t.Fatalf("stateless TSV query failed: err=%v out=%s", err, resStateless)
	}
	if _, statErr := os.Stat(filepath.Join(statelessHome, "state.db")); !os.IsNotExist(statErr) {
		t.Fatalf("expected no state.db created by --stateless query, statErr=%v", statErr)
	}

	// 11c. mcp --lite must expose 4 tools and NOT create state.db
	liteHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(liteHome, "servers.json"), serversBytes, 0o600); err != nil {
		t.Fatalf("seed lite servers.json: %v", err)
	}
	liteOut, err := runCLI(liteHome, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n", "mcp", "--lite")
	if err != nil || !strings.Contains(liteOut, "db_query") || strings.Contains(liteOut, "db_preview_write") {
		t.Fatalf("mcp --lite tools/list unexpected: err=%v out=%s", err, liteOut)
	}
	if _, statErr := os.Stat(filepath.Join(liteHome, "state.db")); !os.IsNotExist(statErr) {
		t.Fatalf("expected no state.db created by mcp --lite, statErr=%v", statErr)
	}

	// 11d. compact --preview must report previewPages without deleting pages
	var pagesBefore int
	if err := st.Close(); err != nil {
		t.Fatalf("close store before CLI compact: %v", err)
	}
	st2, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = st2.Close() }()
	_, pagesBefore, _, _ = st2.GetPageBundle(qRec.OperationID, 0, 0, 1)
	if pagesBefore == 0 {
		t.Fatalf("expected >0 result pages for qRec before compact --preview")
	}
	compOut, err := runCLI(home, "", "compact", "--preview", "--days", "0")
	if err != nil || !strings.Contains(compOut, `"preview":true`) {
		t.Fatalf("compact --preview failed: err=%v out=%s", err, compOut)
	}
	_, pagesAfter, _, _ := st2.GetPageBundle(qRec.OperationID, 0, 0, 1)
	if pagesAfter != pagesBefore {
		t.Fatalf("compact --preview must not delete pages: before=%d after=%d", pagesBefore, pagesAfter)
	}

	// 12. Defense-in-depth: DB-side read-only cage + least-privilege account backstop (bypassing sqlguard)
	roPool := dbcore.NewPool(cat, sec)
	defer roPool.Close()
	_, conn, _, release, err := roPool.AcquireConn(ctx, prodSrv, "app", dbcore.RoleRead, "auto")
	if err != nil {
		t.Fatalf("acquire caged read-only conn: %v", err)
	}
	defer release()

	var beforeCount int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM app.items`).Scan(&beforeCount); err != nil {
		t.Fatalf("count items before backstop probes: %v", err)
	}
	var beforeName string
	if err := conn.QueryRowContext(ctx, `SELECT name FROM app.items WHERE id = 2`).Scan(&beforeName); err != nil {
		t.Fatalf("query item 2 before backstop probes: %v", err)
	}

	blockedStmts := []string{
		`INSERT INTO app.items (id, name, amount) VALUES (999999, 'bypass', 1.0000)`,
		`UPDATE app.items SET name = 'pwned' WHERE id = 2`,
		`DELETE FROM app.items WHERE id = 2`,
		`CREATE TABLE app.bypass_tbl (id INT)`,
		`DROP TABLE app.items`,
		`SELECT user FROM mysql.user LIMIT 1`,
	}
	for _, stmt := range blockedStmts {
		tx, txErr := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if txErr != nil {
			t.Fatalf("begin read-only tx for %q: %v", stmt, txErr)
		}
		_, execErr := tx.ExecContext(ctx, stmt)
		_ = tx.Rollback()
		if execErr == nil {
			t.Fatalf("expected DB-side backstop to block %q even without sqlguard", stmt)
		}
	}

	var afterCount int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM app.items`).Scan(&afterCount); err != nil {
		t.Fatalf("count items after backstop probes: %v", err)
	}
	if afterCount != beforeCount {
		t.Fatalf("items count mutated despite backstop: before=%d after=%d", beforeCount, afterCount)
	}
	var afterName string
	if err := conn.QueryRowContext(ctx, `SELECT name FROM app.items WHERE id = 2`).Scan(&afterName); err != nil {
		t.Fatalf("query item 2 after backstop probes: %v", err)
	}
	if afterName != beforeName {
		t.Fatalf("item 2 name mutated despite backstop: before=%q after=%q", beforeName, afterName)
	}
}
