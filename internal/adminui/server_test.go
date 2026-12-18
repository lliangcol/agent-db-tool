package adminui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
	"github.com/lliangcol/agent-db-tool/internal/engine"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/secret"
	"github.com/lliangcol/agent-db-tool/internal/store"
	"github.com/lliangcol/agent-db-tool/skills"
)

func TestAdminUISecurityAndWorkflow(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	exec := engine.NewExecutor(home, st, sec)
	t.Cleanup(exec.Close)

	srv, err := Start(exec, 0, 5*time.Minute)
	if err != nil {
		t.Fatalf("start adminui: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	base := fmt.Sprintf("http://127.0.0.1:%d", srv.Port)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// 1. Unauthenticated /api/servers must fail with 401
	resp, err := client.Get(base + "/api/servers")
	if err != nil {
		t.Fatalf("get /api/servers: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// 2. Exchange bootstrap ticket for cookie + CSRF token
	reqBody, _ := json.Marshal(map[string]string{"ticket": srv.BootstrapTicket})
	exReq, _ := http.NewRequest(http.MethodPost, base+"/api/auth/exchange", bytes.NewReader(reqBody))
	exReq.Header.Set("Origin", base)
	exReq.Header.Set("Sec-Fetch-Site", "same-origin")
	exReq.Header.Set("Content-Type", "application/json")
	exResp, err := client.Do(exReq)
	if err != nil {
		t.Fatalf("exchange failed: %v", err)
	}
	var exOut struct {
		OK        bool   `json:"ok"`
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.NewDecoder(exResp.Body).Decode(&exOut)
	_ = exResp.Body.Close()
	if !exOut.OK || exOut.CSRFToken == "" {
		t.Fatalf("expected valid exchange output, got %+v", exOut)
	}

	// 3. Replaying same ticket must fail
	exReq2, _ := http.NewRequest(http.MethodPost, base+"/api/auth/exchange", bytes.NewReader(reqBody))
	exReq2.Header.Set("Origin", base)
	exReq2.Header.Set("Content-Type", "application/json")
	exResp2, _ := client.Do(exReq2)
	_ = exResp2.Body.Close()
	if exResp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on ticket replay, got %d", exResp2.StatusCode)
	}

	// 4. Sync project rule file via authenticated POST with CSRF
	projDir := t.TempDir()
	syncPayload, _ := json.Marshal(ProjectSyncRequest{
		ProjectRoot:     projDir,
		RuleFileName:    "AGENTS.md",
		DefaultServerID: "shop-dev",
		DefaultDatabase: "app",
	})
	syncReq, _ := http.NewRequest(http.MethodPost, base+"/api/projects/sync", bytes.NewReader(syncPayload))
	syncReq.Header.Set("Origin", base)
	syncReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	syncReq.Header.Set("Content-Type", "application/json")
	syncResp, err := client.Do(syncReq)
	if err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	_ = syncResp.Body.Close()
	if syncResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on project sync, got %d", syncResp.StatusCode)
	}
	content, err := os.ReadFile(filepath.Join(projDir, "AGENTS.md"))
	if err != nil || !strings.Contains(string(content), "shop-dev") {
		t.Fatalf("AGENTS.md missing expected content: %s err=%v", string(content), err)
	}

	// 5. Verify formula sanitization helper
	if got := SanitizeFormulaCell("=CMD()"); got != "'=CMD()" {
		t.Fatalf("expected formula sanitization, got %q", got)
	}
	if got := SanitizeFormulaCell("\n+1"); got != "'\n'+1" {
		t.Fatalf("expected leading newline formula sanitization, got %q", got)
	}
	if got := SanitizeFormulaCell("safe\r\n  @SUM(A1)"); got != "safe\r\n'  @SUM(A1)" {
		t.Fatalf("expected multiline formula sanitization, got %q", got)
	}

	// 6. Verify strict CSP (no unsafe-inline) and static assets
	cssResp, err := client.Get(base + "/static/styles.css")
	if err != nil {
		t.Fatalf("get styles.css: %v", err)
	}
	_ = cssResp.Body.Close()
	if cssResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for styles.css, got %d", cssResp.StatusCode)
	}
	if csp := cssResp.Header.Get("Content-Security-Policy"); strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("CSP must not contain unsafe-inline, got %q", csp)
	}
	jsResp, err := client.Get(base + "/static/app.js")
	if err != nil {
		t.Fatalf("get app.js: %v", err)
	}
	var jsBuf bytes.Buffer
	_, _ = jsBuf.ReadFrom(jsResp.Body)
	_ = jsResp.Body.Close()
	if jsResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for app.js, got %d", jsResp.StatusCode)
	}
	jsText := jsBuf.String()
	for _, forbidden := range []string{"closeAdd(", "closeSrvCfg("} {
		if strings.Contains(jsText, forbidden) {
			t.Fatalf("app.js must not reference removed function %s", forbidden)
		}
	}
	for _, required := range []string{"closeSrvModal", "headMac", "entryMac", "prevMac", "cfgAllowProdNonSsl"} {
		if !strings.Contains(jsText, required) {
			t.Fatalf("app.js missing expected identifier %s", required)
		}
	}
	badStatic, err := client.Get(base + "/static/server.go")
	if err != nil {
		t.Fatalf("get unknown static: %v", err)
	}
	_ = badStatic.Body.Close()
	if badStatic.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown static path, got %d", badStatic.StatusCode)
	}

	// 7. Verify /api/doctor, /api/audit/entries, /api/compact
	docResp, err := client.Get(base + "/api/doctor")
	if err != nil {
		t.Fatalf("get /api/doctor: %v", err)
	}
	var docOut struct {
		OK     bool           `json:"ok"`
		Doctor map[string]any `json:"doctor"`
	}
	_ = json.NewDecoder(docResp.Body).Decode(&docOut)
	_ = docResp.Body.Close()
	if !docOut.OK || docOut.Doctor == nil {
		t.Fatalf("expected ok doctor payload, got %+v", docOut)
	}
	if checkedAt, ok := docOut.Doctor["checkedAt"].(string); !ok || strings.TrimSpace(checkedAt) == "" {
		t.Fatalf("expected non-empty checkedAt in doctor payload, got %+v", docOut.Doctor["checkedAt"])
	}

	audResp, err := client.Get(base + "/api/audit/entries?limit=10")
	if err != nil {
		t.Fatalf("get /api/audit/entries: %v", err)
	}
	_ = audResp.Body.Close()
	if audResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/audit/entries, got %d", audResp.StatusCode)
	}

	compReq, _ := http.NewRequest(http.MethodPost, base+"/api/compact", strings.NewReader(`{"days":7}`))
	compReq.Header.Set("Origin", base)
	compReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	compReq.Header.Set("Content-Type", "application/json")
	compResp, err := client.Do(compReq)
	if err != nil {
		t.Fatalf("post /api/compact: %v", err)
	}
	_ = compResp.Body.Close()
	if compResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/compact, got %d", compResp.StatusCode)
	}

	// 8. Import server via env and update guardrails via /api/servers/update
	impPayload, _ := json.Marshal(map[string]any{
		"alias":   "test-local",
		"envText": "AGENT_DB_ENV=dev\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=root\nDB_PASSWORD=dummy_pass_for_test\nDB_SSL=0\n",
		"update":  true,
	})
	impReq, _ := http.NewRequest(http.MethodPost, base+"/api/servers/import-env", bytes.NewReader(impPayload))
	impReq.Header.Set("Origin", base)
	impReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	impReq.Header.Set("Content-Type", "application/json")
	impResp, err := client.Do(impReq)
	if err != nil {
		t.Fatalf("import-env: %v", err)
	}
	var impOut struct {
		OK     bool         `json:"ok"`
		Server store.Server `json:"server"`
	}
	_ = json.NewDecoder(impResp.Body).Decode(&impOut)
	_ = impResp.Body.Close()
	if !impOut.OK || impOut.Server.ID == "" {
		t.Fatalf("expected imported server, got %+v", impOut)
	}

	updPayload, _ := json.Marshal(map[string]any{
		"serverId":      impOut.Server.ID,
		"selectLimit":   2500,
		"maxExecMs":     8000,
		"allowWriteDdl": true,
		"retire":        true,
	})
	updReq, _ := http.NewRequest(http.MethodPost, base+"/api/servers/update", bytes.NewReader(updPayload))
	updReq.Header.Set("Origin", base)
	updReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	updReq.Header.Set("Content-Type", "application/json")
	updResp, err := client.Do(updReq)
	if err != nil {
		t.Fatalf("servers/update: %v", err)
	}
	var updOut struct {
		OK     bool         `json:"ok"`
		Server store.Server `json:"server"`
	}
	_ = json.NewDecoder(updResp.Body).Decode(&updOut)
	_ = updResp.Body.Close()
	if !updOut.OK || updOut.Server.SelectLimit != 2500 || updOut.Server.MaxExecMs != 8000 || !updOut.Server.AllowWriteDDL || updOut.Server.RetiredAt == "" {
		t.Fatalf("unexpected server update result: %+v", updOut)
	}

	// 9. Production server must reject allowWriteDdl=true
	prodPayload, _ := json.Marshal(map[string]any{
		"alias":   "test-prod-ro",
		"envText": "AGENT_DB_ENV=prod\nAGENT_DB_PRODUCTION_READONLY=true\nAGENT_DB_PROD_READONLY_ALLOW_NON_SSL=true\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER=ro\nDB_PASSWORD=dummy_pass\nDB_SSL=0\n",
		"update":  true,
	})
	prodReq, _ := http.NewRequest(http.MethodPost, base+"/api/servers/import-env", bytes.NewReader(prodPayload))
	prodReq.Header.Set("Origin", base)
	prodReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	prodReq.Header.Set("Content-Type", "application/json")
	prodResp, err := client.Do(prodReq)
	if err != nil {
		t.Fatalf("import prod: %v", err)
	}
	var prodOut struct {
		OK     bool         `json:"ok"`
		Server store.Server `json:"server"`
	}
	_ = json.NewDecoder(prodResp.Body).Decode(&prodOut)
	_ = prodResp.Body.Close()
	if !prodOut.OK {
		t.Fatalf("expected prod import ok")
	}

	badUpdPayload, _ := json.Marshal(map[string]any{
		"serverId":      prodOut.Server.ID,
		"allowWriteDdl": true,
	})
	badUpdReq, _ := http.NewRequest(http.MethodPost, base+"/api/servers/update", bytes.NewReader(badUpdPayload))
	badUpdReq.Header.Set("Origin", base)
	badUpdReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	badUpdReq.Header.Set("Content-Type", "application/json")
	badUpdResp, err := client.Do(badUpdReq)
	if err != nil {
		t.Fatalf("bad prod update: %v", err)
	}
	_ = badUpdResp.Body.Close()
	if badUpdResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when enabling DDL on production, got %d", badUpdResp.StatusCode)
	}

	// 10. Project & Skill management: sync with clients, list, rollback, remove
	t.Setenv("AGENT_DB_UI_HOME_DIR", t.TempDir())
	syncSkillPayload, _ := json.Marshal(ProjectSyncRequest{
		ProjectRoot:     projDir,
		RuleFileName:    "AGENTS.md",
		DefaultServerID: "shop-dev",
		DefaultDatabase: "app",
		Clients:         []string{"agents", "claude"},
	})
	ssReq, _ := http.NewRequest(http.MethodPost, base+"/api/projects/sync", bytes.NewReader(syncSkillPayload))
	ssReq.Header.Set("Origin", base)
	ssReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	ssReq.Header.Set("Content-Type", "application/json")
	ssResp, err := client.Do(ssReq)
	if err != nil {
		t.Fatalf("sync with clients: %v", err)
	}
	_ = ssResp.Body.Close()
	if ssResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on sync with clients, got %d", ssResp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(projDir, ".agents", "skills", "database-access", "SKILL.md")); err != nil {
		t.Fatalf("expected project database-access skill file synced: %v", err)
	}
	if _, err := os.Stat(filepath.Join(projDir, ".agents", "skills", "sql-tuning", "SKILL.md")); err != nil {
		t.Fatalf("expected project sql-tuning skill file synced: %v", err)
	}
	if stSynced, _ := inspectSkillDir(filepath.Join(projDir, ".agents", "skills"), skills.BundleSHA256()); stSynced != "synced" {
		t.Fatalf("expected synced status, got %s", stSynced)
	}
	// Partial missing (remove sql-tuning) -> drifted
	if err := os.Remove(filepath.Join(projDir, ".claude", "skills", "sql-tuning", "SKILL.md")); err != nil {
		t.Fatal(err)
	}
	if stDrifted, _ := inspectSkillDir(filepath.Join(projDir, ".claude", "skills"), skills.BundleSHA256()); stDrifted != "drifted" {
		t.Fatalf("expected drifted status on partial missing skills, got %s", stDrifted)
	}
	// Missing dir -> missing
	if stMissing, _ := inspectSkillDir(filepath.Join(projDir, ".gemini", "skills"), skills.BundleSHA256()); stMissing != "missing" {
		t.Fatalf("expected missing status, got %s", stMissing)
	}

	projListResp, err := client.Get(base + "/api/projects")
	if err != nil {
		t.Fatalf("get /api/projects: %v", err)
	}
	_ = projListResp.Body.Close()
	if projListResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/projects, got %d", projListResp.StatusCode)
	}

	rbPayload, _ := json.Marshal(map[string]string{"projectRoot": projDir, "ruleFileName": "AGENTS.md"})
	rbReq, _ := http.NewRequest(http.MethodPost, base+"/api/projects/rollback-rules", bytes.NewReader(rbPayload))
	rbReq.Header.Set("Origin", base)
	rbReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	rbReq.Header.Set("Content-Type", "application/json")
	rbResp, err := client.Do(rbReq)
	if err != nil {
		t.Fatalf("rollback rules: %v", err)
	}
	_ = rbResp.Body.Close()
	if rbResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on rollback-rules, got %d", rbResp.StatusCode)
	}

	// 11. History compact-preview & delete (allowed for succeeded, rejected for OUTCOME_UNKNOWN)
	cpResp, err := client.Get(base + "/api/history/compact-preview?days=7")
	if err != nil {
		t.Fatalf("compact-preview: %v", err)
	}
	_ = cpResp.Body.Close()
	if cpResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on compact-preview, got %d", cpResp.StatusCode)
	}

	_ = st.SaveOperation(store.Operation{
		OpID: "op_del_ok", ServerID: impOut.Server.ID, Env: "development", DBName: "app",
		Action: "query", SQLText: "SELECT 1", SQLSha256: "abc", State: "QUERY_SUCCEEDED",
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		StartedAt: time.Now().UTC().Format(time.RFC3339Nano), UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	})
	_ = st.SaveOperation(store.Operation{
		OpID: "op_del_unknown", ServerID: impOut.Server.ID, Env: "development", DBName: "app",
		Action: "exec", SQLText: "UPDATE t SET a=1 WHERE id=1", SQLSha256: "def", State: "OUTCOME_UNKNOWN",
		ExecutionOutcome: "unknown", TransactionOutcome: "unknown",
		StartedAt: time.Now().UTC().Format(time.RFC3339Nano), UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	})

	delOkReq, _ := http.NewRequest(http.MethodPost, base+"/api/history/delete", strings.NewReader(`{"operationIds":["op_del_ok"]}`))
	delOkReq.Header.Set("Origin", base)
	delOkReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	delOkReq.Header.Set("Content-Type", "application/json")
	delOkResp, err := client.Do(delOkReq)
	if err != nil {
		t.Fatalf("history/delete ok: %v", err)
	}
	_ = delOkResp.Body.Close()
	if delOkResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting completed op, got %d", delOkResp.StatusCode)
	}

	delUnkReq, _ := http.NewRequest(http.MethodPost, base+"/api/history/delete", strings.NewReader(`{"operationIds":["op_del_unknown"]}`))
	delUnkReq.Header.Set("Origin", base)
	delUnkReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	delUnkReq.Header.Set("Content-Type", "application/json")
	delUnkResp, err := client.Do(delUnkReq)
	if err != nil {
		t.Fatalf("history/delete unknown: %v", err)
	}
	_ = delUnkResp.Body.Close()
	if delUnkResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting OUTCOME_UNKNOWN op, got %d", delUnkResp.StatusCode)
	}

	// 12. Structured form save: create, edit preserving password, reject prod DDL
	saveCreatePayload := `{"alias":"form-dev","env":"development","host":"127.0.0.1","port":3306,"user":"dev_u","password":"form_secret_123","defaultDatabase":"app_db","tlsMode":"none","selectLimit":300,"maxExecMs":5000,"allowWriteDdl":true}`
	scReq, _ := http.NewRequest(http.MethodPost, base+"/api/servers/save", strings.NewReader(saveCreatePayload))
	scReq.Header.Set("Origin", base)
	scReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	scReq.Header.Set("Content-Type", "application/json")
	scResp, err := client.Do(scReq)
	if err != nil {
		t.Fatalf("servers/save create: %v", err)
	}
	var scOut struct {
		OK     bool         `json:"ok"`
		Server store.Server `json:"server"`
	}
	_ = json.NewDecoder(scResp.Body).Decode(&scOut)
	_ = scResp.Body.Close()
	if !scOut.OK || scOut.Server.ID == "" || scOut.Server.Alias != "form-dev" || scOut.Server.SelectLimit != 300 {
		t.Fatalf("unexpected servers/save create result: %+v", scOut)
	}

	saveEditPayload, _ := json.Marshal(map[string]any{
		"serverId":        scOut.Server.ID,
		"alias":           "form-dev-2",
		"env":             "test",
		"host":            "127.0.0.2",
		"port":            3307,
		"user":            "dev_u",
		"password":        "",
		"defaultDatabase": "app_db2",
		"tlsMode":         "none",
		"selectLimit":     600,
		"maxExecMs":       9000,
		"allowWriteDdl":   false,
	})
	seReq, _ := http.NewRequest(http.MethodPost, base+"/api/servers/save", bytes.NewReader(saveEditPayload))
	seReq.Header.Set("Origin", base)
	seReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	seReq.Header.Set("Content-Type", "application/json")
	seResp, err := client.Do(seReq)
	if err != nil {
		t.Fatalf("servers/save edit: %v", err)
	}
	var seOut struct {
		OK     bool         `json:"ok"`
		Server store.Server `json:"server"`
	}
	_ = json.NewDecoder(seResp.Body).Decode(&seOut)
	_ = seResp.Body.Close()
	if !seOut.OK || seOut.Server.Alias != "form-dev-2" || seOut.Server.Host != "127.0.0.2" || seOut.Server.Port != 3307 || seOut.Server.SelectLimit != 600 {
		t.Fatalf("unexpected servers/save edit result: %+v", seOut)
	}
	if pwd, err := exec.Secrets.Get(seOut.Server.CredRef); err != nil || pwd != "form_secret_123" {
		t.Fatalf("expected password preserved on empty edit, got err=%v", err)
	}

	saveBadProd := `{"alias":"bad-prod","env":"production","host":"127.0.0.1","port":3306,"user":"ro","password":"p","allowWriteDdl":true}`
	sbpReq, _ := http.NewRequest(http.MethodPost, base+"/api/servers/save", strings.NewReader(saveBadProd))
	sbpReq.Header.Set("Origin", base)
	sbpReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	sbpReq.Header.Set("Content-Type", "application/json")
	sbpResp, err := client.Do(sbpReq)
	if err != nil {
		t.Fatalf("servers/save bad prod: %v", err)
	}
	_ = sbpResp.Body.Close()
	if sbpResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on prod save with allowWriteDdl=true, got %d", sbpResp.StatusCode)
	}

	// 13. DeleteServer cleans up Keyring credentials
	delSrvReq, _ := http.NewRequest(http.MethodPost, base+"/api/servers/delete", strings.NewReader(`{"serverId":"`+seOut.Server.ID+`"}`))
	delSrvReq.Header.Set("Origin", base)
	delSrvReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	delSrvReq.Header.Set("Content-Type", "application/json")
	delSrvResp, err := client.Do(delSrvReq)
	if err != nil {
		t.Fatalf("servers/delete: %v", err)
	}
	_ = delSrvResp.Body.Close()
	if delSrvResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on servers/delete, got %d", delSrvResp.StatusCode)
	}
	if _, err := exec.Secrets.Get(seOut.Server.CredRef); err == nil {
		t.Fatalf("expected Keyring credential removed after server delete")
	}

	// 14. Export rejects malicious operationId injection
	badExpResp, err := client.Get(base + `/api/history/export?operationId=bad"id&format=csv`)
	if err != nil {
		t.Fatalf("bad export request: %v", err)
	}
	_ = badExpResp.Body.Close()
	if badExpResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid operationId in export, got %d", badExpResp.StatusCode)
	}

	// 15. Pagination contract returns page & pageCount in receipt.verification
	_ = st.FinalizeQuery(store.Operation{
		OpID: "op-page-1", ServerID: "srv_1", Env: "test", DBName: "app", Action: "query",
		SQLText: "SELECT 1", SQLSha256: "s1", State: "QUERY_SUCCEEDED", ExecutionOutcome: "completed",
		TransactionOutcome: "not_started", StmtColumns: [][]store.ColumnMeta{{{Name: "v", Type: "INT"}}},
		Verification: map[string]any{"pageCount": 2},
	}, []store.ResultPage{
		{OpID: "op-page-1", StmtIndex: 0, PageIndex: 0, RowsJSON: "[[1]]"},
		{OpID: "op-page-1", StmtIndex: 0, PageIndex: 1, RowsJSON: "[[2]]"},
	}, store.AuditEntry{})
	pgResp, err := client.Get(base + "/api/operations/page?operationId=op-page-1&page=0&count=1")
	if err != nil {
		t.Fatalf("operations/page: %v", err)
	}
	var pgOut struct {
		OK      bool `json:"ok"`
		Receipt struct {
			Verification map[string]any `json:"verification"`
		} `json:"receipt"`
	}
	_ = json.NewDecoder(pgResp.Body).Decode(&pgOut)
	_ = pgResp.Body.Close()
	if !pgOut.OK || pgOut.Receipt.Verification["page"] != float64(0) || pgOut.Receipt.Verification["pageCount"] != float64(2) || pgOut.Receipt.Verification["hasMore"] != true {
		t.Fatalf("unexpected pagination verification contract: %+v", pgOut.Receipt.Verification)
	}

	// 16. Verify app.js uses canonical JSON field names (defaultServerId, operationId)
	appJSBytes, err := staticFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	appJS := string(appJSBytes)
	if !strings.Contains(appJS, "defaultServerId") || strings.Contains(appJS, "defaultServerID") {
		t.Fatalf("app.js must use defaultServerId (not defaultServerID)")
	}
	if !strings.Contains(appJS, "e.operationId") || strings.Contains(appJS, "e.opId") {
		t.Fatalf("app.js must use e.operationId (not e.opId)")
	}

	// 17. JSON export of empty result set must return [] (not null)
	_ = st.FinalizeQuery(store.Operation{
		OpID: "op-empty-exp", ServerID: "srv_1", Env: "test", DBName: "app", Action: "query",
		SQLText: "SELECT 1 WHERE 1=0", SQLSha256: "s2", State: "QUERY_SUCCEEDED", ExecutionOutcome: "completed",
		TransactionOutcome: "not_started", StmtColumns: [][]store.ColumnMeta{{{Name: "v", Type: "INT"}}},
	}, []store.ResultPage{
		{OpID: "op-empty-exp", StmtIndex: 0, PageIndex: 0, RowsJSON: "[]"},
	}, store.AuditEntry{})
	expResp, err := client.Get(base + "/api/history/export?operationId=op-empty-exp&format=json")
	if err != nil {
		t.Fatalf("export empty json: %v", err)
	}
	var expBuf bytes.Buffer
	_, _ = expBuf.ReadFrom(expResp.Body)
	_ = expResp.Body.Close()
	if expResp.StatusCode != http.StatusOK || !strings.Contains(expBuf.String(), `"rows":[]`) {
		t.Fatalf("expected empty JSON export to contain \"rows\":[], got status=%d body=%s", expResp.StatusCode, expBuf.String())
	}

	// 18. NormalizeJSONNumbers preserves >2^53 int64
	norm := apperr.NormalizeJSONNumbers([]any{json.Number("9007199254740993")}, true).([]any)
	if n, ok := norm[0].(int64); !ok || n != 9007199254740993 {
		t.Fatalf("expected lossless int64 9007199254740993, got %T %v", norm[0], norm[0])
	}

	// 19. Concurrent Close() must not panic
	done := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_ = srv.Close()
			done <- struct{}{}
		}()
	}
	<-done
	<-done
}

func TestWriteAppErrStructuredResponseAndStatus(t *testing.T) {
	rec := httptest.NewRecorder()
	writeAppErr(rec, http.StatusBadRequest, apperr.New(apperr.CodeConnectionFailed, "dial tcp 10.0.0.1:3306: i/o timeout", 4))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway for CodeConnectionFailed, got %d", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload["errorCode"] != apperr.CodeConnectionFailed {
		t.Fatalf("expected errorCode=%s, got %+v", apperr.CodeConnectionFailed, payload)
	}
}

func TestAdminUIValidationAndSecurityRejections(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	exec := engine.NewExecutor(home, st, sec)
	t.Cleanup(exec.Close)

	srv, err := Start(exec, 0, 5*time.Minute)
	if err != nil {
		t.Fatalf("start adminui: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	base := fmt.Sprintf("http://127.0.0.1:%d", srv.Port)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}

	// Complete bootstrap ticket exchange to obtain session cookie + CSRF token.
	reqBody, _ := json.Marshal(map[string]string{"ticket": srv.BootstrapTicket})
	exReq, _ := http.NewRequest(http.MethodPost, base+"/api/auth/exchange", bytes.NewReader(reqBody))
	exReq.Header.Set("Origin", base)
	exReq.Header.Set("Sec-Fetch-Site", "same-origin")
	exReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(exReq)
	if err != nil {
		t.Fatalf("bootstrap exchange: %v", err)
	}
	var exResp struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&exResp)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || exResp.CSRFToken == "" {
		t.Fatalf("expected 200 and csrfToken on bootstrap exchange, got %d token=%q", resp.StatusCode, exResp.CSRFToken)
	}

	// 1. Invalid pagination / export / page format query params must return HTTP 400.
	for _, path := range []string{
		"/api/history?limit=abc",
		"/api/history?offset=-1",
		"/api/audit/entries?limit=-5",
		"/api/operations/page?operationId=op-1&page=-1",
		"/api/operations/page?operationId=op-1&format=tsv",
		"/api/operations/page?operationId=op-1&format=json",
		"/api/history/export?operationId=op-1&format=xml",
		"/api/history/export?operationId=op-1&stmtIndex=bad",
	} {
		r, err := client.Get(base + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, want 400", path, r.StatusCode)
		}
	}

	// Authenticated POST /api/query with unsupported format must return HTTP 400 + INVALID_ARGUMENT.
	for _, badFmt := range []string{"tsv", "json"} {
		qBody, _ := json.Marshal(map[string]any{"serverId": "dev", "database": "app", "sql": "SELECT 1", "format": badFmt})
		qReq, _ := http.NewRequest(http.MethodPost, base+"/api/query", bytes.NewReader(qBody))
		qReq.Header.Set("Origin", base)
		qReq.Header.Set("X-UI-CSRF", exResp.CSRFToken)
		qReq.Header.Set("Content-Type", "application/json")
		qr, err := client.Do(qReq)
		if err != nil {
			t.Fatalf("POST /api/query format=%s: %v", badFmt, err)
		}
		var errPayload map[string]any
		_ = json.NewDecoder(qr.Body).Decode(&errPayload)
		_ = qr.Body.Close()
		if qr.StatusCode != http.StatusBadRequest || errPayload["errorCode"] != apperr.CodeInvalidArgument {
			t.Fatalf("POST /api/query format=%s = %d payload=%v, want 400 INVALID_ARGUMENT", badFmt, qr.StatusCode, errPayload)
		}
	}

	// 2. Disallowed Origin / missing CSRF on POST must be rejected with 403.
	req, _ := http.NewRequest(http.MethodPost, base+"/api/compact", strings.NewReader(`{"days":7}`))
	req.Header.Set("Origin", "https://evil.example.com")
	req.Header.Set("Content-Type", "application/json")
	r, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST invalid origin: %v", err)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on evil Origin, got %d", r.StatusCode)
	}

	reqNoCSRF, _ := http.NewRequest(http.MethodPost, base+"/api/compact", strings.NewReader(`{"days":7}`))
	reqNoCSRF.Header.Set("Origin", base)
	reqNoCSRF.Header.Set("Content-Type", "application/json")
	r2, err := client.Do(reqNoCSRF)
	if err != nil {
		t.Fatalf("POST missing CSRF: %v", err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on missing CSRF token, got %d", r2.StatusCode)
	}

	// 3. writeAppErr returns structured errorCode on compact/history-delete errors.
	badCompact, _ := http.NewRequest(http.MethodPost, base+"/api/compact", strings.NewReader(`{"days":-1}`))
	badCompact.Header.Set("Origin", base)
	badCompact.Header.Set("Sec-Fetch-Site", "same-origin")
	badCompact.Header.Set("X-UI-CSRF", srv.csrfToken)
	badCompact.Header.Set("Content-Type", "application/json")
	rc, err := client.Do(badCompact)
	if err != nil {
		t.Fatalf("POST bad compact: %v", err)
	}
	defer rc.Body.Close()
	if rc.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative compact days, got %d", rc.StatusCode)
	}
	var errPayload map[string]any
	if err := json.NewDecoder(rc.Body).Decode(&errPayload); err != nil {
		t.Fatalf("decode compact error: %v", err)
	}
	if errPayload["errorCode"] != apperr.CodeInvalidArgument {
		t.Fatalf("expected structured errorCode=%s, got %+v", apperr.CodeInvalidArgument, errPayload)
	}
}

func TestSanitizeFormulaCellParity(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"normal_value", "normal_value"},
		{"  hello world  ", "  hello world  "},
		{"=SUM(A1:A2)", "'=SUM(A1:A2)"},
		{"  +cmd", "'  +cmd"},
		{"-1+1", "'-1+1"},
		{"@SUM(1,2)", "'@SUM(1,2)"},
		{"\t=1", "'\t=1"},
		{"line1\n=line2", "line1\n'=line2"},
		{"line1\r\n  +line2", "line1\r\n'  +line2"},
	}
	for _, tc := range cases {
		if got := SanitizeFormulaCell(tc.in); got != tc.want {
			t.Fatalf("SanitizeFormulaCell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func BenchmarkSanitizeFormulaCell(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = SanitizeFormulaCell("2026-12-06T04:00:00Z_order_item_clean_ascii_value")
	}
}

func BenchmarkHistoryExportJSON(b *testing.B) {
	home := b.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		b.Fatalf("open store: %v", err)
	}
	b.Cleanup(func() { _ = st.Close() })
	exec := engine.NewExecutor(home, st, sec)
	b.Cleanup(exec.Close)

	var rows [][]any
	for i := 0; i < 500; i++ {
		rows = append(rows, []any{fmt.Sprintf("%d", i), "alice", "active", 12345})
	}
	rawRows, _ := json.Marshal(rows)
	op := store.Operation{
		OpID: "op-bench-export", ServerID: "srv_1", ServerAlias: "dev", Env: "development", DBName: "app",
		Action: "query", SQLText: "SELECT id,name,status,score FROM t", SQLSha256: "sha", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		StmtColumns: [][]store.ColumnMeta{{{Name: "id", Type: "BIGINT"}, {Name: "name", Type: "VARCHAR"}, {Name: "status", Type: "VARCHAR"}, {Name: "score", Type: "INT"}}},
	}
	if err := st.FinalizeQuery(op, []store.ResultPage{{OpID: op.OpID, StmtIndex: 0, PageIndex: 0, RowsJSON: string(rawRows)}}, store.AuditEntry{}); err != nil {
		b.Fatalf("FinalizeQuery: %v", err)
	}
	srv := &Server{Exec: exec}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/history/export?operationId=op-bench-export&format=json", nil)
		rec := httptest.NewRecorder()
		srv.handleHistoryExport(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d", rec.Code)
		}
	}
}

func TestSyncProjectRulesNestedTokenAndNoOpBackup(t *testing.T) {
	home := t.TempDir()
	proj := t.TempDir()
	rulePath := filepath.Join(proj, "AGENTS.md")
	origContent := "# Original Rules\n"
	if err := os.WriteFile(rulePath, []byte(origContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Nested comment fragments must be stripped to fixed point so markEnd cannot be forged.
	block := RenderRuleBlock("dev", "<<!--!-- agent-db-tool:end --<!-->")
	if strings.Count(block, markStart) != 1 || strings.Count(block, markEnd) != 1 {
		t.Fatalf("expected exactly 1 markStart and 1 markEnd in rendered block, got: %q", block)
	}
	if strings.Count(block, "<!--") != 2 || strings.Count(block, "-->") != 2 {
		t.Fatalf("nested comment tokens leaked into rendered block: %q", block)
	}

	// 2. First sync creates backup; second idempotent sync (Changed=false) must NOT overwrite backup.
	res1, err := SyncProjectRules(home, ProjectSyncRequest{ProjectRoot: proj, RuleFileName: "AGENTS.md", DefaultServerID: "dev"})
	if err != nil || !res1.Changed || res1.BackupFile == "" {
		t.Fatalf("first sync: res=%+v err=%v", res1, err)
	}
	res2, err := SyncProjectRules(home, ProjectSyncRequest{ProjectRoot: proj, RuleFileName: "AGENTS.md", DefaultServerID: "dev"})
	if err != nil || res2.Changed || res2.BackupFile != "" {
		t.Fatalf("second idempotent sync must skip backup: res=%+v err=%v", res2, err)
	}
	if _, err := RollbackProjectRules(home, proj, "AGENTS.md"); err != nil {
		t.Fatalf("RollbackProjectRules: %v", err)
	}
	restored, err := os.ReadFile(rulePath)
	if err != nil || string(restored) != origContent {
		t.Fatalf("expected rollback to restore original content %q, got %q (err=%v)", origContent, string(restored), err)
	}
	// Second rollback must NOT reuse the already-consumed backup
	if _, err := RollbackProjectRules(home, proj, "AGENTS.md"); err == nil {
		t.Fatal("expected second rollback after consuming backup to fail")
	}

	// Oversized JSON POST must return 413 Request Entity Too Large; closed server resetIdle must not panic or recreate timer
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	exec := engine.NewExecutor(home, st, sec)
	t.Cleanup(exec.Close)
	srv, err := Start(exec, 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	client := &http.Client{}
	exReq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/auth/exchange", srv.Port), strings.NewReader(fmt.Sprintf(`{"ticket":%q}`, srv.BootstrapTicket)))
	exReq.Header.Set("Origin", fmt.Sprintf("http://127.0.0.1:%d", srv.Port))
	exResp, err := client.Do(exReq)
	if err != nil {
		t.Fatal(err)
	}
	var exOut struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.NewDecoder(exResp.Body).Decode(&exOut)
	_ = exResp.Body.Close()
	for _, c := range exResp.Cookies() {
		if c.Name == fmt.Sprintf("alt_ui_sid_%d", srv.Port) {
			bigBody := `{"sql":"SELECT 1","pad":"` + strings.Repeat("a", 300*1024) + `"}`
			bigReq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/query", srv.Port), strings.NewReader(bigBody))
			bigReq.Header.Set("Origin", fmt.Sprintf("http://127.0.0.1:%d", srv.Port))
			bigReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
			bigReq.AddCookie(c)
			bigResp, err := client.Do(bigReq)
			if err != nil {
				t.Fatal(err)
			}
			_ = bigResp.Body.Close()
			if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatalf("expected 413 for oversized body, got %d", bigResp.StatusCode)
			}
		}
	}
	_ = srv.Close()
	srv.resetIdle()
	srv.mu.Lock()
	closed := srv.closed
	srv.mu.Unlock()
	if !closed {
		t.Fatal("expected srv.closed=true after Close")
	}
}

func TestAdminUIProjectRollbackGuardAndRoutes(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := engine.NewExecutor(home, st, sec)
	defer exec.Close()

	// 1. RollbackProjectRules must refuse removing a newly created AGENTS.md if user modified it.
	projDir := t.TempDir()
	res, err := SyncProjectRules(home, ProjectSyncRequest{ProjectRoot: projDir, RuleFileName: "AGENTS.md"})
	if err != nil || res.BackupFile == "" {
		t.Fatalf("SyncProjectRules failed: res=%+v err=%v", res, err)
	}
	targetFile := filepath.Join(projDir, "AGENTS.md")
	origBytes, _ := os.ReadFile(targetFile)
	if err := os.WriteFile(targetFile, append(origBytes, []byte("\n# User custom rule\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := RollbackProjectRules(home, projDir, "AGENTS.md"); err == nil || !strings.Contains(err.Error(), "已被修改") {
		t.Fatalf("expected RollbackProjectRules to refuse modified created file, got err=%v", err)
	}
	if _, err := os.Stat(targetFile); err != nil {
		t.Fatalf("expected modified AGENTS.md to remain on disk: %v", err)
	}

	// 2. SyncProjectRules write failure must clean up orphan backup/sentinel after os.ReadFile succeeds.
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		projDirRO := t.TempDir()
		roTarget := filepath.Join(projDirRO, "CLAUDE.md")
		if err := os.WriteFile(roTarget, []byte("# existing\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roTarget, 0o444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roTarget, 0o644) })
		if _, err := SyncProjectRules(home, ProjectSyncRequest{ProjectRoot: projDirRO, RuleFileName: "CLAUDE.md"}); err == nil {
			t.Fatal("expected SyncProjectRules to fail when CLAUDE.md is read-only")
		}
		if bkp := findLatestBackup(home, projDirRO, "CLAUDE.md"); bkp != "" {
			t.Fatalf("expected no orphan backup/sentinel on failed write, found %s", bkp)
		}
	}

	// 3. Corrupted managed_projects JSON must fail closed instead of wiping kv_settings.
	if err := st.SetSetting(managedProjectsKey, "{corrupt"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveManagedProject(exec, projDir); err == nil {
		t.Fatal("expected RemoveManagedProject to fail on corrupted managed_projects")
	}
	if raw, ok, _ := st.GetSetting(managedProjectsKey); !ok || raw != "{corrupt" {
		t.Fatalf("expected corrupted managed_projects not overwritten, got ok=%v raw=%q", ok, raw)
	}
	_ = st.SetSetting(managedProjectsKey, "[]")

	// 4. HTTP routes: compact overflow -> 400, projects/remove empty -> 400, cancel/page envelope top-level message/errorCode, export statementIndex.
	uiHome := t.TempDir()
	t.Setenv("AGENT_DB_UI_HOME_DIR", uiHome)
	srv, err := Start(exec, 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	base := fmt.Sprintf("http://127.0.0.1:%d", srv.Port)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	exReq, _ := http.NewRequest(http.MethodPost, base+"/api/auth/exchange", strings.NewReader(fmt.Sprintf(`{"ticket":%q}`, srv.BootstrapTicket)))
	exReq.Header.Set("Origin", base)
	exResp, err := client.Do(exReq)
	if err != nil {
		t.Fatal(err)
	}
	var exOut struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.NewDecoder(exResp.Body).Decode(&exOut)
	_ = exResp.Body.Close()

	doPost := func(path, body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		req.Header.Set("Origin", base)
		req.Header.Set("X-UI-CSRF", exOut.CSRFToken)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	if code, _ := doPost("/api/compact", `{"days":106752}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for compact days=106752, got %d", code)
	}
	if prevResp, err := client.Get(base + "/api/history/compact-preview?days=106752"); err != nil {
		t.Fatal(err)
	} else {
		_ = prevResp.Body.Close()
		if prevResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for compact-preview days=106752, got %d", prevResp.StatusCode)
		}
	}
	if code, _ := doPost("/api/projects/remove", `{"projectRoot":"   "}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty projectRoot remove, got %d", code)
	}
	if code, out := doPost("/api/projects/sync-global", `{"clients":["codex"]}`); code != http.StatusOK || out["ok"] != true {
		t.Fatalf("expected 200 ok for /api/projects/sync-global, got %d %+v", code, out)
	}
	if code, out := doPost("/api/operations/cancel", `{"operationId":"op-not-exist"}`); code != http.StatusOK || out["ok"] != false || out["errorCode"] == nil || out["message"] == nil {
		t.Fatalf("expected top-level errorCode & message on cancel failure, got %d %+v", code, out)
	}
	pgResp, err := client.Get(base + "/api/operations/page?operationId=op-not-exist&statementIndex=0&page=0&count=1")
	if err != nil {
		t.Fatal(err)
	}
	var pgOut map[string]any
	_ = json.NewDecoder(pgResp.Body).Decode(&pgOut)
	_ = pgResp.Body.Close()
	if pgOut["ok"] != false || pgOut["errorCode"] == nil || pgOut["message"] == nil {
		t.Fatalf("expected top-level errorCode & message on page failure, got %+v", pgOut)
	}
}

func TestAdminUIProjectsCorruptStoreAndErrorEnvelopes(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := engine.NewExecutor(home, st, sec)
	defer exec.Close()
	srv := &Server{Exec: exec}

	// Corrupt managed_projects JSON must surface 500 error instead of returning 200 empty list.
	if err := st.SetSetting(managedProjectsKey, "{broken-json"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/projects", nil)
	rec := httptest.NewRecorder()
	srv.handleProjects(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on corrupt managed_projects, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Invalid global client sync must return 400 with INVALID_ARGUMENT errorCode.
	recSync := httptest.NewRecorder()
	srv.handleProjectsSyncGlobal(recSync, httptest.NewRequest(http.MethodPost, "/api/projects/sync-global", nil), struct {
		Clients []string `json:"clients"`
	}{Clients: []string{"unknown-client"}})
	if recSync.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid global client, got %d", recSync.Code)
	}
	var errBody map[string]any
	if err := json.Unmarshal(recSync.Body.Bytes(), &errBody); err != nil {
		t.Fatal(err)
	}
	if errBody["errorCode"] != apperr.CodeInvalidArgument {
		t.Fatalf("expected errorCode=%s, got %+v", apperr.CodeInvalidArgument, errBody)
	}

	// Symlink / PrivateRootInvalid errors must map to HTTP 400 (not 500).
	recSym := httptest.NewRecorder()
	writeProjectErr(recSym, apperr.New(apperr.CodePrivateRootInvalid, "symlink rejected", 3))
	if recSym.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for CodePrivateRootInvalid, got %d", recSym.Code)
	}
	var symBody map[string]any
	if err := json.Unmarshal(recSym.Body.Bytes(), &symBody); err != nil {
		t.Fatal(err)
	}
	if symBody["errorCode"] != apperr.CodePrivateRootInvalid {
		t.Fatalf("expected errorCode=%s, got %+v", apperr.CodePrivateRootInvalid, symBody)
	}

	// /api/inspect-table must reject invalid detail with HTTP 400 INVALID_ARGUMENT, and route tablesOnly/detail=full through InspectSchema.
	recBadDetail := httptest.NewRecorder()
	srv.handleInspectTable(recBadDetail, httptest.NewRequest(http.MethodPost, "/api/inspect-table", nil), struct {
		ServerID       string `json:"serverId"`
		Database       string `json:"database"`
		Table          string `json:"table"`
		Like           string `json:"like"`
		ReadPreference string `json:"readPreference"`
		Detail         string `json:"detail"`
		TablesOnly     bool   `json:"tablesOnly"`
	}{ServerID: "dev", Database: "app", Detail: "invalid"})
	if recBadDetail.Code != http.StatusBadRequest || !strings.Contains(recBadDetail.Body.String(), apperr.CodeInvalidArgument) {
		t.Fatalf("expected 400 INVALID_ARGUMENT for invalid detail, got %d body=%s", recBadDetail.Code, recBadDetail.Body.String())
	}

	recTables := httptest.NewRecorder()
	srv.handleInspectTable(recTables, httptest.NewRequest(http.MethodPost, "/api/inspect-table", nil), struct {
		ServerID       string `json:"serverId"`
		Database       string `json:"database"`
		Table          string `json:"table"`
		Like           string `json:"like"`
		ReadPreference string `json:"readPreference"`
		Detail         string `json:"detail"`
		TablesOnly     bool   `json:"tablesOnly"`
	}{ServerID: "missing-srv", Database: "app", TablesOnly: true})
	if recTables.Code != http.StatusNotFound || !strings.Contains(recTables.Body.String(), apperr.CodeServerNotFound) {
		t.Fatalf("expected 404 SERVER_NOT_FOUND for tablesOnly on missing server, got %d body=%s", recTables.Code, recTables.Body.String())
	}
}

func TestAdminUIPlannedWriteApprovalAndCSRFProtection(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := engine.NewExecutor(home, st, sec)
	defer exec.Close()

	srv, err := Start(exec, 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	base := fmt.Sprintf("http://127.0.0.1:%d", srv.Port)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	exReq, _ := http.NewRequest(http.MethodPost, base+"/api/auth/exchange", strings.NewReader(fmt.Sprintf(`{"ticket":%q}`, srv.BootstrapTicket)))
	exReq.Header.Set("Origin", base)
	exResp, err := client.Do(exReq)
	if err != nil {
		t.Fatal(err)
	}
	var exOut struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.NewDecoder(exResp.Body).Decode(&exOut)
	_ = exResp.Body.Close()

	doPost := func(path, body string, withCSRF bool, origin string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if withCSRF {
			req.Header.Set("X-UI-CSRF", exOut.CSRFToken)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// Save dev server with requireHumanCommit=true
	code, saveOut := doPost("/api/servers/save", `{"alias":"ui-hitl","env":"dev","host":"127.0.0.1","port":39999,"user":"rw","password":"pw","tlsMode":"none","requireHumanCommit":true}`, true, base)
	if code != http.StatusOK || saveOut["ok"] != true {
		t.Fatalf("expected /api/servers/save 200 ok, got %d %+v", code, saveOut)
	}
	savedSrv, err := exec.Catalog.Get("ui-hitl")
	if err != nil || !savedSrv.RequireHumanCommit {
		t.Fatalf("expected RequireHumanCommit=true persisted, got %+v err=%v", savedSrv, err)
	}

	// Seed two PLANNED operations
	sqlText := "UPDATE items SET qty=2 WHERE id=1"
	sqlSha := guard.SQLSha256(sqlText)
	for _, opID := range []string{"op-ui-rej", "op-ui-commit"} {
		if err := st.InsertOperationWithAudit(store.Operation{
			OpID: opID, ServerID: savedSrv.ID, ServerAlias: savedSrv.Alias, Env: savedSrv.Env, DBName: "app",
			Action: "exec", SQLText: sqlText, SQLSha256: sqlSha, State: apperr.StatePlanned,
			ExecutionOutcome: "not_started", TransactionOutcome: "not_started",
		}, store.AuditEntry{
			Action: "exec-preview", OpID: opID, ServerID: savedSrv.ID, DBName: "app",
			State: apperr.StatePlanned, SQLSha256: sqlSha, DetailJSON: `{"paramsSha256":""}`,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Missing CSRF or wrong Origin must be rejected with 403 and keep PLANNED state
	if c, _ := doPost("/api/operations/reject", `{"operationId":"op-ui-rej","reason":"bad"}`, false, base); c != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on /reject, got %d", c)
	}
	if c, _ := doPost("/api/operations/commit", `{"operationId":"op-ui-commit"}`, true, "http://evil.local"); c != http.StatusForbidden {
		t.Fatalf("expected 403 on wrong Origin for /commit, got %d", c)
	}
	if op, err := st.GetOperation("op-ui-rej"); err != nil || op.State != apperr.StatePlanned {
		t.Fatalf("expected op-ui-rej still PLANNED after blocked CSRF, got %+v err=%v", op, err)
	}

	// Authenticated /api/operations/reject transitions to BLOCKED (POLICY_REJECTED)
	if c, out := doPost("/api/operations/reject", `{"operationId":"op-ui-rej","reason":"表名错误"}`, true, base); c != http.StatusOK || out["ok"] != true {
		t.Fatalf("expected 200 ok on /reject, got %d %+v", c, out)
	}
	if op, err := st.GetOperation("op-ui-rej"); err != nil || op.State != apperr.StateBlocked || op.ErrorCode != apperr.CodePolicyRejected {
		t.Fatalf("expected op-ui-rej BLOCKED/POLICY_REJECTED, got %+v err=%v", op, err)
	}

	// Authenticated /api/operations/commit passes CallerSourceUI (bypasses HUMAN_APPROVAL_REQUIRED and attempts DB dial)
	cCommit, commitOut := doPost("/api/operations/commit", `{"operationId":"op-ui-commit"}`, true, base)
	if cCommit != http.StatusOK || commitOut["ok"] != false {
		t.Fatalf("expected /commit on unreachable port to return envelope with ok=false, got %d %+v", cCommit, commitOut)
	}
	if commitOut["errorCode"] == apperr.CodeHumanApprovalRequired {
		t.Fatalf("CallerSourceUI must NOT be blocked by HUMAN_APPROVAL_REQUIRED, got %+v", commitOut)
	}

	// Invalid operationId returns 400 INVALID_ARGUMENT; non-PLANNED /reject returns conflict envelope
	if cBad, outBad := doPost("/api/operations/reject", `{"operationId":"bad id!"}`, true, base); cBad != http.StatusBadRequest || outBad["ok"] != false || !strings.Contains(fmt.Sprint(outBad["message"]), apperr.CodeInvalidArgument) {
		t.Fatalf("expected 400 INVALID_ARGUMENT for invalid opID on /reject, got %d %+v", cBad, outBad)
	}
	if cBadC, outBadC := doPost("/api/operations/commit", `{"operationId":"bad id!"}`, true, base); cBadC != http.StatusBadRequest || outBadC["ok"] != false || !strings.Contains(fmt.Sprint(outBadC["message"]), apperr.CodeInvalidArgument) {
		t.Fatalf("expected 400 INVALID_ARGUMENT for invalid opID on /commit, got %d %+v", cBadC, outBadC)
	}
	if cRej2, outRej2 := doPost("/api/operations/reject", `{"operationId":"op-ui-rej","reason":"again"}`, true, base); cRej2 != http.StatusOK || outRej2["ok"] != true {
		t.Fatalf("expected idempotent re-reject of op-ui-rej to return 200 ok=true, got %d %+v", cRej2, outRej2)
	}
	if cMiss, outMiss := doPost("/api/operations/reject", `{"operationId":"op-nonexistent","reason":"missing"}`, true, base); cMiss == http.StatusOK && outMiss["ok"] == true {
		t.Fatalf("expected rejecting missing operation to fail, got %d %+v", cMiss, outMiss)
	}
}

func TestAdminUIReportsRenderDownloadAndStrictCSP(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	if err := cat.Upsert(catalog.ServerSpec{
		ID: "srv_prod", Alias: "prod", Env: "production", Host: "127.0.0.1", Port: 3306, User: "u", CredRef: "c1", TLSMode: "none", AllowProdNonSSL: true,
	}, ""); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	opProd := store.Operation{
		OpID: "op-ui-prod-1", ServerID: "srv_prod", Env: "production", DBName: "app", Action: "query",
		SQLText: "SELECT id, mobile FROM users", SQLSha256: "abc", State: apperr.StateQuerySucceeded,
		ExecutionOutcome: "completed", TransactionOutcome: "not_started",
		StmtColumns: [][]store.ColumnMeta{{{Name: "id", Type: "BIGINT"}, {Name: "mobile", Type: "VARCHAR"}}},
	}
	if err := st.FinalizeQuery(opProd, []store.ResultPage{
		{OpID: opProd.OpID, StmtIndex: 0, PageIndex: 0, RowsJSON: `[["9007199254740993","13812345678"]]`},
	}, store.AuditEntry{Action: "query", OpID: opProd.OpID, ServerID: "srv_prod", State: apperr.StateQuerySucceeded}); err != nil {
		t.Fatal(err)
	}

	exec := engine.NewExecutor(home, st, sec)
	t.Cleanup(exec.Close)
	srv, err := Start(exec, 0, 5*time.Minute)
	if err != nil {
		t.Fatalf("start adminui: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	base := fmt.Sprintf("http://127.0.0.1:%d", srv.Port)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	exBody, _ := json.Marshal(map[string]string{"ticket": srv.BootstrapTicket})
	exReq, _ := http.NewRequest(http.MethodPost, base+"/api/auth/exchange", bytes.NewReader(exBody))
	exReq.Header.Set("Origin", base)
	exReq.Header.Set("Sec-Fetch-Site", "same-origin")
	exReq.Header.Set("Content-Type", "application/json")
	exRespRaw, err := client.Do(exReq)
	if err != nil {
		t.Fatal(err)
	}
	var exResp struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.NewDecoder(exRespRaw.Body).Decode(&exResp)
	_ = exRespRaw.Body.Close()

	// 1. Strict 'self' CSP without unsafe-inline on / and static report.js/report.css
	for _, path := range []string{"/", "/static/report.js", "/static/report.css"} {
		res, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		csp := res.Header.Get("Content-Security-Policy")
		if res.StatusCode != http.StatusOK || !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
			t.Fatalf("unexpected status=%d or CSP=%q for %s", res.StatusCode, csp, path)
		}
	}

	// 2. Unauthenticated / CSRF-missing request rejected
	unauthReq, _ := http.NewRequest(http.MethodPost, base+"/api/reports/render", strings.NewReader(`{"operationIds":["op-ui-prod-1"]}`))
	unauthReq.Header.Set("Origin", base)
	unauthReq.Header.Set("Content-Type", "application/json")
	unauthRes, err := client.Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthRes.Body.Close()
	if unauthRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", unauthRes.StatusCode)
	}

	// 3. POST /api/reports/render returns redacted ReportContract JSON under strict 'self' CSP
	renReq, _ := http.NewRequest(http.MethodPost, base+"/api/reports/render", strings.NewReader(`{"operationIds":["op-ui-prod-1:0"]}`))
	renReq.Header.Set("Origin", base)
	renReq.Header.Set("Sec-Fetch-Site", "same-origin")
	renReq.Header.Set("X-UI-CSRF", exResp.CSRFToken)
	renReq.Header.Set("Content-Type", "application/json")
	renRes, err := client.Do(renReq)
	if err != nil {
		t.Fatal(err)
	}
	var renPayload map[string]any
	_ = json.NewDecoder(renRes.Body).Decode(&renPayload)
	_ = renRes.Body.Close()
	if renRes.StatusCode != http.StatusOK || renPayload["ok"] != true || strings.Contains(renRes.Header.Get("Content-Security-Policy"), "unsafe-inline") {
		t.Fatalf("unexpected render response: status=%d csp=%q payload=%+v", renRes.StatusCode, renRes.Header.Get("Content-Security-Policy"), renPayload)
	}
	if !strings.Contains(apperr.MarshalJSON(renPayload), "138****5678") {
		t.Fatalf("expected masked mobile in render response, got %+v", renPayload)
	}

	// 4. POST /api/reports/download sets Content-Security-Policy: sandbox and attachment disposition
	dlReq, _ := http.NewRequest(http.MethodPost, base+"/api/reports/download", strings.NewReader(`{"operationIds":["op-ui-prod-1:0"]}`))
	dlReq.Header.Set("Origin", base)
	dlReq.Header.Set("Sec-Fetch-Site", "same-origin")
	dlReq.Header.Set("X-UI-CSRF", exResp.CSRFToken)
	dlReq.Header.Set("Content-Type", "application/json")
	dlRes, err := client.Do(dlReq)
	if err != nil {
		t.Fatal(err)
	}
	dlBody, _ := io.ReadAll(dlRes.Body)
	_ = dlRes.Body.Close()
	if dlRes.StatusCode != http.StatusOK || dlRes.Header.Get("Content-Security-Policy") != "sandbox" || !strings.Contains(dlRes.Header.Get("Content-Disposition"), `filename="report.html"`) {
		t.Fatalf("unexpected download headers: status=%d csp=%q cd=%q", dlRes.StatusCode, dlRes.Header.Get("Content-Security-Policy"), dlRes.Header.Get("Content-Disposition"))
	}
	if !strings.Contains(string(dlBody), "138****5678") {
		t.Fatalf("expected masked mobile in downloaded HTML")
	}

	// 5. Prod redact=false and inline datasets redact=false rejected with 403 POLICY_REJECTED
	for _, body := range []string{
		`{"operationIds":["op-ui-prod-1"],"redact":false}`,
		`{"datasets":[{"alias":"u","columns":["id"],"rows":[[1]]}],"redact":false}`,
	} {
		pReq, _ := http.NewRequest(http.MethodPost, base+"/api/reports/render", strings.NewReader(body))
		pReq.Header.Set("Origin", base)
		pReq.Header.Set("Sec-Fetch-Site", "same-origin")
		pReq.Header.Set("X-UI-CSRF", exResp.CSRFToken)
		pReq.Header.Set("Content-Type", "application/json")
		pRes, err := client.Do(pReq)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(pRes.Body).Decode(&out)
		_ = pRes.Body.Close()
		if pRes.StatusCode != http.StatusForbidden || out["errorCode"] != apperr.CodePolicyRejected {
			t.Fatalf("expected 403 POLICY_REJECTED for %s, got status=%d out=%+v", body, pRes.StatusCode, out)
		}
	}

	// 6. GET /api/relations and POST /api/reports/render with relationName
	relTmp := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(relTmp, []byte(`{"links":[{"from":"orders","fromCol":"id","to":"orders","toCol":"id"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Exec.ImportRelation("demo_rel", relTmp, false); err != nil {
		t.Fatal(err)
	}
	relGetReq, _ := http.NewRequest(http.MethodGet, base+"/api/relations", nil)
	relGetRes, err := client.Do(relGetReq)
	if err != nil {
		t.Fatal(err)
	}
	var relListOut struct {
		OK    bool     `json:"ok"`
		Names []string `json:"names"`
	}
	_ = json.NewDecoder(relGetRes.Body).Decode(&relListOut)
	_ = relGetRes.Body.Close()
	if relGetRes.StatusCode != http.StatusOK || !relListOut.OK || len(relListOut.Names) != 1 || relListOut.Names[0] != "demo_rel" {
		t.Fatalf("unexpected GET /api/relations: status=%d out=%+v", relGetRes.StatusCode, relListOut)
	}

	badRelReq, _ := http.NewRequest(http.MethodPost, base+"/api/reports/render", strings.NewReader(`{"operationIds":["op-ui-prod-1"],"relationName":"nonexistent"}`))
	badRelReq.Header.Set("Origin", base)
	badRelReq.Header.Set("Sec-Fetch-Site", "same-origin")
	badRelReq.Header.Set("X-UI-CSRF", exResp.CSRFToken)
	badRelReq.Header.Set("Content-Type", "application/json")
	badRelRes, err := client.Do(badRelReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badRelRes.Body.Close()
	if badRelRes.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for nonexistent relationName, got %d", badRelRes.StatusCode)
	}
}

func TestAdminUIAnalyzeEndpoint(t *testing.T) {
	home := t.TempDir()
	sec := secret.NewFileStore(filepath.Join(home, "kr.json"))
	cat := catalog.New(home)
	st, err := store.OpenWithDeps(home, sec, cat)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	exec := engine.NewExecutor(home, st, sec)
	t.Cleanup(exec.Close)

	srv, err := Start(exec, 0, 5*time.Minute)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	base := fmt.Sprintf("http://127.0.0.1:%d", srv.Port)

	exReq, _ := http.NewRequest(http.MethodPost, base+"/api/auth/exchange", strings.NewReader(`{"ticket":"`+srv.BootstrapTicket+`"}`))
	exReq.Header.Set("Origin", base)
	exReq.Header.Set("Content-Type", "application/json")
	exRes, err := client.Do(exReq)
	if err != nil {
		t.Fatal(err)
	}
	var exOut struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.NewDecoder(exRes.Body).Decode(&exOut)
	_ = exRes.Body.Close()

	// 1. Missing CSRF rejected
	noCsrf, _ := http.NewRequest(http.MethodPost, base+"/api/analyze", strings.NewReader(`{"sql":"SELECT 1"}`))
	noCsrf.Header.Set("Origin", base)
	noCsrf.Header.Set("Content-Type", "application/json")
	noCsrfRes, err := client.Do(noCsrf)
	if err != nil {
		t.Fatal(err)
	}
	_ = noCsrfRes.Body.Close()
	if noCsrfRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", noCsrfRes.StatusCode)
	}

	// 2. Offline static_only succeeds and writes sanitized audit
	okReq, _ := http.NewRequest(http.MethodPost, base+"/api/analyze", strings.NewReader(`{"sql":"SELECT * FROM users WHERE name LIKE '%abc'"}`))
	okReq.Header.Set("Origin", base)
	okReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	okReq.Header.Set("Content-Type", "application/json")
	okRes, err := client.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	var okBody struct {
		OK     bool `json:"ok"`
		Report struct {
			Mode      string `json:"mode"`
			RiskLevel string `json:"riskLevel"`
		} `json:"report"`
	}
	_ = json.NewDecoder(okRes.Body).Decode(&okBody)
	_ = okRes.Body.Close()
	if okRes.StatusCode != http.StatusOK || !okBody.OK || okBody.Report.Mode != "static_only" || okBody.Report.RiskLevel != "high" {
		t.Fatalf("unexpected analyze response: status=%d body=%+v", okRes.StatusCode, okBody)
	}

	// 3. Single serverId without database -> 400
	badReq, _ := http.NewRequest(http.MethodPost, base+"/api/analyze", strings.NewReader(`{"serverId":"dev","sql":"SELECT 1"}`))
	badReq.Header.Set("Origin", base)
	badReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	badReq.Header.Set("Content-Type", "application/json")
	badRes, err := client.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badRes.Body.Close()
	if badRes.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for single serverId, got %d", badRes.StatusCode)
	}

	// 4. Oversized body (> 327680 bytes) -> 413
	bigBody := `{"sql":"` + strings.Repeat("A", 330000) + `"}`
	bigReq, _ := http.NewRequest(http.MethodPost, base+"/api/analyze", strings.NewReader(bigBody))
	bigReq.Header.Set("Origin", base)
	bigReq.Header.Set("X-UI-CSRF", exOut.CSRFToken)
	bigReq.Header.Set("Content-Type", "application/json")
	bigRes, err := client.Do(bigReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = bigRes.Body.Close()
	if bigRes.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", bigRes.StatusCode)
	}
}
