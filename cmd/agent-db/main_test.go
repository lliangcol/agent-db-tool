package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/dbcore"
	"github.com/lliangcol/agent-db-tool/internal/guard"
)

func TestResolveQueryFormatDefaults(t *testing.T) {
	cases := []struct {
		name      string
		explicit  string
		stateless bool
		want      string
	}{
		{name: "stateful defaults to json", explicit: "", stateless: false, want: dbcore.DefaultFormat},
		{name: "stateless defaults to tsv", explicit: "", stateless: true, want: dbcore.TSVFormat},
		{name: "explicit overrides stateful", explicit: "tsv", stateless: false, want: "tsv"},
		{name: "explicit overrides stateless", explicit: "default", stateless: true, want: "default"},
		{name: "explicit compact preserved", explicit: "compact", stateless: false, want: "compact"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveQueryFormat(tc.explicit, tc.stateless); got != tc.want {
				t.Fatalf("resolveQueryFormat(%q, %v) = %q, want %q", tc.explicit, tc.stateless, got, tc.want)
			}
		})
	}
}

func TestResolveFlagValidation(t *testing.T) {
	t.Setenv("AGENT_DB_HOME", t.TempDir())
	t.Setenv("AGENT_DB_TEST_KEYRING_FILE", t.TempDir()+"/kr.json")

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "missing operation-id and accept-unknown",
			args: []string{"resolve"},
		},
		{
			name: "missing accept-unknown",
			args: []string{"resolve", "--operation-id", "op-1"},
		},
		{
			name: "missing operation-id",
			args: []string{"resolve", "--accept-unknown"},
		},
		{
			name: "invalid operation-id",
			args: []string{"resolve", "--operation-id", "bad id!", "--accept-unknown"},
		},
		{
			name: "direct resolve missing accept-unknown",
			args: []string{"direct", "resolve", "--operation-id", "op-1"},
		},
		{
			name: "direct unknown subcommand",
			args: []string{"direct", "unknown"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if code := run(tc.args); code != 2 {
				t.Fatalf("run(%v) = %d, want exit code 2", tc.args, code)
			}
		})
	}
}

func TestExecFlagValidation(t *testing.T) {
	t.Setenv("AGENT_DB_HOME", t.TempDir())
	t.Setenv("AGENT_DB_TEST_KEYRING_FILE", t.TempDir()+"/kr.json")

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "missing mode flag must not default to commit",
			args: []string{"exec", "--server", "dev", "--database", "app", "--operation-id", "op-1"},
		},
		{
			name: "preview and commit mutually exclusive",
			args: []string{"exec", "--server", "dev", "--database", "app", "--operation-id", "op-1", "--preview", "--commit"},
		},
		{
			name: "stateless and preview mutually exclusive",
			args: []string{"exec", "--server", "dev", "--database", "app", "--stateless", "--preview"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if code := run(tc.args); code != 2 {
				t.Fatalf("run(%v) = %d, want exit code 2", tc.args, code)
			}
		})
	}

	t.Run("stateless write blocked without env opt-in", func(t *testing.T) {
		t.Setenv("AGENT_DB_ALLOW_STATELESS_WRITE", "")
		if code := run([]string{"exec", "--server", "missing", "--database", "app", "--stateless"}); code != 3 {
			t.Fatalf("expected exit code 3 when AGENT_DB_ALLOW_STATELESS_WRITE is unset, got %d", code)
		}
	})
}

func TestReadSQLAndParamsPreservesInt64AndBudget(t *testing.T) {
	t.Run("stdin-json preserves >2^53 int64", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		origStdin := os.Stdin
		os.Stdin = r
		defer func() { os.Stdin = origStdin }()
		_, _ = w.WriteString(`{"sql":"SELECT * FROM t WHERE id = ?","params":[9007199254740993]}`)
		_ = w.Close()

		sqlText, params, err := readSQLAndParams("", "", true)
		if err != nil {
			t.Fatalf("readSQLAndParams stdin-json failed: %v", err)
		}
		if sqlText == "" || len(params) != 1 {
			t.Fatalf("unexpected sql/params: %q %v", sqlText, params)
		}
		if id, ok := params[0].(int64); !ok || id != 9007199254740993 {
			t.Fatalf("expected int64(9007199254740993), got %T %v", params[0], params[0])
		}
	})

	t.Run("params file preserves >2^53 int64", func(t *testing.T) {
		dir := t.TempDir()
		sqlPath := filepath.Join(dir, "q.sql")
		paramsPath := filepath.Join(dir, "p.json")
		if err := os.WriteFile(sqlPath, []byte("SELECT * FROM t WHERE id = ?"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paramsPath, []byte(`[9007199254740993]`), 0600); err != nil {
			t.Fatal(err)
		}
		_, params, err := readSQLAndParams(sqlPath, paramsPath, false)
		if err != nil {
			t.Fatalf("readSQLAndParams file failed: %v", err)
		}
		if id, ok := params[0].(int64); !ok || id != 9007199254740993 {
			t.Fatalf("expected int64(9007199254740993), got %T %v", params[0], params[0])
		}
	})

	t.Run("oversized stdin file fails with INPUT_BUDGET", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		origStdin := os.Stdin
		os.Stdin = r
		defer func() { os.Stdin = origStdin }()
		go func() {
			_, _ = w.Write(bytes.Repeat([]byte("a"), guard.MaxSQLBytes+10))
			_ = w.Close()
		}()
		_, _, err = readSQLAndParams("-", "", false)
		ae := apperr.AsAppError(err)
		if ae.Code != apperr.CodeInputBudget {
			t.Fatalf("expected INPUT_BUDGET, got %+v", ae)
		}
	})

	t.Run("oversized disk file fails with INPUT_BUDGET", func(t *testing.T) {
		sqlPath := filepath.Join(t.TempDir(), "big.sql")
		if err := os.WriteFile(sqlPath, []byte(strings.Repeat("a", guard.MaxSQLBytes+1)), 0600); err != nil {
			t.Fatal(err)
		}
		_, _, err := readSQLAndParams(sqlPath, "", false)
		ae := apperr.AsAppError(err)
		if ae.Code != apperr.CodeInputBudget {
			t.Fatalf("expected INPUT_BUDGET, got %+v", ae)
		}
	})
}

func TestCLIControlPlaneSubcommands(t *testing.T) {
	t.Setenv("AGENT_DB_HOME", t.TempDir())
	t.Setenv("AGENT_DB_TEST_KEYRING_FILE", t.TempDir()+"/kr.json")

	if code := run([]string{"doctor"}); code != 0 {
		t.Fatalf("expected doctor exit 0, got %d", code)
	}
	if code := run([]string{"audit", "verify"}); code != 0 {
		t.Fatalf("expected audit verify exit 0 on clean store, got %d", code)
	}
	captureStdout := func(t *testing.T, fn func() int) (string, int) {
		t.Helper()
		orig := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = w
		code := fn()
		_ = w.Close()
		os.Stdout = orig
		b, _ := io.ReadAll(r)
		_ = r.Close()
		return string(b), code
	}
	for _, tc := range []struct {
		args    []string
		wantMsg string
	}{
		{[]string{"status", "--operation-id", "bad id!"}, "operationId"},
		{[]string{"page", "--operation-id", "bad id!"}, "operationId"},
		{[]string{"page", "--operation-id", "op-1", "--page", "-1"}, "page"},
		{[]string{"cancel", "--operation-id", "bad id!"}, "operationId"},
		{[]string{"server", "update", "--server", "dev", "--allow-ddl", "notabool"}, "--allow-ddl"},
		{[]string{"server", "update", "--server", "dev", "--select-limit", "-5"}, "不能为负数"},
		{[]string{"server", "update", "--server", "dev", "--max-exec-ms", "-1"}, "不能为负数"},
		{[]string{"server", "update", "--server", "dev", "--max-join-size", "-1"}, "不能为负数"},
		{[]string{"query", "--server", "dev", "--database", "app", "--stdin-json", "--stateless", "--after-operation", "op-1"}, "--stateless"},
		{[]string{"query", "--server", "dev", "--database", "app", "--stdin-json", "--max-lag-seconds", "-1"}, "--max-lag-seconds"},
		{[]string{"query", "--server", "dev", "--database", "app", "--stdin-json", "--format", "xml"}, "--format"},
		{[]string{"compact", "--days", "-1"}, "days"},
	} {
		out, code := captureStdout(t, func() int { return run(tc.args) })
		if code != 2 {
			t.Fatalf("run(%v) = %d, want exit 2 (out=%s)", tc.args, code, out)
		}
		if !strings.Contains(out, tc.wantMsg) {
			t.Fatalf("run(%v) output %q missing %q", tc.args, out, tc.wantMsg)
		}
	}

	// Unknown command must NOT create state.db
	emptyHome := filepath.Join(t.TempDir(), "fresh-home")
	t.Setenv("AGENT_DB_HOME", emptyHome)
	if code := run([]string{"typo-cmd"}); code != 2 {
		t.Fatalf("expected exit 2 for unknown cmd, got %d", code)
	}
	if _, err := os.Stat(filepath.Join(emptyHome, "state.db")); !os.IsNotExist(err) {
		t.Fatalf("expected state.db NOT created on unknown cmd, got err=%v", err)
	}

	// doctor must return BLOCKED when servers.json is corrupted
	if err := os.MkdirAll(emptyHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyHome, "servers.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	docOut, docCode := captureStdout(t, func() int { return run([]string{"doctor"}) })
	if docCode == 0 || !strings.Contains(docOut, "catalogError") {
		t.Fatalf("expected non-zero doctor exit with catalogError on corrupt servers.json, got code=%d out=%s", docCode, docOut)
	}

	// direct subcommands must be reachable (not rejected by pre-store command allowlist)
	directHome := filepath.Join(t.TempDir(), "direct-home")
	t.Setenv("AGENT_DB_HOME", directHome)
	dcOut, dcCode := captureStdout(t, func() int { return run([]string{"direct", "compact", "--preview"}) })
	if dcCode != 0 || strings.Contains(dcOut, "未知命令") {
		t.Fatalf("expected direct compact --preview to succeed, got code=%d out=%s", dcCode, dcOut)
	}
	drOut, drCode := captureStdout(t, func() int {
		return run([]string{"direct", "resolve", "--operation-id", "op-missing", "--accept-unknown"})
	})
	if drCode == 0 || strings.Contains(drOut, "未知命令") {
		t.Fatalf("expected direct resolve to reach resolver (not unknown command), got code=%d out=%s", drCode, drOut)
	}

	// query --format error message must advertise default (not json)
	fmtOut, fmtCode := captureStdout(t, func() int {
		return run([]string{"query", "--server", "dev", "--database", "app", "--stdin-json", "--format", "json"})
	})
	if fmtCode != 2 || !strings.Contains(fmtOut, "default / compact / tsv") || strings.Contains(fmtOut, "仅支持 json") {
		t.Fatalf("expected --format json rejected with accurate message, got code=%d out=%s", fmtCode, fmtOut)
	}

	// server update must reject explicitly passed 0 for guardrail flags (not silently ignore them)
	for _, flagName := range []string{"--max-join-size", "--select-limit", "--max-exec-ms"} {
		updOut, updCode := captureStdout(t, func() int {
			return run([]string{"server", "update", "--server", "dev", flagName, "0"})
		})
		if updCode != 2 || !strings.Contains(updOut, "正整数") {
			t.Fatalf("expected server update %s 0 rejected with exit 2, got code=%d out=%s", flagName, updCode, updOut)
		}
	}
}

func TestStrictFlagParsingAndPreValidation(t *testing.T) {
	t.Setenv("AGENT_DB_HOME", t.TempDir())
	t.Setenv("AGENT_DB_TEST_KEYRING_FILE", t.TempDir()+"/kr.json")

	capture := func(fn func() int) (string, int) {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		orig := os.Stdout
		os.Stdout = w
		code := fn()
		_ = w.Close()
		os.Stdout = orig
		b, _ := io.ReadAll(r)
		_ = r.Close()
		return string(b), code
	}

	strictCases := []struct {
		name string
		args []string
	}{
		{name: "compact positional preview", args: []string{"compact", "preview"}},
		{name: "compact positional days before flag", args: []string{"compact", "7", "--preview"}},
		{name: "exec stray arg before preview", args: []string{"exec", "--server", "dev", "--database", "app", "--operation-id", "op-1", "--commit", "stray", "--preview"}},
		{name: "server update stray arg", args: []string{"server", "update", "--server", "dev", "stray", "--allow-ddl", "false"}},
		{name: "query stray arg", args: []string{"query", "--server", "dev", "--database", "app", "stray", "--read-preference", "replica"}},
		{name: "audit verify extra", args: []string{"audit", "verify", "extra"}},
		{name: "doctor extra", args: []string{"doctor", "extra"}},
		{name: "version extra", args: []string{"version", "extra"}},
		{name: "servers extra", args: []string{"servers", "extra"}},
		{name: "compact days overflow", args: []string{"compact", "--days", "106752", "--preview"}},
	}
	for _, tc := range strictCases {
		t.Run(tc.name, func(t *testing.T) {
			out, code := capture(func() int { return run(tc.args) })
			if code != 2 {
				t.Fatalf("run(%v) = %d, want exit 2, out=%s", tc.args, code, out)
			}
		})
	}

	t.Run("invalid subcommands do not eagerly create state.db", func(t *testing.T) {
		freshHome := filepath.Join(t.TempDir(), "fresh-home")
		t.Setenv("AGENT_DB_HOME", freshHome)
		for _, args := range [][]string{
			{"setup", "bad"},
			{"audit", "bad"},
			{"direct", "bad"},
		} {
			_, code := capture(func() int { return run(args) })
			if code != 2 {
				t.Fatalf("run(%v) = %d, want exit 2", args, code)
			}
			if _, err := os.Stat(filepath.Join(freshHome, "state.db")); !os.IsNotExist(err) {
				t.Fatalf("expected state.db NOT created for %v, stat err=%v", args, err)
			}
		}
	})

	t.Run("query --stream emits terminal StreamFrame on early input error", func(t *testing.T) {
		out, code := capture(func() int {
			return run([]string{"query", "--server", "dev", "--database", "app", "--stream"})
		})
		if code != 2 {
			t.Fatalf("expected exit 2, got %d out=%s", code, out)
		}
		if !strings.Contains(out, `"type":"terminal"`) || !strings.Contains(out, `"errorCode":"INVALID_ARGUMENT"`) {
			t.Fatalf("expected StreamFrame terminal receipt on stdout, got %s", out)
		}

		tsvOut, tsvCode := capture(func() int {
			return run([]string{"query", "--server", "dev", "--database", "app", "--stream", "--format", "tsv", "--stdin-json"})
		})
		if tsvCode != 2 || !strings.Contains(tsvOut, `"type":"terminal"`) || !strings.Contains(tsvOut, "--stream 模式仅支持 --format default 或 compact") {
			t.Fatalf("expected --stream --format tsv rejected with terminal StreamFrame, got code=%d out=%s", tsvCode, tsvOut)
		}

		slOut, slCode := capture(func() int {
			return run([]string{"query", "--server", "dev", "--database", "app", "--stream", "--stateless", "--after-operation", "op-1"})
		})
		if slCode != 2 || !strings.Contains(slOut, `"type":"terminal"`) || !strings.Contains(slOut, "--stateless") {
			t.Fatalf("expected --stream --stateless --after-operation rejected with terminal StreamFrame, got code=%d out=%s", slCode, slOut)
		}

		strayOut, strayCode := capture(func() int {
			return run([]string{"query", "--server", "dev", "--database", "app", "--stream", "stray-arg"})
		})
		if strayCode != 2 || !strings.Contains(strayOut, `"type":"terminal"`) || !strings.Contains(strayOut, `"serverId":"dev"`) || !strings.Contains(strayOut, `"database":"app"`) || !strings.Contains(strayOut, "位置参数") {
			t.Fatalf("expected --stream stray-arg rejected with terminal StreamFrame, got code=%d out=%s", strayCode, strayOut)
		}

		unkOut, unkCode := capture(func() int {
			return run([]string{"query", "--unknown-flag", "--stream"})
		})
		if unkCode != 2 || !strings.Contains(unkOut, `"type":"terminal"`) || !strings.Contains(unkOut, `"errorCode":"INVALID_ARGUMENT"`) {
			t.Fatalf("expected --unknown-flag --stream rejected with terminal StreamFrame, got code=%d out=%s", unkCode, unkOut)
		}
	})

	t.Run("inspect-table --detail validation", func(t *testing.T) {
		// default detail=columns without --table/--like must still exit 2
		outCol, codeCol := capture(func() int {
			return run([]string{"inspect-table", "--server", "dev"})
		})
		if codeCol != 2 || !strings.Contains(outCol, "INVALID_ARGUMENT") {
			t.Fatalf("expected exit 2 for default columns without table/like, got code=%d out=%s", codeCol, outCol)
		}
		// invalid --detail exits 2
		outBad, codeBad := capture(func() int {
			return run([]string{"inspect-table", "--server", "dev", "--detail", "bogus"})
		})
		if codeBad != 2 || !strings.Contains(outBad, "--detail") {
			t.Fatalf("expected exit 2 for bogus --detail, got code=%d out=%s", codeBad, outBad)
		}
		// --detail tables without --table/--like passes flag validation and hits server lookup (exit 3 SERVER_NOT_FOUND)
		outTbl, codeTbl := capture(func() int {
			return run([]string{"inspect-table", "--server", "missing-srv", "--detail", "tables"})
		})
		if codeTbl != 3 || !strings.Contains(outTbl, "SERVER_NOT_FOUND") {
			t.Fatalf("expected --detail tables to bypass table/like requirement and hit SERVER_NOT_FOUND (exit 3), got code=%d out=%s", codeTbl, outTbl)
		}
	})

	t.Run("reject and --require-human-commit flag validation", func(t *testing.T) {
		freshHome := filepath.Join(t.TempDir(), "reject-home")
		t.Setenv("AGENT_DB_HOME", freshHome)
		outRej, codeRej := capture(func() int {
			return run([]string{"reject"})
		})
		if codeRej != 2 || !strings.Contains(outRej, "INVALID_ARGUMENT") {
			t.Fatalf("expected exit 2 for reject without --operation-id, got code=%d out=%s", codeRej, outRej)
		}
		if _, err := os.Stat(filepath.Join(freshHome, "state.db")); !os.IsNotExist(err) {
			t.Fatalf("expected state.db NOT created on invalid reject flags, stat err=%v", err)
		}
		outFlag, codeFlag := capture(func() int {
			return run([]string{"server", "update", "--server", "dev", "--require-human-commit", "maybe"})
		})
		if codeFlag != 2 || !strings.Contains(outFlag, "--require-human-commit") {
			t.Fatalf("expected exit 2 for invalid --require-human-commit, got code=%d out=%s", codeFlag, outFlag)
		}
	})

	t.Run("version 2.1.0 and export flag/path guards", func(t *testing.T) {
		verOut, verCode := capture(func() int { return run([]string{"version"}) })
		if verCode != 0 || !strings.Contains(verOut, `"version":"2.1.0"`) {
			t.Fatalf("expected version 2.1.0 exit 0, got code=%d out=%s", verCode, verOut)
		}
		expHome := filepath.Join(t.TempDir(), "exp-home")
		t.Setenv("AGENT_DB_HOME", expHome)
		existingFile := filepath.Join(t.TempDir(), "already.csv")
		if err := os.WriteFile(existingFile, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		sqlFile := filepath.Join(t.TempDir(), "q.sql")
		if err := os.WriteFile(sqlFile, []byte("SELECT 1"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"export", "--server", "dev", "--database", "app", "--file", sqlFile},
			{"export", "--server", "dev", "--database", "app", "--file", sqlFile, "--out", existingFile, "--format", "xml"},
			{"export", "--server", "dev", "--database", "app", "--file", sqlFile, "--out", existingFile, "--max-rows", "0"},
			{"export", "--server", "dev", "--database", "app", "--file", sqlFile, "--out", existingFile, "--max-rows", "1000001"},
			{"export", "--server", "dev", "--database", "app", "--file", sqlFile, "--out", filepath.Join(expHome, "leak.csv")},
			{"export", "--server", "dev", "--database", "app", "--file", sqlFile, "--out", existingFile},
			{"export", "--server", "dev", "--database", "app", "--file", sqlFile, "--out", existingFile, "--format", "csv", "--redact=false"},
			{"export", "--server", "dev", "--database", "app", "--file", sqlFile, "--out", filepath.Join(t.TempDir(), "r.html"), "--format", "html", "--max-rows", "2001"},
		} {
			out, code := capture(func() int { return run(args) })
			if code != 2 || !strings.Contains(out, "INVALID_ARGUMENT") {
				t.Fatalf("run(%v) = %d (%s), want exit 2 INVALID_ARGUMENT", args, code, out)
			}
		}
	})

	t.Run("report from-file stateless and policy guards", func(t *testing.T) {
		repHome := filepath.Join(t.TempDir(), "rep-home")
		t.Setenv("AGENT_DB_HOME", repHome)
		t.Setenv("AGENT_DB_TEST_KEYRING_FILE", filepath.Join(repHome, "kr.json"))

		dataFile := filepath.Join(t.TempDir(), "data.json")
		if err := os.WriteFile(dataFile, []byte(`{"alias":"u","columns":["id","mobile"],"rows":[["9007199254740993","13812345678"]]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		outHTML := filepath.Join(t.TempDir(), "cli_report.html")

		// Stateless + redact=true works and marks auditSkipped=true
		out, code := capture(func() int {
			return run([]string{"report", "--from-file", dataFile, "--out", outHTML, "--stateless"})
		})
		if code != 0 || !strings.Contains(out, `"auditSkipped":true`) {
			t.Fatalf("expected report stateless exit 0 with auditSkipped=true, got code=%d out=%s", code, out)
		}
		rawHTML, err := os.ReadFile(outHTML)
		if err != nil || !strings.Contains(string(rawHTML), "138****5678") {
			t.Fatalf("expected masked mobile in HTML, err=%v", err)
		}

		// Stateless + redact=false must be rejected with exit 3 POLICY_REJECTED
		outBlk, codeBlk := capture(func() int {
			return run([]string{"report", "--from-file", dataFile, "--out", outHTML, "--overwrite", "--stateless", "--redact=false", "--i-confirm-non-prod"})
		})
		if codeBlk != 3 || !strings.Contains(outBlk, "POLICY_REJECTED") {
			t.Fatalf("expected POLICY_REJECTED for stateless + redact=false, got code=%d out=%s", codeBlk, outBlk)
		}

		// UNC path rejected before fs access
		outUNC, codeUNC := capture(func() int {
			return run([]string{"report", "--from-file", `/\evil\share\data.json`, "--stateless"})
		})
		if codeUNC != 2 || !strings.Contains(outUNC, "INVALID_ARGUMENT") {
			t.Fatalf("expected INVALID_ARGUMENT for UNC --from-file, got code=%d out=%s", codeUNC, outUNC)
		}
	})

	t.Run("relations list import export delete lifecycle and guards", func(t *testing.T) {
		relHome := filepath.Join(t.TempDir(), "rel-home")
		t.Setenv("AGENT_DB_HOME", relHome)
		t.Setenv("AGENT_DB_TEST_KEYRING_FILE", filepath.Join(relHome, "kr.json"))

		relSrc := filepath.Join(t.TempDir(), "shop.json")
		if err := os.WriteFile(relSrc, []byte(`{"links":[{"from":"u","fromCol":"id","to":"o","toCol":"uid"}],"dicts":{"o.status":{"0":"pending"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, code := capture(func() int { return run([]string{"relations", "import", "--name", "shop", "--file", relSrc}) }); code != 0 || !strings.Contains(out, "shop") {
			t.Fatalf("relations import failed: code=%d out=%s", code, out)
		}
		if out, code := capture(func() int { return run([]string{"relations", "list"}) }); code != 0 || !strings.Contains(out, `"shop"`) {
			t.Fatalf("relations list failed: code=%d out=%s", code, out)
		}
		relExp := filepath.Join(t.TempDir(), "shop_exp.json")
		if _, code := capture(func() int { return run([]string{"relations", "export", "--name", "shop", "--out", relExp}) }); code != 0 {
			t.Fatalf("relations export failed: code=%d", code)
		}
		if _, code := capture(func() int { return run([]string{"relations", "delete", "--name", "shop"}) }); code != 0 {
			t.Fatalf("relations delete failed: code=%d", code)
		}
		// Invalid name and UNC path rejected
		for _, badArgs := range [][]string{
			{"relations", "import", "--name", "../bad", "--file", relSrc},
			{"relations", "import", "--name", "ok", "--file", `\\server\share\a.json`},
			{"relations", "export", "--name", "ok", "--out", `/\server\share\a.json`},
		} {
			if out, code := capture(func() int { return run(badArgs) }); code != 2 || !strings.Contains(out, "INVALID_ARGUMENT") {
				t.Fatalf("expected INVALID_ARGUMENT for %v, got code=%d out=%s", badArgs, code, out)
			}
		}
	})

	t.Run("analyze offline stateless and audited modes", func(t *testing.T) {
		anHome := filepath.Join(t.TempDir(), "an-home")
		t.Setenv("AGENT_DB_HOME", anHome)
		t.Setenv("AGENT_DB_TEST_KEYRING_FILE", filepath.Join(anHome, "kr.json"))

		sqlPath := filepath.Join(t.TempDir(), "q.sql")
		if err := os.WriteFile(sqlPath, []byte("SELECT * FROM users WHERE name LIKE '%abc'"), 0o600); err != nil {
			t.Fatal(err)
		}
		rulesPath := filepath.Join(t.TempDir(), "rules.json")
		if err := os.WriteFile(rulesPath, []byte(`{"profiles":{"strict":{"rules":{"NO_SELECT_STAR":{"severity":"high"}}}}}`), 0o600); err != nil {
			t.Fatal(err)
		}

		// Stateless offline with high risk still exits 0
		out, code := capture(func() int {
			return run([]string{"analyze", "--file", sqlPath, "--rules", rulesPath, "--rules-profile", "strict", "--stateless"})
		})
		if code != 0 || !strings.Contains(out, `"riskLevel":"high"`) || !strings.Contains(out, `"rulesProfile":"strict"`) {
			t.Fatalf("expected exit 0 and high risk report, got code=%d out=%s", code, out)
		}

		// Stateful offline writes audit_log and exits 0
		outState, codeState := capture(func() int {
			return run([]string{"analyze", "--file", sqlPath})
		})
		if codeState != 0 || !strings.Contains(outState, `"mode":"static_only"`) {
			t.Fatalf("expected exit 0 for stateful analyze, got code=%d out=%s", codeState, outState)
		}

		// Missing --rules or single --server exits 2
		if _, codeBad := capture(func() int {
			return run([]string{"analyze", "--file", sqlPath, "--rules", filepath.Join(t.TempDir(), "missing.json")})
		}); codeBad != 2 {
			t.Fatalf("expected exit 2 for missing --rules, got %d", codeBad)
		}
		if _, codeSingle := capture(func() int { return run([]string{"analyze", "--file", sqlPath, "--server", "dev"}) }); codeSingle != 2 {
			t.Fatalf("expected exit 2 for single --server, got %d", codeSingle)
		}
	})
}
