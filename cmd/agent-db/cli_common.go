package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/dbcore"
	"github.com/lliangcol/agent-db-tool/internal/guard"
	"github.com/lliangcol/agent-db-tool/internal/netpin"
)

const (
	maxSQLFileBytes   int64 = guard.MaxSQLBytes
	maxParamsBytes    int64 = 64 * 1024
	maxStdinJSONBytes int64 = guard.MaxSQLBytes + maxParamsBytes
)

func readLimitedBytes(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, apperr.New(apperr.CodeInputBudget, fmt.Sprintf("输入超出允许大小上限 (%d bytes)", limit), 2)
	}
	return b, nil
}

func decodeJSONWithNumbers(b []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(dst)
}

func readSQLAndParams(file, paramsFile string, stdinJSON bool) (string, []any, error) {
	if stdinJSON {
		if file != "" || paramsFile != "" {
			return "", nil, apperr.New(apperr.CodeInvalidArgument, "--stdin-json 不能与 --file 或 --params 同时使用", 2)
		}
		b, err := readLimitedBytes(os.Stdin, maxStdinJSONBytes)
		if err != nil {
			return "", nil, err
		}
		var env struct {
			SQL    string `json:"sql"`
			Params []any  `json:"params"`
		}
		if err := decodeJSONWithNumbers(b, &env); err != nil || strings.TrimSpace(env.SQL) == "" {
			return "", nil, apperr.New(apperr.CodeInvalidArgument, "--stdin-json 需要包含非空 sql 字段的 JSON", 2)
		}
		if len(env.Params) > 0 {
			env.Params, _ = apperr.NormalizeJSONNumbers(env.Params, true).([]any)
		}
		return env.SQL, env.Params, nil
	}
	if file == "" {
		return "", nil, apperr.New(apperr.CodeInvalidArgument, "需要 --stdin-json 或 --file <path|->", 2)
	}
	if file == "-" && paramsFile == "-" {
		return "", nil, apperr.New(apperr.CodeInvalidArgument, "--file - 与 --params - 不能同时从标准输入读取", 2)
	}
	readSrc := func(p string, limit int64) ([]byte, error) {
		if p == "-" {
			return readLimitedBytes(os.Stdin, limit)
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readLimitedBytes(f, limit)
	}
	sqlBytes, err := readSrc(file, maxSQLFileBytes)
	if err != nil {
		if _, ok := err.(*apperr.AppError); ok {
			return "", nil, err
		}
		return "", nil, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	var params []any
	if paramsFile != "" {
		pBytes, err := readSrc(paramsFile, maxParamsBytes)
		if err != nil {
			if _, ok := err.(*apperr.AppError); ok {
				return "", nil, err
			}
			return "", nil, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
		}
		if err := decodeJSONWithNumbers(pBytes, &params); err != nil {
			return "", nil, apperr.New(apperr.CodeInvalidArgument, "params 必须是 JSON 数组", 2)
		}
		if len(params) > 0 {
			params, _ = apperr.NormalizeJSONNumbers(params, true).([]any)
		}
	}
	return string(sqlBytes), params, nil
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseFlagsStrict(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("存在未识别的位置参数: %s", strings.Join(fs.Args(), " "))
	}
	return nil
}

func failArg(msg string) int {
	printJSON(apperr.ReceiptFromError(apperr.New(apperr.CodeInvalidArgument, msg, 2), "", "", "", 0))
	return 2
}

func printJSON(v any) { fmt.Fprintln(os.Stdout, apperr.MarshalJSON(v)) }

// handleCommonCLI handles version, interfaces, servers, and inspect-table.
func handleCommonCLI(ctx context.Context, cmd string, rest []string, core *dbcore.DirectEngine, ver string) (bool, int) {
	switch cmd {
	case "version", "--version":
		if len(rest) > 0 {
			return true, failArg(cmd + " 不接受额外参数")
		}
		printJSON(map[string]any{"schemaVersion": 1, "state": apperr.StateValidated, "version": ver, "go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH})
		return true, 0
	case "interfaces":
		if len(rest) > 0 {
			return true, failArg("interfaces 不接受额外参数")
		}
		ifaces, err := netpin.ListInterfaces()
		if err != nil {
			return true, exitReceipt("interfaces", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		printJSON(map[string]any{"schemaVersion": 1, "state": apperr.StateValidated, "data": map[string]any{"interfaces": ifaces}})
		return true, 0
	case "servers":
		fs := newFlagSet("servers")
		all := fs.Bool("all", false, "")
		_ = fs.Bool("current", false, "")
		if err := parseFlagsStrict(fs, rest); err != nil {
			return true, failArg(err.Error())
		}
		list, err := core.Catalog.List(*all)
		if err != nil {
			return true, exitReceipt("servers", apperr.ReceiptFromError(err, "", "", "", 0))
		}
		r := apperr.NewReceipt(apperr.StateValidated)
		r.Data = map[string]any{"servers": list}
		return true, exitReceipt("servers", r)
	case "inspect-table":
		fs := newFlagSet("inspect-table")
		srvID, dbName, table, like, readPref, detail := fs.String("server", "", ""), fs.String("database", "", ""), fs.String("table", "", ""), fs.String("like", "", ""), fs.String("read-preference", "auto", ""), fs.String("detail", dbcore.InspectDetailColumns, "")
		if err := parseFlagsStrict(fs, rest); err != nil {
			return true, failArg(err.Error())
		}
		d := strings.ToLower(strings.TrimSpace(*detail))
		if d != dbcore.InspectDetailTables && d != dbcore.InspectDetailColumns && d != dbcore.InspectDetailFull {
			return true, failArg(fmt.Sprintf("--detail 仅支持 tables / columns / full，收到: %q", *detail))
		}
		pref := strings.ToLower(strings.TrimSpace(*readPref))
		if pref != "auto" && pref != "replica" && pref != "primary" {
			return true, failArg(fmt.Sprintf("--read-preference 仅支持 auto / replica / primary，收到: %q", *readPref))
		}
		if *srvID == "" || (d != dbcore.InspectDetailTables && *table == "" && *like == "") {
			return true, failArg("inspect-table 需要 --server 以及 --table 或 --like（仅 --detail tables 时可省略）")
		}
		res, err := core.InspectSchema(ctx, dbcore.InspectOptions{
			ServerIDOrAlias: *srvID, Database: *dbName, Table: *table, LikePattern: *like, ReadPref: pref, Detail: d,
		})
		if err != nil {
			return true, exitReceipt("inspect-table", apperr.ReceiptFromError(err, "", *srvID, *dbName, 0))
		}
		r := apperr.NewReceipt(apperr.StateValidated)
		r.ServerID, r.Database, r.Data = *srvID, *dbName, res
		return true, exitReceipt("inspect-table", r)
	}
	return false, 0
}
