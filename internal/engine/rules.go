package engine

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/paths"
	"github.com/lliangcol/agent-db-tool/internal/sqlanalyze"
)

const maxRuleFileBytes int64 = 64 * 1024

// LoadRuleSetFromFile strictly validates and decodes a SQL rule configuration file.
func LoadRuleSetFromFile(rawPath, profile string) (*sqlanalyze.RuleSet, error) {
	trimmedPath := strings.TrimSpace(rawPath)
	if trimmedPath == "" {
		return nil, apperr.New(apperr.CodeInvalidArgument, "规则文件路径不能为空", 2)
	}
	trimmedProfile := strings.TrimSpace(profile)
	if trimmedProfile != "" {
		if err := sqlanalyze.ValidateProfileName(trimmedProfile); err != nil {
			return nil, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
		}
	}

	if err := paths.RejectUNCOrDevicePath(trimmedPath); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(trimmedPath)
	if err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, "无法解析规则文件路径", 2)
	}
	if err := paths.RejectUNCOrDevicePath(abs); err != nil {
		return nil, err
	}
	if err := paths.RejectSymlinks(abs); err != nil {
		return nil, err
	}

	lstatInfo, err := os.Lstat(abs)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, apperr.New(apperr.CodeInvalidArgument, "规则配置文件不存在", 2)
		}
		return nil, apperr.New(apperr.CodeInvalidArgument, "无法访问规则配置文件", 2)
	}
	if !lstatInfo.Mode().IsRegular() {
		return nil, apperr.New(apperr.CodeInvalidArgument, "规则配置文件必须是常规文件", 2)
	}

	f, err := os.Open(abs)
	if err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, "无法打开规则配置文件", 2)
	}
	defer f.Close()

	fstatInfo, err := f.Stat()
	if err != nil || !fstatInfo.Mode().IsRegular() || !os.SameFile(lstatInfo, fstatInfo) {
		return nil, apperr.New(apperr.CodeInvalidArgument, "规则配置文件状态校验失败（非同一常规文件）", 2)
	}

	b, err := io.ReadAll(io.LimitReader(f, maxRuleFileBytes+1))
	if err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, "读取规则配置文件失败", 2)
	}
	if int64(len(b)) > maxRuleFileBytes {
		return nil, apperr.New(apperr.CodeInputBudget, "规则配置文件超过 64 KiB 上限", 2)
	}

	rs, err := sqlanalyze.DecodeRuleSet(bytes.NewReader(b), trimmedProfile)
	if err != nil {
		var re *sqlanalyze.RuleError
		if errors.As(err, &re) {
			if re.Kind == sqlanalyze.RuleErrBudget {
				return nil, apperr.New(apperr.CodeInputBudget, re.Message, 2)
			}
			return nil, apperr.New(apperr.CodeInvalidArgument, re.Message, 2)
		}
		return nil, apperr.New(apperr.CodeInvalidArgument, "规则配置文件校验失败", 2)
	}
	return rs, nil
}

// NewRuleLoader returns a shared RuleLoader bound to <home>/sql-rules.json.
func NewRuleLoader(home string) func(profile string) (*sqlanalyze.RuleSet, error) {
	return func(profile string) (*sqlanalyze.RuleSet, error) {
		trimmedProfile := strings.TrimSpace(profile)
		if trimmedProfile != "" {
			if err := sqlanalyze.ValidateProfileName(trimmedProfile); err != nil {
				return nil, apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
			}
		}
		if strings.TrimSpace(home) == "" {
			if trimmedProfile != "" && trimmedProfile != "default" {
				return nil, apperr.New(apperr.CodeInvalidArgument, "未找到指定的规则集 profile", 2)
			}
			return sqlanalyze.DefaultRuleSet(), nil
		}
		defaultPath := filepath.Join(home, "sql-rules.json")
		if err := paths.RejectSymlinks(defaultPath); err != nil {
			return nil, err
		}
		if _, err := os.Lstat(defaultPath); err != nil {
			if os.IsNotExist(err) {
				if trimmedProfile != "" && trimmedProfile != "default" {
					return nil, apperr.New(apperr.CodeInvalidArgument, "未找到指定的规则集 profile", 2)
				}
				return sqlanalyze.DefaultRuleSet(), nil
			}
			return nil, apperr.New(apperr.CodeInvalidArgument, "无法访问默认规则配置文件", 2)
		}
		return LoadRuleSetFromFile(defaultPath, trimmedProfile)
	}
}
