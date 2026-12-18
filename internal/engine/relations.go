package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/paths"
	"github.com/lliangcol/agent-db-tool/internal/viz"
)

const maxRelationsFileBytes = 1024 * 1024

func (e *Executor) relationsDir() (string, error) {
	if strings.TrimSpace(e.Home) == "" {
		return "", apperr.New(apperr.CodePrivateRootInvalid, "AGENT_DB_HOME 未初始化", 3)
	}
	dir := filepath.Join(e.Home, "relations")
	if err := paths.RejectSymlinks(dir); err != nil {
		return "", err
	}
	return dir, nil
}

func (e *Executor) resolveRelationFile(name string) (string, string, error) {
	validName, err := paths.ValidateSafeFileName(name, "")
	if err != nil {
		return "", "", err
	}
	dir, err := e.relationsDir()
	if err != nil {
		return "", "", err
	}
	dst := filepath.Join(dir, validName+".json")
	if err := paths.RejectSymlinks(dst); err != nil {
		return "", "", err
	}
	return validName, dst, nil
}

func (e *Executor) ListRelations() ([]string, error) {
	dir, err := e.relationsDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return []string{}, nil
	}
	if err != nil {
		return nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	var names []string
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		names = append(names, strings.TrimSuffix(ent.Name(), ".json"))
	}
	sort.Strings(names)
	if names == nil {
		names = []string{}
	}
	return names, nil
}

func (e *Executor) ImportRelation(name, srcPath string, overwrite bool) (string, error) {
	_, dst, err := e.resolveRelationFile(name)
	if err != nil {
		return "", err
	}
	if !overwrite {
		if _, sErr := os.Lstat(dst); sErr == nil {
			return "", apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("关系配置 %q 已存在；如需覆盖请传 --overwrite", name), 2)
		}
	}
	trimmedSrc := strings.TrimSpace(srcPath)
	if trimmedSrc == "" {
		return "", apperr.New(apperr.CodeInvalidArgument, "relations import 需要 --file <path>", 2)
	}
	if err := paths.RejectUNCOrDevicePath(trimmedSrc); err != nil {
		return "", err
	}
	absSrc, err := filepath.Abs(trimmedSrc)
	if err != nil {
		return "", apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	if err := paths.RejectUNCOrDevicePath(absSrc); err != nil {
		return "", err
	}
	if err := paths.RejectSymlinks(absSrc); err != nil {
		return "", apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	info, err := os.Stat(absSrc)
	if err != nil {
		return "", apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("读取关系文件失败: %v", err), 2)
	}
	if info.IsDir() {
		return "", apperr.New(apperr.CodeInvalidArgument, "关系文件路径不能是目录", 2)
	}
	if info.Size() > maxRelationsFileBytes {
		return "", apperr.New(apperr.CodeInputBudget, "关系文件超过 1MB 上限", 2)
	}
	raw, err := os.ReadFile(absSrc)
	if err != nil {
		return "", apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("读取关系文件失败: %v", err), 2)
	}
	if len(raw) > maxRelationsFileBytes {
		return "", apperr.New(apperr.CodeInputBudget, "关系文件超过 1MB 上限", 2)
	}
	cfg, err := viz.DecodeRelationsJSON(strings.NewReader(string(raw)))
	if err != nil {
		return "", err
	}
	probeSpec := viz.ViewSpec{Links: cfg.Links, Dicts: cfg.Dicts, FoldRules: cfg.FoldRules}
	if _, err := viz.ValidateAndNormalizeSpec(&probeSpec); err != nil {
		return "", err
	}
	normBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	if err := paths.WriteAtomicFile(dst, ".agent-db-rel-*", normBytes, 0o600, apperr.CodeInternalError); err != nil {
		return "", err
	}
	return dst, nil
}

// LoadRelation loads and decodes a saved RelationsConfig by name.
func (e *Executor) LoadRelation(name string) (*viz.RelationsConfig, error) {
	_, src, err := e.resolveRelationFile(name)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(src)
	if os.IsNotExist(err) {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("关系配置 %q 不存在", name), 2)
	}
	if err != nil {
		return nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	if info.Size() > maxRelationsFileBytes {
		return nil, apperr.New(apperr.CodeInputBudget, "关系文件超过 1MB 上限", 2)
	}
	raw, err := os.ReadFile(src)
	if os.IsNotExist(err) {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("关系配置 %q 不存在", name), 2)
	}
	if err != nil {
		return nil, apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	if len(raw) > maxRelationsFileBytes {
		return nil, apperr.New(apperr.CodeInputBudget, "关系文件超过 1MB 上限", 2)
	}
	cfg, err := viz.DecodeRelationsJSON(strings.NewReader(string(raw)))
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (e *Executor) ExportRelation(name, outPath string, overwrite bool) (string, error) {
	_, src, err := e.resolveRelationFile(name)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(src)
	if os.IsNotExist(err) {
		return "", apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("关系配置 %q 不存在", name), 2)
	}
	if err != nil {
		return "", apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	trimmedOut := strings.TrimSpace(outPath)
	if trimmedOut == "" {
		return "", apperr.New(apperr.CodeInvalidArgument, "relations export 需要 --out <path>", 2)
	}
	if err := paths.RejectUNCOrDevicePath(trimmedOut); err != nil {
		return "", err
	}
	absOut, err := filepath.Abs(trimmedOut)
	if err != nil {
		return "", apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	if err := paths.RejectUNCOrDevicePath(absOut); err != nil {
		return "", err
	}
	if err := paths.RejectSymlinks(absOut); err != nil {
		return "", apperr.New(apperr.CodeInvalidArgument, err.Error(), 2)
	}
	if paths.IsInsideDir(absOut, e.Home) {
		return "", apperr.New(apperr.CodeInvalidArgument, "导出文件路径禁止位于 AGENT_DB_HOME 数据目录内", 2)
	}
	if info, lErr := os.Lstat(absOut); lErr == nil {
		if info.IsDir() {
			return "", apperr.New(apperr.CodeInvalidArgument, "导出目标路径不能是目录", 2)
		}
		if !overwrite {
			return "", apperr.New(apperr.CodeInvalidArgument, "目标导出文件已存在；如需覆盖请显式指定 --overwrite", 2)
		}
	} else if !os.IsNotExist(lErr) {
		return "", apperr.New(apperr.CodeInvalidArgument, lErr.Error(), 2)
	}
	if err := paths.WriteAtomicFile(absOut, ".agent-db-rel-exp-*", raw, 0o600, apperr.CodeInternalError); err != nil {
		return "", err
	}
	return absOut, nil
}

func (e *Executor) DeleteRelation(name string) error {
	_, dst, err := e.resolveRelationFile(name)
	if err != nil {
		return err
	}
	if err := os.Remove(dst); os.IsNotExist(err) {
		return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("关系配置 %q 不存在", name), 2)
	} else if err != nil {
		return apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	return nil
}
