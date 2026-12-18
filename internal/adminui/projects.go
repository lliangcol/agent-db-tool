package adminui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/engine"
	"github.com/lliangcol/agent-db-tool/internal/paths"
	"github.com/lliangcol/agent-db-tool/internal/store"
	"github.com/lliangcol/agent-db-tool/skills"
)

const (
	markStart          = "<!-- agent-db-tool:start -->"
	markEnd            = "<!-- agent-db-tool:end -->"
	managedProjectsKey = "managed_projects"
)

var (
	allowedRuleFiles  = map[string]bool{"AGENTS.md": true, "CLAUDE.md": true, "GEMINI.md": true}
	projectClientDirs = map[string]string{
		"agents": ".agents/skills", "claude": ".claude/skills",
		"gemini": ".gemini/skills", "codex": ".codex/skills", "workbuddy": ".workbuddy/skills",
	}
	// Note: GlobalClientStatus.SkillDir and synced[].skillDir represent each client's skills root directory.
	globalClientSpecs = []ClientSpec{
		{ID: "antigravity", Label: "Gemini Antigravity", RootRel: ".gemini/antigravity", SkillRel: ".gemini/antigravity/skills"},
		{ID: "agents", Label: "通用 .agents (跨工具共享)", RootRel: ".agents", SkillRel: ".agents/skills"},
		{ID: "gemini", Label: "Gemini CLI", RootRel: ".gemini", SkillRel: ".gemini/skills", RuleRel: ".gemini/GEMINI.md"},
		{ID: "claude", Label: "Claude Code", RootRel: ".claude", SkillRel: ".claude/skills", RuleRel: ".claude/CLAUDE.md"},
		{ID: "codex", Label: "Codex", RootRel: ".codex", SkillRel: ".codex/skills", RuleRel: ".codex/AGENTS.md"},
		{ID: "workbuddy", Label: "WorkBuddy", RootRel: ".workbuddy", SkillRel: ".workbuddy/skills"},
	}
)

type ClientSpec struct{ ID, Label, RootRel, SkillRel, RuleRel string }

type GlobalClientStatus struct {
	ClientID        string `json:"clientId"`
	Label           string `json:"label"`
	ClientDirExists bool   `json:"clientDirExists"`
	SkillDir        string `json:"skillDir"`
	Status          string `json:"status"`
	BundleSha256    string `json:"bundleSha256,omitempty"`
	RuleRel         string `json:"ruleRel,omitempty"`
	RuleHasBlock    bool   `json:"ruleHasBlock"`
}

type ManagedProjectEntry struct {
	ProjectRoot     string   `json:"projectRoot"`
	RuleFileName    string   `json:"ruleFileName"`
	DefaultServerID string   `json:"defaultServerId,omitempty"`
	DefaultDatabase string   `json:"defaultDatabase,omitempty"`
	Clients         []string `json:"clients,omitempty"`
	LastSyncedAt    string   `json:"lastSyncedAt,omitempty"`
	BundleSha256    string   `json:"bundleSha256,omitempty"`
}

type ProjectView struct {
	ProjectRoot     string            `json:"projectRoot"`
	Exists          bool              `json:"exists"`
	RuleFileName    string            `json:"ruleFileName"`
	RuleExists      bool              `json:"ruleExists"`
	HasManagedBlock bool              `json:"hasManagedBlock"`
	HasBackup       bool              `json:"hasBackup"`
	DefaultServerID string            `json:"defaultServerId,omitempty"`
	DefaultDatabase string            `json:"defaultDatabase,omitempty"`
	Clients         map[string]string `json:"clients"`
	LastSyncedAt    string            `json:"lastSyncedAt,omitempty"`
}

type ProjectSyncRequest struct {
	ProjectRoot     string   `json:"projectRoot"`
	RuleFileName    string   `json:"ruleFileName"`
	DefaultServerID string   `json:"defaultServerId"`
	DefaultDatabase string   `json:"defaultDatabase"`
	Clients         []string `json:"clients,omitempty"`
	DryRun          bool     `json:"dryRun"`
}

type ProjectSyncResult struct {
	OK            bool     `json:"ok"`
	ProjectRoot   string   `json:"projectRoot"`
	RuleFileName  string   `json:"ruleFileName"`
	Changed       bool     `json:"changed"`
	BackupFile    string   `json:"backupFile,omitempty"`
	PreviewText   string   `json:"previewText,omitempty"`
	Sha256        string   `json:"sha256"`
	SyncedClients []string `json:"syncedClients,omitempty"`
	BundleSha256  string   `json:"bundleSha256,omitempty"`
}

func sanitizeRuleToken(s string) string {
	r := strings.NewReplacer("\r", "", "\n", "", "`", "", "<!--", "", "-->", "")
	for {
		next := r.Replace(s)
		if next == s {
			return strings.TrimSpace(next)
		}
		s = next
	}
}

func RenderRuleBlock(defaultServerID, defaultDatabase string) string {
	srv := sanitizeRuleToken(defaultServerID)
	db := sanitizeRuleToken(defaultDatabase)
	lines := []string{markStart, "## 本机数据库工具（agent-db-tool）"}
	if srv != "" {
		line := fmt.Sprintf("- 默认服务器：`%s`", srv)
		if db != "" {
			line += fmt.Sprintf("（默认库：`%s`）", db)
		}
		lines = append(lines, line)
	}
	return strings.Join(append(lines, markEnd), "\n")
}

func MergeRuleBlock(originalText, blockText string) (string, error) {
	sCount, eCount := strings.Count(originalText, markStart), strings.Count(originalText, markEnd)
	if sCount != eCount || sCount > 1 {
		return "", apperr.New(apperr.CodeInvalidArgument, "规则文件中的受控标记块不成对或重复", 2)
	}
	if sCount == 1 {
		sIdx, eIdx := strings.Index(originalText, markStart), strings.Index(originalText, markEnd)
		if eIdx < sIdx {
			return "", apperr.New(apperr.CodeInvalidArgument, "结束标记位于开始标记之前", 2)
		}
		return originalText[:sIdx] + blockText + originalText[eIdx+len(markEnd):], nil
	}
	trimmed := strings.TrimRight(originalText, "\r\n")
	if trimmed == "" {
		return blockText + "\n", nil
	}
	return trimmed + "\n\n" + blockText + "\n", nil
}

func SyncProjectRules(homeDir string, req ProjectSyncRequest) (*ProjectSyncResult, error) {
	req.ProjectRoot = strings.TrimSpace(req.ProjectRoot)
	if err := validateProjectTarget(req.ProjectRoot, req.RuleFileName); err != nil {
		return nil, err
	}
	info, err := os.Lstat(req.ProjectRoot)
	if err != nil || !info.IsDir() {
		return nil, apperr.New(apperr.CodeInvalidArgument, "projectRoot 不是有效目录", 2)
	}
	targetFile := filepath.Join(req.ProjectRoot, req.RuleFileName)
	if err := paths.RejectSymlinks(targetFile); err != nil {
		return nil, err
	}
	var originalBytes []byte
	var existed bool
	if b, err := os.ReadFile(targetFile); err == nil {
		originalBytes, existed = b, true
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	nextText, err := MergeRuleBlock(string(originalBytes), RenderRuleBlock(req.DefaultServerID, req.DefaultDatabase))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(nextText))
	nextSha := hex.EncodeToString(sum[:])
	res := &ProjectSyncResult{OK: true, ProjectRoot: req.ProjectRoot, RuleFileName: req.RuleFileName, Changed: string(originalBytes) != nextText, Sha256: nextSha}
	if req.DryRun {
		res.PreviewText = nextText
		return res, nil
	}
	if !res.Changed && existed {
		return res, nil
	}
	backupDir := projectBackupDir(homeDir, req.ProjectRoot)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return nil, err
	}
	ts := time.Now().UTC().Format("20060102T150405.000000000Z")
	if existed {
		res.BackupFile = filepath.Join(backupDir, fmt.Sprintf("%s.%s.bak", req.RuleFileName, ts))
		if err := os.WriteFile(res.BackupFile, originalBytes, 0o600); err != nil {
			return nil, err
		}
	} else {
		sentinel, _ := json.Marshal(map[string]any{"createdNew": true, "sha256After": nextSha})
		res.BackupFile = filepath.Join(backupDir, fmt.Sprintf("%s.%s.created.json", req.RuleFileName, ts))
		if err := os.WriteFile(res.BackupFile, sentinel, 0o600); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(targetFile, []byte(nextText), 0o644); err != nil {
		if res.BackupFile != "" {
			_ = os.Remove(res.BackupFile)
		}
		return nil, err
	}
	return res, nil
}

func validateProjectTarget(projectRoot, ruleFileName string) error {
	projectRoot = strings.TrimSpace(projectRoot)
	if !filepath.IsAbs(projectRoot) {
		return apperr.New(apperr.CodeInvalidArgument, "projectRoot 必须是绝对路径", 2)
	}
	if err := paths.RejectSymlinks(projectRoot); err != nil {
		return err
	}
	if !allowedRuleFiles[ruleFileName] {
		return apperr.New(apperr.CodeInvalidArgument, "ruleFileName 仅允许 AGENTS.md、CLAUDE.md 或 GEMINI.md", 2)
	}
	return nil
}

func resolveUserHome() string {
	if v := strings.TrimSpace(os.Getenv("AGENT_DB_UI_HOME_DIR")); v != "" {
		return filepath.Clean(v)
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Clean(h)
}

func inspectSkillDir(skillsRoot, activeSha string) (string, string) {
	bundles := skills.EmbeddedSkills()
	if len(bundles) == 0 {
		return "missing", ""
	}
	present := 0
	allMatch := true
	h := sha256.New()
	for _, b := range bundles {
		dst := filepath.Join(skillsRoot, b.Name, "SKILL.md")
		data, err := os.ReadFile(dst)
		if err != nil {
			allMatch = false
			continue
		}
		present++
		sum := sha256.Sum256(data)
		fileSha := hex.EncodeToString(sum[:])
		if fileSha != b.SHA256 {
			allMatch = false
		}
		h.Write([]byte(b.Name))
		h.Write([]byte{0})
		h.Write([]byte(fileSha))
		h.Write([]byte{'\n'})
	}
	if present == 0 {
		return "missing", ""
	}
	if allMatch && present == len(bundles) {
		return "synced", activeSha
	}
	return "drifted", hex.EncodeToString(h.Sum(nil))
}

func writeSkillBundle(baseRoot, relSkillsRoot string) error {
	if err := paths.RejectSymlinks(baseRoot); err != nil {
		return err
	}
	skillsRoot := filepath.Join(baseRoot, filepath.FromSlash(relSkillsRoot))
	if err := paths.RejectSymlinks(skillsRoot); err != nil {
		return err
	}
	for _, b := range skills.EmbeddedSkills() {
		skillDir := filepath.Join(skillsRoot, b.Name)
		if err := paths.RejectSymlinks(skillDir); err != nil {
			return err
		}
		if err := os.MkdirAll(skillDir, 0o755); err != nil {
			return err
		}
		dst := filepath.Join(skillDir, "SKILL.md")
		if err := paths.RejectSymlinks(dst); err != nil {
			return err
		}
		if err := os.WriteFile(dst, b.Content, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func readManagedProjects(st *store.Store) ([]ManagedProjectEntry, error) {
	if st == nil {
		return nil, nil
	}
	raw, ok, err := st.GetSetting(managedProjectsKey)
	if err != nil {
		return nil, err
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var list []ManagedProjectEntry
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, fmt.Errorf("解析 managed_projects 失败: %w", err)
	}
	return list, nil
}

func saveManagedProjects(ex *engine.Executor, list []ManagedProjectEntry) error {
	if ex == nil {
		return nil
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return ex.SetSetting(managedProjectsKey, string(b))
}

func ListProjectsAndSkills(st *store.Store, homeDir string) (map[string]any, error) {
	activeSha, userHome := skills.BundleSHA256(), resolveUserHome()
	globalClients := make([]GlobalClientStatus, 0, len(globalClientSpecs))
	if userHome != "" {
		for _, spec := range globalClientSpecs {
			stInfo, err := os.Lstat(filepath.Join(userHome, filepath.FromSlash(spec.RootRel)))
			skillDir := filepath.Join(userHome, filepath.FromSlash(spec.SkillRel))
			status, sha := inspectSkillDir(skillDir, activeSha)
			hasBlock := false
			if spec.RuleRel != "" {
				if rb, err := os.ReadFile(filepath.Join(userHome, filepath.FromSlash(spec.RuleRel))); err == nil {
					hasBlock = strings.Contains(string(rb), markStart) && strings.Contains(string(rb), markEnd)
				}
			}
			globalClients = append(globalClients, GlobalClientStatus{
				ClientID: spec.ID, Label: spec.Label, ClientDirExists: err == nil && stInfo.IsDir() && stInfo.Mode()&os.ModeSymlink == 0,
				SkillDir: skillDir, Status: status, BundleSha256: sha, RuleRel: spec.RuleRel, RuleHasBlock: hasBlock,
			})
		}
	}
	entries, err := readManagedProjects(st)
	if err != nil {
		return nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("读取受管项目列表失败: %v", err), 4)
	}
	projViews := make([]ProjectView, 0, len(entries))
	for _, e := range entries {
		info, err := os.Lstat(e.ProjectRoot)
		exists := err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
		clientsMap := make(map[string]string, len(projectClientDirs))
		for cid, rel := range projectClientDirs {
			if !exists {
				clientsMap[cid] = "missing"
				continue
			}
			clientsMap[cid], _ = inspectSkillDir(filepath.Join(e.ProjectRoot, filepath.FromSlash(rel)), activeSha)
		}
		ruleExists, hasBlock := false, false
		if exists && allowedRuleFiles[e.RuleFileName] {
			if rb, err := os.ReadFile(filepath.Join(e.ProjectRoot, e.RuleFileName)); err == nil {
				ruleExists = true
				hasBlock = strings.Contains(string(rb), markStart) && strings.Contains(string(rb), markEnd)
			}
		}
		projViews = append(projViews, ProjectView{
			ProjectRoot: e.ProjectRoot, Exists: exists, RuleFileName: e.RuleFileName, RuleExists: ruleExists,
			HasManagedBlock: hasBlock, HasBackup: findLatestBackup(homeDir, e.ProjectRoot, e.RuleFileName) != "",
			DefaultServerID: e.DefaultServerID, DefaultDatabase: e.DefaultDatabase, Clients: clientsMap, LastSyncedAt: e.LastSyncedAt,
		})
	}
	return map[string]any{
		"ok": true, "activeBundleSha256": activeSha,
		"globalSkills": map[string]any{"homeDir": userHome, "clients": globalClients}, "projects": projViews,
	}, nil
}

var (
	managedProjectsMu sync.Mutex
	globalSkillsMu    sync.Mutex
)

func SyncGlobalSkills(clients []string) (map[string]any, error) {
	globalSkillsMu.Lock()
	defer globalSkillsMu.Unlock()
	userHome := resolveUserHome()
	if userHome == "" {
		return nil, fmt.Errorf("无法解析当前用户主目录")
	}
	specByID := make(map[string]ClientSpec, len(globalClientSpecs))
	for _, s := range globalClientSpecs {
		specByID[s.ID] = s
	}
	var synced []map[string]string
	seen := make(map[string]bool)
	for _, cid := range clients {
		if spec, ok := specByID[cid]; ok && !seen[cid] {
			seen[cid] = true
			if err := writeSkillBundle(userHome, spec.SkillRel); err != nil {
				return nil, err
			}
			synced = append(synced, map[string]string{"clientId": cid, "skillDir": filepath.Join(userHome, filepath.FromSlash(spec.SkillRel))})
		}
	}
	if len(synced) == 0 {
		return nil, apperr.New(apperr.CodeInvalidArgument, "请至少选择一个合法的全局客户端", 2)
	}
	return map[string]any{"ok": true, "homeDir": userHome, "bundleSha256": skills.BundleSHA256(), "synced": synced}, nil
}

func sameProjectRoot(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func SyncProjectWithSkills(ex *engine.Executor, homeDir string, req ProjectSyncRequest) (*ProjectSyncResult, error) {
	req.ProjectRoot = strings.TrimSpace(req.ProjectRoot)
	managedProjectsMu.Lock()
	defer managedProjectsMu.Unlock()
	res, err := SyncProjectRules(homeDir, req)
	if err != nil || req.DryRun {
		return res, err
	}
	var syncedClients []string
	seen := make(map[string]bool)
	for _, cid := range req.Clients {
		if rel, ok := projectClientDirs[cid]; ok && !seen[cid] {
			seen[cid] = true
			if err := writeSkillBundle(req.ProjectRoot, rel); err != nil {
				if res.Changed && res.BackupFile != "" {
					_, _ = rollbackProjectRulesLocked(homeDir, req.ProjectRoot, req.RuleFileName)
				}
				return nil, err
			}
			syncedClients = append(syncedClients, cid)
		}
	}
	res.SyncedClients, res.BundleSha256 = syncedClients, skills.BundleSHA256()
	list, err := readManagedProjects(ex.Store)
	if err != nil {
		return nil, err
	}
	cleanRoot, now, updated := filepath.Clean(req.ProjectRoot), time.Now().UTC().Format(time.RFC3339), false
	for i := range list {
		if sameProjectRoot(list[i].ProjectRoot, cleanRoot) {
			list[i].ProjectRoot = cleanRoot
			list[i].RuleFileName, list[i].DefaultServerID, list[i].DefaultDatabase = req.RuleFileName, req.DefaultServerID, req.DefaultDatabase
			if len(syncedClients) > 0 {
				list[i].Clients = syncedClients
			}
			list[i].LastSyncedAt, list[i].BundleSha256, updated = now, res.BundleSha256, true
			break
		}
	}
	if !updated {
		list = append(list, ManagedProjectEntry{
			ProjectRoot: cleanRoot, RuleFileName: req.RuleFileName, DefaultServerID: req.DefaultServerID,
			DefaultDatabase: req.DefaultDatabase, Clients: syncedClients, LastSyncedAt: now, BundleSha256: res.BundleSha256,
		})
	}
	if err := saveManagedProjects(ex, list); err != nil {
		return nil, err
	}
	return res, nil
}

func projectBackupDir(homeDir, projectRoot string) string {
	key := filepath.Clean(projectRoot)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(homeDir, "ui-backups", hex.EncodeToString(sum[:8]))
}

func findLatestBackup(homeDir, projectRoot, ruleFileName string) string {
	entries, err := os.ReadDir(projectBackupDir(homeDir, projectRoot))
	if err != nil {
		return ""
	}
	prefix := ruleFileName + "."
	var matches []string
	for _, e := range entries {
		if n := e.Name(); !e.IsDir() && strings.HasPrefix(n, prefix) && (strings.HasSuffix(n, ".bak") || strings.HasSuffix(n, ".created.json")) {
			matches = append(matches, n)
		}
	}
	if len(matches) == 0 {
		return ""
	}
	sort.Strings(matches)
	return filepath.Join(projectBackupDir(homeDir, projectRoot), matches[len(matches)-1])
}

func RollbackProjectRules(homeDir, projectRoot, ruleFileName string) (map[string]any, error) {
	managedProjectsMu.Lock()
	defer managedProjectsMu.Unlock()
	return rollbackProjectRulesLocked(homeDir, projectRoot, ruleFileName)
}

func rollbackProjectRulesLocked(homeDir, projectRoot, ruleFileName string) (map[string]any, error) {
	projectRoot = strings.TrimSpace(projectRoot)
	if err := validateProjectTarget(projectRoot, ruleFileName); err != nil {
		return nil, err
	}
	latest := findLatestBackup(homeDir, projectRoot, ruleFileName)
	if latest == "" {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("未找到 %s 的历史备份记录", ruleFileName), 2)
	}
	targetFile := filepath.Join(projectRoot, ruleFileName)
	if err := paths.RejectSymlinks(targetFile); err != nil {
		return nil, err
	}
	if strings.HasSuffix(latest, ".created.json") {
		sentinelBytes, rErr := os.ReadFile(latest)
		if rErr != nil {
			return nil, rErr
		}
		var sentinel struct {
			CreatedNew  bool   `json:"createdNew"`
			Sha256After string `json:"sha256After"`
		}
		if jErr := json.Unmarshal(sentinelBytes, &sentinel); jErr != nil {
			return nil, fmt.Errorf("解析创建哨兵记录失败: %w", jErr)
		}
		if curBytes, cErr := os.ReadFile(targetFile); cErr == nil {
			sum := sha256.Sum256(curBytes)
			curSha := hex.EncodeToString(sum[:])
			if sentinel.Sha256After == "" || curSha != sentinel.Sha256After {
				return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("%s 创建后已被修改，拒绝整文件删除以防丢失用户内容", ruleFileName), 2)
			}
		} else if !os.IsNotExist(cErr) {
			return nil, cErr
		}
		if err := os.Remove(targetFile); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		_ = os.Rename(latest, latest+".restored")
		return map[string]any{"ok": true, "action": "removed_created_file", "restoredFrom": latest}, nil
	}
	b, err := os.ReadFile(latest)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(targetFile, b, 0o644); err != nil {
		return nil, err
	}
	_ = os.Rename(latest, latest+".restored")
	return map[string]any{"ok": true, "action": "restored_backup", "restoredFrom": latest}, nil
}

func RemoveManagedProject(ex *engine.Executor, projectRoot string) error {
	projectRoot = strings.TrimSpace(projectRoot)
	if projectRoot == "" {
		return apperr.New(apperr.CodeInvalidArgument, "projectRoot 不能为空", 2)
	}
	managedProjectsMu.Lock()
	defer managedProjectsMu.Unlock()
	entries, err := readManagedProjects(ex.Store)
	if err != nil {
		return err
	}
	cleanRoot := filepath.Clean(projectRoot)
	var next []ManagedProjectEntry
	for _, e := range entries {
		if !sameProjectRoot(e.ProjectRoot, cleanRoot) {
			next = append(next, e)
		}
	}
	return saveManagedProjects(ex, next)
}
