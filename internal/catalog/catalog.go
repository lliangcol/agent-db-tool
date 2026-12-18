package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/paths"
	"github.com/lliangcol/agent-db-tool/internal/secret"
)

const SchemaVersion = 1

var safeServerIDPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

// ServerSpec defines a sanitized database server entry persisted in servers.json.
type ServerSpec struct {
	ID                 string            `json:"id"`
	Alias              string            `json:"alias,omitempty"`
	Env                string            `json:"env"`
	Host               string            `json:"host"`
	Port               int               `json:"port"`
	User               string            `json:"user"`
	DefaultDB          string            `json:"defaultDatabase,omitempty"`
	CredRef            string            `json:"credentialRef"`
	ReadEndpoints      []secret.Endpoint `json:"readEndpoints,omitempty"`
	ReadUser           string            `json:"readUser,omitempty"`
	ReadCredRef        string            `json:"readCredentialRef,omitempty"`
	TLSMode            string            `json:"tlsMode"`
	TLSServerName      string            `json:"tlsServerName,omitempty"`
	TLSCaFile          string            `json:"tlsCaFile,omitempty"`
	ReadTLSServer      string            `json:"readTlsServerName,omitempty"`
	NICID              string            `json:"nicId,omitempty"`
	SourceIP           string            `json:"sourceIp,omitempty"`
	MaxJoinSize        int64             `json:"maxJoinSize"`
	SelectLimit        int64             `json:"selectLimit"`
	MaxExecMs          int64             `json:"maxExecMs"`
	AllowWriteDDL      bool              `json:"allowWriteDdl"`
	RequireHumanCommit bool              `json:"requireHumanCommit,omitempty"`
	AllowProdNonSSL    bool              `json:"allowProdNonSsl"`
	RetiredAt          string            `json:"retiredAt,omitempty"`
	VerifiedAt         string            `json:"verifiedAt,omitempty"`
	Engine             string            `json:"engine,omitempty"`
	Version            string            `json:"version,omitempty"`
	CatalogDBs         []string          `json:"catalogDatabases,omitempty"`
	CreatedAt          string            `json:"createdAt"`
	UpdatedAt          string            `json:"updatedAt"`
}

func (s ServerSpec) IsProdLike() bool {
	return s.Env == "production" || s.Env == "preproduction"
}

func NormalizeEnv(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "dev", "development":
		return "development", nil
	case "test", "staging", "stg":
		return "test", nil
	case "preprod", "preproduction":
		return "preproduction", nil
	case "prod", "production":
		return "production", nil
	default:
		return "", apperr.New(apperr.CodeInvalidArgument, "env 必须为 development/test/preproduction/production", 2)
	}
}

type catalogFile struct {
	SchemaVersion int          `json:"schemaVersion"`
	Servers       []ServerSpec `json:"servers"`
}

// Catalog manages $AGENT_DB_HOME/servers.json and externalized CA certificates.
type Catalog struct {
	homeDir       string
	mu            sync.Mutex
	cacheValid    bool
	cachedModTime time.Time
	cachedSize    int64
	cachedFile    *catalogFile
}

func New(homeDir string) *Catalog   { return &Catalog{homeDir: filepath.Clean(homeDir)} }
func (c *Catalog) FilePath() string { return filepath.Join(c.homeDir, "servers.json") }
func (c *Catalog) Exists() bool     { _, err := os.Lstat(c.FilePath()); return err == nil }

func cloneServerSpec(s ServerSpec) ServerSpec {
	if len(s.ReadEndpoints) > 0 {
		eps := make([]secret.Endpoint, len(s.ReadEndpoints))
		copy(eps, s.ReadEndpoints)
		s.ReadEndpoints = eps
	}
	if len(s.CatalogDBs) > 0 {
		dbs := make([]string, len(s.CatalogDBs))
		copy(dbs, s.CatalogDBs)
		s.CatalogDBs = dbs
	}
	return s
}

func cloneCatalogFile(cf *catalogFile) *catalogFile {
	out := &catalogFile{
		SchemaVersion: cf.SchemaVersion,
		Servers:       make([]ServerSpec, len(cf.Servers)),
	}
	for i, s := range cf.Servers {
		out.Servers[i] = cloneServerSpec(s)
	}
	return out
}

func (c *Catalog) List(includeRetired bool) ([]ServerSpec, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cf, err := c.readFileLocked(true)
	if err != nil {
		return nil, err
	}
	var out []ServerSpec
	for _, s := range cf.Servers {
		if includeRetired || s.RetiredAt == "" {
			out = append(out, cloneServerSpec(s))
		}
	}
	return out, nil
}

func (c *Catalog) Get(idOrAlias string) (*ServerSpec, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cf, err := c.readFileLocked(true)
	if err != nil {
		return nil, err
	}
	for i := range cf.Servers {
		if s := &cf.Servers[i]; s.ID == idOrAlias || (s.Alias != "" && s.Alias == idOrAlias) {
			cp := cloneServerSpec(*s)
			return &cp, nil
		}
	}
	return nil, apperr.New(apperr.CodeServerNotFound, "未找到服务器: "+idOrAlias, 3)
}

func validateServerSpec(srv *ServerSpec) error {
	if !safeServerIDPattern.MatchString(srv.ID) {
		return apperr.New(apperr.CodeInvalidArgument, "服务器 ID 格式非法", 2)
	}
	if srv.Alias != "" {
		if err := secret.ValidateAlias(srv.Alias); err != nil {
			return err
		}
		if srv.Alias == srv.ID {
			return apperr.New(apperr.CodeInvalidArgument, "服务器别名不能与实例 ID 相同", 2)
		}
	}
	if strings.TrimSpace(srv.Host) == "" {
		return apperr.New(apperr.CodeInvalidArgument, "服务器 host 不能为空", 2)
	}
	if srv.Port < 1 || srv.Port > 65535 {
		return apperr.New(apperr.CodeInvalidArgument, "服务器 port 必须在 1..65535 之间", 2)
	}
	if strings.TrimSpace(srv.User) == "" {
		return apperr.New(apperr.CodeInvalidArgument, "服务器 user 不能为空", 2)
	}
	if srv.DefaultDB != "" {
		if err := secret.ValidateIdent(srv.DefaultDB); err != nil {
			return err
		}
	}
	envNorm, err := NormalizeEnv(srv.Env)
	if err != nil {
		return err
	}
	srv.Env = envNorm
	if srv.IsProdLike() && srv.AllowWriteDDL {
		return apperr.New(apperr.CodeProductionReadOnly, "生产/预生产环境禁止启用写操作或 DDL", 3)
	}
	if srv.IsProdLike() && srv.RequireHumanCommit {
		return apperr.New(apperr.CodeProductionReadOnly, "生产/预生产环境始终只读，不支持配置写审批策略", 3)
	}
	if srv.TLSMode == "" {
		srv.TLSMode = "none"
	}
	if srv.TLSMode != "none" && srv.TLSMode != "verify-identity" {
		return apperr.New(apperr.CodeInvalidArgument, "tlsMode 仅支持 none 或 verify-identity", 2)
	}
	if srv.IsProdLike() && srv.TLSMode != "verify-identity" && !srv.AllowProdNonSSL {
		return apperr.New(apperr.CodeInvalidArgument, "生产/预生产环境必须启用 verify-identity TLS 或显式声明 allowProdNonSsl", 2)
	}
	if srv.TLSMode == "verify-identity" && strings.TrimSpace(srv.TLSServerName) == "" {
		return apperr.New(apperr.CodeInvalidArgument, "启用 verify-identity 时必须提供 tlsServerName", 2)
	}
	return nil
}

func checkCatalogCollisions(existing []ServerSpec, srv ServerSpec) error {
	for i := range existing {
		cur := &existing[i]
		if cur.ID == srv.ID {
			continue
		}
		if strings.EqualFold(cur.ID, srv.ID) {
			return apperr.New(apperr.CodeInvalidArgument, "服务器 ID 与现有实例仅大小写不同，可能引发 CA 证书文件冲突", 3)
		}
		if srv.Alias != "" && cur.Alias == srv.Alias {
			return apperr.New(apperr.CodeInvalidArgument, "服务器别名已被其他实例占用", 3)
		}
		if srv.Alias != "" && cur.ID == srv.Alias {
			return apperr.New(apperr.CodeInvalidArgument, "服务器别名与现有实例 ID 冲突", 3)
		}
		if cur.Alias != "" && cur.Alias == srv.ID {
			return apperr.New(apperr.CodeInvalidArgument, "服务器 ID 与现有实例别名冲突", 3)
		}
	}
	return nil
}

func (c *Catalog) Upsert(srv ServerSpec, caPEM string) error {
	if err := validateServerSpec(&srv); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.withFileLock(func() error {
		cf, err := c.readFileLocked(false)
		if err != nil {
			return err
		}
		_, err = c.upsertLocked(cf, srv, caPEM)
		return err
	})
}

func (c *Catalog) upsertLocked(cf *catalogFile, srv ServerSpec, caPEM string) (*ServerSpec, error) {
	if err := checkCatalogCollisions(cf.Servers, srv); err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(apperr.TSFormat)
	var existing *ServerSpec
	for i := range cf.Servers {
		if cf.Servers[i].ID == srv.ID {
			existing = &cf.Servers[i]
			break
		}
	}
	if srv.CreatedAt == "" {
		if existing != nil && existing.CreatedAt != "" {
			srv.CreatedAt = existing.CreatedAt
		} else {
			srv.CreatedAt = now
		}
	}
	srv.UpdatedAt = now
	if srv.MaxJoinSize <= 0 {
		srv.MaxJoinSize = 1000000
	}
	if srv.SelectLimit <= 0 {
		srv.SelectLimit = 500
	}
	if srv.MaxExecMs <= 0 {
		srv.MaxExecMs = 10000
	}
	var removeOldCA bool
	if srv.TLSMode == "verify-identity" {
		if strings.TrimSpace(caPEM) != "" {
			rel, err := c.writeCAPEMLocked(srv.ID, caPEM)
			if err != nil {
				return nil, err
			}
			srv.TLSCaFile = rel
		} else if srv.TLSCaFile == "" && existing != nil && existing.TLSCaFile != "" {
			srv.TLSCaFile = existing.TLSCaFile
		}
		if srv.TLSCaFile == "" {
			return nil, apperr.New(apperr.CodeInvalidArgument, "启用 verify-identity 时必须提供 CA 证书", 2)
		}
	} else {
		srv.TLSCaFile, srv.TLSServerName = "", ""
		removeOldCA = true
	}
	if existing != nil {
		*existing = srv
	} else {
		cf.Servers = append(cf.Servers, srv)
	}
	if err := c.writeFileLocked(cf); err != nil {
		return nil, err
	}
	if removeOldCA {
		_ = os.Remove(filepath.Join(c.homeDir, "certs", srv.ID+"-ca.pem"))
	}
	cp := cloneServerSpec(srv)
	return &cp, nil
}

// UpdateDiscoveryMetadata updates only discovery fields (Engine, Version, CatalogDBs, VerifiedAt)
// while preserving UpdatedAt so warm connection pools are not unnecessarily rotated.
func (c *Catalog) UpdateDiscoveryMetadata(id, engine, version string, catalogDBs []string, verifiedAt string) (*ServerSpec, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var updated *ServerSpec
	err := c.withFileLock(func() error {
		cf, err := c.readFileLocked(false)
		if err != nil {
			return err
		}
		for i := range cf.Servers {
			if cf.Servers[i].ID == id {
				cf.Servers[i].Engine = engine
				cf.Servers[i].Version = version
				cf.Servers[i].CatalogDBs = append([]string(nil), catalogDBs...)
				cf.Servers[i].VerifiedAt = verifiedAt
				if err := c.writeFileLocked(cf); err != nil {
					return err
				}
				cp := cloneServerSpec(cf.Servers[i])
				updated = &cp
				return nil
			}
		}
		return apperr.New(apperr.CodeServerNotFound, "未找到服务器: "+id, 3)
	})
	return updated, err
}

type BatchServerEntry struct {
	Spec  ServerSpec
	CAPEM string
}

func (c *Catalog) ExportInitial(entries []BatchServerEntry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.withFileLock(func() error {
		if _, err := os.Stat(c.FilePath()); err == nil {
			return nil
		}
		cf := &catalogFile{SchemaVersion: SchemaVersion, Servers: make([]ServerSpec, 0, len(entries))}
		seenIDs := make(map[string]bool, len(entries))
		seenLowerIDs := make(map[string]bool, len(entries))
		seenAliases := make(map[string]bool, len(entries))
		now := time.Now().UTC().Format(apperr.TSFormat)
		for _, ent := range entries {
			srv := ent.Spec
			if err := validateServerSpec(&srv); err != nil {
				return err
			}
			lowerID := strings.ToLower(srv.ID)
			if seenIDs[srv.ID] || seenLowerIDs[lowerID] {
				return apperr.New(apperr.CodeInvalidArgument, "服务器 ID 重复或大小写冲突: "+srv.ID, 3)
			}
			seenIDs[srv.ID] = true
			seenLowerIDs[lowerID] = true
			if srv.Alias != "" {
				if seenAliases[srv.Alias] {
					return apperr.New(apperr.CodeInvalidArgument, "服务器别名重复: "+srv.Alias, 3)
				}
				seenAliases[srv.Alias] = true
			}
			if srv.CreatedAt == "" {
				srv.CreatedAt = now
			}
			if srv.UpdatedAt == "" {
				srv.UpdatedAt = now
			}
			if srv.MaxJoinSize <= 0 {
				srv.MaxJoinSize = 1000000
			}
			if srv.SelectLimit <= 0 {
				srv.SelectLimit = 500
			}
			if srv.MaxExecMs <= 0 {
				srv.MaxExecMs = 10000
			}
			if srv.TLSMode == "verify-identity" {
				if strings.TrimSpace(ent.CAPEM) != "" {
					if err := ValidateCAPEM(ent.CAPEM); err != nil {
						return err
					}
				} else if srv.TLSCaFile == "" {
					return apperr.New(apperr.CodeInvalidArgument, "启用 verify-identity 时必须提供 CA 证书", 2)
				}
			} else {
				srv.TLSCaFile, srv.TLSServerName = "", ""
			}
			cf.Servers = append(cf.Servers, srv)
		}
		for _, s := range cf.Servers {
			if s.Alias != "" && seenIDs[s.Alias] {
				return apperr.New(apperr.CodeInvalidArgument, "服务器别名与实例 ID 冲突: "+s.Alias, 3)
			}
		}
		for i := range cf.Servers {
			if cf.Servers[i].TLSMode == "verify-identity" && strings.TrimSpace(entries[i].CAPEM) != "" {
				rel, err := c.writeCAPEMLocked(cf.Servers[i].ID, entries[i].CAPEM)
				if err != nil {
					return err
				}
				cf.Servers[i].TLSCaFile = rel
			}
		}
		return c.writeFileLocked(cf)
	})
}

func (c *Catalog) Delete(idOrAlias string) (*ServerSpec, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var deleted *ServerSpec
	err := c.withFileLock(func() error {
		cf, err := c.readFileLocked(false)
		if err != nil {
			return err
		}
		deleted, err = c.deleteLocked(cf, idOrAlias)
		return err
	})
	return deleted, err
}

func (c *Catalog) deleteLocked(cf *catalogFile, idOrAlias string) (*ServerSpec, error) {
	for i := range cf.Servers {
		if s := &cf.Servers[i]; s.ID == idOrAlias || (s.Alias != "" && s.Alias == idOrAlias) {
			cp := cloneServerSpec(*s)
			deleted := &cp
			cf.Servers = append(cf.Servers[:i], cf.Servers[i+1:]...)
			if err := c.writeFileLocked(cf); err != nil {
				return nil, err
			}
			_ = os.Remove(filepath.Join(c.homeDir, "certs", deleted.ID+"-ca.pem"))
			return deleted, nil
		}
	}
	return nil, apperr.New(apperr.CodeServerNotFound, "未找到服务器: "+idOrAlias, 3)
}

// CountCredRefUses counts how many servers (excluding excludeID if non-empty) reference ref.
func CountCredRefUses(servers []ServerSpec, excludeID, ref string) int {
	if ref == "" {
		return 0
	}
	n := 0
	for i := range servers {
		if excludeID != "" && servers[i].ID == excludeID {
			continue
		}
		if servers[i].CredRef == ref || servers[i].ReadCredRef == ref {
			n++
		}
	}
	return n
}

func (c *Catalog) DeleteWithSecrets(sec secret.Store, idOrAlias string) (*ServerSpec, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var deleted *ServerSpec
	var remaining []ServerSpec
	err := c.withFileLock(func() error {
		cf, err := c.readFileLocked(false)
		if err != nil {
			return err
		}
		d, err := c.deleteLocked(cf, idOrAlias)
		if err != nil {
			return err
		}
		deleted = d
		remaining = cf.Servers
		return nil
	})
	if err != nil {
		return nil, err
	}
	if sec != nil && deleted != nil {
		if deleted.CredRef != "" && CountCredRefUses(remaining, "", deleted.CredRef) == 0 {
			if dErr := sec.Delete(deleted.CredRef); dErr != nil && !secret.IsNotFound(dErr) {
				fmt.Fprintf(os.Stderr, "[agent-db] warning: 删除凭据 %s 失败: %s\n", deleted.CredRef, apperr.SanitizeMessage(dErr.Error()))
			}
		}
		if deleted.ReadCredRef != "" && deleted.ReadCredRef != deleted.CredRef && CountCredRefUses(remaining, "", deleted.ReadCredRef) == 0 {
			if dErr := sec.Delete(deleted.ReadCredRef); dErr != nil && !secret.IsNotFound(dErr) {
				fmt.Fprintf(os.Stderr, "[agent-db] warning: 删除只读凭据 %s 失败: %s\n", deleted.ReadCredRef, apperr.SanitizeMessage(dErr.Error()))
			}
		}
	}
	return deleted, nil
}

// DeriveServerIDAndCredRef deterministically computes the catalog server ID and credential reference.
func DeriveServerIDAndCredRef(env, host string, port int, user string) (string, string) {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s", env, host, port, user)))
	return "server_" + hex.EncodeToString(sum[:12]), "server_cred_" + hex.EncodeToString(sum[12:24])
}

// DeriveEnvCredRefs derives server ID, primary credRef, and read-replica credRef from a parsed .env.
func DeriveEnvCredRefs(parsed *secret.ParsedEnv) (srvID, credRef, readCredRef string) {
	srvID, credRef = DeriveServerIDAndCredRef(parsed.Env, parsed.Host, parsed.Port, parsed.User)
	if parsed.PasswordRef != "" {
		credRef = parsed.PasswordRef
	}
	readCredRef = parsed.ReadPasswordRef
	if len(parsed.ReadEndpoints) > 0 && readCredRef == "" {
		if parsed.HasReadPassword {
			readSum := sha256.Sum256([]byte(srvID + "|read"))
			readCredRef = "server_cred_" + hex.EncodeToString(readSum[:12])
		} else {
			readCredRef = credRef
		}
	}
	return srvID, credRef, readCredRef
}

func (c *Catalog) ImportFromEnv(sec secret.Store, envBytes []byte, baseDir, aliasOverride string, update bool) (*ServerSpec, error) {
	parsed, err := secret.ParseEnvBytes(envBytes, baseDir)
	if err != nil {
		return nil, err
	}
	return c.ImportParsedEnv(sec, parsed, aliasOverride, update)
}

// ImportParsedEnv imports or updates a server from an already-parsed .env configuration.
func (c *Catalog) ImportParsedEnv(sec secret.Store, parsed *secret.ParsedEnv, aliasOverride string, update bool) (*ServerSpec, error) {
	p := *parsed
	if aliasOverride != "" {
		p.Alias = aliasOverride
	}
	srvID, credRef, readCredRef := DeriveEnvCredRefs(&p)
	srv := ServerSpec{
		ID: srvID, Alias: p.Alias, Env: p.Env, Host: p.Host, Port: p.Port,
		User: p.User, DefaultDB: p.DefaultDB, CredRef: credRef, ReadEndpoints: p.ReadEndpoints,
		ReadUser: parsed.ReadUser, ReadCredRef: readCredRef, TLSMode: parsed.TLSMode, TLSServerName: parsed.TLSServerName,
		ReadTLSServer: parsed.ReadTLSServer, MaxJoinSize: 1000000, SelectLimit: 500, MaxExecMs: 10000, AllowProdNonSSL: parsed.AllowProdNonSSL,
	}
	if err := validateServerSpec(&srv); err != nil {
		return nil, err
	}
	if strings.TrimSpace(parsed.TLSCAPEM) != "" {
		if err := ValidateCAPEM(parsed.TLSCAPEM); err != nil {
			return nil, err
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	var saved *ServerSpec
	err := c.withFileLock(func() error {
		cf, err := c.readFileLocked(false)
		if err != nil {
			return err
		}
		var existing *ServerSpec
		for i := range cf.Servers {
			if cf.Servers[i].ID == srvID {
				existing = &cf.Servers[i]
				break
			}
		}
		if existing != nil && !update {
			return apperr.New(apperr.CodeInvalidArgument, "服务器已存在，如需更新配置请加 --update", 3)
		}
		if existing != nil {
			srv.NICID, srv.SourceIP = existing.NICID, existing.SourceIP
			srv.MaxJoinSize, srv.SelectLimit, srv.MaxExecMs = existing.MaxJoinSize, existing.SelectLimit, existing.MaxExecMs
			srv.AllowWriteDDL, srv.RequireHumanCommit, srv.RetiredAt, srv.VerifiedAt = existing.AllowWriteDDL, existing.RequireHumanCommit, existing.RetiredAt, existing.VerifiedAt
			srv.Engine, srv.Version, srv.CatalogDBs, srv.CreatedAt, srv.TLSCaFile = existing.Engine, existing.Version, existing.CatalogDBs, existing.CreatedAt, existing.TLSCaFile
		}
		if err := checkCatalogCollisions(cf.Servers, srv); err != nil {
			return err
		}
		if srv.TLSMode == "verify-identity" && strings.TrimSpace(parsed.TLSCAPEM) == "" && srv.TLSCaFile == "" {
			return apperr.New(apperr.CodeInvalidArgument, "启用 verify-identity 时必须提供 CA 证书", 2)
		}

		var writtenRefs []string
		oldPwds := make(map[string]string)
		rollbackCreds := func() {
			for _, ref := range writtenRefs {
				_ = sec.Delete(ref)
			}
			for ref, old := range oldPwds {
				_ = sec.Set(ref, old)
			}
		}
		if parsed.HasPassword {
			isNewRef := false
			if prev, err := sec.Get(credRef); err == nil {
				oldPwds[credRef] = prev
			} else if secret.IsNotFound(err) {
				isNewRef = true
			} else {
				return err
			}
			if err := sec.Set(credRef, parsed.Password); err != nil {
				return err
			}
			if isNewRef {
				writtenRefs = append(writtenRefs, credRef)
			}
		}
		if parsed.HasReadPassword && readCredRef != "" && readCredRef != credRef {
			isNewReadRef := false
			if prev, err := sec.Get(readCredRef); err == nil {
				oldPwds[readCredRef] = prev
			} else if secret.IsNotFound(err) {
				isNewReadRef = true
			} else {
				rollbackCreds()
				return err
			}
			if err := sec.Set(readCredRef, parsed.ReadPassword); err != nil {
				rollbackCreds()
				return err
			}
			if isNewReadRef {
				writtenRefs = append(writtenRefs, readCredRef)
			}
		}
		res, err := c.upsertLocked(cf, srv, parsed.TLSCAPEM)
		if err != nil {
			rollbackCreds()
			return err
		}
		saved = res
		return nil
	})
	return saved, err
}

func (c *Catalog) AbsCAPath(srv *ServerSpec) (string, error) {
	if srv == nil || strings.TrimSpace(srv.TLSCaFile) == "" {
		return "", nil
	}
	rel := filepath.Clean(filepath.FromSlash(strings.TrimSpace(srv.TLSCaFile)))
	if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", apperr.New(apperr.CodeInvalidArgument, "CA 证书路径非法: 禁止绝对路径或父目录逃逸", 3)
	}
	abs := filepath.Join(c.homeDir, rel)
	if relCheck, err := filepath.Rel(c.homeDir, abs); err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", apperr.New(apperr.CodeInvalidArgument, "CA 证书路径逃逸", 3)
	}
	if err := paths.RejectSymlinks(abs); err != nil {
		return "", err
	}
	return abs, nil
}

func (c *Catalog) ReadCAPEM(srv *ServerSpec) (string, error) {
	abs, err := c.AbsCAPath(srv)
	if err != nil || abs == "" {
		return "", err
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		return "", apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("读取实例 CA 证书失败: %v", err), 3)
	}
	return string(b), nil
}

func ValidateCAPEM(caPEM string) error {
	if len(caPEM) > 256*1024 {
		return apperr.New(apperr.CodeInvalidArgument, "CA 证书不是有效的 PEM 格式或超过 256 KiB", 2)
	}
	block, _ := pem.Decode([]byte(caPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return apperr.New(apperr.CodeInvalidArgument, "CA 证书不是有效的 PEM 格式或超过 256 KiB", 2)
	}
	return nil
}

func writeAtomicFile(_, pattern, dst string, data []byte) error {
	return paths.WriteAtomicFile(dst, pattern, data, 0o600, apperr.CodeInternalError)
}

func (c *Catalog) writeCAPEMLocked(serverID, caPEM string) (string, error) {
	if err := ValidateCAPEM(caPEM); err != nil {
		return "", err
	}
	certsDir := filepath.Join(c.homeDir, "certs")
	if err := paths.RejectSymlinks(certsDir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		return "", apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	fileName := serverID + "-ca.pem"
	dst := filepath.Join(certsDir, fileName)
	if err := writeAtomicFile(certsDir, "."+serverID+"-ca.*.tmp", dst, []byte(caPEM)); err != nil {
		return "", err
	}
	return "certs/" + fileName, nil
}

func (c *Catalog) readFileLocked(useCache bool) (*catalogFile, error) {
	path := c.FilePath()
	info, statErr := os.Lstat(path)
	if statErr == nil && paths.IsSymlinkOrJunction(path, info) {
		return nil, apperr.New(apperr.CodePrivateRootInvalid, "数据路径禁止包含符号链接: "+path, 3)
	}
	if useCache && statErr == nil && c.cacheValid && c.cachedFile != nil && info.ModTime().Equal(c.cachedModTime) && info.Size() == c.cachedSize {
		return cloneCatalogFile(c.cachedFile), nil
	}
	if err := paths.RejectSymlinks(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		c.cacheValid = false
		c.cachedFile = nil
		return &catalogFile{SchemaVersion: SchemaVersion}, nil
	}
	if err != nil {
		return nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("读取 servers.json 失败: %v", err), 4)
	}
	defer f.Close()
	fInfo, fStatErr := f.Stat()
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("读取 servers.json 失败: %v", err), 4)
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		c.cacheValid = false
		c.cachedFile = nil
		return &catalogFile{SchemaVersion: SchemaVersion}, nil
	}
	var cf catalogFile
	if err := json.Unmarshal(b, &cf); err != nil {
		return nil, apperr.New(apperr.CodeInternalError, fmt.Sprintf("servers.json 格式损坏: %v", err), 4)
	}
	if cf.SchemaVersion == 0 {
		cf.SchemaVersion = SchemaVersion
	}
	if fStatErr == nil && fInfo != nil {
		c.cachedFile = cloneCatalogFile(&cf)
		c.cachedModTime = fInfo.ModTime()
		c.cachedSize = fInfo.Size()
		c.cacheValid = true
	}
	return &cf, nil
}

func (c *Catalog) writeFileLocked(cf *catalogFile) error {
	if err := os.MkdirAll(c.homeDir, 0o700); err != nil {
		return apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	dedup := make(map[string]ServerSpec, len(cf.Servers))
	for _, s := range cf.Servers {
		dedup[s.ID] = s
	}
	list := make([]ServerSpec, 0, len(dedup))
	for _, s := range dedup {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		ki, kj := list[i].Alias, list[j].Alias
		if ki == "" {
			ki = list[i].ID
		}
		if kj == "" {
			kj = list[j].ID
		}
		if ki != kj {
			return ki < kj
		}
		return list[i].ID < list[j].ID
	})
	b, err := json.MarshalIndent(catalogFile{SchemaVersion: SchemaVersion, Servers: list}, "", "  ")
	if err != nil {
		return apperr.New(apperr.CodeInternalError, err.Error(), 4)
	}
	path := c.FilePath()
	if err := writeAtomicFile(c.homeDir, ".servers.json.*.tmp", path, append(b, '\n')); err != nil {
		return apperr.New(apperr.CodeInternalError, fmt.Sprintf("写入 servers.json 失败: %v", err), 4)
	}
	c.cacheValid = false
	c.cachedFile = nil
	if info, sErr := os.Lstat(path); sErr == nil {
		c.cachedFile = cloneCatalogFile(&catalogFile{SchemaVersion: SchemaVersion, Servers: list})
		c.cachedModTime = info.ModTime()
		c.cachedSize = info.Size()
		c.cacheValid = true
	}
	return nil
}

func (c *Catalog) withFileLock(fn func() error) error {
	return paths.WithFileLock(filepath.Join(c.homeDir, "servers.lock"), 5*time.Second, fn)
}
