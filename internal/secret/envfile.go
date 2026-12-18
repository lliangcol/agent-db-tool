package secret

import (
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/paths"
)

var (
	aliasPattern    = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9_-]{1,47})$`)
	credRefPattern  = regexp.MustCompile(`^server_cred_[a-f0-9]{24}$`)
	identPattern    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)
	endpointPattern = regexp.MustCompile(`^(\[[0-9a-fA-F:]+\]|[^:\s]+):(\d{1,5})$`)
)

func ValidateAlias(alias string) error {
	if strings.HasPrefix(alias, "server_") || !aliasPattern.MatchString(alias) {
		return apperr.New(apperr.CodeInvalidArgument, "实例别名格式非法（仅允许 2..48 位小写字母、数字、下划线或连字符，且不能以 server_ 开头）", 2)
	}
	return nil
}

func ValidateIdent(name string) error {
	if !identPattern.MatchString(name) {
		return apperr.New(apperr.CodeInvalidArgument, "数据库名称格式非法", 2)
	}
	return nil
}

type Endpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type ParsedEnv struct {
	Env, Alias, Host, User, Password, PasswordRef, DefaultDB string
	Port                                                     int
	HasPassword                                              bool
	ReadEndpoints                                            []Endpoint
	ReadUser, ReadPassword, ReadPasswordRef, ReadTLSServer   string
	HasReadPassword                                          bool
	TLSMode, TLSServerName, TLSCAPEM                         string
	AllowProdNonSSL                                          bool
}

var allowedEnvKeys = map[string]bool{
	"AGENT_DB_ENV": true, "AGENT_DB_PRODUCTION_READONLY": true, "AGENT_DB_TARGET_ROLE": true,
	"AGENT_DB_ALIAS": true, "AGENT_DB_ALLOWED_ENVIRONMENTS": true, "AGENT_DB_ALLOWED_HOSTS": true,
	"AGENT_DB_ALLOWED_USERS": true, "AGENT_DB_PROD_READONLY_ALLOW_NON_SSL": true,
	"DB_HOST": true, "DB_PORT": true, "DB_NAME": true, "DB_USER": true, "DB_PASSWORD": true,
	"DB_PASSWORD_REF": true, "DB_SSL": true, "DB_SSL_CA": true, "DB_SSL_SERVER_NAME": true,
	"DB_CHARSET": true, "DB_READ_HOST": true, "DB_READ_PORT": true, "DB_READ_ENDPOINTS": true,
	"DB_READ_USER": true, "DB_READ_PASSWORD": true, "DB_READ_PASSWORD_REF": true, "DB_READ_SSL_SERVER_NAME": true,
}

func ParseEnvBytes(raw []byte, baseDir string) (*ParsedEnv, error) {
	if len(raw) > 64*1024 {
		return nil, apperr.New(apperr.CodeInputBudget, ".env 文件超过 64 KiB 限制", 2)
	}
	text := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
	if strings.ContainsRune(text, '\x00') {
		return nil, apperr.New(apperr.CodeInvalidArgument, ".env 包含非法 NUL 字节", 2)
	}
	kv, err := parseKeyValues(text)
	if err != nil {
		return nil, err
	}
	out := &ParsedEnv{}

	rawEnv := strings.TrimSpace(kv["AGENT_DB_ENV"])
	switch rawEnv {
	case "dev", "development":
		out.Env = "development"
	case "test":
		out.Env = "test"
	case "preprod", "preproduction":
		out.Env = "preproduction"
	case "prod", "production":
		out.Env = "production"
	default:
		return nil, apperr.New(apperr.CodeInvalidArgument, "AGENT_DB_ENV 必须为 dev/test/preprod/prod", 2)
	}

	if out.Env == "production" || out.Env == "preproduction" {
		if kv["AGENT_DB_PRODUCTION_READONLY"] != "true" {
			return nil, apperr.New(apperr.CodeInvalidArgument, "生产环境必须显式设置 AGENT_DB_PRODUCTION_READONLY=true", 2)
		}
		if role := kv["AGENT_DB_TARGET_ROLE"]; role != "" && !strings.HasPrefix(role, "readonly-") {
			return nil, apperr.New(apperr.CodeInvalidArgument, "生产环境 AGENT_DB_TARGET_ROLE 必须为只读角色", 2)
		}
	}

	out.Host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(kv["DB_HOST"]), "["), "]")
	out.User = strings.TrimSpace(kv["DB_USER"])
	port, err := strconv.Atoi(strings.TrimSpace(kv["DB_PORT"]))
	if out.Host == "" || out.User == "" || hasASCIIControlChar(kv["DB_HOST"]) || hasASCIIControlChar(kv["DB_USER"]) || err != nil || port < 1 || port > 65535 {
		return nil, apperr.New(apperr.CodeInvalidArgument, "DB_HOST、DB_PORT (1..65535)、DB_USER 均为合法必填项", 2)
	}
	out.Port = port

	if err := checkAllowListEnv(kv["AGENT_DB_ALLOWED_ENVIRONMENTS"], rawEnv, out.Env); err != nil {
		return nil, err
	}
	for _, chk := range [][2]string{{kv["AGENT_DB_ALLOWED_HOSTS"], out.Host}, {kv["AGENT_DB_ALLOWED_USERS"], out.User}} {
		if err := checkAllowList(chk[0], chk[1]); err != nil {
			return nil, err
		}
	}
	if alias := strings.TrimSpace(kv["AGENT_DB_ALIAS"]); alias != "" {
		if err := ValidateAlias(alias); err != nil {
			return nil, apperr.New(apperr.CodeInvalidArgument, "AGENT_DB_ALIAS 格式非法", 2)
		}
		out.Alias = alias
	}
	if dbName := strings.TrimSpace(kv["DB_NAME"]); dbName != "" {
		if err := ValidateIdent(dbName); err != nil {
			return nil, apperr.New(apperr.CodeInvalidArgument, "DB_NAME 格式非法", 2)
		}
		out.DefaultDB = dbName
	}

	pwd, hasPwd := kv["DB_PASSWORD"]
	pwdRef, hasRef := kv["DB_PASSWORD_REF"]
	if hasPwd == hasRef {
		return nil, apperr.New(apperr.CodeInvalidArgument, "必须提供 DB_PASSWORD 或 DB_PASSWORD_REF 其一且不可同时存在", 2)
	}
	if hasRef {
		if !credRefPattern.MatchString(pwdRef) {
			return nil, apperr.New(apperr.CodeInvalidArgument, "DB_PASSWORD_REF 格式须为 server_cred_<24位十六进制>", 2)
		}
		out.PasswordRef = pwdRef
	} else {
		out.Password, out.HasPassword = pwd, true
	}

	if err := parseReadPool(kv, port, out); err != nil {
		return nil, err
	}
	if len(out.ReadEndpoints) > 0 {
		for _, ep := range out.ReadEndpoints {
			if err := checkAllowList(kv["AGENT_DB_ALLOWED_HOSTS"], ep.Host); err != nil {
				return nil, err
			}
		}
		if err := checkAllowList(kv["AGENT_DB_ALLOWED_USERS"], out.ReadUser); err != nil {
			return nil, err
		}
	}
	if err := parseTLS(kv, baseDir, out); err != nil {
		return nil, err
	}
	return out, nil
}

func parseKeyValues(text string) (map[string]string, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	values := make(map[string]string)
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("第 %d 行语法错误", i+1), 2)
		}
		key := strings.TrimSpace(line[:eq])
		if !allowedEnvKeys[key] {
			return nil, apperr.New(apperr.CodeInvalidArgument, "不支持的配置字段: "+key, 2)
		}
		if _, dup := values[key]; dup {
			return nil, apperr.New(apperr.CodeInvalidArgument, "存在重复配置字段: "+key, 2)
		}
		rest := strings.TrimLeft(line[eq+1:], " \t")
		if strings.HasPrefix(rest, `"`) || strings.HasPrefix(rest, `'`) {
			quote := rest[0]
			var b strings.Builder
			for pos, cur := 1, rest; ; {
				closed := false
				for ; pos < len(cur); pos++ {
					ch := cur[pos]
					if ch == quote {
						if tail := strings.TrimSpace(cur[pos+1:]); tail != "" && !strings.HasPrefix(tail, "#") {
							return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("第 %d 行引号后存在多余字符", i+1), 2)
						}
						closed = true
						break
					}
					if ch == '\\' && quote == '"' && pos+1 < len(cur) {
						pos++
						switch cur[pos] {
						case 'n':
							b.WriteByte('\n')
						case 'r':
							b.WriteByte('\r')
						case 't':
							b.WriteByte('\t')
						case '"', '\\':
							b.WriteByte(cur[pos])
						default:
							b.WriteByte('\\')
							b.WriteByte(cur[pos])
						}
					} else {
						b.WriteByte(ch)
					}
				}
				if closed {
					values[key] = b.String()
					break
				}
				i++
				if i >= len(lines) {
					return nil, apperr.New(apperr.CodeInvalidArgument, "存在未闭合的引号值: "+key, 2)
				}
				b.WriteByte('\n')
				cur, pos = lines[i], 0
			}
		} else {
			if strings.HasPrefix(rest, "#") {
				rest = ""
			} else {
				cut := -1
				for _, marker := range []string{" #", "\t#"} {
					if idx := strings.Index(rest, marker); idx >= 0 && (cut < 0 || idx < cut) {
						cut = idx
					}
				}
				if cut >= 0 {
					rest = rest[:cut]
				}
			}
			values[key] = strings.TrimSpace(rest)
		}
	}
	return values, nil
}

func hasASCIIControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func checkAllowListEnv(rawList, rawVal, normVal string) error {
	if rawList == "" {
		return nil
	}
	for _, item := range strings.Split(rawList, ",") {
		t := strings.TrimSpace(item)
		if t == rawVal || t == normVal {
			return nil
		}
	}
	return apperr.New(apperr.CodePolicyRejected, fmt.Sprintf("目标值 %q 不在环境/主机/用户白名单内", rawVal), 3)
}

func checkAllowList(rawList, val string) error {
	if rawList == "" {
		return nil
	}
	for _, item := range strings.Split(rawList, ",") {
		if strings.TrimSpace(item) == val {
			return nil
		}
	}
	return apperr.New(apperr.CodePolicyRejected, fmt.Sprintf("目标值 %q 不在环境/主机/用户白名单内", val), 3)
}

func parseReadPool(kv map[string]string, primaryPort int, out *ParsedEnv) error {
	readHost := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(kv["DB_READ_HOST"]), "["), "]")
	readPortRaw, readList := strings.TrimSpace(kv["DB_READ_PORT"]), strings.TrimSpace(kv["DB_READ_ENDPOINTS"])
	if strings.TrimSpace(kv["DB_READ_HOST"]) != "" && (readHost == "" || hasASCIIControlChar(readHost)) {
		return apperr.New(apperr.CodeInvalidArgument, "DB_READ_HOST 格式非法", 2)
	}
	if (readHost != "" || readPortRaw != "") && readList != "" {
		return apperr.New(apperr.CodeInvalidArgument, "DB_READ_HOST 与 DB_READ_ENDPOINTS 不能同时设置", 2)
	}
	if readPortRaw != "" && readHost == "" {
		return apperr.New(apperr.CodeInvalidArgument, "设置 DB_READ_PORT 时必须同时提供 DB_READ_HOST", 2)
	}
	if readHost != "" {
		rp := primaryPort
		if readPortRaw != "" {
			v, err := strconv.Atoi(readPortRaw)
			if err != nil || v < 1 || v > 65535 {
				return apperr.New(apperr.CodeInvalidArgument, "DB_READ_PORT 必须在 1..65535 之间", 2)
			}
			rp = v
		}
		out.ReadEndpoints = []Endpoint{{Host: readHost, Port: rp}}
	} else if readList != "" {
		seen := make(map[string]bool)
		parts := strings.Split(readList, ",")
		if len(parts) > 8 {
			return apperr.New(apperr.CodeInvalidArgument, "DB_READ_ENDPOINTS 最多支持 8 个节点", 2)
		}
		for _, p := range parts {
			m := endpointPattern.FindStringSubmatch(strings.TrimSpace(p))
			if m == nil {
				return apperr.New(apperr.CodeInvalidArgument, "DB_READ_ENDPOINTS 格式无效: "+p, 2)
			}
			h := strings.TrimSuffix(strings.TrimPrefix(m[1], "["), "]")
			if h == "" || hasASCIIControlChar(h) {
				return apperr.New(apperr.CodeInvalidArgument, "DB_READ_ENDPOINTS 主机格式非法: "+p, 2)
			}
			rp, err := strconv.Atoi(m[2])
			if err != nil || rp < 1 || rp > 65535 {
				return apperr.New(apperr.CodeInvalidArgument, "只读端口范围无效: "+p, 2)
			}
			key := strings.ToLower(h) + ":" + strconv.Itoa(rp)
			if seen[key] {
				return apperr.New(apperr.CodeInvalidArgument, "DB_READ_ENDPOINTS 包含重复节点: "+key, 2)
			}
			seen[key] = true
			out.ReadEndpoints = append(out.ReadEndpoints, Endpoint{Host: h, Port: rp})
		}
	}
	if len(out.ReadEndpoints) == 0 {
		if kv["DB_READ_USER"] != "" || kv["DB_READ_PASSWORD"] != "" || kv["DB_READ_PASSWORD_REF"] != "" || kv["DB_READ_SSL_SERVER_NAME"] != "" {
			return apperr.New(apperr.CodeInvalidArgument, "未配置只读节点时不能设置只读账号或 TLS 参数", 2)
		}
		return nil
	}
	if rawReadUser, hasReadUser := kv["DB_READ_USER"]; hasReadUser {
		trimmed := strings.TrimSpace(rawReadUser)
		if trimmed == "" || hasASCIIControlChar(trimmed) {
			return apperr.New(apperr.CodeInvalidArgument, "DB_READ_USER 格式非法", 2)
		}
		out.ReadUser = trimmed
	} else {
		out.ReadUser = out.User
	}
	rpwd, hasRPwd := kv["DB_READ_PASSWORD"]
	rref, hasRRef := kv["DB_READ_PASSWORD_REF"]
	if hasRPwd && hasRRef {
		return apperr.New(apperr.CodeInvalidArgument, "DB_READ_PASSWORD 与 DB_READ_PASSWORD_REF 不能同时存在", 2)
	}
	if hasRRef {
		if !credRefPattern.MatchString(rref) {
			return apperr.New(apperr.CodeInvalidArgument, "DB_READ_PASSWORD_REF 格式非法", 2)
		}
		out.ReadPasswordRef = rref
	} else if hasRPwd {
		out.ReadPassword, out.HasReadPassword = rpwd, true
	}
	out.ReadTLSServer = strings.TrimSpace(kv["DB_READ_SSL_SERVER_NAME"])
	return nil
}

func parseTLS(kv map[string]string, baseDir string, out *ParsedEnv) error {
	ssl := strings.TrimSpace(kv["DB_SSL"])
	if ssl != "" && ssl != "0" && ssl != "1" && ssl != "true" && ssl != "false" {
		return apperr.New(apperr.CodeInvalidArgument, "DB_SSL 仅支持 0/1/true/false", 2)
	}
	isProd := out.Env == "production" || out.Env == "preproduction"
	allowNonSSL := kv["AGENT_DB_PROD_READONLY_ALLOW_NON_SSL"] == "true"
	out.AllowProdNonSSL = allowNonSSL
	plaintext := ssl == "0" || ssl == "false" || (ssl == "" && (!isProd || allowNonSSL))
	if isProd && plaintext && !allowNonSSL {
		return apperr.New(apperr.CodeInvalidArgument, "生产环境必须启用 TLS verify-identity（DB_SSL=1 + CA + ServerName）或显式声明 AGENT_DB_PROD_READONLY_ALLOW_NON_SSL=true", 2)
	}
	if plaintext {
		out.TLSMode = "none"
		return nil
	}
	caPath, sni := strings.TrimSpace(kv["DB_SSL_CA"]), strings.TrimSpace(kv["DB_SSL_SERVER_NAME"])
	if caPath == "" || sni == "" {
		return apperr.New(apperr.CodeInvalidArgument, "启用 TLS 时必须提供 DB_SSL_CA 与 DB_SSL_SERVER_NAME", 2)
	}
	if !filepath.IsAbs(caPath) {
		caPath = filepath.Join(baseDir, caPath)
	}
	if err := paths.RejectSymlinks(caPath); err != nil {
		return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("CA 证书路径无效: %v", err), 2)
	}
	linfo, err := os.Lstat(caPath)
	if err != nil {
		return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("读取 CA 证书失败: %v", err), 2)
	}
	if !linfo.Mode().IsRegular() {
		return apperr.New(apperr.CodeInvalidArgument, "DB_SSL_CA 必须是普通文件", 2)
	}
	f, err := os.Open(caPath)
	if err != nil {
		return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("读取 CA 证书失败: %v", err), 2)
	}
	defer f.Close()
	if finfo, sErr := f.Stat(); sErr != nil || !finfo.Mode().IsRegular() {
		return apperr.New(apperr.CodeInvalidArgument, "DB_SSL_CA 必须是普通文件", 2)
	}
	caBytes, err := io.ReadAll(io.LimitReader(f, 256*1024+1))
	if err != nil {
		return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("读取 CA 证书失败: %v", err), 2)
	}
	block, _ := pem.Decode(caBytes)
	if len(caBytes) > 256*1024 || block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return apperr.New(apperr.CodeInvalidArgument, "CA 证书不是有效的 PEM 格式或超过 256 KiB", 2)
	}
	out.TLSMode, out.TLSServerName, out.TLSCAPEM = "verify-identity", sni, string(caBytes)
	return nil
}
