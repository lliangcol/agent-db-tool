package apperr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
)

const (
	CodeInvalidArgument         = "INVALID_ARGUMENT"
	CodePolicyRejected          = "POLICY_REJECTED"
	CodeSQLSyntaxInvalid        = "SQL_SYNTAX_INVALID"
	CodeInputBudget             = "INPUT_BUDGET"
	CodeProductionReadOnly      = "PRODUCTION_READ_ONLY"
	CodeSystemDatabaseDenied    = "SYSTEM_DATABASE_DENIED"
	CodeCrossDatabaseDenied     = "CROSS_DATABASE_DENIED"
	CodeDangerousFunctionDenied = "DANGEROUS_FUNCTION_DENIED"
	CodeUnsafeWriteDenied       = "UNSAFE_WRITE_DENIED"
	CodeExplainBudgetExceeded   = "EXPLAIN_BUDGET_EXCEEDED"
	CodeDDLNotEnabled           = "DDL_NOT_ENABLED"
	CodeHumanApprovalRequired   = "HUMAN_APPROVAL_REQUIRED"
	CodeStatelessWriteBlocked   = "STATELESS_WRITE_BLOCKED"
	CodeWriteTargetPending      = "WRITE_TARGET_PENDING"
	CodeAccountPrivilegesDenied = "ACCOUNT_PRIVILEGES_DENIED"
	CodeServerNotFound          = "SERVER_NOT_FOUND"
	CodeServerRetired           = "SERVER_RETIRED"
	CodeConnectionFailed        = "CONNECTION_FAILED"
	CodeEgressPathUnavailable   = "EGRESS_PATH_UNAVAILABLE"
	CodeEgressPathMismatch      = "EGRESS_PATH_MISMATCH"
	CodeQueryFailed             = "QUERY_FAILED"
	CodeQueryCancelled          = "QUERY_CANCELLED"
	CodeQueryPartial            = "QUERY_PARTIAL"
	CodeOutcomeUnknown          = "OUTCOME_UNKNOWN"
	CodeAuditChainBroken        = "AUDIT_CHAIN_BROKEN"
	CodeOperationNotFound       = "OPERATION_NOT_FOUND"
	CodePagesExpired            = "PAGES_EXPIRED"
	CodePlanStale               = "PLAN_STALE"
	CodeReplicaLagExceeded      = "REPLICA_LAG_EXCEEDED"
	CodeCausalWaitTimeout       = "REPLICA_CAUSAL_WAIT_TIMEOUT"
	CodePrivateRootInvalid      = "PRIVATE_ROOT_INVALID"
	CodeCredentialUnavailable   = "CREDENTIAL_UNAVAILABLE"
	CodeInternalError           = "INTERNAL_ERROR"
)

const (
	StateValidated      = "VALIDATED"
	StatePlanned        = "PLANNED"
	StateInFlight       = "IN_FLIGHT"
	StateQuerySucceeded = "QUERY_SUCCEEDED"
	StateQueryPartial   = "QUERY_PARTIAL"
	StateQueryFailed    = "QUERY_FAILED"
	StateQueryCancelled = "QUERY_CANCELLED"
	StateCommitted      = "COMMITTED"
	StateRolledBack     = "ROLLED_BACK"
	StateDDLApplied     = "DDL_APPLIED"
	StateBlocked        = "BLOCKED"
	StateOutcomeUnknown = "OUTCOME_UNKNOWN"
)

type AppError struct {
	Code, Message, NextAction string
	ExitCode                  int
	Details                   map[string]any
}

func (e *AppError) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// TSFormat is the fixed-width UTC timestamp layout used for lexicographic SQLite ordering.
const TSFormat = "2006-01-02T15:04:05.000000000Z"

func New(code, message string, exitCode int) *AppError {
	return &AppError{Code: code, Message: SanitizeMessage(message), NextAction: DefaultNextAction(code), ExitCode: exitCode}
}

func WithDetails(code, message string, exitCode int, details map[string]any) *AppError {
	e := New(code, message, exitCode)
	e.Details = details
	return e
}

func AsAppError(err error) *AppError {
	if err == nil {
		return nil
	}
	var ae *AppError
	if errors.As(err, &ae) {
		return ae
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return New(CodeQueryCancelled, SanitizeMessage(err.Error()), 5)
	}
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		code, exitCode := CodeQueryFailed, 4
		if me.Number == 1317 || me.Number == 3024 || me.Number == 1969 {
			code, exitCode = CodeQueryCancelled, 5
		}
		return &AppError{
			Code: code, ExitCode: exitCode, NextAction: DefaultNextAction(code),
			Message: fmt.Sprintf("MySQL error %d (%s): %s", me.Number, string(me.SQLState[:]), SanitizeMessage(me.Message)),
			Details: map[string]any{"mysqlErrno": me.Number, "sqlState": string(me.SQLState[:])},
		}
	}
	return &AppError{Code: CodeInternalError, Message: SanitizeMessage(err.Error()), NextAction: DefaultNextAction(CodeInternalError), ExitCode: 4}
}

var (
	reURLCred    = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+):([^\s/]+)@`)
	reMySQLNetAt = regexp.MustCompile(`@([a-zA-Z0-9_-]+)\(`)
	reKVSecret   = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token)\s*=\s*(?:'[^']*'|"[^"]*"|[^\s;&'"]+)`)
)

func isMySQLUserDelimiter(b byte) bool {
	switch b {
	case ' ', '\t', '\'', '"', '(', '=', ';', ',':
		return true
	default:
		return false
	}
}

func isValidMySQLUserChar(b byte) bool {
	switch b {
	case ':', ' ', '\t', '\r', '\n', ';', ',', '\'', '"', '=', '(', ')':
		return false
	default:
		return true
	}
}

func redactMySQLDSN(msg string) string {
	matches := reMySQLNetAt.FindAllStringIndex(msg, -1)
	if len(matches) == 0 {
		return msg
	}
	var b strings.Builder
	lastCopied := 0
	for _, m := range matches {
		atIdx, endIdx := m[0], m[1]
		if atIdx <= lastCopied {
			continue
		}
		lineStart := lastCopied
		for i := atIdx - 1; i >= lastCopied; i-- {
			if msg[i] == '\n' || msg[i] == '\r' {
				lineStart = i + 1
				break
			}
		}
		bestColon := -1
		for pos := lineStart; pos < atIdx; pos++ {
			if pos > lineStart && !isMySQLUserDelimiter(msg[pos-1]) {
				continue
			}
			colonIdx := -1
			validUser := true
			for k := pos; k < atIdx; k++ {
				if msg[k] == ':' {
					if k == pos {
						validUser = false
					} else {
						colonIdx = k
					}
					break
				}
				if !isValidMySQLUserChar(msg[k]) {
					validUser = false
					break
				}
			}
			if !validUser || colonIdx < 0 || colonIdx+1 >= atIdx {
				continue
			}
			// Reject ": " error-prefix separator (e.g., "connect failed: ")
			if msg[colonIdx+1] == ' ' {
				continue
			}
			bestColon = colonIdx
			break
		}
		if bestColon < 0 {
			continue
		}
		b.WriteString(msg[lastCopied : bestColon+1])
		b.WriteString("***")
		b.WriteString(msg[atIdx:endIdx])
		lastCopied = endIdx
	}
	if lastCopied == 0 {
		return msg
	}
	b.WriteString(msg[lastCopied:])
	return b.String()
}

func SanitizeMessage(msg string) string {
	msg = strings.ReplaceAll(msg, "\x00", "")
	msg = reURLCred.ReplaceAllString(msg, "${1}:***@")
	msg = redactMySQLDSN(msg)
	msg = reKVSecret.ReplaceAllString(msg, "${1}=***")
	if len(msg) > 1024 {
		cut := 1024
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut] + "..."
	}
	return msg
}

var nextActions = map[string]string{
	CodeOutcomeUnknown:          "保留原 operationId，先调用 status 查询权威状态；写入结果未明时严禁更换 operationId 重放，核实后再执行 resolve --accept-unknown。",
	CodeWriteTargetPending:      "同一目标库存在未决写入（IN_FLIGHT 或 OUTCOME_UNKNOWN）；先用 status 检查原操作，确认后再执行 resolve --accept-unknown。",
	CodeAuditChainBroken:        "审计日志防篡改链校验失败；请立即运行 audit verify 定位受损序号，修复前禁止执行写入。",
	CodeProductionReadOnly:      "生产/预生产环境始终只读，已阻断写入。",
	CodeSystemDatabaseDenied:    "禁止访问系统库（information_schema/mysql/performance_schema/sys）。",
	CodeDangerousFunctionDenied: "SQL 包含被禁用的危险或阻塞函数（如 SLEEP/BENCHMARK/GET_LOCK/LOAD_FILE）。",
	CodeUnsafeWriteDenied:       "UPDATE/DELETE 语句必须包含明确的 WHERE 或 LIMIT 条件，禁止无条件全表变更。",
	CodeExplainBudgetExceeded:   "EXPLAIN 预估扫描行数超出安全预算，请补充索引条件或缩小查询范围。",
	CodeDDLNotEnabled:           "该实例未开启 DDL 写入授权（allow_write_ddl=false）；如需变更表结构请先由管理员显式开启。",
	CodeHumanApprovalRequired:   "该实例要求人工签批写入；请保留原 operationId，由工程师在本地管理台（agent-db ui）或终端执行 exec --operation-id <id> --commit 批准提交，或执行 reject --operation-id <id> 驳回。",
	CodeEgressPathUnavailable:   "绑定的出口网卡不可用或源 IP 与预期不一致；运行 interfaces 检查网卡状态后调整绑定。",
	CodeEgressPathMismatch:      "绑定的出口网卡不可用或源 IP 与预期不一致；运行 interfaces 检查网卡状态后调整绑定。",
	CodeAccountPrivilegesDenied: "数据库账号包含禁止的高危权限（如 FILE/SUPER/WITH GRANT OPTION）；请收紧数据库账号权限。",
	CodeServerNotFound:          "未找到该服务器 ID 或别名；请先运行 servers 查看已配置实例，或通过 server add 导入。",
	CodePagesExpired:            "该操作的历史结果分页已过期（可能已被 compact 清理）；请重新执行只读查询后生成报告。",
}

func DefaultNextAction(code string) string { return nextActions[code] }

type Receipt struct {
	SchemaVersion      int            `json:"schemaVersion"`
	OperationID        string         `json:"operationId,omitempty"`
	ServerID           string         `json:"serverId,omitempty"`
	ServerAlias        string         `json:"serverAlias,omitempty"`
	Database           string         `json:"database,omitempty"`
	State              string         `json:"state"`
	ExecutionOutcome   string         `json:"executionOutcome"`
	TransactionOutcome string         `json:"transactionOutcome"`
	ErrorCode          string         `json:"errorCode,omitempty"`
	Message            string         `json:"message,omitempty"`
	NextAction         string         `json:"nextAction,omitempty"`
	StateAsOf          string         `json:"stateAsOf"`
	DurationMs         int64          `json:"durationMs"`
	RowCount           string         `json:"rowCount,omitempty"`
	RowCountNumber     *int64         `json:"rowCountNumber,omitempty"`
	Truncated          bool           `json:"truncated"`
	Data               any            `json:"data,omitempty"`
	Verification       map[string]any `json:"verification,omitempty"`
}

func NewReceipt(state string) Receipt {
	return Receipt{
		SchemaVersion: 1, State: state, ExecutionOutcome: "not_started",
		TransactionOutcome: "not_started", StateAsOf: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func ReceiptFromError(err error, opID, serverID, dbName string, durationMs int64) Receipt {
	ae := AsAppError(err)
	r := NewReceipt(StateBlocked)
	r.OperationID, r.ServerID, r.Database = opID, serverID, dbName
	r.ErrorCode, r.Message, r.NextAction, r.DurationMs = ae.Code, ae.Message, ae.NextAction, durationMs
	if len(ae.Details) > 0 {
		r.Verification = map[string]any{"diagnostic": ae.Details}
	}
	return r
}

func ExitCodeForReceipt(action string, r Receipt) int {
	if r.ErrorCode == CodeAuditChainBroken {
		return 7
	}
	if r.State == StateOutcomeUnknown || r.State == StateInFlight || r.ErrorCode == CodeOutcomeUnknown {
		return 6
	}
	if (action == "status" || action == "cancel") && (r.ErrorCode == "" || r.State != StateBlocked) {
		return 0
	}
	switch r.State {
	case StateValidated, StatePlanned, StateQuerySucceeded, StateCommitted, StateDDLApplied:
		return 0
	case StateRolledBack, StateQueryCancelled, StateQueryPartial:
		return 5
	case StateBlocked:
		switch r.ErrorCode {
		case CodeInvalidArgument, CodeSQLSyntaxInvalid, CodeInputBudget:
			return 2
		case CodeQueryCancelled:
			return 5
		case CodeConnectionFailed, CodeEgressPathUnavailable, CodeEgressPathMismatch, CodeCredentialUnavailable, CodeInternalError, CodeQueryFailed, CodeReplicaLagExceeded, CodeCausalWaitTimeout:
			return 4
		default:
			return 3
		}
	default:
		return 4
	}
}

func MarshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"schemaVersion":1,"state":"BLOCKED","errorCode":"INTERNAL_ERROR"}`
	}
	return string(b)
}

// NormalizeJSONNumbers converts json.Number values into exact int64/uint64/string (or float64 only for decimals/exponents when allowFloat is true).
func NormalizeJSONNumbers(v any, allowFloat bool) any {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if i64, err := x.Int64(); err == nil {
				return i64
			}
			if u64, err := strconv.ParseUint(s, 10, 64); err == nil {
				return u64
			}
			return s
		}
		if allowFloat {
			if f64, err := x.Float64(); err == nil {
				return f64
			}
		}
		return s
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = NormalizeJSONNumbers(item, allowFloat)
		}
		return out
	case [][]any:
		out := make([][]any, len(x))
		for i, row := range x {
			out[i], _ = NormalizeJSONNumbers(row, allowFloat).([]any)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = NormalizeJSONNumbers(item, allowFloat)
		}
		return out
	default:
		return v
	}
}

// SanitizeFormulaCell neutralizes CSV/TSV formula-injection prefixes while preserving internal whitespace.
func SanitizeFormulaCell(text string) string {
	if text == "" {
		return ""
	}
	needsBuilder := false
	for i := 0; i < len(text); i++ {
		if text[i] == '\r' || text[i] == '\n' {
			needsBuilder = true
			break
		}
	}
	if !needsBuilder {
		if text[0] == '\t' {
			return "'" + text
		}
		trimmed := strings.TrimLeft(text, " \t")
		if trimmed != "" && (trimmed[0] == '=' || trimmed[0] == '+' || trimmed[0] == '-' || trimmed[0] == '@') {
			return "'" + text
		}
		return text
	}
	var b strings.Builder
	b.Grow(len(text) + 4)
	for i := 0; i < len(text); i++ {
		c := text[i]
		b.WriteByte(c)
		if c == '\r' || c == '\n' {
			if c == '\r' && i+1 < len(text) && text[i+1] == '\n' {
				i++
				b.WriteByte('\n')
			}
			j := i + 1
			for j < len(text) && (text[j] == ' ' || text[j] == '\t') {
				j++
			}
			if j < len(text) && strings.ContainsRune("=+-@", rune(text[j])) {
				b.WriteByte('\'')
			}
		}
	}
	escaped := b.String()
	trimmed := strings.TrimLeft(escaped, " \t\r\n")
	if strings.HasPrefix(escaped, "\t") || strings.HasPrefix(escaped, "\r") || strings.HasPrefix(escaped, "\n") ||
		(trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0]))) {
		return "'" + escaped
	}
	return escaped
}
