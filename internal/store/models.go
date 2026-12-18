package store

import (
	"strconv"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
	"github.com/lliangcol/agent-db-tool/internal/catalog"
)

type Server = catalog.ServerSpec

type ColumnMeta struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type Operation struct {
	OpID               string         `json:"operationId"`
	ServerID           string         `json:"serverId"`
	ServerAlias        string         `json:"serverAlias,omitempty"`
	Env                string         `json:"env"`
	DBName             string         `json:"database"`
	Action             string         `json:"action"` // query | exec
	SQLText            string         `json:"sqlText"`
	SQLSha256          string         `json:"sqlSha256"`
	Params             []any          `json:"params,omitempty"`
	State              string         `json:"state"`
	ExecutionOutcome   string         `json:"executionOutcome"`
	TransactionOutcome string         `json:"transactionOutcome"`
	ErrorCode          string         `json:"errorCode,omitempty"`
	Message            string         `json:"message,omitempty"`
	NextAction         string         `json:"nextAction,omitempty"`
	DurationMs         int64          `json:"durationMs,omitempty"`
	RowCount           int64          `json:"rowCount"`
	AffectedRows       int64          `json:"affectedRows"`
	Truncated          bool           `json:"truncated"`
	PagesExpired       bool           `json:"pagesExpired"`
	GTIDToken          string         `json:"gtidToken,omitempty"`
	Explains           any            `json:"explains,omitempty"`
	StmtColumns        [][]ColumnMeta `json:"stmtColumns,omitempty"`
	Verification       map[string]any `json:"verification,omitempty"`
	OwnerPID           int            `json:"ownerPid"`
	OwnerStartedAt     int64          `json:"ownerStartedAt,omitempty"`
	ConnID             int64          `json:"connId"`
	EndpointAddr       string         `json:"endpointAddr,omitempty"`
	StartedAt          string         `json:"startedAt"`
	UpdatedAt          string         `json:"updatedAt"`
}

// ToReceipt assembles an authoritative Receipt from flat Operation fields without embedding first-page rows.
func (op Operation) ToReceipt() apperr.Receipt {
	r := apperr.NewReceipt(op.State)
	r.OperationID = op.OpID
	r.ServerID = op.ServerID
	r.ServerAlias = op.ServerAlias
	r.Database = op.DBName
	if op.ExecutionOutcome != "" {
		r.ExecutionOutcome = op.ExecutionOutcome
	}
	if op.TransactionOutcome != "" {
		r.TransactionOutcome = op.TransactionOutcome
	}
	r.ErrorCode = op.ErrorCode
	r.Message = op.Message
	r.NextAction = op.NextAction
	if r.NextAction == "" && op.ErrorCode != "" {
		r.NextAction = apperr.DefaultNextAction(op.ErrorCode)
	}
	if op.UpdatedAt != "" {
		r.StateAsOf = op.UpdatedAt
	}
	r.DurationMs = op.DurationMs
	r.Truncated = op.Truncated
	if len(op.Verification) > 0 {
		r.Verification = op.Verification
	}
	if (op.Action == "query" || op.Action == "export") && (op.RowCount > 0 || op.State == apperr.StateQuerySucceeded || op.State == apperr.StateQueryPartial) {
		rc := op.RowCount
		r.RowCount = strconv.FormatInt(rc, 10)
		r.RowCountNumber = &rc
	}
	return r
}

type ResultPage struct {
	OpID      string `json:"operationId"`
	StmtIndex int    `json:"statementIndex"`
	PageIndex int    `json:"pageIndex"`
	RowsJSON  string `json:"rowsJson"`
	CreatedAt string `json:"createdAt"`
}

type AuditEntry struct {
	Seq        int64  `json:"seq"`
	EventID    string `json:"eventId"`
	ObservedAt string `json:"observedAt"`
	Action     string `json:"action"`
	OpID       string `json:"operationId,omitempty"`
	ServerID   string `json:"serverId,omitempty"`
	DBName     string `json:"database,omitempty"`
	State      string `json:"state"`
	ErrorCode  string `json:"errorCode,omitempty"`
	SQLSha256  string `json:"sqlSha256,omitempty"`
	PrevMAC    string `json:"prevMac"`
	EntryMAC   string `json:"entryMac"`
	DetailJSON string `json:"detailJson,omitempty"`
}

type AuditVerifyResult struct {
	Valid       bool   `json:"valid"`
	ChainLength int64  `json:"chainLength"`
	HeadSeq     int64  `json:"headSeq"`
	HeadMAC     string `json:"headMac,omitempty"`
	BrokenAtSeq int64  `json:"brokenAtSeq,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Incremental bool   `json:"incremental,omitempty"`
}
