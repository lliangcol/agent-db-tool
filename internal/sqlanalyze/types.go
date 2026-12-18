package sqlanalyze

import "fmt"

const (
	ModeOnline     = "online"
	ModeStaticOnly = "static_only"

	ConfidenceVerified   = "verified"
	ConfidencePartial    = "partial"
	ConfidenceStaticOnly = "static_only"

	RiskNone    = "none"
	RiskLow     = "low"
	RiskUnknown = "unknown"
	RiskMedium  = "medium"
	RiskHigh    = "high"

	CategoryPerformance = "performance"
	CategoryCompliance  = "compliance"
	CategoryCorrectness = "correctness"

	RuleNoSelectStar             = "NO_SELECT_STAR"
	RuleLeadingWildcardLike      = "LEADING_WILDCARD_LIKE"
	RuleFuncOnFilterCol          = "FUNC_ON_FILTER_COL"
	RuleOrAcrossColumns          = "OR_ACROSS_COLUMNS"
	RuleUnboundedOrderBy         = "UNBOUNDED_ORDER_BY"
	RuleDeepOffsetPagination     = "DEEP_OFFSET_PAGINATION"
	RuleImplicitTypeCastSuspect  = "IMPLICIT_TYPE_CAST_SUSPECT"
	RuleOrderByRand              = "ORDER_BY_RAND"
	RuleCartesianJoinSuspect     = "CARTESIAN_JOIN_SUSPECT"
	RuleNotInSubquery            = "NOT_IN_SUBQUERY"
	RuleUpdateDeleteWithoutWhere = "UPDATE_DELETE_WITHOUT_WHERE"
)

// SyntaxError represents a lexical or structural SQL syntax error detected by sqlanalyze.
type SyntaxError struct {
	Message string
}

func (e *SyntaxError) Error() string {
	return e.Message
}

type RuleErrorKind string

const (
	RuleErrInvalid        RuleErrorKind = "invalid"
	RuleErrUnknownProfile RuleErrorKind = "unknown_profile"
	RuleErrBudget         RuleErrorKind = "budget"
)

// RuleError represents a rule configuration validation or decoding failure.
type RuleError struct {
	Kind    RuleErrorKind
	Message string
}

func (e *RuleError) Error() string {
	return fmt.Sprintf("%s: %s", e.Kind, e.Message)
}

type Thresholds struct {
	SmallTableRows          int64   `json:"smallTableRows"`
	SmallTableMaxDataBytes  int64   `json:"smallTableMaxDataBytes"`
	HighScanRowsThreshold   int64   `json:"highScanRowsThreshold"`
	DeepOffsetThreshold     int64   `json:"deepOffsetThreshold"`
	LowSelectivityThreshold float64 `json:"lowSelectivityThreshold"`
}

type RuleConfig struct {
	Enabled  bool   `json:"enabled"`
	Severity string `json:"severity"`
}

type RuleSet struct {
	Profile    string                `json:"profile"`
	Rules      map[string]RuleConfig `json:"rules"`
	Thresholds Thresholds            `json:"thresholds"`
}

type TokenKind int

const (
	TokWord TokenKind = iota
	TokQuotedIdent
	TokString
	TokNumber
	TokSymbol
)

type Token struct {
	Kind  TokenKind
	Raw   string
	Upper string
}

type LexOptions struct {
	NoBackslashEscapes bool
	AnsiQuotes         bool
}

type TableRef struct {
	Schema    string `json:"schema,omitempty"`
	Table     string `json:"table"`
	Alias     string `json:"alias,omitempty"`
	Ambiguous bool   `json:"ambiguous,omitempty"`
}

type ParsedSQL struct {
	StatementCount   int
	MainAction       string
	HasTopLevelLimit bool
	PlaceholderCount int
	CTENames         map[string]bool
	BaseTables       []TableRef
	AliasMap         map[string]TableRef
	AmbiguousAliases map[string]bool
	Tokens           []Token
}

type ColumnMeta struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	ColumnType string `json:"columnType,omitempty"`
	Nullable   string `json:"nullable,omitempty"`
	Key        string `json:"key,omitempty"`
}

type IndexMeta struct {
	Name                string   `json:"name"`
	Unique              bool     `json:"unique"`
	IndexType           string   `json:"type,omitempty"`
	Columns             []string `json:"columns"`
	ColumnCardinalities []*int64 `json:"columnCardinalities,omitempty"`
}

type TableMeta struct {
	Database      string       `json:"database"`
	Table         string       `json:"table"`
	TableType     string       `json:"tableType,omitempty"`
	EstimatedRows *int64       `json:"estimatedRows,omitempty"`
	DataBytes     *int64       `json:"dataBytes,omitempty"`
	IndexBytes    *int64       `json:"indexBytes,omitempty"`
	Columns       []ColumnMeta `json:"columns,omitempty"`
	Indexes       []IndexMeta  `json:"indexes,omitempty"`
}

type ExplainRow struct {
	ID           *int64   `json:"id"`
	SelectType   string   `json:"selectType"`
	Table        *string  `json:"table"`
	Partitions   *string  `json:"partitions,omitempty"`
	Type         *string  `json:"type"`
	PossibleKeys *string  `json:"possibleKeys"`
	Key          *string  `json:"key"`
	KeyLen       *string  `json:"keyLen"`
	Ref          *string  `json:"ref"`
	Rows         *int64   `json:"rows"`
	Filtered     *float64 `json:"filtered"`
	Extra        *string  `json:"extra"`
	IsDriven     bool     `json:"isDriven,omitempty"`
}

type ExplainSignals struct {
	HasDrivenTableFullScan       bool `json:"hasDrivenTableFullScan"`
	HasFullTableScan             bool `json:"hasFullTableScan"`
	HasFullIndexScanWithLookup   bool `json:"hasFullIndexScanWithLookup"`
	HasJoinBuffer                bool `json:"hasJoinBuffer"`
	HasRangeCheckedForEachRecord bool `json:"hasRangeCheckedForEachRecord"`
	HasDependentSubquery         bool `json:"hasDependentSubquery"`
	HasUsingFilesort             bool `json:"hasUsingFilesort"`
	HasUsingTemporary            bool `json:"hasUsingTemporary"`
	HasUnusedPossibleKeys        bool `json:"hasUnusedPossibleKeys"`
}

type ExplainPlan struct {
	Supported               bool           `json:"supported"`
	Reason                  string         `json:"reason,omitempty"`
	Rows                    []ExplainRow   `json:"rows,omitempty"`
	EstimatedScanRows       int64          `json:"estimatedScanRows"`
	EstimatedScanRowsCapped bool           `json:"estimatedScanRowsCapped,omitempty"`
	Signals                 ExplainSignals `json:"signals"`
}

type Finding struct {
	RuleID           string `json:"ruleId"`
	Category         string `json:"category"`
	Severity         string `json:"severity"`
	OriginalSeverity string `json:"originalSeverity,omitempty"`
	Message          string `json:"message"`
	Evidence         string `json:"evidence,omitempty"`
	Suggestion       string `json:"suggestion,omitempty"`
}

type Calibration struct {
	Type    string `json:"type"`
	RuleID  string `json:"ruleId,omitempty"`
	Message string `json:"message"`
}

type AnalyzeReport struct {
	OK                     bool          `json:"ok"`
	Mode                   string        `json:"mode"`
	Confidence             string        `json:"confidence"`
	ServerID               string        `json:"serverId,omitempty"`
	ServerEnv              string        `json:"serverEnv,omitempty"`
	Database               string        `json:"database,omitempty"`
	Engine                 string        `json:"engine,omitempty"`
	Version                string        `json:"version,omitempty"`
	RiskLevel              string        `json:"riskLevel"`
	PerformanceRisk        string        `json:"performanceRisk"`
	ExplainPerformanceRisk string        `json:"explainPerformanceRisk"`
	StaticPerformanceRisk  string        `json:"staticPerformanceRisk"`
	DowngradedFrom         string        `json:"downgradedFrom,omitempty"`
	ComplianceRisk         string        `json:"complianceRisk"`
	CorrectnessRisk        string        `json:"correctnessRisk"`
	RiskSummary            string        `json:"riskSummary"`
	ExceedsQueryBudget     bool          `json:"exceedsQueryBudget"`
	StaticFindings         []Finding     `json:"staticFindings"`
	Explain                ExplainPlan   `json:"explain"`
	Tables                 []TableMeta   `json:"tables"`
	Calibrations           []Calibration `json:"calibrations"`
	Limitations            []string      `json:"limitations"`
	RulesProfile           string        `json:"rulesProfile,omitempty"`
}
