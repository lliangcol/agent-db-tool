package viz

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

const (
	SchemaVersion      = "1.0"
	DefaultMaxRows     = 500
	HardMaxRows        = 2000
	MaxTitleRunes      = 256
	MaxSummaryBytes    = 4 * 1024
	MaxDictsBytes      = 256 * 1024
	MaxWarningBytes    = 512
	MaxTotalWarnBytes  = 64 * 1024
	MaxReportJSONBytes = 8 * 1024 * 1024
	MaxExactIndexKeys  = 10000
	MaxSafeJSInt       = int64(9007199254740991)
	MaxCellBytes       = 4 * 1024
	MaxCellRunes       = 1024
	MaxDimBuckets      = 50
)

type ColumnMeta struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	DisplayName string `json:"displayName,omitempty"`
}

func (c *ColumnMeta) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty column metadata")
	}
	if trimmed[0] == '"' {
		var name string
		if err := json.Unmarshal(trimmed, &name); err != nil {
			return err
		}
		c.Name = name
		c.Type = "VARCHAR"
		return nil
	}
	type alias struct {
		Name        string `json:"name"`
		Type        string `json:"type"`
		DisplayName string `json:"displayName,omitempty"`
	}
	var a alias
	if err := json.Unmarshal(trimmed, &a); err != nil {
		return err
	}
	c.Name, c.Type, c.DisplayName = a.Name, a.Type, a.DisplayName
	if strings.TrimSpace(c.Type) == "" {
		c.Type = "VARCHAR"
	}
	return nil
}

type DatasetSource struct {
	Alias          string       `json:"alias,omitempty"`
	Table          string       `json:"table,omitempty"`
	OperationID    string       `json:"operationId,omitempty"`
	StatementIndex int          `json:"statementIndex,omitempty"`
	TimeCol        string       `json:"timeCol,omitempty"`
	PK             string       `json:"pk,omitempty"`
	Columns        []ColumnMeta `json:"columns,omitempty"`
	Rows           [][]any      `json:"rows,omitempty"`
}

func (d *DatasetSource) UnmarshalJSON(data []byte) error {
	type rawAlias struct {
		Alias          string       `json:"alias,omitempty"`
		Table          string       `json:"table,omitempty"`
		OperationID    string       `json:"operationId,omitempty"`
		StatementIndex int          `json:"statementIndex,omitempty"`
		TimeCol        string       `json:"timeCol,omitempty"`
		PK             string       `json:"pk,omitempty"`
		Columns        []ColumnMeta `json:"columns,omitempty"`
		Rows           [][]any      `json:"rows,omitempty"`
	}
	var a rawAlias
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&a); err != nil {
		return err
	}
	d.Alias = a.Alias
	d.Table = a.Table
	d.OperationID = a.OperationID
	d.StatementIndex = a.StatementIndex
	d.TimeCol = a.TimeCol
	d.PK = a.PK
	d.Columns = a.Columns
	if a.Rows != nil {
		norm, _ := apperr.NormalizeJSONNumbers(a.Rows, false).([][]any)
		d.Rows = norm
	}
	return nil
}

type LinkSpec struct {
	From        string   `json:"from"`
	FromCol     string   `json:"fromCol,omitempty"`
	FromCols    []string `json:"fromCols,omitempty"`
	To          string   `json:"to"`
	ToCol       string   `json:"toCol,omitempty"`
	ToCols      []string `json:"toCols,omitempty"`
	Cardinality string   `json:"cardinality,omitempty"`
	FlagMissing bool     `json:"flagMissing,omitempty"`
}

type AnomalyRule struct {
	Dataset  string `json:"dataset"`
	Col      string `json:"col"`
	Op       string `json:"op"`
	Values   []any  `json:"values,omitempty"`
	Severity string `json:"severity,omitempty"`
	Label    string `json:"label,omitempty"`
}

func (r *AnomalyRule) UnmarshalJSON(data []byte) error {
	type rawAlias struct {
		Dataset  string `json:"dataset"`
		Col      string `json:"col"`
		Op       string `json:"op"`
		Values   []any  `json:"values,omitempty"`
		Severity string `json:"severity,omitempty"`
		Label    string `json:"label,omitempty"`
	}
	var a rawAlias
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&a); err != nil {
		return err
	}
	r.Dataset = a.Dataset
	r.Col = a.Col
	r.Op = a.Op
	r.Severity = a.Severity
	r.Label = a.Label
	if a.Values != nil {
		norm, _ := apperr.NormalizeJSONNumbers(a.Values, false).([]any)
		r.Values = norm
	}
	return nil
}

type FoldRule struct {
	Dataset       string   `json:"dataset"`
	GroupBy       []string `json:"groupBy"`
	MinCount      int      `json:"minCount,omitempty"`
	LabelTemplate string   `json:"labelTemplate,omitempty"`
}

type ViewSpec struct {
	Title        string                       `json:"title,omitempty"`
	SummaryNote  string                       `json:"summaryNote,omitempty"`
	Timezone     string                       `json:"timezone,omitempty"`
	MaxRows      int                          `json:"maxRows,omitempty"`
	Redact       *bool                        `json:"redact,omitempty"`
	Datasets     []DatasetSource              `json:"datasets,omitempty"`
	Links        []LinkSpec                   `json:"links,omitempty"`
	AnomalyRules []AnomalyRule                `json:"anomalyRules,omitempty"`
	FoldRules    []FoldRule                   `json:"foldRules,omitempty"`
	Dicts        map[string]map[string]string `json:"dicts,omitempty"`
}

type RelationsConfig struct {
	Links     []LinkSpec                   `json:"links,omitempty"`
	Dicts     map[string]map[string]string `json:"dicts,omitempty"`
	FoldRules []FoldRule                   `json:"foldRules,omitempty"`
}

type ForeignKey struct {
	ServerID          string
	Schema            string
	Table             string
	ConstraintName    string
	Columns           []string
	ReferencedSchema  string
	ReferencedTable   string
	ReferencedColumns []string
}

func DecodeViewSpecJSON(r io.Reader) (ViewSpec, error) {
	var spec ViewSpec
	dec := json.NewDecoder(r)
	dec.UseNumber()
	if err := dec.Decode(&spec); err != nil {
		return spec, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("解析 ViewSpec JSON 失败: %v", err), 2)
	}
	return spec, nil
}

func DecodeRelationsJSON(r io.Reader) (RelationsConfig, error) {
	var rel RelationsConfig
	dec := json.NewDecoder(r)
	dec.UseNumber()
	if err := dec.Decode(&rel); err != nil {
		return rel, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("解析 relations JSON 失败: %v", err), 2)
	}
	return rel, nil
}

// DecodeFromFileJSON parses either a single DatasetSource or a {"datasets": [...]} wrapper.
func DecodeFromFileJSON(r io.Reader) ([]DatasetSource, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 16*1024*1024+1))
	if err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("读取数据文件失败: %v", err), 2)
	}
	if len(raw) > 16*1024*1024 {
		return nil, apperr.New(apperr.CodeInputBudget, "--from-file 超过 16MB 上限", 2)
	}
	var probe map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&probe); err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("解析 --from-file JSON 失败: %v", err), 2)
	}
	if dsRaw, ok := probe["datasets"]; ok {
		var wrapper struct {
			Datasets []DatasetSource `json:"datasets"`
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if err := d.Decode(&wrapper); err != nil {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("解析 datasets 数组失败: %v", err), 2)
		}
		if len(wrapper.Datasets) == 0 {
			return nil, apperr.New(apperr.CodeInvalidArgument, "--from-file 中的 datasets 不能为空", 2)
		}
		_ = dsRaw
		return wrapper.Datasets, nil
	}
	var single DatasetSource
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&single); err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("解析单数据集失败: %v", err), 2)
	}
	return []DatasetSource{single}, nil
}

// ValidateInlineDataset validates a single inline or from-file DatasetSource.
func ValidateInlineDataset(ds *DatasetSource) error {
	if strings.TrimSpace(ds.OperationID) != "" {
		if len(ds.Columns) > 0 || ds.Rows != nil {
			return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("数据集 %q 不能同时指定 operationId 与内联 columns/rows", ds.Alias), 2)
		}
		return nil
	}
	if len(ds.Columns) == 0 {
		return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("内联数据集 %q 必须提供 columns", ds.Alias), 2)
	}
	if ds.Rows == nil {
		return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("内联数据集 %q 必须提供 rows（空结果请传 []）", ds.Alias), 2)
	}
	for i, row := range ds.Rows {
		if len(row) != len(ds.Columns) {
			return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("数据集 %q 第 %d 行列数 (%d) 与 columns (%d) 不匹配", ds.Alias, i, len(row), len(ds.Columns)), 2)
		}
	}
	return nil
}

// ValidateAndNormalizeSpec validates ViewSpec metadata limits, timezone, maxRows, links, rules, and column references.
func ValidateAndNormalizeSpec(spec *ViewSpec) (*time.Location, error) {
	if utf8.RuneCountInString(spec.Title) > MaxTitleRunes {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("title 超过 %d 字符上限", MaxTitleRunes), 2)
	}
	if len(spec.SummaryNote) > MaxSummaryBytes {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("summaryNote 超过 %d 字节上限", MaxSummaryBytes), 2)
	}
	if len(spec.Dicts) > 0 {
		b, err := json.Marshal(spec.Dicts)
		if err != nil {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("dicts 序列化失败: %v", err), 2)
		}
		if len(b) > MaxDictsBytes {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("dicts 超过 %d 字节上限", MaxDictsBytes), 2)
		}
	}
	if spec.MaxRows < 0 || spec.MaxRows > HardMaxRows {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("maxRows 必须在 1..%d 之间", HardMaxRows), 2)
	}
	if spec.MaxRows == 0 {
		spec.MaxRows = DefaultMaxRows
	}
	tzName := strings.TrimSpace(spec.Timezone)
	if tzName == "" {
		tzName = "UTC"
	}
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("无效时区 %q: %v", tzName, err), 2)
	}
	spec.Timezone = tzName

	for i := range spec.Links {
		if err := validateLinkSpec(&spec.Links[i]); err != nil {
			return nil, err
		}
	}
	for i := range spec.AnomalyRules {
		if err := validateAnomalyRule(&spec.AnomalyRules[i]); err != nil {
			return nil, err
		}
	}
	for i := range spec.FoldRules {
		if err := validateFoldRule(&spec.FoldRules[i]); err != nil {
			return nil, err
		}
	}
	return loc, nil
}

func validateLinkSpec(l *LinkSpec) error {
	if strings.TrimSpace(l.From) == "" || strings.TrimSpace(l.To) == "" {
		return apperr.New(apperr.CodeInvalidArgument, "links 的 from 与 to 不能为空", 2)
	}
	hasSingle := strings.TrimSpace(l.FromCol) != "" || strings.TrimSpace(l.ToCol) != ""
	hasComp := len(l.FromCols) > 0 || len(l.ToCols) > 0
	if hasSingle && hasComp {
		return apperr.New(apperr.CodeInvalidArgument, "links 不能同时混用 fromCol/toCol 与 fromCols/toCols", 2)
	}
	if !hasSingle && !hasComp {
		return apperr.New(apperr.CodeInvalidArgument, "links 必须指定 fromCol/toCol 或 fromCols/toCols", 2)
	}
	if hasSingle {
		if strings.TrimSpace(l.FromCol) == "" || strings.TrimSpace(l.ToCol) == "" {
			return apperr.New(apperr.CodeInvalidArgument, "links 的 fromCol 与 toCol 必须成对指定", 2)
		}
	} else {
		if len(l.FromCols) == 0 || len(l.FromCols) != len(l.ToCols) {
			return apperr.New(apperr.CodeInvalidArgument, "links 的 fromCols 与 toCols 长度必须一致且非空", 2)
		}
		for i := range l.FromCols {
			if strings.TrimSpace(l.FromCols[i]) == "" || strings.TrimSpace(l.ToCols[i]) == "" {
				return apperr.New(apperr.CodeInvalidArgument, "links 复合键列名不能为空", 2)
			}
		}
	}
	switch strings.ToUpper(strings.TrimSpace(l.Cardinality)) {
	case "":
		l.Cardinality = "1:N"
	case "1:1", "1:N", "N:1", "N:M":
		l.Cardinality = strings.ToUpper(strings.TrimSpace(l.Cardinality))
	default:
		return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("无效 cardinality %q（仅支持 1:1 / 1:N / N:1 / N:M）", l.Cardinality), 2)
	}
	return nil
}

func validateAnomalyRule(r *AnomalyRule) error {
	if strings.TrimSpace(r.Dataset) == "" || strings.TrimSpace(r.Col) == "" {
		return apperr.New(apperr.CodeInvalidArgument, "anomalyRules 的 dataset 与 col 不能为空", 2)
	}
	switch strings.ToLower(strings.TrimSpace(r.Op)) {
	case "in":
		r.Op = "in"
		if len(r.Values) == 0 {
			return apperr.New(apperr.CodeInvalidArgument, "anomalyRules op=in 需要非空 values", 2)
		}
	case "eq", "ne":
		r.Op = strings.ToLower(strings.TrimSpace(r.Op))
		if len(r.Values) != 1 {
			return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("anomalyRules op=%s 需要恰好 1 个 value", r.Op), 2)
		}
	case "is_null":
		r.Op = "is_null"
		if len(r.Values) != 0 {
			return apperr.New(apperr.CodeInvalidArgument, "anomalyRules op=is_null 不接受 values", 2)
		}
	default:
		return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("anomalyRules 不支持的 op: %q", r.Op), 2)
	}
	switch strings.ToLower(strings.TrimSpace(r.Severity)) {
	case "":
		r.Severity = "warn"
	case "error", "warn":
		r.Severity = strings.ToLower(strings.TrimSpace(r.Severity))
	default:
		return apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("anomalyRules 不支持的 severity: %q", r.Severity), 2)
	}
	return nil
}

func validateFoldRule(f *FoldRule) error {
	if strings.TrimSpace(f.Dataset) == "" || len(f.GroupBy) == 0 {
		return apperr.New(apperr.CodeInvalidArgument, "foldRules 的 dataset 与 groupBy 不能为空", 2)
	}
	for _, g := range f.GroupBy {
		if strings.TrimSpace(g) == "" {
			return apperr.New(apperr.CodeInvalidArgument, "foldRules.groupBy 不能包含空列名", 2)
		}
	}
	if f.MinCount < 0 {
		return apperr.New(apperr.CodeInvalidArgument, "foldRules.minCount 不能为负数", 2)
	}
	if f.MinCount == 0 {
		f.MinCount = 2
	}
	return nil
}

func (l LinkSpec) EffectiveFromCols() []string {
	if len(l.FromCols) > 0 {
		return l.FromCols
	}
	if l.FromCol != "" {
		return []string{l.FromCol}
	}
	return nil
}

func (l LinkSpec) EffectiveToCols() []string {
	if len(l.ToCols) > 0 {
		return l.ToCols
	}
	if l.ToCol != "" {
		return []string{l.ToCol}
	}
	return nil
}

// DisambiguateColumns assigns displayName ("col", "col#2", ...) and builds a lookup resolver.
type ColumnIndex struct {
	Columns     []ColumnMeta
	byDisplay   map[string]int
	byRawCounts map[string][]int
}

func BuildColumnIndex(cols []ColumnMeta) ColumnIndex {
	out := make([]ColumnMeta, len(cols))
	seen := make(map[string]int, len(cols))
	byDisp := make(map[string]int, len(cols))
	byRaw := make(map[string][]int, len(cols))
	for i, c := range cols {
		out[i] = c
		if strings.TrimSpace(out[i].Type) == "" {
			out[i].Type = "VARCHAR"
		}
		seen[c.Name]++
		disp := c.Name
		if seen[c.Name] > 1 {
			disp = fmt.Sprintf("%s#%d", c.Name, seen[c.Name])
		}
		out[i].DisplayName = disp
		byDisp[disp] = i
		byRaw[c.Name] = append(byRaw[c.Name], i)
	}
	return ColumnIndex{Columns: out, byDisplay: byDisp, byRawCounts: byRaw}
}

func (ci ColumnIndex) Resolve(colRef string) (int, error) {
	if idx, ok := ci.byDisplay[colRef]; ok {
		if idxs := ci.byRawCounts[colRef]; len(idxs) > 1 {
			return -1, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("列名 %q 存在重名列，请使用消歧后列名（如 %s#2）", colRef, colRef), 2)
		}
		return idx, nil
	}
	return -1, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("引用了不存在的列名 %q", colRef), 2)
}

func CanonicalValueKey(v any) (string, bool) {
	if v == nil {
		return "", false
	}
	switch x := v.(type) {
	case string:
		if x == "" {
			return "", false
		}
		return x, true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case uint64:
		return strconv.FormatUint(x, 10), true
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64), true
	case json.Number:
		s := x.String()
		if s == "" {
			return "", false
		}
		return s, true
	case bool:
		return strconv.FormatBool(x), true
	default:
		s := fmt.Sprint(x)
		if s == "" {
			return "", false
		}
		return s, true
	}
}

// CompositeKey encodes a multi-column tuple with length prefixes; returns ("", false) if any component is NULL or "".
func CompositeKey(row []any, indices []int) (string, bool) {
	if len(indices) == 1 {
		idx := indices[0]
		if idx < 0 || idx >= len(row) {
			return "", false
		}
		return CanonicalValueKey(row[idx])
	}
	var b strings.Builder
	for i, idx := range indices {
		if idx < 0 || idx >= len(row) {
			return "", false
		}
		part, ok := CanonicalValueKey(row[idx])
		if !ok {
			return "", false
		}
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(strconv.Itoa(len(part)))
		b.WriteByte(':')
		b.WriteString(part)
	}
	return b.String(), true
}
