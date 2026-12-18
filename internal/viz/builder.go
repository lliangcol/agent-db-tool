package viz

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

type DatasetInput struct {
	Source            DatasetSource
	ServerID          string
	DBName            string
	Env               string
	TotalRows         int64
	TruncatedUpstream bool
	PrecomputedKeys   map[string]map[string]struct{}
	PrecomputedOver   map[string]bool
	PrecomputedNulls  map[string]int
}

type BuildInput struct {
	Spec        ViewSpec
	Datasets    []DatasetInput
	ForeignKeys []ForeignKey
	Warnings    []string
	Redact      bool
	Now         time.Time
}

type ReportContract struct {
	SchemaVersion   string                       `json:"schemaVersion"`
	Title           string                       `json:"title"`
	SummaryNote     string                       `json:"summaryNote,omitempty"`
	Timezone        string                       `json:"timezone"`
	GeneratedAt     string                       `json:"generatedAt"`
	Redacted        bool                         `json:"redacted"`
	RedactedColumns []string                     `json:"redactedColumns"`
	Truncated       bool                         `json:"truncated"`
	Warnings        []string                     `json:"warnings"`
	Dicts           map[string]map[string]string `json:"dicts,omitempty"`
	Datasets        []ContractDataset            `json:"datasets"`
	Links           []ContractLink               `json:"links"`
	DiffMatrices    []DiffMatrix                 `json:"diffMatrices"`
	Timeline        TimelineSection              `json:"timeline"`
	Anomalies       []AnomalyItem                `json:"anomalies"`
	FoldedGroups    []FoldedGroup                `json:"foldedGroups"`
	Stats           StatsSection                 `json:"stats"`
}

type ContractDataset struct {
	Alias             string       `json:"alias"`
	Table             string       `json:"table,omitempty"`
	Columns           []ColumnMeta `json:"columns"`
	Rows              [][]any      `json:"rows"`
	TotalRows         int64        `json:"totalRows"`
	EmbeddedRows      int          `json:"embeddedRows"`
	Truncated         bool         `json:"truncated"`
	TruncatedUpstream bool         `json:"truncatedUpstream"`
	NullKeyRows       int          `json:"nullKeyRows"`
}

type ContractLink struct {
	From                   string   `json:"from"`
	FromCol                string   `json:"fromCol"`
	FromCols               []string `json:"fromCols"`
	To                     string   `json:"to"`
	ToCol                  string   `json:"toCol"`
	ToCols                 []string `json:"toCols"`
	Cardinality            string   `json:"cardinality"`
	Inferred               bool     `json:"inferred"`
	Completeness           string   `json:"completeness"`
	MatchedParentKeys      int      `json:"matchedParentKeys"`
	MissingParentKeysCount int      `json:"missingParentKeysCount"`
}

type DiffMatrix struct {
	LinkIndex        int      `json:"linkIndex"`
	From             string   `json:"from"`
	To               string   `json:"to"`
	Completeness     string   `json:"completeness"`
	MissingKeys      []string `json:"missingKeys"`
	MissingCount     int      `json:"missingCount"`
	SampleRowIndices []int    `json:"sampleRowIndices"`
}

type TimelineSection struct {
	Enabled           bool            `json:"enabled"`
	Events            []TimelineEvent `json:"events"`
	UnscheduledEvents []TimelineEvent `json:"unscheduledEvents"`
}

type TimelineEvent struct {
	ID          string `json:"id"`
	Dataset     string `json:"dataset"`
	RowIndex    int    `json:"rowIndex"`
	RawTime     string `json:"rawTime"`
	EpochMs     int64  `json:"epochMs"`
	SubMsMicros int    `json:"subMsMicros"`
	TimeStatus  string `json:"timeStatus"`
	Label       string `json:"label"`
	Severity    string `json:"severity"`
}

type AnomalyItem struct {
	Dataset  string `json:"dataset"`
	RowIndex int    `json:"rowIndex"`
	Col      string `json:"col"`
	Value    any    `json:"value"`
	Severity string `json:"severity"`
	Label    string `json:"label"`
}

type FoldedGroup struct {
	Dataset          string `json:"dataset"`
	GroupKey         string `json:"groupKey"`
	Count            int    `json:"count"`
	Label            string `json:"label"`
	SampleRowIndices []int  `json:"sampleRowIndices"`
}

type StatsSection struct {
	Enabled    bool          `json:"enabled"`
	Dimensions []DimStat     `json:"dimensions"`
	Measures   []MeasureStat `json:"measures"`
}

type DimStat struct {
	Dataset string      `json:"dataset"`
	Col     string      `json:"col"`
	Buckets []DimBucket `json:"buckets"`
}

type DimBucket struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Count int    `json:"count"`
}

type MeasureStat struct {
	Dataset     string                        `json:"dataset"`
	Col         string                        `json:"col"`
	ByDimension map[string]map[string]float64 `json:"byDimension"`
}

// BuildReport assembles, redacts, links, parses time, aggregates stats, and trims ReportContract v1 <= 8MB.
func BuildReport(in BuildInput) (*ReportContract, error) {
	loc, err := ValidateAndNormalizeSpec(&in.Spec)
	if err != nil {
		return nil, err
	}
	if len(in.Datasets) == 0 {
		return nil, apperr.New(apperr.CodeInvalidArgument, "至少需要一个数据集", 2)
	}
	maxRows := in.Spec.MaxRows
	if maxRows <= 0 {
		maxRows = DefaultMaxRows
	}

	var warnings []string
	totalWarnBytes := 0
	addWarn := func(msg string) {
		msg = strings.TrimSpace(msg)
		if msg == "" {
			return
		}
		if len(msg) > MaxWarningBytes {
			msg = truncateUTF8(msg, MaxWarningBytes-3) + "..."
		}
		if totalWarnBytes+len(msg) > MaxTotalWarnBytes {
			return
		}
		totalWarnBytes += len(msg)
		warnings = append(warnings, msg)
	}
	for _, w := range in.Warnings {
		addWarn(w)
	}

	resolved := make([]*resolvedDataset, len(in.Datasets))
	aliasToIdx := make(map[string]int, len(in.Datasets))
	var redactedColNames []string
	seenRedacted := make(map[string]struct{})

	for i, di := range in.Datasets {
		alias := strings.TrimSpace(di.Source.Alias)
		if alias == "" {
			alias = fmt.Sprintf("ds_%d", i)
		}
		if _, dup := aliasToIdx[alias]; dup {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("数据集别名 %q 重复", alias), 2)
		}
		aliasToIdx[alias] = i
		ci := BuildColumnIndex(di.Source.Columns)

		if di.Source.PK != "" {
			if _, err := ci.Resolve(di.Source.PK); err != nil {
				return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("数据集 %q pk 无效: %v", alias, err), 2)
			}
		}
		if di.Source.TimeCol != "" {
			if _, err := ci.Resolve(di.Source.TimeCol); err != nil {
				return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("数据集 %q timeCol 无效: %v", alias, err), 2)
			}
		}

		fullRows := di.Source.Rows
		if fullRows == nil {
			fullRows = [][]any{}
		}
		rawRows := fullRows
		totalRows := di.TotalRows
		if totalRows < int64(len(fullRows)) {
			totalRows = int64(len(fullRows))
		}
		if len(rawRows) > maxRows {
			rawRows = rawRows[:maxRows]
		}

		sens := make(map[int]string)
		for cIdx, c := range ci.Columns {
			if in.Redact && IsSensitiveColumn(c.Name) {
				sens[cIdx] = c.Name
				fq := alias + "." + c.DisplayName
				if _, ok := seenRedacted[fq]; !ok {
					seenRedacted[fq] = struct{}{}
					redactedColNames = append(redactedColNames, fq)
				}
			}
		}

		resolved[i] = &resolvedDataset{
			alias:             alias,
			table:             di.Source.Table,
			serverID:          di.ServerID,
			env:               di.Env,
			timeCol:           di.Source.TimeCol,
			pk:                di.Source.PK,
			colIdx:            ci,
			rawRows:           rawRows,
			fullRows:          fullRows,
			totalRows:         totalRows,
			truncatedUpstream: di.TruncatedUpstream,
			precomputedKeys:   di.PrecomputedKeys,
			precomputedOver:   di.PrecomputedOver,
			precomputedNulls:  di.PrecomputedNulls,
			sensitiveCols:     sens,
		}
	}

	// Validate cross-dataset references (links, anomalyRules, foldRules, dicts)
	for _, l := range in.Spec.Links {
		fIdx, okF := aliasToIdx[l.From]
		tIdx, okT := aliasToIdx[l.To]
		if !okF || !okT {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("links 引用了不存在的数据集 (%s -> %s)", l.From, l.To), 2)
		}
		for _, c := range l.EffectiveFromCols() {
			if _, err := resolved[fIdx].colIdx.Resolve(c); err != nil {
				return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("links.from=%s 列 %q 无效: %v", l.From, c, err), 2)
			}
		}
		for _, c := range l.EffectiveToCols() {
			if _, err := resolved[tIdx].colIdx.Resolve(c); err != nil {
				return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("links.to=%s 列 %q 无效: %v", l.To, c, err), 2)
			}
		}
	}
	for _, r := range in.Spec.AnomalyRules {
		dIdx, ok := aliasToIdx[r.Dataset]
		if !ok {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("anomalyRules 引用了不存在的数据集 %q", r.Dataset), 2)
		}
		if _, err := resolved[dIdx].colIdx.Resolve(r.Col); err != nil {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("anomalyRules.dataset=%s 列 %q 无效: %v", r.Dataset, r.Col, err), 2)
		}
	}
	for _, f := range in.Spec.FoldRules {
		dIdx, ok := aliasToIdx[f.Dataset]
		if !ok {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("foldRules 引用了不存在的数据集 %q", f.Dataset), 2)
		}
		for _, g := range f.GroupBy {
			if _, err := resolved[dIdx].colIdx.Resolve(g); err != nil {
				return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("foldRules.dataset=%s 列 %q 无效: %v", f.Dataset, g, err), 2)
			}
		}
	}
	for dk := range in.Spec.Dicts {
		parts := strings.SplitN(dk, ".", 2)
		if len(parts) != 2 {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("dicts 键 %q 必须为 <dataset>.<col> 格式", dk), 2)
		}
		dIdx, ok := aliasToIdx[parts[0]]
		if !ok {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("dicts 引用了不存在的数据集 %q", parts[0]), 2)
		}
		if _, err := resolved[dIdx].colIdx.Resolve(parts[1]); err != nil {
			return nil, apperr.New(apperr.CodeInvalidArgument, fmt.Sprintf("dicts 键 %q 列无效: %v", dk, err), 2)
		}
	}

	// Discover and evaluate L1/L2/L3 links BEFORE cell truncation & redaction
	rLinks, fkColsByDs := discoverAndEvaluateLinks(resolved, aliasToIdx, in.Spec.Links, in.ForeignKeys, in.Redact, addWarn)

	// Evaluate anomalies BEFORE redaction/truncation
	anomalies, rowMaxSeverity := evaluateAnomalies(resolved, aliasToIdx, in.Spec.AnomalyRules, in.Redact)

	// Evaluate folding BEFORE redaction/truncation
	folded := evaluateFoldRules(resolved, aliasToIdx, in.Spec.FoldRules, in.Redact)

	// Evaluate timeline BEFORE cell truncation
	timeline := buildTimeline(resolved, rowMaxSeverity, loc, in.Redact)

	// Build stats BEFORE cell truncation, excluding redacted/PK/FK/YEAR/BIGINT
	stats := buildStats(resolved, fkColsByDs, in.Spec.Dicts, in.Redact)

	// Build final datasets with 64-bit int stringification, redaction, and display cell truncation
	anyTruncated := false
	cDatasets := make([]ContractDataset, len(resolved))
	for i, ds := range resolved {
		dsTrunc := ds.truncatedUpstream || ds.totalRows > int64(len(ds.rawRows))
		if dsTrunc {
			anyTruncated = true
		}
		nullCnt := 0
		seenColNulls := make(map[string]struct{})
		for _, rl := range rLinks {
			if rl.fromIdx == i {
				ck := fmt.Sprintf("%v", rl.fromColIdxs)
				if _, ok := seenColNulls[ck]; !ok {
					seenColNulls[ck] = struct{}{}
					nullCnt += rl.fromNulls
				}
			}
			if rl.toIdx == i {
				ck := fmt.Sprintf("%v", rl.toColIdxs)
				if _, ok := seenColNulls[ck]; !ok {
					seenColNulls[ck] = struct{}{}
					nullCnt += rl.toNulls
				}
			}
		}
		outRows := make([][]any, len(ds.rawRows))
		for rIdx, row := range ds.rawRows {
			outRow := make([]any, len(ds.colIdx.Columns))
			for cIdx, col := range ds.colIdx.Columns {
				var v any
				if cIdx < len(row) {
					v = row[cIdx]
				}
				v = normalizeJSInt(v)
				if _, isSens := ds.sensitiveCols[cIdx]; isSens {
					v = MaskValue(col.Name, v)
				}
				v = formatDisplayCell(v, col.Type)
				outRow[cIdx] = v
			}
			outRows[rIdx] = outRow
		}
		cDatasets[i] = ContractDataset{
			Alias:             ds.alias,
			Table:             ds.table,
			Columns:           ds.colIdx.Columns,
			Rows:              outRows,
			TotalRows:         ds.totalRows,
			EmbeddedRows:      len(outRows),
			Truncated:         dsTrunc,
			TruncatedUpstream: ds.truncatedUpstream,
			NullKeyRows:       nullCnt,
		}
	}

	cLinks := make([]ContractLink, len(rLinks))
	var diffs []DiffMatrix
	for i, rl := range rLinks {
		fromCols := rl.spec.EffectiveFromCols()
		toCols := rl.spec.EffectiveToCols()
		cLinks[i] = ContractLink{
			From:                   rl.spec.From,
			FromCol:                fromCols[0],
			FromCols:               fromCols,
			To:                     rl.spec.To,
			ToCol:                  toCols[0],
			ToCols:                 toCols,
			Cardinality:            rl.spec.Cardinality,
			Inferred:               rl.inferred,
			Completeness:           rl.completeness,
			MatchedParentKeys:      rl.matched,
			MissingParentKeysCount: rl.missingCount,
		}
		if rl.spec.FlagMissing {
			mKeys := rl.missingKeys
			if mKeys == nil {
				mKeys = []string{}
			}
			sRows := rl.sampleRows
			if sRows == nil {
				sRows = []int{}
			}
			diffs = append(diffs, DiffMatrix{
				LinkIndex:        i,
				From:             rl.spec.From,
				To:               rl.spec.To,
				Completeness:     rl.completeness,
				MissingKeys:      mKeys,
				MissingCount:     rl.missingCount,
				SampleRowIndices: sRows,
			})
		}
	}
	if diffs == nil {
		diffs = []DiffMatrix{}
	}
	if redactedColNames == nil {
		redactedColNames = []string{}
	}
	if warnings == nil {
		warnings = []string{}
	}

	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	title := strings.TrimSpace(in.Spec.Title)
	if title == "" {
		title = "agent-db-tool 多表关联分析报告"
	}

	contract := &ReportContract{
		SchemaVersion:   SchemaVersion,
		Title:           title,
		SummaryNote:     strings.TrimSpace(in.Spec.SummaryNote),
		Timezone:        in.Spec.Timezone,
		GeneratedAt:     now.UTC().Format(time.RFC3339),
		Redacted:        in.Redact,
		RedactedColumns: redactedColNames,
		Truncated:       anyTruncated,
		Warnings:        warnings,
		Dicts:           in.Spec.Dicts,
		Datasets:        cDatasets,
		Links:           cLinks,
		DiffMatrices:    diffs,
		Timeline:        timeline,
		Anomalies:       anomalies,
		FoldedGroups:    folded,
		Stats:           stats,
	}

	enforce8MBPayloadCap(contract, func(msg string) {
		addWarn(msg)
		contract.Warnings = warnings
	})
	if contract.Warnings == nil {
		contract.Warnings = []string{}
	}
	return contract, nil
}

func normalizeJSInt(v any) any {
	switch x := v.(type) {
	case int64:
		if x > MaxSafeJSInt || x < -MaxSafeJSInt {
			return strconv.FormatInt(x, 10)
		}
		return x
	case uint64:
		if x > uint64(MaxSafeJSInt) {
			return strconv.FormatUint(x, 10)
		}
		return int64(x)
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if i64, err := x.Int64(); err == nil {
				if i64 > MaxSafeJSInt || i64 < -MaxSafeJSInt {
					return s
				}
				return i64
			}
			return s
		}
		return s
	default:
		return v
	}
}

func isBinaryType(colType string) bool {
	u := strings.ToUpper(strings.TrimSpace(colType))
	if idx := strings.IndexByte(u, '('); idx > 0 {
		u = u[:idx]
	}
	switch u {
	case "BIT", "BLOB", "TINYBLOB", "MEDIUMBLOB", "LONGBLOB", "BINARY", "VARBINARY":
		return true
	default:
		return false
	}
}

func formatDisplayCell(v any, colType string) any {
	if v == nil {
		return nil
	}
	if isBinaryType(colType) {
		if s, ok := v.(string); ok {
			if decoded, err := base64.StdEncoding.DecodeString(s); err == nil {
				return fmt.Sprintf("[binary %d bytes]", len(decoded))
			}
			return fmt.Sprintf("[binary %d bytes]", len(s))
		}
		if b, ok := v.([]byte); ok {
			return fmt.Sprintf("[binary %d bytes]", len(b))
		}
	}
	s, ok := v.(string)
	if !ok {
		return v
	}
	if len(s) <= MaxCellBytes && utf8.RuneCountInString(s) <= MaxCellRunes {
		return s
	}
	// Truncate to at most MaxCellRunes runes and MaxCellBytes bytes
	var b strings.Builder
	runes := 0
	for _, r := range s {
		rl := utf8.RuneLen(r)
		if runes >= MaxCellRunes || b.Len()+rl > MaxCellBytes {
			break
		}
		b.WriteRune(r)
		runes++
	}
	return b.String() + "…[truncated]"
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func evaluateAnomalies(datasets []*resolvedDataset, aliasToIdx map[string]int, rules []AnomalyRule, redact bool) ([]AnomalyItem, map[string]string) {
	items := []AnomalyItem{}
	rowSev := make(map[string]string)
	for _, rule := range rules {
		dIdx := aliasToIdx[rule.Dataset]
		ds := datasets[dIdx]
		cIdx, _ := ds.colIdx.Resolve(rule.Col)
		_, isSens := ds.sensitiveCols[cIdx]
		valKeys := make(map[string]struct{}, len(rule.Values))
		for _, v := range rule.Values {
			if k, ok := CanonicalValueKey(v); ok {
				valKeys[k] = struct{}{}
			}
		}
		for rIdx, row := range ds.rawRows {
			var cell any
			if cIdx < len(row) {
				cell = row[cIdx]
			}
			matched := false
			switch rule.Op {
			case "is_null":
				matched = (cell == nil)
			case "eq", "in":
				if cell != nil {
					if k, ok := CanonicalValueKey(cell); ok {
						_, matched = valKeys[k]
					}
				}
			case "ne":
				if cell != nil {
					if k, ok := CanonicalValueKey(cell); ok {
						_, hit := valKeys[k]
						matched = !hit
					}
				}
			}
			if !matched {
				continue
			}
			dispVal := normalizeJSInt(cell)
			if redact && isSens {
				dispVal = MaskValue(ds.colIdx.Columns[cIdx].Name, dispVal)
			}
			items = append(items, AnomalyItem{
				Dataset:  ds.alias,
				RowIndex: rIdx,
				Col:      ds.colIdx.Columns[cIdx].DisplayName,
				Value:    dispVal,
				Severity: rule.Severity,
				Label:    rule.Label,
			})
			rk := fmt.Sprintf("%s\x00%d", ds.alias, rIdx)
			if rowSev[rk] != "error" {
				rowSev[rk] = rule.Severity
			}
		}
	}
	return items, rowSev
}

func evaluateFoldRules(datasets []*resolvedDataset, aliasToIdx map[string]int, rules []FoldRule, redact bool) []FoldedGroup {
	groups := []FoldedGroup{}
	for _, rule := range rules {
		dIdx := aliasToIdx[rule.Dataset]
		ds := datasets[dIdx]
		colIdxs := make([]int, len(rule.GroupBy))
		for i, g := range rule.GroupBy {
			ci, _ := ds.colIdx.Resolve(g)
			colIdxs[i] = ci
		}
		type grpAcc struct {
			key     string
			indices []int
		}
		order := []string(nil)
		accMap := make(map[string]*grpAcc)
		for rIdx, row := range ds.rawRows {
			var parts []string
			for i, ci := range colIdxs {
				var v any
				if ci < len(row) {
					v = row[ci]
				}
				disp := "NULL"
				if v != nil {
					if redact {
						if _, isSens := ds.sensitiveCols[ci]; isSens {
							v = MaskValue(ds.colIdx.Columns[ci].Name, v)
						}
					}
					disp = fmt.Sprint(normalizeJSInt(v))
				}
				parts = append(parts, rule.GroupBy[i]+"="+disp)
			}
			gk := strings.Join(parts, ", ")
			acc := accMap[gk]
			if acc == nil {
				acc = &grpAcc{key: gk}
				accMap[gk] = acc
				order = append(order, gk)
			}
			acc.indices = append(acc.indices, rIdx)
		}
		for _, gk := range order {
			acc := accMap[gk]
			if len(acc.indices) < rule.MinCount {
				continue
			}
			lbl := rule.LabelTemplate
			if lbl == "" {
				lbl = fmt.Sprintf("%d 条记录 (%s)", len(acc.indices), gk)
			} else {
				lbl = strings.ReplaceAll(lbl, "{count}", strconv.Itoa(len(acc.indices)))
			}
			samples := acc.indices
			if len(samples) > 10 {
				samples = samples[:10]
			}
			groups = append(groups, FoldedGroup{
				Dataset:          ds.alias,
				GroupKey:         gk,
				Count:            len(acc.indices),
				Label:            lbl,
				SampleRowIndices: append([]int(nil), samples...),
			})
		}
	}
	return groups
}

var sentinelCutoff = time.Date(1970, 1, 2, 0, 0, 0, 0, time.UTC)

func parseTimeCell(v any, loc *time.Location) (raw string, epochMs int64, subMicros int, status string) {
	if v == nil {
		return "", 0, 0, "null"
	}
	s := strings.TrimSpace(fmt.Sprint(v))
	if s == "" {
		return "", 0, 0, "null"
	}
	if strings.HasPrefix(s, "0000-00-00") {
		return s, 0, 0, "sentinel"
	}
	// Try ISO-8601 with explicit offset first
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05Z07:00"} {
		if t, err := time.Parse(layout, s); err == nil {
			if !t.After(sentinelCutoff) {
				return s, 0, 0, "sentinel"
			}
			return s, t.UnixMilli(), (t.Nanosecond() % 1_000_000) / 1000, "valid"
		}
	}
	// Local MySQL formats interpreted in loc
	for _, layout := range []string{"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			if !t.After(sentinelCutoff) {
				return s, 0, 0, "sentinel"
			}
			return s, t.UnixMilli(), (t.Nanosecond() % 1_000_000) / 1000, "valid"
		}
	}
	return s, 0, 0, "invalid"
}

func buildTimeline(datasets []*resolvedDataset, rowMaxSev map[string]string, loc *time.Location, redact bool) TimelineSection {
	sec := TimelineSection{
		Events:            []TimelineEvent{},
		UnscheduledEvents: []TimelineEvent{},
	}
	evSeq := 0
	for _, ds := range datasets {
		if ds.timeCol == "" {
			continue
		}
		sec.Enabled = true
		tIdx, _ := ds.colIdx.Resolve(ds.timeCol)
		pkIdx := -1
		if ds.pk != "" {
			pkIdx, _ = ds.colIdx.Resolve(ds.pk)
		} else if idx, err := ds.colIdx.Resolve("id"); err == nil {
			pkIdx = idx
		}
		for rIdx, row := range ds.rawRows {
			evSeq++
			var rawCell any
			if tIdx < len(row) {
				rawCell = row[tIdx]
			}
			rawStr, epochMs, subMicros, status := parseTimeCell(rawCell, loc)
			lbl := fmt.Sprintf("%s #%d", ds.alias, rIdx)
			if pkIdx >= 0 && pkIdx < len(row) && row[pkIdx] != nil {
				pkVal := normalizeJSInt(row[pkIdx])
				if redact {
					if _, isSens := ds.sensitiveCols[pkIdx]; isSens {
						pkVal = MaskValue(ds.colIdx.Columns[pkIdx].Name, pkVal)
					}
				}
				lbl = fmt.Sprintf("%s #%v", stripSchema(ds.table), pkVal)
				if stripSchema(ds.table) == "" {
					lbl = fmt.Sprintf("%s #%v", ds.alias, pkVal)
				}
			}
			sev := "ok"
			if s, ok := rowMaxSev[fmt.Sprintf("%s\x00%d", ds.alias, rIdx)]; ok {
				sev = s
			}
			ev := TimelineEvent{
				ID:          fmt.Sprintf("ev-%d", evSeq),
				Dataset:     ds.alias,
				RowIndex:    rIdx,
				RawTime:     rawStr,
				EpochMs:     epochMs,
				SubMsMicros: subMicros,
				TimeStatus:  status,
				Label:       lbl,
				Severity:    sev,
			}
			if status == "valid" {
				sec.Events = append(sec.Events, ev)
			} else {
				sec.UnscheduledEvents = append(sec.UnscheduledEvents, ev)
			}
		}
	}
	sort.SliceStable(sec.Events, func(i, j int) bool {
		if sec.Events[i].EpochMs != sec.Events[j].EpochMs {
			return sec.Events[i].EpochMs < sec.Events[j].EpochMs
		}
		return sec.Events[i].SubMsMicros < sec.Events[j].SubMsMicros
	})
	return sec
}

func normalizeColBaseType(t string) string {
	u := strings.ToUpper(strings.TrimSpace(t))
	u = strings.ReplaceAll(u, "UNSIGNED", "")
	u = strings.TrimSpace(u)
	if idx := strings.IndexByte(u, '('); idx > 0 {
		u = strings.TrimSpace(u[:idx])
	}
	return u
}

func isFloatOrDecimalType(base string) bool {
	switch base {
	case "DECIMAL", "NEWDECIMAL", "NUMERIC", "FLOAT", "DOUBLE":
		return true
	default:
		return false
	}
}

func isRegularIntMeasureType(base string) bool {
	switch base {
	case "TINYINT", "SMALLINT", "MEDIUMINT", "INT", "INTEGER":
		return true
	default:
		return false
	}
}

func buildStats(datasets []*resolvedDataset, fkColsByDs map[int]map[int]struct{}, dicts map[string]map[string]string, redact bool) StatsSection {
	stats := StatsSection{
		Dimensions: []DimStat{},
		Measures:   []MeasureStat{},
	}
	for dIdx, ds := range datasets {
		if len(ds.rawRows) == 0 {
			continue
		}
		pkIdx := -1
		if ds.pk != "" {
			pkIdx, _ = ds.colIdx.Resolve(ds.pk)
		} else if idx, err := ds.colIdx.Resolve("id"); err == nil {
			pkIdx = idx
		}

		// Collect dimension columns (dicts or low-cardinality non-sensitive non-PK/FK/time/measure strings)
		var dimColIdxs []int
		for cIdx, col := range ds.colIdx.Columns {
			if _, isSens := ds.sensitiveCols[cIdx]; isSens && redact {
				continue
			}
			if cIdx == pkIdx {
				continue
			}
			if ds.timeCol != "" && (col.DisplayName == ds.timeCol || col.Name == ds.timeCol) {
				continue
			}
			dictKey := ds.alias + "." + col.DisplayName
			_, hasDict := dicts[dictKey]
			if !hasDict && col.DisplayName != col.Name {
				_, hasDict = dicts[ds.alias+"."+col.Name]
			}
			base := normalizeColBaseType(col.Type)
			if isFloatOrDecimalType(base) {
				continue
			}
			if !hasDict && (base == "BIGINT" || isBinaryType(col.Type)) {
				continue
			}
			// Count unique values; skip high-cardinality free text unless dict-mapped
			uniq := make(map[string]struct{})
			counts := make(map[string]int)
			for _, row := range ds.rawRows {
				if cIdx >= len(row) || row[cIdx] == nil {
					continue
				}
				k, ok := CanonicalValueKey(row[cIdx])
				if !ok {
					continue
				}
				uniq[k] = struct{}{}
				counts[k]++
			}
			if len(counts) == 0 {
				continue
			}
			if !hasDict && (len(uniq) > MaxDimBuckets || len(uniq) > len(ds.rawRows)/2+1 && len(ds.rawRows) > 10) {
				continue
			}
			if !hasDict && isRegularIntMeasureType(base) {
				// Regular ints without dicts are measures unless very small enum (<= 10 distinct values)
				if len(uniq) > 10 {
					continue
				}
			}
			dimColIdxs = append(dimColIdxs, cIdx)
			buckets := buildTopBuckets(counts, dicts[dictKey])
			stats.Dimensions = append(stats.Dimensions, DimStat{
				Dataset: ds.alias,
				Col:     col.DisplayName,
				Buckets: buckets,
			})
		}

		// Collect measure columns
		for cIdx, col := range ds.colIdx.Columns {
			if _, isSens := ds.sensitiveCols[cIdx]; isSens && redact {
				continue
			}
			if cIdx == pkIdx {
				continue
			}
			if fkColsByDs[dIdx] != nil {
				if _, isFK := fkColsByDs[dIdx][cIdx]; isFK {
					continue
				}
			}
			dictKey := ds.alias + "." + col.DisplayName
			if _, hasDict := dicts[dictKey]; hasDict {
				continue
			}
			base := normalizeColBaseType(col.Type)
			if base == "YEAR" || base == "BIGINT" {
				continue
			}
			if !isFloatOrDecimalType(base) && !isRegularIntMeasureType(base) {
				continue
			}
			byDim := make(map[string]map[string]float64)
			hasVal := false
			for _, dimIdx := range dimColIdxs {
				if dimIdx == cIdx {
					continue
				}
				dimCol := ds.colIdx.Columns[dimIdx].DisplayName
				dimMap := make(map[string]float64)
				for _, row := range ds.rawRows {
					if cIdx >= len(row) || row[cIdx] == nil || dimIdx >= len(row) || row[dimIdx] == nil {
						continue
					}
					num, ok := toFloat64(row[cIdx])
					if !ok {
						continue
					}
					dk, dok := CanonicalValueKey(row[dimIdx])
					if !dok {
						continue
					}
					sum := dimMap[dk] + num
					if math.IsNaN(sum) || math.IsInf(sum, 0) {
						continue
					}
					dimMap[dk] = sum
					hasVal = true
				}
				if len(dimMap) > 0 {
					byDim[dimCol] = dimMap
				}
			}
			if hasVal {
				stats.Measures = append(stats.Measures, MeasureStat{
					Dataset:     ds.alias,
					Col:         col.DisplayName,
					ByDimension: byDim,
				})
			}
		}
	}
	stats.Enabled = len(stats.Dimensions) > 0 || len(stats.Measures) > 0
	return stats
}

func buildTopBuckets(counts map[string]int, dict map[string]string) []DimBucket {
	all := make([]DimBucket, 0, len(counts))
	for k, c := range counts {
		lbl := k
		if dict != nil {
			if mapped, ok := dict[k]; ok && mapped != "" {
				lbl = mapped
			}
		}
		all = append(all, DimBucket{Key: k, Label: lbl, Count: c})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Count != all[j].Count {
			return all[i].Count > all[j].Count
		}
		return all[i].Key < all[j].Key
	})
	if len(all) <= MaxDimBuckets {
		return all
	}
	top := append([]DimBucket(nil), all[:MaxDimBuckets]...)
	otherCnt := 0
	for _, b := range all[MaxDimBuckets:] {
		otherCnt += b.Count
	}
	top = append(top, DimBucket{Key: "__other__", Label: "其他", Count: otherCnt})
	return top
}

func toFloat64(v any) (float64, bool) {
	var f float64
	switch x := v.(type) {
	case float64:
		f = x
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case json.Number:
		parsed, err := x.Float64()
		if err != nil {
			return 0, false
		}
		f = parsed
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil {
			return 0, false
		}
		f = parsed
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func jsonByteSize(c *ReportContract) int {
	b, err := json.Marshal(c)
	if err != nil {
		return MaxReportJSONBytes + 1
	}
	return len(b)
}

func enforce8MBPayloadCap(c *ReportContract, addWarn func(string)) {
	if jsonByteSize(c) <= MaxReportJSONBytes {
		return
	}
	c.Truncated = true
	addWarn("报告序列化体积超过 8MB 上限，已按确定性 4 阶段裁剪以防浏览器内存溢出")

	// Stage 1: Shrink datasets[].rows proportionally and prune dangling indices
	for jsonByteSize(c) > MaxReportJSONBytes {
		changed := false
		for i := range c.Datasets {
			n := len(c.Datasets[i].Rows)
			if n > 0 {
				nextLen := n / 2
				c.Datasets[i].Rows = c.Datasets[i].Rows[:nextLen]
				c.Datasets[i].EmbeddedRows = nextLen
				c.Datasets[i].Truncated = true
				changed = true
			}
		}
		pruneDanglingIndices(c)
		if !changed {
			break
		}
	}

	// Stage 2: Truncate diffMatrices[].missingKeys
	if jsonByteSize(c) > MaxReportJSONBytes {
		for i := range c.DiffMatrices {
			if len(c.DiffMatrices[i].MissingKeys) > 50 {
				c.DiffMatrices[i].MissingKeys = c.DiffMatrices[i].MissingKeys[:50]
			}
		}
	}
	if jsonByteSize(c) > MaxReportJSONBytes {
		for i := range c.DiffMatrices {
			c.DiffMatrices[i].MissingKeys = []string{}
			c.DiffMatrices[i].SampleRowIndices = []int{}
		}
	}

	// Stage 3: Trim anomalies and timeline events
	if jsonByteSize(c) > MaxReportJSONBytes {
		if len(c.Anomalies) > 100 {
			c.Anomalies = c.Anomalies[:100]
		}
		if len(c.Timeline.Events) > 200 {
			c.Timeline.Events = c.Timeline.Events[:200]
		}
		if len(c.Timeline.UnscheduledEvents) > 100 {
			c.Timeline.UnscheduledEvents = c.Timeline.UnscheduledEvents[:100]
		}
	}
	if jsonByteSize(c) > MaxReportJSONBytes {
		c.Anomalies = []AnomalyItem{}
		c.Timeline.Events = []TimelineEvent{}
		c.Timeline.UnscheduledEvents = []TimelineEvent{}
	}

	// Stage 4: Trim foldedGroups and stats
	if jsonByteSize(c) > MaxReportJSONBytes {
		c.FoldedGroups = []FoldedGroup{}
		c.Stats = StatsSection{Dimensions: []DimStat{}, Measures: []MeasureStat{}}
	}
}

func pruneDanglingIndices(c *ReportContract) {
	dsLen := make(map[string]int, len(c.Datasets))
	for _, ds := range c.Datasets {
		dsLen[ds.Alias] = len(ds.Rows)
	}
	for i := range c.DiffMatrices {
		limit := dsLen[c.DiffMatrices[i].From]
		kept := make([]int, 0, len(c.DiffMatrices[i].SampleRowIndices))
		for _, idx := range c.DiffMatrices[i].SampleRowIndices {
			if idx >= 0 && idx < limit {
				kept = append(kept, idx)
			}
		}
		c.DiffMatrices[i].SampleRowIndices = kept
	}
	keptAnom := make([]AnomalyItem, 0, len(c.Anomalies))
	for _, a := range c.Anomalies {
		if a.RowIndex >= 0 && a.RowIndex < dsLen[a.Dataset] {
			keptAnom = append(keptAnom, a)
		}
	}
	c.Anomalies = keptAnom

	keptEv := make([]TimelineEvent, 0, len(c.Timeline.Events))
	for _, ev := range c.Timeline.Events {
		if ev.RowIndex >= 0 && ev.RowIndex < dsLen[ev.Dataset] {
			keptEv = append(keptEv, ev)
		}
	}
	c.Timeline.Events = keptEv

	keptUn := make([]TimelineEvent, 0, len(c.Timeline.UnscheduledEvents))
	for _, ev := range c.Timeline.UnscheduledEvents {
		if ev.RowIndex >= 0 && ev.RowIndex < dsLen[ev.Dataset] {
			keptUn = append(keptUn, ev)
		}
	}
	c.Timeline.UnscheduledEvents = keptUn

	for i := range c.FoldedGroups {
		limit := dsLen[c.FoldedGroups[i].Dataset]
		kept := make([]int, 0, len(c.FoldedGroups[i].SampleRowIndices))
		for _, idx := range c.FoldedGroups[i].SampleRowIndices {
			if idx >= 0 && idx < limit {
				kept = append(kept, idx)
			}
		}
		c.FoldedGroups[i].SampleRowIndices = kept
	}
}
