package sqlanalyze

import (
	"fmt"
	"math"
	"strings"
)

func satAdd(a, b int64) (int64, bool) {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64, true
	}
	return a + b, false
}

func satMul(a, b int64) (int64, bool) {
	if a <= 0 || b <= 0 {
		return 0, false
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64, true
	}
	return a * b, false
}

func riskRank(r string) int {
	switch r {
	case RiskHigh:
		return 4
	case RiskMedium:
		return 3
	case RiskUnknown:
		return 2
	case RiskLow:
		return 1
	case RiskNone:
		return 0
	default:
		return 0
	}
}

func maxRisk(a, b string) string {
	if riskRank(a) >= riskRank(b) {
		return a
	}
	return b
}

func strVal(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func isDependentSelectType(st string) bool {
	u := strings.ToUpper(strings.TrimSpace(st))
	return u == "DEPENDENT SUBQUERY" || u == "DEPENDENT UNION" || u == "UNCACHEABLE SUBQUERY"
}

func isDerivedSelectType(st string) bool {
	u := strings.ToUpper(strings.TrimSpace(st))
	return u == "DERIVED" || u == "MATERIALIZED" || u == "SUBQUERY"
}

// AnalyzeExplain models EXPLAIN rows into saturating scan estimates and optimizer signals.
func AnalyzeExplain(rows []ExplainRow) (ExplainPlan, []string) {
	plan := ExplainPlan{
		Supported: true,
		Rows:      make([]ExplainRow, len(rows)),
	}
	copy(plan.Rows, rows)

	type idGroup struct {
		id         int64
		selectType string
		indices    []int
		finalFan   int64
		groupScan  int64
		isDep      bool
		isDerived  bool
	}
	var groups []*idGroup
	groupByID := make(map[int64]*idGroup)

	for i := range plan.Rows {
		r := &plan.Rows[i]
		typ := strings.ToUpper(strings.TrimSpace(strVal(r.Type)))
		extra := strings.ToLower(strVal(r.Extra))
		poss := strings.TrimSpace(strVal(r.PossibleKeys))
		key := strings.TrimSpace(strVal(r.Key))

		if typ == "ALL" {
			plan.Signals.HasFullTableScan = true
		}
		if typ == "INDEX" && !strings.Contains(extra, "using index") {
			plan.Signals.HasFullIndexScanWithLookup = true
		}
		if strings.Contains(extra, "using join buffer") {
			plan.Signals.HasJoinBuffer = true
		}
		if strings.Contains(extra, "range checked for each record") {
			plan.Signals.HasRangeCheckedForEachRecord = true
		}
		if strings.Contains(extra, "using filesort") {
			plan.Signals.HasUsingFilesort = true
		}
		if strings.Contains(extra, "using temporary") {
			plan.Signals.HasUsingTemporary = true
		}
		if poss != "" && key == "" {
			plan.Signals.HasUnusedPossibleKeys = true
		}

		if r.ID == nil {
			continue
		}
		g, ok := groupByID[*r.ID]
		if !ok {
			g = &idGroup{
				id:         *r.ID,
				selectType: r.SelectType,
				finalFan:   1,
				isDep:      isDependentSelectType(r.SelectType),
				isDerived:  isDerivedSelectType(r.SelectType),
			}
			groupByID[*r.ID] = g
			groups = append(groups, g)
		} else {
			r.IsDriven = true
			if typ == "ALL" {
				plan.Signals.HasDrivenTableFullScan = true
			}
		}
		g.indices = append(g.indices, i)
	}

	var approxNotes []string
	var totalScan int64
	var nonDerivedPreceding []*idGroup
	var primaryGroup *idGroup

	for _, g := range groups {
		fanout := int64(1)
		groupScan := int64(0)
		for _, idx := range g.indices {
			r := plan.Rows[idx]
			if r.Rows == nil {
				continue
			}
			rowEst := *r.Rows
			if rowEst < 0 {
				rowEst = 0
			}
			stepScan, mulCap := satMul(fanout, rowEst)
			if mulCap {
				plan.EstimatedScanRowsCapped = true
			}
			var addCap bool
			groupScan, addCap = satAdd(groupScan, stepScan)
			if addCap {
				plan.EstimatedScanRowsCapped = true
			}

			filt := 100.0
			if r.Filtered != nil {
				v := *r.Filtered
				if !math.IsNaN(v) && !math.IsInf(v, 0) {
					if v < 0 {
						v = 0
					} else if v > 100 {
						v = 100
					}
					filt = v
				}
			}
			f := math.Ceil(float64(stepScan) * filt / 100.0)
			if math.IsNaN(f) || math.IsInf(f, 0) || f >= float64(math.MaxInt64) {
				fanout = math.MaxInt64
				plan.EstimatedScanRowsCapped = true
			} else {
				fanout = int64(f)
				if fanout < 1 {
					fanout = 1
				}
			}
		}
		g.finalFan = fanout
		g.groupScan = groupScan

		if g.isDep {
			plan.Signals.HasDependentSubquery = true
			anchor := int64(1)
			if len(nonDerivedPreceding) == 1 {
				anchor = nonDerivedPreceding[0].finalFan
			} else if len(nonDerivedPreceding) > 1 {
				if primaryGroup != nil {
					anchor = primaryGroup.finalFan
				} else {
					anchor = nonDerivedPreceding[0].finalFan
				}
				approxNotes = append(approxNotes, "相关子查询外层驱动行数按 PRIMARY 最终扇出近似估算")
			}
			depScan, mulCap := satMul(anchor, g.groupScan)
			if mulCap {
				plan.EstimatedScanRowsCapped = true
			}
			var addCap bool
			totalScan, addCap = satAdd(totalScan, depScan)
			if addCap {
				plan.EstimatedScanRowsCapped = true
			}
		} else {
			var addCap bool
			totalScan, addCap = satAdd(totalScan, g.groupScan)
			if addCap {
				plan.EstimatedScanRowsCapped = true
			}
			if !g.isDerived {
				nonDerivedPreceding = append(nonDerivedPreceding, g)
				if strings.EqualFold(strings.TrimSpace(g.selectType), "PRIMARY") {
					primaryGroup = g
				}
			}
		}
	}

	plan.EstimatedScanRows = totalScan
	return plan, approxNotes
}

type EvaluateInput struct {
	Mode                string
	ServerID            string
	ServerEnv           string
	Database            string
	Engine              string
	Version             string
	TargetScale         string
	MaxJoinSize         int64
	Parsed              *ParsedSQL
	Params              []any
	Tables              []TableMeta
	Explain             ExplainPlan
	Rules               *RuleSet
	MetadataTruncated   bool
	TablesLimitExceeded bool
	MetadataIncomplete  bool
	Limitations         []string
}

// Evaluate combines static rules, EXPLAIN signals, metadata, and 5-guard calibration into AnalyzeReport.
func Evaluate(in EvaluateInput) *AnalyzeReport {
	rules := in.Rules
	if rules == nil {
		rules = DefaultRuleSet()
	}
	maxJoin := in.MaxJoinSize
	if maxJoin <= 0 {
		maxJoin = 1_000_000
	}
	offline := in.Mode == ModeStaticOnly
	findings := RunStaticRules(in.Parsed, in.Params, in.Tables, rules, offline)
	if findings == nil {
		findings = []Finding{}
	}
	tables := in.Tables
	if tables == nil {
		tables = []TableMeta{}
	}
	limitations := append([]string(nil), in.Limitations...)
	if limitations == nil {
		limitations = []string{}
	}
	calibrations := []Calibration{}

	// Calibrate static findings with EXPLAIN when supported.
	if in.Explain.Supported {
		anyKeyUsed := false
		hasIndexMerge := false
		for _, r := range in.Explain.Rows {
			if strings.TrimSpace(strVal(r.Key)) != "" {
				anyKeyUsed = true
			}
			if strings.EqualFold(strings.TrimSpace(strVal(r.Type)), "index_merge") {
				hasIndexMerge = true
			}
		}
		for i := range findings {
			f := &findings[i]
			switch f.RuleID {
			case RuleFuncOnFilterCol:
				if anyKeyUsed {
					calibrations = append(calibrations, Calibration{
						Type:    "manual_verify_index",
						RuleID:  RuleFuncOnFilterCol,
						Message: "EXPLAIN 显示存在已选中的索引（key 非空），请结合列级条件人工核验函数列是否确实未走索引",
					})
				}
			case RuleOrAcrossColumns:
				if hasIndexMerge && f.Severity != RiskLow {
					f.OriginalSeverity = f.Severity
					f.Severity = RiskLow
					calibrations = append(calibrations, Calibration{
						Type:    "index_merge_downgrade",
						RuleID:  RuleOrAcrossColumns,
						Message: "EXPLAIN 已启用 index_merge 合并多列索引，OR_ACROSS_COLUMNS 风险已降级为 low",
					})
				}
			case RuleUnboundedOrderBy:
				if in.Explain.Signals.HasUsingFilesort && in.Explain.EstimatedScanRows >= rules.Thresholds.SmallTableRows {
					f.OriginalSeverity = f.Severity
					if in.Explain.EstimatedScanRows >= rules.Thresholds.HighScanRowsThreshold {
						f.Severity = RiskHigh
					} else if riskRank(f.Severity) < riskRank(RiskMedium) {
						f.Severity = RiskMedium
					}
					calibrations = append(calibrations, Calibration{
						Type:    "filesort_upgrade",
						RuleID:  RuleUnboundedOrderBy,
						Message: fmt.Sprintf("EXPLAIN 出现 Using filesort 且预估扫描行数为 %d，已上调无 LIMIT 排序风险", in.Explain.EstimatedScanRows),
					})
				}
			}
		}

		// Low-selectivity index calibration (Spec §3.3).
		if !offline {
			calibrations = append(calibrations, detectLowSelectivityCalibrations(in.Parsed, tables, in.Explain, rules.Thresholds)...)
		}
	}

	// Explain performance risk
	explainPerfRisk := RiskUnknown
	if in.Explain.Supported {
		sig := in.Explain.Signals
		switch {
		case sig.HasDrivenTableFullScan,
			sig.HasDependentSubquery,
			sig.HasRangeCheckedForEachRecord,
			sig.HasFullTableScan && in.Explain.EstimatedScanRows >= rules.Thresholds.SmallTableRows,
			sig.HasFullIndexScanWithLookup && in.Explain.EstimatedScanRows >= rules.Thresholds.HighScanRowsThreshold,
			in.Explain.EstimatedScanRows > maxJoin:
			explainPerfRisk = RiskHigh
		case sig.HasFullTableScan,
			sig.HasFullIndexScanWithLookup,
			sig.HasJoinBuffer,
			sig.HasUsingFilesort,
			sig.HasUsingTemporary,
			sig.HasUnusedPossibleKeys:
			explainPerfRisk = RiskMedium
		default:
			explainPerfRisk = RiskLow
		}
	}

	staticPerfRisk := RiskNone
	complianceRisk := RiskNone
	correctnessRisk := RiskNone
	for _, f := range findings {
		switch f.Category {
		case CategoryPerformance:
			staticPerfRisk = maxRisk(staticPerfRisk, f.Severity)
		case CategoryCompliance:
			complianceRisk = maxRisk(complianceRisk, f.Severity)
		case CategoryCorrectness:
			correctnessRisk = maxRisk(correctnessRisk, f.Severity)
		}
	}

	rawPerfRisk := maxRisk(explainPerfRisk, staticPerfRisk)
	adjustedExplainPerfRisk := explainPerfRisk

	// 5-Guard Small-Table Downgrade (Spec §3.4.4)
	if in.Explain.Supported && (explainPerfRisk == RiskHigh || explainPerfRisk == RiskMedium) {
		if ok, reason := checkSmallTableDowngrade(in, rules.Thresholds); ok {
			adjustedExplainPerfRisk = RiskLow
			calibrations = append(calibrations, Calibration{
				Type:    "small_table_downgrade",
				Message: reason,
			})
		}
	}

	// Production false-positive distinction (Spec §3.4.4)
	if in.Explain.Supported && strings.EqualFold(in.TargetScale, "production") {
		if msg := detectProdSmallTableCostModelHint(in, rules.Thresholds); msg != "" {
			calibrations = append(calibrations, Calibration{
				Type:    "small_table_cost_model_hint",
				Message: msg,
			})
		}
	}

	perfRisk := maxRisk(adjustedExplainPerfRisk, staticPerfRisk)
	downgradedFrom := ""
	if riskRank(perfRisk) < riskRank(rawPerfRisk) {
		downgradedFrom = rawPerfRisk
	}

	riskLevel := maxRisk(perfRisk, maxRisk(complianceRisk, correctnessRisk))
	exceedsBudget := in.Explain.Supported && in.Explain.EstimatedScanRows > maxJoin

	confidence := ConfidenceStaticOnly
	if !offline {
		if in.Explain.Supported && !in.MetadataTruncated && !in.TablesLimitExceeded && !in.MetadataIncomplete {
			confidence = ConfidenceVerified
		} else {
			confidence = ConfidencePartial
		}
	}

	summary := buildRiskSummary(in.Mode, riskLevel, perfRisk, complianceRisk, correctnessRisk, len(findings), in.Explain.EstimatedScanRows, in.Explain.Supported)

	return &AnalyzeReport{
		OK:                     true,
		Mode:                   in.Mode,
		Confidence:             confidence,
		ServerID:               in.ServerID,
		ServerEnv:              in.ServerEnv,
		Database:               in.Database,
		Engine:                 in.Engine,
		Version:                in.Version,
		RiskLevel:              riskLevel,
		PerformanceRisk:        perfRisk,
		ExplainPerformanceRisk: explainPerfRisk,
		StaticPerformanceRisk:  staticPerfRisk,
		DowngradedFrom:         downgradedFrom,
		ComplianceRisk:         complianceRisk,
		CorrectnessRisk:        correctnessRisk,
		RiskSummary:            summary,
		ExceedsQueryBudget:     exceedsBudget,
		StaticFindings:         findings,
		Explain:                in.Explain,
		Tables:                 tables,
		Calibrations:           calibrations,
		Limitations:            limitations,
		RulesProfile:           rules.Profile,
	}
}

func resolveExplainRowTable(parsed *ParsedSQL, tables []TableMeta, expTable string) (TableMeta, bool) {
	if expTable == "" || (strings.HasPrefix(expTable, "<") && strings.HasSuffix(expTable, ">")) {
		return TableMeta{}, false
	}
	key := strings.ToLower(expTable)
	byKey := make(map[string]TableMeta, len(tables))
	for _, t := range tables {
		byKey[strings.ToLower(t.Database)+"\x00"+strings.ToLower(t.Table)] = t
	}
	if parsed != nil {
		if parsed.AmbiguousAliases[key] {
			return TableMeta{}, false
		}
		if ref, ok := parsed.AliasMap[key]; ok {
			if tm, found := byKey[strings.ToLower(ref.Schema)+"\x00"+strings.ToLower(ref.Table)]; found {
				return tm, true
			}
			return TableMeta{}, false
		}
	}
	var matched []TableMeta
	for _, t := range tables {
		if strings.EqualFold(t.Table, expTable) {
			matched = append(matched, t)
		}
	}
	if len(matched) == 1 {
		return matched[0], true
	}
	return TableMeta{}, false
}

func checkSmallTableDowngrade(in EvaluateInput, th Thresholds) (bool, string) {
	// Guard 1: targetScale != "production"
	if strings.EqualFold(in.TargetScale, "production") {
		return false, ""
	}
	// Guard 2: all tables are BASE TABLE, all non-synthetic EXPLAIN tables resolve unambiguously, and metadata complete
	if len(in.Tables) == 0 || in.MetadataTruncated || in.TablesLimitExceeded || in.MetadataIncomplete {
		return false, ""
	}
	for _, t := range in.Tables {
		if strings.ToUpper(strings.TrimSpace(t.TableType)) != "BASE TABLE" {
			return false, ""
		}
		// Guard 3 & 4 per table: EstimatedRows & DataBytes & stale stats
		if t.EstimatedRows == nil || *t.EstimatedRows >= th.SmallTableRows {
			return false, ""
		}
		if t.DataBytes == nil || *t.DataBytes >= th.SmallTableMaxDataBytes {
			return false, ""
		}
		if *t.EstimatedRows == 0 && *t.DataBytes > 64*1024 {
			return false, ""
		}
	}
	if in.Explain.EstimatedScanRows >= th.SmallTableRows {
		return false, ""
	}
	for _, r := range in.Explain.Rows {
		tbl := strings.TrimSpace(strVal(r.Table))
		if tbl != "" && !(strings.HasPrefix(tbl, "<") && strings.HasSuffix(tbl, ">")) {
			tm, ok := resolveExplainRowTable(in.Parsed, in.Tables, tbl)
			if !ok || strings.ToUpper(strings.TrimSpace(tm.TableType)) != "BASE TABLE" {
				return false, ""
			}
			if r.Rows != nil && tm.EstimatedRows != nil {
				m := *tm.EstimatedRows
				if *r.Rows > m {
					m = *r.Rows
				}
				if m >= th.SmallTableRows {
					return false, ""
				}
			}
		}
		// Guard 5: !any(row.IsDriven && row.Type == "ALL" && row.PossibleKeys == nil)
		if r.IsDriven && strings.EqualFold(strings.TrimSpace(strVal(r.Type)), "ALL") && strings.TrimSpace(strVal(r.PossibleKeys)) == "" {
			return false, ""
		}
	}
	return true, fmt.Sprintf("涉及基表均为小表（行数 < %d 且数据量 < %d bytes），EXPLAIN 性能风险已校准降级为 low", th.SmallTableRows, th.SmallTableMaxDataBytes)
}

func detectProdSmallTableCostModelHint(in EvaluateInput, th Thresholds) string {
	if len(in.Tables) == 0 || in.MetadataIncomplete {
		return ""
	}
	for _, r := range in.Explain.Rows {
		typ := strings.ToUpper(strings.TrimSpace(strVal(r.Type)))
		if typ == "ALL" && strings.TrimSpace(strVal(r.Key)) == "" && strings.TrimSpace(strVal(r.PossibleKeys)) != "" {
			tm, ok := resolveExplainRowTable(in.Parsed, in.Tables, strings.TrimSpace(strVal(r.Table)))
			if ok && tm.EstimatedRows != nil && *tm.EstimatedRows < th.SmallTableRows && tm.DataBytes != nil && *tm.DataBytes < th.SmallTableMaxDataBytes {
				return fmt.Sprintf("targetScale=production：表 %s 当前为小表，优化器因成本模型弃用候选索引（possible_keys=%s），非结构性缺索引；请结合线上数据量级评估", tm.Table, strVal(r.PossibleKeys))
			}
		}
	}
	return ""
}

func detectLowSelectivityCalibrations(parsed *ParsedSQL, tables []TableMeta, exp ExplainPlan, th Thresholds) []Calibration {
	var out []Calibration
	seen := make(map[string]bool)
	for _, r := range exp.Rows {
		typ := strings.ToLower(strings.TrimSpace(strVal(r.Type)))
		if typ != "ref" && typ != "range" && typ != "ref_or_null" && typ != "index_merge" {
			continue
		}
		keyStr := strings.TrimSpace(strVal(r.Key))
		if keyStr == "" || r.Rows == nil || *r.Rows < th.SmallTableRows {
			continue
		}
		tm, ok := resolveExplainRowTable(parsed, tables, strings.TrimSpace(strVal(r.Table)))
		if !ok || tm.EstimatedRows == nil || *tm.EstimatedRows < th.SmallTableRows || *tm.EstimatedRows <= 0 {
			continue
		}
		if float64(*r.Rows)/float64(*tm.EstimatedRows) < 0.2 {
			continue
		}
		var usedKeys []string
		if typ == "index_merge" {
			for _, part := range strings.Split(keyStr, ",") {
				if p := strings.TrimSpace(part); p != "" {
					usedKeys = append(usedKeys, p)
				}
			}
		} else {
			usedKeys = []string{keyStr}
		}
		for _, idx := range tm.Indexes {
			matched := false
			for _, uk := range usedKeys {
				if strings.EqualFold(idx.Name, uk) {
					matched = true
					break
				}
			}
			if !matched || len(idx.ColumnCardinalities) == 0 || idx.ColumnCardinalities[0] == nil {
				continue
			}
			sel := float64(*idx.ColumnCardinalities[0]) / float64(*tm.EstimatedRows)
			if sel > 1.0 {
				sel = 1.0
			}
			if sel < th.LowSelectivityThreshold {
				ck := strings.ToLower(tm.Table + "." + idx.Name)
				if !seen[ck] {
					seen[ck] = true
					out = append(out, Calibration{
						Type:    "low_selectivity_index",
						Message: fmt.Sprintf("表 %s 选中的索引 %s 首列区分度较低（选择性 %.4f < %.4f），且扫描行数占比 >= 20%%，可能存在大量回表开销", tm.Table, idx.Name, sel, th.LowSelectivityThreshold),
					})
				}
			}
		}
	}
	return out
}

func buildRiskSummary(mode, riskLevel, perf, comp, corr string, findingCount int, estScan int64, explainSupported bool) string {
	if explainSupported {
		return fmt.Sprintf("mode=%s, risk=%s (performance=%s, compliance=%s, correctness=%s), findings=%d, estimatedScanRows=%d",
			mode, riskLevel, perf, comp, corr, findingCount, estScan)
	}
	return fmt.Sprintf("mode=%s, risk=%s (performance=%s, compliance=%s, correctness=%s), findings=%d",
		mode, riskLevel, perf, comp, corr, findingCount)
}
