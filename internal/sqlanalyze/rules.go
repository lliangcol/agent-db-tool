package sqlanalyze

import (
	"encoding/json"
	"io"
	"math"
	"regexp"
	"strings"
)

var profileNameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

type ruleSpec struct {
	Category string
	Severity string
}

var builtinRules = map[string]ruleSpec{
	RuleNoSelectStar:             {Category: CategoryCompliance, Severity: RiskMedium},
	RuleLeadingWildcardLike:      {Category: CategoryPerformance, Severity: RiskHigh},
	RuleFuncOnFilterCol:          {Category: CategoryPerformance, Severity: RiskHigh},
	RuleOrAcrossColumns:          {Category: CategoryPerformance, Severity: RiskMedium},
	RuleUnboundedOrderBy:         {Category: CategoryPerformance, Severity: RiskLow},
	RuleDeepOffsetPagination:     {Category: CategoryPerformance, Severity: RiskHigh},
	RuleImplicitTypeCastSuspect:  {Category: CategoryPerformance, Severity: RiskHigh},
	RuleOrderByRand:              {Category: CategoryPerformance, Severity: RiskHigh},
	RuleCartesianJoinSuspect:     {Category: CategoryCorrectness, Severity: RiskHigh},
	RuleNotInSubquery:            {Category: CategoryCorrectness, Severity: RiskMedium},
	RuleUpdateDeleteWithoutWhere: {Category: CategoryCorrectness, Severity: RiskHigh},
}

// ValidateProfileName enforces ^[a-zA-Z0-9._-]{1,64}$ for rulesProfile.
func ValidateProfileName(profile string) error {
	if !profileNameRe.MatchString(profile) {
		return &RuleError{Kind: RuleErrInvalid, Message: "rulesProfile 格式非法，仅允许 1..64 位字母、数字、点、下划线与连字符"}
	}
	return nil
}

// KnownRuleIDs returns a copy of the built-in rule ID set.
func KnownRuleIDs() map[string]bool {
	out := make(map[string]bool, len(builtinRules))
	for k := range builtinRules {
		out[k] = true
	}
	return out
}

// DefaultRuleSet returns a fresh RuleSet initialized with Spec v6 defaults.
func DefaultRuleSet() *RuleSet {
	rules := make(map[string]RuleConfig, len(builtinRules))
	for id, spec := range builtinRules {
		rules[id] = RuleConfig{Enabled: true, Severity: spec.Severity}
	}
	return &RuleSet{
		Profile: "default",
		Rules:   rules,
		Thresholds: Thresholds{
			SmallTableRows:          10000,
			SmallTableMaxDataBytes:  4 * 1024 * 1024,
			HighScanRowsThreshold:   100000,
			DeepOffsetThreshold:     10000,
			LowSelectivityThreshold: 0.01,
		},
	}
}

type thresholdsPatch struct {
	SmallTableRows          *int64   `json:"smallTableRows,omitempty"`
	SmallTableMaxDataBytes  *int64   `json:"smallTableMaxDataBytes,omitempty"`
	HighScanRowsThreshold   *int64   `json:"highScanRowsThreshold,omitempty"`
	DeepOffsetThreshold     *int64   `json:"deepOffsetThreshold,omitempty"`
	LowSelectivityThreshold *float64 `json:"lowSelectivityThreshold,omitempty"`
}

type ruleOverridePatch struct {
	Enabled  *bool   `json:"enabled,omitempty"`
	Severity *string `json:"severity,omitempty"`
}

type profileDoc struct {
	Thresholds *thresholdsPatch             `json:"thresholds,omitempty"`
	Rules      map[string]ruleOverridePatch `json:"rules,omitempty"`
}

type ruleFileDoc struct {
	Thresholds *thresholdsPatch             `json:"thresholds,omitempty"`
	Rules      map[string]ruleOverridePatch `json:"rules,omitempty"`
	Profiles   map[string]profileDoc        `json:"profiles,omitempty"`
}

// DecodeRuleSet decodes a JSON rule configuration strictly without echoing file contents in errors.
func DecodeRuleSet(r io.Reader, profile string) (*RuleSet, error) {
	if profile != "" {
		if err := ValidateProfileName(profile); err != nil {
			return nil, err
		}
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var doc ruleFileDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, &RuleError{Kind: RuleErrInvalid, Message: "规则配置文件 JSON 解析失败或包含未知字段"}
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, &RuleError{Kind: RuleErrInvalid, Message: "规则配置文件存在多余的尾随 JSON 内容"}
	}

	rs := DefaultRuleSet()
	if err := applyRulePatch(rs, doc.Thresholds, doc.Rules); err != nil {
		return nil, err
	}
	for pName, pDoc := range doc.Profiles {
		if err := ValidateProfileName(pName); err != nil {
			return nil, err
		}
		if err := validateRulePatch(pDoc.Thresholds, pDoc.Rules); err != nil {
			return nil, err
		}
	}
	if defProf, ok := doc.Profiles["default"]; ok {
		if err := applyRulePatch(rs, defProf.Thresholds, defProf.Rules); err != nil {
			return nil, err
		}
	}
	if profile != "" && profile != "default" {
		pDoc, ok := doc.Profiles[profile]
		if !ok {
			return nil, &RuleError{Kind: RuleErrUnknownProfile, Message: "未找到指定的规则集 profile"}
		}
		if err := applyRulePatch(rs, pDoc.Thresholds, pDoc.Rules); err != nil {
			return nil, err
		}
		rs.Profile = profile
	} else {
		rs.Profile = "default"
	}
	return rs, nil
}

func validateRulePatch(tp *thresholdsPatch, rp map[string]ruleOverridePatch) error {
	if tp != nil {
		if tp.SmallTableRows != nil && (*tp.SmallTableRows < 1 || *tp.SmallTableRows > 10_000_000) {
			return &RuleError{Kind: RuleErrInvalid, Message: "smallTableRows 超出允许范围 (1..10000000)"}
		}
		if tp.SmallTableMaxDataBytes != nil && (*tp.SmallTableMaxDataBytes < 1024 || *tp.SmallTableMaxDataBytes > 100*1024*1024*1024) {
			return &RuleError{Kind: RuleErrInvalid, Message: "smallTableMaxDataBytes 超出允许范围"}
		}
		if tp.HighScanRowsThreshold != nil && (*tp.HighScanRowsThreshold < 1 || *tp.HighScanRowsThreshold > 1_000_000_000) {
			return &RuleError{Kind: RuleErrInvalid, Message: "highScanRowsThreshold 超出允许范围 (1..1000000000)"}
		}
		if tp.DeepOffsetThreshold != nil && (*tp.DeepOffsetThreshold < 1 || *tp.DeepOffsetThreshold > 100_000_000) {
			return &RuleError{Kind: RuleErrInvalid, Message: "deepOffsetThreshold 超出允许范围 (1..100000000)"}
		}
		if tp.LowSelectivityThreshold != nil {
			v := *tp.LowSelectivityThreshold
			if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v > 1.0 {
				return &RuleError{Kind: RuleErrInvalid, Message: "lowSelectivityThreshold 必须在 (0, 1.0] 范围内"}
			}
		}
	}
	for id, patch := range rp {
		if _, ok := builtinRules[id]; !ok {
			return &RuleError{Kind: RuleErrInvalid, Message: "规则配置包含未知 ruleId: " + id}
		}
		if patch.Severity != nil {
			s := strings.ToLower(strings.TrimSpace(*patch.Severity))
			if s != RiskLow && s != RiskMedium && s != RiskHigh {
				return &RuleError{Kind: RuleErrInvalid, Message: "规则 severity 仅允许 low / medium / high"}
			}
		}
	}
	return nil
}

func applyRulePatch(rs *RuleSet, tp *thresholdsPatch, rp map[string]ruleOverridePatch) error {
	if err := validateRulePatch(tp, rp); err != nil {
		return err
	}
	if tp != nil {
		if tp.SmallTableRows != nil {
			rs.Thresholds.SmallTableRows = *tp.SmallTableRows
		}
		if tp.SmallTableMaxDataBytes != nil {
			rs.Thresholds.SmallTableMaxDataBytes = *tp.SmallTableMaxDataBytes
		}
		if tp.HighScanRowsThreshold != nil {
			rs.Thresholds.HighScanRowsThreshold = *tp.HighScanRowsThreshold
		}
		if tp.DeepOffsetThreshold != nil {
			rs.Thresholds.DeepOffsetThreshold = *tp.DeepOffsetThreshold
		}
		if tp.LowSelectivityThreshold != nil {
			rs.Thresholds.LowSelectivityThreshold = *tp.LowSelectivityThreshold
		}
	}
	for id, patch := range rp {
		cfg := rs.Rules[id]
		if patch.Enabled != nil {
			cfg.Enabled = *patch.Enabled
		}
		if patch.Severity != nil {
			cfg.Severity = strings.ToLower(strings.TrimSpace(*patch.Severity))
		}
		rs.Rules[id] = cfg
	}
	return nil
}
