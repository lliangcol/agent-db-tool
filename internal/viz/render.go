package viz

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

//go:embed embed/report.html
var reportTemplateHTML string

const jsonPlaceholder = "__AGENT_DB_REPORT_JSON__"

// MarshalSafeReportJSON marshals ReportContract with HTML escaping and JS line-separator escaping.
func MarshalSafeReportJSON(contract *ReportContract) (string, error) {
	if contract == nil {
		return "", apperr.New(apperr.CodeInvalidArgument, "ReportContract 不能为空", 2)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(true)
	if err := enc.Encode(contract); err != nil {
		return "", apperr.New(apperr.CodeInternalError, fmt.Sprintf("序列化报告数据失败: %v", err), 4)
	}
	s := strings.TrimRight(buf.String(), "\r\n")
	s = strings.ReplaceAll(s, "\u2028", `\u2028`)
	s = strings.ReplaceAll(s, "\u2029", `\u2029`)
	return s, nil
}

// RenderHTML renders a self-contained zero-external-dependency offline HTML report without template interpolation.
func RenderHTML(contract *ReportContract) ([]byte, error) {
	safeJSON, err := MarshalSafeReportJSON(contract)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(reportTemplateHTML, jsonPlaceholder) {
		return nil, apperr.New(apperr.CodeInternalError, "内置报告模板缺少数据占位符", 4)
	}
	out := strings.Replace(reportTemplateHTML, jsonPlaceholder, safeJSON, 1)
	return []byte(out), nil
}
