package viz

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lliangcol/agent-db-tool/internal/apperr"
)

func TestIsSensitiveColumnBoundaries(t *testing.T) {
	sensitive := []string{
		"mobile", "mobile_no", "mobileNo", "phoneNumber", "tel", "email", "ip", "ipAddr", "ip_address",
		"address", "realName", "nick_name", "nickname", "credit_card", "card_no", "bank_card",
		"idCard", "id_no", "ssn", "cookie", "jwt", "token", "secret", "password", "passwd", "pwd", "salt",
		"apiKey", "access_key", "secret_key", "privateKey", "public_key", "app_key", "sign_key",
		"enc_key", "encrypt_key", "session_key", "auth_key", "master_key", "client_key",
		"openid", "union_id", "unionid", "auth_code", "third_part_id", "third_party_id", "headImgUrl",
	}
	for _, col := range sensitive {
		if !IsSensitiveColumn(col) {
			t.Errorf("expected %q to be sensitive", col)
		}
	}

	nonSensitive := []string{
		"ship", "zip", "zip_code", "ship_status", "primary_key", "order_key", "create_time", "pay_state", "client_group_id",
	}
	for _, col := range nonSensitive {
		if IsSensitiveColumn(col) {
			t.Errorf("expected %q NOT to be sensitive", col)
		}
	}
}

func TestBuildReportFullPipelineAndSecurity(t *testing.T) {
	boolTrue := true
	spec := ViewSpec{
		Title:       "链路排查",
		SummaryNote: "订单核对",
		Timezone:    "Asia/Shanghai",
		MaxRows:     500,
		Redact:      &boolTrue,
		Links: []LinkSpec{
			{From: "orders", FromCol: "id", To: "journals", ToCol: "order_id", Cardinality: "1:N", FlagMissing: true},
		},
		AnomalyRules: []AnomalyRule{
			{Dataset: "orders", Col: "pay_state", Op: "in", Values: []any{int64(0), int64(3)}, Severity: "error", Label: "未支付"},
		},
		FoldRules: []FoldRule{
			{Dataset: "orders", GroupBy: []string{"pay_state"}, MinCount: 2, LabelTemplate: "{count} 笔折叠"},
		},
		Dicts: map[string]map[string]string{
			"orders.pay_state": {"0": "未支付", "1": "已支付"},
		},
	}

	binPayload := base64.StdEncoding.EncodeToString([]byte("hello-binary"))
	hugeText := strings.Repeat("a", MaxCellBytes+100)

	in := BuildInput{
		Spec:   spec,
		Redact: true,
		Now:    time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC),
		Datasets: []DatasetInput{
			{
				Source: DatasetSource{
					Alias:   "orders",
					Table:   "order.order_info",
					TimeCol: "created_at",
					PK:      "id",
					Columns: []ColumnMeta{
						{Name: "id", Type: "BIGINT"},
						{Name: "pay_state", Type: "TINYINT"},
						{Name: "order_amount", Type: "DECIMAL"},
						{Name: "created_at", Type: "DATETIME"},
						{Name: "mobileNo", Type: "VARCHAR"},
						{Name: "raw_blob", Type: "BLOB"},
						{Name: "note", Type: "TEXT"},
					},
					Rows: [][]any{
						{int64(464472639228391424), int64(1), "100.50", "2026-12-17 16:48:27", "13812345678", binPayload, hugeText},
						{int64(464472639228391425), int64(0), "50.00", "1970-01-01 08:00:00", "13987654321", nil, "ok"},
						{int64(464472639228391426), int64(0), "25.00", nil, "13700001111", nil, "</script><img src=x onerror=alert(1)>"},
						{int64(464472639228391427), nil, "10.00", "0000-00-00 00:00:00", nil, nil, "null-state"},
					},
				},
			},
			{
				Source: DatasetSource{
					Alias: "journals",
					Table: "order.journal",
					Columns: []ColumnMeta{
						{Name: "id", Type: "BIGINT"},
						{Name: "order_id", Type: "BIGINT"},
					},
					Rows: [][]any{
						{"1", "464472639228391424"},
						{"2", nil},
						{"3", ""},
					},
				},
			},
		},
	}

	c, err := BuildReport(in)
	if err != nil {
		t.Fatalf("BuildReport failed: %v", err)
	}
	// 64-bit snowflake IDs converted to string
	if got, ok := c.Datasets[0].Rows[0][0].(string); !ok || got != "464472639228391424" {
		t.Fatalf("expected 64-bit int stringification, got %T %v", c.Datasets[0].Rows[0][0], c.Datasets[0].Rows[0][0])
	}
	// Mobile masked
	if got := c.Datasets[0].Rows[0][4]; got != "138****5678" {
		t.Fatalf("expected masked mobile, got %v", got)
	}
	// Binary formatted
	if got := c.Datasets[0].Rows[0][5]; got != "[binary 12 bytes]" {
		t.Fatalf("expected binary summary, got %v", got)
	}
	// Huge cell truncated
	if got := fmtStr(c.Datasets[0].Rows[0][6]); !strings.HasSuffix(got, "…[truncated]") {
		t.Fatalf("expected truncated text, got len=%d", len(got))
	}
	// NIL never matches ne/in, so row 3 (pay_state=nil) must NOT be in anomalies
	if len(c.Anomalies) != 2 {
		t.Fatalf("expected 2 anomalies (excluding nil), got %d: %+v", len(c.Anomalies), c.Anomalies)
	}
	// Folded groups
	if len(c.FoldedGroups) != 1 || c.FoldedGroups[0].Count != 2 || c.FoldedGroups[0].Label != "2 笔折叠" {
		t.Fatalf("unexpected foldedGroups: %+v", c.FoldedGroups)
	}
	// Timeline: 1 valid, 3 unscheduled (sentinel/null)
	if !c.Timeline.Enabled || len(c.Timeline.Events) != 1 || len(c.Timeline.UnscheduledEvents) != 3 {
		t.Fatalf("unexpected timeline: valid=%d unsched=%d", len(c.Timeline.Events), len(c.Timeline.UnscheduledEvents))
	}
	// DiffMatrix: 3 missing keys (rows 1, 2, 3); NULL/"" in journals excluded from join index
	if len(c.DiffMatrices) != 1 || c.DiffMatrices[0].MissingCount != 3 || c.Datasets[1].NullKeyRows != 2 {
		t.Fatalf("unexpected diff/nullKeyRows: diff=%+v nullKeyRows=%d", c.DiffMatrices, c.Datasets[1].NullKeyRows)
	}
	// Stats: pay_state is dim, order_amount is measure, mobileNo excluded
	if !c.Stats.Enabled || len(c.Stats.Measures) != 1 {
		t.Fatalf("unexpected stats: %+v", c.Stats)
	}
	if sum := c.Stats.Measures[0].ByDimension["pay_state"]["0"]; sum != 75.0 {
		t.Fatalf("expected measure sum 75 for pay_state=0, got %v", sum)
	}

	// RenderHTML XSS check
	htmlBytes, err := RenderHTML(c)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	if len(reportTemplateHTML) >= 40*1024 {
		t.Fatalf("embedded template exceeds 40KB: %d", len(reportTemplateHTML))
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "<title>agent-db-tool Report</title>") {
		t.Fatalf("missing static title")
	}
	// Extract JSON block and ensure no unescaped </script
	start := strings.Index(htmlStr, `<script id="report-data" type="application/json">`)
	end := strings.Index(htmlStr[start:], `</script>`)
	jsonBlock := htmlStr[start+len(`<script id="report-data" type="application/json">`) : start+end]
	if strings.Contains(strings.ToLower(jsonBlock), "</script") {
		t.Fatalf("unescaped </script found in JSON block")
	}
}

func TestAntiFalsePositiveTruncationAndL2SameServer(t *testing.T) {
	// Upstream truncated child -> partial_unverifiable
	c, err := BuildReport(BuildInput{
		Spec: ViewSpec{
			Links: []LinkSpec{{From: "p", FromCol: "id", To: "c", ToCol: "pid", FlagMissing: true}},
		},
		Datasets: []DatasetInput{
			{Source: DatasetSource{Alias: "p", Columns: []ColumnMeta{{Name: "id", Type: "BIGINT"}}, Rows: [][]any{{int64(1)}}}},
			{Source: DatasetSource{Alias: "c", Columns: []ColumnMeta{{Name: "pid", Type: "BIGINT"}}, Rows: [][]any{}}, TruncatedUpstream: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Links[0].Completeness != "partial_unverifiable" || c.DiffMatrices[0].MissingCount != 0 {
		t.Fatalf("expected partial_unverifiable with 0 missing assertions, got %+v %+v", c.Links[0], c.DiffMatrices[0])
	}

	// L2 foreign key must ONLY match same non-empty ServerID
	c2, err := BuildReport(BuildInput{
		Spec: ViewSpec{},
		Datasets: []DatasetInput{
			{ServerID: "srv_a", Source: DatasetSource{Alias: "p", Table: "app.users", Columns: []ColumnMeta{{Name: "id", Type: "BIGINT"}}, Rows: [][]any{{int64(1)}}}},
			{ServerID: "srv_b", Source: DatasetSource{Alias: "c", Table: "app.orders", Columns: []ColumnMeta{{Name: "user_id", Type: "BIGINT"}}, Rows: [][]any{{int64(2)}}}},
		},
		ForeignKeys: []ForeignKey{
			{ServerID: "srv_b", Schema: "app", Table: "orders", ConstraintName: "fk_u", Columns: []string{"user_id"}, ReferencedSchema: "app", ReferencedTable: "users", ReferencedColumns: []string{"id"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(c2.Links) != 0 {
		t.Fatalf("expected 0 links across different ServerIDs, got %+v", c2.Links)
	}
}

func TestDuplicateColumnDisambiguationAnd8MBTrim(t *testing.T) {
	_, err := BuildReport(BuildInput{
		Spec: ViewSpec{
			AnomalyRules: []AnomalyRule{{Dataset: "d", Col: "id", Op: "eq", Values: []any{1}}},
		},
		Datasets: []DatasetInput{
			{Source: DatasetSource{Alias: "d", Columns: []ColumnMeta{{Name: "id", Type: "INT"}, {Name: "id", Type: "INT"}}, Rows: [][]any{{1, 2}}}},
		},
	})
	if apperr.AsAppError(err).Code != apperr.CodeInvalidArgument {
		t.Fatalf("expected INVALID_ARGUMENT for ambiguous duplicate column, got %v", err)
	}

	// 8MB cap test
	bigCell := strings.Repeat("x", MaxCellRunes)
	rows := make([][]any, 1800)
	for i := range rows {
		rows[i] = []any{int64(i), bigCell, bigCell, bigCell, bigCell, bigCell, bigCell}
	}
	c, err := BuildReport(BuildInput{
		Spec: ViewSpec{MaxRows: 2000},
		Datasets: []DatasetInput{
			{Source: DatasetSource{Alias: "big", Columns: []ColumnMeta{
				{Name: "id", Type: "INT"},
				{Name: "a", Type: "TEXT"}, {Name: "b", Type: "TEXT"},
				{Name: "c", Type: "TEXT"}, {Name: "d", Type: "TEXT"},
				{Name: "e", Type: "TEXT"}, {Name: "f", Type: "TEXT"},
			}, Rows: rows}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(c)
	if len(raw) > MaxReportJSONBytes || !c.Truncated {
		t.Fatalf("expected 8MB cap enforcement, got bytes=%d truncated=%v", len(raw), c.Truncated)
	}
}

func TestDecodeFromFileJSONAndZeroSpan(t *testing.T) {
	ds, err := DecodeFromFileJSON(bytes.NewBufferString(`{"alias":"t","columns":["id","ts"],"rows":[["9007199254740993","2026-12-17 12:00:00"]]}`))
	if err != nil || len(ds) != 1 || ds[0].Columns[0].Type != "VARCHAR" {
		t.Fatalf("DecodeFromFileJSON single failed: ds=%+v err=%v", ds, err)
	}
	c, err := BuildReport(BuildInput{
		Spec:     ViewSpec{},
		Datasets: []DatasetInput{{Source: DatasetSource{Alias: "t", TimeCol: "ts", Columns: ds[0].Columns, Rows: ds[0].Rows}}},
	})
	if err != nil || !c.Timeline.Enabled || len(c.Timeline.Events) != 1 {
		t.Fatalf("expected valid zero-span timeline, got %+v err=%v", c, err)
	}
}

func TestMaskValueCategoriesAndDerivedOutputRedaction(t *testing.T) {
	cases := []struct {
		col, in, want string
	}{
		{"email", "alice@example.com", "a***@example.com"},
		{"ipAddr", "10.20.30.40", "10.20.*.*"},
		{"realName", "张三丰", "张*丰"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.abc", "***"},
		{"headImgUrl", "https://cdn.example.com/a.png?token=secret", "https://cdn.example.com/a.png?***"},
		{"card_no", "6222021234567890", "6222****7890"},
		{"idCard", "110101199001011234", "1101****1234"},
	}
	for _, tc := range cases {
		if got := MaskValue(tc.col, tc.in); got != tc.want {
			t.Errorf("MaskValue(%q, %q) = %v, want %q", tc.col, tc.in, got, tc.want)
		}
	}

	c, err := BuildReport(BuildInput{
		Redact: true,
		Spec: ViewSpec{
			Links:        []LinkSpec{{From: "p", FromCol: "mobile", To: "c", ToCol: "mobile", FlagMissing: true}},
			AnomalyRules: []AnomalyRule{{Dataset: "p", Col: "mobile", Op: "eq", Values: []any{"13812345678"}, Severity: "error", Label: "bad"}},
			FoldRules:    []FoldRule{{Dataset: "p", GroupBy: []string{"mobile"}, MinCount: 2}},
		},
		Datasets: []DatasetInput{
			{
				Source: DatasetSource{
					Alias: "p", PK: "mobile", TimeCol: "ts",
					Columns: []ColumnMeta{
						{Name: "mobile", Type: "VARCHAR"},
						{Name: "card_no", Type: "BIGINT"},
						{Name: "secret_pin", Type: "INT"},
						{Name: "ts", Type: "DATETIME"},
					},
					Rows: [][]any{
						{"13812345678", int64(6222021234567890), int64(1234), "2026-12-17 12:00:00"},
						{"13812345678", int64(6222021234567891), int64(5678), "2026-12-17 12:01:00"},
					},
				},
			},
			{
				Source: DatasetSource{
					Alias:   "c",
					Columns: []ColumnMeta{{Name: "mobile", Type: "VARCHAR"}},
					Rows:    [][]any{{"13900000000"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.DiffMatrices[0].MissingKeys[0] != "***" {
		t.Fatalf("expected redacted missingKey, got %v", c.DiffMatrices[0].MissingKeys)
	}
	if c.Anomalies[0].Value != "138****5678" {
		t.Fatalf("expected redacted anomaly value, got %v", c.Anomalies[0].Value)
	}
	if !strings.Contains(c.FoldedGroups[0].GroupKey, "138****5678") {
		t.Fatalf("expected redacted foldedGroup groupKey, got %q", c.FoldedGroups[0].GroupKey)
	}
	if !strings.Contains(c.Timeline.Events[0].Label, "138****5678") {
		t.Fatalf("expected redacted timeline label, got %q", c.Timeline.Events[0].Label)
	}
	for _, dim := range c.Stats.Dimensions {
		if dim.Col == "mobile" || dim.Col == "card_no" || dim.Col == "secret_pin" {
			t.Fatalf("sensitive column %q leaked into stats.dimensions", dim.Col)
		}
	}
	for _, ms := range c.Stats.Measures {
		if ms.Col == "card_no" || ms.Col == "secret_pin" {
			t.Fatalf("sensitive column %q leaked into stats.measures", ms.Col)
		}
	}
}

func TestPrecomputedOverParentTruncAndInlineFullIndex(t *testing.T) {
	// 1. PrecomputedOver -> partial_unverifiable
	c1, err := BuildReport(BuildInput{
		Spec: ViewSpec{Links: []LinkSpec{{From: "p", FromCol: "id", To: "c", ToCol: "pid", FlagMissing: true}}},
		Datasets: []DatasetInput{
			{Source: DatasetSource{Alias: "p", Columns: []ColumnMeta{{Name: "id", Type: "INT"}}, Rows: [][]any{{int64(1)}}}},
			{
				Source:          DatasetSource{Alias: "c", Columns: []ColumnMeta{{Name: "pid", Type: "INT"}}, Rows: [][]any{}},
				PrecomputedKeys: map[string]map[string]struct{}{"pid": {}},
				PrecomputedOver: map[string]bool{"pid": true},
			},
		},
	})
	if err != nil || c1.Links[0].Completeness != "partial_unverifiable" {
		t.Fatalf("expected partial_unverifiable on PrecomputedOver, got %+v err=%v", c1, err)
	}

	// 2. Parent truncated with 1:1 -> partial_unverifiable
	c2, err := BuildReport(BuildInput{
		Spec: ViewSpec{Links: []LinkSpec{{From: "p", FromCol: "id", To: "c", ToCol: "pid", Cardinality: "1:1"}}},
		Datasets: []DatasetInput{
			{Source: DatasetSource{Alias: "p", Columns: []ColumnMeta{{Name: "id", Type: "INT"}}, Rows: [][]any{{int64(1)}}}, TotalRows: 50},
			{Source: DatasetSource{Alias: "c", Columns: []ColumnMeta{{Name: "pid", Type: "INT"}}, Rows: [][]any{{int64(1)}}}},
		},
	})
	if err != nil || c2.Links[0].Completeness != "partial_unverifiable" {
		t.Fatalf("expected partial_unverifiable on 1:1 truncated parent, got %+v err=%v", c2, err)
	}

	// 3. Inline child > maxRows must index full rows and NOT false-positive missing parent
	childRows := make([][]any, 15)
	for i := range childRows {
		childRows[i] = []any{int64(i + 1)}
	}
	c3, err := BuildReport(BuildInput{
		Spec: ViewSpec{MaxRows: 5, Links: []LinkSpec{{From: "p", FromCol: "id", To: "c", ToCol: "pid", FlagMissing: true}}},
		Datasets: []DatasetInput{
			{Source: DatasetSource{Alias: "p", Columns: []ColumnMeta{{Name: "id", Type: "INT"}}, Rows: [][]any{{int64(12)}}}},
			{Source: DatasetSource{Alias: "c", Columns: []ColumnMeta{{Name: "pid", Type: "INT"}}, Rows: childRows}},
		},
	})
	if err != nil || c3.Links[0].Completeness != "complete" || c3.DiffMatrices[0].MissingCount != 0 {
		t.Fatalf("expected inline full-index match without false-positive missing, got %+v err=%v", c3, err)
	}

	// 4. Composite key with NULL component excluded
	c4, err := BuildReport(BuildInput{
		Spec: ViewSpec{Links: []LinkSpec{{From: "p", FromCols: []string{"a", "b"}, To: "c", ToCols: []string{"a", "b"}, FlagMissing: true}}},
		Datasets: []DatasetInput{
			{Source: DatasetSource{Alias: "p", Columns: []ColumnMeta{{Name: "a", Type: "INT"}, {Name: "b", Type: "INT"}}, Rows: [][]any{{1, 2}, {3, nil}}}},
			{Source: DatasetSource{Alias: "c", Columns: []ColumnMeta{{Name: "a", Type: "INT"}, {Name: "b", Type: "INT"}}, Rows: [][]any{{1, 2}, {3, ""}}}},
		},
	})
	if err != nil || c4.DiffMatrices[0].MissingCount != 0 || c4.Datasets[0].NullKeyRows != 1 || c4.Datasets[1].NullKeyRows != 1 {
		t.Fatalf("expected composite null-component exclusion, got diff=%+v null0=%d null1=%d err=%v", c4.DiffMatrices, c4.Datasets[0].NullKeyRows, c4.Datasets[1].NullKeyRows, err)
	}
}

func Test8MBCapPrunesDanglingIndicesAndKeepsWarning(t *testing.T) {
	bigCell := strings.Repeat("x", MaxCellRunes)
	rows := make([][]any, 1800)
	for i := range rows {
		rows[i] = []any{int64(i), "2026-12-17 12:00:00", bigCell, bigCell, bigCell, bigCell, bigCell, bigCell}
	}
	c, err := BuildReport(BuildInput{
		Spec: ViewSpec{
			MaxRows:      2000,
			Links:        []LinkSpec{{From: "big", FromCol: "id", To: "other", ToCol: "bid", FlagMissing: true}},
			AnomalyRules: []AnomalyRule{{Dataset: "big", Col: "a", Op: "eq", Values: []any{bigCell}, Severity: "warn", Label: "big"}},
			FoldRules:    []FoldRule{{Dataset: "big", GroupBy: []string{"a"}, MinCount: 2}},
		},
		Datasets: []DatasetInput{
			{Source: DatasetSource{Alias: "big", TimeCol: "ts", Columns: []ColumnMeta{
				{Name: "id", Type: "INT"}, {Name: "ts", Type: "DATETIME"},
				{Name: "a", Type: "TEXT"}, {Name: "b", Type: "TEXT"},
				{Name: "c", Type: "TEXT"}, {Name: "d", Type: "TEXT"},
				{Name: "e", Type: "TEXT"}, {Name: "f", Type: "TEXT"},
			}, Rows: rows}},
			{Source: DatasetSource{Alias: "other", Columns: []ColumnMeta{{Name: "bid", Type: "INT"}}, Rows: [][]any{}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(c)
	if len(raw) > MaxReportJSONBytes || !c.Truncated {
		t.Fatalf("expected <= 8MB and Truncated=true, got bytes=%d", len(raw))
	}
	if len(c.Warnings) == 0 {
		t.Fatalf("expected 8MB truncation warning in contract.Warnings")
	}
	n := len(c.Datasets[0].Rows)
	for _, a := range c.Anomalies {
		if a.RowIndex < 0 || a.RowIndex >= n {
			t.Fatalf("dangling anomaly rowIndex %d >= %d", a.RowIndex, n)
		}
	}
	for _, ev := range c.Timeline.Events {
		if ev.RowIndex < 0 || ev.RowIndex >= n {
			t.Fatalf("dangling timeline rowIndex %d >= %d", ev.RowIndex, n)
		}
	}
	for _, dm := range c.DiffMatrices {
		for _, idx := range dm.SampleRowIndices {
			if idx < 0 || idx >= n {
				t.Fatalf("dangling diff sampleRowIndex %d >= %d", idx, n)
			}
		}
	}
}

func TestNonFiniteFloatIgnoredInStats(t *testing.T) {
	c, err := BuildReport(BuildInput{
		Datasets: []DatasetInput{{
			Source: DatasetSource{
				Alias: "m",
				Columns: []ColumnMeta{
					{Name: "cat", Type: "VARCHAR"},
					{Name: "amt", Type: "DOUBLE"},
				},
				Rows: [][]any{
					{"A", "NaN"},
					{"A", "Inf"},
					{"A", "12.5"},
				},
			},
		}},
	})
	if err != nil || c.Truncated {
		t.Fatalf("unexpected error or false truncation: err=%v truncated=%v", err, c.Truncated)
	}
	if len(c.Stats.Measures) != 1 || c.Stats.Measures[0].ByDimension["cat"]["A"] != 12.5 {
		t.Fatalf("expected non-finite floats skipped and sum=12.5, got %+v", c.Stats.Measures)
	}
}

func fmtStr(v any) string {
	s, _ := v.(string)
	return s
}
