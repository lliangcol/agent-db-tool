package viz

import (
	"encoding/json"
	"strings"
	"testing"
)

func FuzzRenderHTMLReport(f *testing.F) {
	f.Add("Report </script><img src=x onerror=alert(1)>", "note \u2028 \u2029 \x00", "</SCRIPT><svg onload=alert(1)>", "13812345678")
	f.Add("normal", "summary", "9007199254740993", "hello")
	f.Fuzz(func(t *testing.T, title, note, cell, mobile string) {
		if len(title) > 1000 || len(note) > 8000 || len(cell) > 8000 || len(mobile) > 500 {
			return
		}
		c, err := BuildReport(BuildInput{
			Spec: ViewSpec{
				Title:       truncateUTF8(title, 200),
				SummaryNote: truncateUTF8(note, 2000),
			},
			Redact: true,
			Datasets: []DatasetInput{
				{
					Source: DatasetSource{
						Alias:   "ds_0",
						Columns: []ColumnMeta{{Name: "val", Type: "VARCHAR"}, {Name: "mobile", Type: "VARCHAR"}},
						Rows:    [][]any{{cell, mobile}},
					},
				},
			},
		})
		if err != nil {
			return
		}
		htmlBytes, err := RenderHTML(c)
		if err != nil {
			t.Fatalf("RenderHTML unexpected error: %v", err)
		}
		htmlStr := string(htmlBytes)
		const marker = `<script id="report-data" type="application/json">`
		idx := strings.Index(htmlStr, marker)
		if idx < 0 {
			t.Fatal("missing report-data script tag")
		}
		rest := htmlStr[idx+len(marker):]
		endIdx := strings.Index(rest, `</script>`)
		if endIdx < 0 {
			t.Fatal("missing closing script tag")
		}
		jsonPayload := rest[:endIdx]
		if strings.Contains(strings.ToLower(jsonPayload), "</script") {
			t.Fatalf("unescaped </script inside JSON payload")
		}
		if strings.Contains(jsonPayload, "\u2028") || strings.Contains(jsonPayload, "\u2029") {
			t.Fatalf("unescaped U+2028/U+2029 inside JSON payload")
		}
		var roundTrip ReportContract
		if err := json.Unmarshal([]byte(jsonPayload), &roundTrip); err != nil {
			t.Fatalf("JSON round-trip failed: %v", err)
		}
	})
}
