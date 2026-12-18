package skills

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestEmbeddedSkillBundles(t *testing.T) {
	bundles := EmbeddedSkills()
	if len(bundles) != 2 {
		t.Fatalf("expected 2 embedded skills, got %d", len(bundles))
	}
	if bundles[0].Name != "database-access" || bundles[1].Name != "sql-tuning" {
		t.Fatalf("expected sorted skills [database-access sql-tuning], got [%s %s]", bundles[0].Name, bundles[1].Name)
	}

	for _, b := range bundles {
		md := strings.ReplaceAll(string(b.Content), "\r\n", "\n")
		if strings.TrimSpace(md) == "" {
			t.Fatalf("%s SKILL.md must not be empty", b.Name)
		}
		if !strings.HasPrefix(md, "---\n") {
			t.Fatalf("%s SKILL.md must begin with YAML frontmatter", b.Name)
		}
		if len(b.SHA256) != 64 {
			t.Fatalf("%s expected 64-char hex sha256, got %q", b.Name, b.SHA256)
		}
	}

	dbMD := strings.ReplaceAll(string(DatabaseAccessSkillMD), "\r\n", "\n")
	for _, required := range []string{"interfaces", "db_query", "db_preview_write", "db_commit_write", "db_render_report"} {
		if !strings.Contains(dbMD, required) {
			t.Fatalf("expected database-access SKILL.md to document %q", required)
		}
	}

	tuneMD := strings.ReplaceAll(string(SQLTuningSkillMD), "\r\n", "\n")
	for _, required := range []string{"db_analyze_sql", "targetScale", "downgradedFrom", "possibleKeys", "Using index"} {
		if !strings.Contains(tuneMD, required) {
			t.Fatalf("expected sql-tuning SKILL.md to document %q", required)
		}
	}

	sha := BundleSHA256()
	if len(sha) != 64 {
		t.Fatalf("expected 64-char hex sha256, got %q", sha)
	}
	if _, err := hex.DecodeString(sha); err != nil {
		t.Fatalf("BundleSHA256 is not valid hex: %v", err)
	}
	if sha != BundleSHA256() {
		t.Fatal("BundleSHA256 must be deterministic")
	}
}
