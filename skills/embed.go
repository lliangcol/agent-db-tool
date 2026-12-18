package skills

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"sort"
)

//go:embed database-access/SKILL.md
var DatabaseAccessSkillMD []byte

//go:embed sql-tuning/SKILL.md
var SQLTuningSkillMD []byte

type SkillBundle struct {
	Name    string
	Content []byte
	SHA256  string
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// EmbeddedSkills returns all built-in skill bundles sorted ascending by Name.
func EmbeddedSkills() []SkillBundle {
	bundles := []SkillBundle{
		{Name: "database-access", Content: DatabaseAccessSkillMD, SHA256: sha256Hex(DatabaseAccessSkillMD)},
		{Name: "sql-tuning", Content: SQLTuningSkillMD, SHA256: sha256Hex(SQLTuningSkillMD)},
	}
	sort.Slice(bundles, func(i, j int) bool {
		return bundles[i].Name < bundles[j].Name
	})
	return bundles
}

// BundleSHA256 returns a deterministic aggregate SHA-256 across all embedded skills.
func BundleSHA256() string {
	h := sha256.New()
	for _, b := range EmbeddedSkills() {
		h.Write([]byte(b.Name))
		h.Write([]byte{0})
		h.Write([]byte(b.SHA256))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}
