package viz

import (
	"fmt"
	"strings"
)

type resolvedDataset struct {
	alias             string
	table             string
	serverID          string
	env               string
	timeCol           string
	pk                string
	colIdx            ColumnIndex
	rawRows           [][]any
	fullRows          [][]any
	totalRows         int64
	truncatedUpstream bool
	precomputedKeys   map[string]map[string]struct{}
	precomputedOver   map[string]bool
	precomputedNulls  map[string]int
	sensitiveCols     map[int]string
}

type resolvedLink struct {
	spec         LinkSpec
	fromIdx      int
	toIdx        int
	fromColIdxs  []int
	toColIdxs    []int
	inferred     bool
	completeness string
	matched      int
	missingCount int
	missingKeys  []string
	sampleRows   []int
	fromNulls    int
	toNulls      int
}

// MergeRelationsConfig merges optional saved/file RelationsConfig into ViewSpec (ViewSpec takes precedence).
func MergeRelationsConfig(spec *ViewSpec, rel *RelationsConfig) {
	if spec == nil || rel == nil {
		return
	}
	if len(rel.Dicts) > 0 {
		if spec.Dicts == nil {
			spec.Dicts = make(map[string]map[string]string, len(rel.Dicts))
		}
		for k, v := range rel.Dicts {
			if _, exists := spec.Dicts[k]; !exists {
				cp := make(map[string]string, len(v))
				for dk, dv := range v {
					cp[dk] = dv
				}
				spec.Dicts[k] = cp
			}
		}
	}
	existingLinks := make(map[string]struct{}, len(spec.Links))
	for _, l := range spec.Links {
		existingLinks[linkSignature(l)] = struct{}{}
	}
	for _, l := range rel.Links {
		sig := linkSignature(l)
		if _, exists := existingLinks[sig]; !exists {
			spec.Links = append(spec.Links, l)
			existingLinks[sig] = struct{}{}
		}
	}
	existingFolds := make(map[string]struct{}, len(spec.FoldRules))
	for _, f := range spec.FoldRules {
		existingFolds[f.Dataset+"\x00"+strings.Join(f.GroupBy, ",")] = struct{}{}
	}
	for _, f := range rel.FoldRules {
		k := f.Dataset + "\x00" + strings.Join(f.GroupBy, ",")
		if _, exists := existingFolds[k]; !exists {
			spec.FoldRules = append(spec.FoldRules, f)
			existingFolds[k] = struct{}{}
		}
	}
}

func linkSignature(l LinkSpec) string {
	return l.From + ":" + strings.Join(l.EffectiveFromCols(), ",") + "->" + l.To + ":" + strings.Join(l.EffectiveToCols(), ",")
}

func stripSchema(tbl string) string {
	if idx := strings.LastIndexByte(tbl, '.'); idx >= 0 {
		return tbl[idx+1:]
	}
	return tbl
}

func splitSchemaTable(tbl string) (string, string) {
	if idx := strings.IndexByte(tbl, '.'); idx >= 0 {
		return tbl[:idx], tbl[idx+1:]
	}
	return "", tbl
}

func collectExactKeySet(ds *resolvedDataset, colIdxs []int) (keys map[string]struct{}, overflow bool, nullCnt int, usedFull bool) {
	if len(colIdxs) == 1 && ds.precomputedKeys != nil {
		colName := ds.colIdx.Columns[colIdxs[0]].DisplayName
		if set, ok := ds.precomputedKeys[colName]; ok {
			return set, ds.precomputedOver[colName], ds.precomputedNulls[colName], true
		}
	}
	rowsToScan := ds.fullRows
	if rowsToScan == nil {
		rowsToScan = ds.rawRows
	}
	usedFull = int64(len(rowsToScan)) >= ds.totalRows
	set := make(map[string]struct{})
	for _, row := range rowsToScan {
		k, ok := CompositeKey(row, colIdxs)
		if !ok {
			nullCnt++
			continue
		}
		if _, exists := set[k]; !exists {
			if len(set) >= MaxExactIndexKeys {
				overflow = true
				continue
			}
			set[k] = struct{}{}
		}
	}
	return set, overflow, nullCnt, usedFull
}

func discoverAndEvaluateLinks(datasets []*resolvedDataset, aliasToIdx map[string]int, explicit []LinkSpec, fks []ForeignKey, redact bool, addWarn func(string)) ([]resolvedLink, map[int]map[int]struct{}) {
	var out []resolvedLink
	seenSig := make(map[string]struct{})
	fkColsByDs := make(map[int]map[int]struct{})
	markFKCol := func(dsIdx, colIdx int) {
		if fkColsByDs[dsIdx] == nil {
			fkColsByDs[dsIdx] = make(map[int]struct{})
		}
		fkColsByDs[dsIdx][colIdx] = struct{}{}
	}

	// L1: explicit ViewSpec / relations links
	for _, l := range explicit {
		fIdx, okF := aliasToIdx[l.From]
		tIdx, okT := aliasToIdx[l.To]
		if !okF || !okT {
			continue
		}
		fCols := l.EffectiveFromCols()
		tCols := l.EffectiveToCols()
		fIdxs := make([]int, len(fCols))
		tIdxs := make([]int, len(tCols))
		for i, c := range fCols {
			ci, _ := datasets[fIdx].colIdx.Resolve(c)
			fIdxs[i] = ci
			markFKCol(fIdx, ci)
		}
		for i, c := range tCols {
			ci, _ := datasets[tIdx].colIdx.Resolve(c)
			tIdxs[i] = ci
			markFKCol(tIdx, ci)
		}
		sig := linkSignature(l)
		if _, dup := seenSig[sig]; dup {
			continue
		}
		seenSig[sig] = struct{}{}
		out = append(out, resolvedLink{
			spec: l, fromIdx: fIdx, toIdx: tIdx, fromColIdxs: fIdxs, toColIdxs: tIdxs, inferred: false,
		})
	}

	// L2: physical foreign keys (same non-empty ServerID only)
	for _, fk := range fks {
		if strings.TrimSpace(fk.ServerID) == "" || len(fk.Columns) == 0 || len(fk.Columns) != len(fk.ReferencedColumns) {
			continue
		}
		if len(fk.Columns) > 1 {
			addWarn(fmt.Sprintf("复合外键 %s (%s.%s) 仅在 ViewSpec.links 显式配置时参与关联", fk.ConstraintName, fk.Table, strings.Join(fk.Columns, ",")))
			continue
		}
		for toIdx, toDs := range datasets {
			if toDs.serverID != fk.ServerID || !tableMatches(toDs.table, fk.Schema, fk.Table) {
				continue
			}
			for fromIdx, fromDs := range datasets {
				if fromIdx == toIdx || fromDs.serverID != fk.ServerID || !tableMatches(fromDs.table, fk.ReferencedSchema, fk.ReferencedTable) {
					continue
				}
				fCi, fErr := fromDs.colIdx.Resolve(fk.ReferencedColumns[0])
				tCi, tErr := toDs.colIdx.Resolve(fk.Columns[0])
				if fErr != nil || tErr != nil {
					continue
				}
				ls := LinkSpec{
					From: fromDs.alias, FromCol: fk.ReferencedColumns[0],
					To: toDs.alias, ToCol: fk.Columns[0],
					Cardinality: "1:N",
				}
				sig := linkSignature(ls)
				if _, dup := seenSig[sig]; dup {
					continue
				}
				seenSig[sig] = struct{}{}
				markFKCol(fromIdx, fCi)
				markFKCol(toIdx, tCi)
				out = append(out, resolvedLink{
					spec: ls, fromIdx: fromIdx, toIdx: toIdx, fromColIdxs: []int{fCi}, toColIdxs: []int{tCi}, inferred: false,
				})
			}
		}
	}

	// L3: heuristic fallback when >= 2 datasets and no explicit/L2 link already connects the pair
	if len(out) == 0 && len(datasets) >= 2 {
		for fromIdx, fromDs := range datasets {
			idColIdx, err := fromDs.colIdx.Resolve("id")
			if err != nil {
				continue
			}
			fromBase := strings.ToLower(stripSchema(fromDs.table))
			if fromBase == "" {
				fromBase = strings.ToLower(fromDs.alias)
			}
			fromKeys, _, _, _ := collectExactKeySet(fromDs, []int{idColIdx})
			if len(fromKeys) == 0 {
				continue
			}
			for toIdx, toDs := range datasets {
				if fromIdx == toIdx {
					continue
				}
				for cIdx, col := range toDs.colIdx.Columns {
					lc := strings.ToLower(col.Name)
					if !strings.HasSuffix(lc, "_id") {
						continue
					}
					prefix := strings.TrimSuffix(lc, "_id")
					if fromBase != prefix && fromBase != prefix+"s" && !strings.HasPrefix(fromBase, prefix) {
						continue
					}
					toKeys, _, _, _ := collectExactKeySet(toDs, []int{cIdx})
					if !hasNonEmptyIntersection(fromKeys, toKeys) {
						continue
					}
					ls := LinkSpec{
						From: fromDs.alias, FromCol: "id",
						To: toDs.alias, ToCol: col.DisplayName,
						Cardinality: "1:N",
					}
					sig := linkSignature(ls)
					if _, dup := seenSig[sig]; dup {
						continue
					}
					seenSig[sig] = struct{}{}
					markFKCol(fromIdx, idColIdx)
					markFKCol(toIdx, cIdx)
					out = append(out, resolvedLink{
						spec: ls, fromIdx: fromIdx, toIdx: toIdx, fromColIdxs: []int{idColIdx}, toColIdxs: []int{cIdx}, inferred: true,
					})
				}
			}
		}
	}

	// Evaluate completeness, matches, and anti-false-positive missing keys
	for i := range out {
		rl := &out[i]
		fromDs := datasets[rl.fromIdx]
		toDs := datasets[rl.toIdx]

		toKeys, toOverflow, toNulls, toFull := collectExactKeySet(toDs, rl.toColIdxs)
		fromKeys, _, fromNulls, _ := collectExactKeySet(fromDs, rl.fromColIdxs)
		rl.fromNulls = fromNulls
		rl.toNulls = toNulls

		rl.completeness = "complete"
		if toDs.truncatedUpstream {
			rl.completeness = "partial_unverifiable"
			addWarn(fmt.Sprintf("数据集 %q 上游查询已截断，边 %s->%s 标为 partial_unverifiable（禁用断链断言）", toDs.alias, fromDs.alias, toDs.alias))
		} else if toOverflow {
			rl.completeness = "partial_unverifiable"
			addWarn(fmt.Sprintf("数据集 %q 唯一关联键超过 %d 上限，边 %s->%s 标为 partial_unverifiable", toDs.alias, MaxExactIndexKeys, fromDs.alias, toDs.alias))
		} else if !toFull {
			rl.completeness = "partial_unverifiable"
			addWarn(fmt.Sprintf("数据集 %q 未能完成全量关联键索引，边 %s->%s 标为 partial_unverifiable", toDs.alias, fromDs.alias, toDs.alias))
		} else if fromDs.totalRows > int64(len(fromDs.rawRows)) && (rl.spec.Cardinality == "1:1" || rl.spec.Cardinality == "N:1") {
			rl.completeness = "partial_unverifiable"
			addWarn(fmt.Sprintf("父表 %q 已截断，%s 边 %s->%s 标为 partial_unverifiable", fromDs.alias, rl.spec.Cardinality, fromDs.alias, toDs.alias))
		}

		matchedParents := make(map[string]struct{})
		for k := range fromKeys {
			if _, ok := toKeys[k]; ok {
				matchedParents[k] = struct{}{}
			}
		}
		rl.matched = len(matchedParents)

		if rl.completeness == "complete" {
			missingSet := make(map[string]struct{})
			for rIdx, row := range fromDs.rawRows {
				k, ok := CompositeKey(row, rl.fromColIdxs)
				if !ok {
					continue
				}
				if _, hit := toKeys[k]; !hit {
					rl.sampleRows = append(rl.sampleRows, rIdx)
					if _, seen := missingSet[k]; !seen {
						missingSet[k] = struct{}{}
						displayKey := k
						if redact && hasSensitiveCol(fromDs, rl.fromColIdxs) {
							displayKey = "***"
						}
						rl.missingKeys = append(rl.missingKeys, displayKey)
					}
				}
			}
			rl.missingCount = len(rl.missingKeys)
		}
	}
	return out, fkColsByDs
}

func hasSensitiveCol(ds *resolvedDataset, colIdxs []int) bool {
	for _, idx := range colIdxs {
		if _, ok := ds.sensitiveCols[idx]; ok {
			return true
		}
	}
	return false
}

func tableMatches(dsTable, schema, table string) bool {
	if dsTable == "" || table == "" {
		return false
	}
	dsSchema, dsTbl := splitSchemaTable(dsTable)
	if !strings.EqualFold(dsTbl, table) {
		return false
	}
	if dsSchema != "" && schema != "" {
		return strings.EqualFold(dsSchema, schema)
	}
	return true
}

func hasNonEmptyIntersection(a, b map[string]struct{}) bool {
	for k := range a {
		if _, ok := b[k]; ok {
			return true
		}
	}
	return false
}
