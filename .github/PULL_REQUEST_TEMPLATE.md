## Summary

<!-- Describe what this PR changes and why. -->

Fixes #

## Type of Change

- [ ] Bug fix (`fix:`)
- [ ] New feature (`feat:`)
- [ ] Documentation (`docs:`)
- [ ] Refactor / chore / CI (`chore:`, `ci:`, `refactor:`)

## Architectural Invariants Checklist

Please verify all applicable invariants from [CONTRIBUTING.md](https://github.com/lliangcol/agent-db-tool/blob/main/CONTRIBUTING.md):

- [ ] `internal/dbcore` does NOT import `internal/store`, `sqlite`, `adminui`, or `viz`.
- [ ] `internal/sqlanalyze` remains stdlib-only (no `database/sql`, no internal repo packages, no third-party deps).
- [ ] `internal/adminui`, `internal/mcp`, and `cmd/agent-db` route all state-changing `Store` writes through `internal/engine.Executor`.
- [ ] All `appendAuditTx` calls inside `internal/store` go through `withAuditedTx`.
- [ ] No credentials, `.env` files, or local `.db` state files are committed.

## Verification

- [ ] `gofmt -l .` returns empty
- [ ] `go vet ./...` passes
- [ ] `node --check internal/adminui/static/app.js` & `report.js` & `node --test internal/adminui/static/app_test.mjs` pass
- [ ] `go test -v -count=1 ./...` passes
