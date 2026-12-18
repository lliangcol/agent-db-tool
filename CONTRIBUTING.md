# Contributing to `agent-db-tool`

Thank you for your interest in contributing to `agent-db-tool`!

## Prerequisites

- **Go 1.26+** (`CGO_ENABLED=0`)
- **Node.js 22+** (for Admin UI JS syntax and unit tests)
- **MariaDB** (optional locally; required for `AGENT_DB_REQUIRE_MARIADB_E2E=1` E2E tests)

## Architectural Invariants

Before modifying code, please review the Architecture Decision Records in `docs/adr/`:

1. **`dbcore` isolation** ([ADR-0001](docs/adr/ADR-0001-control-plane-convergence.md)): `internal/dbcore` must never import `internal/store`, `sqlite`, `adminui`, or `viz`.
2. **`sqlanalyze` zero-dependency isolation**: `internal/sqlanalyze` must remain stdlib-only (no `database/sql`, no internal repo packages, and no third-party dependencies).
3. **Engine write funnel** ([ADR-0001](docs/adr/ADR-0001-control-plane-convergence.md)): `internal/adminui`, `internal/mcp`, and `cmd/agent-db` must route all state-changing `Store` writes through `internal/engine.Executor`.
4. **Store audit transaction funnel** ([ADR-0003](docs/adr/ADR-0003-store-tx-funnel-and-split.md)): All `appendAuditTx` calls inside `internal/store` must go through `withAuditedTx` in `internal/store/store.go`.
5. **Threat model** ([ADR-0002](docs/adr/ADR-0002-threat-model-and-audit-policy.md)): Keep `internal/guard` focused on real agent-safety boundaries; do not add speculative complexity for out-of-scope local-root attackers.

## Local Verification Gates

All pull requests must pass the checks enforced in [.github/workflows/ci.yml](.github/workflows/ci.yml):

```bash
export CGO_ENABLED=0
gofmt -l .
go mod tidy && git diff --exit-code go.mod go.sum
go vet ./...
GOOS=darwin GOARCH=arm64 go vet ./...
node --check internal/adminui/static/app.js
node --check internal/adminui/static/report.js
node --test internal/adminui/static/app_test.mjs
go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...
go test -v -count=1 ./...
go test -fuzz=FuzzInspectSQL -fuzztime=5s ./internal/guard
go test -fuzz=FuzzAnalyzeSQL -fuzztime=5s ./internal/sqlanalyze
go test -fuzz=FuzzParseEnv -fuzztime=5s ./internal/secret
go test -fuzz=FuzzReadMCPMessage -fuzztime=5s ./internal/mcp
go test -fuzz=FuzzCheckGrantLine -fuzztime=5s ./internal/dbcore
go test -fuzz=FuzzRenderHTMLReport -fuzztime=5s ./internal/viz
```

If you have MariaDB installed locally, you can also run the full E2E suite with race detection:

```bash
AGENT_DB_REQUIRE_MARIADB_E2E=1 go test -race -count=1 ./...
```

## Pull Request Guidelines

- Keep changes focused and well-tested; preserve existing comments and docstrings unrelated to your change.
- Never commit `.env` files, credentials, certificates, or local `.db` state.
- Use clear, conventional commit messages (e.g., `feat:`, `fix:`, `docs:`, `test:`).
