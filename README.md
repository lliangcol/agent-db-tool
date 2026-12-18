# agent-db-tool

English | [简体中文](README.zh-CN.md)

[![CI](https://github.com/lliangcol/agent-db-tool/actions/workflows/ci.yml/badge.svg)](https://github.com/lliangcol/agent-db-tool/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lliangcol/agent-db-tool?sort=semver)](https://github.com/lliangcol/agent-db-tool/releases/latest)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](https://go.dev/)
[![Go Report Card](https://goreportcard.com/badge/github.com/lliangcol/agent-db-tool)](https://goreportcard.com/report/github.com/lliangcol/agent-db-tool)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Live Demo](https://img.shields.io/badge/Website-Live%20Demo-10b981)](https://lliangcol.github.io/agent-db-tool/)

A zero-CGO, single-binary **controlled MySQL / MariaDB access gateway** built for AI Agents and engineers.

It enforces defense-in-depth read-only isolation, two-phase controlled writes with human approval gates, OS-keyring credential isolation, and a tamper-evident local audit ledger—exposed over **CLI**, **MCP (Model Context Protocol)**, and a **local Web Admin UI**.

> **[Interactive Website & Live Demo](https://lliangcol.github.io/agent-db-tool/)** · **[Release Notes](CHANGELOG.md)** · **[Illustrated Guide (ZH)](docs/guide/README.md)**

---

## 60s Product Walkthrough

https://github.com/user-attachments/assets/fe7badec-a6ab-4804-94f2-0e4fa9658ff5

---

## Key Features

- **Zero-CGO Single Binary**: Cross-platform static binary (`CGO_ENABLED=0`) for Linux, macOS, and Windows with an embedded pure-Go SQLite ledger (`modernc.org/sqlite`) and embedded Admin UI assets.
- **Defense-in-Depth Read-Only Protection**:
  - Layer 1 (`internal/guard`): Lexical SQL guardrail rejecting multi-statements, DDL/DCL, `SELECT ... INTO`, and unbounded `UPDATE`/`DELETE` without `WHERE`.
  - Layer 2 (`internal/dbcore`): Database-side read-only transaction cage (`SET TRANSACTION READ ONLY` + `START TRANSACTION READ ONLY`) paired with least-privilege DB accounts (`config/provision-readonly-user.sql`) and `EXPLAIN` scan-budget checks.
- **Two-Phase Controlled Writes (Dev/Test Only)**:
  - `production` and `preproduction` environments are read-only by default.
  - Authorized `development`/`test` writes require **Step 1 (`db_preview_write` / `exec --preview`)** to freeze SQL + `EXPLAIN` plan into an `operationId`, followed by **Step 2 (`db_commit_write` / `exec --commit`)**—with optional mandatory human approval (`HUMAN_APPROVAL_REQUIRED`).
- **Deterministic SQL Tuning & Static Lint (`analyze` / `db_analyze_sql`)**: Combines real `EXPLAIN` plans and table/index statistics with deterministic static rules—plus an offline `static_only` mode when no database connection is specified.
- **OS Keyring Credential Isolation**: Passwords are stored in the OS credential store (Windows Credential Manager, macOS Keychain, Linux Secret Service) via `go-keyring` and automatically redacted from all errors, logs, and reports.
- **MCP Server (Full & `--lite` Modes)**:
  - **Full mode (`agent-db mcp`)**: 11 tools covering discovery, schema inspection, causal read queries, SQL tuning analysis, two-phase writes, operation status/paging/cancellation, and offline report rendering.
  - **Lite mode (`agent-db mcp --lite`)**: 5 stateless read-only tools (`db_list_servers`, `db_discover`, `db_inspect_table`, `db_query`, `db_analyze_sql`).
- **Offline Redacted HTML Reports**: Renders query results or inline datasets into self-contained, zero-external-link interactive HTML reports with automatic PII/secret redaction.
- **Tamper-Evident Audit Chain**: Every operation and state transition is recorded in a hash-chained SQLite audit log (`agent-db audit verify`).

---

## Why `agent-db-tool`?

| Capability | Raw DB MCP | Generic SQL Client | `agent-db-tool` |
| :--- | :--- | :--- | :--- |
| **Read-Only Isolation** | Prompt / regex only | Manual discipline | Lexical guard + DB `READ ONLY` tx cage + `EXPLAIN` scan budget |
| **Write Governance** | Direct execution or disabled | Direct execution | Two-phase `preview` -> `commit` with optional human approval gate |
| **Credential Storage** | Plaintext `.env` / JSON | Local config files | OS Keyring (`go-keyring`) + automatic output/report redaction |
| **Deployment** | Node / Python / Docker | Heavy desktop app | Single `CGO_ENABLED=0` static binary (CLI + MCP + Web Admin UI) |
| **Audit & Reports** | Plain logs | Export CSV/JSON | Hash-chained SQLite audit ledger + offline redacted HTML reports |

---

## Installation

### Option 1: `go install` (Go 1.26+)

```bash
go install github.com/lliangcol/agent-db-tool/cmd/agent-db@latest
```

> **Note:** Because `go.mod` uses the unversioned module path, `@latest` installs from the `main` branch rather than `v2.x` tags. For pinned `v2.x` release binaries with SHA-256 checksums and provenance attestations, use Option 2 (GitHub Releases).

### Option 2: Prebuilt Binaries

Download the archive for your OS/architecture from [GitHub Releases](https://github.com/lliangcol/agent-db-tool/releases) and place `agent-db` (or `agent-db.exe`) on your `PATH`.

### Option 3: Build from Source

**Linux / macOS (`bash`):**

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/agent-db ./cmd/agent-db
```

**Windows (`pwsh`):**

```powershell
$env:CGO_ENABLED = '0'
go build -trimpath '-ldflags=-s -w' -o bin/agent-db.exe ./cmd/agent-db
```

The repository also includes cross-platform wrapper scripts `bin/db` (Unix/macOS) and `bin/db.cmd` (Windows) that invoke the prebuilt binary if present or fall back to a temporary `go build` while preserving the caller's working directory.

---

## Quick Start

1. **Create a least-privilege database user** using [config/provision-readonly-user.sql](config/provision-readonly-user.sql) and prepare an env file based on [config/server.example.env](config/server.example.env).

2. **Import a server** (password is saved to the OS keyring):

```bash
# Linux / macOS
./bin/agent-db server add --from-env .local/server.env --alias shop-dev
```

```powershell
# Windows (pwsh)
.\bin\agent-db.exe server add --from-env .local\server.env --alias shop-dev
```

3. **Run a read-only query, SQL tuning analysis, or streaming export**:

```bash
./bin/agent-db query --server shop-dev --database app --file query.sql
./bin/agent-db analyze --server shop-dev --database app --file query.sql
./bin/agent-db analyze --file query.sql   # Offline static-only analysis
./bin/agent-db export --server shop-dev --database app --file query.sql --out out.csv --format csv
```

4. **Start the MCP server or local Web Admin UI**:

```bash
./bin/agent-db mcp          # Full 11-tool stdio MCP server
./bin/agent-db mcp --lite   # Stateless 5-tool read-only MCP server
./bin/agent-db ui           # Local Web Admin UI (127.0.0.1)
```

---

## MCP Client Integration

Configure your MCP client (e.g. Claude Desktop, Cursor, Antigravity, Codex) to launch `agent-db` over stdio:

```json
{
  "mcpServers": {
    "agent-db": {
      "command": "agent-db",
      "args": ["mcp"]
    }
  }
}
```

For strict stateless read-only environments, use `["mcp", "--lite"]`.

### Available MCP Tools

| Tool | Mode | Purpose |
| :--- | :--- | :--- |
| `db_list_servers` | Lite & Full | List configured MySQL/MariaDB servers (redacted, no passwords) |
| `db_discover` | Lite & Full | Probe engine version, validate least-privilege grants, refresh visible DB catalog |
| `db_inspect_table` | Lite & Full | Layered schema inspection (`detail=tables\|columns\|full` with indexes & foreign keys) |
| `db_query` | Lite & Full | Execute read-only SQL inside the transaction cage & `EXPLAIN` budget |
| `db_analyze_sql` | Lite & Full | Deterministic SQL tuning & static lint (online `EXPLAIN` + stats, or offline `static_only`) |
| `db_preview_write` | Full | Step 1 of controlled write (dev/test only): freeze SQL + `EXPLAIN` into `operationId` |
| `db_commit_write` | Full | Step 2 of controlled write: commit frozen `operationId` (enforces human approval if set) |
| `db_operation_status` | Full | Query authoritative operation state and receipt by `operationId` |
| `db_operation_page` | Full | Paginate stored query result sets |
| `db_operation_cancel` | Full | Cancel in-flight query/write (context cancel or `KILL QUERY`) |
| `db_render_report` | Full | Render query `operationIds` or inline datasets into redacted offline HTML reports |

---

## Testing & Verification Gates

```powershell
$env:CGO_ENABLED = '0'
gofmt -l .
go vet ./...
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

# Linux real MariaDB E2E + race detector:
# AGENT_DB_REQUIRE_MARIADB_E2E=1 go test -race -count=1 ./...
```

---

## Architecture & Documentation

- **Architecture Decision Records & Specs**:
  - [ADR-0001: Control Plane Convergence](docs/adr/ADR-0001-control-plane-convergence.md)
  - [ADR-0002: Threat Model & Audit Policy](docs/adr/ADR-0002-threat-model-and-audit-policy.md)
  - [ADR-0003: Store Tx Funnel & Split](docs/adr/ADR-0003-store-tx-funnel-and-split.md)
  - [SQL Tuning Analyzer Spec](docs/spec/sql-tuning-analyze.md)
- **Embedded Agent Skills**:
  - [database-access](skills/database-access/SKILL.md)
  - [sql-tuning](skills/sql-tuning/SKILL.md)
- **Illustrated User Guide (Chinese)**: [docs/guide/README.md](docs/guide/README.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Contributing Guide**: [CONTRIBUTING.md](CONTRIBUTING.md)

---

## Community & Support

- **Questions & Ideas**: [GitHub Discussions](https://github.com/lliangcol/agent-db-tool/discussions)
- **Bug Reports & Feature Requests**: [GitHub Issues](https://github.com/lliangcol/agent-db-tool/issues/new/choose)
- **Security Vulnerabilities**: Report privately via [GitHub Security Advisories](https://github.com/lliangcol/agent-db-tool/security/advisories/new)
- **Changelog & Releases**: [CHANGELOG.md](CHANGELOG.md) · [GitHub Releases](https://github.com/lliangcol/agent-db-tool/releases)

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
