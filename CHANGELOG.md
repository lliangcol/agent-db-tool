# Changelog

All notable changes to `agent-db-tool` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Canonicalized repository module path and links to `github.com/lliangcol/agent-db-tool`.
- Added GitHub community health files (`CODE_OF_CONDUCT.md`, YAML Issue Forms, PR template, `CODEOWNERS`), Dependabot, CodeQL, and build provenance attestation.

## [2.1.0] - 2026-04-01

### Added
- Zero-CGO single-binary MySQL / MariaDB security gateway with embedded SQLite ledger (`modernc.org/sqlite`) and Web Admin UI.
- Defense-in-depth read-only isolation (`internal/guard` lexical guardrail + `internal/dbcore` `READ ONLY` transaction cage & `EXPLAIN` scan budget).
- Two-phase controlled writes (`db_preview_write` / `db_commit_write` and `exec --preview` / `exec --commit`) with optional `HUMAN_APPROVAL_REQUIRED` gate.
- Deterministic SQL tuning & static lint (`analyze` / `db_analyze_sql`), including offline `static_only` mode.
- Full (11 tools) and `--lite` (5 stateless read-only tools) MCP stdio server modes.
- OS-keyring credential isolation (`go-keyring`) and tamper-evident hash-chained SQLite audit ledger (`agent-db audit verify`).
- Offline redacted HTML report engine (`viz` / `db_render_report`).

[Unreleased]: https://github.com/lliangcol/agent-db-tool/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/lliangcol/agent-db-tool/releases/tag/v2.1.0
