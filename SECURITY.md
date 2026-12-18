# Security Policy

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a security issue in `agent-db-tool` (such as a guardrail + database-cage bypass, credential leakage, local Admin UI cross-origin access, or audit-chain tampering), please report it privately via **GitHub Security Advisories**:

- https://github.com/lliangcol/agent-db-tool/security/advisories/new

Please include:
1. A clear description of the vulnerability and affected component(s).
2. Minimal reproduction steps or a proof-of-concept (SQL, CLI flags, MCP payload, or HTTP request).
3. Your assessment of impact under our threat model below.

## Supported Versions

Security fixes are applied to the latest `2.x` release on the `main` branch.

| Version | Supported |
| :--- | :--- |
| `2.x` (`main`) | Yes |
| `< 2.0` | No |

## Threat Model & Defense-in-Depth Boundaries

As documented in [ADR-0002](docs/adr/ADR-0002-threat-model-and-audit-policy.md):

- **In-Scope**:
  - Preventing AI Agents / LLMs from executing accidental writes, DDL/DCL, cross-database access, or unbounded `UPDATE`/`DELETE` statements.
  - Preventing credential leakage in CLI output, MCP responses, logs, and exported HTML reports.
  - Blocking remote or cross-origin access to the local Admin UI and MCP stdio transport.
  - Preserving state-machine invariants and tamper-evident SQLite audit-chain integrity.
- **Defense-in-Depth**:
  - `internal/guard` is a first-layer lexical guardrail.
  - `internal/dbcore` enforces a database-side read-only transaction cage (`SET TRANSACTION READ ONLY` / `START TRANSACTION READ ONLY`) and expects least-privilege DB accounts provisioned per [config/provision-readonly-user.sql](config/provision-readonly-user.sql).
- **Out-of-Scope** *(Best-Effort Only)*:
  - Local attackers who already possess same-user filesystem write or local process-injection privileges on the host machine.
