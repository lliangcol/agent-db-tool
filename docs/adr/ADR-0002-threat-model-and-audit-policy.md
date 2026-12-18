# ADR-0002: Threat Model, Defense-in-Depth Boundary & Audit Policy

- **Date**: `2026-12-06`
- **Status**: `Accepted`
- **Scope**: Repo-wide (`guard`, `dbcore`, `engine`, `store`, `catalog`, `adminui`, `mcp`, CI)

## 1. Context & Problem

Across 9 consecutive whole-repo review-fix rounds (`e6048fa`..`b998923`), static LLM reviews reached diminishing returns and caused fix-induced regression oscillation due to unbounded local-attacker assumptions and ad-hoc expansion of the hand-rolled SQL lexical guardrail.

## 2. Threat Model (In-Scope vs Out-of-Scope)

| Classification | Scope & Rule |
| :--- | :--- |
| **In-Scope** | Prevent LLM/Agent accidental writes, DDL, cross-DB access, and unbounded `UPDATE`/`DELETE`; prevent credential leakage in logs/outputs; block remote or cross-origin access to local AdminUI/MCP; preserve state-machine and audit-chain integrity. |
| **Out-of-Scope** *(Best-Effort Only)* | Local attackers who already possess **same-user filesystem write** or **local process-injection** privileges (e.g., local NTFS junction/symlink tampering in user home, same-host cross-port RFC 6265 cookie sharing, same-second same-byte local file overwrite). Findings solely under these assumptions are tagged `Out-of-Scope` and do **not** trigger P0/P1 code changes. |

## 3. Defense-in-Depth Boundary

1. `internal/guard/sqlguard.go` is the **first-layer soft guardrail** against accidental or malformed agent SQL.
2. The **hard security backstop** is the database-side read-only transaction cage (`internal/dbcore/cage.go`) combined with least-privilege DB accounts (`config/provision-readonly-user.sql`).
3. Freeze ad-hoc state-machine expansion in `internal/guard/sqlguard.go` unless a real exploit bypasses **both** `sqlguard` and the DB-side backstop, or a real user workflow bug is reproduced.

## 4. Audit Policy & Stop Rules

1. **Incremental by Default**: Routine changes use `/review-uncommitted` on the diff only. Do not run whole-repo `/six-lens-audit` without new features or new attack surfaces.
2. **Decouple Fixes from Refactors**: Security fix branches must only fix verified P0/P1 issues and must **not** bundle performance/caching refactors or unrelated cross-module rewrites.
3. **Machine-Driven Continuous Discovery**: Delegate parser/guardrail edge-case hunting to scheduled CI fuzzing (`.github/workflows/scheduled-audit.yml`) and real-DB E2E invariants (`test/e2e_mariadb_test.go`).
4. **Stop Rule**: Freeze once incremental review reports `P0 = 0, P1 = 0`, or when `>70%` of new findings fall `Out-of-Scope`, until real-world usage or dynamic/race testing yields new evidence.
