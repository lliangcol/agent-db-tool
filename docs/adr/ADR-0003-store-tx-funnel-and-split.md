# ADR-0003: `internal/store` Audited-Transaction Funnel & Same-Package Split (`L4-1`)

- **Date**: `2026-12-10`
- **Status**: `Accepted (Implemented — Option B)`
- **Scope**: `internal/store/` (`store.go`, `migrate.go`, `operations.go`, `pages.go`, `audit.go`, `settings.go`)

## 1. Context & Problem

After `ADR-0001` converged the control plane (`dbcore` / `engine` / `adminui`), `internal/store/sqlite.go` (~1,300 LOC) remains the largest production file in the repository and conflates five bounded contexts on `Store`:
1. SQLite lifecycle & legacy v1 migration (`OpenWithDeps`, `exportV1ServersIfNeeded`)
2. Operation state machine & crash reconciliation (`TransitionPlannedToInFlight`, `ReconcileStaleInFlight`, `SaveExecTerminalFromInFlight`, `ResolveUnknownOperation`)
3. Result paging, compaction & streaming export snapshots (`FinalizeQuery`, `GetPageBundle`, `BeginExportSnapshot`, `CompactResultPages`)
4. Tamper-evident HMAC-SHA256 audit hash chain & `PRAGMA data_version` watermark cache
5. Generic KV settings (`GetSetting`, `SetSetting`)

As a consequence, **7 distinct write paths** (`SaveExecTerminalFromInFlight`, `execOpWithAudit`, `FinalizeQuery`, `reconcileOneStale`, `ResolveUnknownOperation`, `DeleteOperationsWithAudit`, `AppendAudit`) manually repeat the 4-step choreography:
`readDBVersion` → `writeDB.BeginTx` → `appendAuditTx` → `tx.Commit` → `advanceWatermark`.
Forgetting `preVer` or `advanceWatermark` in any future write path silently breaks incremental audit-chain verification or forces full-chain fallback, while non-security edits (`kv_settings`, export snapshots, compaction) touch the same file as the security-critical audit chain and write-lock state machine.

## 2. Options Considered

| Option | Description | Cost & Risk | Verdict |
| :--- | :--- | :--- | :--- |
| **Option A** | Status quo: keep `internal/store/sqlite.go` monolithic | Zero churn; 7x duplicated audited-tx protocol remains fragile | Rejected for future store work |
| **Option B (Recommended)** | **No-Rewrite Same-Package Split**: extract an internal `withAuditedTx(ctx, fn)` funnel in `internal/store` and mechanically split `sqlite.go` into `store.go`, `migrate.go`, `operations.go`, `pages.go`, `audit.go`, `settings.go` | ~250–350 LOC moved within `package store`; **zero public API or schema changes**; Low risk | **Recommended** (execute in a dedicated follow-up session referencing this ADR) |
| **Option C** | Multi-package rewrite (`auditlog` / `opstore` / `pagestore` + `Executor` read facades) | ~1,200–1,600 LOC across 4+ packages; High risk to single-writer SQLite tx atomicity | Rejected |

## 3. Cooling-Off & Re-Approval

Per `six-lens-audit` Step 2.2 and `ADR-0002` §4.2 ("Decouple Fixes from Refactors"), implementation is deferred out of the bugfix/perf/quality session. Re-approve in a subsequent session by citing `ADR-0003` to proceed directly with **Option B** in `<= 400`-line slices.

## 4. Implementation Notes

- **Slice 1 (Audited-Transaction Funnel)**: Introduced `(*Store).withAuditedTx(ctx, fn)` in `internal/store/store.go` to centralize `readDBVersion` → `writeDB.BeginTx` → conditional `appendAudit` (`appendAuditTx`) → `tx.Commit` → `advanceWatermark`, and migrated all 7 audited write paths (`SaveExecTerminalFromInFlight`, `execOpWithAudit`, `FinalizeQuery`, `reconcileOneStale`, `ResolveUnknownOperation`, `DeleteOperationsWithAudit`, `AppendAudit`).
- **Slice 2 (Same-Package Split)**: Mechanically split `internal/store/sqlite.go` into `store.go`, `migrate.go`, `operations.go`, `pages.go`, `audit.go`, and `settings.go` within `package store` with zero public API or schema changes.
- **Slice 3 (Test Split)**: Mechanically split `internal/store/sqlite_test.go` into `store_test.go`, `migrate_test.go`, `operations_test.go`, `pages_test.go`, and `audit_test.go` with all 19 tests and 2 benchmarks preserved intact.
