# ADR-0001: Control-Plane Layer Convergence (`dbcore` / `engine` / `adminui`)

- **Date**: `2026-12-05`
- **Status**: `Implemented`
- **Scope**: `cmd/agent-db`, `internal/dbcore`, `internal/engine`, `internal/catalog`, `internal/adminui`

## 1. Context & Problem

After converging to a single `agent-db` binary, three layer leaks remained:
1. `internal/dbcore/direct.go` retained CLI flag/stdio helpers left over from the retired `agent-db-lite`.
2. `DirectEngine.PrepareWriteConn` and `Executor.CommitExec` duplicated the pre-write security pipeline (policy checks, `read_only`, `guard.Inspect`, multi-statement param ban, `CheckExplainBudget`), risking security drift.
3. `internal/adminui/server.go` duplicated server/doctor/compact orchestration with `cmd/agent-db` instead of going through `engine.Executor`.

## 2. Decision & Implementation

Adopted **Option B: 3-Step Surgical Layer Convergence**:
1. Moved CLI glue back to `cmd/agent-db/cli_common.go`.
2. Extracted `dbcore.ValidateAndExplainWrite` in `internal/dbcore/direct.go`, shared by `DirectEngine.PrepareWriteConn` and `Executor.CommitExec`.
3. Added facade methods on `engine.Executor` (`Doctor`, `Compact`, `SaveServerWithPassword`, `UpdateServer` in `internal/engine/executor.go`) and `catalog.DeriveServerIDAndCredRef` (`internal/catalog/catalog.go`), migrating server/doctor/compact flows in `cmd/agent-db` and `internal/adminui/server.go` onto them (read-only/operation-history admin endpoints remain on `Store`).

## 3. Invariants & Verification

Build, formatting, `dbcore` dependency isolation (`internal/store|sqlite|adminui`), `go vet`, fuzzing, and test invariants are enforced by `.github/workflows/ci.yml`.

## 4. Alternatives Considered & Why Rejected

| Alternative | Why Rejected |
| :--- | :--- |
| **Option A**: Keep status quo and patch bugs in both places | Dual write-guardrail pipelines drift when new security rules are added. |
| **Option C**: Rewrite into a new control-plane package or daemon | Violates the single-binary/no-daemon design with high blast radius. |
