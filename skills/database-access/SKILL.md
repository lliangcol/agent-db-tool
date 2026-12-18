---
name: database-access
description: 通过本机 agent-db-tool（agent-db / bin/db / MCP）安全访问 MySQL/MariaDB：服务器发现、表结构排查、只读查询、以及已授权开发/测试环境的预览与受控写入。严禁绕过工具直连数据库或读取明文凭据。
---

严禁绕过 `agent-db-tool` 直接调用 `mariadb`/`mysql` 客户端连接数据库，也严禁读取或输出明文凭据。

## 核心工具与命令

- **MCP（推荐）**：`db_list_servers`、`db_discover`、`db_inspect_table`（大库先用 `detail="tables"` 定位表名，写 SQL 前对目标表用 `detail="full"` 获取字段精度、注释、复合索引顺序与 `foreignKeys`；默认 `detail="columns"`）、`db_query`（完整模式支持 `afterOperation` 因果读；`--lite` 仅提供以上 4 个无状态只读工具，不支持 `afterOperation`）；完整模式额外提供 `db_preview_write`、`db_commit_write`、`db_operation_status`、`db_operation_page`、`db_operation_cancel`、`db_render_report`（将历史查询 `operationIds` 或内联 `datasets` 渲染为脱敏、零外链离线交互式 HTML 报告并落盘至受控沙箱目录）。
- **CLI（`agent-db` / `bin/db`）**：`interfaces`、`servers`、`server {list|add|pin-egress|update}`、`discover`、`inspect-table [--detail tables|columns|full]`、`query`、`export --out <file> [--format csv|tsv|jsonl|html]`、`report (--ops ... | --from-file ... | --spec ...)`、`relations {list|import|export|delete}`、`exec --preview` / `exec --operation-id <id> --commit`（`--stateless` 需显式设置 `AGENT_DB_ALLOW_STATELESS_WRITE=1`）、`status`、`page`、`cancel`、`reject`、`resolve --operation-id <id> --accept-unknown`、`compact`、`audit verify`、`doctor`。

## 受控写入约定

1. 仅允许在已授权的 `development` / `test` 环境执行写入；`production` 与 `preproduction` 默认只读拦截。
2. 两阶段写入：先 `db_preview_write`（或 `exec --preview`）冻结 SQL 与 `EXPLAIN` 预算并取得 `operationId`，再 `db_commit_write`（或 `exec --operation-id <id> --commit`）提交；若 `db_commit_write` 返回 `HUMAN_APPROVAL_REQUIRED`（或 `db_preview_write` 标注 `requireHumanCommit=true`），严禁重试 `db_commit_write`，应将冻结 `operationId` 交由人工在 `agent-db ui` / 终端 `exec --commit` 签批或 `reject --operation-id <id>` 驳回。
3. 若返回 `OUTCOME_UNKNOWN`，禁止更换 `operationId` 重放；先用 `db_operation_status` / `status` 核实，确认后再人工执行 `resolve --operation-id <id> --accept-unknown`。
