---
name: sql-tuning
description: 基于 agent-db-tool（db_analyze_sql / agent-db analyze）的确定性实证引擎（真实 EXPLAIN + 表/索引统计 + 静态规范扫描）完成 MySQL/MariaDB SQL 调优诊断、索引权衡与等价改写。与 database-access 互斥分工：本 Skill 专注性能与规范诊断，日常取数、写操作与报告生成请使用 database-access。
---

严禁绕过 `agent-db-tool` 直接连接数据库或读取明文凭据，也严禁在无实证的情况下臆测执行计划或表统计信息。

## 职责边界（与 `database-access` 互斥）

- **本 Skill（`sql-tuning`）**：SQL 慢查询排查、执行计划分析、静态规范检查、索引设计与 SQL 改写建议。
- **`database-access`**：普通业务数据查询（`db_query`）、表结构浏览（`db_inspect_table`）、受控两阶段写入（`db_preview_write`/`db_commit_write`）与 HTML 报告生成（`db_render_report`）。

## 诊断工作流纪律

1. **立即实证采集**：
   - 用户已提供 `server`、`database` 与 `sql` 时，立即调用只读工具 `db_analyze_sql`（或 CLI `agent-db analyze`）；未连接数据库或仅提供 SQL 文本时，省略 `server`/`database` 走离线 `static_only` 模式。
   - 若在 `development` / `test` 环境面向线上发布调优，显式传入 `targetScale="production"` 以禁用小表降级并检测成本模型假阳性。
   - 若返回 `downgradedFrom` 非空，必须向用户显式提示降级前的原始风险等级及原因，避免在测试库小数据量下误判线上安全。
2. **精准区分无索引与成本模型弃用**：
   - `possibleKeys == null`：结构性缺少可用索引，需评估新增或调整联合索引。
   - `possibleKeys != null && key == null`：存在候选索引但优化器基于成本模型弃用（常见于小表或高比例回表），结合表行数、数据量与区分度给出判断。
   - 关注 `calibrations` 中的 `low_selectivity_index`（低区分度索引大量回表）与 `index_merge` / `filesort` 校准提示。
3. **`UPDATE` / `DELETE` 只读诊断规范**：
   - 在线模式仅放行只读 `SELECT`，严禁对写语句直接在线执行。
   - 指导将 `UPDATE`/`DELETE` 的 `WHERE` 条件转为等价 `SELECT <不在 WHERE 索引中的被更新列/非索引列>`（无可选列时退化为主键列）进行只读 `EXPLAIN`。
   - 若等价 `SELECT` 的 `Extra` 出现 `Using index`（覆盖索引），必须向用户注明：实际 `UPDATE`/`DELETE` 仍需回表定位并加行锁/间隙锁，不能直接套用覆盖索引的只读开销。
4. **最小化业务追问**：
   - 仅当缺失信息直接影响索引权衡或改写方案时，提出 1~2 句精准追问（例如：线上预估表量级、写入 QPS / 写放大敏感度、分页或实时性 SLA）。
5. **统一输出模板**：
   - **三维度风险概览**：`riskLevel`、`performanceRisk`（含 `explainPerformanceRisk` 与 `staticPerformanceRisk`、是否有 `downgradedFrom`）、`complianceRisk`、`correctnessRisk`、`exceedsQueryBudget`。
   - **实证依据**：引用 `EXPLAIN` 关键访问类型（`type`/`key`/`possibleKeys`/`rows`/`filtered`/`Extra`）、`estimatedScanRows` 与涉及表的行数/字节数/索引区分度。
   - **静态规范违规**：逐条列出 `staticFindings`（规则 ID、严重度、脱敏证据与修改建议）。
   - **索引与 SQL 改写建议**：给出可落地的联合索引列序建议或等价 SQL 改写（兼顾读写放大权衡）。
   - **诊断边界声明**：完整列出 `limitations` 与 `calibrations` 中的近似、截断或未生效规则说明。
