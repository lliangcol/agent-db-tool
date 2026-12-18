# `agent-db-tool` SQL 调优诊断与规范检查设计方案（Spec v6）

- **Status**: `Converged / Ready for Implementation`
- **Version**: `v6`
- **Date**: `2026-12-17`
- **Related ADRs**: [ADR-0001](file:///d:/Repositories/agent-db-tool/docs/adr/ADR-0001-control-plane-convergence.md) / [ADR-0002](file:///d:/Repositories/agent-db-tool/docs/adr/ADR-0002-threat-model-and-audit-policy.md) / [ADR-0003](file:///d:/Repositories/agent-db-tool/docs/adr/ADR-0003-store-tx-funnel-and-split.md)

---

## 1. 背景、定位与设计原则

### 1.1 目标
将团队 SQL 调优经验（8 步排查清单、团队 SQL 规范、风险等级与优化建议）工程化落地到 `agent-db-tool`，结合受控 MySQL / MariaDB 只读连接，实现 **确定性实证引擎（真实 `EXPLAIN` + 表/索引统计 + 静态规范扫描）+ AI 业务推理（配套 Skill）** 的协同诊断闭环，同时支持无库连接的离线静态分析模式（`static_only`）。

### 1.2 核心定位与非目标（Non-Goals）
- **确定性事实下沉到 Go 引擎**：SQL 静态规范扫描、真实 `EXPLAIN` 采集、表/索引统计信息获取、基于阈值的客观风险评级，均由 `agent-db-tool` 单二进制确定性完成，不依赖大模型概率输出。
- **业务推理留在调用方 Agent + Skill**：业务背景询问（QPS / SLA / 读写比）、多轮追问、结合业务逻辑的索引权衡与 SQL 改写建议，由配套 `sql-tuning` Skill 驱动调用方 AI 完成。
- **明确非目标（硬红线）**：
  1. **不内置 LLM 调用**：零外链、不托管 LLM API Key，保持离线安全定位。
  2. **严守 ADR-0002 冻结红线**：不修改 [sqlguard.go](file:///d:/Repositories/agent-db-tool/internal/guard/sqlguard.go) 的安全状态机；仅只读复用 `guard.Inspect` 作为安全前置门禁。
  3. **零重型第三方 SQL 解析器依赖**：保持 `CGO_ENABLED=0` 单二进制与低漏洞面。
  4. **严格只读、无数据副作用**：`AnalyzeSQL` 永远仅获取 `RoleRead` 连接且不放宽会话只读铁笼变量，不执行实际查询、不执行 `EXPLAIN ANALYZE`、不对写语句执行 `EXPLAIN UPDATE/DELETE`。

---

## 2. 总体架构与包边界（遵守 ADR-0001 / ADR-0002 / ADR-0003）

```mermaid
flowchart LR
  User["用户 / AI Agent"] -->|"遵循 sql-tuning Skill"| MCP["MCP: db_analyze_sql<br/>CLI: agent-db analyze"]
  MCP --> Exec["internal/engine<br/>Executor.AnalyzeSQL + rules.go"]
  Exec --> Guard["internal/guard.Inspect<br/>(安全门禁，只读复用)"]
  Exec --> Static["internal/sqlanalyze<br/>(纯标准库：词法/规则/EXPLAIN建模/风险判定)"]
  Exec --> DBCore["internal/dbcore<br/>AnalyzeSQL + InspectSchema"]
  DBCore -->|"RoleRead 只读铁笼"| DB[("MySQL / MariaDB")]
  Exec -->|"AppendAudit (withAuditedTx)"| Store["internal/store<br/>(脱敏审计日志)"]
```

### 2.1 分层与依赖边界
1. **`internal/sqlanalyze`（新增，纯 Go，仅依赖 Go 标准库）**
   - **依赖隔离**：仅依赖 Go 标准库，严禁依赖 `database/sql`、`internal/apperr`（因其引入 `go-sql-driver/mysql` 会传递引入 `database/sql`）、`internal/paths`、`internal/dbcore`、`internal/store`、`internal/engine`、`internal/adminui`；纳入 [.github/workflows/ci.yml](file:///d:/Repositories/agent-db-tool/.github/workflows/ci.yml) `go list -deps ./internal/sqlanalyze` 门禁断言。
   - **职责**：独立词法器（支持 `NoBackslashEscapes`/`AnsiQuotes`、括号深度与子查询作用域栈、`UNION`/`INTERSECT`/`EXCEPT` 与 `WITH` 子句状态重置、跳过 `WITH` CTE 头部识别主动作）、基表与别名提取（剔除 CTE，冲突别名标记歧义）、`?` 占位符计数、11 条静态规则、纯 `DecodeRuleSet(io.Reader)`（返回自有错误类型，由上层映射 `*apperr.AppError`）、`EXPLAIN` 信号提取与饱和累加估算、三维度风险综合判定与小表 5 重守卫。
2. **`internal/dbcore`（增量扩展，严守 ADR-0001：不依赖 `store`/`adminui`/`viz`/`paths`）**
   - `InspectSchema(detail="full")`：补齐 `TABLE_TYPE`、`TABLE_ROWS`、`DATA_LENGTH`、`INDEX_LENGTH` 与 `STATISTICS.CARDINALITY`（同步更新 [direct_test.go](file:///d:/Repositories/agent-db-tool/internal/dbcore/direct_test.go) mock 列数与 `NULL` 用例）。
   - 新增 `DirectEngine.AnalyzeSQL(ctx, AnalyzeOptions)`：支持在线模式（`ServerIDOrAlias != ""` 且 `Database != ""`）与离线模式（两者均空，走 `static_only`）；仅传其一返回 `CodeInvalidArgument`（不隐式回退 `srv.DefaultDB`）。通过 `AnalyzeOptions.RuleSet` 或上层注入的只读 `RuleLoader func(profile string) (*sqlanalyze.RuleSet, error)` 回调获取规则集，不直接读取 `$AGENT_DB_HOME`。
3. **`internal/engine`（控制面门面与共享规则加载器）**
   - 新增 `internal/engine/rules.go`：提供共享 `engine.NewRuleLoader(home)` 与 `engine.LoadRuleSetFromFile(path, profile)`。
   - `engine.NewExecutor` 自动将 `engine.NewRuleLoader(home)` 挂载到 `Core.RuleLoader`；`Executor.AnalyzeSQL` 在 `Core.RuleLoader == nil` 时兜底直接调用，经 `DirectEngine.AnalyzeSQL` 执行并通过 `e.Store.AppendAudit` 写入脱敏审计事件（不写 `operations` 表）。
4. **`internal/mcp` & `cmd/agent-db`**
   - **`cmd/agent-db` 装配**：将 `engine.NewRuleLoader(home)` 注入 `core.RuleLoader`，使完整模式、`mcp --lite` 与 `analyze --stateless` 共享同一规则加载实现。
   - **MCP**：在 [server.go](file:///d:/Repositories/agent-db-tool/internal/mcp/server.go) 新增可选接口 `SQLAnalyzer`（参照 `SchemaInspector`/`ReportRenderer`，不修改 `LiteBackend` 签名），由 `*dbcore.DirectEngine` 与 `*engine.Executor` 实现；未实现时返回 `CodeInvalidArgument`。`db_analyze_sql` 同时暴露给完整模式（10→11）与 `--lite` 模式（4→5），同步更新 [server_test.go](file:///d:/Repositories/agent-db-tool/internal/mcp/server_test.go) 与 `TestMCPToolContractGolden`。
   - **CLI**：新增 `agent-db analyze`，复用 `readSQLAndParams`（`--stdin-json`/`--file <sql|->`/`--params <json|->`，禁止双 stdin），支持 `--server`、`--database`（均省略走离线 `static_only`）、`--rules <path>`、`--rules-profile <name>`、`--read-preference auto|replica|primary`、`--target-scale auto|production`、`--stateless`。
5. **多 Skill 内嵌与分发（`skills/embed.go` + `internal/adminui/projects.go`）**
   - 新增 `skills/sql-tuning/SKILL.md`。
   - [embed.go](file:///d:/Repositories/agent-db-tool/skills/embed.go) 保留 `DatabaseAccessSkillMD` 向后兼容，新增 `SQLTuningSkillMD` 与 `EmbeddedSkills() []SkillBundle`（按 `Name` 升序排列，含 `Name`/`Content`/`SHA256`）；`BundleSHA256()` 升级为覆盖全部内置 Skill 的确定性聚合哈希。
   - [projects.go](file:///d:/Repositories/agent-db-tool/internal/adminui/projects.go) 将 `projectClientDirs` 与 `globalClientSpecs` 迁移为各客户端 skills 根目录（显式记录 `GlobalClientStatus.SkillDir`/`synced[].skillDir` 上移为 skills 根目录的语义变更），`writeSkillBundle` 遍历 `EmbeddedSkills()` 写入 `<skillsRoot>/<name>/SKILL.md`（对每个 `<skillsRoot>/<name>` 目录及 `SKILL.md` 文件均调用 `paths.RejectSymlinks` 防护 Windows Junction）；`inspectSkillDir` 聚合校验全部内置 Skill（全匹配 `synced`、全缺失 `missing`、部分缺失或任一漂移 `drifted`）。同步更新 [index.html](file:///d:/Repositories/agent-db-tool/internal/adminui/static/index.html#L109) 硬编码文案、`skills/embed_test.go` 与 `internal/adminui/server_test.go`。

---

## 3. 核心契约与详细设计

### 3.1 `InspectSchema(detail="full")` 元数据增强
- `TableDesc` 新增（均为 `omitempty`）：
  - `TableType string` (`json:"tableType,omitempty"`，如 `BASE TABLE` / `VIEW`)
  - `EstimatedRows *int64` (`json:"estimatedRows,omitempty"`)
  - `DataBytes *int64` (`json:"dataBytes,omitempty"`)
  - `IndexBytes *int64` (`json:"indexBytes,omitempty"`)
- `IndexDesc` 新增：
  - `ColumnCardinalities []*int64` (`json:"columnCardinalities,omitempty"`)
- **强约束**：所有新增数值列均使用 `sql.NullInt64` 扫描；`len(IndexDesc.ColumnCardinalities) == len(IndexDesc.Columns)`（`NULL` 对应填充 `nil`，绝不跳过）。

### 3.2 `db_analyze_sql` 输入/输出与准入契约

#### MCP 工具定义
- `required: ["sql"]`（允许省略 `server`/`database` 进入离线 `static_only` 模式；仅传其一返回 `CodeInvalidArgument`）。
- 可选参数：`server`, `database`, `params`（统一经 `apperr.NormalizeJSONNumbers(params, true)` 规范化）, `readPreference` (`auto|replica|primary`), `rulesProfile`（匹配 `^[a-zA-Z0-9._-]{1,64}$`，非空且非 `"default"` 的未知 profile 必须 fail-closed 返回 `CodeInvalidArgument`）, `targetScale` (`auto|production`, 默认 `auto`), `includeTableSchema` (`bool`, 默认 `true`)。

#### 公共前置护栏（在线/离线共享）
1. `len(sql) > guard.MaxSQLBytes`（256 KiB）-> `CodeInputBudget`（2）；
2. `strings.ContainsRune(sql, '\x00')` -> `CodeSQLSyntaxInvalid`（2）；
3. `strings.TrimSpace(sql) == ""` -> `CodeInvalidArgument`（2）；
4. **离线模式**：经 `sqlanalyze` 词法扫描（未闭合引号/注释返回 `CodeSQLSyntaxInvalid`(2)；多语句或非 `SELECT`/`UPDATE`/`DELETE` 返回 `CodeInvalidArgument`(2)）；校验 `len(params) > 0 && len(params) != placeholderCount` -> `CodeInvalidArgument`(2)；放行 `SELECT`/`UPDATE`/`DELETE` 以支持离线 `UPDATE_DELETE_WITHOUT_WHERE`，并在 `limitations` 注明因无表结构元数据 `IMPLICIT_TYPE_CAST_SUSPECT` 未生效。

#### 在线模式准入与安全流程
1. 对 `server`、`database` 先 `strings.TrimSpace`，强制两者成对出现（仅传其一返回 `CodeInvalidArgument`，不回退 `srv.DefaultDB`）；**前置校验 `strings.ToLower(database)` 不在 `{information_schema, mysql, performance_schema, sys}` 中，命中立即返回 `apperr.CodeSystemDatabaseDenied`（exitCode 3）**。
2. 校验服务器存在且 `srv.RetiredAt == ""`（否则 `CodeServerRetired`）；若 `srv.VerifiedAt == ""`，先调用 `d.Discover(ctx, srv.ID)` 填充 `CatalogDBs`。
3. 双阶段 `guard.Inspect(..., ReadOnly: true)`（预检 + 拿 `RoleRead` 连接后按 `ident` 二次复检）。若 `guard.Inspect` 返回 `CodeUnsafeWriteDenied` 或返回 `CodeProductionReadOnly` 且经 `sqlanalyze` 词法器**跳过 `WITH` CTE 头部后**确认主动作是写/DDL（`UPDATE`/`DELETE`/`INSERT`/`REPLACE`/DDL），由 `DirectEngine.AnalyzeSQL` 转换为 `CodeInvalidArgument`(2) 并附带引导提示（写语句请转为等价 `SELECT` 或省略 `server`/`database` 走离线静态检查）；只读查询禁令（`FOR UPDATE`/`FOR SHARE`/`LOCK IN SHARE MODE`/`INTO OUTFILE`）、危险函数与未授权跨库保留 `guard.Inspect` 原生错误码。
4. 通过 `guard.Inspect` 后，仅放行 `len(stmts) == 1 && stmts[0].Kind == "select"`（覆盖 `SELECT`/`WITH ... SELECT`/`UNION`）；多语句及 `SHOW`/`DESC`/`EXPLAIN` 返回 `CodeInvalidArgument`(2)。
5. 拿到 `ident` 后前置校验 `len(params) > 0 && len(params) != placeholderCount` -> `CodeInvalidArgument`(2)；`placeholderCount > 0 && len(params) == 0` 时跳过 `EXPLAIN`（`explain.supported: false`），但仍采集 `tables` 元数据并在 `limitations` 说明。

#### 输出与 CLI 信封
- MCP 顶层返回 JSON；CLI 包装在 `apperr.NewReceipt(apperr.StateValidated)` 的 `Data` 中，退出码 0（不因 `riskLevel=high` 返非零）。
- 顶层字段：`ok`, `mode` (`online|static_only`), `confidence` (`verified|partial|static_only`), `serverId`, `serverEnv`, `database`, `engine`, `version`, `riskLevel`, `performanceRisk`, `explainPerformanceRisk`, `staticPerformanceRisk`, `downgradedFrom`（仅当最终 `performanceRisk` 实际低于降级前值时输出，否则为 `null`/省略；EXPLAIN 子维度降级详情统一记入 `calibrations`）, `complianceRisk`, `correctnessRisk`, `riskSummary`, `exceedsQueryBudget`, `staticFindings`, `explain`, `tables`, `calibrations`, `limitations`。
- **证据脱敏**：`staticFindings[].evidence` 仅允许输出脱敏后的语法模式、列名、表名或操作符摘要，严禁回显业务字面量值。

### 3.3 静态规则引擎（`internal/sqlanalyze`）
内置词法状态机：维护**括号深度与子查询作用域栈**（`(` 后紧跟 `SELECT` 压栈并重置为 `SELECT`，对应 `)` 弹栈恢复；任意作用域遇到 `UNION`/`INTERSECT`/`EXCEPT` 重置当前作用域子句状态为 `SELECT`；`WITH` 定义块结束后主 `SELECT` 切回顶层 `SELECT` 状态），支持按 `ruleId` 开关与调级：

| Rule ID | Category | 默认严重度 | 精准检测边界与排除项 |
| :--- | :--- | :--- | :--- |
| `NO_SELECT_STAR` | `compliance` | `medium` | 检测 `SELECT *` 与 `alias.*`；排除 `COUNT(*)`、`EXISTS (SELECT * ...)` 及二元算术乘法 `a * b` |
| `LEADING_WILDCARD_LIKE` | `performance` | `high` | 仅在 `WHERE`/`ON`/`HAVING` 检测 `LIKE '%...'`、`LIKE '_...'`、`LIKE CONCAT('%', ...)` 及 `LIKE ?` 绑定参数以 `%`/`_` 开头 |
| `FUNC_ON_FILTER_COL` | `performance` | `high` | 仅扫描各层 `WHERE`/`ON`，排除 `IN`/`EXISTS`/`CASE`/`MATCH`/`ISNULL`；判定函数参数“含列名”时排除嵌套函数名（后跟 `(` 如 `NOW()`）、`INTERVAL` 时间单位关键字（`DAY`/`HOUR`/`MINUTE`/`SECOND`/`MONTH`/`YEAR` 等）及 `CAST`/`CONVERT` 类型关键字；在线模式优先与真实列名比对；若 EXPLAIN `key != nil` 则在 `calibrations` 提示人工核验 |
| `OR_ACROSS_COLUMNS` | `performance` | `medium` | 仅在 `WHERE`/`ON` 且两侧为不同列时触发（排除同列 `a = 1 OR a = 2`）；EXPLAIN 为 `index_merge` 时校准降级 |
| `UNBOUNDED_ORDER_BY` | `performance` | `low` | 仅顶层作用域存在 `ORDER BY` 且无 `LIMIT`；排除 `OVER (... ORDER BY ...)`、`GROUP_CONCAT(... ORDER BY ...)` 与子查询内排序；`Using filesort` + 大扫描行数升级 |
| `DEEP_OFFSET_PAGINATION` | `performance` | `high` | 解析 `LIMIT offset, count` 与 `LIMIT count OFFSET offset`（含 `?` 绑定参数），`offset >= deepOffsetThreshold`（默认 10000）触发 |
| `IMPLICIT_TYPE_CAST_SUSPECT` | `performance` | `high` | 仅当能唯一确定列类型为 `CHAR`/`VARCHAR` 且与纯数字字面量/数值参数比较（含比较符与 `IN (纯数字/数值参数列表)`）时触发，歧义列跳过 |
| `ORDER_BY_RAND` | `performance` | `high` | 检测 `ORDER BY RAND()` |
| `CARTESIAN_JOIN_SUSPECT` | `correctness` | `high` | 显式 `JOIN`/`INNER JOIN` 缺 `ON`/`USING`（排除 `CROSS`/`NATURAL`/`USING`；若存在 `WHERE` 降级为 `medium`），或无 `WHERE` 条件的逗号连接 |
| `NOT_IN_SUBQUERY` | `correctness` | `medium` | 检测 `NOT IN (SELECT ...)` |
| `UPDATE_DELETE_WITHOUT_WHERE` | `correctness` | `high` | 仅离线模式，仅检查顶层作用域（括号深度 0）是否缺失 `WHERE`，或顶层 `WHERE` 整体退化为恒真（仅含 `1=1`/`TRUE` 后即结束或紧跟 `ORDER BY`/`LIMIT`/`;`，或顶层存在 `OR 1=1`/`OR TRUE`）；放行 `WHERE 1=1 AND <有效条件>` |

- **低区分度索引校准提示（下沉至 `calibrations`）**：仅在线模式、非小表、单列索引或首列（`SEQ_IN_INDEX=1`）、`ColumnCardinalities[0] != nil` 且满足**低选择性**（`card / tableRows < lowSelectivityThreshold` 默认 `0.01`，选择性封顶 `1.0`）**且**实际被 EXPLAIN 选中（`index_merge` 时按 `,` 拆分 `EXPLAIN.key` 逐一匹配 `IndexDesc.Name`）、访问类型为 `ref`/`range`/`ref_or_null`/`index_merge`（排除 `type == "index"`）**且**扫描量大（`EXPLAIN.rows >= smallTableRows && EXPLAIN.rows / tableRows >= 0.2`）时输出。

### 3.4 真实 `EXPLAIN` 采集、基表元数据与风险评级校准

#### 1. 铁笼安全执行、统一清理顺序与错误脱敏
- **有效阈值归一化**（抽取复用 `applyCageRaw` 逻辑）：`effectiveSelectLimit`(500)、`effectiveMaxJoinSize`(1000000)、`effectiveMaxExecMs`(10000)。
- **超时与 `WatchKillQuery` 统一清理顺序（所有分支均严格保持 `stopKill()` 先于 `cancel()`）**：
  - 为 `EXPLAIN` 单独派生 `explainCtx, explainCancel := context.WithTimeout(ctx, time.Duration(effectiveMaxExecMs)*time.Millisecond)`，注册 `stopKill := WatchKillQuery(explainCtx, mp.ControlDB(), ident.ConnID)`，执行 `conn.QueryContext(explainCtx, "EXPLAIN "+stmts[0].SQL, params...)`。
  - `EXPLAIN` 返回并关闭 `rows` 后立即收口：
    - 若 `explainCtx.Err() != nil` **或** 命中服务端超时/中断（MySQL/MariaDB errno `1317`/`3024`/`1969`）**或** 底层驱动连接错误（`driver.ErrBadConn`/`mysql.ErrInvalidConn`/`io.EOF`）：执行 `TaintConn(conn)` -> `stopKill()` -> `explainCancel()`，**严禁继续复用该 `conn`**，直接跳过同连接元查询并禁用小表降级；
    - 否则（成功或普通 SQL/权限错误且连接健康）：执行 `stopKill()` -> `explainCancel()`，随后再以独立 `metaCtx` + 独立 `WatchKillQuery`（同样严格遵循 `stopMetaKill()` 先于 `metaCancel()`）执行元查询。
- 不调用 `CheckExplainBudget`，不放宽 `RoleRead` 会话铁笼变量；无顶层 `LIMIT` 时在 `limitations` 提示 `sql_select_limit = <N>` 可能影响优化器选路或隐藏 `Using filesort`。
- **MySQL / MariaDB 兼容**：MySQL 12 列 / MariaDB 10 列按列名小写动态映射，`filtered` 为 `*float64`（缺列/`NULL` 序列化为 `nil`，计算中保守按 `100.0`，MariaDB 记入 `limitations`）；`EXPLAIN.rows` 负值防御钳位 `0`。
- **参数报错脱敏**：当 `len(params) > 0` 时，EXPLAIN 失败绕过 `apperr.AsAppError` 原文透传，仅输出 `mysqlErrno` + `sqlState` + 固定脱敏提示，严禁将 `me.Message` 或 `err.Error()` 写入 `limitations` 或响应。

#### 2. 基表提取、非基表白名单与抗截断元查询
- `tables` 元数据采集严格以静态解析的 `(schema, baseTable)`（去重键 `(lower(schema), lower(baseTable))`，剔除 CTE）为准，严禁拿 `EXPLAIN.table` 拼 `targetDB` 查 `information_schema`；`EXPLAIN` 行跳过所有 `<...>` 合成表名与 `NULL`，通过 `alias -> (schema, baseTable)` 映射回基表（若同一别名在不同子查询中指向不同基表，标记该别名为歧义、跳过映射并在小表守卫 2 中保守不降级）。
- 二次校验 `schema ∈ {targetDB} ∪ srv.CatalogDBs` 且非系统库；上限 16 张基表（超出标 `tablesLimitExceeded = true` 写入 `limitations`）；按精确 `(TABLE_SCHEMA = ? AND TABLE_NAME = ?)` 逐表查询，单表 `COLUMNS` 或 `STATISTICS` 返回行数 `>= effectiveSelectLimit` 时标 `metadataTruncated = true` 并写入 `limitations`（`TABLES` 单表查询至多 1 行，不误判截断），任一查询失败标 `metadataIncomplete = true`。
- **非基表白名单**：只要任一涉及表的 `strings.ToUpper(tableType) != "BASE TABLE"`（涵盖 `VIEW`、`SEQUENCE`、`SYSTEM VIEW` 及空值），即标记存在非基表并禁用小表降级。

#### 3. `estimatedScanRows` 饱和累加与 `float64 -> int64` 防溢出算法
- 跳过 `id == NULL`（`UNION RESULT`）与 `rows == NULL` 行，不归组不归零；任意 `satMul`/`satAdd` 或 `float64 -> int64` 发生 `math.MaxInt64` 封顶时均置位 `estimatedScanRowsCapped = true`。
- 同 `id` 组内逐步累加扫描量 + 钳位扇出传递：
  ```text
  fanout = 1; groupScan = 0
  for row in idGroup:
      if row.rows == nil: continue
      rows = max(0, *row.rows)
      stepScan = satMul(fanout, rows)
      groupScan = satAdd(groupScan, stepScan)
      filtered = clamp(row.filtered ?? 100.0, 0.0, 100.0) // 过滤 NaN/Inf
      f = math.Ceil(float64(stepScan) * filtered / 100.0)
      if math.IsNaN(f) || math.IsInf(f, 0) || f >= float64(math.MaxInt64):
          fanout = math.MaxInt64; estimatedScanRowsCapped = true
      else:
          fanout = max(1, int64(f))
  ```
- 组间聚合：`SIMPLE`/`PRIMARY`/`UNION`/`DERIVED`/`SUBQUERY`/`MATERIALIZED` 的 `groupScan` 饱和相加；`DEPENDENT SUBQUERY`/`DEPENDENT UNION`/`UNCACHEABLE SUBQUERY` 标记 `hasDependentSubquery = true`，取前序锚定 `id` 的**最终 `fanout`**（唯一非派生 `id` 直接相乘，多前序非派生 `id` 锚定 `PRIMARY` 最终 `fanout` 并在 `limitations` 标注近似）与子查询 `groupScan` 饱和相乘。
- `exceedsQueryBudget = estimatedScanRows > effectiveMaxJoinSize`。

#### 4. 三维度风险判定与小表降级 5 重守卫
- **显式拆分性能子维度**：
  - `explainPerformanceRisk`：`explain.supported == false` 时为 `unknown`；`explain.supported == true` 时按 `EXPLAIN` 信号（`hasDrivenTableFullScan`、`hasFullTableScan`、`hasFullIndexScanWithLookup` + `highScanRowsThreshold`、`hasJoinBuffer`/`hasRangeCheckedForEachRecord`/`hasDependentSubquery`、`Using filesort`/`Using temporary`、`possibleKeys != nil && key == nil` 等）判定 `high`/`medium`/`low`。
  - `staticPerformanceRisk`：由 `category == "performance"` 的静态发现经 EXPLAIN 校准后的最高级别（`high|medium|low|none`）。
- **小表降级 5 重守卫（仅作用于 `explainPerformanceRisk` -> `adjustedExplainPerformanceRisk = "low"`，绝不吞掉 `staticPerformanceRisk`）**：
  同时满足全部 5 条时触发（在 `calibrations` 说明；仅当最终 `performanceRisk` 实际降级时设置 `downgradedFrom`）：
  1. `targetScale != "production"`；
  2. 所有涉及对象 `strings.ToUpper(tableType) == "BASE TABLE"`、所有非合成 `EXPLAIN.table` 均成功无歧义匹配到 `tables` 中的 `BASE TABLE`、`metadataTruncated == false`、`tablesLimitExceeded == false` 且 `metadataIncomplete == false`；
  3. 所有基表 `EstimatedRows != nil` 且 `max(*EstimatedRows, 对应 EXPLAIN.rows) < smallTableRows`（默认 10000），且 `estimatedScanRows < smallTableRows`；
  4. 所有基表 `DataBytes != nil && *DataBytes < smallTableMaxDataBytes`（默认 4 MiB），且不存在 `stale_table_stats`（`EstimatedRows == 0 && DataBytes > 64 KiB`）；
  5. 逐行联合谓词：`!any(row.isDriven && row.type == "ALL" && row.possibleKeys == nil)`。
  - 最终 `performanceRisk = max(adjustedExplainPerformanceRisk, staticPerformanceRisk)`（优先级 `high > medium > unknown > low > none`）。
  - **测试库评估线上假阳性区分**：`targetScale == "production"` 且表满足小表特征、出现 `type == "ALL" && key == nil && possibleKeys != nil` 时，在 `calibrations` 明确区分“小表成本模型弃用候选索引”与“无可用索引全表扫描”。
- **`complianceRisk`**（`category == "compliance"`）与 **`correctnessRisk`**（`category == "correctness"`）均不受小表降级影响。
- **顶层 `riskLevel`**：`max(performanceRisk, complianceRisk, correctnessRisk)`（`high > medium > unknown > low > none`）。

### 3.5 `sql-tuning` Skill 设计与互斥分工
- 文件：`skills/sql-tuning/SKILL.md`（60~100 行，极简风格），与 `database-access` 互斥分工。
- 工作流纪律：
  1. 已给 `server`/`database`/`sql` 时立即调用只读 `db_analyze_sql`（未连库则离线调用）；在 `development`/`test` 环境面向线上发布调优时显式传 `targetScale="production"`，若返回 `downgradedFrom != null` 须向用户提示原始风险；
  2. 区分 `possibleKeys == null`（结构性缺索引）与 `possibleKeys != null && key == null`（小表成本模型弃用候选索引）；
  3. 诊断 `UPDATE`/`DELETE` 时，指导将 `WHERE` 转为等价 `SELECT <不在 WHERE 索引中的被更新列/非索引列>`（无可选列时退化为主键列，若出现 `Using index` 须注明实际写操作仍需回表加锁）做只读 `EXPLAIN`；
  4. 仅针对影响索引权衡的缺失背景（线上量级、写入 QPS/写放大敏感度）做 1~2 句精准追问；
  5. 按统一模板输出三维度风险报告、实证依据、规范违规、改写/索引建议与边界声明。

---

## 4. 团队规范配置、审计与错误码契约

### 4.1 规则配置文件（`internal/engine/rules.go`）
- 校验顺序：`paths.RejectUNCOrDevicePath(raw)` -> `filepath.Abs` -> `paths.RejectUNCOrDevicePath(abs)` -> `paths.RejectSymlinks(abs)` -> `os.Lstat` + `IsRegular()` -> `os.Open` -> `f.Stat()` + `IsRegular()` -> `os.SameFile(lstatInfo, fstatInfo)` -> `io.LimitReader(f, 64*1024+1)`（硬上限 64 KiB）-> `sqlanalyze.DecodeRuleSet`（`DisallowUnknownFields()` + 尾随 token 检查，报错严禁回显文件内容）。
- 值域校验：`profile` 匹配 `^[a-zA-Z0-9._-]{1,64}$`；`ruleId` 仅允许内置白名单；`severity` 仅允许 `low|medium|high`；阈值校验上下界。
- 回退与 fail-closed：默认 `$AGENT_DB_HOME/sql-rules.json` 不存在时静默回退内置 `default`；文件存在但损坏、显式 `--rules` 缺失、或非空且非 `"default"` 的未知 `rulesProfile` 均 fail-closed 报错。
- 错误码映射：UNC/设备路径、非普通文件、TOCTOU 校验失败、规则损坏、未知 profile、显式 `--rules` 缺失、参数错误 -> `CodeInvalidArgument`(2)；文件超 64 KiB -> `CodeInputBudget`(2)；符号链接 -> `CodePrivateRootInvalid`(3)；系统库 -> `CodeSystemDatabaseDenied`(3)。

### 4.2 审计日志契约
- 仅在有状态模式（`Executor.AnalyzeSQL`）经 `e.Store.AppendAudit` 写入 `audit_log`（不写 `operations` 表，不修改 `store.AuditEntry` 与 `audit_log` schema / HMAC 格式）；`--stateless` 与 `mcp --lite` 跳过审计。
- 字段：`Action: "analyze"`、`State: apperr.StateValidated`、`ServerID`、`DBName`、`SQLSha256: guard.SQLSha256(sql)`；`DetailJSON` 仅记录结构化元信息：`paramsSha256`、`mode`、`riskLevel`、`performanceRisk`、`complianceRisk`、`correctnessRisk`、`rulesProfile`、`ruleIds`、`exceedsQueryBudget`、`downgraded`（严禁写入 SQL 原文、参数、`evidence`、`limitations` 或原始数据库错误文本）。
- 审计写入失败按只读操作走 `warnAuditErr`。

---

## 5. 可选 Admin UI 增强（Phase 2）
- 路由：`POST /api/analyze` 挂载于 `s.requireAuth(postJSON(327680, s.handleAnalyze))`（与 CLI `maxStdinJSONBytes = guard.MaxSQLBytes + maxParamsBytes` 对齐，为 JSON 包装与 `params` 预留 64 KiB，SQL 文本长度仍由公共护栏强限 `<= 256 KiB`），严格经 `s.Exec.AnalyzeSQL` 调用（ADR-0001），并对 `body.Params` 执行 `apperr.NormalizeJSONNumbers(body.Params, true)`。
- 前端：查询页旁增加“诊断 SQL”按钮，展示三维度风险徽章、静态规范违规、EXPLAIN 表、涉及表统计与“复制诊断摘要给 AI”按钮（零外链、不内置 LLM）。

---

## 6. 验证门禁与分阶段实施
- **Phase 1**：
  1. `internal/sqlanalyze` 独立包 + 表驱动单测 + `FuzzAnalyzeSQL`。
  2. `internal/dbcore` 元数据增强与 `AnalyzeSQL` 单测（含 `sql_select_limit`、`effective*` 零值兜底、MySQL/MariaDB 12/10 列差异、饱和累加、小表 5 重守卫、视图/非基表防错归因、超时 `TaintConn` 隔离、参数脱敏）。
  3. `internal/engine`（含 `rules.go` 共享加载器）、`internal/mcp`（`SQLAnalyzer` 可选接口 + Golden 契约更新）、`cmd/agent-db` 接入与审计测试。
  4. `skills/sql-tuning/SKILL.md` + [embed.go](file:///d:/Repositories/agent-db-tool/skills/embed.go) 多 Skill 模型 + [projects.go](file:///d:/Repositories/agent-db-tool/internal/adminui/projects.go) 多客户端同步（含 Junction 防护与 [index.html](file:///d:/Repositories/agent-db-tool/internal/adminui/static/index.html#L109) 文案）与测试更新。
  5. [.github/workflows/ci.yml](file:///d:/Repositories/agent-db-tool/.github/workflows/ci.yml)：增加 `go list -deps ./internal/sqlanalyze` 隔离检查与 `FuzzAnalyzeSQL`。
- **Phase 2**：Admin UI `POST /api/analyze` + `node --test internal/adminui/static/app_test.mjs`。
- **全量门禁**：`gofmt -l .`、`go vet ./...`、`go test -v -count=1 ./...`、fuzz、`govulncheck`、Linux 真实 MariaDB E2E。
