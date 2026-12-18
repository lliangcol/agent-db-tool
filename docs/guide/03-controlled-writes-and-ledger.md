# 03 借玩具改东西：两步盖章与防拆大账本

> **一句话导读**：只有在练习区才许改玩具，而且必须“先填单、再盖章”，每一步都要记进带连号骑缝章的大账本。

[上一篇：隔着玻璃看玩具](02-readonly-and-guardrails.md) | [返回总目录](README.md) | [下一篇：AI 小帮手怎么点菜](04-skills-and-mcp.md)

## 正常路径：先填申请单，再挂占座牌盖章

![两阶段受控写入全景海报](assets/two-phase-write-poster.png)

> 图注：左边展示正常的两步盖章流程，右边展示遇到断网失联或半路断电时大管家如何挂锁保护现场。

```mermaid
sequenceDiagram
    participant U as 🤖 小帮手
    participant E as 🛡️ 仓库大管家
    participant L as 📒 带锁大账本
    participant W as 🧸 练习区仓库

    U->>E: 1. 递交修改申请单（预览）
    E->>W: 拿尺子量会动几箱玩具
    E->>L: 记下申请单指纹并冻结
    E-->>U: 发一张编号申请单
    U->>E: 2. 拿着同一编号来盖章（提交）
    E->>L: 挂上占座牌 + 核对指纹一致
    E->>W: 进库修改玩具
    E->>L: 盖连号骑缝章 + 摘掉占座牌
```

> 图注：预览阶段只量成本不动手，提交阶段必须拿同一张编号单据、核对指纹一模一样后，才会挂占座牌动手改玩具。

同一时间，同一个练习区仓库只能挂一张“占座牌”。这样就算两个小帮手同时冲进来，第二个也会被占座牌拦在外面排队，绝不会把玩具改乱。

## 异常路径：断网失联与崩溃自愈

```mermaid
stateDiagram-v2
    [*] --> 已填单: "预览冻结计划"
    已填单 --> 进行中: "挂占座牌开始改"
    进行中 --> 已完成: "改完并盖章摘牌"
    进行中 --> 失联挂锁: "半路断网或管事断电"
    失联挂锁 --> 人工解锁: "主人查账后手动放行"
    已完成 --> [*]
    人工解锁 --> [*]
```

> 图注：一旦半路断网或管事突然断电，操作就会进入“失联挂锁”状态，占座牌不摘、不许换号重来，直到主人查明真相后手动解锁。

新管事醒来后会核对旧管事的工牌和开机时间，确认旧管事不在了才自动挂锁保护现场。就算旧回执后来迟到了，大账本也只把它记成补充备注，绝不覆盖现在的真相。

| 异常情况 | 大管家的保护动作 | 主人或小帮手该怎么做 |
| :--- | :--- | :--- |
| 📡 半路断网 | 立刻挂上“失联挂锁”并保住占座牌 | 🛑 严禁换新编号重试，先查账本进度 |
| ⚡ 管事断电重启 | 自动查工牌与开机时间，把半途任务转成挂锁 | 🟡 主人核实仓库实况后，手动解锁 |
| 🕰️ 迟到的旧回执 | 写一条迟到备注进账本，绝不覆盖现有结果 | ✅ 放心看账本里的最新权威状态 |

## 带锁大账本与仓库通讯录

```mermaid
flowchart LR
    A["📝 任务卡片"] --> B["📄 分页小册子"]
    A --> C["🔖 骑缝章日志"]
    D["⚙️ 仓库小设置"] -.-> A
    E["📖 仓库通讯录（单独存放）"] -.-> A

    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    class A,B,C,D safe
    class E actor
```

> 图注：带锁大账本里装着任务卡片、分页小册子、骑缝章日志和设置 4 本账，而仓库通讯录单独放在旁边的独立本子里。

大账本的每一页都盖着连号骑缝章，上一页的章印和下一页紧紧咬合。大管家每次打开账本还会看一眼“翻页水印”，只要没被外人动过，就只快速核对新盖的章，又快又防篡改。

---

## 🔧 给大朋友/工程师看的技术对照卡

| 元数据项 | 当前基线值 |
| :--- | :--- |
| 基线提交 | `d9cbb61` |
| 对应模块 | `internal/engine`, `internal/store`, `internal/catalog`, `internal/dbcore` |

| 故事概念 | 真实路径与符号 | 核心实现与不变式 |
| :--- | :--- | :--- |
| 📝 预览与冻结核验 | `internal/engine/executor.go` (`PreviewExec`, `CommitExec`, `verifyFrozenPlanHash`) | 预览冻结 SQL 与 `EXPLAIN` 成本；提交前双重核验 `operations` 与 `exec-preview` 审计的 `sql_sha256`、`paramsSha256` 及目标库 |
| 🪑 跨进程排他写锁 | `internal/store/migrate.go` (`idx_operations_target_pending`) | SQLite 部分唯一索引在 `(server_id, LOWER(db_name))` 上对 `IN_FLIGHT`/`OUTCOME_UNKNOWN` 强制唯一 |
| 🔒 崩溃自愈与解锁 | `internal/store/operations.go` (`ReconcileStaleInFlight`, `ResolveUnknownOperation`, `SaveExecTerminalFromInFlight`) | 基于 `OwnerPID` + `OwnerStartedAt` 防 PID 复用，崩溃任务自动转 `OUTCOME_UNKNOWN`；`resolve --accept-unknown` 人工解锁；迟到终态记入 `exec-late-terminal` 不覆盖 |
| 📒 账本 4 张表与连接池 | `internal/store/store.go`, `migrate.go`, `operations.go`, `pages.go`, `audit.go`, `settings.go` | `state.db`（`user_version = 3`）含 `operations`、`result_pages`（`WITHOUT ROWID`）、`audit_log`（禁改删触发器）、`kv_settings`（无物理 FK）；写 1 / 读 4 分离池 |
| 🔖 单漏斗骑缝章与水印 | `internal/store/store.go` (`withAuditedTx`), `internal/store/audit.go` | 7 处写路径统一走 `withAuditedTx`；HMAC-SHA256 链式防篡改，结合 `PRAGMA data_version` 增量校验，密钥缺失拒绝重建 |
| 📖 通讯录与 v1 迁移 | `internal/catalog/catalog.go`, `internal/store/migrate.go` (`exportV1ServersIfNeeded`) | 实例目录独立存放在 `servers.json`；旧版 v1 SQLite `servers` 表升级时自动导出至 `catalog.ExportInitial` 并删旧表 |

> [!NOTE]
> `withAuditedTx` 单漏斗模式与同包拆分细节参见 [ADR-0003](../adr/ADR-0003-store-tx-funnel-and-split.md)；`internal/store` 的写操作严禁由 `adminui`、`mcp` 或 `cmd/agent-db` 直接调用。
