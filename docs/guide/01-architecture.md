# 01 谁在仓库里上班？

> **一句话导读**：仓库大管家手下有 4 个分工明确的工作区，大家各干各的活，绝不越界乱串门。

[上一篇：大玩具仓库怎么玩？](00-overview.md) | [返回总目录](README.md) | [下一篇：隔着玻璃看玩具](02-readonly-and-guardrails.md)

## 4 大工作区是怎么分工的？

```mermaid
flowchart TD
    Z1["🚪 前台接待区（接需求）"] --> Z2["🎛️ 总调度室（定计划）"]
    Z2 --> Z3["🛡️ 安检与仓库通道"]
    Z2 --> Z4["📒 账本与钥匙间"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    class Z1,Z2 actor
    class Z3 warn
    class Z4 safe
```

> 图注：客人从前台进来后，先到总调度室统一安排，再分别去安检通道或账本钥匙间，秩序井井有条。

以前大家偶尔会绕过总调度室自己乱改账本，后来大管家定了铁律：所有大事必须先过总调度室，仓库通道绝对不许偷看大账本。

## 第一组：前台接待区与总调度室

```mermaid
flowchart LR
    C1["🚪 快捷钥匙员"] --> E["🎛️ 总调度员"]
    C2["📻 对讲机接线员"] --> E
    C3["🖥️ 网页展示员"] --> E
    C4["📜 墙上口诀牌"] -.-> C2

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    class E,C1,C2,C3,C4 actor
```

> 图注：3 个门面的接待员把请求收齐后，统一交给中间的总调度员处理，墙上口诀牌负责提醒怎么点菜。

| 员工昵称 | 每天的工作 | 绝对不能干的事 |
| :--- | :--- | :--- |
| 🚪 快捷钥匙员 | 听主人敲命令并递交任务 | 🛑 绕过调度员直接改账本 |
| 📻 对讲机接线员 | 把 AI 的点菜变成标准任务 | 🛑 替 AI 跳过安全检查 |
| 🖥️ 网页展示员 | 画控制面板、发口诀给帮手 | 🛑 自己偷偷写操作历史 |
| 🎛️ 总调度员 | 协调安检、排他锁和记账 | 🛑 把没查过的命令放进仓库 |

## 第二组：安检与仓库通道

```mermaid
flowchart TD
    E["🎛️ 总调度员"] --> G1["👮 查纸条保安"]
    G1 --> G2["🪟 只读玻璃房"]
    G2 --> G3["🔀 读写分流通道"]
    E --> G4["📋 标准回执单"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    class E,G4 actor
    class G1,G2 warn
    class G3 safe
```

> 图注：要去仓库拿清单或改东西，必须先过保安和玻璃房，走分流通道进去，出来统一领回执单。

这个工作区只负责和真的大玩具仓库打交道。不管结果是成功还是被拦下，最后都会打成一模一样的标准回执单交给客人。

## 第三组：账本、通讯录与钥匙间

```mermaid
flowchart LR
    S1["📒 带锁大账本"] --- S4["🗄️ 私有档案柜"]
    S2["📖 仓库通讯录"] --- S4
    S3["🔑 贴身钥匙盒"] --- S4
    S5["🏷️ 防调包门牌"] --- S4

    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    class S1,S2,S3,S5 safe
    class S4 actor
```

> 图注：大账本、通讯录、钥匙盒和门牌全部收在私有档案柜里，加上门锁，外人既摸不到也换不掉。

账本只记“谁在什么时候干了什么”，通讯录只记“仓库在哪里”，真密码单独锁在系统钥匙盒里，三样东西分开保管更安全。

---

## 🔧 给大朋友/工程师看的技术对照卡

| 元数据项 | 当前基线值 |
| :--- | :--- |
| 基线提交 | `d9cbb61` |
| 对应模块 | 11 个 `internal/` 包 + 1 个顶层 `skills` 包 + `cmd/agent-db` |

### 11 + 1 包与故事角色映射表

| 工作区 | 真实 Go 包 | 故事角色 | 核心职责 |
| :--- | :--- | :--- | :--- |
| 前台接待 | `cmd/agent-db` | 快捷钥匙员 | CLI 命令解析、信号控制与退出码输出 |
| 前台接待 | `internal/mcp` | 对讲机接线员 | JSON-RPC MCP Server（8 工具 / `--lite` 4 工具） |
| 前台接待 | `internal/adminui` | 网页展示员 | 本地 Web 管理台、认证与多客户端 Skill 分发 |
| 前台接待 | `skills`（顶层包） | 墙上口诀牌 | `//go:embed` 内嵌 `SKILL.md` 及 SHA-256 计算 |
| 总调度室 | `internal/engine` (`Executor`) | 总调度员 | 统一编排预览、提交、写锁、恢复与运维动作 |
| 安检通道 | `internal/guard` | 查纸条保安 | 第一层 SQL 词法护栏（禁 DDL、禁危险操作等） |
| 安检通道 | `internal/dbcore` | 玻璃房与分流通道 | 只读事务笼、读写池轮询、延迟检测、`KillDB`、结果编码 |
| 安检通道 | `internal/apperr` | 标准回执单 | 12 个状态、31 个错误码、7 档退出码与敏感词脱敏 |
| 账本钥匙 | `internal/store` | 带锁大账本 | SQLite 状态机、分页快照、HMAC-SHA256 审计链与 v1 迁移 |
| 账本钥匙 | `internal/catalog` | 仓库通讯录 | `servers.json` 读写、环境/主机/账号策略白名单校验 |
| 账本钥匙 | `internal/secret` | 贴身钥匙盒 | 系统凭据库（Keyring）与 `.env` 安全解析 |
| 账本钥匙 | `internal/netpin` | 防调包门牌 | 多网卡出口 IP 绑定（`pin-egress`） |
| 账本钥匙 | `internal/paths` | 私有档案柜 | 禁入 Git 仓库、禁符号链接/Junction、文件锁与 ACL 加固 |

### 三条架构红线与 ADR 演进记录

| 架构红线 / ADR | 核心约束 | 详细文档 |
| :--- | :--- | :--- |
| 红线 1：`dbcore` 隔离 | 禁止 `internal/dbcore` 依赖 `internal/store`、`sqlite` 或 `adminui` | [ADR-0001 控制面分层收敛](../adr/ADR-0001-control-plane-convergence.md) |
| 红线 2：威胁模型边界 | `sqlguard` 只是软护栏，硬底线是 `dbcore/cage` + 最小权限 DB 账号 | [ADR-0002 威胁模型与审计策略](../adr/ADR-0002-threat-model-and-audit-policy.md) |
| 红线 3：`Store` 写收敛与单漏斗 | `adminui`/`mcp`/`cmd` 禁直写 `Store`；`store` 内写路径统一走 `withAuditedTx` | [ADR-0003 存储层事务漏斗与拆分](../adr/ADR-0003-store-tx-funnel-and-split.md) |
