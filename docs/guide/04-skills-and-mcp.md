# 04 AI 小帮手怎么点菜？

> **一句话导读**：AI 小帮手进门前要先背墙上操作口诀，再用标准对讲机按固定菜单点菜，绝不自己下厨房。

[上一篇：借玩具改东西](03-controlled-writes-and-ledger.md) | [返回总目录](README.md) | [下一篇：每天安检与每周大体检](05-workflows-and-testing.md)

## 墙上操作口诀与全屋分发

```mermaid
flowchart TD
    S["📜 墙上口诀（防篡改）"] --> D["📤 网页控制板一键分发"]
    D --> G1["🌍 6 个全局帮手卧室"]
    D --> G2["📁 5 个项目专属小角落"]
    D -. "发现口诀被改或丢失" .-> R["⏪ 用备份哨兵安全回滚"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    class S,D,G1,G2 actor
    class R warn
```

> 图注：墙上操作口诀直接锁在大管家身体里防篡改，还能通过网页控制板一键贴到多个 AI 工具家里，贴错了也能安全退回。

分发前可以先做一次“假装贴一贴”的演练预览，真贴上去时会先留好备份和新建标记，以后撤回时只撤掉自己贴的块，绝不会误删主人原本写好的笔记。

| 分发机制 | 贴去哪里 / 检查什么 | 安全保护 |
| :--- | :--- | :--- |
| 🌍 全局分发 | 6 个常见 AI 工具的全局技能目录 | ✅ 自带指纹比对，一眼看出同步、漂移还是缺失 |
| 📁 项目分发 | 5 类项目级目录与受控规则标记块 | ✅ 支持演练预览，只更新标记块内部 |
| ⏪ 安全回滚 | 备份存放在独立备份区 | ✅ 靠新建哨兵文件区分，不误删主人原文件 |

## 标准对讲机：9 键完整版与 4 键精简版

```mermaid
flowchart LR
    AI["🤖 AI 小帮手"] --> M["📻 标准对讲机"]
    M --> K1["🟢 看玻璃 4 键"]
    M --> K2["🟡 改东西 2 键"]
    M --> K3["🔵 查进度 3 键"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    class AI,M,K3 actor
    class K1 safe
    class K2 warn
```

> 图注：标准对讲机分成只读 4 键和完整 9 键两种模式，AI 只能按菜单按钮点菜，而且同时最多只接待 8 个人排队点菜。

对讲机支持两种不同的说话格式自动识别，单次点菜报文有大小上限和 120 秒超时保护，防止小帮手说太久把对讲机占死。

| 菜单分组 | 包含按钮 | 适用模式 |
| :--- | :--- | :--- |
| 🟢 看玻璃 4 键 | ① 查通讯录；② 探仓库；③ 看表结构；④ 隔玻璃查清单 | 精简版 + 完整版 |
| 🟡 改东西 2 键 | ① 填申请单预览；② 拿原编号盖章提交 | 仅完整版 |
| 🔵 查进度 3 键 | ① 查操作权威状态；② 分页拉取历史结果；③ 取消在途操作 | 仅完整版 |

## 改完立刻看：跟着最新编号读主窗

```mermaid
sequenceDiagram
    participant AI as 🤖 小帮手
    participant M as 📻 对讲机
    participant W as 🧸 主仓库窗口

    AI->>M: 1. 刚盖章改完玩具（拿到任务编号）
    AI->>M: 2. 报出任务编号，想立刻复查
    M->>W: 跳过备用小窗，直连主窗口
    W-->>AI: 返回最新、未延迟的玩具清单
```

> 图注：平时看清单可以去备用小窗，但刚改完想立刻检查时，只要报出刚才的任务编号，对讲机就会自动切回主窗口，保证看到最新状态。

---

## 🔧 给大朋友/工程师看的技术对照卡

| 元数据项 | 当前基线值 |
| :--- | :--- |
| 基线提交 | `d9cbb61` |
| 对应模块 | `skills`, `internal/adminui`, `internal/mcp`, `internal/engine` |

| 故事概念 | 真实路径与符号 | 工程细节与参数 |
| :--- | :--- | :--- |
| 📜 墙上口诀与指纹 | `skills/database-access/SKILL.md`, `skills/embed.go` (`BundleSHA256`) | `//go:embed` 内嵌二进制，规定禁绕过工具直连、两阶段写入与 `OUTCOME_UNKNOWN` 禁重放 |
| 📤 多客户端分发 | `internal/adminui/projects.go` (`globalClientSpecs`, `projectClientDirs`, `RenderRuleBlock`) | 支持 6 个全局客户端与 5 类项目级目录及 `AGENTS.md`/`CLAUDE.md`/`GEMINI.md` 标记块注入，状态含 `synced`/`drifted`/`missing` |
| ⏪ 备份与哨兵回滚 | `internal/adminui/projects.go` | `dryRun` 演练、备份至 `ui-backups/`（含 `.created.json` 哨兵），已管理列表存 `kv_settings.managed_projects` |
| 📻 对讲机 9 vs 4 工具 | `internal/mcp/server.go` (`liteToolDefs`, `fullOnlyToolDefs`) | `--lite`：`db_list_servers`, `db_discover`, `db_inspect_table`, `db_query`；完整版额外提供 `db_preview_write`, `db_commit_write`, `db_operation_status`, `db_operation_page`, `db_operation_cancel` |
| 📡 双帧协议与并发 | `internal/mcp/server.go` (`ServeStdio`, `maxConcurrentToolCalls`) | 自动识别 `Content-Length` 与 NDJSON 双帧，单报文上限 16MiB，并发信号量 `8`，单调用超时 `120s` |
| 🔍 因果读 | `internal/mcp/server.go` (`afterOperation`) | 完整模式下 `db_query` 支持传 `afterOperation`（引用刚完成的写入 `operationId`），强制路由主库读取最新结果 |

> [!NOTE]
> `skills/embed_test.go` 校验内嵌 `SKILL.md` 的存在性与哈希一致性；非必要请勿直接修改 `skills/database-access/SKILL.md`。
