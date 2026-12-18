# 🧸 `agent-db-tool` 绘本级图解说明书

> **一句话导读**：用 1 个大玩具仓库的故事、2 张全景海报和 8 篇图解手册，5 分钟看懂这把“AI 安全管库大管家”的全部秘密。

## 全书藏宝图

```mermaid
flowchart TD
    S["🚀 速通：00、02、03"] --> A["🧩 分工：01 员工部门"]
    S --> B["🤖 协作：04 口诀对讲"]
    S --> C["🧪 质检：05 安检与周检"]
    S --> D["🔑 上手：06、07 篇"]

    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    class S safe
    class A,B,C,D actor
```

> 图注：零基础朋友建议先走绿色速通路线（`00` → `02` → `03`），就能看懂 80% 的核心安全机制；其余篇章按需要随时查阅。

## 📖 8 篇图解专题目录

| 篇目 | 故事标题（解决什么问题） | 适合谁看 |
| :--- | :--- | :--- |
| [00 大玩具仓库怎么玩？](00-overview.md) | 为什么需要大管家？4 扇门和房子里都装了什么？ | 所有人（必看首篇） |
| [01 谁在仓库里上班？](01-architecture.md) | 4 大工作区怎么分工？为什么不许越界串门？ | 想看懂模块边界与架构红线 |
| [02 隔着玻璃看玩具](02-readonly-and-guardrails.md) | 怎么防止 AI 乱查、怎么分流备用窗与 2 秒急停？ | 想看懂只读防护与查询链路 |
| [03 借玩具改东西](03-controlled-writes-and-ledger.md) | 怎么两步盖章、断网失联挂锁、防拆骑缝章账本？ | 想看懂受控写入与状态机 |
| [04 AI 小帮手怎么点菜？](04-skills-and-mcp.md) | 墙上口诀怎么分发回滚？对讲机 8 键与 4 键怎么工作？ | 想接 AI 工具或看对讲机规矩 |
| [05 每天安检与每周大体检](05-workflows-and-testing.md) | 每次改代码 5 步红线、周日体检、4 大捣蛋鬼在查啥？ | 想看懂自动化质检与演练 |
| [06 主人怎么亲自进门？](06-cli-and-webui.md) | 快捷钥匙怎么用？7 档信号灯与网页控制板 6 道门锁是什么？ | 想直接敲命令或用网页控制台 |
| [07 钥匙怎么锁好与开新卡？](07-secrets-network-and-setup.md) | 密码存哪里？多网卡门牌、私有档案柜与开卡表怎么填？ | 准备接入新仓库或运维部署 |

## 🎨 故事角色与门面海报清单

| 海报文件 | 嵌入位置 | 覆盖核心模块 | 基线提交 |
| :--- | :--- | :--- | :--- |
| [overview-poster.png](assets/overview-poster.png) | `00-overview.md` | 4 大入口、双层防线、生产/练习区隔离与大账本 | `d9cbb61` |
| [two-phase-write-poster.png](assets/two-phase-write-poster.png) | `03-controlled-writes-and-ledger.md` | 两阶段写入、排他写锁、失联挂锁、崩溃自愈与审计链 | `d9cbb61` |

---

## 🔧 源码变更与指南维护映射表

| 当以下源码发生变更时 | 同步核对并更新的指南 |
| :--- | :--- |
| `cmd/agent-db/`, `bin/`, `internal/apperr/` | [00-overview.md](00-overview.md), [06-cli-and-webui.md](06-cli-and-webui.md) |
| `internal/guard/`, `internal/dbcore/` | [01-architecture.md](01-architecture.md), [02-readonly-and-guardrails.md](02-readonly-and-guardrails.md) |
| `internal/engine/`, `internal/store/`, `internal/catalog/` | [01-architecture.md](01-architecture.md), [03-controlled-writes-and-ledger.md](03-controlled-writes-and-ledger.md) |
| `skills/`, `internal/mcp/`, `internal/adminui/projects.go` | [04-skills-and-mcp.md](04-skills-and-mcp.md) |
| `.github/workflows/`, `test/e2e_mariadb_test.go` | [05-workflows-and-testing.md](05-workflows-and-testing.md) |
| `internal/adminui/server.go`, `internal/secret/`, `internal/netpin/`, `internal/paths/`, `config/` | [06-cli-and-webui.md](06-cli-and-webui.md), [07-secrets-network-and-setup.md](07-secrets-network-and-setup.md) |
