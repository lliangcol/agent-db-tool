# 00 大玩具仓库怎么玩？

> **一句话导读**：`agent-db-tool` 是一位自带安检门和连号账本的仓库大管家，帮主人管住热心又容易手滑的 AI 小帮手。

[返回总目录](README.md) | [下一篇：谁在仓库里上班？](01-architecture.md)

## 为什么需要仓库大管家？

![大玩具仓库全景海报](assets/overview-poster.png)

> 图注：左边是来帮忙或发号施令的人，中间是层层把关的仓库大管家，右边是分好安全等级的大玩具仓库。

大玩具仓库里摆着重要玩具，如果直接把真钥匙交给热心小帮手，它一不小心就会把玩具全倒出来，甚至误删重要货架。有了仓库大管家，小帮手再聪明也得先过保安、进玻璃房、再记账。

| 角色 | 没有大管家时 | 有了大管家后 |
| :--- | :--- | :--- |
| 🤖 热心小帮手 | 拿真钥匙乱跑，容易手滑改坏东西 | ✅ 隔着玻璃看清单，改东西必须先填单 |
| 🧑‍🔧 仓库主人 | 提心吊胆，事后不知道谁动过哪里 | ✅ 打开带锁大账本，每一步都盖着骑缝章 |
| 🧸 大玩具仓库 | 正式仓库和练习区混在一起很危险 | ✅ 正式仓库只许看，练习区才许两步改 |

## 大管家的 4 扇门

```mermaid
flowchart TD
    U["🤖 小帮手 / 🧑‍🔧 主人"] --> D1["🚪 快捷钥匙门（敲命令）"]
    U --> D2["📻 标准对讲机（点菜）"]
    U --> D3["🖥️ 网页控制板（点鼠标）"]
    U --> D4["📜 墙上操作口诀（背规矩）"]
    D1 --> G["🛡️ 仓库大管家统一安检"]
    D2 --> G
    D3 --> G
    D4 -.-> U

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    class U,D1,D2,D3,D4 actor
    class G safe
```

> 图注：不管从哪一扇门进来，最终都要经过仓库大管家的同一套安检门禁，绝不搞特殊通道。

想快速干活的主人可以走快捷钥匙门，习惯点鼠标的可以打开网页控制板。而 AI 小帮手最常用的是标准对讲机，进门前还得先背熟墙上操作口诀。

| 入口名字 | 谁最常用 | 主要拿来干嘛 |
| :--- | :--- | :--- |
| 🚪 快捷钥匙门 | 🧑‍🔧 仓库主人 | 敲一行短指令，立刻查清单、加仓库或体检 |
| 📻 标准对讲机 | 🤖 热心小帮手 | 让 AI 按固定菜单点菜，不会乱编命令 |
| 🖥️ 网页控制板 | 🧑‍🔧 仓库主人 | 看历史账本、导出表格、把口诀发给各处帮手 |
| 📜 墙上操作口诀 | 🤖 热心小帮手 | 反复提醒小帮手不准私自拿真钥匙 |

## 仓库大管家的房子怎么分？

```mermaid
flowchart LR
    R["🧸 大管家之家"] --> A["🚪 入口大厅（4 扇门）"]
    R --> B["🛡️ 核心安检工作室"]
    R --> C["📋 开卡模板与日记本"]
    R --> D["🧪 质检演练场"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    class R actor
    class A,B,C,D safe
```

> 图注：大管家把自己的房子整理得井井有条，门口接待、核心安检、开卡模板和质检演练场各占一个角落。

房子里不仅有接待大家的入口和干活的工作室，还专门留了一个抽屉放开卡申请表和历史设计日记，最里面则是每天自动体检的质检演练场。

---

## 🔧 给大朋友/工程师看的技术对照卡

| 元数据项 | 当前基线值 |
| :--- | :--- |
| 基线提交 | `d9cbb61` |
| 受控文件总数 | `76`（含 `11` 个 `internal/` 包 + `1` 个顶层 `skills` 包） |
| 对应模块 | `cmd/agent-db`, `bin/`, `internal/`, `skills/`, `config/`, `docs/adr/`, `.github/workflows/`, `test/` |

| 故事名字 | 真实路径与符号 | 工程职责说明 |
| :--- | :--- | :--- |
| 🚪 快捷钥匙门 | `cmd/agent-db/main.go`, `bin/db`, `bin/db.cmd` | CLI 主入口与跨平台包装脚本（优先调已构建二进制，缺失时临时编译） |
| 📻 标准对讲机 | `internal/mcp/server.go` (`ServeStdio`) | Stdio MCP Server，支持完整 8 工具与 `--lite` 4 工具模式 |
| 🖥️ 网页控制板 | `internal/adminui/server.go`, `internal/adminui/static/` | 本地 Web 管理台，提供历史审计、导表与多客户端分发 |
| 📜 墙上操作口诀 | `skills/database-access/SKILL.md`, `skills/embed.go` (`BundleSHA256`) | 通过 `//go:embed` 打入单一二进制的内置 Skill 与指纹校验 |
| 📋 开卡申请表 | `config/provision-readonly-user.sql`, `config/server.example.env` | 最小权限只读账号建号 SQL 与服务器配置模板 |
| 📖 历史设计日记 | `docs/adr/ADR-0001-*.md` ~ `ADR-0003-*.md` | 控制面收敛、威胁模型边界、存储层事务漏斗三篇 ADR |
| 🧪 质检演练场 | `.github/workflows/ci.yml`, `scheduled-audit.yml`, `test/e2e_mariadb_test.go` | CI 门禁、周日深度审计、4 大 Fuzz 与真实 MariaDB E2E |

> [!NOTE]
> `agent-db-tool` 采用 `CGO_ENABLED=0` 静态单二进制设计，本地状态控制面使用纯 Go 的 `modernc.org/sqlite`，无需后台常驻守护进程即可运行。
