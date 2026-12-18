# 06 主人怎么亲自进门？

> **一句话导读**：主人既可以拿快捷钥匙直接敲命令，也可以打开带 6 道门锁的本地网页控制板看账本和导出表格。

[上一篇：每天安检与每周大体检](05-workflows-and-testing.md) | [返回总目录](README.md) | [下一篇：钥匙怎么锁好与开新卡](07-secrets-network-and-setup.md)

## 快捷钥匙门：记账模式与轻装直连

```mermaid
flowchart TD
    K["🔑 拿起快捷钥匙"] --> B{"门上有现成工具吗？"}
    B -- "有" --> R["🚀 直接开门办事"]
    B -- "没有" --> C["🔨 现场现造一把临时钥匙"]
    C --> R
    R --> M{"选哪种模式？"}
    M -- "记账模式（默认）" --> S["📒 进大账本并按页打包"]
    M -- "轻装直连模式" --> L["⚡ 不写大账本直接返回"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    class K,B,C,R,M actor
    class S safe
    class L warn
```

> 图注：快捷钥匙找不到现成程序时会临时现造一把；平时默认记入大账本，而轻装直连模式不记大账本，若想改玩具必须主人额外开绿灯。

平时还能边看边一条条往外吐结果，或者定期清理过期的旧分页小册子，省出大账本的空间。

## 7 档标准回执信号灯

```mermaid
flowchart LR
    R["📋 标准回执（自动脱敏）"] --> G["🟢 0 号绿灯：圆满完成"]
    R --> Y["🟡 2~5 号黄灯：拦下断网"]
    R --> D["🔴 6~7 号红灯：挂锁受损"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    classDef danger fill:#FEF2F2,stroke:#DC2626,color:#7F1D1D,stroke-width:2px
    class R actor
    class G safe
    class Y warn
    class D danger
```

> 图注：大管家把所有结果都贴上信号灯编号，并在递出来前先擦掉任何疑似密码的字样，防止悄悄漏出去。

| 信号灯编号 | 代表什么状况 | 主人该怎么处理 |
| :--- | :--- | :--- |
| 🟢 `0` | 一切顺利完成 | ✅ 直接看结果 |
| 🟡 `2` | 纸条参数写错了或预算超标 | ⏸️ 检查写法再试 |
| 🟡 `3` | 策略拦截、权限不够或被占座牌挡住 | ⏸️ 换练习区或等前面完成 |
| 🟡 `4` | 仓库连不上、钥匙不对或备用窗太旧 | ⏸️ 检查网络、钥匙或切主窗 |
| 🟡 `5` | 主动取消、回滚或结果被截断 | ⏸️ 缩小查询范围或查明原因 |
| 🔴 `6` | 正在进行中或“失联挂锁” | 🛑 查清账本后再决定是否解锁 |
| 🔴 `7` | 大账本连号骑缝章断掉了 | 🛑 立刻停手，排查账本是否被篡改 |

## 网页控制板：6 道门锁与安全导表

```mermaid
flowchart TD
    U["🧑‍🔧 主人打开面板"] --> L1["🔒 1~2 锁：本机与门票"]
    L1 --> L2["🔒 3~4 锁：饼干与暗号"]
    L2 --> L3["🔒 5~6 锁：来路与超时"]
    L3 --> W["✅ 安全看账与导表"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    class U actor
    class L1,L2,L3 warn
    class W safe
```

> 图注：网页控制板只给本机主人开，靠 6 道门锁挡住外部网页偷点；导出表格时会拍一张同一时刻的快照，还会把危险公式字符清洗掉。

---

## 🔧 给大朋友/工程师看的技术对照卡

| 元数据项 | 当前基线值 |
| :--- | :--- |
| 基线提交 | `d9cbb61` |
| 对应模块 | `cmd/agent-db`, `bin/`, `internal/apperr`, `internal/adminui` |

| 故事概念 | 真实路径与符号 | 技术参数与边界 |
| :--- | :--- | :--- |
| 🔑 跨平台包装脚本 | `bin/db`, `bin/db.cmd` | 优先调用 `bin/agent-db`（或 `.exe`），缺失时回退 `go build` 临时编译并保留调用方 `Cwd` |
| ⚡ 轻装直连模式 | `cmd/agent-db/main.go` (`--stateless`, `--stream`) | `--stateless` 默认 TSV；`exec --stateless` 需 `AGENT_DB_ALLOW_STATELESS_WRITE=1` 否则报 `STATELESS_WRITE_BLOCKED`；`--stream` 输出 `start`/`data`/`terminal` NDJSON；`compact` 清理过期结果页 |
| 📋 统一回执与脱敏 | `internal/apperr/errors.go` (`Receipt`, `SanitizeMessage`) | 定义 12 个权威状态、31 个错误码、7 档退出码（`0,2,3,4,5,6,7`）；自动脱敏 URL/MySQL DSN/KV 密码并截断 1024B |
| 🔒 网页控制板 6 道门锁 | `internal/adminui/server.go` | ① 仅监听 `127.0.0.1`；② 60s 一次性 `#ticket=`；③ `HttpOnly; SameSite=Strict` 按端口隔离 Cookie；④ `X-UI-CSRF` 请求头；⑤ `Host`/`Origin`/`Sec-Fetch-Site`/CSP 校验；⑥ 30min 空闲自动退出 |
| 📊 安全导表 | `internal/adminui/server.go`, `internal/store/pages.go` (`BeginExportSnapshot`), `SanitizeFormulaCell` | `/api/history/export` 通过单 WAL 事务分批流式导出 `json`/`csv`/`tsv`，并防 CSV 公式注入 |

> [!NOTE]
> `cmd/agent-db/cli_common.go` 复用与 `internal/engine/executor.go` 的统一编排，确保 CLI 与 Web 管理台不会各自复制两套逻辑（参见 [ADR-0001](../adr/ADR-0001-control-plane-convergence.md)）。
