# 05 每天安检与每周大体检

> **一句话导读**：仓库大管家不仅每次改代码都要过 5 道自动化安检门，每周日凌晨还会把 4 个乱按按钮的捣蛋鬼请来做全身大体检。

[上一篇：AI 小帮手怎么点菜？](04-skills-and-mcp.md) | [返回总目录](README.md) | [下一篇：主人怎么亲自进门？](06-cli-and-webui.md)

## 每次改代码的 5 道自动安检门

```mermaid
flowchart TD
    S1["1️⃣ 规矩与红线总检"] --> S2["2️⃣ 漏洞扫描体检"]
    S2 --> S3["3️⃣ 打包单文件并试敲门"]
    S3 --> S4["4️⃣ 单测与短时捣蛋测试"]
    S4 --> S5["5️⃣ 真实仓库实战演练"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    class S1,S2,S3 actor
    class S4 safe
    class S5 warn
```

> 图注：前 4 道安检门会在两个平台上同时运行，只有第 5 道真实仓库演练专门在专用演练机上拉起数据库做并发抓虫。

第 1 道门就像严厉的班主任，里面藏着 9 项细致检查，连跨系统编译、前端网页语法，以及“谁偷绕过了总调度员”都会当场揪出来。

| 安检分组 | 里面具体查什么 | 没通过会怎样 |
| :--- | :--- | :--- |
| 📐 格式与依赖组 | 代码排版、依赖清单对齐、交叉平台静态检查 | 🛑 红灯退回，必须整理干净 |
| 🚧 3 条架构红线组 | ① 仓库通道禁碰账本；② 入口禁绕过调度员写账本；③ 账本写操作禁绕过统一漏斗 | 🛑 架构违规，直接拦截合并 |
| 🌐 前端与漏洞门 | 网页控制板脚本语法与单测、第三方组件漏洞扫描、包装脚本错参退出码=2 | 🛑 有漏洞或退出码不对立刻报错 |

## 周日凌晨大体检与 4 个捣蛋鬼靶场

```mermaid
flowchart LR
    T["⏰ 每周日凌晨 3 点"] --> V["🔍 全量漏洞体检"]
    T --> F["🤪 4 捣蛋鬼按 2 分钟"]
    T --> E["🧸 真实仓库并发抓虫演练"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    class T actor
    class F warn
    class V,E safe
```

> 图注：平时只让捣蛋鬼试探 5 秒钟，到了每周日凌晨会连续放开手脚乱按 2 分钟，再配上一整套真实仓库并发压力测试。

4 个捣蛋鬼专门专挑最容易被怪字符骗过的地方狂轰滥炸，确保不管外面传进来多离谱的文字都不会把大管家搞崩溃。

| 捣蛋鬼编号 | 专门乱按哪里 | 想防住什么坏事 |
| :--- | :--- | :--- |
| 🤪 1 号捣蛋鬼 | 查纸条保安 | 防止怪引号、注释拼法绕过检查 |
| 🤪 2 号捣蛋鬼 | 配置纸条解析器 | 防止乱七八糟的环境配置把程序卡死 |
| 🤪 3 号捣蛋鬼 | 对讲机收信窗口 | 防止超长或畸形点菜报文弄崩对讲机 |
| 🤪 4 号捣蛋鬼 | 玻璃房权限核对器 | 防止千奇百怪的权限授权语句看漏高危权限 |

---

## 🔧 给大朋友/工程师看的技术对照卡

| 元数据项 | 当前基线值 |
| :--- | :--- |
| 基线提交 | `d9cbb61` |
| 对应模块 | `.github/workflows/ci.yml`, `.github/workflows/scheduled-audit.yml`, `test/e2e_mariadb_test.go` |

| 工作流 / 测试文件 | 触发时机与平台 | 核心检查清单 |
| :--- | :--- | :--- |
| `.github/workflows/ci.yml` (`test-and-build`) | `push` (`main`, `feat/*`) 与 `pull_request`；矩阵 `ubuntu-latest` + `windows-latest` | 5 个执行 Step：① 9 项静态与架构校验（`gofmt`、`go mod tidy` diff、`dbcore` 隔离、`Store` 写旁路、`appendAuditTx` 漏斗旁路、本机 `go vet`、`darwin/arm64` 交叉 `go vet`、`node --check`、`node --test`）；② `govulncheck@v1.1.4`；③ `CGO_ENABLED=0` 静态构建与 `bin/db`/`bin/db.cmd` 错误子命令 `exit=2` 冒烟；④ `go test -v -count=1 ./...` + 4 大 Fuzz 各 `5s`；⑤ 仅 `Linux` 安装 MariaDB 并跑 `AGENT_DB_REQUIRE_MARIADB_E2E=1 go test -race -count=1 ./...` |
| `.github/workflows/scheduled-audit.yml` (`deep-audit`) | `cron: '0 3 * * 0'`（周日 03:00 UTC）及手动触发；`ubuntu-latest` | `govulncheck` + 4 大 Fuzz 各 `2m` + MariaDB E2E（`-race`） |
| 4 大 Fuzz 目标 | `./internal/guard`, `./internal/secret`, `./internal/mcp`, `./internal/dbcore` | `FuzzInspectSQL`、`FuzzParseEnv`、`FuzzReadMCPMessage`、`FuzzCheckGrantLine` |
| `test/e2e_mariadb_test.go` | 真实 MariaDB 端到端测试 | 覆盖只读事务笼、两阶段写入、权限拒绝与并发竞态验证 |

> [!NOTE]
> 三条架构红线（`dbcore` 隔离、`Store` 写旁路、`appendAuditTx` 漏斗旁路）均由 CI 第 1 步通过静态依赖与正则扫描强制拦截，保证重构边界不被悄悄破坏。
