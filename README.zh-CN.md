# agent-db-tool

[English](README.md) | 简体中文

[![CI](https://github.com/lliangcol/agent-db-tool/actions/workflows/ci.yml/badge.svg)](https://github.com/lliangcol/agent-db-tool/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lliangcol/agent-db-tool?sort=semver)](https://github.com/lliangcol/agent-db-tool/releases/latest)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](https://go.dev/)
[![Go Report Card](https://goreportcard.com/badge/github.com/lliangcol/agent-db-tool)](https://goreportcard.com/report/github.com/lliangcol/agent-db-tool)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Live Demo](https://img.shields.io/badge/Website-Live%20Demo-10b981)](https://lliangcol.github.io/agent-db-tool/)

面向 AI Agent 与工程师的零 CGO、单二进制 **受控 MySQL / MariaDB 访问网关**。

提供纵深防御的只读事务铁笼、带人工签批门禁的两阶段受控写入、操作系统级凭据隔离以及防篡改本地审计链，并通过 **CLI**、**MCP（Model Context Protocol）** 与 **本地 Web 管理台** 对外服务。

> **[交互式官网与在线演示](https://lliangcol.github.io/agent-db-tool/)** · **[更新日志](CHANGELOG.md)** · **[图解说明手册](docs/guide/README.md)**

---

## 60 秒全功能演示

https://github.com/user-attachments/assets/b2d899db-f508-4571-85d6-e9e277858587

---

## 核心特性

- **零 CGO 单二进制**：基于 `CGO_ENABLED=0` 构建跨平台静态二进制（Linux / macOS / Windows），内置纯 Go SQLite 账本（`modernc.org/sqlite`）与嵌入式 Web 管理台静态资源。
- **双层纵深只读防线**：
  - 第一层（`internal/guard`）：SQL 词法护栏，拦截多语句、DDL/DCL、`SELECT ... INTO` 以及无 `WHERE` 条件的 `UPDATE`/`DELETE`。
  - 第二层（`internal/dbcore`）：数据库侧只读事务铁笼（`SET TRANSACTION READ ONLY` + `START TRANSACTION READ ONLY`），配合最小权限建号脚本（`config/provision-readonly-user.sql`）与 `EXPLAIN` 扫描成本预算拦截。
- **两阶段受控写入（仅限开发/测试库）**：
  - `production` 与 `preproduction` 环境默认强制只读拦截。
  - 已授权的 `development`/`test` 环境写入须先执行 **第 1 步（`db_preview_write` / `exec --preview`）** 冻结 SQL 与 `EXPLAIN` 计划并获取 `operationId`，再执行 **第 2 步（`db_commit_write` / `exec --commit`）** 提交，支持强制人工签批门禁（`HUMAN_APPROVAL_REQUIRED`）。
- **确定性 SQL 调优与静态规范诊断（`analyze` / `db_analyze_sql`）**：结合在线真实 `EXPLAIN` 执行计划与表/索引统计信息进行确定性诊断，并支持省略数据库连接的离线 `static_only` 静态分析模式。
- **系统凭据库隔离**：密码统一存入操作系统凭据库（Windows Credential Manager / macOS Keychain / Linux Secret Service），并在所有错误回执、日志与导出报告中自动脱敏。
- **MCP Server（完整模式 & `--lite` 轻量模式）**：
  - **完整模式（`agent-db mcp`）**：提供 11 个工具，覆盖实例发现、分层表结构检索、因果只读查询、SQL 调优诊断、两阶段写入、操作状态/分页/取消及离线报告渲染。
  - **轻量模式（`agent-db mcp --lite`）**：仅提供 5 个无状态只读工具（`db_list_servers`、`db_discover`、`db_inspect_table`、`db_query`、`db_analyze_sql`）。
- **离线脱敏交互式 HTML 报告**：将历史查询 `operationIds` 或内联数据集渲染为零外链、自动脱敏敏感字段的独立离线 HTML 报告。
- **防篡改审计链**：所有操作与状态流转均写入带哈希链校验的 SQLite 审计账本（`agent-db audit verify`）。

---

## 为什么选择 `agent-db-tool`？

| 能力维度 | 裸连 DB MCP | 通用 SQL 客户端 | `agent-db-tool` |
| :--- | :--- | :--- | :--- |
| **只读安全隔离** | 仅靠 Prompt / 正则 | 依赖人工自律 | 词法护栏 + 数据库 `READ ONLY` 事务铁笼 + `EXPLAIN` 扫描预算 |
| **写入治理** | 直接执行或完全禁用 | 直接执行 | 两阶段 `preview` -> `commit`，支持强制人工签批门禁 |
| **凭据安全** | 明文 `.env` / JSON | 本地配置文件 | 操作系统凭据库（`go-keyring`）+ 错误/日志/报告自动脱敏 |
| **部署形态** | Node / Python / Docker | 重量级桌面端 | 单一 `CGO_ENABLED=0` 静态二进制（CLI + MCP + Web 管理台） |
| **审计与报告** | 普通文本日志 | 导出 CSV/JSON | 哈希链防篡改 SQLite 审计账本 + 零外链脱敏 HTML 报告 |

---

## 安装

### 方式一：`go install`（需 Go 1.26+）

```bash
go install github.com/lliangcol/agent-db-tool/cmd/agent-db@latest
```

> **说明：** 由于 `go.mod` 未带 `/v2` 主版本后缀，`@latest` 会拉取 `main` 分支最新构建而非 `v2.x` 标签；如需固定版本化的 `v2.x` 预编译包（含 SHA-256 校验与构建溯源），请使用方式二（GitHub Releases）。

### 方式二：下载预编译二进制

前往 [GitHub Releases](https://github.com/lliangcol/agent-db-tool/releases) 下载对应系统与架构的压缩包，将 `agent-db`（或 `agent-db.exe`）放入 `PATH`。

### 方式三：源码编译

**Linux / macOS (`bash`)：**

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/agent-db ./cmd/agent-db
```

**Windows (`pwsh`)：**

```powershell
$env:CGO_ENABLED = '0'
go build -trimpath '-ldflags=-s -w' -o bin/agent-db.exe ./cmd/agent-db
```

仓库同时提供跨平台包装脚本 `bin/db`（Unix/macOS）与 `bin/db.cmd`（Windows），优先调用已构建二进制并在缺失时回退临时 `go build` 执行（保留调用方当前工作目录）。

---

## 快速开始

1. 使用 [config/provision-readonly-user.sql](config/provision-readonly-user.sql) 创建最小权限数据库账号，并参考 [config/server.example.env](config/server.example.env) 准备连接配置。

2. **导入服务器**（密码自动写入系统凭据库）：

```bash
# Linux / macOS
./bin/agent-db server add --from-env .local/server.env --alias shop-dev
```

```powershell
# Windows (pwsh)
.\bin\agent-db.exe server add --from-env .local\server.env --alias shop-dev
```

3. **只读查询、SQL 调优诊断与流式导出**：

```bash
./bin/agent-db query --server shop-dev --database app --file query.sql
./bin/agent-db analyze --server shop-dev --database app --file query.sql
./bin/agent-db analyze --file query.sql   # 离线静态分析模式
./bin/agent-db export --server shop-dev --database app --file query.sql --out out.csv --format csv
```

4. **启动 MCP Server 或本地 Web 管理台**：

```bash
./bin/agent-db mcp          # 完整 11 工具 stdio MCP Server
./bin/agent-db mcp --lite   # 5 工具无状态只读 MCP Server
./bin/agent-db ui           # 本地 Web 管理台（127.0.0.1）
```

---

## MCP 客户端接入

在 MCP 客户端（如 Claude Desktop、Cursor、Antigravity、Codex）中配置 stdio 启动项：

```json
{
  "mcpServers": {
    "agent-db": {
      "command": "agent-db",
      "args": ["mcp"]
    }
  }
}
```

如需严格无状态只读，可将参数改为 `["mcp", "--lite"]`。

### MCP 工具清单

| 工具名 | 模式 | 说明 |
| :--- | :--- | :--- |
| `db_list_servers` | Lite & 完整 | 列出已导入的 MySQL/MariaDB 服务器（脱敏，不含密码） |
| `db_discover` | Lite & 完整 | 探测引擎版本、校验最小权限并刷新可见业务库目录 |
| `db_inspect_table` | Lite & 完整 | 分层检索表结构（`detail=tables\|columns\|full`，含索引与外键） |
| `db_query` | Lite & 完整 | 在只读事务铁笼与 `EXPLAIN` 预算保护下执行只读 SQL |
| `db_analyze_sql` | Lite & 完整 | 确定性 SQL 调优诊断与静态规范检查（支持在线真实 `EXPLAIN` 与离线 `static_only`） |
| `db_preview_write` | 完整 | 两阶段写入第 1 步（仅开发/测试库）：冻结 SQL 与 `EXPLAIN` 并返回 `operationId` |
| `db_commit_write` | 完整 | 两阶段写入第 2 步：按冻结 `operationId` 提交（支持强制人工签批） |
| `db_operation_status` | 完整 | 按 `operationId` 查询操作权威状态与回执 |
| `db_operation_page` | 完整 | 分页读取历史查询结果集 |
| `db_operation_cancel` | 完整 | 取消在途查询或写操作（同进程上下文取消 / 跨进程 `KILL QUERY`） |
| `db_render_report` | 完整 | 将历史查询 `operationIds` 或内联数据集渲染为脱敏离线 HTML 报告 |

---

## 测试与门禁

```powershell
$env:CGO_ENABLED = '0'
gofmt -l .
go vet ./...
node --check internal/adminui/static/app.js
node --check internal/adminui/static/report.js
node --test internal/adminui/static/app_test.mjs
go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...
go test -v -count=1 ./...
go test -fuzz=FuzzInspectSQL -fuzztime=5s ./internal/guard
go test -fuzz=FuzzAnalyzeSQL -fuzztime=5s ./internal/sqlanalyze
go test -fuzz=FuzzParseEnv -fuzztime=5s ./internal/secret
go test -fuzz=FuzzReadMCPMessage -fuzztime=5s ./internal/mcp
go test -fuzz=FuzzCheckGrantLine -fuzztime=5s ./internal/dbcore
go test -fuzz=FuzzRenderHTMLReport -fuzztime=5s ./internal/viz

# Linux 真实 MariaDB E2E + 竞态检测：
# AGENT_DB_REQUIRE_MARIADB_E2E=1 go test -race -count=1 ./...
```

---

## 架构与文档

- **架构决策记录（ADR）与设计规格**：
  - 控制面分层收敛：[docs/adr/ADR-0001-control-plane-convergence.md](docs/adr/ADR-0001-control-plane-convergence.md)
  - 威胁模型、纵深边界与审计策略：[docs/adr/ADR-0002-threat-model-and-audit-policy.md](docs/adr/ADR-0002-threat-model-and-audit-policy.md)
  - 存储层审计事务收敛与拆分：[docs/adr/ADR-0003-store-tx-funnel-and-split.md](docs/adr/ADR-0003-store-tx-funnel-and-split.md)
  - SQL 调优分析器设计规格：[docs/spec/sql-tuning-analyze.md](docs/spec/sql-tuning-analyze.md)
- **内置 Agent Skills**：
  - [database-access](skills/database-access/SKILL.md)
  - [sql-tuning](skills/sql-tuning/SKILL.md)
- **图解说明手册（零基础可读）**：[docs/guide/README.md](docs/guide/README.md)
- **安全策略**：[SECURITY.md](SECURITY.md)
- **贡献指南**：[CONTRIBUTING.md](CONTRIBUTING.md)

---

## 社区与支持

- **问题咨询与方案讨论**：[GitHub Discussions](https://github.com/lliangcol/agent-db-tool/discussions)
- **缺陷反馈与功能建议**：[GitHub Issues](https://github.com/lliangcol/agent-db-tool/issues/new/choose)
- **安全漏洞私密披露**：[GitHub Security Advisories](https://github.com/lliangcol/agent-db-tool/security/advisories/new)
- **更新日志与版本发布**：[CHANGELOG.md](CHANGELOG.md) · [GitHub Releases](https://github.com/lliangcol/agent-db-tool/releases)

---

## 开源协议

基于 [Apache License 2.0](LICENSE) 开源。
