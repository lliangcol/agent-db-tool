# 02 隔着玻璃看玩具：怎么查不弄坏？

> **一句话导读**：AI 小帮手想看仓库里有什么玩具，必须先过门口查纸条保安，再进只读玻璃房，想超时还能一秒拉急停闸。

[上一篇：谁在仓库里上班？](01-architecture.md) | [返回总目录](README.md) | [下一篇：借玩具改东西](03-controlled-writes-and-ledger.md)

## 双层防线：门口保安 + 只读玻璃房

```mermaid
flowchart TD
    A["🤖 小帮手递纸条"] --> B["👮 门口查纸条保安"]
    B -- "乱写或越界" --> X["🛑 红灯直接拦下"]
    B -- "纸条规矩" --> C["🪟 送进只读玻璃房"]
    C -- "查钥匙权限过多" --> X
    C -- "仅准看清单" --> D["✅ 隔着玻璃看清单"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    classDef danger fill:#FEF2F2,stroke:#DC2626,color:#7F1D1D,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    class A actor
    class B,C warn
    class X danger
    class D safe
```

> 图注：查纸条保安是第一道软检查，只读玻璃房才是硬底线，就算纸条蒙混过关也碰不到真玩具。

进门前，玻璃房还会先查小帮手拿的钥匙是不是“万能钥匙”。如果发现带有危险高权或展开太多隐藏角色，玻璃房立刻把门锁死；要是连接被临时弄脏了，用完就直接丢弃换新的。

| 防线关卡 | 查什么东西 | 发现问题怎么办 |
| :--- | :--- | :--- |
| 👮 第一层：查纸条保安 | 禁止拆货架、禁止跨仓库乱翻、禁止一次塞多条 | 🛑 当场红灯退回，不进仓库 |
| 🪟 第二层：只读玻璃房 | 核对 11 项高危权限，最多展开 64 个角色 | 🛑 权限过大直接拒绝开门 |
| 🔄 进门后再核对一次 | 看清仓库真实说话习惯后，再次核对纸条 | 🛑 发现写法有歧义就拦下 |

## 聪明分流：人多看备用窗，太旧就换窗

```mermaid
flowchart TD
    Q["🔍 想看清单"] --> P{"怎么选窗口？"}
    P -- "优先备用窗" --> R["🪟 轮流挑备用小窗"]
    R -- "刚坏过在休息" --> C["⏸️ 冷却 15 秒跳过"]
    R -- "玩具清单太旧" --> M["🪟 换回主仓库窗口"]
    R -- "新鲜又健康" --> OK["✅ 隔着玻璃读清单"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    class Q,P,R actor
    class C,M warn
    class OK safe
```

> 图注：看清单时优先去备用小窗，如果某个小窗刚坏过就先让它休息 15 秒，发现清单落后太多就自动切回主窗口。

如果同一个问题一分钟内刚用尺子量过成本，大管家会直接翻记忆本里的测量结果，不用每次都去麻烦仓库。

## 打包清单与 2 秒急停拉闸

```mermaid
sequenceDiagram
    participant U as 🤖 小帮手
    participant M as 🛡️ 仓库大管家
    participant K as 🚨 急停专线
    participant W as 🧸 大玩具仓库

    U->>M: 隔着玻璃看清单
    M->>W: 玻璃房里取清单（最多 100 行每页）
    U->>M: 等太久了，快停下！
    M->>K: 走独立急停专线（2 秒内）
    K->>W: 立刻掐断刚才那次查看
    M-->>U: 返回“已取消”标准回执
```

> 图注：大管家把数字原样写成文字卡片防算错；如果小帮手喊停，大管家会走独立急停专线在 2 秒内叫停。

拿回来的清单如果太大，大管家会自动装订成一页页小册子，超过页数或总大小上限就会在门口截断并提醒；超大数字也会原封不动转成文字，绝不四舍五入丢精度。

| 保护规则 | 限制上限 | 触发后会怎样 |
| :--- | :--- | :--- |
| 📄 分页小册子 | 每页最多 100 行，最多 480 页 | 🟡 超过上限自动截断并标记部分结果 |
| 📦 总包裹重量 | 单次结果总大小不超过 32 兆 | 🟡 到线就停，防止把桌面撑爆 |
| 🚨 独立急停专线 | 喊停后 2 秒内强制掐断 | 🟢 立刻释放仓库，返回取消回执 |

---

## 🔧 给大朋友/工程师看的技术对照卡

| 元数据项 | 当前基线值 |
| :--- | :--- |
| 基线提交 | `d9cbb61` |
| 对应模块 | `internal/guard`, `internal/dbcore`, `internal/engine` |

| 故事概念 | 真实路径与符号 | 关键参数与实现说明 |
| :--- | :--- | :--- |
| 👮 查纸条保安 | `internal/guard/sqlguard.go` (`Inspect`) | 第一层软护栏，拦截 DDL、跨库访问及无界修改 |
| 🪟 只读玻璃房 | `internal/dbcore/cage.go` (`verifyGrantsRaw`, `checkGrantLine`, `TaintConn`) | 检查 `SHOW GRANTS` 中 11 项 `dangerousGrantPrivs`，最多展开 `maxExpandedRoles = 64` 个角色；支持 `sql_mode` 双阶段重检；脏连接通过 `TaintConn` 丢弃 |
| 🔀 读写分流与冷却 | `internal/dbcore/pool.go` (`unhealthyCooldown`)、`internal/dbcore/cage.go` (`CheckReplicaLag`) | 支持 `readPreference`（`auto`/`replica`/`primary`）、`ReadEndpoints` 轮询、15s 故障冷却、`maxLagSeconds` 从库延迟校验 |
| 📏 成本缓存 | `internal/dbcore/pool.go` (`explainCache`) | `EXPLAIN` 结果内存缓存（60s TTL / 256 条上限） |
| 🚨 独立急停专线 | `internal/dbcore/pool.go` (`KillDB`) | 独立控制池绕过 read-cage 握手，2s 预算内执行 `KILL QUERY` |
| 📦 编码与截断 | `internal/dbcore/direct.go`, `internal/store/pages.go` | `BIGINT`/小数无损字符串 + 二进制 Base64；`PageRowLimit = 100`、`MaxPagesPerOp = 480`、`MaxTotalResultBytes = 32MiB` 触发 `QUERY_PARTIAL` |

> [!NOTE]
> `internal/guard/sqlguard.go` 仅作为第一层防误操作软护栏，真正的硬安全底线由 `internal/dbcore/cage.go` 与最小权限数据库账号共同构成（详见 [ADR-0002](../adr/ADR-0002-threat-model-and-audit-policy.md)）。
