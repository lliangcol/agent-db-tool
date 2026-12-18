# 07 钥匙怎么锁好与开新卡？

> **一句话导读**：真密码锁在系统自带的贴身钥匙盒里，私有档案柜有 5 重门锁，连接远方仓库还能绑定专属防调包门牌。

[上一篇：主人怎么亲自进门？](06-cli-and-webui.md) | [返回总目录](README.md)

## 贴身钥匙盒与防调包门牌

```mermaid
flowchart LR
    E["📄 临时申请单"] --> K["🔑 贴身钥匙盒"]
    K --> P["🏷️ 防调包门牌"]
    P --> W["🧸 远方大玩具仓库"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    classDef warn fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:2px
    class E actor
    class K safe
    class P,W warn
```

> 图注：主人递上填好密码的申请单后，大管家会把密码拆出来锁进系统贴身钥匙盒，再通过绑定的防调包门牌走固定出口连仓库。

真密码绝不跟通讯录混在一起，也不会印在日志或屏幕上。如果电脑有多条网络出口，主人还能用防调包门牌指定“必须从哪一扇门出去找仓库”。

## 私有档案柜的 5 重安全门锁

```mermaid
flowchart TD
    D["🗄️ 私有档案柜"] --> P1["🚫 1. 禁进代码仓库"]
    D --> P2["🔗 2. 禁快捷替身链接"]
    D --> P3["🛡️ 3. 仅主人能打开"]
    D --> P4["🔐 4. 单人加锁写入"]
    D --> P5["📝 5. 写完再整张替换"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef danger fill:#FEF2F2,stroke:#DC2626,color:#7F1D1D,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    class D actor
    class P1,P2 danger
    class P3,P4,P5 safe
```

> 图注：装账本和通讯录的私有档案柜绝不放进代码仓库，还会拒绝任何替身链接，读写时加锁并整张原子替换。

| 门锁关卡 | 防住什么危险 |
| :--- | :--- |
| 🚫 禁止放进代码仓库 | 防止主人不小心把本地账本和配置传到网上 |
| 🔗 拒绝快捷方式替身 | 防止坏人用假快捷方式把大管家骗去别处写文件 |
| 🛡️ 专属门禁与文件锁 | 防止同一台电脑的别人偷看，或两个程序同时写坏账本 |

## 两份开卡申请表：先办只读卡，再填通讯录

```mermaid
flowchart LR
    T1["📋 表 1：开只读小卡"] --> T2["📋 表 2：写入通讯录"]
    T2 --> T3["✅ 钥匙进盒，大管家正式上岗"]

    classDef actor fill:#EFF6FF,stroke:#2563EB,color:#1E3A8A,stroke-width:2px
    classDef safe fill:#ECFDF5,stroke:#059669,color:#064E3B,stroke-width:2px
    class T1,T2 actor
    class T3 safe
```

> 图注：新接入一个大玩具仓库只要两步：先请仓库管理员照着模板发一张只有看权限的小卡，再填好环境模板导入大管家通讯录。

开卡表里还可以勾选“强制加密通道”、“只许在正式仓库隔玻璃看”，以及写清楚哪些备用窗口可以分担查询压力。

---

## 🔧 给大朋友/工程师看的技术对照卡

| 元数据项 | 当前基线值 |
| :--- | :--- |
| 基线提交 | `d9cbb61` |
| 对应模块 | `internal/secret`, `internal/netpin`, `internal/paths`, `config/` |

| 故事概念 | 真实路径与符号 | 实现与配置要点 |
| :--- | :--- | :--- |
| 🔑 贴身钥匙盒 | `internal/secret/keyring.go`, `internal/secret/envfile.go` | 凭据存入 OS 系统凭据库（Keyring）；测试环境支持 `AGENT_DB_TEST_KEYRING_FILE`；`.env` 解析含单双引号与转义处理 |
| 🏷️ 防调包门牌 | `internal/netpin/interfaces.go` (`pin-egress` 等平台实现) | 支持枚举本机网卡并将出站连接绑定到指定源 IP，防止多网卡路由漂移 |
| 🗄️ 私有档案柜 5 重防护 | `internal/paths/paths.go`, `lock_*.go`, `reparse_*.go` | `AssertOutsideRepo` 禁入仓库、`RejectSymlinks` 禁符号链接与 Windows ReparsePoint/Junction、Windows `icacls` ACL 加固、跨进程文件锁、临时文件原子写 |
| 📋 开卡表 1（建号 SQL） | `config/provision-readonly-user.sql` | 最小权限建号模板（`GRANT SELECT, SHOW VIEW`，禁 `FILE`/`SUPER`/`WITH GRANT OPTION`） |
| 📋 开卡表 2（环境模板） | `config/server.example.env` | 包含 `AGENT_DB_ENV`、`AGENT_DB_PRODUCTION_READONLY`、`DB_SSL*`、`DB_READ_ENDPOINTS` 及白名单变量示例 |

> [!NOTE]
> 请勿将包含真实密码的 `.env` 文件提交到 Git 仓库；导入完成后密码即写入系统凭据库，临时环境文件应及时清理。
