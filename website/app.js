(() => {
  const i18n = {
    en: {
      'nav.features': 'Features',
      'nav.demo': 'Live Demo',
      'nav.report': 'Report',
      'nav.arch': 'Architecture',
      'nav.mcp': 'MCP',
      'nav.install': 'Install',
      'btn.copy': 'Copy',
      'btn.copied': 'Copied ✓',
      'hero.badge': 'Zero-CGO · Apache-2.0 · v2.1.0',
      'hero.title': 'Safe, Auditable MySQL & MariaDB Access for AI Agents.',
      'hero.sub': 'A single-binary security gateway exposing CLI, MCP (11 tools / 5 --lite), and a local Admin UI—with defense-in-depth read-only cages, human-gated writes, deterministic SQL tuning, and tamper-evident SQLite audits.',
      'hero.ctaDemo': 'Try Interactive Demo',
      'hero.ctaDownload': 'Download v2.1.0',
      'hero.termMsg': 'Layer 1 Lexical Guard + Layer 2 Read-Only Transaction Cage rejected write on production server.',
      'feat.eyebrow': 'Core Capabilities',
      'feat.title': 'Engineered for Agent Autonomy Without Losing Control',
      'feat.sub': 'Every query, write, tuning check, and exported report passes through deterministic guardrails and an auditable local ledger.',
      'feat.c1.title': 'Two-Phase Controlled Writes (Dev/Test Only)',
      'feat.c1.desc': 'Production is read-only by default. Authorized dev/test writes freeze SQL + EXPLAIN plans into an operationId before a human-gated commit.',
      'feat.c2.title': 'Deterministic SQL Tuning (db_analyze_sql)',
      'feat.c2.desc': 'Combines live EXPLAIN + table/index stats with static rules—plus an offline static_only mode with zero DB connection.',
      'feat.c3.title': 'MCP Native (11 Full / 5 --lite)',
      'feat.c3.desc': 'Drop-in stdio MCP server for Claude, Cursor, Antigravity, and Codex with a strict stateless --lite read-only profile.',
      'feat.c4.title': 'OS Keyring Isolation & Hash-Chained Audit',
      'feat.c4.desc': 'Credentials live exclusively in the OS keyring, never in plaintext configs or LLM context. Every state change is sealed in SQLite.',
      'play.eyebrow': 'Interactive Playground',
      'play.title': 'Test Guardrails, SQL Tuning & Approval Gates Live',
      'play.sub': 'Click through four real workflows modeled directly on agent-db-tool\'s CLI & MCP contracts.',
      'play.tab1': '1. Prod Write Block',
      'play.tab2': '2. SQL Tuning (db_analyze_sql)',
      'play.tab3': '3. Two-Phase Human Gate',
      'play.tab4': '4. PII Redaction',
      'play.statusLabel': 'Status',
      'rep.eyebrow': 'Real Engine Output',
      'rep.title': 'Offline Redacted HTML Report',
      'rep.sub': 'Generated directly by agent-db report --stateless --redact. Zero external links, interactive sorting & filtering, and automatic PII masking.',
      'rep.masked': 'Masked: customers.email · customers.phone · customers.ip_addr',
      'rep.fullscreen': 'Open Fullscreen ↗',
      'arch.eyebrow': 'Defense-in-Depth Architecture',
      'arch.title': 'Layered Control Plane & Zero-Trust Boundaries',
      'arch.sub': 'All CLI, MCP, and Admin UI requests funnel through a single Engine Executor before touching any database socket.',
      'arch.guide': 'Illustrated Guide (ZH) ↗',
      'mcp.eyebrow': 'MCP & Quick Install',
      'mcp.title': 'Connect Your AI Client in 30 Seconds',
      'mcp.sub': 'Works over stdio with Claude Desktop, Cursor, Antigravity, and Codex. Choose Full (11 tools) or stateless --lite (5 read-only tools).',
      'mcp.thTool': 'Tool',
      'mcp.thMode': 'Mode',
      'mcp.thDesc': 'Purpose',
      't.list': 'List configured MySQL/MariaDB servers (redacted, no passwords)',
      't.discover': 'Probe engine version, validate least-privilege grants, refresh catalog',
      't.inspect': 'Layered schema inspection (tables / columns / full with indexes & FKs)',
      't.query': 'Execute read-only SQL inside transaction cage & EXPLAIN budget',
      't.analyze': 'Deterministic SQL tuning & static lint (online EXPLAIN or offline static_only)',
      't.preview': 'Step 1 of controlled write: freeze SQL + EXPLAIN into operationId',
      't.commit': 'Step 2 of controlled write: commit frozen operationId (human gate aware)',
      't.status': 'Query authoritative operation state and receipt',
      't.page': 'Paginate stored query result sets',
      't.cancel': 'Cancel in-flight query/write (context cancel or KILL QUERY)',
      't.report': 'Render query operationIds or inline datasets into redacted offline HTML',
    },
    zh: {
      'nav.features': '核心特性',
      'nav.demo': '交互演练',
      'nav.report': '离线报告',
      'nav.arch': '安全架构',
      'nav.mcp': 'MCP 接入',
      'nav.install': '安装',
      'btn.copy': '复制',
      'btn.copied': '已复制 ✓',
      'hero.badge': '零 CGO 单二进制 · Apache-2.0 · v2.1.0',
      'hero.title': '面向 AI Agent 的安全、可审计 MySQL / MariaDB 访问网关。',
      'hero.sub': '单二进制零依赖，统一暴露 CLI、MCP（11 完整 / 5 --lite）与本地 Web 管理台——内置双层只读铁笼、人工签批写入门禁、确定性 SQL 调优诊断与防篡改 SQLite 审计链。',
      'hero.ctaDemo': '立即体验交互演示',
      'hero.ctaDownload': '下载 v2.1.0',
      'hero.termMsg': '第一层 SQL 词法护栏 + 第二层数据库只读事务铁笼已拦截生产库写入操作。',
      'feat.eyebrow': '核心能力',
      'feat.title': '赋予 AI Agent 数据自主权，同时守住安全边界',
      'feat.sub': '每一次查询、写入、调优诊断与报告导出，均经过确定性护栏校验并写入可验证本地账本。',
      'feat.c1.title': '两阶段受控写入（仅限开发/测试库）',
      'feat.c1.desc': '生产环境默认强制只读。已授权的开发/测试写入须先冻结 SQL 与 EXPLAIN 计划生成 operationId，再经人工签批提交。',
      'feat.c2.title': '确定性 SQL 调优（db_analyze_sql）',
      'feat.c2.desc': '结合在线真实 EXPLAIN 与表/索引统计进行确定性诊断，并支持零数据库连接的离线 static_only 模式。',
      'feat.c3.title': '原生 MCP 服务（11 完整 / 5 --lite）',
      'feat.c3.desc': '通过 stdio 一键接入 Claude、Cursor、Antigravity 与 Codex，支持无状态只读 --lite 模式。',
      'feat.c4.title': '系统凭据库隔离 & 哈希链审计',
      'feat.c4.desc': '密码仅存于操作系统凭据库，绝不进入明文配置或大模型上下文；所有状态流转均以 SHA-256 哈希链封存。',
      'play.eyebrow': '交互式演练场',
      'play.title': '在线体验护栏拦截、SQL 调优与人工签批状态机',
      'play.sub': '点击切换 4 个真实工作流场景，直观感受 agent-db-tool 的 CLI 与 MCP 结构化回执。',
      'play.tab1': '1. 生产误写拦截',
      'play.tab2': '2. SQL 调优诊断',
      'play.tab3': '3. 两阶段人工签批',
      'play.tab4': '4. 敏感字段脱敏',
      'play.statusLabel': '当前状态',
      'rep.eyebrow': '真实引擎产物',
      'rep.title': '离线脱敏交互式 HTML 报告',
      'rep.sub': '由 agent-db report --stateless --redact 真实生成：零外链、支持前端排序筛选、并自动遮罩敏感字段。',
      'rep.masked': '已脱敏列：customers.email · customers.phone · customers.ip_addr',
      'rep.fullscreen': '全屏新窗口打开 ↗',
      'arch.eyebrow': '纵深防御架构',
      'arch.title': '控制面收敛与零信任安全边界',
      'arch.sub': '所有 CLI、MCP 与 Admin UI 请求均须经过唯一 Engine Executor 漏斗校验后方能触达数据库套接字。',
      'arch.guide': '图解说明手册 ↗',
      'mcp.eyebrow': 'MCP 接入与安装',
      'mcp.title': '30 秒接入你的 AI 客户端',
      'mcp.sub': '基于标准 stdio 传输，兼容 Claude Desktop、Cursor、Antigravity 与 Codex；可选完整 11 工具或无状态 --lite 5 工具。',
      'mcp.thTool': '工具名',
      'mcp.thMode': '模式',
      'mcp.thDesc': '功能说明',
      't.list': '列出已导入的 MySQL/MariaDB 服务器（脱敏，不含密码）',
      't.discover': '探测引擎版本、校验最小权限并刷新可见库目录',
      't.inspect': '分层检索表结构（tables / columns / full 含复合索引与外键）',
      't.query': '在只读事务铁笼与 EXPLAIN 预算保护下执行只读 SQL',
      't.analyze': '确定性 SQL 调优与静态检查（在线 EXPLAIN 或离线 static_only）',
      't.preview': '两阶段写入第 1 步：冻结 SQL 与 EXPLAIN 计划并生成 operationId',
      't.commit': '两阶段写入第 2 步：按冻结 operationId 提交（支持人工签批门禁）',
      't.status': '按 operationId 读取操作权威状态与回执',
      't.page': '分页读取历史查询结果集',
      't.cancel': '取消在途查询或写操作（上下文取消 / 跨进程 KILL QUERY）',
      't.report': '将查询 operationIds 或内联数据集渲染为脱敏离线 HTML 报告',
    },
  };

  function safeGetLang() {
    try {
      return localStorage.getItem('adb_lang') === 'zh' ? 'zh' : 'en';
    } catch (_) {
      return 'en';
    }
  }

  function safeSetLang(val) {
    try {
      localStorage.setItem('adb_lang', val);
    } catch (_) {}
  }

  let lang = safeGetLang();
  let activeTab = 'block';
  let writeStage = 'idle'; // idle | planned | approval | committed | rejected

  const langBtn = document.getElementById('langToggle');
  const playTitle = document.getElementById('playTitle');
  const playDesc = document.getElementById('playDesc');
  const playInput = document.getElementById('playInput');
  const playActions = document.getElementById('playActions');
  const playBadge = document.getElementById('playBadge');
  const playOutput = document.getElementById('playOutput');

  function applyI18n() {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    langBtn.textContent = lang === 'zh' ? 'EN' : '中文';
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      if (i18n[lang][key]) el.textContent = i18n[lang][key];
    });
    renderPlayground();
  }

  function setBadge(text, kind) {
    playBadge.textContent = text;
    playBadge.className = 'tag ' + (kind === 'red' ? 'tag-red' : kind === 'amber' ? 'tag-amber' : 'tag-emerald');
  }

  function makeBtn(label, cls, onClick) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn btn-sm ' + cls;
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  }

  function renderPlayground() {
    playActions.innerHTML = '';
    const zh = lang === 'zh';

    if (activeTab === 'block') {
      playTitle.textContent = zh ? '生产库只读铁笼与词法护栏拦截' : 'Production Read-Only Cage & Lexical Guardrail';
      playDesc.textContent = zh
        ? '当 AI Agent 尝试对 production 环境执行写操作或 DDL 时，会在入口与数据库事务双层被强制阻断。'
        : 'When an AI Agent attempts a write or DDL on production, both the lexical guardrail and DB transaction cage block it.';
      playInput.textContent = '# delete.sql: DELETE FROM orders WHERE id = 1042\nagent-db query --server shop-prod --database app --file delete.sql';
      setBadge('READY', 'emerald');
      playOutput.textContent = zh
        ? '// 点击左侧按钮模拟在生产库执行 DELETE 语句...'
        : '// Click "Run query on prod" to simulate executing DELETE on production...';
      playActions.appendChild(makeBtn(zh ? '在 prod 上执行 query' : 'Run query on prod', 'btn-danger', () => {
        setBadge('BLOCKED', 'red');
        playOutput.textContent = JSON.stringify({
          schemaVersion: 1,
          serverId: 'shop-prod',
          state: 'BLOCKED',
          errorCode: 'POLICY_REJECTED',
          message: zh
            ? '生产环境禁止通过只读查询路径执行写操作（DELETE / UPDATE / DDL）'
            : 'Write statement blocked: production server is strictly read-only caged',
          guardLayer: 'internal/guard + internal/dbcore',
          auditSeq: 4821,
        }, null, 2);
      }));
    } else if (activeTab === 'analyze') {
      playTitle.textContent = zh ? '确定性 SQL 调优与索引建议' : 'Deterministic SQL Tuning & Index Advisor';
      playDesc.textContent = zh
        ? '通过真实 EXPLAIN、表行数统计与静态规则扫描，定位全表扫描与函数导致的索引失效。'
        : 'Detects full table scans and non-sargable predicates using live EXPLAIN plans, table stats, and static lint rules.';
      playInput.textContent = 'SELECT * FROM orders\nWHERE YEAR(created_at) = 2026 AND status = \'paid\'\nORDER BY amount_usd DESC;';
      setBadge('READY', 'emerald');
      playOutput.textContent = zh
        ? '// 点击运行 db_analyze_sql 查看确定性诊断结果...'
        : '// Click "Analyze Query" to inspect deterministic EXPLAIN & lint findings...';
      playActions.appendChild(makeBtn(zh ? '运行 db_analyze_sql' : 'Analyze Query', 'btn-primary', () => {
        setBadge('2 FINDINGS', 'amber');
        playOutput.textContent = JSON.stringify({
          mode: 'online',
          summary: { severity: 'HIGH', explainType: 'ALL', estimatedRows: 1842000 },
          findings: [
            { rule: 'FUNC_ON_FILTER_COL', detail: 'YEAR(created_at) prevents index range scan on created_at' },
            { rule: 'NO_SELECT_STAR', detail: 'Avoid SELECT * when covering index is possible' },
          ],
          recommendations: {
            index: 'CREATE INDEX idx_orders_status_created ON orders (status, created_at);',
            rewrite: "WHERE status = 'paid' AND created_at >= '2026-01-01' AND created_at < '2027-01-01'",
          },
        }, null, 2);
      }));
    } else if (activeTab === 'write') {
      playTitle.textContent = zh ? '开发/测试库两阶段写入与人工签批' : 'Two-Phase Controlled Write & Human Approval';
      playDesc.textContent = zh
        ? '第 1 步冻结 SQL 与 EXPLAIN 影响行数；第 2 步若触发 HUMAN_APPROVAL_REQUIRED，由人工在终端或 Admin UI 签批。'
        : 'Step 1 freezes SQL + EXPLAIN row estimate; Step 2 pauses for human sign-off before committing.';
      playInput.textContent = 'UPDATE inventory SET stock = stock - 1\nWHERE sku = \'SKU-2048\' AND stock > 0;';

      const renderWriteState = () => {
        playActions.innerHTML = '';
        if (writeStage === 'idle') {
          setBadge('IDLE', 'emerald');
          playOutput.textContent = zh ? '// 第 1 步：点击 Preview 冻结写入计划' : '// Step 1: Click Preview to freeze SQL & EXPLAIN plan';
          playActions.appendChild(makeBtn('1. Preview (db_preview_write)', 'btn-primary', () => {
            writeStage = 'planned';
            renderWriteState();
          }));
        } else if (writeStage === 'planned') {
          setBadge('PLANNED', 'emerald');
          playOutput.textContent = JSON.stringify({
            operationId: 'op_9f3a2c',
            state: 'PLANNED',
            requireHumanCommit: true,
            explainEstimatedRows: 1,
            nextAction: 'db_commit_write',
          }, null, 2);
          playActions.appendChild(makeBtn('2. Agent Commit', 'btn-amber', () => {
            writeStage = 'approval';
            renderWriteState();
          }));
        } else if (writeStage === 'approval') {
          setBadge('HUMAN_APPROVAL_REQUIRED', 'amber');
          playOutput.textContent = JSON.stringify({
            operationId: 'op_9f3a2c',
            state: 'BLOCKED',
            errorCode: 'HUMAN_APPROVAL_REQUIRED',
            message: zh ? '等待人工在 Admin UI 或终端签批确认' : 'Awaiting human approval in Admin UI or CLI',
          }, null, 2);
          playActions.appendChild(makeBtn(zh ? '3a. 人工批准提交' : '3a. Human Approve', 'btn-primary', () => {
            writeStage = 'committed';
            renderWriteState();
          }));
          playActions.appendChild(makeBtn(zh ? '3b. 人工驳回' : '3b. Human Reject', 'btn-danger', () => {
            writeStage = 'rejected';
            renderWriteState();
          }));
        } else if (writeStage === 'committed') {
          setBadge('COMMITTED', 'emerald');
          playOutput.textContent = JSON.stringify({
            operationId: 'op_9f3a2c',
            state: 'COMMITTED',
            rowsAffected: 1,
            auditChain: 'SEALED (SHA-256)',
          }, null, 2);
          playActions.appendChild(makeBtn(zh ? '重置演练' : 'Reset', '', () => {
            writeStage = 'idle';
            renderWriteState();
          }));
        } else {
          setBadge('REJECTED', 'red');
          playOutput.textContent = JSON.stringify({
            operationId: 'op_9f3a2c',
            state: 'REJECTED',
            rowsAffected: 0,
            auditChain: 'SEALED (SHA-256)',
          }, null, 2);
          playActions.appendChild(makeBtn(zh ? '重置演练' : 'Reset', '', () => {
            writeStage = 'idle';
            renderWriteState();
          }));
        }
      };
      renderWriteState();
    } else if (activeTab === 'redact') {
      playTitle.textContent = zh ? '敏感字段与凭据自动脱敏' : 'Automatic PII & Credential Redaction';
      playDesc.textContent = zh
        ? '在渲染离线报告、日志或错误回执时，自动遮罩邮箱、手机号、IP 地址与 DSN 密码。'
        : 'Emails, phone numbers, IP addresses, and DSN secrets are masked before leaving the tool.';
      playInput.textContent = 'agent-db report --ops op_71c2 --out report.html --redact';
      setBadge('REDACTED', 'emerald');
      const maskedSample = {
        email: 'a***@example.com',
        phone: '138****5678',
        ip_addr: '10.20.*.*',
        errorLog: 'dial mysql://ro_user:***@10.0.0.5:3306/app: timeout',
      };
      playOutput.textContent = JSON.stringify(maskedSample, null, 2);
      playActions.appendChild(makeBtn(zh ? '查看下方真实脱敏报告 ↓' : 'Jump to Live Report ↓', 'btn-primary', () => {
        document.getElementById('report-demo').scrollIntoView({ behavior: 'smooth' });
      }));
    }
  }

  document.querySelectorAll('[data-play-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-play-tab]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      activeTab = btn.getAttribute('data-play-tab');
      if (activeTab === 'write') writeStage = 'idle';
      renderPlayground();
    });
  });

  langBtn.addEventListener('click', () => {
    lang = lang === 'en' ? 'zh' : 'en';
    safeSetLang(lang);
    applyI18n();
  });

  async function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {}
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    ta.style.pointerEvents = 'none';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  const copyTimers = new WeakMap();
  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = document.getElementById(btn.getAttribute('data-copy-target'));
      if (!target) return;
      const ok = await copyText(target.textContent.trim());
      if (!ok) return;
      const prevTimer = copyTimers.get(btn);
      if (prevTimer) clearTimeout(prevTimer);
      btn.textContent = i18n[lang]['btn.copied'];
      const timer = setTimeout(() => {
        btn.textContent = i18n[lang]['btn.copy'];
        copyTimers.delete(btn);
      }, 1400);
      copyTimers.set(btn, timer);
    });
  });

  const mcpCode = document.getElementById('mcpJsonCode');
  document.querySelectorAll('[data-mcp-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-mcp-mode]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const mode = btn.getAttribute('data-mcp-mode');
      mcpCode.textContent = JSON.stringify({
        mcpServers: {
          'agent-db': {
            command: 'agent-db',
            args: mode === 'lite' ? ['mcp', '--lite'] : ['mcp'],
          },
        },
      }, null, 2);
    });
  });

  const installSnippets = {
    go: 'go install github.com/lliang/agent-db-tool/cmd/agent-db@latest',
    unix: 'CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/agent-db ./cmd/agent-db\n./bin/agent-db mcp',
    win: "$env:CGO_ENABLED = '0'\ngo build -trimpath '-ldflags=-s -w' -o bin/agent-db.exe ./cmd/agent-db\n.\\bin\\agent-db.exe mcp",
  };
  const installCode = document.getElementById('installCode');
  document.querySelectorAll('[data-install-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-install-tab]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      installCode.textContent = installSnippets[btn.getAttribute('data-install-tab')];
    });
  });

  applyI18n();
})();
