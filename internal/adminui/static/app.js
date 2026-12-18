(() => {
  'use strict';

  const state = {
    csrf: '', port: 0, idleSec: 1800, idleRemain: 1800, activeView: 'sql',
    servers: [], interfaces: [], history: [], unknownOps: [], historyTotal: 0, historyOffset: 0, historyLimit: 25,
    historyStats: null, selectedOpIds: new Set(), auditEntries: [], auditVerify: null, doctor: null, projectsData: null,
    selectedServerId: '', cfgModalServerId: '', selectedDb: '', expandedServers: new Set(), expandedDbs: new Set(),
    tablesByKey: {}, tableColsByKey: {}, lastQueryOpId: '', lastQueryPage: 0, lastQueryStmt: 0, lastQueryTotalPages: 1,
    queryReqSeq: 0, inspectReqSeq: 0, historyReqSeq: 0, analyzeReqSeq: 0, lastAnalyzeReport: null,
    userCollapsedExplorer: false, cmdActiveIdx: 0, idleTimerId: null, drawerWide: false, lastPreviewOp: null, isShutDown: false,
  };
  const VIEW_TITLES = { sql: 'SQL 工作台', servers: '实例与网卡', history: '操作记录', projects: '项目与 Skill', audit: '审计链与诊断' };

  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const escIdent = (v) => String(v ?? '').replace(/`/g, '``');
  const isProdEnv = (env) => ['prod', 'production', 'preprod', 'preproduction'].includes(String(env || '').toLowerCase());
  const isQuerySuccess = (st) => ['VALIDATED', 'QUERY_SUCCEEDED', 'QUERY_PARTIAL'].includes(st);
  const STATE_LABELS = Object.assign(Object.create(null), {
    VALIDATED: '校验通过',
    PLANNED: '待签批',
    IN_FLIGHT: '执行中',
    QUERY_SUCCEEDED: '查询成功',
    QUERY_PARTIAL: '部分返回',
    QUERY_FAILED: '查询失败',
    QUERY_CANCELLED: '已取消',
    COMMITTED: '已提交',
    ROLLED_BACK: '已回滚',
    DDL_APPLIED: 'DDL 已生效',
    BLOCKED: '已拦截',
    OUTCOME_UNKNOWN: '结果未知',
  });
  const formatState = (st) => (st ? (STATE_LABELS[st] || String(st)) : '-');
  const envChipClass = (env) => {
    const e = String(env || '').toLowerCase();
    return ['prod', 'production', 'preprod', 'preproduction'].includes(e) ? 'chip-prod' : (['test', 'staging', 'stg'].includes(e) ? 'chip-stg' : 'chip-dev');
  };

  function toast(msg, kind = 'ok') {
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    $('toastStack').appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function api(url, opts = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    if (state.csrf) headers['X-UI-CSRF'] = state.csrf;
    state.idleRemain = state.idleSec;
    try {
      const res = await fetch(url, Object.assign({ credentials: 'same-origin', cache: 'no-store', headers }, opts));
      return await res.json().catch(() => ({ ok: false, message: `HTTP ${res.status}` }));
    } catch (err) {
      return { ok: false, message: (err && err.message) || '网络请求失败' };
    }
  }

  async function postAction(url, body, okMsg) {
    const res = await api(url, { method: 'POST', body: JSON.stringify(body) });
    const errMsg = res.message || (res.receipt && (res.receipt.message || res.receipt.errorCode)) || res.errorCode || '操作失败';
    toast(res.ok ? okMsg : errMsg, res.ok ? 'ok' : 'err');
    if (res.ok) await loadAll();
    return res;
  }

  async function withBusy(btn, busyText, fn) {
    if (!btn || btn.disabled) return;
    const origText = btn.textContent;
    btn.disabled = true;
    if (busyText) btn.textContent = busyText;
    try { return await fn(); }
    finally { btn.disabled = false; btn.textContent = origText; }
  }

  function uiConfirm(msg, title = '确认操作', danger = false) {
    const modal = $('modalConfirm');
    if (!modal || !modal.dataset || modal.dataset.confirmModal !== '1') return Promise.resolve(confirm(msg));
    return new Promise((resolve) => {
      $('confirmTitle').textContent = title;
      $('confirmMessage').textContent = msg;
      const okBtn = $('btnConfirmOk'), cancelBtn = $('btnConfirmCancel');
      okBtn.className = danger ? 'btn-xs btn-danger' : 'btn-pri';
      modal.classList.remove('hidden');
      const cleanup = (val) => {
        modal.classList.add('hidden');
        okBtn.removeEventListener('click', onOk);
        cancelBtn.removeEventListener('click', onCancel);
        document.removeEventListener('keydown', onKey, true);
        resolve(val);
      };
      const onOk = () => cleanup(true);
      const onCancel = () => cleanup(false);
      const onKey = (e) => {
        if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); cleanup(false); }
        else if (e.key === 'Enter') {
          e.preventDefault();
          e.stopPropagation();
          const onCancelBtn = e.target === cancelBtn || (typeof document !== 'undefined' && document.activeElement === cancelBtn);
          cleanup(!onCancelBtn);
        }
      };
      okBtn.addEventListener('click', onOk);
      cancelBtn.addEventListener('click', onCancel);
      document.addEventListener('keydown', onKey, true);
      okBtn.focus();
    });
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    try { localStorage.setItem('adb_ui_theme', theme); } catch {}
  }

  function setPaneVisible(paneEl, resizerEl, visible, toggleBtn) {
    paneEl.classList.toggle('hidden', !visible);
    if (resizerEl) resizerEl.classList.toggle('hidden', !visible);
    if (toggleBtn) toggleBtn.classList.toggle('active-toggle', visible);
  }

  function setLeftVisible(visible, byUser = false) {
    if (byUser) state.userCollapsedExplorer = !visible;
    setPaneVisible($('explorerPane'), $('resizerLeft'), state.activeView === 'sql' && visible, $('btnTopLeft'));
  }

  function setRightVisible(visible) { setPaneVisible($('contextDrawer'), $('resizerRight'), visible, $('btnToggleDrawer')); }
  function openDetailDrawer(title, opts = {}) {
    $('inspectTitle').textContent = title;
    state.drawerWide = Boolean(opts.wide);
    $('contextDrawer').classList.toggle('wide', state.drawerWide);
    setRightVisible(true);
  }

  function initResizers() {
    const root = document.documentElement.style;
    try {
      ['--left-w', '--right-w', '--sql-h'].forEach((v) => { const s = localStorage.getItem(`adb_${v}`); if (s) root.setProperty(v, s); });
    } catch {}
    const bindDrag = (el, axis, cssVar, min, max, defVal, calcFn) => {
      el.addEventListener('dblclick', () => { root.setProperty(cssVar, `${defVal}px`); try { localStorage.setItem(`adb_${cssVar}`, `${defVal}px`); } catch {} });
      el.addEventListener('mousedown', (e) => {
        e.preventDefault();
        el.classList.add('active');
        document.body.classList.add(axis === 'x' ? 'resizing' : 'resizing-h');
        const onMove = (ev) => { const v = `${Math.max(min, Math.min(max, calcFn(ev)))}px`; root.setProperty(cssVar, v); try { localStorage.setItem(`adb_${cssVar}`, v); } catch {} };
        const onUp = () => { el.classList.remove('active'); document.body.classList.remove('resizing', 'resizing-h'); document.removeEventListener('mousemove', onMove); document.removeEventListener('mouseup', onUp); };
        document.addEventListener('mousemove', onMove);
        document.addEventListener('mouseup', onUp);
      });
    };
    bindDrag($('resizerLeft'), 'x', '--left-w', 180, 460, 245, (ev) => ev.clientX - 48);
    bindDrag($('resizerRight'), 'x', '--right-w', 280, 720, 390, (ev) => window.innerWidth - ev.clientX);
    bindDrag($('resizerSql'), 'y', '--sql-h', 110, 540, 225, (ev) => ev.clientY - $('sqlEditorWrap').getBoundingClientRect().top);
  }

  function switchView(view) {
    state.activeView = view;
    document.querySelectorAll('.view').forEach((v) => v.classList.add('hidden'));
    $({ sql: 'viewSql', servers: 'viewServers', history: 'viewHistory', projects: 'viewProjects', audit: 'viewAudit' }[view] || 'viewSql').classList.remove('hidden');
    document.querySelectorAll('#mainTabs .tab, .actbar .act-btn[data-view]').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    if ($('topbarViewTitle')) $('topbarViewTitle').textContent = VIEW_TITLES[view] || 'SQL 工作台';
    const isSql = view === 'sql';
    $('btnTopLeft').classList.toggle('hidden', !isSql);
    $('btnToggleExplorer').classList.toggle('hidden', !isSql);
    setLeftVisible(isSql && !state.userCollapsedExplorer && window.innerWidth >= 860, false);
    setRightVisible(false);
    refreshView(view);
  }

  function deepUnpackJSON(val, depth = 0) {
    if (depth > 4) return val;
    if (typeof val === 'string') {
      const t = val.trim();
      if ((t.startsWith('{') && t.endsWith('}')) || (t.startsWith('[') && t.endsWith(']'))) {
        try { return deepUnpackJSON(JSON.parse(t), depth + 1); } catch { return val; }
      }
      return val;
    }
    if (Array.isArray(val)) return val.map((x) => deepUnpackJSON(x, depth + 1));
    if (val && typeof val === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(val)) out[k] = deepUnpackJSON(v, depth + 1);
      return out;
    }
    return val;
  }

  function renderJsonNode(val, keyName, depth, isRoot) {
    const keyHtml = keyName !== null ? `<span class="jk">"${esc(keyName)}"</span>: ` : '';
    if (val === null || val === undefined) return `<div class="jline">${keyHtml}<span class="jnull">null</span></div>`;
    if (typeof val === 'boolean') return `<div class="jline">${keyHtml}<span class="jb">${val}</span></div>`;
    if (typeof val === 'number') return `<div class="jline">${keyHtml}<span class="jn">${val}</span></div>`;
    if (typeof val === 'string') return `<div class="jline">${keyHtml}<span class="js">"${esc(val)}"</span></div>`;
    const isArr = Array.isArray(val);
    const entries = isArr ? val.map((v, i) => [String(i), v]) : Object.entries(val);
    if (entries.length === 0) return `<div class="jline">${keyHtml}<span class="muted">${isArr ? '[]' : '{}'}</span></div>`;
    const openAttr = (isArr && entries.length > 5) || depth >= 2 ? '' : ' open';
    return `<details class="${isRoot ? 'jnode jnode-root' : 'jnode'}"${openAttr}><summary class="jsum">${keyHtml}<span class="jcount">${isArr ? `[${entries.length} 项]` : `{${entries.length} 键}`}</span></summary>${entries.map(([k, v]) => renderJsonNode(v, isArr ? null : k, depth + 1, false)).join('')}</details>`;
  }

  function mountJsonTree(container, rawData, titleText = 'JSON 视图') {
    const unpacked = deepUnpackJSON(rawData);
    container.innerHTML = `<div class="json-toolbar"><span class="muted small">${esc(titleText)}</span><button type="button" class="btn-xs" data-copy-json="1">复制格式化 JSON</button></div><div class="json-tree">${renderJsonNode(unpacked, null, 0, true)}</div>`;
    const btn = container.querySelector('[data-copy-json]');
    if (btn) btn.addEventListener('click', async () => { try { await navigator.clipboard.writeText(JSON.stringify(unpacked, null, 2)); toast('已复制格式化 JSON', 'ok'); } catch { toast('复制失败', 'warn'); } });
  }

  const formatBytes = (b) => (!b ? '0 B' : (b < 1024 ? `${b} B` : (b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(2)} MB`)));

  function fillNicIP() {
    const hit = state.interfaces.find((i) => i.id === $('pinNic').value);
    if (hit && hit.ipv4 && hit.ipv4[0]) $('pinIp').value = hit.ipv4[0];
  }

  function switchSrvTab(tab) {
    document.querySelectorAll('#srvModalTabs .m-tab').forEach((b) => b.classList.toggle('active', b.dataset.srvTab === tab));
    $('srvTabForm').classList.toggle('hidden', tab !== 'form');
    $('srvTabEnv').classList.toggle('hidden', tab !== 'env');
    if ($('srvFormFooter')) $('srvFormFooter').classList.toggle('hidden', tab !== 'form');
  }

  function syncCfgProdLock() {
    const prod = isProdEnv($('cfgEnv').value);
    if (prod) $('cfgAllowDDL').checked = false;
    $('cfgAllowDDL').disabled = prod;
    if ($('cfgRequireHumanCommit')) {
      if (prod) $('cfgRequireHumanCommit').checked = false;
      $('cfgRequireHumanCommit').disabled = prod;
    }
    $('cfgProdLockTip').classList.toggle('hidden', !prod);
    const showNonSsl = prod && $('cfgTls').value === 'none';
    if ($('cfgProdNonSslWrap')) $('cfgProdNonSslWrap').classList.toggle('hidden', !showNonSsl);
    if (!showNonSsl && $('cfgAllowProdNonSsl')) $('cfgAllowProdNonSsl').checked = false;
    $('cfgTlsExtra').classList.toggle('hidden', $('cfgTls').value !== 'verify-identity');
  }

  function openServerModal(srvId = '', tab = 'form') {
    const s = srvId ? state.servers.find((x) => x.id === srvId) : null;
    if (srvId && !s) { toast('未找到指定数据库实例，可能已停用或被删除', 'warn'); return; }
    state.cfgModalServerId = s ? s.id : '';
    if (s) state.selectedServerId = s.id;
    $('srvModalTitle').textContent = s ? `查看与配置 · ${s.alias || s.id}` : '新增数据库实例';
    $('srvModalEnv').classList.toggle('hidden', !s);
    $('pinNic').value = s && s.nicId ? s.nicId : '';
    $('pinIp').value = '';
    if (s) {
      $('srvModalEnv').textContent = String(s.env || '').toUpperCase();
      $('srvModalEnv').className = `chip ${envChipClass(s.env)}`;
      $('srvModalMeta').textContent = `Server ID: ${s.id} · CredRef: ${s.credentialRef || 'OS Keyring'}`;
      if (s.sourceIp) $('pinIp').value = s.sourceIp; else fillNicIP();
      $('btnRetireToggle').textContent = s.retiredAt ? '恢复实例' : '停用';
    }
    $('impEnv').value = '';
    $('impAlias').value = '';
    $('envFilePicker').value = '';
    ['srvModalMeta', 'srvPinSection', 'btnCfgDiscover', 'btnRetireToggle', 'btnDeleteServer'].forEach((id) => $(id).classList.toggle('hidden', !s));
    if ($('srvPinHint')) $('srvPinHint').classList.toggle('hidden', Boolean(s));
    $('srvModalTabs').classList.toggle('hidden', Boolean(s));
    $('btnSaveServerCfg').textContent = s ? '保存连接与护栏配置' : '保存实例并托管凭据';
    $('cfgAlias').value = s ? (s.alias || '') : '';
    $('cfgEnv').value = s ? (s.env || 'test') : 'test';
    $('cfgHost').value = s ? (s.host || '') : '';
    $('cfgPort').value = s ? (s.port || 3306) : 3306;
    $('cfgUser').value = s ? (s.user || '') : '';
    $('cfgPassword').value = '';
    $('cfgDb').value = s ? (s.defaultDatabase || '') : '';
    $('cfgTls').value = s && s.tlsMode === 'verify-identity' ? 'verify-identity' : 'none';
    $('cfgTlsSni').value = s ? (s.tlsServerName || '') : '';
    $('cfgTlsCaPem').value = '';
    $('cfgSelectLimit').value = s ? (s.selectLimit || 500) : 500;
    $('cfgMaxExecMs').value = s ? (s.maxExecMs || 10000) : 10000;
    $('cfgMaxJoin').value = s ? (s.maxJoinSize || 1000000) : 1000000;
    $('cfgAllowDDL').checked = s ? Boolean(s.allowWriteDdl) : false;
    if ($('cfgRequireHumanCommit')) $('cfgRequireHumanCommit').checked = s ? Boolean(s.requireHumanCommit) : false;
    if ($('cfgAllowProdNonSsl')) $('cfgAllowProdNonSsl').checked = s ? Boolean(s.allowProdNonSsl) : false;
    syncCfgProdLock();
    switchSrvTab(s ? 'form' : tab);
    $('modalServer').classList.remove('hidden');
  }
  const closeSrvModal = () => $('modalServer').classList.add('hidden');

  function syncServerSelectors(preserveDb = false) {
    const activeSrvs = state.servers.filter((s) => !s.retiredAt);
    const prevSrvId = state.selectedServerId;
    if (!state.selectedServerId || !activeSrvs.some((s) => s.id === state.selectedServerId)) {
      state.selectedServerId = activeSrvs.length > 0 ? activeSrvs[0].id : '';
    }
    if (prevSrvId !== state.selectedServerId) preserveDb = false;
    $('sqlSrvSelect').innerHTML = activeSrvs.map((s) => `<option value="${esc(s.id)}">${esc(s.alias || s.id)} (${esc(s.env)})</option>`).join('') || '<option value="">无可用实例</option>';
    if (state.selectedServerId) $('sqlSrvSelect').value = state.selectedServerId;
    const prevProj = $('projSrv').value;
    $('projSrv').innerHTML = '<option value="">不指定</option>' + activeSrvs.map((s) => `<option value="${esc(s.alias || s.id)}">${esc(s.alias || s.id)} (${esc(s.env)})</option>`).join('');
    if (prevProj) $('projSrv').value = prevProj;
    const prevHist = $('histSrvFilter').value;
    $('histSrvFilter').innerHTML = '<option value="">全部实例</option>' + state.servers.map((s) => `<option value="${esc(s.id)}">${esc(s.alias || s.id)}</option>`).join('');
    if (prevHist) $('histSrvFilter').value = prevHist;
    syncSqlDbSelect(preserveDb);
  }

  function syncSqlDbSelect(preserveDb = false) {
    const srv = state.servers.find((s) => s.id === $('sqlSrvSelect').value);
    const dbs = (srv && srv.catalogDatabases) || [];
    const list = (dbs.length ? dbs : (srv && srv.defaultDatabase ? [srv.defaultDatabase] : [])).slice();
    if (preserveDb && state.selectedDb && !list.includes(state.selectedDb)) list.unshift(state.selectedDb);
    $('sqlDbSelect').innerHTML = list.map((d) => `<option value="${esc(d)}">${esc(d)}</option>`).join('') || '<option value="">(未探测库)</option>';
    if (state.selectedDb && list.includes(state.selectedDb)) $('sqlDbSelect').value = state.selectedDb;
    else if (list.length > 0) { state.selectedDb = list[0]; $('sqlDbSelect').value = list[0]; }
    else state.selectedDb = '';
    const pill = $('sqlCagePill');
    pill.classList.remove('dev', 'stg');
    if (srv) {
      pill.textContent = `${String(srv.env || '').toUpperCase()} · SELECT≤${srv.selectLimit} · ${(srv.maxExecMs / 1000).toFixed(0)}s · ${srv.allowWriteDdl ? 'DDL允许' : 'DDL禁止'}${srv.requireHumanCommit ? ' · 人工签批' : ''}`;
      const e = String(srv.env || '').toLowerCase();
      if (e === 'development' || e === 'dev') pill.classList.add('dev');
      else if (['test', 'staging', 'stg'].includes(e)) pill.classList.add('stg');
    } else {
      pill.textContent = 'READ ONLY 铁笼';
    }
  }

  function renderExplorer() {
    const kw = $('treeSearch').value.trim().toLowerCase();
    const srvs = state.servers.filter((s) => !s.retiredAt && (!kw || (s.alias || '').toLowerCase().includes(kw) || s.id.toLowerCase().includes(kw) || (s.catalogDatabases || []).some((d) => d.toLowerCase().includes(kw))));
    if (!srvs.length) { $('explorerTree').innerHTML = '<div class="empty-state small">暂无匹配实例，点击「+ 新增实例」添加。</div>'; return; }
    let html = '';
    for (const s of srvs) {
      const exp = state.expandedServers.has(s.id) || kw.length > 0;
      html += `<div class="tree-row${s.id === state.selectedServerId ? ' active' : ''}" data-tree-srv="${esc(s.id)}"><span class="tree-l"><span>${exp ? '▾' : '▸'}</span><strong>${esc(s.alias || s.id)}</strong></span><span class="tree-r"><button type="button" class="tree-cfg-btn" data-tree-cfg="${esc(s.id)}" title="查看与配置实例">⚙</button><span class="chip ${envChipClass(s.env)}">${esc(String(s.env || '').toUpperCase())}</span></span></div>`;
      if (exp) {
        const dbs = s.catalogDatabases || [];
        if (!dbs.length) html += `<div class="tree-row tree-ind1 muted small" data-discover-srv="${esc(s.id)}"><span>点击探测库目录...</span></div>`;
        for (const db of dbs) {
          if (kw && !db.toLowerCase().includes(kw) && !(s.alias || '').toLowerCase().includes(kw) && !s.id.toLowerCase().includes(kw)) continue;
          const dbKey = `${s.id}::${db}`, dbExp = state.expandedDbs.has(dbKey);
          html += `<div class="tree-row tree-ind1" data-tree-srv="${esc(s.id)}" data-tree-db="${esc(db)}"><span class="tree-l"><span>${dbExp ? '▾' : '▸'}</span><span class="mono">${esc(db)}</span></span></div>`;
          if (dbExp) {
            const tbls = state.tablesByKey[dbKey];
            if (!tbls) html += '<div class="tree-row tree-ind2 muted small">加载中...</div>';
            else if (!tbls.length) html += '<div class="tree-row tree-ind2 muted small">(空库或无权限)</div>';
            else html += tbls.map((t) => `<div class="tree-row tree-ind2" data-tree-srv="${esc(s.id)}" data-tree-db="${esc(db)}" data-tree-tbl="${esc(t)}"><span class="tree-l"><span>⊞</span><span>${esc(t)}</span></span></div>`).join('');
          }
        }
      }
    }
    $('explorerTree').innerHTML = html;
  }

  function renderServersTable() {
    const active = state.servers.filter((s) => !s.retiredAt);
    $('tabSrvCount').textContent = String(active.length);
    $('kpiSrvTotal').textContent = String(active.length);
    $('kpiSrvSub').textContent = `${active.filter((s) => s.nicId).length} 台已直绑出口网卡`;
    const tbody = $('srvTable').querySelector('tbody');
    if (!state.servers.length) { tbody.innerHTML = '<tr><td colspan="7" class="empty-state">暂无托管数据库实例，请点击右上角「+ 新增实例」添加。</td></tr>'; return; }
    tbody.innerHTML = state.servers.map((s) => `<tr${s.id === state.selectedServerId ? ' class="selected"' : ''} data-srv-row="${esc(s.id)}">
      <td><strong>${esc(s.alias || s.id)}</strong>${s.retiredAt ? ' <span class="chip chip-dim">已停用</span>' : ''}<div class="mono muted small">${esc([s.id, s.engine, s.version].filter(Boolean).join(' · '))}</div></td>
      <td><span class="chip ${envChipClass(s.env)}">${esc(String(s.env || '').toUpperCase())}</span></td>
      <td class="mono">${esc(s.host)}:${esc(s.port)}<div class="muted small">TLS: ${esc(s.tlsMode || 'none')}</div></td>
      <td>${s.nicId ? `<button type="button" class="chip chip-nic" data-act="pin-nic" data-id="${esc(s.id)}" title="点击修改出口网卡绑定">${esc(s.sourceIp)}</button>` : `<button type="button" class="chip chip-dim" data-act="pin-nic" data-id="${esc(s.id)}" title="点击绑定出口网卡">系统默认 · 绑定</button>`}</td>
      <td class="mono small">${esc((s.catalogDatabases || []).slice(0, 4).join(', ') || '-')}</td>
      <td class="mono small">≤${esc(s.selectLimit)} · ${(s.maxExecMs / 1000).toFixed(0)}s</td>
      <td><button type="button" class="btn-xs" data-act="discover" data-id="${esc(s.id)}">探测</button> <button type="button" class="btn-xs" data-act="config" data-id="${esc(s.id)}">配置</button> <button type="button" class="btn-xs" data-act="open-sql" data-id="${esc(s.id)}">查询</button></td>
    </tr>`).join('');
  }

  function renderUnknownBanner(unknownOps) {
    const uCount = (state.historyStats && state.historyStats.unknown != null) ? Number(state.historyStats.unknown) : unknownOps.length;
    $('kpiUnknownVal').textContent = String(uCount);
    $('kpiUnknownCard').classList.toggle('warn', uCount > 0);
    $('kpiUnknownTag').textContent = uCount > 0 ? 'UNKNOWN' : '正常';
    $('kpiUnknownTag').className = `mono ${uCount > 0 ? 'warn-text' : 'ok-text'}`;
    ['tabUnknownCount', 'actUnknownBadge'].forEach((id) => { $(id).textContent = String(uCount); $(id).classList.toggle('hidden', uCount === 0); });
    const pCount = (state.historyStats && state.historyStats.planned != null) ? Number(state.historyStats.planned) : 0;
    if ($('tabPlannedCount')) { $('tabPlannedCount').textContent = String(pCount); $('tabPlannedCount').classList.toggle('hidden', pCount === 0); }
    $('unknownBanner').classList.toggle('hidden', uCount === 0 || unknownOps.length === 0);
    if ($('plannedBanner')) {
      const showPlanned = pCount > 0 && (uCount === 0 || unknownOps.length === 0);
      $('plannedBanner').classList.toggle('hidden', !showPlanned);
      if (showPlanned) $('plannedBannerText').textContent = `📋 检测到 ${pCount} 条冻结写计划等待人工签批`;
    }
    if (unknownOps.length > 0) {
      const first = unknownOps[0];
      $('unknownBannerText').textContent = `⚠ 检测到挂起写锁：${first.operationId} (${first.serverAlias || first.serverId} / ${first.database} · ${formatState('OUTCOME_UNKNOWN')})`;
      $('btnBannerInspect').dataset.opId = first.operationId;
      $('btnBannerResolve').dataset.opId = first.operationId;
    }
  }

  function renderHistory() {
    if (state.historyStats) {
      [['stTotal', 'total'], ['stSucceeded', 'succeeded'], ['stFailed', 'failed'], ['stUnknown', 'unknown'], ['stPlanned', 'planned'], ['stWithPages', 'withPages']].forEach(([id, k]) => { if ($(id)) $(id).textContent = String(state.historyStats[k] || 0); });
    }
    const unknownOps = state.history.filter((h) => h.state === 'OUTCOME_UNKNOWN');
    if (unknownOps.length > 0) state.unknownOps = unknownOps;
    else if (!state.historyStats || Number(state.historyStats.unknown || 0) === 0) state.unknownOps = [];
    renderUnknownBanner(unknownOps.length > 0 ? unknownOps : state.unknownOps);
    const totalPages = Math.max(1, Math.ceil(state.historyTotal / state.historyLimit));
    $('histTotalLabel').textContent = `共 ${state.historyTotal} 条记录`;
    $('histPageLabel').textContent = `${Math.floor(state.historyOffset / state.historyLimit) + 1} / ${totalPages}`;
    $('btnHistPrev').disabled = state.historyOffset <= 0;
    $('btnHistNext').disabled = state.historyOffset + state.historyLimit >= state.historyTotal;
    $('chkHistAll').checked = false;
    const tbody = $('histTable').querySelector('tbody');
    if (!state.history.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">暂无操作历史记录。</td></tr>';
      $('btnHistBatchDelete').disabled = true;
      $('btnHistBatchDelete').textContent = '批量删除所选 (0)';
      $('btnHistReport').disabled = true;
      $('btnHistReport').textContent = '可视化报告 (0)';
      return;
    }
    tbody.innerHTML = state.history.map((h) => {
      const okSt = isQuerySuccess(h.state) || h.state === 'COMMITTED' || h.state === 'DDL_APPLIED';
      const stCls = okSt ? 'ok-text' : (h.state === 'OUTCOME_UNKNOWN' ? 'warn-text' : (['BLOCKED', 'QUERY_FAILED'].includes(h.state) ? 'danger-text' : 'accent-text'));
      const locked = h.state === 'IN_FLIGHT' || h.state === 'OUTCOME_UNKNOWN';
      const q = encodeURIComponent(h.operationId);
      let act = '';
      if (h.action === 'query' && !h.pagesExpired && isQuerySuccess(h.state)) {
        act += `<button type="button" class="btn-xs" data-act="preview-op" data-id="${esc(h.operationId)}">预览</button> <a class="btn-xs" href="/api/history/export?operationId=${q}&format=csv" target="_blank" rel="noopener">CSV</a> <a class="btn-xs" href="/api/history/export?operationId=${q}&format=json" target="_blank" rel="noopener">JSON</a> `;
      }
      if (h.action === 'exec' && h.state === 'PLANNED') {
        act += `<button type="button" class="btn-xs btn-pri" data-act="review-plan" data-id="${esc(h.operationId)}">审阅签批</button> <button type="button" class="btn-xs btn-warn" data-act="reject-op" data-id="${esc(h.operationId)}">驳回</button> `;
      }
      if (h.sqlText) act += `<button type="button" class="btn-xs" data-act="reuse-sql" data-id="${esc(h.operationId)}">回填</button> `;
      if (h.state === 'IN_FLIGHT') act += `<button type="button" class="btn-xs btn-danger" data-act="cancel-op" data-id="${esc(h.operationId)}">KILL</button> `;
      if (locked) act += `<button type="button" class="btn-xs btn-warn" data-act="resolve-op" data-id="${esc(h.operationId)}">解除</button> `;
      act += `<button type="button" class="btn-xs" data-act="inspect-op" data-id="${esc(h.operationId)}">详情</button> `;
      if (!locked) act += `<button type="button" class="btn-xs btn-danger" data-act="delete-op" data-id="${esc(h.operationId)}">删除</button>`;
      return `<tr${h.state === 'OUTCOME_UNKNOWN' ? ' class="alert-row"' : ''}>
        <td><input type="checkbox" class="chk-hist-row" data-op-id="${esc(h.operationId)}"${locked ? ' disabled' : ''}${state.selectedOpIds.has(h.operationId) ? ' checked' : ''}></td>
        <td class="mono">${esc(h.operationId)}</td><td>${esc(h.serverAlias || h.serverId)} / <span class="mono">${esc(h.database)}</span></td>
        <td class="mono">${esc(h.action)} · <strong class="${stCls}" title="${esc(h.state)}">${esc(formatState(h.state))}</strong></td><td class="mono">${esc(h.rowCount)}</td>
        <td class="mono small muted">${esc((h.startedAt || '').slice(0, 19).replace('T', ' '))}</td><td>${act}</td></tr>`;
    }).join('');
    syncBatchDeleteBtn();
  }

  function syncBatchDeleteBtn() {
    $('btnHistBatchDelete').disabled = state.selectedOpIds.size === 0;
    $('btnHistBatchDelete').textContent = `批量删除所选 (${state.selectedOpIds.size})`;
    $('btnHistReport').disabled = state.selectedOpIds.size === 0;
    $('btnHistReport').textContent = `可视化报告 (${state.selectedOpIds.size})`;
  }

  function renderProjectsAndSkills() {
    const d = state.projectsData;
    if (!d) return;
    $('globalSkillSha').textContent = `Bundle: ${(d.activeBundleSha256 || '').slice(0, 12)}`;
    $('globalClientsGrid').innerHTML = ((d.globalSkills && d.globalSkills.clients) || []).map((c) => {
      const cls = c.status === 'synced' ? 'chip-dev' : (c.status === 'drifted' ? 'chip-warn' : 'chip-dim');
      const txt = c.status === 'synced' ? '已同步' : (c.status === 'drifted' ? '已漂移' : '未安装');
      return `<label class="client-card"><div class="row-kv"><span class="chk-inline"><input type="checkbox" class="chk-global-client" value="${esc(c.clientId)}"${c.clientDirExists || c.status !== 'missing' ? ' checked' : ''}><strong>${esc(c.label)}</strong></span><span class="chip ${cls}">${txt}</span></div><div class="mono muted small client-path" title="${esc(c.skillDir)}">${esc(c.skillDir)}</div></label>`;
    }).join('');
    const tbody = $('projectsTable').querySelector('tbody');
    const projects = d.projects || [];
    if (!projects.length) { tbody.innerHTML = '<tr><td colspan="5" class="empty-state">暂未纳管项目工作区，可在上方表单输入项目根目录同步。</td></tr>'; return; }
    tbody.innerHTML = projects.map((p) => {
      const chips = Object.entries(p.clients || {}).map(([cid, st]) => `<span class="chip ${st === 'synced' ? 'chip-dev' : (st === 'drifted' ? 'chip-warn' : 'chip-dim')}">${esc(cid)}:${esc(st)}</span>`).join(' ');
      return `<tr><td class="mono small">${esc(p.projectRoot)}${p.exists ? '' : ' <span class="danger-text">(目录不存在)</span>'}</td>
        <td class="mono small">${esc(p.ruleFileName)}${p.hasManagedBlock ? ' <span class="ok-text">✓</span>' : ''}</td>
        <td class="mono small">${esc(p.defaultServerId || '-')} / ${esc(p.defaultDatabase || '-')}</td><td>${chips || '-'}</td>
        <td><button type="button" class="btn-xs" data-proj-act="load" data-root="${esc(p.projectRoot)}">载入</button> ${p.hasBackup ? `<button type="button" class="btn-xs btn-warn" data-proj-act="rollback" data-root="${esc(p.projectRoot)}" data-file="${esc(p.ruleFileName)}">回滚</button> ` : ''}<button type="button" class="btn-xs btn-danger" data-proj-act="remove" data-root="${esc(p.projectRoot)}">移除</button></td></tr>`;
    }).join('');
  }

  function renderAuditAndDoctor() {
    if (state.auditVerify) {
      const a = state.auditVerify;
      const headMac = a.headMac || '';
      const shortMac = headMac.slice(0, 8);
      $('kpiAuditState').textContent = a.valid ? 'Valid' : 'BROKEN';
      $('kpiAuditState').className = `kpi-v ${a.valid ? 'ok-text' : 'danger-text'}`;
      $('kpiAuditSub').textContent = a.chainLength > 0 ? `Head #${a.headSeq || 0} · ${shortMac || 'OK'}` : 'Head #0（暂无记录）';
      $('auditSummaryBox').textContent = a.valid
        ? (a.chainLength > 0 ? `VALID · 链长 ${a.chainLength} · Head #${a.headSeq} (${headMac.slice(0, 12)}...)` : 'VALID · 链长 0（暂无审计记录）')
        : `BROKEN @ #${a.brokenAtSeq} (${a.reason})`;
      $('statusAudit').textContent = a.valid ? `Audit: Valid #${a.headSeq}` : 'Audit: BROKEN!';
    }
    const atbody = $('auditTable').querySelector('tbody');
    if (!state.auditEntries.length) {
      atbody.innerHTML = '<tr><td colspan="7" class="empty-state">暂无审计记录。</td></tr>';
    } else {
      atbody.innerHTML = state.auditEntries.map((e, i) => {
        const entryMac = e.entryMac || '';
        const prevMac = e.prevMac || '';
        return `<tr><td class="mono">${i === 0 ? `<strong class="ok-text">#${esc(e.seq)} HEAD</strong>` : `#${esc(e.seq)}`}</td>
          <td class="mono small muted">${esc((e.observedAt || '').slice(0, 19).replace('T', ' '))}</td>
          <td class="mono">${esc(e.action)}</td><td class="mono" title="${esc(e.state)}">${esc(formatState(e.state))}</td><td class="mono small cell-ellipsis" title="${esc(e.operationId || e.serverId || '-')}">${esc(e.operationId || e.serverId || '-')}</td>
          <td class="mono small" title="${esc(entryMac)}">${esc(entryMac.slice(0, 16))}...</td><td class="mono small muted" title="${esc(prevMac)}">${esc(prevMac.slice(0, 16))}...</td></tr>`;
      }).join('');
    }
    if (state.doctor) {
      const d = state.doctor, sz = formatBytes(d.sqliteBytes);
      $('walSizeText').textContent = sz;
      $('kpiWalSize').textContent = sz;
      $('doctorBox').textContent = [`home: ${d.home}`, `sqlitePath: ${d.sqlitePath}`, `sqliteSize: ${sz}`, `auditValid: ${d.auditValid}`, `serverCount: ${d.serverCount}`, `runtime: ${d.goVersion} (${d.os})`, `checkedAt: ${d.checkedAt ? String(d.checkedAt).replace('T', ' ').replace('Z', ' UTC') : '-'}`].join('\n');
    }
  }

  function updateGutter() { $('sqlGutter').textContent = Array.from({ length: Math.max(($('sqlInput').value || '').split('\n').length, 1) }, (_, i) => i + 1).join('\n'); }

  function renderCellVal(rawVal) {
    if (rawVal === null || rawVal === undefined) return '<span class="cell-null">NULL</span>';
    const str = String(rawVal), t = str.trim();
    if ((t.startsWith('{') && t.endsWith('}')) || (t.startsWith('[') && t.endsWith(']'))) {
      try { JSON.parse(t); return `<button type="button" class="cell-json-btn" data-cell-json="${esc(t)}" title="点击在右侧抽屉展开 JSON">{JSON} ${esc(t.length > 36 ? t.slice(0, 36) + '...' : t)}</button>`; } catch {}
    }
    return esc(str);
  }

  function buildResultTableHTML(cols, rows) {
    const head = '<tr><th>#</th>' + cols.map((c) => `<th>${esc(c.name || c)}</th>`).join('') + '</tr>';
    const body = rows.map((row, idx) => `<tr><td class="muted">${idx + 1}</td>${(Array.isArray(row) ? row.map((c) => `<td>${renderCellVal(c && typeof c === 'object' && 'value' in c ? c.value : c)}</td>`) : cols.map((c) => `<td>${renderCellVal(row[c.name || c])}</td>`)).join('')}</tr>`).join('');
    return { head, body };
  }

  function renderQueryResult(receipt) {
    mountJsonTree($('sqlReceiptTree'), receipt, `Receipt · ${receipt.operationId || ''}`);
    const ok = isQuerySuccess(receipt.state), d = receipt.data || {}, v = receipt.verification || {};
    const rows = Array.isArray(d.rows) ? d.rows : [], cols = Array.isArray(d.columns) ? d.columns : [];
    $('stripLexer').textContent = ok ? (receipt.state ? formatState(receipt.state) : 'PASS') : (receipt.errorCode || formatState(receipt.state));
    $('stripLexer').title = receipt.state || receipt.errorCode || '';
    $('stripLexer').className = ok ? 'ok-text' : 'danger-text';
    $('stripMetrics').textContent = `${receipt.rowCountNumber ?? receipt.rowCount ?? rows.length} 行 · ${receipt.durationMs ?? 0}ms`;
    $('resMetaBadge').textContent = `${rows.length} 行`;
    $('resOpId').textContent = receipt.operationId || '';
    if (receipt.operationId) {
      state.lastQueryOpId = receipt.operationId;
      state.lastQueryPage = Number.isFinite(v.page) ? v.page : 0;
      state.lastQueryTotalPages = Math.max(1, Number.isFinite(v.pageCount) ? v.pageCount : 1);
      $('resPageInfo').textContent = `P${state.lastQueryPage + 1}/${state.lastQueryTotalPages}`;
      $('btnPrevPage').disabled = state.lastQueryPage <= 0;
      $('btnNextPage').disabled = !v.hasMore && state.lastQueryPage + 1 >= state.lastQueryTotalPages;
      const q = encodeURIComponent(receipt.operationId);
      ['expCsv', 'expTsv', 'expJson'].forEach((id, i) => { $(id).classList.toggle('hidden', !ok); $(id).href = `/api/history/export?operationId=${q}&format=${['csv', 'tsv', 'json'][i]}`; });
      if ($('btnSqlReport')) $('btnSqlReport').classList.toggle('hidden', !ok);
    } else {
      state.lastQueryOpId = '';
      state.lastQueryPage = 0;
      state.lastQueryTotalPages = 1;
      $('resPageInfo').textContent = 'P1/1';
      $('btnPrevPage').disabled = true;
      $('btnNextPage').disabled = true;
      ['expCsv', 'expTsv', 'expJson'].forEach((id) => { $(id).classList.add('hidden'); $(id).removeAttribute('href'); });
      if ($('btnSqlReport')) $('btnSqlReport').classList.add('hidden');
    }
    const tbl = $('sqlResultTable'), empty = $('sqlResultEmpty');
    if (!ok || !cols.length) {
      tbl.classList.add('hidden'); empty.classList.remove('hidden');
      empty.textContent = ok ? '查询成功，但本页无返回行。' : `执行被拦截或失败：${receipt.errorCode || ''} ${receipt.message || ''}`;
      return;
    }
    empty.classList.add('hidden'); tbl.classList.remove('hidden');
    const { head, body } = buildResultTableHTML(cols, rows);
    tbl.querySelector('thead').innerHTML = head;
    tbl.querySelector('tbody').innerHTML = body;
  }

  async function previewHistoryResultPage(opId, pageIdx = 0) {
    const seq = ++state.inspectReqSeq;
    state.lastPreviewOp = { opId, pageIdx };
    openDetailDrawer(`结果预览 · ${opId}`, { wide: true });
    $('inspectContent').innerHTML = '<div class="muted">正在加载历史结果页...</div>';
    const res = await api(`/api/operations/page?operationId=${encodeURIComponent(opId)}&statementIndex=0&page=${pageIdx}&count=1`);
    if (seq !== state.inspectReqSeq) return;
    if (!res.ok || !res.receipt) { $('inspectContent').innerHTML = `<div class="danger-text">${esc(res.message || (res.receipt && (res.receipt.message || res.receipt.errorCode)) || '结果页不可用或已过期')}</div>`; return; }
    const d = res.receipt.data || {}, v = res.receipt.verification || {}, cols = Array.isArray(d.columns) ? d.columns : [], rows = Array.isArray(d.rows) ? d.rows : [];
    const curPage = Number.isFinite(v.page) ? v.page : pageIdx, totalP = Math.max(1, Number.isFinite(v.pageCount) ? v.pageCount : 1);
    const pager = `<div class="row-kv mb-8"><span class="mono small muted">第 ${curPage + 1} / ${totalP} 页（本页 ${rows.length} 行）</span><div class="row-gap"><button type="button" class="btn-xs" data-prev-hist-page="${curPage - 1}" data-op="${esc(opId)}"${curPage <= 0 ? ' disabled' : ''}>上一页</button><button type="button" class="btn-xs" data-prev-hist-page="${curPage + 1}" data-op="${esc(opId)}"${!v.hasMore && curPage + 1 >= totalP ? ' disabled' : ''}>下一页</button></div></div>`;
    let tbl = '<div class="muted">空结果集</div>';
    if (cols.length) { const { head, body } = buildResultTableHTML(cols, rows); tbl = `<div class="table-scroll"><table class="data-table"><thead>${head}</thead><tbody>${body}</tbody></table></div>`; }
    $('inspectContent').innerHTML = pager + tbl;
  }

  function renderOperationDetail(op, titlePrefix = '操作回执') {
    ++state.inspectReqSeq;
    openDetailDrawer(`${titlePrefix} · ${op.operationId || ''}`);
    const stCls = (isQuerySuccess(op.state) || op.state === 'COMMITTED' || op.state === 'DDL_APPLIED') ? 'ok-text' : (op.state === 'OUTCOME_UNKNOWN' ? 'warn-text' : (op.state === 'PLANNED' ? 'accent-text' : 'danger-text'));
    let planCard = '';
    if (op.action === 'exec' && op.state === 'PLANNED') {
      const paramsTxt = Array.isArray(op.params) && op.params.length ? JSON.stringify(op.params) : '无绑定参数';
      const expTxt = Array.isArray(op.explains) && op.explains.length ? JSON.stringify(op.explains, null, 2) : '无 EXPLAIN 扫描项';
      planCard = `<div class="plan-approval-card"><div class="row-kv"><strong>人工签批冻结写计划</strong><span class="chip chip-stg" title="PLANNED">${esc(formatState('PLANNED'))}</span></div><div class="mono small muted">SQL SHA-256: ${esc(op.sqlSha256 || '-')}</div><div class="receipt-sql">${esc(op.sqlText || '')}</div><div class="mono small muted">Params: ${esc(paramsTxt)}</div><details class="small muted"><summary class="jsum">EXPLAIN 扫描预算详情</summary><pre class="receipt-sql">${esc(expTxt)}</pre></details><input id="planRejectReason" type="text" class="input-full" placeholder="可选：填写驳回原因（记入审计链）"><div class="row-gap"><button type="button" class="btn-pri flex-1" data-plan-act="commit" data-op="${esc(op.operationId)}">批准并提交</button><button type="button" class="btn-xs btn-danger" data-plan-act="reject" data-op="${esc(op.operationId)}">驳回作废</button></div></div>`;
    }
    $('inspectContent').innerHTML = `<div class="receipt-summary"><div class="row-kv"><strong>${esc(op.serverAlias || op.serverId || '-')} / <span class="mono">${esc(op.database || '-')}</span></strong><span class="mono ${stCls}" title="${esc(op.state || '')}"><strong>${esc(formatState(op.state))}</strong></span></div><div class="row-kv small muted"><span>动作: <span class="mono">${esc(op.action || '-')}</span></span><span>行数: <span class="mono">${esc(op.rowCount ?? 0)}</span></span></div>${op.sqlText && !planCard ? `<div class="receipt-sql">${esc(op.sqlText)}</div>` : ''}</div>${planCard}<div class="json-wrap"></div>`;
    mountJsonTree($('inspectContent').querySelector('.json-wrap'), op, '完整回执 (已自动解包)');
  }

  async function refreshUnknownOnly() {
    const unkRes = await api('/api/history?limit=1&state=OUTCOME_UNKNOWN');
    if (unkRes.ok) {
      state.unknownOps = unkRes.items || [];
      state.historyStats = unkRes.stats || null;
      renderUnknownBanner(state.unknownOps);
    }
  }

  async function loadBase() {
    const prevNic = $('pinNic').value;
    const [ifRes, srvRes, docRes] = await Promise.all([api('/api/interfaces'), api(`/api/servers?includeRetired=${$('chkIncludeRetired').checked ? '1' : '0'}`), api('/api/doctor')]);
    const firstErr = [ifRes, srvRes, docRes].find((r) => !r.ok);
    if (firstErr) {
      if (firstErr.errorCode === 'SESSION_REQUIRED') $('statusBadge').textContent = '会话已失效';
      toast(firstErr.message || firstErr.errorCode || '加载基础数据失败', 'err');
      return;
    }
    state.interfaces = (ifRes.interfaces || []).filter((i) => i.up && !i.loopback && (i.ipv4 || []).length > 0);
    $('pinNic').innerHTML = state.interfaces.length
      ? '<option value="">-- 请选择本机网卡 --</option>' + state.interfaces.map((i) => `<option value="${esc(i.id)}">${esc(i.name)} (${esc(i.ipv4[0])})</option>`).join('')
      : '<option value="">无可用非回环网卡</option>';
    state.servers = srvRes.servers || [];
    const activeCfgSrv = state.cfgModalServerId ? state.servers.find((x) => x.id === state.cfgModalServerId) : null;
    const targetNic = (prevNic && state.interfaces.some((i) => i.id === prevNic))
      ? prevNic
      : (activeCfgSrv && activeCfgSrv.nicId && state.interfaces.some((i) => i.id === activeCfgSrv.nicId) ? activeCfgSrv.nicId : '');
    if (targetNic) $('pinNic').value = targetNic;
    state.doctor = docRes.doctor || null;
    state.auditVerify = state.doctor ? state.doctor.auditChain : null;
    syncServerSelectors(); renderExplorer(); renderServersTable(); renderAuditAndDoctor();
    const relSel = $('histRelSelect');
    if (relSel) {
      const prevRel = relSel.value;
      const relRes = await api('/api/relations');
      relSel.textContent = '';
      const defOpt = document.createElement('option');
      defOpt.value = '';
      defOpt.textContent = '自动推断关联';
      relSel.appendChild(defOpt);
      if (relRes && relRes.ok && Array.isArray(relRes.names)) {
        relRes.names.forEach((n) => {
          const o = document.createElement('option');
          o.value = n;
          o.textContent = n;
          relSel.appendChild(o);
        });
      }
      if (prevRel && Array.from(relSel.options).some((o) => o.value === prevRel)) {
        relSel.value = prevRel;
      }
    }
    if (state.activeView !== 'history') {
      await refreshUnknownOnly();
    }
  }

  async function refreshView(view = state.activeView) {
    if (view === 'history') {
      const seq = ++state.historyReqSeq;
      const r = await api(`/api/history?limit=${state.historyLimit}&offset=${state.historyOffset}&serverId=${encodeURIComponent($('histSrvFilter').value || '')}&state=${encodeURIComponent($('histStateFilter').value || '')}&query=${encodeURIComponent($('histQueryFilter').value || '')}`);
      if (seq !== state.historyReqSeq) return;
      if (!r.ok) {
        if (r.errorCode === 'SESSION_REQUIRED') $('statusBadge').textContent = '会话已失效';
        toast(r.message || r.errorCode || '加载操作历史失败', 'err');
        return;
      }
      const total = r.total || 0;
      if (state.historyOffset >= total && total > 0) {
        state.historyOffset = Math.floor((total - 1) / state.historyLimit) * state.historyLimit;
        return refreshView('history');
      }
      state.history = r.items || []; state.historyTotal = total; state.historyStats = r.stats || null;
      renderHistory();
      if (state.historyStats && Number(state.historyStats.unknown || 0) > 0 && !state.history.some((h) => h.state === 'OUTCOME_UNKNOWN')) {
        await refreshUnknownOnly();
      }
    } else if (view === 'projects') {
      const r = await api('/api/projects');
      if (!r.ok) { toast(r.message || r.errorCode || '加载项目配置失败', 'err'); return; }
      state.projectsData = r;
      renderProjectsAndSkills();
    } else if (view === 'audit') {
      const r = await api('/api/audit/entries?limit=50');
      if (!r.ok) { toast(r.message || r.errorCode || '加载审计日志失败', 'err'); return; }
      state.auditEntries = r.entries || [];
      renderAuditAndDoctor();
    }
  }
  async function loadAll() { await loadBase(); await refreshView(state.activeView); }

  async function discoverServer(srvId) {
    toast(`正在探测 ${srvId}...`, 'ok');
    const res = await api('/api/servers/discover', { method: 'POST', body: JSON.stringify({ serverId: srvId }) });
    toast(res.ok ? `探测完成：${res.server.alias || res.server.id}` : (res.message || res.errorCode || '探测失败'), res.ok ? 'ok' : 'err');
    await loadAll();
  }

  async function inspectDbTables(srvId, dbName) {
    const key = `${srvId}::${dbName}`;
    const res = await api('/api/inspect-table', { method: 'POST', body: JSON.stringify({ serverId: srvId, database: dbName, tablesOnly: true }) });
    if (res.ok && res.data && Array.isArray(res.data.matches)) {
      const names = [], seen = new Set();
      for (const m of res.data.matches) {
        if (m && m.table && !seen.has(m.table)) {
          seen.add(m.table);
          names.push(m.table);
        }
      }
      state.tablesByKey[key] = names;
    } else { delete state.tablesByKey[key]; state.expandedDbs.delete(key); if (!res.ok) toast(res.message || '列举表失败', 'warn'); }
    renderExplorer();
  }

  async function inspectSingleTable(srvId, dbName, tableName) {
    const seq = ++state.inspectReqSeq;
    openDetailDrawer(`表结构 · ${dbName}.${tableName}`);
    const renderCols = (cols) => { $('inspectContent').innerHTML = `<table class="data-table"><thead><tr><th>字段</th><th>类型</th><th>键</th></tr></thead><tbody>${cols.map((c) => `<tr><td class="mono">${esc(c.name || c.Field)}</td><td class="mono">${esc(c.type || c.Type)}</td><td class="mono">${esc(c.key || c.Key || '')}</td></tr>`).join('')}</tbody></table>`; };
    const cached = state.tableColsByKey[`${srvId}::${dbName}::${tableName}`];
    if (Array.isArray(cached) && cached.length) { renderCols(cached); return; }
    $('inspectContent').innerHTML = '<div class="muted">正在加载表结构...</div>';
    const res = await api('/api/inspect-table', { method: 'POST', body: JSON.stringify({ serverId: srvId, database: dbName, table: tableName }) });
    if (seq !== state.inspectReqSeq) return;
    if (!res.ok) { $('inspectContent').innerHTML = `<div class="danger-text">${esc(res.message || '加载失败')}</div>`; return; }
    const cols = (res.data && Array.isArray(res.data.matches) && res.data.matches[0] && res.data.matches[0].columns) || [];
    if (cols.length) { state.tableColsByKey[`${srvId}::${dbName}::${tableName}`] = cols; renderCols(cols); }
    else { $('inspectContent').innerHTML = '<div class="json-wrap"></div>'; mountJsonTree($('inspectContent').firstElementChild, res.data, `${dbName}.${tableName}`); }
  }

  async function runSQL(explainOnly) {
    const serverId = $('sqlSrvSelect').value, database = $('sqlDbSelect').value;
    let sql = $('sqlInput').value.trim();
    if (!serverId || !database || !sql) {
      toast('请先选择实例、数据库并输入 SQL（或点击「诊断 SQL」离线检查）', 'warn');
      if (!serverId && $('sqlSrvSelect')) {
        $('sqlSrvSelect').classList.add('input-focus-ring');
        $('sqlSrvSelect').focus();
        setTimeout(() => $('sqlSrvSelect').classList.remove('input-focus-ring'), 1600);
      }
      return;
    }
    if (explainOnly && !/^explain\b/i.test(sql)) sql = `EXPLAIN ${sql}`;
    const seq = ++state.queryReqSeq;
    toast(explainOnly ? '正在执行 EXPLAIN 预算...' : '正在受控只读通道执行...', 'ok');
    const res = await api('/api/query', { method: 'POST', body: JSON.stringify({ serverId, database, sql }) });
    if (seq !== state.queryReqSeq) return;
    if (res.receipt) renderQueryResult(res.receipt); else toast(res.message || '查询失败', 'err');
    if (state.activeView === 'history') await refreshView('history');
    else await refreshUnknownOnly();
  }

  function switchSqlSubtab(sub) {
    document.querySelectorAll('.subtab').forEach((b) => b.classList.toggle('active', b.dataset.sub === sub));
    $('subResultPane').classList.toggle('hidden', sub !== 'result');
    $('subExplainPane').classList.toggle('hidden', sub !== 'explain');
    if ($('subAnalyzePane')) $('subAnalyzePane').classList.toggle('hidden', sub !== 'analyze');
    $('resPagerWrap').classList.toggle('hidden', sub !== 'result');
  }

  function riskChipClass(risk) {
    switch (String(risk || '').toLowerCase()) {
      case 'high': return 'chip-prod';
      case 'medium': return 'chip-warn';
      case 'low': case 'none': return 'chip-dev';
      default: return 'chip-dim';
    }
  }

  function formatAnalyzeSummaryForAI(rep) {
    if (!rep) return '';
    const lines = [
      `## SQL 诊断摘要 (${rep.mode || '-'} / ${rep.confidence || '-'})`,
      `- 综合风险: ${rep.riskLevel || '-'} (性能=${rep.performanceRisk || '-'}, 规范=${rep.complianceRisk || '-'}, 正确性=${rep.correctnessRisk || '-'})${rep.downgradedFrom ? ` [已从小表降级，原始=${rep.downgradedFrom}]` : ''}`,
      `- 预估扫描行数: ${rep.explain && rep.explain.supported ? rep.explain.estimatedScanRows : 'N/A'} | 超出预算: ${rep.exceedsQueryBudget ? '是' : '否'}`,
    ];
    if (Array.isArray(rep.staticFindings) && rep.staticFindings.length) {
      lines.push('### 静态规范发现');
      for (const f of rep.staticFindings) {
        lines.push(`- [${f.severity}] ${f.ruleId}: ${f.message}${f.evidence ? ` (${f.evidence})` : ''}`);
      }
    }
    if (rep.explain && rep.explain.supported && Array.isArray(rep.explain.rows) && rep.explain.rows.length) {
      lines.push('### EXPLAIN 摘要');
      for (const r of rep.explain.rows) {
        lines.push(`- table=${r.table || '-'} type=${r.type || '-'} key=${r.key || 'NULL'} possible_keys=${r.possibleKeys || 'NULL'} rows=${r.rows ?? '-'} extra=${r.extra || '-'}`);
      }
    }
    if (Array.isArray(rep.calibrations) && rep.calibrations.length) {
      lines.push('### 校准提示');
      for (const c of rep.calibrations) lines.push(`- [${c.type}] ${c.message}`);
    }
    if (Array.isArray(rep.limitations) && rep.limitations.length) {
      lines.push('### 诊断边界');
      for (const l of rep.limitations) lines.push(`- ${l}`);
    }
    return lines.join('\n');
  }

  function renderAnalyzeReport(rep) {
    state.lastAnalyzeReport = rep;
    const badge = $('analyzeRiskBadge');
    if (badge) {
      badge.className = `chip ${riskChipClass(rep.riskLevel)}`;
      badge.textContent = String(rep.riskLevel || '-').toUpperCase();
    }
    const container = $('sqlAnalyzeView');
    if (!container) return;
    container.className = 'view-pad';
    const findings = Array.isArray(rep.staticFindings) ? rep.staticFindings : [];
    const expRows = (rep.explain && Array.isArray(rep.explain.rows)) ? rep.explain.rows : [];
    const tables = Array.isArray(rep.tables) ? rep.tables : [];
    const cals = Array.isArray(rep.calibrations) ? rep.calibrations : [];
    const lims = Array.isArray(rep.limitations) ? rep.limitations : [];

    const findingsHTML = findings.length
      ? `<table class="data-table"><thead><tr><th>规则 ID</th><th>分类</th><th>严重度</th><th>说明</th><th>证据</th><th>建议</th></tr></thead><tbody>${findings.map((f) => `<tr><td class="mono">${esc(f.ruleId)}</td><td>${esc(f.category)}</td><td><span class="chip ${riskChipClass(f.severity)}">${esc(f.severity)}</span></td><td>${esc(f.message)}</td><td class="mono">${esc(f.evidence || '-')}</td><td>${esc(f.suggestion || '-')}</td></tr>`).join('')}</tbody></table>`
      : '<div class="muted small">未发现静态规范违规。</div>';

    const expHTML = rep.explain && rep.explain.supported && expRows.length
      ? `<table class="data-table"><thead><tr><th>id</th><th>select_type</th><th>table</th><th>type</th><th>possible_keys</th><th>key</th><th>rows</th><th>filtered</th><th>Extra</th></tr></thead><tbody>${expRows.map((r) => `<tr><td class="mono">${esc(r.id ?? '-')}</td><td class="mono">${esc(r.selectType || '-')}</td><td class="mono">${esc(r.table ?? '-')}</td><td class="mono">${esc(r.type ?? '-')}</td><td class="mono">${esc(r.possibleKeys ?? 'NULL')}</td><td class="mono">${esc(r.key ?? 'NULL')}</td><td class="mono">${esc(r.rows ?? '-')}</td><td class="mono">${esc(r.filtered ?? '-')}</td><td class="mono">${esc(r.extra ?? '-')}</td></tr>`).join('')}</tbody></table>`
      : `<div class="muted small">${esc((rep.explain && rep.explain.reason) || '当前模式无 EXPLAIN 数据。')}</div>`;

    const tblHTML = tables.length
      ? `<table class="data-table"><thead><tr><th>表名</th><th>类型</th><th>估算行数</th><th>数据字节</th><th>索引字节</th><th>索引</th></tr></thead><tbody>${tables.map((t) => `<tr><td class="mono">${esc(t.database)}.${esc(t.table)}</td><td class="mono">${esc(t.tableType || '-')}</td><td class="mono">${esc(t.estimatedRows ?? '-')}</td><td class="mono">${esc(t.dataBytes ?? '-')}</td><td class="mono">${esc(t.indexBytes ?? '-')}</td><td class="mono">${esc((t.indexes || []).map((ix) => ix.name).join(', ') || '-')}</td></tr>`).join('')}</tbody></table>`
      : '<div class="muted small">未采集表统计信息。</div>';

    container.innerHTML = [
      `<div class="stats-bar">`,
      `<div class="row-gap">`,
      `<span class="chip ${riskChipClass(rep.riskLevel)}">综合风险: <strong>${esc(rep.riskLevel)}</strong></span>`,
      `<span class="chip ${riskChipClass(rep.performanceRisk)}">性能: <strong>${esc(rep.performanceRisk)}</strong>${rep.downgradedFrom ? ` (原 ${esc(rep.downgradedFrom)})` : ''}</span>`,
      `<span class="chip ${riskChipClass(rep.complianceRisk)}">规范: <strong>${esc(rep.complianceRisk)}</strong></span>`,
      `<span class="chip ${riskChipClass(rep.correctnessRisk)}">正确性: <strong>${esc(rep.correctnessRisk)}</strong></span>`,
      `<span class="chip chip-dim">${esc(rep.mode)} / ${esc(rep.confidence)}</span>`,
      rep.explain && rep.explain.supported ? `<span class="chip ${rep.exceedsQueryBudget ? 'chip-prod' : 'chip-dim'}">扫描估算: ${esc(rep.explain.estimatedScanRows)}</span>` : '',
      `</div>`,
      `<button type="button" id="btnCopyAnalyzeSummary" class="btn-xs btn-pri">复制诊断摘要给 AI</button>`,
      `</div>`,
      cals.length ? `<div class="info-note">${cals.map((c) => `<div><strong>[${esc(c.type)}]</strong> ${esc(c.message)}</div>`).join('')}</div>` : '',
      lims.length ? `<div class="info-note">${lims.map((l) => `<div>• ${esc(l)}</div>`).join('')}</div>` : '',
      `<div class="panel"><div class="p-head"><span>静态规范检查 (${findings.length})</span></div><div class="table-scroll">${findingsHTML}</div></div>`,
      `<div class="panel"><div class="p-head"><span>EXPLAIN 执行计划</span></div><div class="table-scroll">${expHTML}</div></div>`,
      `<div class="panel"><div class="p-head"><span>涉及表与索引统计 (${tables.length})</span></div><div class="table-scroll">${tblHTML}</div></div>`,
    ].join('');

    const copyBtn = $('btnCopyAnalyzeSummary');
    if (copyBtn) {
      copyBtn.addEventListener('click', async () => {
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(formatAnalyzeSummaryForAI(state.lastAnalyzeReport));
            toast('已复制诊断摘要到剪贴板', 'ok');
          }
        } catch (_) {
          toast('复制到剪贴板失败', 'warn');
        }
      });
    }
  }

  async function analyzeSQL() {
    const sql = $('sqlInput').value.trim();
    if (!sql) { toast('请先输入待诊断的 SQL', 'warn'); return; }
    let serverId = $('sqlSrvSelect').value, database = $('sqlDbSelect').value;
    if (!serverId || !database) { serverId = ''; database = ''; }
    const targetScale = ($('sqlTargetScale') && $('sqlTargetScale').value) || 'auto';
    const seq = ++state.analyzeReqSeq;
    switchSqlSubtab('analyze');
    toast(serverId ? '正在采集真实 EXPLAIN 与静态规范诊断...' : '正在执行离线静态 SQL 诊断...', 'ok');
    const res = await api('/api/analyze', { method: 'POST', body: JSON.stringify({ serverId, database, sql, targetScale }) });
    if (seq !== state.analyzeReqSeq) return;
    if (res.ok && res.report) renderAnalyzeReport(res.report);
    else toast(res.message || res.errorCode || '诊断失败', 'err');
  }

  async function loadPage(pageIdx) {
    if (!state.lastQueryOpId) return;
    const seq = ++state.queryReqSeq;
    const res = await api(`/api/operations/page?operationId=${encodeURIComponent(state.lastQueryOpId)}&statementIndex=${state.lastQueryStmt}&page=${pageIdx}&count=1`);
    if (seq !== state.queryReqSeq) return;
    if (res.receipt) renderQueryResult(res.receipt);
    else toast(res.message || res.errorCode || '翻页失败', 'err');
  }

  function renderCmdList(q) {
    const kw = q.trim().toLowerCase(), tableItems = [];
    for (const [key, tbls] of Object.entries(state.tablesByKey)) {
      const [srvId, db] = key.split('::'), alias = (state.servers.find((s) => s.id === srvId) || {}).alias || srvId;
      for (const tbl of tbls) tableItems.push({ label: `表：${alias} / ${db}.${tbl}`, hint: '表结构 + SQL', fn: async () => { state.selectedServerId = srvId; state.selectedDb = db; syncServerSelectors(); switchView('sql'); $('sqlInput').value = `SELECT * FROM \`${escIdent(db)}\`.\`${escIdent(tbl)}\` LIMIT 100;`; updateGutter(); await inspectSingleTable(srvId, db, tbl); } });
    }
    const items = [
      ['sql', '受控 SQL 工作台'], ['servers', '实例与网卡管理'], ['history', '操作记录管理'], ['projects', '项目与 Skill 管理'], ['audit', '审计链与系统诊断'],
    ].map(([v, l]) => ({ label: `切换到：${l}`, hint: '视图', fn: () => switchView(v) })).concat([
      { label: '新增数据库实例（表单 / .env）', hint: '操作', fn: () => openServerModal('', 'form') },
      { label: '校验防篡改审计链', hint: '安全', fn: async () => { switchView('audit'); await verifyAudit(); } },
      ...state.servers.map((s) => ({ label: `配置实例：${s.alias || s.id} (${s.env})`, hint: `${s.host}:${s.port}`, fn: () => openServerModal(s.id, 'form') })),
      ...tableItems,
    ]).filter((it) => !kw || it.label.toLowerCase().includes(kw) || it.hint.toLowerCase().includes(kw));
    state.cmdActiveIdx = 0;
    $('cmdList').innerHTML = items.map((it, idx) => `<div class="cmd-item${idx === 0 ? ' active' : ''}" data-cmd-idx="${idx}"><span>${esc(it.label)}</span><span class="mono muted small">${esc(it.hint)}</span></div>`).join('');
    $('cmdList')._items = items;
  }

  async function verifyAudit() {
    const res = await api('/api/audit/verify');
    if (res.ok) { state.auditVerify = res.auditChain; renderAuditAndDoctor(); toast(res.auditChain.valid ? '审计链校验通过 (Valid)' : '警告：审计链校验失败！', res.auditChain.valid ? 'ok' : 'err'); }
    else toast(res.message || '校验失败', 'err');
  }

  async function syncRules(dryRun) {
    const clients = Array.from(document.querySelectorAll('#projClientChecks input:checked')).map((el) => el.value);
    const res = await api('/api/projects/sync', { method: 'POST', body: JSON.stringify({ projectRoot: $('projRoot').value, ruleFileName: $('projFile').value, defaultServerId: $('projSrv').value, defaultDatabase: $('projDb').value, clients, dryRun }) });
    if (!res.ok) { toast(res.message || '同步失败', 'err'); return; }
    $('ruleShaTag').textContent = `sha256: ${(res.sha256 || '').slice(0, 12)}`;
    if (dryRun) {
      if ($('ruleReceipt')) { $('ruleReceipt').classList.add('hidden'); $('ruleReceipt').textContent = ''; }
      let inManaged = false;
      $('ruleDiffPreview').innerHTML = (res.previewText || '').split('\n').map((ln) => {
        if (ln.includes('<!-- agent-db-tool:start -->')) inManaged = true;
        const html = `<div class="${inManaged ? 'diff-line add' : 'diff-line'}">${inManaged || ln.includes('agent-db-tool:') ? '+ ' : '  '}${esc(ln)}</div>`;
        if (ln.includes('<!-- agent-db-tool:end -->')) inManaged = false;
        return html;
      }).join('');
      toast('已刷新规则预览 (Dry-Run)', 'ok');
    } else {
      $('ruleReceipt').classList.remove('hidden');
      $('ruleReceipt').textContent = `已写入 ${res.ruleFileName}（changed=${res.changed}）\n同步 Skill 客户端: ${(res.syncedClients || []).join(', ') || '无'}\n备份: ${res.backupFile || '-'}`;
      toast(`已写入 ${res.ruleFileName} 并更新项目 Skill`, 'ok');
      await loadAll();
    }
  }

  function bindEvents() {
    document.querySelectorAll('.actbar .act-btn[data-view], #mainTabs .tab').forEach((el) => el.addEventListener('click', () => switchView(el.dataset.view)));
    document.querySelectorAll('.subtab').forEach((el) => el.addEventListener('click', () => {
      switchSqlSubtab(el.dataset.sub);
    }));
    $('btnToggleTheme').addEventListener('click', () => applyTheme((document.documentElement.getAttribute('data-theme') || 'dark') === 'dark' ? 'light' : 'dark'));
    const toggleLeft = () => setLeftVisible($('explorerPane').classList.contains('hidden'), true);
    const toggleRight = () => setRightVisible($('contextDrawer').classList.contains('hidden'));
    $('btnToggleExplorer').addEventListener('click', toggleLeft); $('btnTopLeft').addEventListener('click', toggleLeft);
    $('btnCollapseLeft').addEventListener('click', () => setLeftVisible(false, true));
    $('btnToggleDrawer').addEventListener('click', toggleRight); $('btnCollapseRight').addEventListener('click', () => setRightVisible(false));
    $('btnRefreshAll').addEventListener('click', () => { state.tablesByKey = {}; state.tableColsByKey = {}; loadAll(); });
    $('btnSrvRefresh').addEventListener('click', loadAll); $('chkIncludeRetired').addEventListener('change', loadAll);
    $('btnHistRefresh').addEventListener('click', () => { state.historyOffset = 0; refreshView('history'); });
    if ($('btnHistReset')) $('btnHistReset').addEventListener('click', () => { $('histSrvFilter').value = ''; $('histStateFilter').value = ''; $('histQueryFilter').value = ''; state.historyOffset = 0; refreshView('history'); });
    $('histQueryFilter').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); state.historyOffset = 0; refreshView('history'); } });
    $('histStateFilter').addEventListener('change', () => { state.historyOffset = 0; refreshView('history'); });
    $('histSrvFilter').addEventListener('change', () => { state.historyOffset = 0; refreshView('history'); });
    $('btnHistPrev').addEventListener('click', () => { state.historyOffset = Math.max(0, state.historyOffset - state.historyLimit); refreshView('history'); });
    $('btnHistNext').addEventListener('click', () => { state.historyOffset += state.historyLimit; refreshView('history'); });
    if ($('btnDrawerWide')) $('btnDrawerWide').addEventListener('click', () => { state.drawerWide = !state.drawerWide; $('contextDrawer').classList.toggle('wide', state.drawerWide); });
    if ($('btnBannerPlanned')) $('btnBannerPlanned').addEventListener('click', () => { $('histStateFilter').value = 'PLANNED'; state.historyOffset = 0; switchView('history'); });
    $('treeSearch').addEventListener('input', renderExplorer);
    $('sqlInput').addEventListener('input', updateGutter);
    $('sqlInput').addEventListener('scroll', () => { $('sqlGutter').scrollTop = $('sqlInput').scrollTop; });
    $('sqlInput').addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); runSQL(false); } });
    $('sqlSrvSelect').addEventListener('change', () => { state.selectedServerId = $('sqlSrvSelect').value; syncSqlDbSelect(); });
    $('sqlDbSelect').addEventListener('change', () => { state.selectedDb = $('sqlDbSelect').value; });
    $('btnRunQuery').addEventListener('click', () => runSQL(false));
    $('btnExplainQuery').addEventListener('click', () => runSQL(true));
    if ($('btnAnalyzeSql')) $('btnAnalyzeSql').addEventListener('click', () => withBusy($('btnAnalyzeSql'), '诊断中...', analyzeSQL));
    $('btnSqlDiscover').addEventListener('click', () => { const id = $('sqlSrvSelect').value; if (!id) toast('请先选择要探测的实例', 'warn'); else withBusy($('btnSqlDiscover'), '探测中...', () => discoverServer(id)); });
    $('btnSqlConfig').addEventListener('click', () => openServerModal($('sqlSrvSelect').value, 'form'));
    $('btnPrevPage').addEventListener('click', () => loadPage(Math.max(0, state.lastQueryPage - 1)));
    $('btnNextPage').addEventListener('click', () => loadPage(state.lastQueryPage + 1));

    $('explorerTree').addEventListener('click', async (e) => {
      const cfg = e.target.closest('[data-tree-cfg]'), disc = e.target.closest('[data-discover-srv]'), row = e.target.closest('.tree-row');
      if (cfg) { e.stopPropagation(); openServerModal(cfg.dataset.treeCfg, 'form'); return; }
      if (disc) { await discoverServer(disc.dataset.discoverSrv); return; }
      if (!row) return;
      const { treeSrv: srvId, treeDb: db, treeTbl: tbl } = row.dataset;
      if (tbl) { state.selectedServerId = srvId; state.selectedDb = db; syncServerSelectors(); $('sqlInput').value = `SELECT * FROM \`${escIdent(db)}\`.\`${escIdent(tbl)}\` LIMIT 100;`; updateGutter(); await inspectSingleTable(srvId, db, tbl); }
      else if (db) { const k = `${srvId}::${db}`; if (state.expandedDbs.has(k)) state.expandedDbs.delete(k); else { state.expandedDbs.add(k); if (!state.tablesByKey[k]) await inspectDbTables(srvId, db); } state.selectedServerId = srvId; state.selectedDb = db; syncServerSelectors(); renderExplorer(); }
      else if (srvId) { if (state.expandedServers.has(srvId)) state.expandedServers.delete(srvId); else state.expandedServers.add(srvId); state.selectedServerId = srvId; syncServerSelectors(); renderServersTable(); renderExplorer(); }
    });

    function openCellJson(btn, fromHistoryPreview = false) {
      try {
        const p = JSON.parse(btn.dataset.cellJson);
        openDetailDrawer('单元格 JSON 详情', { wide: state.drawerWide });
        const backBar = (fromHistoryPreview && state.lastPreviewOp)
          ? `<div class="drawer-back-bar"><button type="button" class="btn-xs" data-back-preview="1">← 返回结果预览</button><span class="mono small muted">${esc(state.lastPreviewOp.opId)}</span></div>`
          : '';
        $('inspectContent').innerHTML = `${backBar}<div class="json-wrap"></div>`;
        const jsonTarget = $('inspectContent').lastElementChild || $('inspectContent').firstElementChild || $('inspectContent').querySelector('.json-wrap');
        mountJsonTree(jsonTarget, p, '单元格 JSON');
      } catch {}
    }
    $('sqlResultTable').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-cell-json]');
      if (btn) openCellJson(btn, false);
    });
    $('inspectContent').addEventListener('click', async (e) => {
      const backBtn = e.target.closest('[data-back-preview]');
      if (backBtn && state.lastPreviewOp) { await previewHistoryResultPage(state.lastPreviewOp.opId, state.lastPreviewOp.pageIdx); return; }
      const cellBtn = e.target.closest('[data-cell-json]');
      if (cellBtn) { openCellJson(cellBtn, true); return; }
      const planBtn = e.target.closest('[data-plan-act]');
      if (planBtn) {
        const opId = planBtn.dataset.op, op = state.history.find((h) => h.operationId === opId);
        if (planBtn.dataset.planAct === 'commit' && await uiConfirm(`确认批准并向目标库提交冻结写计划 ${opId}？`, '确认签批提交')) {
          const r = await postAction('/api/operations/commit', { operationId: opId, serverId: op ? op.serverId : '', database: op ? op.database : '' }, `已批准并提交写计划 ${opId}`);
          if (r.ok && r.receipt) renderOperationDetail(Object.assign({}, op || {}, r.receipt), '已签批回执');
        } else if (planBtn.dataset.planAct === 'reject' && await uiConfirm(`确认驳回并作废冻结写计划 ${opId}？`, '确认驳回', true)) {
          const reasonEl = $('planRejectReason'), reason = reasonEl ? reasonEl.value : '';
          const r = await postAction('/api/operations/reject', { operationId: opId, reason }, `已驳回写计划 ${opId}`);
          if (r.ok && r.operation) renderOperationDetail(r.operation, '已驳回写计划');
        }
        return;
      }
      const b = e.target.closest('[data-prev-hist-page]');
      if (b) previewHistoryResultPage(b.dataset.op, Number(b.dataset.prevHistPage));
    });
    $('srvTable').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act]'), tr = e.target.closest('tr[data-srv-row]');
      if (btn) {
        state.selectedServerId = btn.dataset.id; renderServersTable();
        if (btn.dataset.act === 'discover') await discoverServer(btn.dataset.id);
        if (btn.dataset.act === 'config') openServerModal(btn.dataset.id, 'form');
        if (btn.dataset.act === 'pin-nic') {
          openServerModal(btn.dataset.id, 'form');
          const sec = $('srvPinSection');
          if (sec && typeof sec.scrollIntoView === 'function') sec.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }
        if (btn.dataset.act === 'open-sql') { syncServerSelectors(); switchView('sql'); }
      } else if (tr) { state.selectedServerId = tr.dataset.srvRow; renderServersTable(); }
    });

    $('chkHistAll').addEventListener('change', (e) => { document.querySelectorAll('.chk-hist-row:not(:disabled)').forEach((cb) => { cb.checked = e.target.checked; cb.checked ? state.selectedOpIds.add(cb.dataset.opId) : state.selectedOpIds.delete(cb.dataset.opId); }); syncBatchDeleteBtn(); });
    $('histTable').addEventListener('change', (e) => { const cb = e.target.closest('.chk-hist-row'); if (cb) { cb.checked ? state.selectedOpIds.add(cb.dataset.opId) : state.selectedOpIds.delete(cb.dataset.opId); syncBatchDeleteBtn(); } });
    $('histTable').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act]'); if (!btn) return;
      const id = btn.dataset.id, act = btn.dataset.act, op = state.history.find((h) => h.operationId === id);
      if (act === 'preview-op') await previewHistoryResultPage(id, 0);
      else if (act === 'reuse-sql' && op) { state.selectedServerId = op.serverId; state.selectedDb = op.database; syncServerSelectors(true); $('sqlInput').value = op.sqlText; updateGutter(); switchView('sql'); toast('已将 SQL 回填至工作台', 'ok'); }
      else if (act === 'review-plan' && op) renderOperationDetail(op, '待签批写计划');
      else if (act === 'reject-op' && await uiConfirm(`确认驳回并作废冻结写计划 ${id}？`, '确认驳回', true)) await postAction('/api/operations/reject', { operationId: id, reason: '' }, `已驳回写计划 ${id}`);
      else if (act === 'resolve-op' && await uiConfirm(`确认已人工核实操作 ${id} 的真实状态并解除写锁？`, '解除写锁')) await postAction('/api/operations/resolve', { operationId: id }, `已解除写锁 ${id}`);
      else if (act === 'cancel-op') await postAction('/api/operations/cancel', { operationId: id }, `已发送 KILL QUERY (${id})`);
      else if (act === 'inspect-op' && op) renderOperationDetail(op, '操作回执');
      else if (act === 'delete-op' && await uiConfirm(`确认删除操作记录 ${id} 及其缓存结果页？（审计哈希链不受影响）`, '删除记录', true)) {
        const r = await api('/api/history/delete', { method: 'POST', body: JSON.stringify({ operationIds: [id] }) });
        toast(r.ok ? `已删除记录 ${id}` : (r.message || r.errorCode || '操作失败'), r.ok ? 'ok' : 'err');
        if (r.ok) { state.selectedOpIds.delete(id); syncBatchDeleteBtn(); await loadAll(); }
      }
    });

    async function renderReportForOps(ids, relationName = '') {
      if (!ids || !ids.length) return;
      const seq = ++state.inspectReqSeq;
      const payload = relationName ? { operationIds: ids, relationName } : { operationIds: ids };
      openDetailDrawer('多表关联可视化报告', { wide: true });
      $('inspectContent').textContent = '正在生成报告...';
      const r = await api('/api/reports/render', { method: 'POST', body: JSON.stringify(payload) });
      if (seq !== state.inspectReqSeq) return;
      if (!r.ok || !r.report) {
        $('inspectContent').textContent = r.message || r.errorCode || '报告生成失败';
        toast(r.message || '报告生成失败', 'err');
        return;
      }
      if (window.AgentDBReport && typeof window.AgentDBReport.render === 'function') {
        window.AgentDBReport.render($('inspectContent'), r.report, {
          onDownload: async () => {
            const resp = await fetch('/api/reports/download', {
              method: 'POST',
              credentials: 'same-origin',
              cache: 'no-store',
              headers: { 'Content-Type': 'application/json', 'X-UI-CSRF': state.csrf },
              body: JSON.stringify(payload),
            });
            if (!resp.ok) {
              toast('下载离线报告失败', 'err');
              return;
            }
            const blob = await resp.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'report.html';
            a.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
          },
        });
      }
    }
    $('btnHistReport').addEventListener('click', async () => {
      const ids = Array.from(state.selectedOpIds);
      const relSel = $('histRelSelect');
      await renderReportForOps(ids, relSel ? String(relSel.value || '') : '');
    });
    if ($('btnSqlReport')) $('btnSqlReport').addEventListener('click', async () => {
      if (state.lastQueryOpId) await renderReportForOps([state.lastQueryOpId]);
    });
    $('btnHistBatchDelete').addEventListener('click', async () => {
      const ids = Array.from(state.selectedOpIds);
      if (ids.length && await uiConfirm(`确认批量删除选中的 ${ids.length} 条操作记录及其缓存结果页？`, '批量删除', true)) {
        const r = await api('/api/history/delete', { method: 'POST', body: JSON.stringify({ operationIds: ids }) });
        toast(r.ok ? `已批量删除 ${ids.length} 条记录` : (r.message || r.errorCode || '操作失败'), r.ok ? 'ok' : 'err');
        if (r.ok) { state.selectedOpIds.clear(); syncBatchDeleteBtn(); await loadAll(); }
      }
    });
    $('btnHistCompactPreview').addEventListener('click', async () => {
      const prev = await api('/api/history/compact-preview?days=7');
      if (!prev.ok) { toast(prev.message || '预览失败', 'err'); return; }
      if (prev.previewPages === 0) { toast('7 天前没有可清理的结果页缓存', 'ok'); return; }
      if (await uiConfirm(`检测到 ${prev.previewPages} 个 7 天前的结果页缓存，是否立即清理？`, '清理过期结果页')) await postAction('/api/compact', { days: 7 }, `已清理 ${prev.previewPages} 个过期结果页`);
    });
    $('btnBannerInspect').addEventListener('click', () => { const opId = $('btnBannerInspect').dataset.opId; const op = state.unknownOps.find((h) => h.operationId === opId) || state.history.find((h) => h.operationId === opId); if (op) renderOperationDetail(op, '挂起写锁'); });
    $('btnBannerResolve').addEventListener('click', async () => { const id = $('btnBannerResolve').dataset.opId; if (await uiConfirm(`确认已人工核实 ${id} 并解除写锁？`, '解除写锁')) await postAction('/api/operations/resolve', { operationId: id }, `已解除写锁 ${id}`); });

    $('btnOpenAddServer').addEventListener('click', () => openServerModal('', 'form'));
    $('btnSrvAddInPage').addEventListener('click', () => openServerModal('', 'form'));
    if ($('btnSrvImportEnv')) $('btnSrvImportEnv').addEventListener('click', () => openServerModal('', 'env'));
    ['btnCloseSrvModal', 'btnCancelSrvForm', 'btnCancelImport'].forEach((id) => $(id).addEventListener('click', closeSrvModal));
    document.querySelectorAll('#srvModalTabs .m-tab').forEach((b) => b.addEventListener('click', () => switchSrvTab(b.dataset.srvTab)));
    $('envFilePicker').addEventListener('change', async (e) => { const f = e.target.files && e.target.files[0]; if (f) $('impEnv').value = await f.text(); });
    const dz = $('envDropZone');
    dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
    dz.addEventListener('drop', async (e) => { e.preventDefault(); dz.classList.remove('dragover'); const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]; if (f) $('impEnv').value = await f.text(); });
    $('btnSubmitImport').addEventListener('click', () => withBusy($('btnSubmitImport'), '导入中...', async () => { const r = await postAction('/api/servers/import-env', { alias: $('impAlias').value, envText: $('impEnv').value, update: $('impUpdate').checked }, '导入成功'); if (r.ok) { $('impEnv').value = ''; $('impAlias').value = ''; $('envFilePicker').value = ''; closeSrvModal(); } }));

    $('cfgEnv').addEventListener('change', syncCfgProdLock); $('cfgTls').addEventListener('change', syncCfgProdLock); $('pinNic').addEventListener('change', fillNicIP);
    $('btnPinApply').addEventListener('click', () => {
      if (!$('pinNic').value) { toast('请先选择要绑定的本机网卡', 'warn'); $('pinNic').focus(); return; }
      return postAction('/api/servers/pin-egress', { serverId: state.cfgModalServerId, nicId: $('pinNic').value, sourceIp: $('pinIp').value, disable: false }, '出口网卡绑定成功');
    });
    $('btnPinDisable').addEventListener('click', () => postAction('/api/servers/pin-egress', { serverId: state.cfgModalServerId, disable: true }, '已解除出口绑定'));
    $('btnSaveServerCfg').addEventListener('click', () => withBusy($('btnSaveServerCfg'), '保存中...', async () => {
      const r = await postAction('/api/servers/save', {
        serverId: state.cfgModalServerId, alias: $('cfgAlias').value, env: $('cfgEnv').value, host: $('cfgHost').value, port: Number($('cfgPort').value),
        user: $('cfgUser').value, password: $('cfgPassword').value, defaultDatabase: $('cfgDb').value, tlsMode: $('cfgTls').value, tlsServerName: $('cfgTlsSni').value,
        tlsCaPem: $('cfgTlsCaPem').value, allowProdNonSsl: Boolean($('cfgAllowProdNonSsl') && $('cfgAllowProdNonSsl').checked),
        selectLimit: Number($('cfgSelectLimit').value), maxExecMs: Number($('cfgMaxExecMs').value), maxJoinSize: Number($('cfgMaxJoin').value), allowWriteDdl: $('cfgAllowDDL').checked,
        requireHumanCommit: Boolean($('cfgRequireHumanCommit') && $('cfgRequireHumanCommit').checked),
      }, '实例配置已保存');
      if (r.ok) { $('cfgPassword').value = ''; $('cfgTlsCaPem').value = ''; if (!state.cfgModalServerId) closeSrvModal(); }
    }));
    $('btnCfgDiscover').addEventListener('click', () => discoverServer(state.cfgModalServerId));
    $('btnRetireToggle').addEventListener('click', async () => {
      const s = state.servers.find((x) => x.id === state.cfgModalServerId);
      if (!s) return;
      const r = await postAction('/api/servers/update', { serverId: s.id, retire: !s.retiredAt, restore: Boolean(s.retiredAt) }, s.retiredAt ? '已恢复实例' : '已停用实例');
      if (r.ok) closeSrvModal();
    });
    $('btnDeleteServer').addEventListener('click', async () => {
      const s = state.servers.find((x) => x.id === state.cfgModalServerId);
      if (s && await uiConfirm(`确认彻底删除实例 ${s.alias || s.id}？（需重新添加才可恢复）`, '删除实例', true)) { const r = await postAction('/api/servers/delete', { serverId: s.id }, `已删除实例 ${s.alias || s.id}`); if (r.ok) { state.selectedServerId = ''; closeSrvModal(); } }
    });

    $('btnSyncGlobalSkills').addEventListener('click', () => postAction('/api/projects/sync-global', { clients: Array.from(document.querySelectorAll('.chk-global-client:checked')).map((el) => el.value) }, '全局客户端 Skill 同步完成'));
    $('btnProjectsRefresh').addEventListener('click', loadAll);
    $('projectsTable').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-proj-act]'); if (!btn) return;
      const root = btn.dataset.root, act = btn.dataset.projAct;
      if (act === 'load') { const p = ((state.projectsData && state.projectsData.projects) || []).find((x) => x.projectRoot === root); if (p) { $('projRoot').value = p.projectRoot; $('projFile').value = p.ruleFileName || 'AGENTS.md'; $('projSrv').value = p.defaultServerId || ''; $('projDb').value = p.defaultDatabase || ''; await syncRules(true); } }
      else if (act === 'rollback' && await uiConfirm(`确认回滚 ${root} 中的 ${btn.dataset.file} 至最近备份？`, '回滚规则文件')) {
        const r = await postAction('/api/projects/rollback-rules', { projectRoot: root, ruleFileName: btn.dataset.file }, '规则文件已回滚');
        if (r.ok && $('ruleReceipt')) { $('ruleReceipt').classList.add('hidden'); $('ruleReceipt').textContent = ''; }
      }
      else if (act === 'remove' && await uiConfirm(`确认从已纳管列表移除 ${root}？（不会删除项目磁盘文件）`, '移除项目', true)) await postAction('/api/projects/remove', { projectRoot: root }, '已移除项目纳管');
    });

    $('btnVerifyAudit').addEventListener('click', () => withBusy($('btnVerifyAudit'), '校验中...', verifyAudit));
    $('btnAuditRefresh').addEventListener('click', async () => { await refreshView('audit'); await verifyAudit(); });
    $('btnDoctorRefresh').addEventListener('click', async () => { await loadBase(); toast('系统健康诊断已刷新', 'ok'); });
    $('btnCompactPages').addEventListener('click', () => postAction('/api/compact', { days: Number($('compactDays').value || 7) }, '过期结果页清理完成'));
    $('btnRuleDryRun').addEventListener('click', () => syncRules(true));
    $('btnRuleApply').addEventListener('click', () => withBusy($('btnRuleApply'), '写入中...', () => syncRules(false)));

    $('btnCmdPalette').addEventListener('click', () => { $('modalCmd').classList.remove('hidden'); $('cmdSearchInput').value = ''; renderCmdList(''); $('cmdSearchInput').focus(); });
    $('cmdSearchInput').addEventListener('input', (e) => renderCmdList(e.target.value));
    $('cmdSearchInput').addEventListener('keydown', (e) => {
      const items = $('cmdList')._items || [];
      if (!items.length) return;
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        state.cmdActiveIdx = e.key === 'ArrowDown'
          ? (state.cmdActiveIdx + 1) % items.length
          : (state.cmdActiveIdx - 1 + items.length) % items.length;
        const rows = $('cmdList').querySelectorAll('.cmd-item');
        rows.forEach((r, idx) => r.classList.toggle('active', idx === state.cmdActiveIdx));
        if (rows[state.cmdActiveIdx] && typeof rows[state.cmdActiveIdx].scrollIntoView === 'function') {
          rows[state.cmdActiveIdx].scrollIntoView({ block: 'nearest' });
        }
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const hit = items[state.cmdActiveIdx];
        $('modalCmd').classList.add('hidden');
        if (hit && hit.fn) hit.fn();
      }
    });
    $('cmdList').addEventListener('click', (e) => { const item = e.target.closest('.cmd-item'); if (!item) return; const fn = $('cmdList')._items[Number(item.dataset.cmdIdx)]; $('modalCmd').classList.add('hidden'); if (fn && fn.fn) fn.fn(); });
    document.addEventListener('keydown', (e) => {
      if (state.isShutDown) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); $('btnCmdPalette').click(); }
      if (e.key === 'Escape') { $('modalCmd').classList.add('hidden'); closeSrvModal(); setRightVisible(false); }
    });
    $('btnShutdown').addEventListener('click', async () => {
      if (await uiConfirm('确认安全关闭本地管理台服务？', '安全关闭服务', true)) {
        const res = await api('/api/shutdown', { method: 'POST', body: '{}' });
        if (res.ok) {
          state.isShutDown = true;
          if (typeof clearInterval === 'function' && state.idleTimerId) { clearInterval(state.idleTimerId); state.idleTimerId = null; }
          $('statusBadge').textContent = '● 已安全关闭';
          $('statusBadge').className = 'danger-text';
          $('statusIdle').textContent = '已停止';
          if ($('shutdownOverlay')) $('shutdownOverlay').classList.remove('hidden');
          document.querySelectorAll('button, input, select, textarea').forEach((el) => { el.disabled = true; });
          toast('管理台服务已安全关闭', 'warn');
        } else {
          toast(res.message || '关闭服务失败', 'err');
        }
      }
    });
  }

  function renderIdleTTL() { $('statusIdle').textContent = `TTL ${String(Math.floor(state.idleRemain / 60)).padStart(2, '0')}:${String(state.idleRemain % 60).padStart(2, '0')}`; }

  async function boot() {
    let saved = 'dark'; try { saved = localStorage.getItem('adb_ui_theme') || 'dark'; } catch {}
    applyTheme(saved === 'light' ? 'light' : 'dark');
    initResizers(); bindEvents(); updateGutter(); switchView('sql');
    window.addEventListener('resize', () => { if (state.activeView === 'sql') setLeftVisible(window.innerWidth >= 860 && !state.userCollapsedExplorer, false); });
    const m = (location.hash || '').match(/ticket=([a-f0-9]{64})/);
    if (!m) { $('statusBadge').textContent = '● 缺少一次性 Ticket'; $('statusBadge').className = 'warn-text'; return; }
    history.replaceState(null, '', '/');
    const auth = await api('/api/auth/exchange', { method: 'POST', body: JSON.stringify({ ticket: m[1] }) });
    if (!auth.ok) { $('statusBadge').textContent = '● 认证失败'; $('statusBadge').className = 'danger-text'; toast(auth.message || auth.errorCode || '认证失败', 'err'); return; }
    state.csrf = auth.csrfToken; state.port = auth.port || location.port; state.idleSec = auth.idleTimeoutSec || 1800; state.idleRemain = state.idleSec;
    $('statusBadge').textContent = '● 已认证 (CSRF)'; $('statusBadge').className = 'ok-text'; $('statusAddr').textContent = `127.0.0.1:${state.port}`; renderIdleTTL();
    state.idleTimerId = setInterval(() => { if (state.idleRemain > 0) state.idleRemain -= 1; renderIdleTTL(); }, 1000);
    await loadAll();
  }
  boot();
})();
