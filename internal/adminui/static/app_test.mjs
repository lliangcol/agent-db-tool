import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

function makeElement(id) {
  const classes = new Set();
  const listeners = new Map();
  return {
    id,
    value: '',
    textContent: '',
    innerHTML: '',
    disabled: false,
    checked: false,
    dataset: {},
    style: {},
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      toggle: (c, force) => (force === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : (force ? classes.add(c) : classes.delete(c))),
      contains: (c) => classes.has(c),
    },
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    removeEventListener: (ev, fn) => {
      if (!listeners.has(ev)) return;
      listeners.set(ev, listeners.get(ev).filter((f) => f !== fn));
    },
    click: async () => {
      for (const fn of listeners.get('click') || []) {
        await fn({ target: null, preventDefault: () => {} });
      }
    },
    change: async (ev) => {
      for (const fn of listeners.get('change') || []) {
        await fn(ev || { target: null, preventDefault: () => {} });
      }
    },
    querySelector: () => makeElement(id + '_child'),
    querySelectorAll: () => [],
    closest: () => null,
    children: [],
    get options() { return this.children; },
    appendChild(c) { this.children.push(c); return c; },
    remove: () => {},
    removeAttribute: () => {},
    focus: () => {},
    select: () => {},
    setSelectionRange: () => {},
  };
}

const flush = () => new Promise((resolve) => setTimeout(resolve, 10));

test('app.js hides unknownBanner when resolved in history view and avoids loadBase on pagination', async () => {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  // Pre-seed tab button with dataset.view='history' and pagination limit.
  const histTab = makeElement('tabHistory');
  histTab.dataset = { view: 'history' };

  let unknownLeft = 1;
  const calls = [];
  const fetchMock = async (url) => {
    calls.push(url);
    let body = { ok: true };
    if (url === '/api/auth/exchange') {
      body = { ok: true, csrfToken: 'csrf-1', port: 8080, idleTimeoutSec: 1800 };
    } else if (url.startsWith('/api/interfaces')) {
      body = { ok: true, interfaces: [] };
    } else if (url.startsWith('/api/servers')) {
      body = { ok: true, servers: [] };
    } else if (url.startsWith('/api/doctor')) {
      body = { ok: true, doctor: { sqliteBytes: 1024, auditChain: { valid: true, chainLength: 0, headSeq: 0 } } };
    } else if (url.startsWith('/api/history?limit=1&state=OUTCOME_UNKNOWN')) {
      body = {
        ok: true,
        items: unknownLeft ? [{ operationId: 'op-unk-1', serverId: 'srv-1', database: 'app', state: 'OUTCOME_UNKNOWN' }] : [],
        stats: { total: 1, succeeded: unknownLeft ? 0 : 1, failed: 0, unknown: unknownLeft, withPages: 0 },
      };
    } else if (url.startsWith('/api/history?')) {
      body = {
        ok: true,
        items: [{ operationId: 'op-unk-1', serverId: 'srv-1', database: 'app', action: 'exec', state: unknownLeft ? 'OUTCOME_UNKNOWN' : 'BLOCKED', updatedAt: '2026-12-06T00:00:00Z' }],
        total: 100,
        stats: { total: 100, succeeded: 99, failed: unknownLeft ? 0 : 1, unknown: unknownLeft, withPages: 0 },
      };
    } else if (url === '/api/operations/resolve') {
      unknownLeft = 0;
      body = { ok: true };
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => body };
  };

  const ctx = {
    console,
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    URLSearchParams,
    encodeURIComponent,
    confirm: () => true,
    location: { hash: '#ticket=' + 'a'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: {
      documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
      body: makeElement('body'),
      getElementById: getEl,
      querySelector: () => makeElement('qs'),
      querySelectorAll: (sel) => (sel.includes('.tab') ? [histTab] : []),
      createElement: () => makeElement('dyn'),
      addEventListener: () => {},
      removeEventListener: () => {},
    },
    window: { addEventListener: () => {}, innerWidth: 1200 },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: fetchMock,
  };

  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  // Banner should be visible initially because unknownLeft = 1.
  assert.equal(getEl('unknownBanner').classList.contains('hidden'), false);

  // Switch to History tab and resolve OUTCOME_UNKNOWN via banner button.
  calls.length = 0;
  await histTab.click();
  await flush();
  assert.ok(calls.some((u) => u.startsWith('/api/history?limit=25&offset=0')), 'switching to history tab must fetch /api/history?limit=25&offset=0');
  await getEl('btnBannerResolve').click();
  await flush();
  assert.equal(getEl('unknownBanner').classList.contains('hidden'), true, 'unknownBanner must hide once resolved in history view');

  // Paginating history must only call /api/history, never /api/interfaces, /api/servers, or /api/doctor.
  calls.length = 0;
  await getEl('btnHistNext').click();
  await flush();
  assert.ok(calls.some((u) => u.startsWith('/api/history?')), 'pagination should fetch /api/history');
  assert.equal(calls.some((u) => u.startsWith('/api/interfaces') || u.startsWith('/api/servers') || u.startsWith('/api/doctor')), false, 'pagination must not re-fetch loadBase endpoints');
});

test('app.js refreshes unknownBanner to remaining opB when opA is resolved in history view', async () => {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const histTab = makeElement('tabHistory');
  histTab.dataset = { view: 'history' };

  let opAResolved = false;
  const calls = [];
  const fetchMock = async (url) => {
    calls.push(url);
    let body = { ok: true };
    if (url === '/api/auth/exchange') {
      body = { ok: true, csrfToken: 'csrf-1', port: 8080, idleTimeoutSec: 1800 };
    } else if (url.startsWith('/api/interfaces')) {
      body = { ok: true, interfaces: [] };
    } else if (url.startsWith('/api/servers')) {
      body = { ok: true, servers: [] };
    } else if (url.startsWith('/api/doctor')) {
      body = { ok: true, doctor: { sqliteBytes: 1024, auditChain: { valid: true, chainLength: 0, headSeq: 0 } } };
    } else if (url.startsWith('/api/history?limit=1&state=OUTCOME_UNKNOWN')) {
      const remaining = opAResolved
        ? [{ operationId: 'opB', serverId: 'srv-1', database: 'app', state: 'OUTCOME_UNKNOWN' }]
        : [{ operationId: 'opA', serverId: 'srv-1', database: 'app', state: 'OUTCOME_UNKNOWN' }];
      body = {
        ok: true,
        items: remaining,
        stats: { total: 2, succeeded: 0, failed: opAResolved ? 1 : 0, unknown: opAResolved ? 1 : 2, withPages: 0 },
      };
    } else if (url.startsWith('/api/history?')) {
      body = {
        ok: true,
        items: [{ operationId: 'opA', serverId: 'srv-1', database: 'app', action: 'exec', state: opAResolved ? 'BLOCKED' : 'OUTCOME_UNKNOWN', updatedAt: '2026-12-06T00:00:00Z' }],
        total: 2,
        stats: { total: 2, succeeded: 0, failed: opAResolved ? 1 : 0, unknown: opAResolved ? 1 : 2, withPages: 0 },
      };
    } else if (url === '/api/operations/resolve') {
      opAResolved = true;
      body = { ok: true };
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => body };
  };

  const ctx = {
    console,
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    URLSearchParams,
    encodeURIComponent,
    confirm: () => true,
    location: { hash: '#ticket=' + 'a'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: {
      documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
      body: makeElement('body'),
      getElementById: getEl,
      querySelector: () => makeElement('qs'),
      querySelectorAll: (sel) => (sel.includes('.tab') ? [histTab] : []),
      createElement: () => makeElement('dyn'),
      addEventListener: () => {},
      removeEventListener: () => {},
    },
    window: { addEventListener: () => {}, innerWidth: 1200 },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: fetchMock,
  };

  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  calls.length = 0;
  await histTab.click();
  await flush();
  assert.ok(calls.some((u) => u.startsWith('/api/history?limit=25&offset=0')), 'switching to history tab must fetch /api/history?limit=25&offset=0');
  await getEl('btnBannerResolve').click();
  await flush();

  assert.equal(getEl('unknownBanner').classList.contains('hidden'), false, 'banner stays visible for remaining opB');
  assert.match(getEl('unknownBannerText').textContent, /opB/, 'banner must update from resolved opA to remaining opB');
  assert.doesNotMatch(getEl('unknownBannerText').textContent, /opA/, 'banner must not show resolved opA');
});

test('app.js falls back sqlSrvSelect when selected server retires and clears export toolbar on blocked query', async () => {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  let retiredS1 = false;
  let queryCount = 0;
  const fetchMock = async (url) => {
    let body = { ok: true };
    if (url === '/api/auth/exchange') body = { ok: true, csrfToken: 'csrf-1' };
    else if (url === '/api/servers/update') { retiredS1 = true; body = { ok: true }; }
    else if (url.startsWith('/api/servers')) {
      body = {
        ok: true,
        servers: [
          { id: 's1', alias: 'srv-1', env: 'dev', defaultDatabase: 'app', retiredAt: retiredS1 ? '2026-12-06T00:00:00Z' : '' },
          { id: 's2', alias: 'srv-2', env: 'dev', defaultDatabase: 'app', retiredAt: '' },
        ],
      };
    } else if (url === '/api/projects') body = { ok: true, projects: [], skills: [] };
    else if (url.startsWith('/api/history?')) body = { ok: true, items: [], total: 0, stats: {} };
    else if (url === '/api/query') {
      queryCount++;
      if (queryCount === 1) {
        body = {
          ok: true,
          receipt: {
            state: 'QUERY_SUCCEEDED',
            operationId: 'op-ok-1',
            data: { columns: [{ name: 'id' }], rows: [[1]] },
            verification: { page: 0, pageCount: 1, hasMore: false },
          },
        };
      } else {
        body = {
          ok: false,
          receipt: { state: 'BLOCKED', errorCode: 'WRITE_DENIED', message: 'blocked' },
        };
      }
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => body };
  };

  const ctx = {
    console, setTimeout, clearTimeout, setInterval: () => 0, URLSearchParams, encodeURIComponent, confirm: () => true,
    location: { hash: '#ticket=' + 'b'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: {
      documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
      body: makeElement('body'),
      getElementById: getEl,
      querySelector: () => makeElement('qs'),
      querySelectorAll: () => [],
      createElement: () => makeElement('dyn'),
      addEventListener: () => {},
      removeEventListener: () => {},
    },
    window: { addEventListener: () => {}, innerWidth: 1200 },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: fetchMock,
  };
  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  assert.equal(getEl('sqlSrvSelect').value, 's1');
  // Open config modal for s1 via btnSqlConfig, then retire it
  await getEl('btnSqlConfig').click();
  await getEl('btnRetireToggle').click();
  await flush();
  assert.equal(getEl('sqlSrvSelect').value, 's2', 'sqlSrvSelect must fall back to s2 when s1 is retired');

  // Query 1 succeeds -> shows export links; Query 2 blocked without operationId -> hides export links
  getEl('sqlInput').value = 'SELECT 1';
  await getEl('btnRunQuery').click();
  await flush();
  assert.equal(queryCount, 1);
  assert.equal(getEl('expCsv').classList.contains('hidden'), false);
  getEl('sqlInput').value = 'DELETE FROM t';
  await getEl('btnRunQuery').click();
  await flush();
  assert.equal(queryCount, 2);
  assert.equal(getEl('expCsv').classList.contains('hidden'), true, 'blocked query without operationId must hide export links');
});

test('app.js preserves unknownBanner on 401 failure, discards stale query responses, and isolates server modal/reuse-sql state', async () => {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  let failHistory = false;
  let resolveSlowQuery;
  const fetchMock = async (url, opts) => {
    let body = { ok: true };
    if (url === '/api/auth/exchange') body = { ok: true, csrfToken: 'csrf-1' };
    else if (url.startsWith('/api/servers')) {
      body = {
        ok: true,
        servers: [
          { id: 's1', alias: 'srv-1', env: 'dev', defaultDatabase: 'app', catalogDatabases: [] },
          { id: 's2', alias: 'srv-2', env: 'dev', defaultDatabase: 'db2', catalogDatabases: ['db2'] },
        ],
      };
    } else if (url.startsWith('/api/history?limit=1&state=OUTCOME_UNKNOWN')) {
      body = { ok: true, items: [{ operationId: 'opU', serverId: 's1', database: 'analytics', state: 'OUTCOME_UNKNOWN' }], stats: { total: 1, unknown: 1 } };
    } else if (url.startsWith('/api/history?')) {
      if (failHistory) return { ok: false, status: 401, json: async () => ({ ok: false, errorCode: 'SESSION_REQUIRED', message: 'expired' }) };
      body = {
        ok: true,
        items: [{ operationId: 'opHist', serverId: 's1', database: 'analytics', action: 'query', sqlText: 'SELECT 42', state: 'QUERY_SUCCEEDED' }],
        total: 1,
        stats: { total: 1, unknown: 1 },
      };
    } else if (url === '/api/query') {
      const sql = opts && opts.body ? JSON.parse(opts.body).sql : '';
      if (sql === 'SLOW') {
        await new Promise((r) => { resolveSlowQuery = r; });
        body = { ok: true, receipt: { state: 'QUERY_SUCCEEDED', operationId: 'op-slow', data: { columns: [{ name: 'v' }], rows: [['slow']] }, verification: { page: 0, pageCount: 1 } } };
      } else {
        body = { ok: true, receipt: { state: 'QUERY_SUCCEEDED', operationId: 'op-fast', data: { columns: [{ name: 'v' }], rows: [['fast']] }, verification: { page: 0, pageCount: 1 } } };
      }
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => body };
  };

  const ctx = {
    console, setTimeout, clearTimeout, setInterval: () => 0, URLSearchParams, encodeURIComponent, confirm: () => true,
    location: { hash: '#ticket=' + 'c'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: {
      documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
      body: makeElement('body'),
      getElementById: getEl,
      querySelector: () => makeElement('qs'),
      querySelectorAll: () => [],
      createElement: () => makeElement('dyn'),
      addEventListener: () => {},
      removeEventListener: () => {},
    },
    window: { addEventListener: () => {}, innerWidth: 1200 },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: fetchMock,
  };
  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  // Unknown banner is visible; failing history refresh on 401 must keep it visible and update statusBadge
  assert.equal(getEl('unknownBanner').classList.contains('hidden'), false);
  failHistory = true;
  await getEl('btnHistRefresh').click();
  await flush();
  assert.equal(getEl('unknownBanner').classList.contains('hidden'), false, '401 failure must not hide unknownBanner');
  assert.equal(getEl('statusBadge').textContent, '会话已失效');

  // Stale slow query must NOT overwrite newer fast query result
  getEl('sqlInput').value = 'SLOW';
  const slowClick = getEl('btnRunQuery').click();
  getEl('sqlInput').value = 'FAST';
  await getEl('btnRunQuery').click();
  await flush();
  assert.match(getEl('expCsv').href, /op-fast/);
  resolveSlowQuery();
  await slowClick;
  await flush();
  assert.match(getEl('expCsv').href, /op-fast/, 'stale slow query must not overwrite fast query export link');
});

test('app.js history export links open in new tab and cancel/page errors surface messages', async () => {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const histTab = makeElement('tabHistory');
  histTab.dataset = { view: 'history' };
  const histTbody = makeElement('hist_tbody');
  const histTableEl = getEl('histTable');
  histTableEl.querySelector = () => histTbody;
  const histListeners = new Map();
  histTableEl.addEventListener = (ev, fn) => {
    if (!histListeners.has(ev)) histListeners.set(ev, []);
    histListeners.get(ev).push(fn);
  };
  const inspectEl = getEl('inspectContent');
  const inspectInner = makeElement('inspect_inner');
  inspectEl.firstElementChild = inspectInner;
  const inspectListeners = new Map();
  inspectEl.addEventListener = (ev, fn) => {
    if (!inspectListeners.has(ev)) inspectListeners.set(ev, []);
    inspectListeners.get(ev).push(fn);
  };
  const toasts = [];
  getEl('toastStack').appendChild = (node) => { toasts.push(node.textContent); };

  let pageMode = 'expired';
  const ctx = {
    console, setTimeout, clearTimeout, setInterval: () => 0, URLSearchParams, encodeURIComponent, confirm: () => true,
    location: { hash: '#ticket=' + 'd'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: {
      documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
      body: makeElement('body'),
      getElementById: getEl,
      querySelector: () => makeElement('qs'),
      querySelectorAll: (sel) => (sel.includes('.tab') ? [histTab] : []),
      createElement: () => makeElement('dyn'),
      addEventListener: () => {},
      removeEventListener: () => {},
    },
    window: { addEventListener: () => {}, innerWidth: 1200 },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: async (url) => {
      let body = { ok: true };
      if (url === '/api/auth/exchange') body = { ok: true, csrfToken: 'csrf-1', port: 8080, idleTimeoutSec: 1800 };
      else if (url.startsWith('/api/interfaces')) body = { ok: true, interfaces: [] };
      else if (url.startsWith('/api/servers')) body = { ok: true, servers: [{ id: 'srv-1', alias: 'dev', env: 'dev', defaultDatabase: 'app', selectLimit: 500, maxExecMs: 10000 }] };
      else if (url.startsWith('/api/doctor')) body = { ok: true, doctor: { sqliteBytes: 1024, auditChain: { valid: true, chainLength: 0, headSeq: 0 } } };
      else if (url.startsWith('/api/history?limit=1&state=OUTCOME_UNKNOWN')) body = { ok: true, items: [], stats: { total: 1, succeeded: 1, failed: 0, unknown: 0, withPages: 1 } };
      else if (url.startsWith('/api/history?')) {
        body = {
          ok: true,
          items: [{ operationId: 'op-hist-1', serverId: 'srv-1', database: 'app', action: 'query', state: 'QUERY_SUCCEEDED', rowCount: 1, startedAt: '2026-12-06T00:00:00Z' }],
          total: 1,
          stats: { total: 1, succeeded: 1, failed: 0, unknown: 0, withPages: 1 },
        };
      } else if (url === '/api/operations/cancel') {
        body = { ok: false, receipt: { errorCode: 'OPERATION_NOT_FOUND', message: '未找到指定操作' } };
      } else if (url === '/api/query') {
        body = { ok: true, receipt: { operationId: 'op-page-1', state: 'QUERY_SUCCEEDED', data: { columns: [{ name: 'c1' }], rows: [[1]] }, verification: { page: 0, pageCount: 2, hasMore: true } } };
      } else if (url.startsWith('/api/operations/page')) {
        body = pageMode === 'expired'
          ? { ok: false, receipt: { errorCode: 'PAGES_EXPIRED', message: '结果页已清理' } }
          : { ok: false, message: '会话已失效' };
      }
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => body };
    },
  };
  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  await histTab.click();
  await flush();
  assert.match(histTbody.innerHTML, /format=csv" target="_blank" rel="noopener">CSV</);
  assert.match(histTbody.innerHTML, /format=json" target="_blank" rel="noopener">JSON</);

  const cancelBtn = { dataset: { act: 'cancel-op', id: 'op-hist-1' } };
  for (const fn of histListeners.get('click') || []) {
    await fn({ target: { closest: (sel) => (sel === 'button[data-act]' ? cancelBtn : null) } });
  }
  await flush();
  assert.ok(toasts.some((m) => m.includes('未找到指定操作')), `expected cancel receipt message in toasts, got ${JSON.stringify(toasts)}`);

  const previewBtn = { dataset: { act: 'preview-op', id: 'op-hist-1' } };
  for (const fn of histListeners.get('click') || []) {
    await fn({ target: { closest: (sel) => (sel === 'button[data-act]' ? previewBtn : null) } });
  }
  await flush();
  assert.match(inspectEl.innerHTML, /结果页已清理/);

  const cellBtn = { dataset: { cellJson: '{"k":1}' } };
  for (const fn of inspectListeners.get('click') || []) {
    await fn({ target: { closest: (sel) => (sel === '[data-cell-json]' ? cellBtn : null) } });
  }
  assert.equal(getEl('inspectTitle').textContent, '单元格 JSON 详情');
  assert.equal(getEl('contextDrawer').classList.contains('hidden'), false);
  assert.match(inspectInner.innerHTML, /"k".*1/);

  // loadPage without receipt must surface toast error
  pageMode = 'no-receipt';
  getEl('sqlInput').value = 'SELECT 1';
  await getEl('btnRunQuery').click();
  await flush();
  await getEl('btnNextPage').click();
  await flush();
  assert.ok(toasts.some((m) => m.includes('会话已失效')), `expected loadPage error toast, got ${JSON.stringify(toasts)}`);
});

test('app.js renders planned write approval drawer, submits commit/reject, and syncs requireHumanCommit modal lock', async () => {
  const elements = new Map();
  const makeTracked = (id) => {
    const el = makeElement(id);
    const listeners = new Map();
    el.addEventListener = (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    };
    el._listeners = listeners;
    el.click = async () => {
      for (const fn of listeners.get('click') || []) {
        await fn({ target: el, preventDefault: () => {} });
      }
    };
    el.change = async () => {
      for (const fn of listeners.get('change') || []) {
        await fn({ target: el, preventDefault: () => {} });
      }
    };
    return el;
  };
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeTracked(id));
    return elements.get(id);
  };
  const histTbody = makeTracked('histTbody');
  getEl('histTable').querySelector = () => histTbody;
  getEl('srvTable').querySelector = () => makeTracked('srvTbody');
  getEl('auditTable').querySelector = () => makeTracked('auditTbody');
  getEl('projectsTable').querySelector = () => makeTracked('projTbody');
  getEl('sqlResultTable').querySelector = () => makeTracked('sqlTbody');
  const inspectInner = makeTracked('inspectInner');
  getEl('inspectContent').querySelector = () => inspectInner;

  const histTab = makeTracked('tabHistory');
  histTab.dataset = { view: 'history' };

  const posted = [];
  const ctx = {
    console, setTimeout, clearTimeout, setInterval: () => 0, URLSearchParams, encodeURIComponent,
    confirm: () => true,
    location: { hash: '#ticket=' + 'a'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: {
      documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
      body: makeTracked('body'),
      getElementById: getEl,
      querySelector: () => makeTracked('qs'),
      querySelectorAll: (sel) => (sel.includes('.tab') ? [histTab] : []),
      createElement: () => makeTracked('dyn'),
      addEventListener: () => {},
    },
    window: { addEventListener: () => {}, innerWidth: 1200 },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: async (url, opts = {}) => {
      let body = { ok: true };
      if (opts.method === 'POST') {
        posted.push({ url, body: JSON.parse(opts.body || '{}'), csrf: opts.headers && opts.headers['X-UI-CSRF'] });
      }
      if (url === '/api/auth/exchange') body = { ok: true, csrfToken: 'csrf-hitl', port: 8080, idleTimeoutSec: 1800 };
      else if (url.startsWith('/api/interfaces')) body = { ok: true, interfaces: [] };
      else if (url.startsWith('/api/servers')) body = { ok: true, servers: [{ id: 'srv-1', alias: 'dev', env: 'development', requireHumanCommit: true, selectLimit: 500, maxExecMs: 10000 }] };
      else if (url.startsWith('/api/doctor')) body = { ok: true, doctor: { sqliteBytes: 1024, auditChain: { valid: true, chainLength: 0, headSeq: 0 } } };
      else if (url.startsWith('/api/history?limit=1&state=OUTCOME_UNKNOWN')) body = { ok: true, items: [], stats: { total: 1, succeeded: 0, failed: 0, unknown: 0, planned: 1, withPages: 0 } };
      else if (url.startsWith('/api/history?')) {
        body = {
          ok: true,
          items: [{
            operationId: 'op-plan-1', serverId: 'srv-1', serverAlias: 'dev', database: 'app',
            action: 'exec', state: 'PLANNED', sqlText: 'UPDATE items SET qty=1 WHERE id=1',
            sqlSha256: 'deadbeef', params: [1], explains: [{ id: '1', rows: 1 }], startedAt: '2026-12-17T00:00:00Z',
          }],
          total: 1,
          stats: { total: 1, succeeded: 0, failed: 0, unknown: 0, planned: 1, withPages: 0 },
        };
      } else if (url === '/api/operations/reject') {
        body = { ok: true, operation: { operationId: 'op-plan-1', serverId: 'srv-1', database: 'app', action: 'exec', state: 'BLOCKED', errorCode: 'POLICY_REJECTED' } };
      } else if (url === '/api/operations/commit') {
        body = { ok: true, receipt: { operationId: 'op-plan-1', serverId: 'srv-1', database: 'app', action: 'exec', state: 'COMMITTED' } };
      }
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => body };
    },
  };

  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  // Cage pill reflects requireHumanCommit
  assert.match(getEl('sqlCagePill').textContent, /人工签批/);

  // Switch to history and verify stPlanned + review-plan button
  await histTab.click();
  await flush();
  assert.equal(getEl('stPlanned').textContent, '1');
  assert.match(histTbody.innerHTML, /data-act="review-plan"/);

  // Open approval drawer
  const reviewBtn = { dataset: { act: 'review-plan', id: 'op-plan-1' } };
  for (const fn of getEl('histTable')._listeners.get('click') || []) {
    await fn({ target: { closest: (sel) => (sel === 'button[data-act]' ? reviewBtn : null) } });
  }
  assert.equal(getEl('contextDrawer').classList.contains('hidden'), false);
  assert.match(getEl('inspectContent').innerHTML, /deadbeef/);
  assert.match(getEl('inspectContent').innerHTML, /data-plan-act="commit"/);
  assert.match(getEl('inspectContent').innerHTML, /data-plan-act="reject"/);

  // Reject from drawer with reason + CSRF header
  getEl('planRejectReason').value = '缺少变更工单';
  const rejectBtn = { dataset: { planAct: 'reject', op: 'op-plan-1' } };
  for (const fn of getEl('inspectContent')._listeners.get('click') || []) {
    await fn({ target: { closest: (sel) => (sel === '[data-plan-act]' ? rejectBtn : null) } });
  }
  await flush();
  const rejPost = posted.find((p) => p.url === '/api/operations/reject');
  assert.ok(rejPost && rejPost.body.operationId === 'op-plan-1' && rejPost.body.reason === '缺少变更工单' && rejPost.csrf === 'csrf-hitl');

  // Commit from drawer
  const commitBtn = { dataset: { planAct: 'commit', op: 'op-plan-1' } };
  for (const fn of getEl('inspectContent')._listeners.get('click') || []) {
    await fn({ target: { closest: (sel) => (sel === '[data-plan-act]' ? commitBtn : null) } });
  }
  await flush();
  const commitPost = posted.find((p) => p.url === '/api/operations/commit');
  assert.ok(commitPost && commitPost.body.operationId === 'op-plan-1' && commitPost.body.serverId === 'srv-1' && commitPost.body.database === 'app');

  // Production env disables and unchecks cfgRequireHumanCommit
  getEl('cfgRequireHumanCommit').checked = true;
  getEl('cfgEnv').value = 'production';
  await getEl('cfgEnv').change();
  assert.equal(getEl('cfgRequireHumanCommit').checked, false);
  assert.equal(getEl('cfgRequireHumanCommit').disabled, true);

  // Inline data-act="reject-op" triggers /api/operations/reject and ok:false surfaces error toast
  const toasts = [];
  getEl('toastStack').appendChild = (el) => { toasts.push(el.textContent || ''); };
  const origFetch = ctx.fetch;
  ctx.fetch = async (url, opts = {}) => {
    if (url === '/api/operations/reject') {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: false, message: '操作状态已变更' }) };
    }
    return origFetch(url, opts);
  };
  const inlineRejBtn = { dataset: { act: 'reject-op', id: 'op-plan-1' } };
  for (const fn of getEl('histTable')._listeners.get('click') || []) {
    await fn({ target: { closest: (sel) => (sel === 'button[data-act]' ? inlineRejBtn : null) } });
  }
  await flush();
  assert.ok(toasts.some((m) => m.includes('操作状态已变更')), `expected error toast, got ${JSON.stringify(toasts)}`);
});

test('report.js renders contract with strict DOM-only APIs and zero XSS sinks', () => {
  const reportCode = fs.readFileSync(new URL('./report.js', import.meta.url), 'utf8');
  assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(reportCode), false);
  assert.equal(/setAttribute\s*\(\s*['"]style['"]/.test(reportCode), false);
  assert.equal(/data:image\//.test(reportCode), false);

  const mkNode = (tag) => {
    const children = [];
    const listeners = new Map();
    return {
      tagName: tag,
      className: '',
      textContent: '',
      type: '',
      title: '',
      style: {},
      children,
      appendChild: (c) => children.push(c),
      setAttribute: () => {},
      addEventListener: (ev, fn) => {
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev).push(fn);
      },
      click: () => {
        for (const fn of listeners.get('click') || []) fn();
      },
    };
  };
  const windowObj = {};
  const ctx = {
    window: windowObj,
    document: {
      createElement: (t) => mkNode(t),
      createElementNS: (_ns, t) => mkNode(t),
    },
  };
  vm.runInNewContext(reportCode, ctx);
  assert.equal(typeof windowObj.AgentDBReport?.render, 'function');

  const container = mkNode('div');
  let downloaded = false;
  windowObj.AgentDBReport.render(container, {
    title: 'Test Report',
    timezone: 'UTC',
    redacted: true,
    redactedColumns: ['u.mobile'],
    warnings: [],
    datasets: [{ alias: 'u', columns: [{ name: 'id', displayName: 'id' }], rows: [['1']], totalRows: 1, embeddedRows: 1 }],
    links: [],
    diffMatrices: [],
    timeline: { enabled: false, events: [], unscheduledEvents: [] },
    stats: { enabled: false, dimensions: [], measures: [] },
  }, { onDownload: () => { downloaded = true; } });
  assert.ok(container.children.length > 0);
  // Find download button inside header and trigger click
  const root = container.children[0];
  const hdr = root.children[0];
  const dlBtn = hdr.children.find((c) => c.tagName === 'button');
  assert.ok(dlBtn);
  dlBtn.click();
  assert.equal(downloaded, true);
});

test('report.js timeline dot click opens row inspector and navigates to highlighted detail row', () => {
  const reportCode = fs.readFileSync(new URL('./report.js', import.meta.url), 'utf8');
  const mkNode = (tag) => {
    const children = [];
    const listeners = new Map();
    let _text = '';
    return {
      tagName: tag,
      className: '',
      get textContent() { return _text; },
      set textContent(v) {
        _text = String(v ?? '');
        if (_text === '') children.length = 0;
      },
      type: '',
      title: '',
      style: {},
      children,
      appendChild: (c) => children.push(c),
      setAttribute: () => {},
      addEventListener: (ev, fn) => {
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev).push(fn);
      },
      click: () => {
        for (const fn of listeners.get('click') || []) fn();
      },
    };
  };
  const findAll = (node, pred, acc = []) => {
    if (!node) return acc;
    if (pred(node)) acc.push(node);
    for (const c of node.children || []) findAll(c, pred, acc);
    return acc;
  };
  const collectText = (node) => {
    if (!node) return '';
    let s = node.textContent || '';
    for (const c of node.children || []) s += ' ' + collectText(c);
    return s;
  };
  const hasClass = (node, cls) => String(node.className || '').split(/\s+/).includes(cls);

  const windowObj = {};
  const ctx = {
    window: windowObj,
    document: {
      createElement: (t) => mkNode(t),
      createElementNS: (_ns, t) => mkNode(t),
    },
  };
  vm.runInNewContext(reportCode, ctx);

  const container = mkNode('div');
  windowObj.AgentDBReport.render(container, {
    title: 'Timeline Click Test',
    timezone: 'UTC',
    redacted: true,
    redactedColumns: [],
    warnings: [],
    datasets: [
      {
        alias: 'member',
        columns: [
          { name: 'id', displayName: 'id' },
          { name: 'created_at', displayName: 'created_at' },
          { name: 'status', displayName: 'status' },
        ],
        rows: [
          ['101', '2026-12-17 10:00:00', 'active'],
          ['102', '2026-12-17 10:05:00', 'pending'],
        ],
        totalRows: 2,
        embeddedRows: 2,
      },
    ],
    links: [],
    diffMatrices: [],
    timeline: {
      enabled: true,
      events: [
        { dataset: 'member', rowIndex: 1, epochMs: 1797501900000, rawTime: '2026-12-17 10:05:00', label: 'member#1', severity: 'info' },
      ],
      unscheduledEvents: [],
    },
    stats: { enabled: false, dimensions: [], measures: [] },
  });

  // 1. Clicking .rpt-tl-dot renders .rpt-inspector with dataset alias, rowIndex, columns and cell values
  const dots = findAll(container, (n) => hasClass(n, 'rpt-tl-dot'));
  assert.equal(dots.length, 1);
  dots[0].click();

  const inspectors = findAll(container, (n) => hasClass(n, 'rpt-inspector'));
  assert.equal(inspectors.length, 1);
  const inspText = collectText(inspectors[0]);
  assert.ok(inspText.includes('member #1'));
  assert.ok(inspText.includes('created_at'));
  assert.ok(inspText.includes('102'));
  assert.ok(inspText.includes('pending'));

  // 2. Clicking 关闭 removes .rpt-inspector
  const closeBtn = findAll(inspectors[0], (n) => n.tagName === 'button' && n.textContent === '关闭')[0];
  assert.ok(closeBtn);
  closeBtn.click();
  assert.equal(findAll(container, (n) => hasClass(n, 'rpt-inspector')).length, 0);

  // 3. Clicking .rpt-tl-dot again then 在明细中查看 switches to data tab and highlights target row
  const dotsAgain = findAll(container, (n) => hasClass(n, 'rpt-tl-dot'));
  assert.equal(dotsAgain.length, 1);
  dotsAgain[0].click();
  const insp2 = findAll(container, (n) => hasClass(n, 'rpt-inspector'))[0];
  assert.ok(insp2);
  const gotoBtn = findAll(insp2, (n) => n.tagName === 'button' && n.textContent === '在明细中查看')[0];
  assert.ok(gotoBtn);
  gotoBtn.click();

  const hlRows = findAll(container, (n) => hasClass(n, 'rpt-row-hl'));
  assert.equal(hlRows.length, 1);
  assert.ok(collectText(hlRows[0]).includes('102'));
  assert.ok(collectText(hlRows[0]).includes('pending'));
});

test('embed/report.html offline script passes DOM-only XSS checks and renders safely', () => {
  const html = fs.readFileSync(new URL('../../viz/embed/report.html', import.meta.url), 'utf8');
  const m = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(m, 'expected inline <script> in embed/report.html');
  const scriptCode = m[1];
  assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|foreignObject/.test(scriptCode), false);
  assert.equal(/setAttribute\s*\(\s*['"]style['"]/.test(scriptCode), false);

  const mkNode = (tag) => {
    const children = [];
    return {
      tagName: tag,
      className: '',
      textContent: '',
      style: {},
      children,
      appendChild: (c) => children.push(c),
      setAttribute: () => {},
      addEventListener: () => {},
      remove: () => {},
    };
  };
  const appEl = mkNode('div');
  const dataEl = {
    textContent: JSON.stringify({
      title: 'Offline Test',
      timezone: 'UTC',
      redacted: true,
      redactedColumns: [],
      warnings: [],
      datasets: [{ alias: 'd0', columns: [{ name: 'v', displayName: 'v' }], rows: [['=cmd|calc']], totalRows: 1, embeddedRows: 1 }],
      links: [],
      diffMatrices: [],
      timeline: { enabled: false, events: [], unscheduledEvents: [] },
      stats: { enabled: false, dimensions: [], measures: [] },
    }),
  };
  const ctx = {
    document: {
      body: mkNode('body'),
      getElementById: (id) => (id === 'report-data' ? dataEl : appEl),
      createElement: (t) => mkNode(t),
      createElementNS: (_ns, t) => mkNode(t),
    },
    Blob: class {},
    URL: { createObjectURL: () => 'blob:1', revokeObjectURL: () => {} },
    setTimeout,
  };
  vm.runInNewContext(scriptCode, ctx);
  assert.ok(appEl.children.length > 0);
});

test('app.js btnHistReport renders report and onDownload sends X-UI-CSRF from state.csrf', async () => {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const posted = [];
  const fetchMock = async (url, opts = {}) => {
    if (url === '/api/auth/exchange') {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: true, csrfToken: 'csrf-rpt-99', port: 8080, idleTimeoutSec: 1800 }) };
    }
    if (url === '/api/reports/render') {
      posted.push({ url, csrf: opts.headers?.['X-UI-CSRF'], body: JSON.parse(opts.body || '{}') });
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: true, report: { title: 'R', datasets: [] } }) };
    }
    if (url === '/api/reports/download') {
      posted.push({ url, csrf: opts.headers?.['X-UI-CSRF'], body: JSON.parse(opts.body || '{}') });
      return { ok: true, status: 200, blob: async () => ({}) };
    }
    if (url === '/api/relations') {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: true, names: ['order_pay'] }) };
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: true, items: [], servers: [], interfaces: [], stats: { total: 0, succeeded: 0, failed: 0, unknown: 0, withPages: 0 }, doctor: { auditChain: { valid: true } } }) };
  };
  let capturedDownload = null;
  const ctx = {
    console,
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    URLSearchParams,
    encodeURIComponent,
    confirm: () => true,
    URL: { createObjectURL: () => 'blob:1', revokeObjectURL: () => {} },
    location: { hash: '#ticket=' + 'c'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: {
      documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
      body: makeElement('body'),
      getElementById: getEl,
      querySelector: () => makeElement('qs'),
      querySelectorAll: (sel) => (sel.includes('.chk-hist-row') ? [{ checked: true, dataset: { opId: 'op-r-1' } }] : []),
      createElement: () => makeElement('dyn'),
      addEventListener: () => {},
      removeEventListener: () => {},
    },
    window: {
      addEventListener: () => {},
      innerWidth: 1200,
      AgentDBReport: {
        render: (_c, _r, o) => { capturedDownload = o.onDownload; },
      },
    },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: fetchMock,
  };
  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  // Select saved relation, select op-r-1 via chkHistAll, and click btnHistReport
  assert.ok(getEl('histRelSelect').children.some((o) => o.value === 'order_pay'), 'expected histRelSelect populated with order_pay');
  getEl('histRelSelect').value = 'order_pay';
  getEl('chkHistAll').checked = true;
  await getEl('chkHistAll').change({ target: { checked: true } });
  await getEl('btnHistReport').click();
  await flush();
  assert.ok(capturedDownload, 'expected AgentDBReport.render to receive onDownload');
  await capturedDownload();
  const renderCall = posted.find((p) => p.url === '/api/reports/render');
  assert.ok(renderCall && renderCall.body.relationName === 'order_pay', `expected relationName=order_pay in render, got ${JSON.stringify(renderCall)}`);
  const dlCall = posted.find((p) => p.url === '/api/reports/download');
  assert.ok(dlCall && dlCall.csrf === 'csrf-rpt-99' && dlCall.body.relationName === 'order_pay', `expected X-UI-CSRF=csrf-rpt-99 and relationName=order_pay, got ${JSON.stringify(dlCall)}`);
});

test('index.html histStateFilter and app.js render Chinese state labels while preserving enum values', async () => {
  const html = fs.readFileSync(new URL('./index.html', import.meta.url), 'utf8');
  const selMatch = html.match(/<select id="histStateFilter"[^>]*>([\s\S]*?)<\/select>/);
  assert.ok(selMatch, 'histStateFilter must exist in index.html');
  const expectedOptions = [
    ['', '全部状态'],
    ['PLANNED', '待签批'],
    ['QUERY_SUCCEEDED', '查询成功'],
    ['QUERY_PARTIAL', '部分返回'],
    ['OUTCOME_UNKNOWN', '结果未知'],
    ['IN_FLIGHT', '执行中'],
    ['BLOCKED', '已拦截'],
    ['QUERY_FAILED', '查询失败'],
    ['QUERY_CANCELLED', '已取消'],
    ['COMMITTED', '已提交'],
    ['DDL_APPLIED', 'DDL 已生效'],
    ['ROLLED_BACK', '已回滚'],
  ];
  const optMatches = [...selMatch[1].matchAll(/<option value="([^"]*)">([^<]*)<\/option>/g)].map((m) => [m[1], m[2]]);
  assert.deepEqual(optMatches, expectedOptions);

  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const histTbody = makeElement('histTbody');
  const auditTbody = makeElement('auditTbody');
  getEl('histTable').querySelector = () => histTbody;
  getEl('auditTable').querySelector = () => auditTbody;
  const histTab = makeElement('tabHistory');
  histTab.dataset = { view: 'history' };
  const auditTab = makeElement('tabAudit');
  auditTab.dataset = { view: 'audit' };

  const fetchMock = async (url) => {
    if (url === '/api/auth/exchange') return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: true, csrfToken: 'csrf-lbl' }) };
    if (url.startsWith('/api/servers')) {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: true, servers: [{ id: 'srv-1', alias: '主库', host: '127.0.0.1', port: 3306, env: 'dev' }] }) };
    }
    if (url.startsWith('/api/history?limit=1&state=OUTCOME_UNKNOWN')) {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: true, items: [{ operationId: 'op-unk', serverId: 'srv-1', database: 'app', state: 'OUTCOME_UNKNOWN' }], stats: { total: 3, succeeded: 1, failed: 0, unknown: 1, planned: 1, withPages: 0 } }) };
    }
    if (url.startsWith('/api/history?')) {
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        json: async () => ({
          ok: true,
          items: [
            { operationId: 'op-1', serverId: 'srv-1', database: 'app', action: 'query', state: 'QUERY_SUCCEEDED', rowCount: 2, startedAt: '2026-12-17T10:00:00Z' },
            { operationId: 'op-2', serverId: 'srv-1', database: 'app', action: 'exec', state: 'CUSTOM_RAW_STATE', rowCount: 0, startedAt: '2026-12-17T10:01:00Z' },
            { operationId: 'op-proto', serverId: 'srv-1', database: 'app', action: 'exec', state: 'toString', rowCount: 0, startedAt: '2026-12-17T10:01:30Z' },
            { operationId: 'op-plan-1', serverId: 'srv-1', database: 'app', action: 'exec', state: 'PLANNED', sqlText: 'UPDATE t SET a=1', rowCount: 1, startedAt: '2026-12-17T10:02:00Z' },
          ],
          total: 3,
          stats: { total: 3, succeeded: 1, failed: 0, unknown: 1, planned: 1, withPages: 0 },
        }),
      };
    }
    if (url.startsWith('/api/audit')) {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: true, entries: [{ seq: 1, observedAt: '2026-12-17T10:00:00Z', action: 'exec', state: 'ROLLED_BACK', operationId: 'op-rb', entryMac: 'aaaa', prevMac: '0000' }], verify: { valid: true } }) };
    }
    if (url === '/api/query') {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: true, receipt: { state: 'QUERY_SUCCEEDED', operationId: 'op-q1', data: { columns: ['id'], rows: [[1]] }, verification: { page: 0, pageCount: 1 }, durationMs: 5 } }) };
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ ok: true, items: [], interfaces: [], doctor: { auditChain: { valid: true } } }) };
  };

  const ctx = {
    console,
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    URLSearchParams,
    encodeURIComponent,
    confirm: () => true,
    location: { hash: '#ticket=' + 'd'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: {
      documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
      body: makeElement('body'),
      getElementById: getEl,
      querySelector: () => makeElement('qs'),
      querySelectorAll: (sel) => (sel.includes('.tab') ? [histTab, auditTab] : []),
      createElement: () => makeElement('dyn'),
      addEventListener: () => {},
      removeEventListener: () => {},
    },
    window: { addEventListener: () => {}, innerWidth: 1200 },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: fetchMock,
  };

  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  // Unknown banner uses Chinese label
  assert.match(getEl('unknownBannerText').textContent, /结果未知/);
  assert.doesNotMatch(getEl('unknownBannerText').textContent, /OUTCOME_UNKNOWN/);

  // Query result strip uses Chinese label and keeps enum in title
  getEl('sqlSrvSelect').value = 'srv-1';
  getEl('sqlDbSelect').value = 'app';
  getEl('sqlInput').value = 'SELECT 1';
  await getEl('btnRunQuery').click();
  await flush();
  assert.equal(getEl('stripLexer').textContent, '查询成功');
  assert.equal(getEl('stripLexer').title, 'QUERY_SUCCEEDED');

  // History table renders Chinese label + title for known state and raw fallback for unknown state
  await histTab.click();
  await flush();
  assert.match(histTbody.innerHTML, /title="QUERY_SUCCEEDED">查询成功<\/strong>/);
  assert.match(histTbody.innerHTML, /title="CUSTOM_RAW_STATE">CUSTOM_RAW_STATE<\/strong>/);
  assert.match(histTbody.innerHTML, /title="toString">toString<\/strong>/);

  // Operation detail drawer renders Chinese label + title
  getEl('btnBannerInspect').dataset.opId = 'op-plan-1';
  await getEl('btnBannerInspect').click();
  await flush();
  assert.match(getEl('inspectContent').innerHTML, /title="PLANNED">待签批<\/span>/);
  assert.match(getEl('inspectContent').innerHTML, /title="PLANNED"><strong>待签批<\/strong>/);

  // Audit table renders Chinese label + title
  await auditTab.click();
  await flush();
  assert.match(auditTbody.innerHTML, /title="ROLLED_BACK">已回滚<\/td>/);
});

test('app.js btnAnalyzeSql posts /api/analyze, renders diagnostic panel, and copies summary for AI', async () => {
  const elements = new Map();
  const makeTracked = (id) => {
    const classes = new Set(id === 'contextDrawer' || id === 'unknownBanner' ? ['hidden'] : []);
    const listeners = new Map();
    const el = {
      id, value: '', textContent: '', innerHTML: '', disabled: false, dataset: {}, title: '',
      classList: {
        add: (...c) => c.forEach((x) => classes.add(x)),
        remove: (...c) => c.forEach((x) => classes.delete(x)),
        toggle: (c, force) => (force === undefined ? (classes.has(c) ? (classes.delete(c), false) : (classes.add(c), true)) : (force ? classes.add(c) : classes.delete(c), force)),
        contains: (c) => classes.has(c),
      },
      addEventListener: (ev, fn) => { if (!listeners.has(ev)) listeners.set(ev, []); listeners.get(ev).push(fn); },
      appendChild: () => {}, remove: () => {}, setAttribute: () => {}, focus: () => {}, select: () => {},
      querySelector: () => makeTracked(id + '_q'),
      querySelectorAll: () => [],
      click: async () => { for (const fn of listeners.get('click') || []) await fn({ target: el, preventDefault: () => {} }); },
    };
    return el;
  };
  const getEl = (id) => { if (!elements.has(id)) elements.set(id, makeTracked(id)); return elements.get(id); };
  getEl('sqlTargetScale').value = 'production';
  const posted = [];
  let copiedText = '';
  const copyBtn = makeTracked('btnCopyAnalyzeSummary');
  const origGetEl = getEl;
  const ctx = {
    console, setTimeout, clearTimeout, setInterval: () => 0, URLSearchParams, encodeURIComponent,
    confirm: () => true,
    location: { hash: '#ticket=' + 'a'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: {
      documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
      body: makeTracked('body'),
      getElementById: (id) => (id === 'btnCopyAnalyzeSummary' ? copyBtn : origGetEl(id)),
      querySelector: () => makeTracked('qs'),
      querySelectorAll: () => [],
      createElement: () => makeTracked('dyn'),
      addEventListener: () => {},
    },
    window: { addEventListener: () => {}, innerWidth: 1200 },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async (t) => { copiedText = t; } } },
    fetch: async (url, opts = {}) => {
      let body = { ok: true };
      if (opts.method === 'POST') posted.push({ url, body: JSON.parse(opts.body || '{}'), csrf: opts.headers && opts.headers['X-UI-CSRF'] });
      if (url === '/api/auth/exchange') body = { ok: true, csrfToken: 'csrf-an', port: 8080, idleTimeoutSec: 1800 };
      else if (url.startsWith('/api/interfaces')) body = { ok: true, interfaces: [] };
      else if (url.startsWith('/api/servers')) body = { ok: true, servers: [{ id: 'srv-1', alias: 'dev', env: 'development', catalogDBs: ['app'] }] };
      else if (url.startsWith('/api/doctor')) body = { ok: true, doctor: { sqliteBytes: 1024, auditChain: { valid: true, chainLength: 0, headSeq: 0 } } };
      else if (url.startsWith('/api/history')) body = { ok: true, items: [], total: 0, stats: {} };
      else if (url === '/api/analyze') {
        body = {
          ok: true,
          report: {
            mode: 'online', confidence: 'verified', riskLevel: 'high',
            performanceRisk: 'high', complianceRisk: 'medium', correctnessRisk: 'none',
            exceedsQueryBudget: false,
            staticFindings: [{ ruleId: 'NO_SELECT_STAR', category: 'compliance', severity: 'medium', message: 'no star', evidence: 'SELECT *', suggestion: 'list cols' }],
            explain: { supported: true, estimatedScanRows: 120, rows: [{ id: 1, selectType: 'SIMPLE', table: 'orders', type: 'ALL', possibleKeys: null, key: null, rows: 120, filtered: 100, extra: 'Using where' }] },
            tables: [{ database: 'app', table: 'orders', tableType: 'BASE TABLE', estimatedRows: 120, dataBytes: 16384, indexBytes: 0, indexes: [{ name: 'PRIMARY' }] }],
            calibrations: [{ type: 'small_table_cost_model_hint', message: 'prod hint' }],
            limitations: [],
          },
        };
      }
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => body };
    },
  };

  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  getEl('sqlSrvSelect').value = 'srv-1';
  getEl('sqlDbSelect').value = 'app';
  getEl('sqlInput').value = 'SELECT * FROM orders';
  await getEl('btnAnalyzeSql').click();
  await flush();

  const anPost = posted.find((p) => p.url === '/api/analyze');
  assert.ok(anPost, 'expected POST /api/analyze');
  assert.equal(anPost.csrf, 'csrf-an');
  assert.equal(anPost.body.targetScale, 'production');
  assert.equal(getEl('analyzeRiskBadge').textContent, 'HIGH');
  assert.match(getEl('sqlAnalyzeView').innerHTML, /NO_SELECT_STAR/);
  assert.match(getEl('sqlAnalyzeView').innerHTML, /btnCopyAnalyzeSummary/);

  await copyBtn.click();
  await flush();
  assert.match(copiedText, /SQL 诊断摘要/);
  assert.match(copiedText, /NO_SELECT_STAR/);
});

test('app.js remediation: cmd palette ArrowDown/Enter, history Enter/reset, pinNic guard, btnSqlReport, and shutdown lock', async () => {
  const elements = new Map();
  const cmdInputListeners = new Map();
  const histFilterListeners = new Map();
  const histStateListeners = new Map();
  const makeTrackedEl = (id, map) => {
    const el = makeElement(id);
    const origAdd = el.addEventListener;
    el.addEventListener = (ev, fn) => {
      if (map) {
        if (!map.has(ev)) map.set(ev, []);
        map.get(ev).push(fn);
      }
      origAdd(ev, fn);
    };
    return el;
  };
  const getEl = (id) => {
    if (!elements.has(id)) {
      if (id === 'cmdSearchInput') elements.set(id, makeTrackedEl(id, cmdInputListeners));
      else if (id === 'histQueryFilter') elements.set(id, makeTrackedEl(id, histFilterListeners));
      else if (id === 'histStateFilter') elements.set(id, makeTrackedEl(id, histStateListeners));
      else elements.set(id, makeElement(id));
    }
    return elements.get(id);
  };
  const toasts = [];
  const toastStack = getEl('toastStack');
  toastStack.appendChild = (node) => { toasts.push(node.textContent); return node; };

  const calls = [];
  let reportCalled = false;
  let pinCalled = false;
  const ctx = {
    console,
    setTimeout,
    clearTimeout,
    setInterval: () => 99,
    clearInterval: () => {},
    URLSearchParams,
    encodeURIComponent,
    confirm: () => true,
    location: { hash: '#ticket=' + 'b'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: {
      documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
      body: makeElement('body'),
      getElementById: getEl,
      querySelector: () => makeElement('qs'),
      querySelectorAll: () => [],
      createElement: () => makeElement('dyn'),
      addEventListener: () => {},
      removeEventListener: () => {},
    },
    window: { addEventListener: () => {}, innerWidth: 1200 },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: async (url) => {
      calls.push(url);
      let body = { ok: true };
      if (url === '/api/auth/exchange') body = { ok: true, csrfToken: 'csrf-rem', port: 8080, idleTimeoutSec: 1800 };
      else if (url.startsWith('/api/interfaces')) body = { ok: true, interfaces: [{ id: 'nic1', name: 'eth0', up: true, loopback: false, ipv4: ['10.0.0.2'] }] };
      else if (url.startsWith('/api/servers/pin-egress')) { pinCalled = true; body = { ok: true }; }
      else if (url.startsWith('/api/servers')) body = { ok: true, servers: [{ id: 'srv-1', alias: 'dev', env: 'development', host: '127.0.0.1', port: 3306, catalogDatabases: ['app'] }] };
      else if (url.startsWith('/api/doctor')) body = { ok: true, doctor: { sqliteBytes: 1024, auditChain: { valid: true, chainLength: 1, headSeq: 1 } } };
      else if (url === '/api/query') body = { ok: true, receipt: { operationId: 'op-sql-rep', state: 'QUERY_SUCCEEDED', data: { columns: ['id'], rows: [[1]] }, verification: { page: 0, pageCount: 1 } } };
      else if (url === '/api/reports/render') { reportCalled = true; body = { ok: true, report: { tables: [], relations: [] } }; }
      else if (url.startsWith('/api/history')) body = { ok: true, items: [], total: 0, stats: { total: 0, succeeded: 0, failed: 0, unknown: 0, planned: 0, withPages: 0 } };
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => body };
    },
  };

  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  // 1. pinNic empty guard blocks invalid POST
  getEl('pinNic').value = '';
  await getEl('btnPinApply').click();
  await flush();
  assert.equal(pinCalled, false, 'empty pinNic must not call /api/servers/pin-egress');
  assert.ok(toasts.some((m) => m.includes('请先选择要绑定的本机网卡')));

  // 2. Command palette ArrowDown + Enter switches to 'servers' (2nd item)
  await getEl('btnCmdPalette').click();
  for (const fn of cmdInputListeners.get('keydown') || []) {
    await fn({ key: 'ArrowDown', preventDefault: () => {} });
    await fn({ key: 'Enter', preventDefault: () => {} });
  }
  await flush();
  assert.equal(getEl('topbarViewTitle').textContent, '实例与网卡');

  // 3. History Enter & Reset
  getEl('histQueryFilter').value = 'orders';
  getEl('histStateFilter').value = 'PLANNED';
  for (const fn of histFilterListeners.get('keydown') || []) {
    await fn({ key: 'Enter', preventDefault: () => {} });
  }
  await flush();
  assert.ok(calls.some((u) => u.includes('query=orders') && u.includes('state=PLANNED')));
  await getEl('btnHistReset').click();
  await flush();
  assert.equal(getEl('histQueryFilter').value, '');
  assert.equal(getEl('histStateFilter').value, '');

  // 4. btnSqlReport shown on query success & calls /api/reports/render
  getEl('sqlSrvSelect').value = 'srv-1';
  getEl('sqlDbSelect').value = 'app';
  getEl('sqlInput').value = 'SELECT 1';
  await getEl('btnRunQuery').click();
  await flush();
  assert.equal(getEl('btnSqlReport').classList.contains('hidden'), false);
  await getEl('btnSqlReport').click();
  await flush();
  assert.equal(reportCalled, true);

  // 5. Shutdown shows overlay & updates status
  await getEl('btnShutdown').click();
  await flush();
  assert.equal(getEl('shutdownOverlay').classList.contains('hidden'), false);
  assert.equal(getEl('statusBadge').textContent, '● 已安全关闭');
});

test('app.js uiConfirm modal resolves true/false and openCellJson back button restores history preview', async () => {
  const elements = new Map();
  const inspectListeners = new Map();
  const histListeners = new Map();
  const docListeners = new Map();
  const inspectEl = makeElement('inspectContent');
  const origInspectAdd = inspectEl.addEventListener;
  inspectEl.addEventListener = (ev, fn) => {
    if (!inspectListeners.has(ev)) inspectListeners.set(ev, []);
    inspectListeners.get(ev).push(fn);
    origInspectAdd(ev, fn);
  };
  inspectEl.lastElementChild = makeElement('inspect_last');
  const histEl = makeElement('histTable');
  const origHistAdd = histEl.addEventListener;
  histEl.addEventListener = (ev, fn) => {
    if (!histListeners.has(ev)) histListeners.set(ev, []);
    histListeners.get(ev).push(fn);
    origHistAdd(ev, fn);
  };
  const getEl = (id) => {
    if (id === 'inspectContent') return inspectEl;
    if (id === 'histTable') return histEl;
    if (!elements.has(id)) {
      const el = makeElement(id);
      if (id === 'modalConfirm') el.dataset = { confirmModal: '1' };
      elements.set(id, el);
    }
    return elements.get(id);
  };

  let shutdownCalls = 0;
  let pageCalls = 0;
  const docObj = {
    documentElement: { getAttribute: () => 'dark', setAttribute: () => {} },
    activeElement: null,
    body: makeElement('body'),
    getElementById: getEl,
    querySelector: () => makeElement('qs'),
    querySelectorAll: () => [],
    createElement: () => makeElement('dyn'),
    addEventListener: (ev, fn) => {
      if (!docListeners.has(ev)) docListeners.set(ev, []);
      docListeners.get(ev).push(fn);
    },
    removeEventListener: (ev, fn) => {
      if (!docListeners.has(ev)) return;
      docListeners.set(ev, docListeners.get(ev).filter((f) => f !== fn));
    },
  };
  const ctx = {
    console,
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    URLSearchParams,
    encodeURIComponent,
    confirm: () => { throw new Error('native confirm should not be called when modalConfirm exists'); },
    location: { hash: '#ticket=' + 'c'.repeat(64), port: '8080', origin: 'http://127.0.0.1:8080' },
    history: { replaceState: () => {} },
    document: docObj,
    window: { addEventListener: () => {}, innerWidth: 1200 },
    localStorage: { getItem: () => 'dark', setItem: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: async (url) => {
      let body = { ok: true };
      if (url === '/api/auth/exchange') body = { ok: true, csrfToken: 'csrf-cf', port: 8080, idleTimeoutSec: 1800 };
      else if (url.startsWith('/api/interfaces')) body = { ok: true, interfaces: [] };
      else if (url.startsWith('/api/servers')) body = { ok: true, servers: [] };
      else if (url.startsWith('/api/doctor')) body = { ok: true, doctor: { sqliteBytes: 1024, auditChain: { valid: true, chainLength: 0, headSeq: 0 } } };
      else if (url === '/api/shutdown') { shutdownCalls += 1; body = { ok: true }; }
      else if (url.startsWith('/api/operations/page')) {
        pageCalls += 1;
        body = { ok: true, receipt: { operationId: 'op-p1', state: 'QUERY_SUCCEEDED', data: { columns: ['meta'], rows: [['{"a":1}']] }, verification: { page: 0, pageCount: 1 } } };
      } else if (url.startsWith('/api/history')) {
        body = { ok: true, items: [{ operationId: 'op-p1', serverId: 'srv-1', database: 'app', action: 'query', state: 'QUERY_SUCCEEDED', rowCount: 1 }], total: 1, stats: { total: 1, succeeded: 1, failed: 0, unknown: 0, planned: 0, withPages: 1 } };
      }
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => body };
    },
  };

  const code = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  vm.runInNewContext(code, ctx);
  await flush();

  // 1. uiConfirm cancel via btnConfirmCancel
  getEl('shutdownOverlay').classList.add('hidden');
  getEl('modalConfirm').classList.add('hidden');
  const cancelP = getEl('btnShutdown').click();
  await flush();
  assert.equal(getEl('modalConfirm').classList.contains('hidden'), false);
  await getEl('btnConfirmCancel').click();
  await cancelP;
  assert.equal(shutdownCalls, 0);

  // 2. uiConfirm Enter while focus is on btnConfirmCancel must cancel (COR-1)
  const enterCancelP = getEl('btnShutdown').click();
  await flush();
  docObj.activeElement = getEl('btnConfirmCancel');
  for (const fn of [...(docListeners.get('keydown') || [])]) {
    await fn({ key: 'Enter', target: getEl('btnConfirmCancel'), preventDefault: () => {}, stopPropagation: () => {} });
  }
  await enterCancelP;
  assert.equal(shutdownCalls, 0, 'Enter on Cancel button must not confirm');

  // 3. openCellJson back button restores history preview
  await getEl('btnHistRefresh').click();
  await flush();
  const previewBtn = { dataset: { act: 'preview-op', id: 'op-p1' } };
  for (const fn of histListeners.get('click') || []) {
    await fn({ target: { closest: (sel) => (sel === 'button[data-act]' ? previewBtn : null) } });
  }
  await flush();
  assert.equal(pageCalls, 1);
  assert.equal(getEl('inspectTitle').textContent, '结果预览 · op-p1');

  const cellBtn = { dataset: { cellJson: '{"a":1}' } };
  for (const fn of inspectListeners.get('click') || []) {
    await fn({ target: { closest: (sel) => (sel === '[data-cell-json]' ? cellBtn : null) } });
  }
  assert.equal(getEl('inspectTitle').textContent, '单元格 JSON 详情');
  assert.match(inspectEl.innerHTML, /data-back-preview="1"/);

  const backBtn = { dataset: { backPreview: '1' } };
  for (const fn of inspectListeners.get('click') || []) {
    await fn({ target: { closest: (sel) => (sel === '[data-back-preview]' ? backBtn : null) } });
  }
  await flush();
  assert.equal(pageCalls, 2);
  assert.equal(getEl('inspectTitle').textContent, '结果预览 · op-p1');

  // 4. uiConfirm ok via btnConfirmOk resolves true and triggers /api/shutdown
  docObj.activeElement = getEl('btnConfirmOk');
  const okP = getEl('btnShutdown').click();
  await flush();
  await getEl('btnConfirmOk').click();
  await okP;
  assert.equal(shutdownCalls, 1);
  assert.equal(getEl('shutdownOverlay').classList.contains('hidden'), false);
});
