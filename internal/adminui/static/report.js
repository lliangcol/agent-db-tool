(function () {
  'use strict';

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        node.setAttribute(k, String(v));
      }
    }
    return node;
  }

  function render(container, contract, opts) {
    if (!container || !contract) return;
    container.textContent = '';

    const root = el('div', 'rpt-root');
    const hdr = el('div', 'rpt-hdr');
    const titleWrap = el('div');
    titleWrap.appendChild(el('div', 'rpt-title', contract.title || '可视化报告'));
    if (contract.summaryNote) {
      titleWrap.appendChild(el('div', 'small muted', contract.summaryNote));
    }
    const meta = el('div', 'rpt-meta');
    meta.appendChild(el('span', 'chip chip-dim', '时区: ' + (contract.timezone || 'UTC')));
    meta.appendChild(el('span', contract.redacted ? 'chip chip-dev' : 'chip chip-warn', contract.redacted ? '已脱敏 (' + (contract.redactedColumns || []).length + ')' : '未脱敏'));
    if (contract.truncated) {
      meta.appendChild(el('span', 'chip chip-warn', '已截断'));
    }
    titleWrap.appendChild(meta);
    hdr.appendChild(titleWrap);

    if (opts && typeof opts.onDownload === 'function') {
      const dlBtn = el('button', 'btn-xs btn-pri', '下载离线 HTML');
      dlBtn.type = 'button';
      dlBtn.addEventListener('click', () => opts.onDownload());
      hdr.appendChild(dlBtn);
    }
    root.appendChild(hdr);

    if (Array.isArray(contract.warnings) && contract.warnings.length > 0) {
      const wb = el('div', 'rpt-warn');
      contract.warnings.forEach((w) => wb.appendChild(el('div', '', '⚠ ' + w)));
      root.appendChild(wb);
    }

    const tabs = [{ id: 'data', label: '明细 (' + (contract.datasets || []).length + ')' }];
    if (Array.isArray(contract.links) && contract.links.length > 0) tabs.unshift({ id: 'graph', label: '关联 (' + contract.links.length + ')' });
    if (contract.timeline && contract.timeline.enabled) tabs.unshift({ id: 'timeline', label: '时序' });
    if (Array.isArray(contract.diffMatrices) && contract.diffMatrices.length > 0) tabs.push({ id: 'diff', label: '核对 (' + contract.diffMatrices.length + ')' });
    if (contract.stats && contract.stats.enabled) tabs.push({ id: 'stats', label: '统计' });

    const state = { tab: tabs[0].id, filterDs: '', filterCol: '', filterVal: '', selectedEvent: null, highlightDs: '', highlightRow: -1 };
    const tabBar = el('div', 'rpt-tabs');
    const body = el('div');

    function drawTabs() {
      tabBar.textContent = '';
      tabs.forEach((t) => {
        const b = el('button', 'rpt-tab' + (state.tab === t.id ? ' active' : ''), t.label);
        b.type = 'button';
        b.addEventListener('click', () => {
          state.tab = t.id;
          drawTabs();
          drawBody();
        });
        tabBar.appendChild(b);
      });
    }

    function drawTimeline() {
      const card = el('div', 'rpt-card');
      const evs = (contract.timeline && contract.timeline.events) || [];
      if (evs.length > 0) {
        let minT = evs[0].epochMs;
        let maxT = evs[0].epochMs;
        evs.forEach((e) => {
          if (e.epochMs < minT) minT = e.epochMs;
          if (e.epochMs > maxT) maxT = e.epochMs;
        });
        const span = maxT > minT ? maxT - minT : 0;
        const byDs = new Map();
        evs.forEach((e) => {
          if (!byDs.has(e.dataset)) byDs.set(e.dataset, []);
          byDs.get(e.dataset).push(e);
        });
        byDs.forEach((list, dsAlias) => {
          const row = el('div', 'rpt-tl-row');
          row.appendChild(el('div', 'rpt-tl-ds mono', dsAlias));
          const track = el('div', 'rpt-tl-track');
          list.forEach((ev, idx) => {
            const pct = span > 0 ? ((ev.epochMs - minT) / span) * 90 + 3 : ((idx + 1) / (list.length + 1)) * 88 + 4;
            const isSel = state.selectedEvent &&
              state.selectedEvent.dataset === ev.dataset &&
              state.selectedEvent.rowIndex === ev.rowIndex &&
              state.selectedEvent.rawTime === ev.rawTime;
            const dot = el('div', 'rpt-tl-dot' + (ev.severity === 'error' ? ' err' : (ev.severity === 'warn' ? ' warn' : '')) + (isSel ? ' selected' : ''));
            dot.style.left = pct.toFixed(2) + '%';
            dot.title = ev.label + ' @ ' + ev.rawTime;
            dot.addEventListener('click', () => {
              state.selectedEvent = ev;
              drawBody();
            });
            track.appendChild(dot);
          });
          row.appendChild(track);
          card.appendChild(row);
        });
      }
      const unsched = (contract.timeline && contract.timeline.unscheduledEvents) || [];
      if (unsched.length > 0) {
        card.appendChild(el('div', 'small muted', '未发生/异常时间: ' + unsched.length + ' 条'));
      }
      body.appendChild(card);

      if (state.selectedEvent) {
        const sel = state.selectedEvent;
        const insp = el('div', 'rpt-card rpt-inspector');
        const inspHdr = el('div', 'rpt-insp-hdr');
        const titleInfo = el('div');
        titleInfo.appendChild(el('strong', '', sel.dataset + ' #' + sel.rowIndex));
        titleInfo.appendChild(el('span', 'small muted', ' · ' + (sel.rawTime || '')));
        inspHdr.appendChild(titleInfo);

        const actions = el('div', 'rpt-insp-actions');
        const gotoBtn = el('button', 'btn-xs', '在明细中查看');
        gotoBtn.type = 'button';
        gotoBtn.addEventListener('click', () => {
          state.highlightDs = sel.dataset;
          state.highlightRow = sel.rowIndex;
          state.filterDs = '';
          state.filterCol = '';
          state.filterVal = '';
          state.tab = 'data';
          drawTabs();
          drawBody();
        });
        actions.appendChild(gotoBtn);

        const closeBtn = el('button', 'btn-xs', '关闭');
        closeBtn.type = 'button';
        closeBtn.addEventListener('click', () => {
          state.selectedEvent = null;
          drawBody();
        });
        actions.appendChild(closeBtn);

        inspHdr.appendChild(actions);
        insp.appendChild(inspHdr);

        const ds = (contract.datasets || []).find((d) => d.alias === sel.dataset);
        if (ds && Array.isArray(ds.rows) && ds.rows[sel.rowIndex]) {
          const row = ds.rows[sel.rowIndex];
          const wrap = el('div', 'rpt-tbl-wrap');
          const tbl = el('table', 'data-table');
          const thead = el('thead');
          const htr = el('tr');
          htr.appendChild(el('th', '', '字段'));
          htr.appendChild(el('th', '', '值'));
          thead.appendChild(htr);
          tbl.appendChild(thead);
          const tbody = el('tbody');
          (ds.columns || []).forEach((c, i) => {
            const tr = el('tr');
            tr.appendChild(el('td', 'mono', c.displayName || c.name));
            const v = row[i];
            tr.appendChild(el('td', 'mono', v === null || v === undefined ? 'NULL' : String(v)));
            tbody.appendChild(tr);
          });
          tbl.appendChild(tbody);
          wrap.appendChild(tbl);
          insp.appendChild(wrap);
        } else {
          insp.appendChild(el('div', 'small muted', '未找到对应明细行（可能已被截断）'));
        }
        body.appendChild(insp);
      }
    }

    function drawGraph() {
      const card = el('div', 'rpt-card');
      const dsList = contract.datasets || [];
      const h = Math.max(110, dsList.length * 64);
      const svg = svgEl('svg', { viewBox: '0 0 600 ' + h, width: '100%', height: String(h) });
      const pos = new Map();
      dsList.forEach((d, i) => {
        const x = 16 + (i % 2) * 290;
        const y = 12 + Math.floor(i / 2) * 68;
        pos.set(d.alias, { x, y });
      });
      (contract.links || []).forEach((l) => {
        const p1 = pos.get(l.from);
        const p2 = pos.get(l.to);
        if (!p1 || !p2) return;
        let x1 = p1.x + 110;
        let x2 = p2.x + 110;
        if (p1.x < p2.x) {
          x1 = p1.x + 220;
          x2 = p2.x;
        } else if (p1.x > p2.x) {
          x1 = p1.x;
          x2 = p2.x + 220;
        }
        svg.appendChild(svgEl('line', {
          x1,
          y1: p1.y + 24,
          x2,
          y2: p2.y + 24,
          stroke: l.missingParentKeysCount > 0 ? '#f85149' : '#3fb950',
          'stroke-width': 2,
        }));
      });
      dsList.forEach((d) => {
        const p = pos.get(d.alias);
        const rect = svgEl('rect', { x: p.x, y: p.y, width: 220, height: 48, rx: 6, fill: '#21262d', stroke: '#58a6ff' });
        const txt = svgEl('text', { x: p.x + 10, y: p.y + 29, fill: '#e6edf3', 'font-size': 12 });
        txt.textContent = d.alias + ' (' + d.embeddedRows + '/' + d.totalRows + ')';
        svg.appendChild(rect);
        svg.appendChild(txt);
      });
      card.appendChild(svg);
      (contract.links || []).forEach((l) => {
        card.appendChild(el('div', 'mono small', l.from + ' -> ' + l.to + ' [' + l.completeness + ', matched=' + l.matchedParentKeys + ', missing=' + l.missingParentKeysCount + ']'));
      });
      body.appendChild(card);
    }

    function drawDiff() {
      (contract.diffMatrices || []).forEach((dm) => {
        const card = el('div', 'rpt-card');
        card.appendChild(el('strong', '', dm.from + ' -> ' + dm.to + ' (' + dm.completeness + ', 缺失 ' + dm.missingCount + ')'));
        if (Array.isArray(dm.missingKeys) && dm.missingKeys.length > 0) {
          card.appendChild(el('div', 'mono small', dm.missingKeys.slice(0, 20).join(', ')));
        }
        body.appendChild(card);
      });
    }

    function drawStats() {
      const card = el('div', 'rpt-card');
      ((contract.stats && contract.stats.dimensions) || []).forEach((dim) => {
        card.appendChild(el('strong', '', dim.dataset + '.' + dim.col));
        const maxC = Math.max(1, ...dim.buckets.map((b) => b.count));
        dim.buckets.forEach((b) => {
          const row = el('div', 'rpt-bar-row');
          row.appendChild(el('div', 'rpt-bar-lbl', b.label));
          const track = el('div', 'rpt-bar-track');
          const fill = el('div', 'rpt-bar-fill');
          fill.style.width = ((b.count / maxC) * 100).toFixed(1) + '%';
          track.appendChild(fill);
          row.appendChild(track);
          row.appendChild(el('div', 'mono small', String(b.count)));
          row.addEventListener('click', () => {
            state.filterDs = dim.dataset;
            state.filterCol = dim.col;
            state.filterVal = b.key;
            state.tab = 'data';
            drawTabs();
            drawBody();
          });
          card.appendChild(row);
        });
      });
      body.appendChild(card);
    }

    function drawData() {
      if (state.filterDs) {
        const bar = el('div', 'row-gap');
        bar.appendChild(el('span', 'chip chip-dim', '过滤: ' + state.filterDs + '.' + state.filterCol + '=' + state.filterVal));
        const clr = el('button', 'btn-xs', '清除');
        clr.type = 'button';
        clr.addEventListener('click', () => {
          state.filterDs = '';
          state.filterCol = '';
          state.filterVal = '';
          drawBody();
        });
        bar.appendChild(clr);
        body.appendChild(bar);
      }
      (contract.datasets || []).forEach((ds) => {
        const card = el('div', 'rpt-card');
        card.appendChild(el('strong', '', ds.alias + ' (' + ds.embeddedRows + '/' + ds.totalRows + ')'));
        const wrap = el('div', 'rpt-tbl-wrap');
        const tbl = el('table', 'data-table');
        const thead = el('thead');
        const htr = el('tr');
        (ds.columns || []).forEach((c) => htr.appendChild(el('th', '', c.displayName || c.name)));
        thead.appendChild(htr);
        tbl.appendChild(thead);
        const tbody = el('tbody');
        const fColIdx = state.filterDs === ds.alias ? (ds.columns || []).findIndex((c) => (c.displayName || c.name) === state.filterCol) : -1;
        (ds.rows || []).forEach((row, rIdx) => {
          if (fColIdx >= 0 && String(row[fColIdx]) !== state.filterVal) return;
          const tr = el('tr');
          if (state.highlightDs === ds.alias && state.highlightRow === rIdx) {
            tr.className = 'rpt-row-hl';
          }
          row.forEach((v) => tr.appendChild(el('td', 'mono', v === null || v === undefined ? 'NULL' : String(v))));
          tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        card.appendChild(wrap);
        body.appendChild(card);
      });
    }

    function drawBody() {
      body.textContent = '';
      if (state.tab === 'timeline') drawTimeline();
      else if (state.tab === 'graph') drawGraph();
      else if (state.tab === 'diff') drawDiff();
      else if (state.tab === 'stats') drawStats();
      else drawData();
    }

    root.appendChild(tabBar);
    root.appendChild(body);
    container.appendChild(root);
    drawTabs();
    drawBody();
  }

  window.AgentDBReport = { render };
})();
