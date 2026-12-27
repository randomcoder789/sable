'use strict';
/* Sable: Threat Map - offline world map, events, feeds */
const MAP_W = 960, MAP_H = 480;
const MAP_COLORS = { critical: '#ff5470', high: '#ff8a5b', medium: '#f5b955', low: '#58b8ff', info: '#8fa3c4' };
const MAP_RANGES = [[24, '24h'], [168, '7 days'], [720, '30 days'], [2160, '90 days'], [0, 'All']];
$state.map = $state.map || { hours: 168, severity: 'all', q: '', data: null, events: null, feeds: null, sel: null, view: { k: 1, x: 0, y: 0 }, evLimit: 60, _evBy: {}, _atBy: {}, _names: {}, _poll: null };

function mapProj(lat, lon) { return [(lon + 180) / 360 * MAP_W, (90 - lat) / 180 * MAP_H]; }
function clampView() {
  const v = $state.map.view;
  if (v.k <= 1.0001) { v.k = 1; v.x = 0; v.y = 0; return; }
  v.k = Math.min(8, v.k);
  v.x = Math.min(0, Math.max(MAP_W - MAP_W * v.k, v.x));
  v.y = Math.min(0, Math.max(MAP_H - MAP_H * v.k, v.y));
}
function applyMapTransform() {
  const layer = $('#map-zoom-layer'); if (!layer) return;
  const v = $state.map.view;
  layer.setAttribute('transform', `translate(${v.x.toFixed(1)} ${v.y.toFixed(1)}) scale(${v.k.toFixed(3)})`);
}
function zoomAt(clientX, clientY, factor) {
  const svg = $('#world-map'); if (!svg) return;
  const v = $state.map.view;
  const r = svg.getBoundingClientRect(); if (!r.width) return;
  const px = (clientX - r.left) / r.width * MAP_W, py = (clientY - r.top) / r.height * MAP_H;
  const k2 = Math.max(1, Math.min(8, v.k * factor)); const ratio = k2 / v.k;
  v.x = px - (px - v.x) * ratio; v.y = py - (py - v.y) * ratio; v.k = k2;
  clampView(); applyMapTransform();
}
function resetZoom() { $state.map.view = { k: 1, x: 0, y: 0 }; applyMapTransform(); }

async function showMap(view) {
  const m = $state.map;
  if (m._poll) { clearTimeout(m._poll); m._poll = null; }
  view.innerHTML = `<div class="page-stack">
    <div class="map-toolbar card">
      <div class="seg" id="map-range" role="group" aria-label="Time range">${MAP_RANGES.map(([h, l]) => `<button data-action="map-range" data-hours="${h}" class="${m.hours === h ? 'on' : ''}">${l}</button>`).join('')}</div>
      <div class="seg" id="map-sev" role="group" aria-label="Severity filter">${[['all', 'All events'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium']].map(([s, l]) => `<button data-action="map-sev" data-sev="${s}" class="${m.severity === s ? 'on' : ''}">${l}</button>`).join('')}</div>
      <input class="input" id="map-search" type="search" placeholder="Search event feed (CVE, vendor, keyword)..." value="${esc(m.q)}" aria-label="Search events">
      <button class="btn sm" data-action="intel-refresh">${ic('refresh', 15)} Refresh intel</button>
    </div>
    <div class="map-layout">
      <section class="card map-card">
        <div class="map-head"><h3>Global threat picture</h3><span class="muted small" id="map-caption"></span></div>
        <div class="map-wrap" id="map-wrap">
          <svg id="world-map" viewBox="0 0 ${MAP_W} ${MAP_H}" role="img" aria-label="World map with cyber threat events and attack sources"></svg>
          <div class="map-zoom">
            <button data-action="map-zoom" data-dir="in" aria-label="Zoom in" title="Zoom in">+</button>
            <button data-action="map-zoom" data-dir="out" aria-label="Zoom out" title="Zoom out">&minus;</button>
            <button data-action="map-reset" aria-label="Reset zoom" title="Reset zoom">&#8634;</button>
          </div>
          <div class="map-legend">
            <span><i class="lg-dot events"></i> Incidents (colour = top severity)</span>
            <span><i class="lg-dot attacks"></i> Attack sources, 7 days (SANS ISC)</span>
          </div>
          <div class="map-tip" id="map-tip"></div>
        </div>
      </section>
      <aside class="card map-side" id="map-side"></aside>
    </div>
    <div class="two-col">
      <section class="card">
        <div class="card-head"><h3>Event feed</h3><span class="muted small" id="events-count"></span></div>
        <div id="events-list">${loadingHTML('Loading events...')}</div>
        <div class="row" style="margin-top:10px"><button class="btn sm ghost" id="events-more" data-action="events-more" hidden>Show more</button></div>
      </section>
      <section class="card">
        <div class="card-head"><h3>Feeds &amp; sources</h3><span class="muted small" id="feeds-updated"></span></div>
        <div id="feeds-list">${loadingHTML('Loading feeds...')}</div>
      </section>
    </div>
  </div>`;
  initMapInteraction();
  let timer;
  const search = $('#map-search');
  if (search) search.addEventListener('input', (e) => { clearTimeout(timer); const v = e.target.value; timer = setTimeout(() => { m.q = v.trim(); loadEvents().catch((er) => toast(er.message, 'error')); }, 300); });
  await loadMapPage(true);
}
Sable.pages.map = { title: 'Threat Map', subtitle: 'Attacks and incidents from public feeds', show: showMap };

async function loadMapPage() {
  const m = $state.map;
  const mq = new URLSearchParams(); mq.set('hours', String(m.hours)); mq.set('severity', m.severity);
  const eq = new URLSearchParams(); if (m.hours) eq.set('hours', String(m.hours)); eq.set('severity', m.severity); if (m.q) eq.set('q', m.q); eq.set('limit', String(m.evLimit));
  const [world, map, events, feeds] = await Promise.all([
    $state.world ? Promise.resolve($state.world) : fetch('/world.geo.json').then((r) => { if (!r.ok) throw new Error('The map geometry file failed to load.'); return r.json(); }),
    api('/api/intel/map?' + mq.toString()), api('/api/intel/events?' + eq.toString()), api('/api/intel/feeds')
  ]);
  $state.world = world; m.data = map; m.events = events; m.feeds = feeds;
  buildMapSvg(); renderMapSide(); renderEvents(); renderFeeds();
  if (m._poll) { clearTimeout(m._poll); m._poll = null; }
  if (feeds.refreshing && $state.page === 'map') {
    m._poll = setTimeout(() => { if ($state.page === 'map' && $('#world-map')) loadMapPage().catch(() => {}); }, 2800);
  }
}
async function loadEvents() {
  const m = $state.map; const eq = new URLSearchParams();
  if (m.hours) eq.set('hours', String(m.hours)); eq.set('severity', m.severity); if (m.q) eq.set('q', m.q); eq.set('limit', String(m.evLimit));
  m.events = await api('/api/intel/events?' + eq.toString());
  renderEvents();
}
async function loadMapAndEvents() {
  const m = $state.map;
  const mq = new URLSearchParams(); mq.set('hours', String(m.hours)); mq.set('severity', m.severity);
  const eq = new URLSearchParams(); if (m.hours) eq.set('hours', String(m.hours)); eq.set('severity', m.severity); if (m.q) eq.set('q', m.q); eq.set('limit', String(m.evLimit));
  const [map, events] = await Promise.all([api('/api/intel/map?' + mq.toString()), api('/api/intel/events?' + eq.toString())]);
  m.data = map; m.events = events;
  buildMapSvg(); renderMapSide(); renderEvents();
}

function buildMapSvg() {
  const m = $state.map; const svg = $('#world-map'); if (!svg || !m.data) return;
  const feats = ($state.world && $state.world.features) || [];
  const evBy = {}, atBy = {}, names = {};
  (m.data.event_countries || []).forEach((c) => { evBy[c.code] = c; names[c.code] = c.name; });
  (m.data.attack_sources.countries || []).forEach((c) => { atBy[c.code] = c; names[c.code] = c.name; });
  feats.forEach((f) => { if (f.properties && f.properties.name && !names[f.id]) names[f.id] = f.properties.name; });
  m._evBy = evBy; m._atBy = atBy; m._names = names;
  const maxAtt = Math.max(1, ...Object.values(atBy).map((c) => c.count));
  let shapes = '';
  for (const f of feats) {
    const code = f.id; const geom = f.geometry; if (!geom) continue;
    const polys = geom.type === 'Polygon' ? [geom.coordinates] : geom.type === 'MultiPolygon' ? geom.coordinates : [];
    let d = '';
    for (const poly of polys) {
      for (const ring of poly) {
        if (!ring || !ring.length) continue;
        let seg = '';
        for (let i = 0; i < ring.length; i++) {
          const p = mapProj(ring[i][1], ring[i][0]);
          seg += (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1);
        }
        d += seg + 'Z';
      }
    }
    if (!d) continue;
    const cls = 'country' + (atBy[code] ? ' has-attacks' : '') + (evBy[code] ? ' has-events' : '') + (m.sel === code ? ' sel' : '');
    shapes += `<path class="${cls}" d="${d}" data-code="${esc(code)}"></path>`;
  }
  let att = '';
  for (const [code, c] of Object.entries(atBy)) {
    const p = mapProj(c.lat, c.lon);
    const r = 3.5 + 13 * Math.sqrt(c.count / maxAtt);
    att += `<circle class="att-circle" cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="${r.toFixed(1)}" data-code="${esc(code)}"></circle>`;
  }
  let evs = '';
  for (const c of (m.data.event_countries || [])) {
    const p = mapProj(c.lat, c.lon); const col = MAP_COLORS[c.max_severity] || MAP_COLORS.info;
    const r = 5 + Math.min(4, Math.sqrt(c.count));
    if (c.max_severity === 'critical' || c.max_severity === 'high') evs += `<circle class="ev-ring ${esc(c.max_severity)}" cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="9" style="stroke:${col}"></circle>`;
    evs += `<circle class="ev-dot sev-${esc(c.max_severity)}" cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="${r.toFixed(1)}" fill="${col}" data-code="${esc(c.code)}"></circle>`;
  }
  svg.innerHTML = `<g id="map-zoom-layer"><g>${shapes}</g><g pointer-events="none">${att.replace('<circle ', '<circle pointer-events="all" ').replace(/<circle class="att-circle"/g, '<circle pointer-events="all" class="att-circle"')}</g><g>${evs}</g></g>`;
  applyMapTransform();
  const cap = $('#map-caption');
  if (cap) cap.textContent = `${m.data.counts.events} event(s) · ${m.data.counts.countries_with_events} countries · ${m.data.counts.unlocated} without a location`;
}
function initMapInteraction() {
  const svg = $('#world-map'); if (!svg) return;
  let drag = null;
  svg.addEventListener('pointerdown', (ev) => {
    if (ev.button !== undefined && ev.button !== 0) return;
    const target = ev.target && ev.target.closest ? ev.target.closest('[data-code]') : null;
    drag = { id: ev.pointerId, sx: ev.clientX, sy: ev.clientY, x0: $state.map.view.x, y0: $state.map.view.y, moved: false, code: target ? target.getAttribute('data-code') : null, rect: svg.getBoundingClientRect() };
    try { svg.setPointerCapture(ev.pointerId); } catch (e) { /* ignore */ }
    hideTip();
  });
  svg.addEventListener('pointermove', (ev) => {
    const v = $state.map.view;
    if (drag && drag.id === ev.pointerId) {
      const dxPx = ev.clientX - drag.sx, dyPx = ev.clientY - drag.sy;
      if (!drag.moved && Math.sqrt(dxPx * dxPx + dyPx * dyPx) > 5) { drag.moved = true; svg.classList.add('dragging'); }
      if (drag.moved && drag.rect.width > 0) {
        v.x = drag.x0 + dxPx * (MAP_W / drag.rect.width); v.y = drag.y0 + dyPx * (MAP_H / drag.rect.height);
        clampView(); applyMapTransform();
      }
      return;
    }
    const t = ev.target && ev.target.closest ? ev.target.closest('[data-code]') : null;
    if (t) showTip(t.getAttribute('data-code'), ev); else hideTip();
  });
  const end = (ev) => {
    if (!drag || drag.id !== ev.pointerId) return;
    const d = drag; drag = null; svg.classList.remove('dragging');
    try { svg.releasePointerCapture(ev.pointerId); } catch (e) { /* ignore */ }
    if (!d.moved && d.code) selectCountry(d.code);
  };
  svg.addEventListener('pointerup', end);
  svg.addEventListener('pointercancel', () => { drag = null; svg.classList.remove('dragging'); });
  svg.addEventListener('pointerleave', hideTip);
  svg.addEventListener('wheel', (ev) => { ev.preventDefault(); zoomAt(ev.clientX, ev.clientY, ev.deltaY < 0 ? 1.22 : 0.82); }, { passive: false });
}
function showTip(code, ev) {
  const m = $state.map; const tip = $('#map-tip'), wrap = $('#map-wrap'); if (!tip || !wrap) return;
  const e = m._evBy[code], a = m._atBy[code]; const name = m._names[code] || code;
  tip.innerHTML = `<strong>${esc(name)}</strong>${e ? `<span>${e.count} reported incident(s)</span>` : ''}${a ? `<span>${a.count.toLocaleString()} attack source IP(s) · 7 days</span>` : ''}${!e && !a ? '<span>No data in this view</span>' : ''}`;
  const r = wrap.getBoundingClientRect();
  const x = ev.clientX - r.left + 14, y = ev.clientY - r.top + 14;
  tip.style.display = 'block';
  tip.style.left = Math.max(4, Math.min(r.width - 200, x)) + 'px';
  tip.style.top = Math.max(4, Math.min(r.height - 64, y)) + 'px';
}
function hideTip() { const tip = $('#map-tip'); if (tip) tip.style.display = 'none'; }
function selectCountry(code) {
  const m = $state.map; m.sel = code;
  $$('#world-map .country').forEach((p) => p.classList.toggle('sel', p.getAttribute('data-code') === code));
  hideTip(); renderMapSide();
}
function rangeLabel(hours) { const r = MAP_RANGES.find((x) => x[0] === hours); return r ? r[1] : hours + 'h'; }
function sideEventBtn(e) {
  return `<button class="side-event" data-action="event-open" data-id="${esc(e.id)}">${sevBadge(e.severity)}<span><span class="t">${esc(e.title)}</span><span class="m">${esc(e.source_name || e.source)} · ${fmtRel(e.published)}</span></span></button>`;
}
function labelNames(labels) {
  return (labels || []).map((l) => typeof l === 'string' ? l : (l && (l.label || l.name)) || '').filter(Boolean);
}
function renderMapSide() {
  const m = $state.map; const box = $('#map-side'); if (!box || !m.data) return;
  const code = m.sel;
  if (!code) {
    const un = m.data.unlocated || { count: 0, items: [] };
    box.innerHTML = `<div class="eyebrow">Country panel</div>
      <p class="side-empty">No country selected.</p>
      ${un.items.length ? `<div class="side-sub">Latest events without a location (${un.count})</div>${un.items.map(sideEventBtn).join('')}` : ''}`;
    return;
  }
  const ev = (m.data.event_countries || []).find((c) => c.code === code);
  const at = (m.data.attack_sources.countries || []).find((c) => c.code === code);
  const name = m._names[code] || code;
  const labels = at ? labelNames(at.top_labels).slice(0, 4) : [];
  box.innerHTML = `<div class="row between"><div><div class="eyebrow">Country</div><h3 style="font-size:18px">${esc(name)}</h3></div><button class="btn sm ghost" data-action="map-deselect" aria-label="Clear selection">${ic('x', 15)}</button></div>
    <div class="side-stat">
      <div><span>Incidents · ${esc(rangeLabel(m.hours))}</span><strong>${ev ? ev.count : 0}</strong></div>
      <div><span>Attack sources · 7d</span><strong>${at ? at.count.toLocaleString() : 0}</strong></div>
    </div>
    ${!ev && !at ? '<p class="side-empty">No data in this view.</p>' : ''}
    ${ev ? `<div class="side-sub">Incidents</div>${ev.events.map(sideEventBtn).join('')}${ev.count > ev.events.length ? `<p class="hint" style="margin-top:4px">Showing ${ev.events.length} of ${ev.count}.</p>` : ''}` : ''}
    ${at ? `<div class="side-sub">Observed attack sources · SANS ISC</div>
      <p class="muted small" style="margin:0 0 6px">${at.count.toLocaleString()} source IP(s) in 7 days${labels.length ? ' · common: ' + labels.map(esc).join(', ') : ''}</p>
      ${(at.sample_ips || []).length ? `<div class="ip-list">${at.sample_ips.slice(0, 8).map((ip) => `<span class="ip-chip">${esc(ip)}</span>`).join('')}</div>` : ''}` : ''}`;
}
function renderEvents() {
  const m = $state.map; const box = $('#events-list'); if (!box || !m.events) return;
  const ev = m.events; const count = $('#events-count');
  if (count) count.textContent = `${ev.total} event(s)` + (m.q ? ` for "${m.q}"` : '') + ' · newest first';
  if (!ev.items.length) {
    box.innerHTML = '<div class="empty"><strong>No events</strong></div>';
  } else {
    box.innerHTML = `<div class="list-rows">${ev.items.map((e) => `<button class="event-row" data-action="event-open" data-id="${esc(e.id)}">
        ${sevBadge(e.severity)}
        <span class="event-main"><span class="event-title">${esc(e.title)}</span>
        <span class="event-meta"><span>${esc((ev.feed_names && ev.feed_names[e.source]) || e.source_name || e.source)}</span><span>·</span><span title="${esc(absTime(e.published))}">${fmtRel(e.published)}</span>${(e.countries || []).length ? `<span class="tag">${esc((e.countries || []).join(', '))}</span>` : ''}</span></span>
      </button>`).join('')}</div>`;
  }
  const more = $('#events-more');
  if (more) { more.hidden = ev.items.length >= ev.total; more.textContent = `Show more (${Math.max(0, ev.total - ev.items.length)} left)`; }
}
function feedStatsText(f) {
  const st = f.stats || {};
  switch (f.id) {
    case 'kev': return `${st.catalog_count ?? f.item_count} known exploited CVEs in the catalog`;
    case 'nvd': return `${st.returned ?? f.item_count} critical CVEs published in 7 days (of ${st.total_results ?? '?'} results)`;
    case 'openphish': return `${st.urls ?? 0} phishing URLs · ${st.hosts ?? 0} hosts`;
    case 'sans_isc': return `${(st.total_ips ?? 0).toLocaleString()} attack source IPs · ${st.countries ?? 0} countries · updated ${st.feed_updated || '?'}`;
    case 'urlhaus': return `${st.total ?? f.item_count} IOCs · ${st.live ?? '?'} online`;
    case 'threatfox': return `${st.total ?? f.item_count} IOCs`;
    case 'otx': return `${f.item_count} pulses`;
    default: return `${st.articles ?? f.item_count} articles`;
  }
}
function feedStatusLabel(s) { return s === 'ok' ? 'Live' : s === 'needs_key' ? 'Needs a free key' : s === 'error' ? 'Error' : 'Not fetched yet'; }
function renderFeeds() {
  const m = $state.map; const box = $('#feeds-list'); if (!box || !m.feeds) return;
  const f = m.feeds;
  const upd = $('#feeds-updated'); if (upd) upd.textContent = f.refreshing ? 'Refreshing...' : (f.updated_at ? 'Updated ' + fmtRel(f.updated_at) : 'Not fetched yet');
  const icounts = f.ioc_counts || {};
  const iocLine = `<p class="hint" style="margin:0 0 6px">Local blocklist: ${icounts.ips || 0} IPs · ${icounts.domains || 0} domains · ${icounts.urls || 0} URLs · ${icounts.hosts || 0} hosts</p>`;
  box.innerHTML = iocLine + (f.items || []).map((x) => `<div class="feed-row">
      <span class="dot ${esc(x.status)}"></span>
      <div class="feed-main">
        <div class="feed-title">${esc(x.name)} <span class="tag">${esc(x.category)}</span> <span class="status-text ${esc(x.status)}">${feedStatusLabel(x.status)}</span></div>
        <div class="feed-meta">${esc(feedStatsText(x))}${x.fetched_at ? ' · fetched ' + fmtRel(x.fetched_at) : ''}${x.newest ? ' · newest ' + fmtRel(x.newest) : ''} · <a href="${esc(x.home)}" target="_blank" rel="noopener noreferrer">source site</a> · ${esc(x.terms)}</div>
        ${x.error ? `<div class="feed-err">${esc(x.error)}</div>` : ''}
      </div>
      ${x.status === 'needs_key' ? `<button class="btn sm ghost" data-action="goto" data-goto="settings">Add key</button>` : `<button class="btn sm ghost" data-action="feed-refresh" data-feed="${esc(x.id)}" ${f.refreshing ? 'disabled' : ''}>Refresh</button>`}
    </div>`).join('');
}
function eventModalHTML(e) {
  const names = { kev: 'CISA KEV', nvd: 'NVD', otx: 'AlienVault OTX', openphish: 'OpenPhish', sans_isc: 'SANS ISC' };
  const meta = e.meta || {};
  const rows = Object.entries(meta).filter(([k, v]) => v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && !v.length) && typeof v !== 'object').slice(0, 9).map(([k, v]) => `<div><span>${esc(k.replace(/_/g, ' '))}</span><strong>${esc(String(v))}</strong></div>`).join('');
  return `<div class="modal-head">${sevBadge(e.severity)}<span class="tag">${esc(e.type || 'event')}</span><h3>${esc(e.title)}</h3><button class="icon-btn" data-action="modal-close" aria-label="Close">${ic('x')}</button></div>
    <div class="modal-body">
      <div class="meta-grid">
        <div><span>Source</span><strong>${esc(e.source_name || names[e.source] || e.source || '—')}</strong></div>
        <div><span>Published</span><strong>${absTime(e.published)}</strong></div>
        <div><span>Countries</span><strong>${esc((e.countries || []).join(', ') || 'Not stated')}</strong></div>
      </div>
      ${e.summary ? `<p class="modal-summary">${esc(e.summary)}</p>` : ''}
      ${rows ? `<div class="meta-grid">${rows}</div>` : ''}
      ${(e.tags || []).length ? `<div class="chips">${(e.tags || []).slice(0, 8).map((t) => `<span class="chip">${esc(t)}</span>`).join('')}</div>` : ''}
    </div>
    <div class="modal-foot">${e.url ? `<a class="btn sm primary" href="${esc(e.url)}" target="_blank" rel="noopener noreferrer">Open at source ${ic('external', 14)}</a>` : ''}<span class="spacer"></span><button class="btn sm ghost" data-action="modal-close">Close</button></div>`;
}

/* ---------- map actions ---------- */
Sable.actions['map-range'] = async (el) => {
  $state.map.hours = Number(el.dataset.hours);
  $$('#map-range button').forEach((b) => b.classList.toggle('on', Number(b.dataset.hours) === $state.map.hours));
  await loadMapAndEvents();
};
Sable.actions['map-sev'] = async (el) => {
  $state.map.severity = el.dataset.sev;
  $$('#map-sev button').forEach((b) => b.classList.toggle('on', b.dataset.sev === $state.map.severity));
  await loadMapAndEvents();
};
Sable.actions['map-zoom'] = (el) => {
  const svg = $('#world-map'); if (!svg) return;
  const r = svg.getBoundingClientRect();
  zoomAt(r.left + r.width / 2, r.top + r.height / 2, el.dataset.dir === 'in' ? 1.4 : 1 / 1.4);
};
Sable.actions['map-reset'] = () => resetZoom();
Sable.actions['map-deselect'] = () => { $state.map.sel = null; $$('#world-map .country.sel').forEach((p) => p.classList.remove('sel')); renderMapSide(); };
Sable.actions['events-more'] = async () => { $state.map.evLimit += 60; await loadEvents(); };
Sable.actions['feed-refresh'] = async (el) => {
  const id = el.dataset.feed;
  await busy(el, 'Refreshing...', async () => {
    const res = await api('/api/intel/refresh', { method: 'POST', body: { source: id } });
    const errs = res.errors || [];
    toast(errs.length ? `${res.message}` : (res.message || 'Feed updated.'), errs.length ? 'warn' : 'good', 5000);
    await loadMapPage(); refreshStatus();
  });
};
Sable.actions['intel-refresh'] = async (el) => {
  await busy(el, 'Refreshing...', async () => {
    const res = await api('/api/intel/refresh', { method: 'POST', body: {} });
    toast(res.message || 'Threat intel refreshed.', (res.errors || []).length ? 'warn' : 'good', 5000);
    refreshStatus();
    if ($state.page === 'map') await loadMapPage(); else await route();
  });
};
Sable.actions['event-open'] = async (el) => {
  const id = el.dataset.id;
  openModal(loadingHTML('Loading event...'), 'wide');
  try {
    const e = await api('/api/intel/event/' + encodeURIComponent(id));
    openModal(eventModalHTML(e), 'wide');
  } catch (err) {
    openModal(`<div class="modal-head"><h3>Event not available</h3><button class="icon-btn" data-action="modal-close" aria-label="Close">${ic('x')}</button></div><div class="modal-body"><p class="muted">${esc(err.message || String(err))}</p></div>`);
  }
};
