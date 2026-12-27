'use strict';
/* Sable: dashboard + alerts (with Auto-response and Evidence tabs) */
function scheduleReload(view, d) {
  if ($state.pollTimer) { clearTimeout($state.pollTimer); $state.pollTimer = null; }
  if (d.intel && d.intel.refreshing) {
    $state.pollTimer = setTimeout(() => { if ($state.page === 'dashboard' && document.contains(view)) route(); }, 3000);
  }
}
function riskSummary(d) {
  const c = d.counts, sev = c.active_by_severity, is = d.intel;
  const head = { elevated: 'Needs attention', guarded: 'Alerts are open', quiet: 'All quiet on this device' }[d.risk] || 'All quiet';
  let line = `${c.active_total} active alert${c.active_total === 1 ? '' : 's'}`;
  if (sev.critical || sev.high) line += ` (${sev.critical || 0} critical, ${sev.high || 0} high)`;
  line += ` · ${is.events_24h} threat event${is.events_24h === 1 ? '' : 's'} in 24h`;
  line += is.updated_at ? ` · intel updated ${fmtRel(is.updated_at)}` : ' · intel not fetched yet';
  return { head, line };
}
function heroHTML(d) {
  const r = riskSummary(d);
  return `<section class="hero card risk-${esc(d.risk)}">
    <div class="hero-main">
      <div class="eyebrow">Security posture</div>
      <h2>${esc(r.head)}</h2>
      <p>${esc(r.line)}</p>
    </div>
    <div class="hero-actions">
      <button class="btn primary" data-action="dash-endpoint">${ic('cpu')} Run endpoint check</button>
      <button class="btn" data-action="intel-refresh">${ic('refresh')} Refresh intel</button>
      <button class="btn ghost" data-action="goto" data-goto="ai">Open AI Shield</button>
    </div>
  </section>`;
}
function statsHTML(d) {
  const c = d.counts, sev = c.active_by_severity, is = d.intel, g = d.guard || {};
  const ep = d.scans['Endpoint Check'];
  const sevChips = ['critical', 'high', 'medium', 'low'].filter((s) => sev[s]).map((s) => `<span class="mini-sev sev-${s}">${SEV_LABEL[s]} ${sev[s]}</span>`).join('');
  return `<div class="stats-grid">
    <div class="card stat click" data-action="goto" data-goto="alerts" role="button" tabindex="0">
      <div class="stat-label">Active alerts</div>
      <div class="stat-value">${c.active_total}</div>
      <div class="stat-sub">${sevChips ? `<div class="mini-sevs">${sevChips}</div>` : 'Nothing needs action.'}</div>
    </div>
    <div class="card stat click" data-action="goto" data-goto="map" role="button" tabindex="0">
      <div class="stat-label">Threat picture · 24h</div>
      <div class="stat-value">${is.events_24h}</div>
      <div class="stat-sub">${is.critical_24h} critical · ${is.new_kev_7d} new KEV (7d) · ${is.attack_sources.total_ips} attack sources (7d)</div>
    </div>
    <div class="card stat click" data-action="goto" data-goto="ai" role="button" tabindex="0">
      <div class="stat-label">AI Guard</div>
      <div class="stat-value">${g.checks || 0}</div>
      <div class="stat-sub">${g.blocked || 0} blocked · ${g.flagged || 0} flagged · ${g.allowed || 0} allowed</div>
    </div>
    <div class="card stat click" data-action="goto" data-goto="endpoint" role="button" tabindex="0">
      <div class="stat-label">Device check</div>
      <div class="stat-value sm">${ep ? fmtRel(ep.created_at) : 'Not run yet'}</div>
      <div class="stat-sub">${ep ? esc(ep.summary || 'Last result saved.') : ''}</div>
    </div>
  </div>`;
}
function recentAlertsHTML(d) {
  const items = d.recent_alerts || [];
  return `<section class="card">
    <div class="card-head"><h3>Recent alerts</h3><button class="btn sm ghost" data-action="goto" data-goto="alerts">All alerts</button></div>
    ${items.length ? `<div class="list-rows">${items.map((a) => `
      <button class="alert-row" data-action="alert-open" data-id="${a.id}">
        ${sevBadge(a.severity)}
        <span class="alert-row-main"><span class="alert-row-title">${esc(a.title)}</span><span class="alert-row-meta">${esc(a.module)} · ${fmtRel(a.updated_at)} · ${esc(a.status)}${a.hits > 1 ? ' · seen ' + a.hits + '×' : ''}</span></span>
      </button>`).join('')}</div>`
    : `<div class="empty"><strong>No alerts yet</strong></div>`}
  </section>`;
}
function pulseHTML(d) {
  const is = d.intel;
  const tops = (is.top_countries || []).slice(0, 6);
  const max = Math.max(1, ...tops.map((c) => c.count));
  const evs = d.top_events || [];
  return `<section class="card">
    <div class="card-head"><h3>Global threat pulse</h3><button class="btn sm ghost" data-action="goto" data-goto="map">Open map</button></div>
    ${tops.length ? `<div class="eyebrow">Top attack-source countries · 7 days · SANS ISC</div>
      <div class="bar-list" style="margin-bottom:14px">${tops.map((c) => `
        <div class="bar-row"><span class="bar-name" title="${esc(c.name)}">${esc(c.name)}</span><span class="bar-track"><i class="bar-fill" style="display:block;width:${Math.max(3, Math.round((c.count / max) * 100))}%"></i></span><span class="bar-val">${c.count.toLocaleString()}</span></div>`).join('')}</div>`
    : `<p class="muted small" style="margin-bottom:12px">${is.refreshing ? 'Fetching feeds…' : 'No attack-source data yet.'}</p>`}
    <div class="eyebrow">Recent high and critical events</div>
    ${evs.length ? `<div class="list-rows">${evs.map((e) => `
      <button class="event-row" data-action="event-open" data-id="${esc(e.id)}">
        ${sevBadge(e.severity)}
        <span class="event-main"><span class="event-title">${esc(e.title)}</span><span class="event-meta">${esc(d.intel.feed_names ? (d.intel.feed_names[e.source] || e.source) : e.source)} · ${fmtRel(e.published)}</span></span>
      </button>`).join('')}</div>`
    : `<p class="muted small">${is.refreshing ? 'Fetching feeds…' : 'No high or critical events cached yet.'}</p>`}
  </section>`;
}
function feedHealthHTML(d) {
  const feeds = d.intel.feeds || [];
  if (!feeds.length) return '';
  return `<section class="card pad-sm">
    <div class="row wrap"><span class="eyebrow" style="margin:0">Feed health</span>
      <div class="feed-chips">${feeds.map((f) => `<span class="feed-chip" title="${esc(f.status + (f.error ? ': ' + f.error : ''))}"><span class="dot ${esc(f.status)}"></span>${esc(f.name)}</span>`).join('')}</div>
      <span class="spacer"></span><span class="hint">${d.intel.feeds_ok}/${d.intel.feeds_total} live${d.intel.feeds_needing_key ? ' · ' + d.intel.feeds_needing_key + ' need a free key' : ''}</span>
    </div>
  </section>`;
}
function onboardingHTML(d) {
  const is = d.intel || {};
  const status = is.refreshing ? 'Fetching threat feeds…' : (is.updated_at ? 'Updated ' + fmtRel(is.updated_at) + '.' : 'Not fetched yet.');
  return `<div class="page-stack">
    <section class="card">
      <div class="eyebrow">Welcome</div>
      <h2>Start with four steps</h2>
      <div class="steps">
        <div class="step"><span class="step-num">1</span><strong>Fetch threat intel</strong><p>${esc(status)}</p><button class="btn sm" data-action="intel-refresh">${ic('refresh', 15)} Refresh intel</button></div>
        <div class="step"><span class="step-num">2</span><strong>Check this device</strong><button class="btn sm" data-action="dash-endpoint">${ic('cpu', 15)} Run endpoint check</button></div>
        <div class="step"><span class="step-num">3</span><strong>Try AI Shield</strong><button class="btn sm" data-action="goto" data-goto="ai">${ic('sparkles', 15)} Open AI Shield</button></div>
        <div class="step"><span class="step-num">4</span><strong>Add free API keys</strong><button class="btn sm ghost" data-action="goto" data-goto="settings">${ic('gear', 15)} Open Settings</button></div>
      </div>
    </section>
  </div>`;
}
async function showDashboard(view) {
  const d = await api('/api/dashboard');
  $state.dash = d;
  if (d.onboarding) view.innerHTML = onboardingHTML(d);
  else view.innerHTML = `<div class="page-stack">${heroHTML(d)}${statsHTML(d)}${quickToolsHTML()}<div class="two-col">${recentAlertsHTML(d)}${pulseHTML(d)}</div>${feedHealthHTML(d)}</div>`;
  scheduleReload(view, d);
}
Sable.pages.dashboard = { title: 'Dashboard', subtitle: 'Security overview', show: showDashboard };

Sable.actions['dash-endpoint'] = async (el) => {
  await busy(el, 'Checking device...', async () => {
    const res = await api('/api/endpoint/check', { method: 'POST', body: {} });
    const n = (res.findings || []).length;
    toast('Endpoint check done: ' + n + ' finding' + (n === 1 ? '' : 's') + '.', n ? 'warn' : 'good');
    refreshStatus();
    route();
  });
};

/* ---------- alerts: Alerts | Auto-response | Evidence ---------- */
const ALERT_TABS = [['alerts', 'Alerts'], ['auto', 'Auto-response'], ['evidence', 'Evidence']];
async function showAlerts(view) {
  $state.alertFilters = $state.alertFilters || { severity: 'all', status: 'active', module: 'all', q: '' };
  $state.alertsTab = $state.alertsTab || 'alerts';
  $state.resp = $state.resp || { data: null };
  const tab = $state.alertsTab;
  view.innerHTML = `<div class="page-stack">
    <div class="tabs" role="tablist" aria-label="Alerts sections">${ALERT_TABS.map(([id, label]) => `<button class="tab${tab === id ? ' active' : ''}" role="tab" aria-selected="${tab === id}" data-action="alerts-tab" data-tab="${id}">${esc(label)}</button>`).join('')}</div>
    <div id="al-panel">${loadingHTML()}</div>
  </div>`;
  if (tab === 'alerts') await alertsPanelInit();
  else await respReload();
}
Sable.pages.alerts = { title: 'Alerts', subtitle: 'Alerts, auto-response and evidence', show: showAlerts };
Sable.actions['alerts-tab'] = async (el) => {
  $state.alertsTab = el.dataset.tab || 'alerts';
  await route();
};

/* ----- tab 1: alerts list ----- */
async function alertsPanelInit() {
  const f = $state.alertFilters;
  const panel = $('#al-panel'); if (!panel) return;
  panel.innerHTML = `<div class="card">
    <div class="toolbar">
      <select class="select" id="al-sev" aria-label="Filter by severity">${options(['all', 'critical', 'high', 'medium', 'low', 'info'], f.severity, { all: 'All severities' })}</select>
      <select class="select" id="al-status" aria-label="Filter by status">${options(['active', 'open', 'ack', 'resolved', 'all'], f.status, { active: 'Active (open + ack)', open: 'Open', ack: 'Acknowledged', resolved: 'Resolved', all: 'All statuses' })}</select>
      <select class="select" id="al-module" aria-label="Filter by module"><option value="all">All modules</option></select>
      <input class="input grow" id="al-q" type="search" placeholder="Search alerts..." value="${esc(f.q)}" aria-label="Search alerts">
    </div>
    <div id="alerts-list">${loadingHTML('Loading alerts...')}</div>
  </div>`;
  $('#al-sev').addEventListener('change', (e) => { f.severity = e.target.value; loadAlerts().catch((er) => toast(er.message, 'error')); });
  $('#al-status').addEventListener('change', (e) => { f.status = e.target.value; loadAlerts().catch((er) => toast(er.message, 'error')); });
  $('#al-module').addEventListener('change', (e) => { f.module = e.target.value; loadAlerts().catch((er) => toast(er.message, 'error')); });
  let timer;
  $('#al-q').addEventListener('input', (e) => { clearTimeout(timer); const v = e.target.value; timer = setTimeout(() => { f.q = v.trim(); loadAlerts().catch((er) => toast(er.message, 'error')); }, 280); });
  await loadAlerts();
}
async function loadAlerts() {
  const f = $state.alertFilters; const qs = new URLSearchParams();
  if (f.severity !== 'all') qs.set('severity', f.severity);
  if (f.status !== 'all') qs.set('status', f.status);
  if (f.module !== 'all') qs.set('module', f.module);
  if (f.q) qs.set('q', f.q);
  qs.set('limit', '300');
  const res = await api('/api/alerts?' + qs.toString());
  const box = $('#alerts-list'); if (!box) return;
  const sel = $('#al-module');
  if (sel) {
    const mods = res.modules || [];
    let opts = '<option value="all">All modules</option>' + mods.map((m) => `<option value="${esc(m.name)}"${m.name === f.module ? ' selected' : ''}>${esc(m.name)} (${m.count})</option>`).join('');
    if (f.module !== 'all' && !mods.some((m) => m.name === f.module)) opts += `<option value="${esc(f.module)}" selected>${esc(f.module)}</option>`;
    sel.innerHTML = opts;
  }
  if (!res.items.length) {
    box.innerHTML = '<div class="empty"><strong>No alerts found</strong></div>';
    return;
  }
  box.innerHTML = `<div class="table-wrap"><table class="table">
    <thead><tr><th>Severity</th><th>Alert</th><th>Module</th><th>Last seen</th><th>Status</th></tr></thead>
    <tbody>${res.items.map((a) => `<tr class="click" data-action="alert-open" data-id="${a.id}">
      <td>${sevBadge(a.severity)}</td>
      <td><div style="font-weight:600">${esc(a.title)}</div><div class="muted small cell-wrap">${esc(a.summary || '')}</div></td>
      <td class="nowrap">${esc(a.module)}</td>
      <td class="nowrap" title="${esc(absTime(a.updated_at))}">${fmtRel(a.updated_at)}${a.hits > 1 ? ` <span class="tag">x${a.hits}</span>` : ''}</td>
      <td>${statusPill(a.status)}</td>
    </tr>`).join('')}</tbody></table></div>
    <p class="hint" style="margin-top:10px">Showing ${res.items.length} of ${res.total}.</p>`;
}

/* ----- tabs 2 & 3: auto-response and evidence ----- */
function respPanelHTML() {
  const d = $state.resp.data || {};
  return $state.alertsTab === 'auto' ? respAutoHTML(d) : respEvidenceHTML(d);
}
async function respReload() {
  $state.resp.data = await api('/api/response/overview');
  const panel = $('#al-panel'); if (panel) panel.innerHTML = respPanelHTML();
}
function respAutoHTML(d) {
  const rules = d.auto_rules || {}; const cat = d.auto_catalog || [];
  const blocks = (d.blocklist || []).slice().reverse();
  const q = (d.quarantine || []).slice().reverse();
  const locks = (d.locked_accounts || []).slice().reverse();
  const log = d.auto_log || [];
  const forms = cat.map((c) => {
    const r = rules[c.type] || { enabled: false, enforce: false, actions: c.default_actions };
    const acts = (r.actions && r.actions.length) ? r.actions : (c.default_actions || ['raise_alert']);
    return `<div class="panel-box" style="margin-top:10px">
      <div class="row wrap"><b>${esc(c.label)}</b><span class="tag">${esc(c.type)}</span><span class="spacer"></span>
        <label class="check"><input type="checkbox" id="ar-${esc(c.type)}-enabled"${r.enabled ? ' checked' : ''}> Enabled</label>
        <select class="select" id="ar-${esc(c.type)}-enforce" aria-label="Mode for ${esc(c.label)}" style="width:auto"><option value="0"${!r.enforce ? ' selected' : ''}>Recommend only</option><option value="1"${r.enforce ? ' selected' : ''}>Enforce automatically</option></select>
      </div>
      <div class="chips">${c.allowed_actions.map((a) => `<label class="check"><input type="checkbox" id="ar-${esc(c.type)}-act-${esc(a)}"${acts.includes(a) ? ' checked' : ''}> <code>${esc(a)}</code></label>`).join('')}</div>
      <div class="row wrap" style="margin-top:8px"><button class="btn sm" data-action="ar-save" data-type="${esc(c.type)}">${ic('check', 14)} Save rule</button>
        <span class="hint">${r.enabled ? (r.enforce ? 'On · enforce · ' : 'On · recommend · ') + esc(r.actions.join(', ') || 'no actions') : 'Off'}</span></div>
    </div>`;
  }).join('');
  const blockRows = blocks.map((b) => {
    const fw = b.firewall || {};
    return `<tr><td class="mono">${esc(b.ip)}</td><td>${esc(b.reason || '')}</td><td>${esc(b.source || '')}${b.rule ? ' · <span class="mono">' + esc(b.rule) + '</span>' : ''}</td><td class="nowrap">${fmtRel(b.at)}</td><td>${fw.applied ? '<span class="badge good">firewall on</span>' : `<span class="badge muted" title="${esc(fw.note || '')}">blocklist only</span>`}</td><td><button class="btn sm ghost" data-action="bl-del" data-ip="${esc(b.ip)}">Unblock</button></td></tr>`;
  }).join('');
  const logRows = log.map((x) => `<tr><td class="nowrap">${fmtRel(x.at)}</td><td><span class="tag">${esc(x.type || '')}</span></td><td><code>${esc(x.action || '')}</code></td><td><span class="badge ${x.status === 'done' ? 'good' : x.status === 'failed' ? 'critical' : 'warn'}">${esc(x.status || '')}</span></td><td class="small">${esc((x.targets || []).join(', '))}</td><td class="small">${esc(x.note || '')}</td></tr>`).join('');
  return `<div class="stack">
    <section class="card">
      <div class="card-head"><h3>Auto-response rules</h3><span class="tag">Off by default</span></div>
      ${forms}
    </section>
    <section class="card">
      <div class="card-head"><h3>Blocked IPs</h3><span class="tag">${blocks.length} IP(s)</span></div>
      <div class="row wrap">
        <div class="field" style="flex:1 1 180px;margin:0"><label for="bl-ip">IP address</label><input class="input mono" id="bl-ip" placeholder="203.0.113.50" spellcheck="false"></div>
        <div class="field" style="flex:2 1 240px;margin:0"><label for="bl-reason">Reason</label><input class="input" id="bl-reason" placeholder="Password guessing on SSH"></div>
        <button class="btn primary" data-action="bl-add" style="align-self:flex-end">${ic('lock', 15)} Block IP</button>
      </div>
      ${blocks.length ? `<div class="table-wrap" style="margin-top:12px"><table class="table"><thead><tr><th>IP</th><th>Reason</th><th>Source</th><th>When</th><th>Firewall</th><th></th></tr></thead><tbody>${blockRows}</tbody></table></div>` : '<div class="empty"><strong>No blocked IPs</strong></div>'}
    </section>
    <div class="two-col even">
      <section class="card">
        <div class="card-head"><h3>Quarantined files</h3><span class="tag">${q.length}</span></div>
        ${q.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>When</th><th>File</th><th>SHA-256</th></tr></thead><tbody>${q.map((x) => `<tr><td class="nowrap">${fmtRel(x.at)}</td><td class="small">${esc(x.original || '')}</td><td class="mono small" title="${esc(x.sha256 || '')}">${esc(String(x.sha256 || '').slice(0, 16))}...</td></tr>`).join('')}</tbody></table></div>` : '<div class="hint">Nothing quarantined.</div>'}
      </section>
      <section class="card">
        <div class="card-head"><h3>Locked accounts</h3><span class="tag">${locks.length}</span></div>
        ${locks.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Account</th><th>When</th><th>Status</th><th>Note</th></tr></thead><tbody>${locks.map((x) => `<tr><td class="mono">${esc(x.account || '')}</td><td class="nowrap">${fmtRel(x.at)}</td><td>${x.os_applied ? '<span class="badge good">locked</span>' : '<span class="badge warn">recorded</span>'}</td><td class="small">${esc(x.note || '')}</td></tr>`).join('')}</tbody></table></div>` : '<div class="hint">No locked accounts.</div>'}
      </section>
    </div>
    <section class="card">
      <div class="card-head"><h3>Auto-response log</h3><span class="hint">last ${log.length}</span></div>
      ${log.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>When</th><th>Type</th><th>Action</th><th>Status</th><th>Targets</th><th>Note</th></tr></thead><tbody>${logRows}</tbody></table></div>` : '<div class="empty"><strong>No auto-response actions yet</strong></div>'}
    </section>
  </div>`;
}
function respEvidenceHTML(d) {
  const ch = d.chain || {}; const head = d.chain_head || {}; const recent = d.chain_recent || [];
  const rows = recent.map((e) => `<tr><td>${e.seq}</td><td class="nowrap">${fmtRel(e.at)}</td><td><span class="tag">${esc(e.type)}</span></td><td class="small">${esc(e.source || '')}</td><td class="small">${esc(e.detail || '')}</td><td class="mono small" title="${esc(e.hash || '')}">${esc(String(e.hash || '').slice(0, 12))}...</td></tr>`).join('');
  return `<div class="stack">
    <section class="card">
      <div class="card-head"><h3>Evidence chain</h3>${ch.ok ? '<span class="badge good">chain verified</span>' : '<span class="badge sev-critical">chain check FAILED</span>'}<span class="tag">${ch.entries || 0} entries</span></div>
      <div class="note ${ch.ok ? 'good' : 'warn'}"><b>${ch.ok ? 'Chain intact.' : 'Chain check failed.'}</b>${ch.ok ? '' : ' ' + esc(ch.reason || '')}</div>
      <div class="row wrap" style="margin-top:10px">
        <span class="hint">Head hash</span><code class="evidence" style="flex:1 1 240px;margin:0">${esc(head.head || '')}</code>${copyLine(head.head || '', 'Copy')}
      </div>
      <div class="row wrap" style="margin-top:10px">
        <button class="btn" data-action="ev-verify">${ic('check', 15)} Verify chain</button>
        <button class="btn primary" data-action="ev-bundle">${ic('download', 15)} Download bundle (ZIP)</button>
        <button class="btn" data-action="resp-report">${ic('report', 15)} Report draft</button>
      </div>
    </section>
    <section class="card">
      <div class="card-head"><h3>Add a note</h3></div>
      <textarea id="ev-note" class="textarea" placeholder="10:42am - disconnected the NAS from the network." spellcheck="false"></textarea>
      <div class="row wrap" style="margin-top:8px"><button class="btn" data-action="ev-note">${ic('plus', 15)} Add note</button></div>
    </section>
    <section class="card">
      <div class="card-head"><h3>Recent entries</h3><span class="hint">newest first · ${recent.length}</span></div>
      ${recent.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>#</th><th>When</th><th>Type</th><th>Source</th><th>Detail</th><th>Hash</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<div class="empty"><strong>No evidence yet</strong></div>'}
    </section>
  </div>`;
}
Sable.actions['ar-save'] = async (el) => {
  const type = el.dataset.type;
  const enabledEl = $('#ar-' + type + '-enabled'); const enforceEl = $('#ar-' + type + '-enforce');
  const enabled = !!(enabledEl && enabledEl.checked); const enforce = !!(enforceEl && enforceEl.value === '1');
  const actions = ['block_ip', 'kill_process', 'quarantine_file', 'lock_account', 'raise_alert'].filter((a) => { const c = $('#ar-' + type + '-act-' + a); return c && c.checked; });
  if (enabled && !actions.length) { toast('Pick at least one action, or leave the rule off.', 'warn'); return; }
  await busy(el, 'Saving...', async () => {
    const res = await api('/api/autoresponse/save', { method: 'POST', body: { type, enabled, enforce: enabled && enforce, actions } });
    toast(`Rule for ${type}: ${res.rule.enabled ? (res.rule.enforce ? 'on, enforced' : 'on, recommend only') : 'off'}.`, 'good');
    await respReload();
  });
};
Sable.actions['bl-add'] = async (el) => {
  const ip = (($('#bl-ip') || {}).value || '').trim();
  const reason = (($('#bl-reason') || {}).value || '').trim();
  if (!ip) { toast('Enter an IP address to block.', 'warn'); return; }
  await busy(el, 'Blocking...', async () => {
    const res = await api('/api/response/block', { method: 'POST', body: { ip, reason } });
    const fw = (res.entry && res.entry.firewall) || {};
    toast(fw.applied ? `${res.entry.ip} blocked and added to the firewall.` : `${res.entry.ip} is on the blocklist. ${fw.note || ''}`, fw.applied ? 'good' : 'warn', 6000);
    await respReload();
  });
};
Sable.actions['bl-del'] = async (el) => {
  await busy(el, 'Unblocking...', async () => {
    const res = await api('/api/response/unblock', { method: 'POST', body: { ip: el.dataset.ip } });
    const fw = res.firewall || {};
    toast(fw.applied ? `${res.removed} unblocked and firewall rule removed.` : `${res.removed} removed from the blocklist. ${fw.note || ''}`, 'good', 5200);
    await respReload();
  });
};
Sable.actions['ev-verify'] = async (el) => {
  await busy(el, 'Verifying...', async () => {
    const res = await api('/api/response/evidence/verify');
    const v = res.verify || {};
    toast(v.ok ? `Chain verified: ${v.entries} entries.` : `Chain check failed at entry ${v.broken_at}: ${v.reason || ''}`, v.ok ? 'good' : 'warn', 5600);
    await respReload();
  });
};
Sable.actions['ev-bundle'] = () => {
  const a = document.createElement('a'); a.href = '/api/response/evidence/bundle'; a.rel = 'noopener'; document.body.appendChild(a); a.click(); a.remove();
  toast('Preparing the evidence bundle...', 'info', 3200);
};
Sable.actions['ev-note'] = async (el) => {
  const ta = $('#ev-note'); const text = ta ? ta.value.trim() : '';
  if (!text) { toast('Type a note first.', 'warn'); return; }
  await busy(el, 'Adding...', async () => {
    await api('/api/response/evidence/note', { method: 'POST', body: { text } });
    toast('Note added to the evidence chain.', 'good');
    await respReload();
  });
};
Sable.actions['resp-report'] = async (el) => {
  await busy(el, 'Writing draft...', async () => {
    const res = await api('/api/australia/report-draft', { method: 'POST', body: {} });
    openModal(`<div class="modal-head"><h3>Report draft</h3><button class="icon-btn" data-action="modal-close" aria-label="Close">${ic('x', 18)}</button></div>
      <div class="modal-body"><p class="hint">Draft only. Nothing was sent.</p><pre class="report-preview">${esc(res.text || '')}</pre></div>
      <div class="modal-foot">${copyLine(res.text || '', 'Copy draft')}<button class="btn" data-action="modal-close">Close</button></div>`, 'wide');
    toast('Report draft ready.', 'good');
  });
};

/* ---------- alert modal ---------- */
function alertExtraHTML(extra) {
  if (!extra || typeof extra !== 'object') return '';
  const rows = [];
  for (const [k, v] of Object.entries(extra)) {
    if (v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length) || (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length)) continue;
    let val = Array.isArray(v) ? v.join(', ') : (typeof v === 'object' ? JSON.stringify(v) : String(v));
    if (val.length > 600) val = val.slice(0, 600) + '…';
    rows.push(`<div><span>${esc(k.replace(/_/g, ' '))}</span><strong>${esc(val)}</strong></div>`);
  }
  if (!rows.length) return '';
  return `<div class="meta-grid" style="margin-top:4px">${rows.slice(0, 9).join('')}</div>`;
}
function alertMarkdown(a) {
  const lines = [`# ${a.title}`, '', `- Severity: ${a.severity}`, `- Status: ${a.status}`, `- Module: ${a.module}`, `- Source: ${a.source || 'Sable'}`, `- First seen: ${a.created_at}`, `- Last seen: ${a.updated_at}`, `- Times seen: ${a.hits}`];
  if (a.mitre) lines.push(`- MITRE ATT&CK: ${a.mitre}`);
  if (a.summary) lines.push('', '## Summary', '', a.summary);
  if (a.evidence) lines.push('', '## Evidence', '', '```', a.evidence, '```');
  if (a.details && a.details.advice) lines.push('', '## What to do', '', a.details.advice);
  if (a.details && a.details.extra && Object.keys(a.details.extra).length) lines.push('', '## Details', '', '```json', JSON.stringify(a.details.extra, null, 2), '```');
  const notes = (a.details && a.details.notes) || [];
  if (notes.length) lines.push('', '## Analyst notes', '', ...notes.map((n) => '- ' + (n.text || n)));
  if (a.explain) lines.push('', '## Local AI explanation', '', a.explain);
  return lines.join('\n');
}
function renderAlertModal(a) {
  const advice = a.details && a.details.advice ? a.details.advice : '';
  const extra = a.details && a.details.extra ? a.details.extra : null;
  const notes = (a.details && a.details.notes) || [];
  const canRe = a.explain ? 'Explain again' : 'Explain';
  const html = `
    <div class="modal-head">${sevBadge(a.severity)} ${statusPill(a.status)}<h3>${esc(a.title)}</h3><button class="icon-btn" data-action="modal-close" aria-label="Close">${ic('x')}</button></div>
    <div class="modal-body">
      <div class="meta-grid">
        <div><span>Module</span><strong>${esc(a.module)}</strong></div>
        <div><span>Source</span><strong>${esc(a.source || 'Sable')}</strong></div>
        <div><span>MITRE ATT&amp;CK</span><strong>${esc(a.mitre || '—')}</strong></div>
        <div><span>First seen</span><strong>${absTime(a.created_at)}</strong></div>
        <div><span>Last seen</span><strong>${absTime(a.updated_at)}</strong></div>
        <div><span>Times seen</span><strong>${a.hits}</strong></div>
      </div>
      ${a.summary ? `<p class="modal-summary">${esc(a.summary)}</p>` : ''}
      ${a.evidence ? `<div class="label">Evidence</div><pre class="evidence-block">${esc(a.evidence)}</pre>` : ''}
      ${advice ? `<div class="note"><b>What to do:</b> ${esc(advice)}</div>` : ''}
      ${alertExtraHTML(extra)}
      <div class="explain-box" id="explain-box">
        <div class="row between"><div class="label">Explanation</div>${a.explain ? `<span class="tag">${esc(a.explain_model || 'explainer')}</span>` : ''}</div>
        ${a.explain ? `<div class="explain-text">${esc(a.explain)}</div>` : `<p class="muted small" style="margin:6px 0 10px">Not explained yet.</p>`}
        <div class="row wrap">
          <button class="btn sm primary" data-action="alert-explain" data-id="${a.id}" data-offline="0">${ic('sparkles', 15)} ${canRe}</button>
          <button class="btn sm ghost" data-action="alert-explain" data-id="${a.id}" data-offline="1" title="Built-in explainer, no local model">Offline explainer</button>
        </div>
      </div>
      <div class="explain-box">
        <div class="label">Analyst notes</div>
        ${notes.length ? `<div class="explain-text">${notes.map((n) => `• ${esc(n.text || n)}`).join('\n')}</div>` : `<p class="muted small" style="margin:6px 0 8px">No notes yet.</p>`}
        <div class="input-row"><input class="input" id="alert-note-input" placeholder="Add a note..." maxlength="500"><button class="btn sm" data-action="alert-note" data-id="${a.id}">Add note</button></div>
      </div>
    </div>
    <div class="modal-foot">
      ${a.status === 'open' ? `<button class="btn sm" data-action="alert-status" data-id="${a.id}" data-status="ack">Acknowledge</button>` : ''}
      ${a.status !== 'resolved' ? `<button class="btn sm" data-action="alert-status" data-id="${a.id}" data-status="resolved">${ic('check', 15)} Resolve</button>` : `<button class="btn sm" data-action="alert-status" data-id="${a.id}" data-status="open">Reopen</button>`}
      <span class="spacer"></span>
      <button class="btn sm ghost" data-action="alert-copy" data-id="${a.id}">${ic('copy', 15)} Copy as Markdown</button>
    </div>`;
  openModal(html);
}
async function openAlertModal(id) {
  const a = await api('/api/alerts/' + id);
  $state.alertOpen = a;
  renderAlertModal(a);
}
function afterAlertChange(a) {
  $state.alertOpen = a;
  renderAlertModal(a);
  refreshStatus();
  if ($state.page === 'alerts' && ($state.alertsTab || 'alerts') === 'alerts') loadAlerts().catch(() => {});
  else if ($state.page === 'alerts') respReload().catch(() => {});
}
Sable.actions['alert-open'] = async (el) => { await openAlertModal(Number(el.dataset.id)); };
Sable.actions['alert-status'] = async (el) => {
  const id = Number(el.dataset.id), status = el.dataset.status;
  await busy(el, 'Saving...', async () => {
    const res = await api('/api/alerts/' + id + '/status', { method: 'POST', body: { status } });
    toast('Alert marked ' + status + '.', 'good');
    afterAlertChange(res.alert);
  });
};
Sable.actions['alert-note'] = async (el) => {
  const id = Number(el.dataset.id); const input = $('#alert-note-input'); const text = input ? input.value.trim() : '';
  if (!text) { toast('Type a note first.', 'warn'); return; }
  await busy(el, 'Saving...', async () => {
    const res = await api('/api/alerts/' + id + '/note', { method: 'POST', body: { text } });
    toast('Note saved.', 'good');
    afterAlertChange(res.alert);
  });
};
Sable.actions['alert-copy'] = async () => { if ($state.alertOpen) await copyText(alertMarkdown($state.alertOpen)); };
Sable.actions['alert-explain'] = async (el) => {
  const id = Number(el.dataset.id), offline = el.dataset.offline === '1';
  await busy(el, offline ? 'Explaining offline...' : 'Thinking locally...', async () => {
    const res = await api('/api/alerts/' + id + '/explain', { method: 'POST', body: { offline } });
    if (res.explanation && res.explanation.note) toast(res.explanation.note, 'info', 5200);
    else toast('Explanation saved.', 'good');
    afterAlertChange(res.alert);
  });
};
