'use strict';
/* Sable 2.0 frontend: Australia page and AI Agent page. */
$state.au = $state.au || { data: null, tab: 'guides', draft: null, form: { victim_name: '', state: '', incident_type: '', notes: '' } };
$state.ag = $state.ag || { status: null, latest: null };

/* ================= AUSTRALIA ================= */
const AU_TABS = [['guides', 'Guides & contacts'], ['privacy', 'Leaked data privacy'], ['context', 'Threat context & incidents'], ['draft', 'Report draft'], ['police', 'State police']];
const AU_RISK = { critical: 'sev-critical', high: 'sev-high', medium: 'sev-medium', low: 'sev-low' };

async function showAustralia(view) {
  const s = $state.au;
  s.data = await api('/api/australia/overview');
  renderAustralia(view);
}
Sable.pages.australia = { title: 'Australia', subtitle: 'ReportCyber, IDCARE, Scamwatch and local incidents', show: showAustralia };

function renderAustralia(view) {
  const s = $state.au; const d = s.data || {};
  view.innerHTML = `<div class="page-stack">
    <section class="hero card risk-quiet">
      <div class="hero-main"><div class="eyebrow">Australia · checked December 2026</div><h2>Scam, breach and identity help</h2></div>
      <div class="hero-actions"><button class="btn primary" data-action="au-tab" data-tab="draft">${ic('report', 16)} Draft a report</button><a class="btn" href="https://www.cyber.gov.au/report-and-recover/report" target="_blank" rel="noopener noreferrer">${ic('external', 15)} Open ReportCyber</a></div>
    </section>
    <section class="card pad-sm">
      <div class="row wrap"><span class="eyebrow" style="margin:0">Emergency &amp; hotlines</span>${(d.emergency || []).map((e) => `<span class="chip" title="${esc(e.note || '')}"><b>${esc(e.label)}:</b> ${esc(e.number)}</span>`).join('')}</div>
    </section>
    <div class="tabs" role="tablist" aria-label="Australian help">${AU_TABS.map(([id, label]) => `<button class="tab${s.tab === id ? ' active' : ''}" role="tab" aria-selected="${s.tab === id}" data-action="au-tab" data-tab="${id}">${esc(label)}</button>`).join('')}</div>
    <div id="au-panel">${auPanelHTML()}</div>
  </div>`;
}
Sable.actions['au-tab'] = (el) => {
  const s = $state.au; auReadForm(); s.tab = el.dataset.tab || 'guides';
  $$('.tab[data-action="au-tab"]').forEach((b) => { const on = b.dataset.tab === s.tab; b.classList.toggle('active', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); });
  const panel = $('#au-panel'); if (panel) panel.innerHTML = auPanelHTML();
};
function auReadForm() {
  const f = $state.au.form;
  const v = $('#au-victim'), st = $('#au-state'), ty = $('#au-type'), nt = $('#au-notes');
  if (v) f.victim_name = v.value; if (st) f.state = st.value; if (ty) f.incident_type = ty.value; if (nt) f.notes = nt.value;
}
function auPanelHTML() {
  const s = $state.au; const d = s.data || {};
  if (s.tab === 'privacy') return auPrivacyHTML(d);
  if (s.tab === 'context') return auContextHTML(d);
  if (s.tab === 'draft') return auDraftHTML(d);
  if (s.tab === 'police') return auPoliceHTML(d);
  return auGuidesHTML(d);
}
function auContactButtons(ids, cmap) {
  return (ids || []).map((id) => cmap[id]).filter(Boolean).map((c) => `<a class="btn sm ghost" href="${esc(c.url)}" target="_blank" rel="noopener noreferrer">${ic('external', 13)} ${esc(c.name)}</a>${c.phone ? `<span class="tag">${esc(c.phone)}</span>` : ''}`).join(' ');
}
function auGuidesHTML(d) {
  const cmap = {}; (d.contacts || []).forEach((c) => { cmap[c.id] = c; });
  const guides = (d.guides || []).map((g) => `<section class="card">
    <div class="card-head"><h3>${esc(g.title)}</h3></div>
    ${g.who ? `<p class="muted small">${esc(g.who)}</p>` : ''}
    <ol class="small" style="margin:8px 0 0;padding-left:20px;line-height:1.7">${(g.steps || []).map((x) => `<li>${esc(x)}</li>`).join('')}</ol>
    <div class="row wrap" style="margin-top:10px">${auContactButtons(g.links, cmap)}</div>
  </section>`).join('');
  const contacts = (d.contacts || []).map((c) => `<section class="card">
    <div class="card-head"><h3>${esc(c.name)}</h3><span class="tag">${esc(c.kind || 'contact')}</span>${c.phone ? `<span class="tag">${esc(c.phone)}</span>` : ''}${c.hours ? `<span class="tag">${esc(c.hours)}</span>` : ''}</div>
    <p class="small">${esc(c.what || '')}</p>
    ${c.when ? `<p class="small muted" style="margin-top:4px"><b>When:</b> ${esc(c.when)}</p>` : ''}
    ${c.note ? `<div class="note warn" style="margin-top:6px">${esc(c.note)}</div>` : ''}
    ${(c.tips || []).length ? `<ul class="small muted" style="margin:8px 0 0;padding-left:18px;line-height:1.65">${c.tips.map((t) => `<li>${esc(t)}</li>`).join('')}</ul>` : ''}
    <div class="row wrap" style="margin-top:10px">
      <a class="btn sm" href="${esc(c.url)}" target="_blank" rel="noopener noreferrer">${ic('external', 14)} ${esc(c.kind === 'alerts' ? 'Open ACSC / ASD' : c.kind === 'support' ? 'Open ' + c.name : 'Open report page')}</a>
      ${c.alt_url ? `<a class="btn sm ghost" href="${esc(c.alt_url)}" target="_blank" rel="noopener noreferrer">Alternate page ${ic('external', 12)}</a>` : ''}
      ${c.phone ? `<a class="btn sm ghost" href="tel:${esc(String(c.phone).replace(/[^0-9+]/g, ''))}">${ic('pin', 13)} Call ${esc(c.phone)}</a>` : ''}
      ${c.small_business_phone ? `<span class="tag">Small business: ${esc(c.small_business_phone)}</span>` : ''}
      ${c.email ? `<span class="tag">${esc(c.email)}</span>${copyLine(c.email, 'Copy email')}` : ''}
      ${c.rss ? `<span class="hint">ACSC RSS: <span class="mono">${esc(c.rss)}</span></span>` : ''}
    </div>
  </section>`).join('');
  return `<div class="stack">
    <div class="eyebrow" style="margin-bottom:-4px">What to do, step by step</div>
    ${guides}
    <div class="eyebrow" style="margin-top:8px;margin-bottom:-4px">One-click contacts</div>
    <div class="two-col">${contacts}</div>
  </div>`;
}
function auPrivacyHTML(d) {
  const p = d.privacy || {};
  const types = (p.data_types || []).map((t) => `<div class="panel-box" style="margin-top:10px">
    <div class="row wrap"><b>${esc(t.label)}</b><span class="badge ${AU_RISK[t.risk] || 'muted'}">${esc(t.risk)} risk</span></div>
    <p class="small" style="margin-top:4px">${esc(t.why || '')}</p>
    <ul class="small muted" style="margin:6px 0 0;padding-left:18px;line-height:1.65">${(t.actions || []).map((a) => `<li>${esc(a)}</li>`).join('')}</ul>
  </div>`).join('');
  return `<div class="two-col wide-left">
    <section class="card">
      <div class="card-head"><h3>Privacy guidance for leaked data</h3><span class="tag">${(p.data_types || []).length} data types</span></div>
      ${types}
    </section>
    <div class="stack">
      <section class="card"><h3>General rules that help most</h3><ul class="small muted" style="margin:8px 0 0;padding-left:18px;line-height:1.7">${(p.general || []).map((x) => `<li>${esc(x)}</li>`).join('')}</ul></section>
      <section class="card"><h3>Where to get help</h3><p class="hint" style="margin-top:6px">IDCARE 1800 595 160 · Scamwatch · ReportCyber</p><div class="row wrap" style="margin-top:8px"><button class="btn sm" data-action="au-tab" data-tab="guides">${ic('pin', 14)} Open guides</button></div></section>
    </div>
  </div>`;
}
function auContextHTML(d) {
  const facts = ((d.context || {}).facts || []);
  const wool = facts.find((f) => f.id === 'woolworths-2026');
  const others = facts.filter((f) => f.id !== 'woolworths-2026');
  const live = d.live || {};
  const evs = (live.events || []).map((e) => `<div class="alert-row" style="cursor:default">
      ${sevBadge(e.severity)}
      <span class="alert-row-main"><span class="alert-row-title">${esc(e.title)}</span><span class="alert-row-meta">${esc(e.source_name || 'feed')} · ${fmtRel(e.published)}${e.url ? ' · ' : ''}${e.url ? `<a href="${esc(e.url)}" target="_blank" rel="noopener noreferrer">Open source ${ic('external', 11)}</a>` : ''}</span></span>
    </div>`).join('');
  const woolHtml = wool ? `<section class="card">
    <div class="card-head"><h3>${esc(wool.title)}</h3><span class="tag">${esc(wool.date || '')}</span><span class="tag violet">Australia</span></div>
    <p class="small" style="margin-top:4px">${esc(wool.summary || '')}</p>
    <ul class="small" style="margin:8px 0 0;padding-left:18px;line-height:1.7">${(wool.points || []).map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
    ${(wool.advice || []).length ? `<div class="note" style="margin-top:8px"><b>What members should do:</b><ul style="margin:4px 0 0;padding-left:18px">${wool.advice.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
    <div class="eyebrow" style="margin-top:12px">Sources</div>
    <ul class="small muted" style="margin:6px 0 0;padding-left:18px;line-height:1.7">${(wool.sources || []).map((s) => `<li><a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.label)}</a></li>`).join('')}</ul>
  </section>` : '';
  const othersHtml = others.map((f) => `<details class="fold"><summary><b>${esc(f.title)}</b> <span class="hint">${esc(f.date || '')}</span></summary>
      <p class="small" style="margin-top:6px">${esc(f.summary || '')}</p>
      <ul class="small muted" style="margin:6px 0 0;padding-left:18px;line-height:1.65">${(f.points || []).map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
      ${(f.sources || []).length ? `<div class="row wrap" style="margin-top:6px">${f.sources.map((s) => `<a class="btn sm ghost" href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.label)} ${ic('external', 12)}</a>`).join('')}</div>` : ''}
    </details>`).join('');
  return `<div class="two-col wide-left">
    <div class="stack">
      ${woolHtml}
      <section class="card">
        <div class="card-head"><h3>Australian items from your threat feeds</h3><span class="tag">${(live.events || []).length} item(s)</span><span class="spacer"></span><button class="btn sm" data-action="intel-refresh">${ic('refresh', 14)} Refresh intel</button></div>
        ${evs ? `<div class="list-rows">${evs}</div>` : '<div class="empty"><strong>No Australian items cached yet</strong></div>'}
      </section>
      <section class="card"><div class="card-head"><h3>Australian context</h3></div>${othersHtml}</section>
    </div>
    <div class="stack">
      <section class="card"><h3>Local incidents on the map</h3><div class="row wrap" style="margin-top:8px"><button class="btn sm" data-action="goto" data-goto="map">${ic('globe', 14)} Open Threat Map</button></div></section>
      <section class="card"><h3>Active alerts on this device</h3>${((live.alerts || []).length ? `<div class="list-rows">${(live.alerts || []).map((a) => `<button class="alert-row" data-action="alert-open" data-id="${a.id}">${sevBadge(a.severity)}<span class="alert-row-main"><span class="alert-row-title">${esc(a.title)}</span><span class="alert-row-meta">${esc(a.module)} · ${fmtRel(a.created_at)}</span></span></button>`).join('')}</div>` : '<p class="muted small">No active alerts.</p>')}</section>
    </div>
  </div>`;
}
function auDraftHTML(d) {
  const s = $state.au; const f = s.form;
  const states = ['NSW', 'VIC', 'QLD', 'WA', 'SA', 'TAS', 'NT', 'ACT'];
  return `<div class="two-col wide-left">
    <section class="card">
      <div class="card-head"><h3>One-click report draft</h3><span class="tag">Draft only - nothing is sent</span></div>
      <div class="row wrap" style="margin-top:10px">
        <div class="field" style="flex:1 1 200px"><label for="au-victim">Your name or business name</label><input class="input" id="au-victim" value="${esc(f.victim_name)}" placeholder="Optional"></div>
        <div class="field" style="flex:1 1 140px"><label for="au-state">State or territory</label><select class="select" id="au-state"><option value="">Choose...</option>${states.map((x) => `<option value="${x}"${f.state === x ? ' selected' : ''}>${x}</option>`).join('')}</select></div>
      </div>
      <div class="field" style="margin-top:8px"><label for="au-type">Type of incident</label><input class="input" id="au-type" value="${esc(f.incident_type)}" placeholder="e.g. Data leak, scam message"></div>
      <div class="field" style="margin-top:8px"><label for="au-notes">What happened (your own words)</label><textarea class="textarea" id="au-notes" placeholder="What happened">${esc(f.notes)}</textarea></div>
      <div class="row wrap" style="margin-top:10px"><button class="btn primary" data-action="au-draft">${ic('report', 16)} Create report draft</button></div>
    </section>
    <section class="card" id="au-draft-result">${s.draft ? renderAuDraft(s.draft) : '<div class="empty"><strong>No draft yet</strong></div>'}</section>
  </div>`;
}
function renderAuDraft(res) {
  return `<div class="card-head"><h3>Your draft</h3><span class="tag">${res.chars || 0} chars</span></div>
    ${copyLine(res.text || '', 'Copy draft')}
    <pre class="report-preview" style="margin-top:8px">${esc(res.text || '')}</pre>`;
}
Sable.actions['au-draft'] = async (el) => {
  auReadForm(); const f = $state.au.form;
  await busy(el, 'Writing draft...', async () => {
    const res = await api('/api/australia/report-draft', { method: 'POST', body: f });
    $state.au.draft = res;
    const box = $('#au-draft-result'); if (box) box.innerHTML = renderAuDraft(res);
    toast('Report draft ready. Copy it into ReportCyber or give it to police.', 'good', 4600);
  });
};
function auPoliceHTML(d) {
  const rows = (d.police || []).map((p) => `<tr><td><b>${esc(p.state)}</b></td><td>${esc(p.name)}</td><td><a href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">${esc(p.url)} ${ic('external', 12)}</a></td></tr>`).join('');
  return `<div class="stack">
    <section class="card">
      <div class="card-head"><h3>State and territory police</h3><span class="tag">Non-emergency 131 444 · Emergency 000</span></div>
      <div class="table-wrap" style="margin-top:8px"><table class="table"><thead><tr><th>State / territory</th><th>Police service</th><th>Link</th></tr></thead><tbody>${rows}</tbody></table></div>
    </section>
    <section class="card"><h3>Emergency and support numbers</h3><div class="chips" style="margin-top:6px">${(d.emergency || []).map((e) => `<span class="chip" title="${esc(e.note || '')}"><b>${esc(e.label)}:</b> ${esc(e.number)}</span>`).join('')}</div></section>
  </div>`;
}

/* ================= AI AGENT ================= */
async function showAgent(view) {
  $state.ag.status = await api('/api/agent/status');
  if ($state.ag.status.latest) $state.ag.latest = $state.ag.status.latest;
  renderAgentShell(view);
}
Sable.pages.agent = { title: 'AI Agent', subtitle: 'Log watch and alert briefings', show: showAgent };

async function agReload() {
  $state.ag.status = await api('/api/agent/status');
  const v = $('#view'); if ($state.page === 'agent' && v) renderAgentShell(v);
}
function renderAgentShell(view) {
  const s = $state.ag; const st = s.status || {}; const state = st.state || {}; const lai = st.local_ai || {};
  const brief = s.latest || st.latest;
  view.innerHTML = `<div class="page-stack">
    <section class="card">
      <div class="card-head"><h3>${ic('bot', 18)} AI Agent</h3><span class="tag">${lai.online ? 'Local AI available' : 'Offline mode'}</span><span class="tag">${state.enabled ? 'Watch ON' : 'Watch off'}</span></div>
      <div class="row wrap" style="margin-top:10px">
        <button class="btn primary" data-action="ag-run" data-llm="0">${ic('play', 15)} Run briefing now (offline)</button>
        <button class="btn" data-action="ag-run" data-llm="1">${ic('sparkles', 15)} Run with local AI${lai.online ? '' : ' (falls back offline)'}</button>
        <span class="hint">Last run: ${state.last_run ? fmtRel(state.last_run) : 'never'}${state.last_mode ? ' · ' + esc(state.last_mode) : ''}</span>
      </div>
      <div id="ag-result" style="margin-top:12px">${brief ? renderBriefing(brief) : '<div class="empty"><strong>No briefing yet</strong></div>'}</div>
    </section>
    <div class="two-col">
      <section class="card">
        <div class="card-head"><h3>Watch log files</h3><span class="muted small">Off by default</span></div>
        <textarea id="ag-paths" class="textarea" spellcheck="false" placeholder="/var/log/auth.log&#10;/var/log/nginx/access.log">${esc((state.paths || []).join('\n'))}</textarea>
        <div class="row wrap" style="margin-top:10px"><label class="check"><input type="checkbox" id="ag-enabled"${state.enabled ? ' checked' : ''}> Enable background watch</label><button class="btn" data-action="ag-watch">${ic('check', 15)} Save watch settings</button></div>
      </section>
      <section class="card">
        <div class="card-head"><h3>Past briefings</h3><span class="muted small">${(st.briefings || []).length} saved</span></div>
        ${(st.briefings || []).length ? `<div class="list-rows">${st.briefings.map((b) => `<button class="alert-row" data-action="ag-show" data-id="${esc(b.id)}"><span class="tag">${esc(b.mode === 'local_ai' ? 'local AI' : 'offline')}</span><span class="alert-row-main"><span class="alert-row-title">${esc(b.headline || 'Briefing')}</span><span class="alert-row-meta">${fmtRel(b.created_at)} · ${esc(b.model || '')}</span></span></button>`).join('')}</div>` : '<div class="empty"><strong>No saved briefings</strong></div>'}
      </section>
    </div>
  </div>`;
}
function renderBriefing(b) {
  const tr = b.triage || [];
  return `<div class="row wrap"><span class="tag">${esc(b.model || '')}</span><span class="tag">${b.mode === 'local_ai' ? 'Local AI polished' : 'Offline analyst'}</span><span class="tag">${absTime(b.created_at)}</span>${b.llm_note ? `<span class="tag violet">${esc(b.llm_note)}</span>` : ''}</div>
    <p class="summary-line" style="margin-top:8px"><strong>${esc(b.headline || '')}</strong></p>
    ${tr.length ? tr.map((t) => `<div class="finding sev-${esc(t.severity || 'info')}">
      <div class="finding-head"><span class="tag">#${t.rank}</span>${sevBadge(t.severity)} <strong>${esc(t.title)}</strong><button class="tag" data-action="alert-open" data-id="${esc(t.alert_id)}" title="Open this alert">alert #${esc(t.alert_id)}</button><span class="tag">${esc(t.category || '')}</span></div>
      <p><b>What it means:</b> ${esc(t.what || '')}</p>
      <p><b>Why it matters:</b> ${esc(t.why || '')}</p>
      <ol class="small" style="margin:6px 0 0;padding-left:18px;line-height:1.6">${(t.steps || []).map((x) => `<li>${esc(x)}</li>`).join('')}</ol>
    </div>`).join('') : '<div class="note good">No open alerts right now.</div>'}
    ${(b.watch || []).length ? `<div class="note" style="margin-top:8px"><b>Watched files</b><ul style="margin:4px 0 0;padding-left:18px">${b.watch.map((w) => `<li><span class="mono">${esc(w.path)}</span> — ${esc(w.note || '')}</li>`).join('')}</ul></div>` : ''}
    ${((b.intel && b.intel.top) || []).length ? `<div class="note" style="margin-top:8px"><b>Live threat context</b><ul style="margin:4px 0 0;padding-left:18px">${b.intel.top.map((e) => `<li>${esc(e.title)} <span class="hint">(${esc(e.source || 'feed')})</span></li>`).join('')}</ul></div>` : ''}
    <details class="fold" style="margin-top:8px"><summary>Full briefing text (${esc(String(b.text || '').length)} chars)</summary><pre class="report-preview">${esc(b.text || '')}</pre>${copyLine(b.text || '', 'Copy briefing')}</details>
`;
}
Sable.actions['ag-run'] = async (el) => {
  const useLlm = el.dataset.llm === '1';
  await busy(el, useLlm ? 'Asking local AI...' : 'Reading alerts...', async () => {
    const res = await api('/api/agent/run', { method: 'POST', body: { use_llm: useLlm } });
    const b = res.briefing;
    if (b) { $state.ag.latest = b; $state.ag.status = { ...($state.ag.status || {}), state: res.state || ($state.ag.status || {}).state, briefings: res.briefings || ($state.ag.status || {}).briefings, latest: b }; }
    const box = $('#ag-result'); if (box && b) box.innerHTML = renderBriefing(b);
    if (b) toast(b.mode === 'local_ai' ? 'Briefing polished by your local model.' : ('Offline briefing ready.' + (b.llm_note ? ' ' + b.llm_note : '')), b.llm_note && useLlm ? 'warn' : 'good', 5200);
    await agReload();
    refreshStatus();
  });
};
Sable.actions['ag-watch'] = async (el) => {
  const lines = (($('#ag-paths') || {}).value || '').split('\n').map((x) => x.trim()).filter(Boolean);
  const enabled = !!($('#ag-enabled') || {}).checked;
  if (enabled && !lines.length) { toast('Add at least one log file path before turning the watch on.', 'warn'); return; }
  await busy(el, 'Saving...', async () => {
    const res = await api('/api/agent/watch', { method: 'POST', body: { enabled, paths: lines } });
    toast(res.note || 'Watch settings saved.', 'good', 4600);
    await agReload();
  });
};
Sable.actions['ag-show'] = (el) => {
  const st = $state.ag.status || {}; const b = (st.briefings || []).find((x) => String(x.id) === String(el.dataset.id));
  if (!b) { toast('Briefing not found. Run a new one.', 'warn'); return; }
  openModal(`<div class="modal-head"><h3>${esc(b.headline || 'Briefing')}</h3><button class="icon-btn" data-action="modal-close" aria-label="Close">${ic('x', 18)}</button></div>
    <div class="modal-body"><div class="row wrap" style="margin-bottom:8px"><span class="tag">${esc(b.model || '')}</span><span class="tag">${b.mode === 'local_ai' ? 'Local AI polished' : 'Offline analyst'}</span><span class="tag">${absTime(b.created_at)}</span></div><pre class="report-preview">${esc(b.text || '')}</pre></div>
    <div class="modal-foot">${copyLine(b.text || '', 'Copy briefing')}<button class="btn" data-action="modal-close">Close</button></div>`, 'wide');
};
