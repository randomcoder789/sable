// Sable 2.3.0 - Bug Bounty page: scoped, read-only hunting on HackerOne and Bugcrowd, deep hunts and the agent swarm. Drafts only; nothing is submitted.
const BOUNTY_PLATS = [['hackerone', 'HackerOne'], ['bugcrowd', 'Bugcrowd']];
const PLAT_LABEL = { hackerone: 'HackerOne', bugcrowd: 'Bugcrowd', custom: 'Custom' };
const BOUNTY_SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const STATUS_OPTS = [['open', 'Open'], ['verified', 'Verified'], ['reported', 'Reported'], ['dismissed', 'Dismissed']];

function bState() {
  if (!$state.bounty) {
    $state.bounty = {
      tab: 'hunter', platform: 'hackerone', handle: '', lastByPlat: {}, program: null, overview: null,
      programs: [], progQ: '', progPlatform: '',
      findings: null, findingStatus: 'active',
      checks: null, extra: '', targets: null, targetKey: '', scopeInput: '', scopeTest: null,
      lastScan: null, crowdstream: null, crowdLoading: false,
      deep: null, deepPlan: null, deepClasses: null,
      draftFormat: 'hackerone', modal: null
    };
  }
  return $state.bounty;
}
function pLabel(pid) { return PLAT_LABEL[pid] || (pid ? pid.charAt(0).toUpperCase() + pid.slice(1) : 'Program'); }
function sevBadge(sev) { const s = BOUNTY_SEV_ORDER.indexOf(sev) >= 0 ? sev : 'info'; return `<span class="badge sev-${s}">${esc(s)}</span>`; }
function statusBadge(st) {
  if (st === 'verified') return '<span class="badge good">verified</span>';
  if (st === 'reported') return '<span class="tag violet">reported</span>';
  if (st === 'dismissed') return '<span class="badge muted">dismissed</span>';
  return '<span class="badge warn">open</span>';
}
function money(rr) {
  if (!rr) return '';
  const cur = rr.currency || 'USD';
  const sym = cur === 'USD' ? '$' : '';
  const n = (v) => sym + Number(v).toLocaleString('en-US') + (sym ? '' : ' ' + cur);
  if (rr.min && rr.max) return n(rr.min) + '–' + n(rr.max);
  if (rr.max) return 'Up to ' + n(rr.max);
  if (rr.min) return 'From ' + n(rr.min);
  return '';
}
function progKey(p) { return p ? p.platform + '/' + p.handle : ''; }
function allCheckIds() { const ov = bState().overview || {}; return (ov.checks || []).map((c) => c.id); }
function enabledChecks() { const st = bState(); return st.checks || allCheckIds(); }
function schedLabel(m) {
  const s = (bState().overview && bState().overview.schedules) || [[0, 'Off']];
  const f = s.find((o) => Number(o[0]) === Number(m));
  return f ? f[1] : 'Off';
}
function sourceLabel(s) {
  const map = { api: 'Platform API', public: 'Public list', import: 'Import', custom: 'Import' };
  const raw = String(s || 'unknown');
  return map[raw] || raw.replace(/[-_]/g, ' ');
}

// ---------------- data ----------------
async function refreshOverview() {
  try { bState().overview = await api('/api/bounty/overview'); } catch (e) { /* keep the old data */ }
}
async function refreshPrograms() {
  try { const res = await api('/api/bounty/programs?limit=2000'); bState().programs = res.items || []; } catch (e) { /* keep the old data */ }
}
async function ensureFindings() {
  const st = bState();
  try {
    const res = await api('/api/bounty/findings?status=' + encodeURIComponent(st.findingStatus || 'active'));
    st.findings = res;
  } catch (e) {
    st.findings = { items: [], total: 0, counts: null };
    toast(e.message || String(e), 'error');
  }
}
async function ensureCrowdstream() {
  const st = bState();
  if (st.crowdLoading) return;
  st.crowdLoading = true;
  renderBounty();
  try { st.crowdstream = await api('/api/bounty/crowdstream'); }
  catch (e) { st.crowdstream = { items: [], error: e.message || String(e) }; }
  st.crowdLoading = false;
  renderBounty();
}
async function bountyLoadCurrent(render = true) {
  const st = bState();
  if (!st.handle) { st.program = null; if (render) renderBounty(); return; }
  try {
    st.program = await api('/api/bounty/program?platform=' + encodeURIComponent(st.platform) + '&handle=' + encodeURIComponent(st.handle));
    const key = progKey(st.program);
    if (st.targetKey !== key) {
      st.targetKey = key; st.targets = null; st.extra = ''; st.scopeTest = null; st.scopeInput = '';
      if (st.lastScan && st.lastScan._key !== key) st.lastScan = null;
    }
    if (st.lastScan) st.lastScan._key = key;
  } catch (e) { st.program = null; }
  if (render) renderBounty();
}
async function selectProgram(platform, handle) {
  const st = bState();
  st.platform = platform; st.handle = handle; st.program = null; st.targets = null; st.targetKey = ''; st.lastScan = null; st.scopeTest = null;
  if (st.tab === 'findings') st.tab = 'hunter';
  await bountyLoadCurrent(false);
  renderBounty();
}

// ---------------- page ----------------
async function showBounty(view) {
  const st = bState();
  view.innerHTML = `<div id="bounty-root"><div class="loading"><span class="spinner"></span> Loading Bug Bounty...</div></div>`;
  view.onchange = bountyOnChange;
  view.oninput = bountyOnInput;
  view.onkeydown = bountyOnKey;
  try {
    const [ov, progs] = await Promise.all([api('/api/bounty/overview'), api('/api/bounty/programs?limit=2000')]);
    st.overview = ov;
    st.programs = progs.items || [];
    if (!st.handle) {
      const pick = st.programs.find((p) => p.platform === st.platform && p.confirmed_at) || st.programs.find((p) => p.platform === st.platform && p.loaded) || st.programs.find((p) => p.platform === st.platform) || st.programs[0];
      if (pick) { st.platform = pick.platform; st.handle = pick.handle; }
    }
    await bountyLoadCurrent(false);
  } catch (e) {
    const r = $('#bounty-root'); if (r) r.innerHTML = errBox(e);
    return;
  }
  renderBounty();
  if (st.tab === 'findings') { ensureFindings().then(renderBounty); }
  if (st.tab === 'programs' && !st.crowdstream) ensureCrowdstream();
  if (st.tab === 'hunter') ensureFindings();
  if (st.tab === 'swarm' && typeof SwarmUI !== 'undefined') SwarmUI.begin();
}

function renderBounty() {
  const root = $('#bounty-root'); if (!root) return;
  const st = bState();
  let body;
  if (st.tab === 'findings') body = findingsHTML();
  else if (st.tab === 'programs') body = programsHTML();
  else if (st.tab === 'deep') body = deepHTML();
  else if (st.tab === 'swarm') body = (typeof swarmHTML === 'function' ? swarmHTML(st) : '');
  else body = hunterHTML();
  root.innerHTML = `<div class="page-stack">${bountyHeroHTML()}${tabsHTML()}${body}</div>`;
}

function programOptions() {
  const st = bState();
  const cur = st.platform + '/' + st.handle;
  let out = '';
  for (const [pid, label] of [['hackerone', 'HackerOne'], ['bugcrowd', 'Bugcrowd'], ['custom', 'Custom']]) {
    const items = st.programs.filter((p) => p.platform === pid);
    if (!items.length) continue;
    out += `<optgroup label="${esc(label)} (${items.length})">` + items.map((p) => {
      const marks = (p.confirmed_at ? ' ✓' : '') + (p.loaded ? '' : ' ·');
      const val = p.platform + '/' + p.handle;
      return `<option value="${esc(val)}"${val === cur ? ' selected' : ''}>${esc(p.name || p.handle)}${marks}</option>`;
    }).join('') + '</optgroup>';
  }
  if (st.handle && !st.programs.some((p) => p.platform === st.platform && p.handle === st.handle)) {
    out += `<optgroup label="Current"><option value="${esc(cur)}" selected>${esc((st.program && st.program.name) || st.handle)}</option></optgroup>`;
  }
  if (!out) out = '<option value="">No programs yet.</option>';
  return out;
}

function bountyHeroHTML() {
  const st = bState();
  const p = st.program;
  return `<section class="hero card">
    <div class="hero-main">
      <div class="row wrap" style="gap:8px;align-items:center">
        <label class="label" for="bounty-program">Program</label>
        <div class="seg">${BOUNTY_PLATS.map(([id, label]) => `<button type="button" class="${st.platform === id ? 'on' : ''}" data-action="bounty-platform" data-platform="${id}">${label}</button>`).join('')}</div>
        ${p && p.url ? `<a class="btn sm ghost" href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">${ic('external', 14)} Program page</a>` : ''}
      </div>
      <div class="row wrap" style="margin-top:8px">
        <select class="select" id="bounty-program" data-change="bounty-program" aria-label="Program" style="flex:1 1 280px;max-width:560px">${programOptions()}</select>
      </div>
    </div>
    <div class="hero-actions">
      ${st.platform === 'custom' ? `<button class="btn" data-action="bounty-tab" data-tab="programs">${ic('plus', 15)} Import scope</button>` : `<button class="btn" data-action="bounty-sync" data-platform="${esc(st.platform)}">${ic('refresh', 15)} Sync ${esc(pLabel(st.platform))}</button>`}
      <button class="btn ghost" data-action="bounty-refresh" title="Reload programs, scope and findings">${ic('refresh', 15)} Reload</button>
    </div>
  </section>`;
}

function tabsHTML() {
  const st = bState();
  const active = ((st.overview && st.overview.findings) || {}).active || 0;
  const tabs = [['hunter', 'Hunter'], ['deep', 'Deep hunt'], ['swarm', 'Swarm'], ['findings', 'Findings' + (active ? ` (${active})` : '')], ['programs', 'Programs']];
  return `<div class="tabs">${tabs.map(([id, label]) => `<button class="tab${st.tab === id ? ' active' : ''}" data-action="bounty-tab" data-tab="${id}">${esc(label)}</button>`).join('')}</div>`;
}

// ---------------- Hunter tab ----------------
function hunterHTML() {
  const st = bState();
  const p = st.program;
  if (!st.handle) {
    return `<section class="card">${emptyBlock('No program selected')}
      <div class="row" style="justify-content:center"><button class="btn primary" data-action="bounty-tab" data-tab="programs">Open Programs</button></div></section>`;
  }
  if (!p) return `<section class="card"><div class="loading"><span class="spinner"></span> Loading program...</div></section>`;
  if (!p.loaded) {
    return `<section class="card">
      <div class="card-head"><h3>${esc(p.name)}</h3><span class="hint mono">${esc(p.handle)}</span><span class="tag">${esc(pLabel(p.platform))}</span><span class="badge warn">Scope not loaded</span></div>
      <div class="row wrap" style="margin-top:10px">
        <button class="btn primary" data-action="bounty-load">${ic('download', 15)} Load scope</button>
        <button class="btn ghost" data-action="goto" data-goto="settings">${ic('gear', 15)} Settings</button>
      </div>
    </section>`;
  }
  return hunterProgramHTML(p) + hunterScopeHTML(p) + hunterRunHTML(p) + hunterRunsHTML(p);
}

function blockersHTML(p) {
  const st = bState();
  const all = p.blockers || [];
  const own = all.filter((b) => b.code !== 'confirm');
  const needConfirm = all.some((b) => b.code === 'confirm');
  let out = '';
  if (needConfirm) {
    out += `<div class="note warn" style="margin-bottom:10px"><b>Confirmation needed:</b> ${esc(p.name)}.
      <div style="margin-top:8px"><button class="btn sm primary" data-action="bounty-confirm">${ic('check', 14)} I am allowed to test this program</button></div></div>`;
  }
  if (own.length) out += `<div class="note bad" style="margin-bottom:10px"><b>Scans are blocked:</b><ul>${own.map((b) => `<li>${esc(b.message)}</li>`).join('')}</ul></div>`;
  return out;
}

function hunterProgramHTML(p) {
  const st = bState();
  const chips = [];
  chips.push(`<span class="tag">${esc(pLabel(p.platform))}</span>`);
  chips.push(p.offers_bounties ? '<span class="tag violet">Bounties</span>' : '<span class="chip">VDP</span>');
  if (!p.rules_known) chips.push('<span class="chip">Rules unknown · slow mode</span>');
  if (!String(p.policy || '').trim()) chips.push('<span class="chip">Policy text not loaded · 1 req/s</span>');
  if (p.automated_allowed === false) chips.push('<span class="badge bad">Automated scans off</span>');
  else chips.push('<span class="badge good">Automated OK</span>');
  chips.push(p.confirmed_at ? '<span class="badge good">Confirmed</span>' : '<span class="badge warn">Not confirmed</span>');
  if (p.policy_max_rps) chips.push(`<span class="chip">Policy: max ${esc(String(p.policy_max_rps))} req/s</span>`);
  if (p.auto_minutes) chips.push(`<span class="chip on">Auto: ${esc(schedLabel(p.auto_minutes).toLowerCase())}</span>`);
  const mt = money(p.reward_range);
  if (mt) chips.push(`<span class="chip">Rewards: ${esc(mt)}</span>`);
  chips.push(`<span class="chip">Source: ${esc(sourceLabel(p.source))}</span>`);
  if (p.last_scan_at) chips.push(`<span class="chip">Last scan: ${esc(fmtRel(p.last_scan_at))}</span>`);
  const c = p.counts || {};
  chips.push(`<span class="chip">In scope ${c.in_scope != null ? c.in_scope : (p.in_scope || []).length}</span>`);
  chips.push(`<span class="chip">Out of scope ${c.out_of_scope != null ? c.out_of_scope : (p.out_of_scope || []).length}</span>`);
  chips.push(`<span class="chip">Targets ${c.targets != null ? c.targets : (p.targets || []).length}</span>`);
  if (p.open_scope) chips.push('<span class="chip">Open scope</span>');
  return `<section class="card">
    <div class="card-head"><h3>${esc(p.name)}</h3><span class="hint mono">${esc(p.handle)}</span></div>
    <div class="chips">${chips.join('')}</div>
    ${p.automated_allowed === false && p.automated_note ? `<div class="note bad" style="margin-top:10px"><b>Automated checks are off.</b> ${esc(p.automated_note)}</div>` : ''}
    <div id="bounty-blockers" style="margin-top:10px">${blockersHTML(p)}</div>
  </section>`;
}

function hunterScopeHTML(p) {
  const st = bState();
  const ins = p.in_scope || [];
  const outs = p.out_of_scope || [];
  const rows = ins.slice(0, 60).map((a) => `<tr>
      <td class="mono cell-wrap">${esc(a.asset || '')}</td>
      <td>${esc(String(a.asset_type || '').toLowerCase())}</td>
      <td>${a.max_severity ? sevBadge(a.max_severity) : '<span class="hint">—</span>'}</td>
      <td>${a.bounty === true ? '<span class="badge good">Yes</span>' : a.bounty === false ? '<span class="hint">No</span>' : '<span class="hint">—</span>'}</td>
    </tr>`).join('');
  const more = ins.length > 60 ? `<p class="hint" style="margin-top:6px">+ ${ins.length - 60} more</p>` : '';
  const outRows = outs.slice(0, 40).map((a) => `<li><span class="mono">${esc(a.asset || '')}</span>${a.instruction ? ` <span class="hint">· ${esc(a.instruction)}</span>` : ''}</li>`).join('');
  const excl = (p.exclusions || []).map((x) => `<span class="chip">${esc(typeof x === 'string' ? x : (x && (x.title || x.text || x.name)) || '')}</span>`).join('');
  const rules = (p.rules || []).map((r) => `<li>${esc(typeof r === 'string' ? r : (r && (r.title || r.text || r.name || r.rule)) || '')}</li>`).join('');
  const key = progKey(p);
  const test = st.scopeTest && st.scopeTest._key === key ? st.scopeTest : null;
  return `<section class="card">
    <div class="card-head"><h3>Scope</h3><span class="chip">${ic('lock', 13)} Scope guard on</span><span class="spacer"></span>
      <button class="btn sm ghost" data-action="bounty-load">${ic('refresh', 14)} Reload scope</button></div>
    <div class="two-col">
      <div>
        <div class="label" style="margin-bottom:6px">In scope · ${ins.length}</div>
        ${ins.length ? `<div class="table-wrap scope-box"><table class="table"><thead><tr><th>Asset</th><th>Type</th><th>Max severity</th><th>Bounty</th></tr></thead><tbody>${rows}</tbody></table></div>${more}` : '<div class="hint">No in-scope assets listed.</div>'}
      </div>
      <div class="stack" style="gap:12px">
        <div>
          <div class="label" style="margin-bottom:6px">Out of scope · ${outs.length}</div>
          ${outs.length ? `<ul class="scope-list">${outRows}</ul>` : '<div class="hint">None listed.</div>'}
        </div>
        ${excl ? `<div><div class="label" style="margin-bottom:6px">Exclusions</div><div class="chips">${excl}</div></div>` : ''}
        ${rules ? `<details class="fix-box"><summary>Rules · ${(p.rules || []).length}</summary><ul class="scope-list" style="margin-top:6px">${rules}</ul></details>` : ''}
        ${p.policy ? `<details class="fix-box"><summary>Policy text</summary><div class="explain-text" style="max-height:220px;overflow:auto">${esc(p.policy)}</div></details>` : ''}
      </div>
    </div>
    <div class="input-row" style="margin-top:12px">
      <input class="input mono" id="bounty-scope-input" data-input="scope" placeholder="https://api.example.com/" value="${esc(st.scopeInput || '')}" autocomplete="off" spellcheck="false">
      <button class="btn" data-action="bounty-scope-test">${ic('shield', 15)} Check scope</button>
    </div>
    ${test ? `<div class="note ${test.allowed ? 'good' : 'warn'}" style="margin-top:8px"><b>${test.allowed ? 'Allowed' : 'Refused'}:</b> ${esc(test.reason || '')}</div>` : ''}
  </section>`;
}

function hunterRunHTML(p) {
  const st = bState();
  const ov = st.overview || {};
  const key = progKey(p);
  const targets = p.targets || [];
  const sel = st.targets && st.targetKey === key ? st.targets : null;
  const enabled = enabledChecks();
  const blocked = (p.blockers || []).length > 0;
  const lim = ov.limits || { rps: 2, concurrency: 4, max_requests: 300 };
  const defRps = Math.max(1, Math.min(Number(lim.rps) || 2, Number(p.policy_max_rps) || Number(lim.rps) || 2));
  const sel1 = (v, d) => (Number(v) === Number(d) ? ' selected' : '');
  const targetRows = targets.map((t, i) => `<label class="target-row"><input type="checkbox" data-target="${i}"${!sel || sel.indexOf(t) >= 0 ? ' checked' : ''}><span class="mono">${esc(t)}</span></label>`).join('');
  const checkChips = (ov.checks || []).map((c) => `<button type="button" class="chip${enabled.indexOf(c.id) >= 0 ? ' on' : ''}" data-action="bounty-check" data-check="${esc(c.id)}" title="${esc((c.label || c.id) + ' · ' + (c.severity || 'info'))}">${esc(c.short || c.label || c.id)}</button>`).join('');
  const schedOpts = (ov.schedules || [[0, 'Off']]).map(([m, l]) => `<option value="${m}"${Number(p.auto_minutes || 0) === Number(m) ? ' selected' : ''}>${esc(l)}</option>`).join('');
  const overlay = ov.rules_overlay || {};
  const last = st.lastScan && st.lastScan._key === key ? st.lastScan : null;
  return `<section class="card">
    <div class="card-head"><h3>Hunter</h3><span class="tag">${ic('shield', 13)} Read-only checks</span><span class="spacer"></span><span class="hint">${overlay.rules_total || 43} detection rules linked</span></div>
    <div class="label" style="margin-bottom:6px">Targets · ${targets.length}</div>
    ${targets.length ? `<div class="target-list">${targetRows}</div>` : '<div class="hint">No concrete web targets in scope.</div>'}
    ${(p.notes || []).length ? `<details class="fix-box" style="margin-top:8px"><summary>Target notes · ${(p.notes || []).length}</summary><ul class="scope-list" style="margin-top:6px">${(p.notes || []).map((n) => `<li>${esc(n)}</li>`).join('')}</ul></details>` : ''}
    <div class="field" style="margin-top:12px">
      <label for="bounty-extra">Extra targets</label>
      <input class="input mono" id="bounty-extra" data-input="extra" value="${esc(st.extra || '')}" placeholder="https://sub.example.com, https://app.example.com/api" autocomplete="off" spellcheck="false">
    </div>
    <div class="label" style="margin-bottom:6px">Checks · ${enabled.length}/${(ov.checks || []).length}</div>
    <div class="chips" style="margin-bottom:12px">${checkChips}</div>
    <div class="row wrap" style="gap:10px;align-items:flex-end">
      <div class="field" style="margin-bottom:0"><label for="bounty-rps">Rate limit</label>
        <select class="select" id="bounty-rps" style="width:auto">${[[1, '1 req/s'], [2, '2 req/s'], [3, '3 req/s'], [5, '5 req/s']].map(([v, l]) => `<option value="${v}"${sel1(v, defRps)}>${l}</option>`).join('')}</select></div>
      <div class="field" style="margin-bottom:0"><label for="bounty-conc">Parallel</label>
        <select class="select" id="bounty-conc" style="width:auto">${[[2, '2'], [4, '4'], [6, '6'], [8, '8']].map(([v, l]) => `<option value="${v}"${sel1(v, lim.concurrency || 4)}>${l}</option>`).join('')}</select></div>
      <div class="field" style="margin-bottom:0"><label for="bounty-budget">Request budget</label>
        <select class="select" id="bounty-budget" style="width:auto">${[[100, '100'], [300, '300'], [600, '600'], [1000, '1000']].map(([v, l]) => `<option value="${v}"${sel1(v, lim.max_requests || 300)}>${l}</option>`).join('')}</select></div>
      <div class="field" style="margin-bottom:0"><label for="bounty-sched">Auto scan</label>
        <select class="select" id="bounty-sched" data-change="bounty-schedule" style="width:auto">${schedOpts}</select></div>
    </div>
    <div class="row wrap" style="margin-top:14px;gap:10px;align-items:center">
      <button class="btn primary" data-action="bounty-run"${blocked ? ' disabled title="Resolve the blockers above first."' : ''}>${ic('play', 15)} Run scan</button>
      <span class="hint">Drafts only.</span>
    </div>
    ${last ? scanResultHTML(last) : ''}
  </section>`;
}

function scanResultHTML(res) {
  const items = res.findings || [];
  const refused = res.refused || [];
  return `<div style="margin-top:14px">
    <div class="note ${items.length ? 'good' : ''}"><b>${esc(res.message || res.summary || 'Scan done.')}</b></div>
    ${refused.length ? `<div class="note warn" style="margin-top:8px"><b>Refused by the scope guard:</b><ul>${refused.map((r) => `<li><span class="mono">${esc(r.target || '')}</span> — ${esc(r.reason || 'not allowed')}</li>`).join('')}</ul></div>` : ''}
    ${(res.errors || []).length ? `<details class="fix-box" style="margin-top:8px"><summary>Check notes · ${(res.errors || []).length}</summary><ul class="scope-list" style="margin-top:6px">${(res.errors || []).slice(0, 12).map((e) => `<li>${esc((e.check || '') + ': ' + (e.error || ''))}</li>`).join('')}</ul></details>` : ''}
    ${items.length ? `<div class="list-rows" style="margin-top:10px">${items.map((f) => findingRow(f, false)).join('')}</div>` : ''}
  </div>`;
}

function hunterRunsHTML() {
  const p = bState().program;
  if (!p) return '';
  const runs = ((bState().overview && bState().overview.recent_runs) || []).filter((r) => r.platform === p.platform && r.handle === p.handle).slice(0, 6);
  if (!runs.length) return '';
  return `<section class="card">
    <div class="card-head"><h3>Runs</h3><span class="hint">${p.auto_minutes ? 'Auto: ' + esc(schedLabel(p.auto_minutes).toLowerCase()) : 'Manual only'}</span></div>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>When</th><th>Mode</th><th>Result</th><th class="num">Requests</th><th class="num">Findings</th></tr></thead>
      <tbody>${runs.map((r) => `<tr>
        <td title="${esc(r.created_at || '')}">${esc(fmtRel(r.created_at || ''))}</td>
        <td>${esc(r.mode || '')}</td>
        <td class="cell-wrap">${esc(r.summary || r.note || r.status || '')}</td>
        <td class="num">${r.requests != null ? esc(String(r.requests)) : '—'}</td>
        <td class="num">${r.findings != null ? esc(String(r.findings)) : '—'}${r.new_findings ? ` <span class="hint">(${esc(String(r.new_findings))} new)</span>` : ''}</td>
      </tr>`).join('')}</tbody>
    </table></div>
  </section>`;
}

// ---------------- Findings tab ----------------
function findingRow(f, withProgram) {
  return `<div class="finding sev-${BOUNTY_SEV_ORDER.indexOf(f.severity) >= 0 ? esc(f.severity) : 'info'}">
    <div class="finding-head">${sevBadge(f.severity)}<strong>${esc(f.title)}</strong>${f.is_new ? '<span class="badge good">new</span>' : ''}${statusBadge(f.status)}${withProgram ? `<span class="tag">${esc(f.program_name || pLabel(f.platform) + ' · ' + f.handle)}</span>` : ''}<span class="spacer"></span>
      <button class="btn sm ghost" data-action="bounty-verify" data-id="${f.id}">${ic('check', 14)} Verify</button>
      <button class="btn sm" data-action="bounty-draft" data-id="${f.id}">${ic('report', 14)} Draft</button>
    </div>
    <div class="hint mono">${esc(f.target || '')}</div>
    <div class="row wrap" style="margin-top:6px;gap:6px">
      <span class="chip">${esc(f.check_id || '')}</span>
      ${f.confidence ? `<span class="chip">Confidence: ${esc(f.confidence)}</span>` : ''}
      ${f.first_seen ? `<span class="chip">Found ${esc(fmtRel(f.first_seen))}</span>` : ''}
      ${f.verified_at ? `<span class="chip on" title="${esc(f.verify_note || '')}">Verified ${esc(fmtRel(f.verified_at))}</span>` : ''}
    </div>
  </div>`;
}

function findingRowFull(f) {
  return `<div class="finding sev-${BOUNTY_SEV_ORDER.indexOf(f.severity) >= 0 ? esc(f.severity) : 'info'}">
    <div class="finding-head">${sevBadge(f.severity)}<strong>${esc(f.title)}</strong>${statusBadge(f.status)}<span class="spacer"></span>
      <select class="select" data-change="finding-status" data-id="${f.id}" aria-label="Finding status" title="Finding status" style="width:auto;font-size:12px;padding:5px 28px 5px 10px">${STATUS_OPTS.map(([v, l]) => `<option value="${v}"${f.status === v ? ' selected' : ''}>${l}</option>`).join('')}</select>
      <button class="btn sm ghost" data-action="bounty-verify" data-id="${f.id}">${ic('check', 14)} Verify</button>
      <button class="btn sm" data-action="bounty-draft" data-id="${f.id}">${ic('report', 14)} Draft</button>
    </div>
    <div class="hint mono">${esc(f.target || '')}</div>
    <div class="row wrap" style="margin-top:6px;gap:6px">
      <span class="tag">${esc(f.program_name || (pLabel(f.platform) + ' · ' + f.handle))}</span>
      <span class="chip">${esc(f.check_id || '')}</span>
      ${f.verified_at ? `<span class="chip on" title="${esc(f.verify_note || '')}">Verified ${esc(fmtRel(f.verified_at))}</span>` : ''}
      <span class="chip">Found ${esc(fmtRel(f.first_seen))}</span>
    </div>
    ${f.detail ? `<p>${esc(String(f.detail).slice(0, 260))}</p>` : ''}
  </div>`;
}

function findingsHTML() {
  const st = bState();
  const f = st.findings;
  const fc = (f && f.counts) || (st.overview && st.overview.findings) || {};
  const bs = fc.by_status || {};
  const filters = [['active', 'Active'], ['all', 'All']].concat(STATUS_OPTS);
  return `<section class="card">
    <div class="toolbar">
      <select class="select" id="bounty-fstatus" data-change="finding-filter" aria-label="Finding filter" style="width:auto">${filters.map(([v, l]) => `<option value="${v}"${st.findingStatus === v ? ' selected' : ''}>${l}</option>`).join('')}</select>
      <span class="chips">
        <span class="chip">Open ${bs.open || 0}</span><span class="chip">Verified ${bs.verified || 0}</span><span class="chip">Reported ${bs.reported || 0}</span><span class="chip">Dismissed ${bs.dismissed || 0}</span>
      </span>
      <span class="spacer"></span>
      <button class="btn sm" data-action="bounty-findings-refresh">${ic('refresh', 14)} Refresh</button>
    </div>
    ${!f ? '<div class="loading"><span class="spinner"></span> Loading findings...</div>' : (f.items.length ? `<div class="list-rows">${f.items.map(findingRowFull).join('')}</div>` : emptyBlock('No findings here'))}
  </section>`;
}

// ---------------- Programs tab ----------------
function crowdHTML() {
  const st = bState();
  let body;
  if (st.crowdLoading) body = '<div class="loading"><span class="spinner"></span> Loading Crowdstream...</div>';
  else if (!st.crowdstream) body = `<div class="row wrap"><button class="btn sm" data-action="bounty-crowdstream">${ic('download', 14)} Load Crowdstream</button></div>`;
  else if (st.crowdstream.error || !(st.crowdstream.items || []).length) body = `<div class="note warn">Crowdstream is not reachable right now. ${esc(st.crowdstream.error || '')}</div>`;
  else {
    body = `<div class="list-rows">${st.crowdstream.items.map((r) => `<div class="event-row" style="cursor:default">
        <div class="event-main">
          <div class="event-title">${esc(r.program || r.handle || 'Bugcrowd disclosure')}</div>
          <div class="event-meta"><span class="mono">${esc(r.target || '')}</span>${r.priority ? `<span class="chip">${esc(String(r.priority))}</span>` : ''}${r.substate ? `<span class="chip">${esc(r.substate)}</span>` : ''}${r.accepted ? `<span class="chip">${esc(String(r.accepted).slice(0, 10))}</span>` : ''}</div>
        </div>
      </div>`).join('')}</div>`;
  }
  return `<section class="card">
    <div class="card-head"><h3>Crowdstream</h3><span class="tag">Bugcrowd public</span><span class="spacer"></span>
      <button class="btn sm ghost" data-action="bounty-crowdstream" data-force="1">${ic('refresh', 14)} Refresh</button></div>
    ${body}
  </section>`;
}

function programsHTML() {
  const st = bState();
  const ov = st.overview || {};
  const plats = ov.platforms || [];
  const sync = ov.sync || {};
  const platCards = plats.map((pl) => {
    const info = sync[pl.id] || {};
    const pill = pl.mode === 'api' ? '<span class="badge good">API token</span>' : '<span class="badge warn">Public list</span>';
    const when = info.at || info.synced_at || '';
    return `<div class="find-box">
      <div class="row wrap" style="gap:8px;align-items:center"><strong>${esc(pl.label)}</strong>${pill}<span class="spacer"></span>
        <button class="btn sm" data-action="bounty-sync" data-platform="${esc(pl.id)}">${ic('refresh', 14)} Sync</button></div>
      <div class="hint" style="margin-top:4px">${info.count != null ? `Last sync: ${esc(String(info.count))} program(s), ${esc(fmtRel(when))}.` : 'Not synced yet.'}</div>
    </div>`;
  }).join('');
  const q = (st.progQ || '').trim().toLowerCase();
  const fp = st.progPlatform || '';
  const list = st.programs.filter((p) => (!fp || p.platform === fp) && (!q || (p.name || '').toLowerCase().indexOf(q) >= 0 || (p.handle || '').toLowerCase().indexOf(q) >= 0 || (p.url || '').toLowerCase().indexOf(q) >= 0));
  const shown = list.slice(0, 80);
  const rows = shown.map((p) => `<tr>
      <td><strong>${esc(p.name || p.handle)}</strong><div class="hint mono">${esc(p.handle)}</div></td>
      <td><span class="tag">${esc(pLabel(p.platform))}</span></td>
      <td>${p.offers_bounties ? (money(p.reward_range) ? esc(money(p.reward_range)) : 'Bounty') : '<span class="hint">VDP</span>'}</td>
      <td>${p.loaded ? `<span class="badge good">Loaded</span> <span class="hint">${p.in_scope_count != null ? esc(String(p.in_scope_count)) + ' in scope' : ''}</span>` : '<span class="badge warn">No scope</span>'}</td>
      <td>${p.confirmed_at ? '<span class="badge good">Confirmed</span>' : '<span class="hint">—</span>'}</td>
      <td><div class="row" style="gap:4px;justify-content:flex-end"><button class="btn sm${p.loaded ? '' : ' primary'}" data-action="bounty-open" data-platform="${esc(p.platform)}" data-handle="${esc(p.handle)}">${ic('play', 13)} Open</button>${p.url ? `<a class="btn sm ghost" href="${esc(p.url)}" target="_blank" rel="noopener noreferrer" title="Program page">${ic('external', 15)}</a>` : ''}</div></td>
    </tr>`).join('');
  const example = '{"platform":"custom","handle":"my-program","name":"My Program","in_scope":["https://app.example.com"],"out_of_scope":["https://staging.example.com"],"policy":"Automated scanning is allowed at 2 requests per second."}';
  return `<div class="stack">
    <section class="card">
      <div class="card-head"><h3>Program sources</h3><span class="spacer"></span><button class="btn sm ghost" data-action="goto" data-goto="settings">${ic('gear', 14)} Accounts and tokens</button></div>
      ${platCards || '<div class="hint">No platform status yet.</div>'}
    </section>
    <section class="card">
      <div class="card-head"><h3>Programs</h3><span class="hint">${esc(String(st.programs.length))} saved</span></div>
      <div class="toolbar">
        <input class="input grow" id="bounty-progq" data-input="prog-q" value="${esc(st.progQ || '')}" placeholder="Search name, handle or URL" autocomplete="off" spellcheck="false">
        <select class="select" data-change="prog-platform" aria-label="Platform filter" style="width:auto;flex:0 1 auto">
          <option value="">All platforms</option>
          <option value="hackerone"${fp === 'hackerone' ? ' selected' : ''}>HackerOne</option>
          <option value="bugcrowd"${fp === 'bugcrowd' ? ' selected' : ''}>Bugcrowd</option>
          <option value="custom"${fp === 'custom' ? ' selected' : ''}>Custom</option>
        </select>
        <button class="btn" data-action="bounty-search">${ic('radar', 15)} Search</button>
      </div>
      ${shown.length ? `<div class="table-wrap"><table class="table">
        <thead><tr><th>Program</th><th>Platform</th><th>Rewards</th><th>Scope</th><th>Confirmed</th><th></th></tr></thead>
        <tbody>${rows}</tbody></table></div>
        ${list.length > shown.length ? `<p class="hint" style="margin-top:8px">Showing first ${shown.length} of ${list.length}.</p>` : ''}`
      : (st.programs.length ? emptyBlock('No match') : emptyBlock('No programs yet'))}
    </section>
    <section class="card">
      <div class="card-head"><h3>Import scope</h3><span class="tag">JSON</span></div>
      <textarea class="textarea mono" id="bounty-import-json" spellcheck="false" placeholder='${esc(example)}'></textarea>
      <div class="row wrap" style="margin-top:10px"><button class="btn primary" data-action="bounty-import">${ic('download', 15)} Import program</button></div>
    </section>
    ${crowdHTML()}
  </div>`;
}

// ---------------- Deep hunt tab ----------------
const DEEP_CLASSES_FALLBACK = [['access', 'Access control', 'Access'], ['logic', 'Business logic', 'Logic'], ['api_cloud', 'API & cloud', 'API & cloud'], ['ai_llm', 'AI / LLM', 'AI / LLM'], ['chain', 'Chains', 'Chains']];
function deepClassDefs() {
  const src = (bState().deepPlan && bState().deepPlan.classes) || ((bState().deep && bState().deep.classes)) || [];
  if (src.length) return src.map((c) => [c.id, c.label, c.short || c.label, c.desc || '']);
  return DEEP_CLASSES_FALLBACK.map(([id, l, s]) => [id, l, s, '']);
}
function deepSelectedClasses() {
  const st = bState();
  const all = deepClassDefs().map((c) => c[0]);
  return (st.deepClasses || all).filter((c) => all.indexOf(c) >= 0);
}
function deepPlanFor(p) { const st = bState(); return st.deepPlan && st.deepPlan._key === progKey(p) ? st.deepPlan : null; }
function deepResultFor(p) { const st = bState(); return st.deep && st.deep._key === progKey(p) ? st.deep : null; }

function deepModelHTML(res) {
  const m = res.model || {}; const plan = res.plan || {};
  const chips = [];
  chips.push(`<span class="chip on">${esc(String(m.endpoints_count || 0))} endpoints</span>`);
  if ((m.roles || []).length) chips.push(`<span class="chip">Roles: ${esc(m.roles.join(', '))}</span>`);
  chips.push(m.api_schema && m.api_schema.found ? `<span class="chip on">API schema: ${esc(m.api_schema.title || 'OpenAPI')} (${esc(String(m.api_schema.paths_count || 0))} paths)</span>` : '<span class="chip">No API schema found</span>');
  if (m.api_schema && m.api_schema.graphql && m.api_schema.graphql.found) chips.push('<span class="chip on">GraphQL</span>');
  if ((m.api_schema && m.api_schema.writable_sensitive || []).length) chips.push(`<span class="chip">Writable fields: ${esc(m.api_schema.writable_sensitive.join(', '))}</span>`);
  chips.push(`<span class="chip">Auth: ${esc((m.auth || {}).scheme || 'unknown')}${((m.auth || {}).login_urls || []).length ? ' · login form' : ''}</span>`);
  const cloud = m.cloud || {};
  if ((cloud.hosts || []).length) chips.push(`<span class="chip">Internal hosts: ${esc(cloud.hosts.join(', '))}</span>`);
  if ((cloud.signed_urls || []).length) chips.push(`<span class="chip">Signed URLs: ${esc(String(cloud.signed_urls.length))}</span>`);
  if (cloud.jwts) chips.push(`<span class="chip">JWTs in client code: ${esc(String(cloud.jwts))}</span>`);
  chips.push(m.ai && m.ai.found ? `<span class="chip on">AI features: ${esc(String((m.ai.endpoints || []).length))}</span>` : '<span class="chip">No AI features found</span>');
  const eps = (m.endpoints || []).map((e) => `<tr><td class="mono cell-wrap">${esc(e.path || e.url || '')}</td><td><span class="chip">${esc(e.kind || '')}</span></td><td>${esc(e.class || '—')}</td></tr>`).join('');
  const byClass = plan.by_class || {};
  const planChips = Object.keys(byClass).map((c) => `<span class="chip">${esc((deepClassDefs().find((x) => x[0] === c) || [c, c])[1])}: ${esc(String(byClass[c]))}</span>`).join('');
  return `<section class="card">
    <div class="card-head"><h3>Target model</h3><span class="tag">${ic('radar', 13)} Planner</span><span class="spacer"></span><span class="hint">${esc(res.message || '')}</span></div>
    <div class="chips">${chips.join('')}</div>
    ${(m.objects || []).length ? `<div class="chips" style="margin-top:8px"><span class="label">Objects and IDs:</span>${m.objects.map((o) => `<span class="chip mono">${esc(o.name || 'id')} · ${esc(String(o.endpoint || '').replace(/^https?:\/\/[^/]+/, ''))}</span>`).join('')}</div>` : ''}
    ${(m.auth && m.auth.hints || []).length ? `<details class="fix-box" style="margin-top:8px"><summary>Auth and client hints · ${(m.auth.hints || []).length}</summary><ul class="scope-list" style="margin-top:6px">${(m.auth.hints || []).map((h) => `<li>${esc(h)}</li>`).join('')}</ul></details>` : ''}
    <div class="row wrap" style="margin-top:10px;gap:6px">${planChips}</div>
    ${eps ? `<details class="fix-box" style="margin-top:10px"><summary>Endpoints in the model · ${(m.endpoints || []).length}${(m.endpoints_count || 0) > (m.endpoints || []).length ? ' of ' + esc(String(m.endpoints_count)) : ''}</summary><div class="table-wrap scope-box" style="margin-top:6px"><table class="table"><thead><tr><th>Path</th><th>Kind</th><th>Hunt class</th></tr></thead><tbody>${eps}</tbody></table></div></details>` : ''}
  </section>`;
}

function deepFindingHTML(f) {
  const chain = Array.isArray(f.chain) ? f.chain : [];
  const steps = chain.map((c) => `<li><div class="mono chain-req">${esc(c.request || '')}</div>${c.response ? `<div class="hint mono">${esc(c.response)}</div>` : ''}${c.note ? `<div class="hint">${esc(c.note)}</div>` : ''}</li>`).join('');
  return `<div class="finding sev-${BOUNTY_SEV_ORDER.indexOf(f.severity) >= 0 ? esc(f.severity) : 'info'}">
    <div class="finding-head">${sevBadge(f.severity)}<strong>${esc(f.title)}</strong>${f.flaw_class === 'chain' ? '<span class="tag violet">chain</span>' : ''}<span class="badge good">verified</span>${f.is_new ? '<span class="badge good">new</span>' : ''}<span class="spacer"></span>
      <button class="btn sm ghost" data-action="bounty-verify" data-id="${f.id}">${ic('check', 14)} Verify</button>
      <button class="btn sm" data-action="bounty-draft" data-id="${f.id}">${ic('report', 14)} Draft</button>
    </div>
    <div class="hint mono">${esc(f.target || '')}</div>
    <div class="row wrap" style="margin-top:6px;gap:6px">
      <span class="chip on">${esc(f.class_label || f.flaw_class || '')}</span>
      <span class="chip">Confidence: ${esc(f.confidence || 'high')}</span>
      ${f.impact_score != null ? `<span class="chip" title="Impact score: severity x confidence x chain length">Impact score ${esc(String(f.impact_score))}</span>` : ''}
      <span class="chip">${esc(String(f.chain_steps || chain.length))} step(s)</span>
    </div>
    ${f.why ? `<p style="margin:8px 0 0"><b>Why this matters:</b> ${esc(f.why)}</p>` : ''}
    <details class="fix-box" style="margin-top:8px"><summary>Reproduction chain · ${esc(String(chain.length))} request(s) in order</summary>
      <ol class="chain-list">${steps}</ol>
      <div class="meta-grid">
        <div><span>Tester holds</span><strong>${esc(f.tester_holds || '—')}</strong></div>
        <div><span>Expected</span><strong>${esc(f.expected || '—')}</strong></div>
        <div><span>Actual</span><strong>${esc(f.actual || '—')}</strong></div>
        <div><span>Impact</span><strong>${esc(f.impact || '—')}</strong></div>
      </div>
    </details>
  </div>`;
}

function deepResultHTML(res) {
  const items = res.findings || [];
  const cov = res.coverage || {};
  const rejected = res.rejected || [];
  const refused = res.refused || [];
  return `<div style="margin-top:14px">
    <div class="note ${items.length ? 'good' : ''}"><b>${esc(res.message || res.summary || 'Deep hunt done.')}</b></div>
    <div class="row wrap" style="margin-top:8px;gap:6px">
      <span class="chip${cov.complete ? ' on' : ''}">Planned areas ${esc(String(cov.covered || 0))}/${esc(String(cov.total || 0))}</span>
      <span class="chip">${esc(String(res.requests || 0))} request(s) · ${esc(String(res.hunt_requests || 0))} hunt + ${esc(String(res.verify_requests || 0))} verify</span>
      <span class="chip">${esc(String(res.elapsed || 0))}s</span>
      ${res.budget_exhausted ? '<span class="badge warn">budget reached</span>' : ''}
      ${rejected.length ? `<span class="chip">Dropped ${esc(String(rejected.length))}</span>` : ''}
    </div>
    ${refused.length ? `<div class="note warn" style="margin-top:8px"><b>Refused by the scope guard:</b><ul>${refused.map((r) => `<li><span class="mono">${esc(r.target || '')}</span> — ${esc(r.reason || 'not allowed')}</li>`).join('')}</ul></div>` : ''}
    ${rejected.length ? `<details class="fix-box" style="margin-top:8px"><summary>Dropped (not reproducible) · ${rejected.length}</summary><ul class="scope-list" style="margin-top:6px">${rejected.slice(0, 12).map((r) => `<li>${esc(r.title || r.lid || '')} — ${esc(r.note || '')}</li>`).join('')}</ul></details>` : ''}
    ${items.length ? `<div class="list-rows" style="margin-top:10px">${items.map(deepFindingHTML).join('')}</div>` : '<p class="hint" style="margin-top:8px">No reproducible findings.</p>'}
  </div>`;
}

function deepHTML() {
  const st = bState();
  const p = st.program;
  if (!st.handle) {
    return `<section class="card">${emptyBlock('No program selected')}
      <div class="row" style="justify-content:center"><button class="btn primary" data-action="bounty-tab" data-tab="programs">Open Programs</button></div></section>`;
  }
  if (!p) return `<section class="card"><div class="loading"><span class="spinner"></span> Loading program...</div></section>`;
  if (!p.loaded) {
    return `<section class="card">
      <div class="card-head"><h3>${esc(p.name)}</h3><span class="hint mono">${esc(p.handle)}</span><span class="badge warn">Scope not loaded</span></div>
      <div class="row wrap" style="margin-top:10px"><button class="btn primary" data-action="bounty-load">${ic('download', 15)} Load scope</button></div>
    </section>`;
  }
  const blocked = (p.blockers || []).length > 0;
  const defs = deepClassDefs();
  const selected = deepSelectedClasses();
  const plan = deepPlanFor(p);
  const result = deepResultFor(p);
  const classChips = defs.map(([id, label, short, desc]) => `<button type="button" class="chip${selected.indexOf(id) >= 0 ? ' on' : ''}" data-action="deep-class" data-class="${esc(id)}" title="${esc(desc || label)}">${esc(short || label)}</button>`).join('');
  return `<section class="card">
      <div class="card-head"><h3>Deep hunt</h3><span class="tag">${ic('target', 13)} Depth over volume</span></div>
      ${blockersHTML(p)}
      <div class="label" style="margin:10px 0 6px">Flaw classes · ${selected.length}/${defs.length}</div>
      <div class="chips">${classChips}</div>
      <div class="row wrap" style="margin-top:14px;gap:10px;align-items:center">
        <button class="btn primary" data-action="deep-run"${blocked || !selected.length ? ' disabled title="Resolve the blockers and pick at least one flaw class first."' : ''}>${ic('play', 15)} Run deep hunt</button>
        <button class="btn" data-action="deep-plan"${blocked ? ' disabled title="Resolve the blockers first."' : ''}>${ic('radar', 15)} Map target</button>
      </div>
      ${result ? deepResultHTML(result) : ''}
    </section>
    ${plan ? deepModelHTML(plan) : `<section class="card"><div class="card-head"><h3>Target model</h3><span class="hint">Planner</span></div></section>`}`;
}

// ---------------- Finding modal ----------------
async function openFindingModal(id, note) {
  const st = bState();
  let f;
  try { f = await api('/api/bounty/finding/' + id); } catch (e) { toast(e.message || String(e), 'error'); return; }
  st.modal = { id, format: st.draftFormat === 'bugcrowd' ? 'bugcrowd' : 'hackerone', finding: f, note: note || '', draft: '' };
  drawFindingModal();
}
function drawFindingModal() {
  const st = bState();
  const m = st.modal; if (!m || !m.finding) return;
  const f = m.finding;
  const fmt = m.format === 'bugcrowd' ? 'bugcrowd' : 'hackerone';
  const draft = fmt === 'bugcrowd' ? f.draft_bugcrowd : f.draft_hackerone;
  m.draft = draft || '';
  const ev = String(f.evidence || '').slice(0, 1400);
  const meta = f.meta || {};
  const chain = Array.isArray(meta.chain) ? meta.chain : [];
  const chainHTML = chain.length ? `<div class="deep-chain" style="margin-top:12px">
        <div class="label" style="margin-bottom:6px">Reproduction chain · ${chain.length} step${chain.length > 1 ? 's' : ''} in order</div>
        <ol class="chain-list">${chain.map((c) => `<li><div class="mono chain-req">${esc(c.request || '')}</div>${c.response ? `<div class="hint mono">${esc(c.response)}</div>` : ''}${c.note ? `<div class="hint">${esc(c.note)}</div>` : ''}</li>`).join('')}</ol>
        <div class="meta-grid">
          <div><span>Flaw class</span><strong>${esc(meta.class_label || meta.flaw_class || '')}</strong></div>
          <div><span>Tester holds</span><strong>${esc(meta.tester_holds || '—')}</strong></div>
        </div>
        ${meta.expected || meta.actual ? `<div class="note" style="margin-top:8px"><b>Expected:</b> ${esc(meta.expected || '—')}<br><b>Actual:</b> ${esc(meta.actual || '—')}</div>` : ''}
        ${meta.why ? `<p class="hint" style="margin-top:8px"><b>Why this matters:</b> ${esc(meta.why)}</p>` : ''}
        ${meta.impact ? `<p class="hint"><b>Impact:</b> ${esc(meta.impact)}</p>` : ''}
      </div>` : '';
  openModal(`<div class="modal-head">${sevBadge(f.severity)}${statusBadge(f.status)}<h3>${esc(f.title)}</h3><button class="icon-btn" data-action="modal-close" aria-label="Close">${ic('x', 18)}</button></div>
    <div class="modal-body">
      <div class="meta-grid">
        <div><span>Target</span><strong class="mono">${esc(f.target || '')}</strong></div>
        <div><span>Program</span><strong>${esc(f.program_name || f.handle)}</strong></div>
        <div><span>Check</span><strong>${esc(f.check_label || f.check_id)}</strong></div>
        <div><span>Confidence</span><strong>${esc(f.confidence || 'high')}</strong></div>
        <div><span>First seen</span><strong>${esc(fmtRel(f.first_seen))}</strong></div>
        <div><span>Last seen</span><strong>${esc(fmtRel(f.last_seen))}</strong></div>
      </div>
      ${f.detail && !chain.length ? `<p class="modal-summary">${esc(f.detail)}</p>` : ''}
      ${chainHTML}
      ${ev ? `<pre class="evidence">${esc(ev)}</pre>` : ''}
      ${f.advice ? `<p class="hint"><b>Fix:</b> ${esc(f.advice)}</p>` : ''}
      ${f.verified_at || f.verify_note ? `<div class="note ${f.verified_at ? 'good' : 'warn'}" style="margin-top:10px">${esc(f.verify_note || ('Verified on ' + f.verified_at))}</div>` : ''}
      <div class="row wrap" style="margin-top:14px;align-items:center;gap:8px">
        <span class="label">Report draft</span>
        <div class="seg">
          <button type="button" class="${fmt === 'hackerone' ? 'on' : ''}" data-action="bounty-draft-format" data-format="hackerone">HackerOne</button>
          <button type="button" class="${fmt === 'bugcrowd' ? 'on' : ''}" data-action="bounty-draft-format" data-format="bugcrowd">Bugcrowd</button>
        </div>
        <span class="spacer"></span>
        <button class="btn sm primary" data-action="bounty-copy-draft">${ic('copy', 14)} Copy draft</button>
      </div>
      <pre class="code report-preview" id="bounty-draft-pre">${esc(draft || '')}</pre>
      <p class="hint">${esc(f.draft_note || 'Draft only. Sable never submits reports.')}</p>
    </div>
    <div class="modal-foot">
      <button class="btn" data-action="bounty-verify" data-id="${f.id}">${ic('check', 15)} Verify now</button>
      ${f.status !== 'reported' ? `<button class="btn" data-action="bounty-mark-reported" data-id="${f.id}">${ic('external', 15)} Mark reported</button>` : ''}
      <span class="spacer"></span>
      <button class="btn ghost" data-action="modal-close">Close</button>
    </div>`, 'wide');
}

// ---------------- change / input handlers ----------------
async function bountyOnChange(ev) {
  const el = ev.target.closest('[data-change]'); if (!el) return;
  const what = el.dataset.change; const st = bState();
  try {
    if (what === 'bounty-program') {
      const v = el.value || ''; const i = v.indexOf('/'); if (i < 0) return;
      const plat = v.slice(0, i), h = v.slice(i + 1);
      st.lastByPlat[plat] = h;
      await selectProgram(plat, h);
    } else if (what === 'bounty-schedule') {
      const mins = Number(el.value) || 0;
      if (!st.handle) return;
      await api('/api/bounty/schedule', { method: 'POST', body: { platform: st.platform, handle: st.handle, minutes: mins } });
      toast(mins ? 'Auto scans on: ' + schedLabel(mins).toLowerCase() + '.' : 'Auto scans off.', 'good');
      await Promise.all([bountyLoadCurrent(false), refreshOverview(), refreshPrograms()]);
      renderBounty();
    } else if (what === 'finding-filter') {
      st.findingStatus = el.value || 'active'; st.findings = null; renderBounty();
      await ensureFindings(); renderBounty();
    } else if (what === 'finding-status') {
      const id = Number(el.dataset.id);
      await api('/api/bounty/finding/' + id + '/status', { method: 'POST', body: { status: el.value } });
      toast('Finding #' + id + ' marked ' + el.value + '.', 'good');
      if (st.modal && st.modal.id === id && st.modal.finding) { st.modal.finding.status = el.value; }
      await Promise.all([ensureFindings(), refreshOverview()]);
      renderBounty();
    } else if (what === 'prog-platform') {
      st.progPlatform = el.value || ''; renderBounty();
    } else if (what === 'swarm-schedule') {
      const mins = Number(el.value) || 0;
      if (!st.handle) return;
      const res = await api('/api/swarm/schedule', { method: 'POST', body: { platform: st.platform, handle: st.handle, minutes: mins } });
      toast(res.note || 'Swarm schedule saved.', 'good');
      await SwarmUI.refresh(); SwarmUI.render();
    }
  } catch (e) {
    toast(e.message || String(e), 'error');
    if (what === 'finding-status' || what === 'finding-filter') { await ensureFindings(); renderBounty(); }
    if (what === 'swarm-schedule' && typeof SwarmUI !== 'undefined') { await SwarmUI.refresh(); SwarmUI.render(); }
  }
}
function bountyOnInput(ev) {
  const el = ev.target.closest('[data-input]'); if (!el) return;
  const st = bState();
  if (el.dataset.input === 'extra') st.extra = el.value;
  else if (el.dataset.input === 'scope') st.scopeInput = el.value;
  else if (el.dataset.input === 'prog-q') st.progQ = el.value;
}
function bountyOnKey(ev) {
  if (ev.key !== 'Enter' || !ev.target) return;
  if (ev.target.id === 'bounty-progq') { ev.preventDefault(); renderBounty(); }
  else if (ev.target.id === 'bounty-scope-input') { ev.preventDefault(); const b = $('#bounty-root [data-action="bounty-scope-test"]'); if (b) b.click(); }
}

// ---------------- actions ----------------
Sable.pages.bounty = { title: 'Bug Bounty', subtitle: 'HackerOne and Bugcrowd bug hunting', show: showBounty };

Sable.actions['bounty-tab'] = (el) => {
  const st = bState(); st.tab = el.dataset.tab || 'hunter';
  renderBounty();
  if (st.tab === 'programs' && !st.crowdstream) ensureCrowdstream();
  if (st.tab === 'findings') ensureFindings().then(renderBounty);
  if (st.tab === 'swarm' && typeof SwarmUI !== 'undefined') SwarmUI.begin();
};

Sable.actions['bounty-platform'] = async (el) => {
  const st = bState(); const pid = el.dataset.platform;
  if (st.platform === pid && st.handle) return;
  st.platform = pid;
  const items = st.programs.filter((p) => p.platform === pid);
  const last = st.lastByPlat[pid];
  const pick = items.find((p) => p.handle === last) || items.find((p) => p.confirmed_at) || items.find((p) => p.loaded) || items[0];
  st.handle = pick ? pick.handle : '';
  st.program = null; st.lastScan = null; st.targets = null; st.targetKey = ''; st.scopeTest = null;
  if (st.tab === 'findings') st.tab = 'hunter';
  await bountyLoadCurrent(false);
  renderBounty();
};

Sable.actions['bounty-refresh'] = async (el) => {
  await busy(el, 'Reloading...', async () => {
    await Promise.all([refreshOverview(), refreshPrograms()]);
    await bountyLoadCurrent(false);
    if (bState().tab === 'findings') await ensureFindings();
    renderBounty();
  });
};

Sable.actions['bounty-sync'] = async (el) => {
  const st = bState(); const plat = el.dataset.platform || st.platform; const force = el.dataset.force === '1';
  await busy(el, 'Syncing...', async () => {
    const res = await api('/api/bounty/sync', { method: 'POST', body: { platform: plat, force } });
    toast(pLabel(plat) + ': ' + res.count + ' program(s), source: ' + sourceLabel(res.source) + '.', 'good', 5000);
    await Promise.all([refreshOverview(), refreshPrograms()]);
    if (!st.handle && st.platform === plat) {
      const pick = st.programs.find((p) => p.platform === plat && p.confirmed_at) || st.programs.find((p) => p.platform === plat);
      if (pick) { st.platform = pick.platform; st.handle = pick.handle; await bountyLoadCurrent(false); }
    }
    renderBounty();
  });
};

Sable.actions['bounty-search'] = () => renderBounty();

Sable.actions['bounty-open'] = async (el) => {
  const st = bState(); const plat = el.dataset.platform, handle = el.dataset.handle;
  await busy(el, 'Loading...', async () => {
    st.lastByPlat[plat] = handle;
    st.platform = plat; st.handle = handle; st.program = null; st.tab = 'hunter';
    st.targets = null; st.targetKey = ''; st.lastScan = null; st.scopeTest = null;
    const p = await api('/api/bounty/load', { method: 'POST', body: { platform: plat, handle } });
    const n = p.counts ? p.counts.in_scope : (p.in_scope || []).length;
    toast('Scope loaded: ' + n + ' in-scope asset(s).', 'good');
    await Promise.all([refreshOverview(), refreshPrograms()]);
    await bountyLoadCurrent(false);
    renderBounty();
  });
};

Sable.actions['bounty-load'] = async (el) => {
  const st = bState(); if (!st.handle) return;
  await busy(el, 'Loading scope...', async () => {
    const p = await api('/api/bounty/load', { method: 'POST', body: { platform: st.platform, handle: st.handle } });
    const n = p.counts ? p.counts.in_scope : (p.in_scope || []).length;
    toast('Scope loaded: ' + n + ' in-scope asset(s).', 'good');
    await Promise.all([refreshOverview(), refreshPrograms()]);
    await bountyLoadCurrent(false);
    renderBounty();
  });
};

Sable.actions['bounty-confirm'] = () => {
  const p = bState().program; if (!p) return;
  openModal(`<div class="modal-head"><h3>Confirm permission</h3><button class="icon-btn" data-action="modal-close" aria-label="Close">${ic('x', 18)}</button></div>
    <div class="modal-body">
      <p class="modal-summary">Confirm that you are allowed to test <b>${esc(p.name)}</b>.</p>
      <label class="check" style="margin-top:12px"><input type="checkbox" id="bounty-confirm-ok"> I am allowed to test this program.</label>
    </div>
    <div class="modal-foot"><button class="btn primary" data-action="bounty-confirm-yes">${ic('check', 15)} Confirm</button><button class="btn ghost" data-action="modal-close">Cancel</button></div>`);
};

Sable.actions['bounty-confirm-yes'] = async (el) => {
  const st = bState(); const p = st.program; if (!p) return;
  const cb = $('#bounty-confirm-ok'); if (cb && !cb.checked) { toast('Tick the box to confirm first.', 'warn'); return; }
  await busy(el, 'Confirming...', async () => {
    await api('/api/bounty/confirm', { method: 'POST', body: { platform: p.platform, handle: p.handle, confirm: true } });
    closeModal();
    toast('Confirmed. Scans are unlocked for this program.', 'good');
    await Promise.all([refreshOverview(), refreshPrograms()]);
    await bountyLoadCurrent(false);
    renderBounty();
  });
};

Sable.actions['bounty-scope-test'] = async (el) => {
  const st = bState(); const p = st.program; if (!p) return;
  const inp = $('#bounty-scope-input');
  const target = ((inp ? inp.value : st.scopeInput) || '').trim();
  if (!target) { toast('Type a URL first.', 'warn'); return; }
  st.scopeInput = target;
  await busy(el, 'Checking...', async () => {
    const res = await api('/api/bounty/scope-check', { method: 'POST', body: { platform: p.platform, handle: p.handle, target } });
    st.scopeTest = Object.assign({ _key: progKey(p) }, res);
    renderBounty();
  });
};

Sable.actions['bounty-check'] = (el) => {
  const st = bState(); const id = el.dataset.check; const cur = enabledChecks().slice();
  const i = cur.indexOf(id); if (i >= 0) cur.splice(i, 1); else cur.push(id);
  st.checks = allCheckIds().filter((x) => cur.indexOf(x) >= 0);
  renderBounty();
};

Sable.actions['bounty-run'] = async (el) => {
  const st = bState(); const p = st.program; if (!p) return;
  const checks = enabledChecks();
  if (!checks.length) { toast('Pick at least one check.', 'warn'); return; }
  const boxes = Array.from(document.querySelectorAll('#bounty-root input[data-target]:checked'));
  const picked = boxes.map((b) => (p.targets || [])[Number(b.dataset.target)]).filter(Boolean);
  const extraRaw = ($('#bounty-extra') && $('#bounty-extra').value) || st.extra || '';
  const extra = extraRaw.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  const targets = Array.from(new Set(picked.concat(extra)));
  if ((p.targets || []).length && !targets.length) { toast('Pick at least one target or add an extra target.', 'warn'); return; }
  const val = (sel) => { const e = $(sel); return e && e.value ? Number(e.value) : undefined; };
  const opts = { rps: val('#bounty-rps'), concurrency: val('#bounty-conc'), max_requests: val('#bounty-budget') };
  const body = { platform: p.platform, handle: p.handle, checks, opts };
  if (targets.length) body.targets = targets;
  await busy(el, 'Scanning...', async () => {
    const res = await api('/api/bounty/scan', { method: 'POST', body });
    res._key = progKey(p);
    st.lastScan = res;
    toast(res.message || 'Scan done.', res.findings && res.findings.length ? 'good' : 'info', 6500);
    await Promise.all([refreshOverview(), refreshPrograms()]);
    await bountyLoadCurrent(false);
    renderBounty();
  });
};

Sable.actions['bounty-verify'] = async (el) => {
  const id = Number(el.dataset.id); const st = bState();
  await busy(el, 'Verifying...', async () => {
    const res = await api('/api/bounty/finding/' + id + '/verify', { method: 'POST', body: {} });
    toast(res.ok ? 'Verified: still reproducible.' : 'Not reproduced. It may be fixed or intermittent.', res.ok ? 'good' : 'warn', 6000);
    if (st.lastScan && st.lastScan._key === st.targetKey && st.lastScan.findings) {
      const it = st.lastScan.findings.find((x) => x.id === id);
      if (it && res.finding) it.status = res.finding.status;
    }
    await Promise.all([ensureFindings(), refreshOverview()]);
    if (st.modal && st.modal.id === id) { st.modal.note = res.note || ''; await openFindingModal(id, res.note || ''); }
    renderBounty();
  });
};

Sable.actions['bounty-draft'] = async (el) => { await openFindingModal(Number(el.dataset.id), ''); };
Sable.actions['bounty-draft-format'] = (el) => {
  const st = bState(); const m = st.modal; if (!m) return;
  m.format = el.dataset.format === 'bugcrowd' ? 'bugcrowd' : 'hackerone';
  st.draftFormat = m.format;
  drawFindingModal();
};
Sable.actions['bounty-copy-draft'] = async () => { const m = bState().modal; await copyText((m && m.draft) || ''); };

Sable.actions['bounty-mark-reported'] = async (el) => {
  const id = Number(el.dataset.id); const st = bState();
  await busy(el, 'Saving...', async () => {
    await api('/api/bounty/finding/' + id + '/status', { method: 'POST', body: { status: 'reported' } });
    toast('Marked as reported outside Sable.', 'good');
    await Promise.all([ensureFindings(), refreshOverview()]);
    if (st.modal && st.modal.id === id) { if (st.modal.finding) st.modal.finding.status = 'reported'; drawFindingModal(); }
    renderBounty();
  });
};

Sable.actions['bounty-findings-refresh'] = async (el) => {
  await busy(el, 'Refreshing...', async () => { await ensureFindings(); await refreshOverview(); renderBounty(); });
};

Sable.actions['bounty-crowdstream'] = async (el) => {
  const force = el.dataset.force === '1';
  await busy(el, 'Loading...', async () => {
    try { bState().crowdstream = await api('/api/bounty/crowdstream' + (force ? '?force=1' : '')); }
    catch (e) { bState().crowdstream = { items: [], error: e.message || String(e) }; }
    renderBounty();
  });
};

Sable.actions['bounty-import'] = async (el) => {
  const ta = $('#bounty-import-json');
  const raw = ta ? ta.value.trim() : '';
  if (!raw) { toast('Paste scope JSON first.', 'warn'); return; }
  let payload;
  try { payload = JSON.parse(raw); } catch (e) { toast('That is not valid JSON.', 'error'); return; }
  await busy(el, 'Importing...', async () => {
    const p = await api('/api/bounty/import', { method: 'POST', body: { program: payload } });
    const st = bState();
    st.platform = p.platform || payload.platform || 'custom'; st.handle = p.handle || payload.handle || '';
    st.program = null; st.tab = 'hunter'; st.targets = null; st.targetKey = ''; st.lastScan = null; st.scopeTest = null;
    st.lastByPlat[st.platform] = st.handle;
    const n = p.counts ? p.counts.in_scope : (p.in_scope || []).length;
    toast('Imported ' + (p.name || st.handle) + ': ' + n + ' in-scope asset(s).', 'good');
    await Promise.all([refreshOverview(), refreshPrograms()]);
    await bountyLoadCurrent(false);
    renderBounty();
  });
};

// ---------------- Deep hunt actions ----------------
Sable.actions['deep-class'] = (el) => {
  const st = bState(); const id = el.dataset.class; const all = deepClassDefs().map((c) => c[0]);
  const cur = deepSelectedClasses().slice();
  const i = cur.indexOf(id); if (i >= 0) cur.splice(i, 1); else cur.push(id);
  st.deepClasses = all.filter((x) => cur.indexOf(x) >= 0);
  renderBounty();
};
Sable.actions['deep-plan'] = async (el) => {
  const st = bState(); const p = st.program; if (!p) return;
  await busy(el, 'Mapping target...', async () => {
    const res = await api('/api/bounty/plan', { method: 'POST', body: { platform: p.platform, handle: p.handle } });
    st.deepPlan = Object.assign({ _key: progKey(p), classes: res.classes || [] }, res);
    toast(res.message || 'Target model built.', 'good', 5500);
    renderBounty();
  });
};
Sable.actions['deep-run'] = async (el) => {
  const st = bState(); const p = st.program; if (!p) return;
  const key = progKey(p);
  const classes = deepSelectedClasses();
  if (!classes.length) { toast('Pick at least one flaw class.', 'warn'); return; }
  await busy(el, 'Hunting deeply...', async () => {
    const res = await api('/api/bounty/deep-scan', { method: 'POST', body: { platform: p.platform, handle: p.handle, classes } });
    st.deep = Object.assign({ _key: key }, res);
    if (res.model) {
      const plan = res.plan || {};
      st.deepPlan = { _key: key, classes: res.classes || [], model: res.model, plan: { by_class: plan.by_class || {}, total: plan.total || 0 }, message: 'Model from the last deep hunt.' };
    }
    toast(res.message || res.summary || 'Deep hunt done.', (res.findings || []).length ? 'good' : 'info', 7000);
    await Promise.all([refreshOverview(), refreshPrograms()]);
    if (bState().tab === 'hunter') await ensureFindings().catch(() => {});
    await bountyLoadCurrent(false);
    renderBounty();
  });
};
