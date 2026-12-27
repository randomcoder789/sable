'use strict';
/* Sable: Hardening, Reports, Research, Settings */
$state.hard = $state.hard || { result: null, checklist: null, group: 'windows', done: null };
$state.reports = $state.reports || { days: '7', resolved: true, md: null };
const KEY_DEFS = [
  { id: 'abusech_key', label: 'abuse.ch Auth-Key', link: 'https://auth.abuse.ch/', linkText: 'auth.abuse.ch' },
  { id: 'otx_key', label: 'AlienVault OTX API key', link: 'https://otx.alienvault.com/settings', linkText: 'OTX settings' },
  { id: 'nvd_key', label: 'NVD API key (optional)', link: 'https://nvd.nist.gov/developers/request-an-api-key', linkText: 'Request NVD key' }
];

/* ================= HARDENING ================= */
function loadChecklistDone() { try { const d = JSON.parse(localStorage.getItem('sable.checklist.v1') || '{}'); return d && typeof d === 'object' ? d : {}; } catch (e) { return {}; } }
function saveChecklistDone(done) { try { localStorage.setItem('sable.checklist.v1', JSON.stringify(done)); } catch (e) { /* private mode */ } }
async function showHardening(view) {
  const h = $state.hard; if (!h.done) h.done = loadChecklistDone();
  const [cl, latest] = await Promise.all([h.checklist ? Promise.resolve(h.checklist) : api('/api/hardening/checklist'), h.result ? Promise.resolve(h.result) : latestScanResult('Hardening Check')]);
  h.checklist = cl; if (!h.result && latest) h.result = latest;
  const groups = cl.groups || []; if (!groups.some((g) => g.id === h.group)) h.group = groups.length ? groups[0].id : 'windows';
  view.innerHTML = `<div class="page-stack">
    <section class="card">
      <div class="card-head"><h3>This device</h3><span class="tag">Read-only</span><span class="spacer"></span><button class="btn primary" data-action="hard-run">${ic('lock', 16)} Check this device</button></div>
      <div id="hard-result" style="margin-top:12px">${h.result ? renderHardeningResult(h.result) : emptyBlock('No hardening check yet')}</div>
    </section>
    <section class="card">
      <div class="card-head"><h3>Hardening checklist</h3></div>
      <div class="tabs" style="margin-bottom:10px">${groups.map((g) => `<button class="tab${g.id === h.group ? ' active' : ''}" data-action="hard-group" data-group="${esc(g.id)}">${esc(g.title)}</button>`).join('')}</div>
      <div class="row between" style="margin-bottom:2px"><button class="btn sm ghost" data-action="hard-reset">Clear ticks in this group</button><span class="check-progress" id="hard-progress"></span></div>
      <div id="hard-list">${hardListHTML()}</div>
    </section>
  </div>`;
  const list = $('#hard-list');
  if (list) list.addEventListener('change', (ev) => {
    const cb = ev.target.closest('input[data-chk]'); if (!cb) return;
    if (cb.checked) h.done[cb.dataset.chk] = true; else delete h.done[cb.dataset.chk];
    saveChecklistDone(h.done);
    const row = cb.closest('.check-item'); if (row) row.classList.toggle('done', cb.checked);
    updateHardProgress();
  });
  updateHardProgress();
}
Sable.pages.hardening = { title: 'Hardening', subtitle: 'Device check and checklist', show: showHardening };
function renderHardeningResult(res) {
  const checks = res.checks || []; const s = res.summary || {};
  return `<div class="chips" style="margin-bottom:8px">
      <span class="chip">${esc(res.target || '')}</span><span class="chip">${esc(res.os || '')}</span><span class="chip">checked ${absTime(res.checked_at)}</span>
      <span class="mini-sev sev-low">${s.ok || 0} ok</span><span class="mini-sev sev-medium">${s.warn || 0} warn</span><span class="mini-sev sev-critical">${s.risk || 0} risk</span><span class="mini-sev sev-info">${s.unknown || 0} unknown · ${s.na || 0} n/a</span>
    </div>
    ${checks.map((c) => `<div class="check-row"><span class="hard-status ${esc(c.status)}">${esc(c.status)}</span><div class="grow"><div class="t">${esc(c.title || c.id)}</div>${c.detail ? `<div class="d">${esc(c.detail)}</div>` : ''}${c.advice ? `<div class="a"><b>Next:</b> ${esc(c.advice)}</div>` : ''}${hardFixHTML(c, res.os)}</div></div>`).join('')}
    ${recordedHTML(res.recorded)}`;
}
function hardFixHTML(c, os) {
  const f = c.fix; if (!f) return '';
  const key = os === 'Windows' ? 'windows' : os === 'Darwin' ? 'mac' : 'linux';
  const label = key === 'mac' ? 'macOS' : key === 'windows' ? 'Windows' : 'Linux';
  const cmds = ((f.commands || {})[key]) || [];
  const otherKeys = ['windows', 'mac', 'linux'].filter((k) => k !== key);
  const otherBlocks = [];
  otherKeys.forEach((k) => { otherBlocks.push('# ' + k + '\n' + ((((f.commands || {})[k]) || [])).join('\n')); });
  const others = otherBlocks.join('\n\n');
  return `<details class="fix-box"${(c.status === 'risk' || c.status === 'warn') ? ' open' : ''}>
    <summary><b>Fix:</b> ${esc(f.title || c.title)} <span class="tag">${esc(f.risk || 'low')} risk</span>${f.reversible ? ' <span class="tag violet">reversible</span>' : ''}</summary>
    <p class="small" style="margin:6px 0">${esc(f.summary || '')}</p>
    <ol class="small fix-steps">${(f.steps || []).map((s) => `<li>${esc(s)}</li>`).join('')}</ol>
    <div class="eyebrow">Commands for this computer (${esc(label)})</div>
    ${cmds.length ? cmds.map((x) => `<div class="row"><code class="evidence" style="flex:1">${esc(x)}</code>${copyLine(x, 'Copy')}</div>`).join('') : '<div class="muted small">No commands for this system.</div>'}
    ${others.length ? `<details class="fold"><summary>Commands for other systems</summary><pre class="code">${esc(others)}</pre></details>` : ''}
    ${f.undo ? `<p class="hint" style="margin-top:6px"><b>Undo / caution:</b> ${esc(f.undo)}</p>` : ''}
  </details>`;
}
function hardListHTML() {
  const h = $state.hard; const cl = h.checklist || { groups: [] };
  const g = (cl.groups || []).find((x) => x.id === h.group); if (!g) return '';
  return (g.items || []).map((it) => {
    const on = !!h.done[it.id];
    return `<div class="check-item${on ? ' done' : ''}">
      <input type="checkbox" id="chk-${esc(it.id)}" data-chk="${esc(it.id)}"${on ? ' checked' : ''}>
      <div class="check-item-body">
        <label class="check-title" for="chk-${esc(it.id)}">${esc(it.title)}</label>
        <div class="check-why">${esc(it.why || '')}</div>
        <div class="check-how"><pre>${esc(it.how || '')}</pre>${copyLine(it.how || '', 'Copy')}</div>
      </div>
    </div>`;
  }).join('');
}
function updateHardProgress() {
  const h = $state.hard; const el = $('#hard-progress'); if (!el) return;
  const g = ((h.checklist && h.checklist.groups) || []).find((x) => x.id === h.group); if (!g) { el.textContent = ''; return; }
  const items = g.items || []; const done = items.filter((it) => h.done[it.id]).length;
  el.textContent = `${done} of ${items.length} done`;
}
Sable.actions['hard-run'] = async (el) => {
  await busy(el, 'Checking...', async () => {
    const res = await api('/api/hardening/check', { method: 'POST', body: {} });
    $state.hard.result = res;
    const box = $('#hard-result'); if (box) box.innerHTML = renderHardeningResult(res);
    const s = res.summary || {};
    toast(`Hardening check: ${s.risk || 0} risk, ${s.warn || 0} warning(s), ${s.ok || 0} ok.`, (s.risk || s.warn) ? 'warn' : 'good');
    refreshStatus();
  });
};
Sable.actions['hard-group'] = (el) => {
  const h = $state.hard; h.group = el.dataset.group;
  $$('.tab[data-group]').forEach((b) => b.classList.toggle('active', b.dataset.group === h.group));
  const list = $('#hard-list'); if (list) list.innerHTML = hardListHTML();
  updateHardProgress();
};
Sable.actions['hard-reset'] = () => {
  const h = $state.hard; const g = ((h.checklist && h.checklist.groups) || []).find((x) => x.id === h.group); if (!g) return;
  (g.items || []).forEach((it) => { delete h.done[it.id]; });
  saveChecklistDone(h.done);
  const list = $('#hard-list'); if (list) list.innerHTML = hardListHTML();
  updateHardProgress(); toast('Ticks cleared for this group.', 'info', 1800);
};

/* ================= REPORTS ================= */
async function showReports(view) {
  const r = $state.reports;
  view.innerHTML = `<div class="page-stack">
    <section class="card">
      <div class="card-head"><h3>Export a report</h3></div>
      <div class="row wrap" style="margin-top:6px">
        <label class="label" for="rep-days">Period</label>
        <select class="select" id="rep-days" style="width:auto">${[['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['0', 'All time']].map(([v, l]) => `<option value="${v}"${r.days === v ? ' selected' : ''}>${l}</option>`).join('')}</select>
        <label class="check"><input type="checkbox" id="rep-res"${r.resolved ? ' checked' : ''}> Include resolved alerts</label>
      </div>
      <div class="row wrap" style="margin-top:12px">
        <button class="btn" data-action="report-preview">${ic('report', 16)} Preview Markdown</button>
        <button class="btn primary" data-action="report-download" data-format="pdf">${ic('download', 16)} Download PDF</button>
        <button class="btn" data-action="report-download" data-format="md">${ic('download', 16)} Download Markdown</button>
      </div>
      <div id="report-preview" style="margin-top:12px">${r.md ? `<pre class="report-preview">${esc(r.md)}</pre>` : emptyBlock('No preview yet')}</div>
    </section>
  </div>`;
}
Sable.pages.reports = { title: 'Reports', subtitle: 'PDF and Markdown export', show: showReports };
function syncReportOpts() {
  const r = $state.reports; const d = $('#rep-days'); if (d) r.days = d.value; const c = $('#rep-res'); if (c) r.resolved = c.checked;
}
Sable.actions['report-preview'] = async (el) => {
  syncReportOpts(); const r = $state.reports;
  await busy(el, 'Building report...', async () => {
    const res = await api(`/api/report?format=md&inline=1&days=${encodeURIComponent(r.days)}&resolved=${r.resolved ? '1' : '0'}`);
    r.md = res.markdown;
    const box = $('#report-preview'); if (box) box.innerHTML = `<pre class="report-preview">${esc(r.md)}</pre>`;
    toast('Preview updated.', 'good', 1800);
  });
};
Sable.actions['report-download'] = (el) => {
  syncReportOpts(); const r = $state.reports; const fmt = el.dataset.format === 'pdf' ? 'pdf' : 'md';
  const url = `/api/report?format=${fmt}&days=${encodeURIComponent(r.days)}&resolved=${r.resolved ? '1' : '0'}`;
  const a = document.createElement('a'); a.href = url; a.rel = 'noopener'; document.body.appendChild(a); a.click(); a.remove();
  toast(`Preparing the ${fmt === 'pdf' ? 'PDF' : 'Markdown'} download...`, 'info', 2600);
};

/* ================= RESEARCH ================= */
async function showResearch(view) {
  const r = await api('/api/research');
  const projects = (r.projects || []).map((p) => `<tr><td class="nowrap"><a href="${esc(p.repo)}" target="_blank" rel="noopener noreferrer">${esc(p.name)}</a></td><td class="stars">${esc(String(p.stars))}</td><td>${esc(p.what)}</td><td class="nowrap">${p.status && p.status !== 'Active' ? `<span class="badge warn">${esc(p.status)}</span>` : '<span class="badge good">Active</span>'}</td><td>${esc(p.use)}</td></tr>`).join('');
  const skills = (r.skills || []).map((s) => `<tr><td><b>${esc(s.skill)}</b></td><td>${esc(s.evidence)}</td><td>${esc(s.how)}</td></tr>`).join('');
  const sources = (r.sources || []).map((s) => `<li><a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.name)}</a></li>`).join('');
  view.innerHTML = `<div class="page-stack">
    <section class="card"><div class="eyebrow">Research notes · ${esc(r.updated || '')}</div><h2>What Sable is built on</h2></section>
    <section class="card"><div class="card-head"><h3>GitHub security projects people are watching</h3><span class="muted small">${esc(r.updated || '')}</span></div>
      <div class="table-wrap"><table class="table research-table"><thead><tr><th>Project</th><th>Stars</th><th>What it does</th><th>Status</th><th>How Sable uses it</th></tr></thead><tbody>${projects}</tbody></table></div></section>
    <section class="card"><div class="card-head"><h3>What SOC and security job ads ask for</h3></div>
      <div class="table-wrap"><table class="table research-table"><thead><tr><th>Skill</th><th>Evidence from hiring data</th><th>How Sable covers it</th></tr></thead><tbody>${skills}</tbody></table></div></section>
    <section class="card"><h3>Sources</h3><ul class="small muted" style="margin:8px 0 0;padding-left:18px;line-height:1.75">${sources}</ul></section>
  </div>`;
}
Sable.pages.research = { title: 'Research', subtitle: 'Projects, skills and sources', show: showResearch };

/* ================= SETTINGS ================= */
function orModelOptions(list, selected) {
  const models = (list && list.models) || [];
  const auto = (list && list.auto_model) || '';
  const sel = selected || '';
  let o = `<option value=""${sel ? '' : ' selected'}>Auto: first free model${auto ? ' (' + esc(auto) + ')' : ''}</option>`;
  if (!models.length) {
    if (sel) o += `<optgroup label="Saved"><option value="${esc(sel)}" selected>${esc(sel)}</option></optgroup>`;
    return o;
  }
  const free = models.filter((m) => m.free), paid = models.filter((m) => !m.free);
  const opt = (m) => `<option value="${esc(m.id)}"${m.id === sel ? ' selected' : ''}>${esc(m.name || m.id)} · ${esc(m.id)}</option>`;
  if (free.length) o += `<optgroup label="Free models (${free.length})">${free.map(opt).join('')}</optgroup>`;
  if (paid.length) o += `<optgroup label="Paid models (${paid.length})">${paid.map(opt).join('')}</optgroup>`;
  if (sel && !models.some((m) => m.id === sel)) o += `<optgroup label="Saved"><option value="${esc(sel)}" selected>${esc(sel)}</option></optgroup>`;
  return o;
}
async function showSettings(view) {
  const [st, sig] = await Promise.all([api('/api/settings'), api('/api/status')]);
  const s = st.settings; $state.status = sig; const lai = sig.local_ai || {};
  const bb = s.bounty || {};
  const h1u = bb.hackerone_user || {}, h1t = bb.hackerone_token || {}, bct = bb.bugcrowd_token || {};
  const bcRegion = bb.bugcrowd_region === 'eu' ? 'eu' : 'us';
  const orr = s.openrouter || {}; const ork = orr.key || {};
  let orModels = null;
  try { orModels = await api('/api/swarm/models?cached=1'); } catch (e) { orModels = null; }
  $state.orModels = orModels;
  const orCount = orModels && orModels.models ? orModels.models.length : 0;
  const openrouterCard = `<section class="card" id="openrouter-card">
      <div class="card-head"><h3>OpenRouter (agent swarm)</h3><span class="tag">${ic('bot', 13)} Stored locally</span><span class="spacer"></span>${ork.configured ? '<span class="badge good">key saved</span>' : '<span class="badge muted">no key</span>'}</div>
      <div class="two-col even" style="margin-top:6px">
        <div class="field"><label for="set-or-key">API key</label>
          <div class="row wrap" style="gap:6px">
            <input class="input mono" id="set-or-key" type="password" autocomplete="off" spellcheck="false" placeholder="${esc(ork.configured ? 'Saved (' + (ork.masked || '') + ')' : 'sk-or-v1-...')}" style="flex:1 1 220px"${ork.from_env ? ' disabled' : ''}>
            ${ork.saved && !ork.from_env ? '<button class="btn sm ghost" data-action="openrouter-key-clear">Clear</button>' : ''}
          </div>
          <span class="hint">${ork.configured ? (ork.from_env ? 'From environment' : 'Saved') : 'Not set'} · <a href="https://openrouter.ai/keys" target="_blank" rel="noopener noreferrer">openrouter.ai/keys ${ic('external', 12)}</a></span></div>
        <div class="field"><label for="set-or-model">Base model</label>
          <div class="row wrap" style="gap:6px">
            <select class="select" id="set-or-model" style="flex:1 1 260px"${orr.model_locked ? ' disabled' : ''}>${orModelOptions(orModels, orr.model || '')}</select>
            <button class="btn sm" data-action="openrouter-load-models">${ic('refresh', 14)} Load models</button>
          </div>
          <span class="hint" id="or-models-hint">${orCount ? esc(orCount + ' models · ' + (orModels.free_count || 0) + ' free · ' + (orModels.cached ? 'saved list' : 'live')) : 'Not loaded'}</span></div>
      </div>
      <div class="row wrap" style="margin-top:6px"><button class="btn primary" data-action="settings-save-openrouter">${ic('check', 15)} Save OpenRouter</button><button class="btn ghost" data-action="open-swarm">${ic('bot', 15)} Open Swarm</button><span class="hint">${orr.model_locked ? 'Model from environment' : 'Env: SABLE_OPENROUTER_KEY · SABLE_OPENROUTER_MODEL'}</span></div>
    </section>`;
  const bountyCard = `<section class="card">
      <div class="card-head"><h3>Bug bounty accounts</h3><span class="tag">${ic('key', 13)} Stored locally</span></div>
      <div class="two-col even" style="margin-top:6px">
        <div>
          <div class="label" style="margin-bottom:8px">HackerOne</div>
          <div class="field"><label for="set-h1-user">Username</label>
            <input class="input" id="set-h1-user" value="${esc(h1u.value || '')}" placeholder="Your HackerOne username" autocomplete="off" spellcheck="false"${h1u.from_env ? ' disabled' : ''}>
            <span class="hint"><a href="https://hackerone.com/settings/api_token/edit" target="_blank" rel="noopener noreferrer">HackerOne API token ${ic('external', 12)}</a></span></div>
          <div class="field"><label for="set-h1-token">API token</label>
            <div class="row wrap" style="gap:6px">
              <input class="input mono" id="set-h1-token" type="password" autocomplete="off" spellcheck="false" placeholder="${esc(h1t.configured ? 'Saved (' + (h1t.masked || '') + ')' : 'Paste API token')}" style="flex:1 1 200px"${h1t.from_env ? ' disabled' : ''}>
              ${h1t.saved && !h1t.from_env ? '<button class="btn sm ghost" data-action="bounty-key-clear" data-key="hackerone_token">Clear</button>' : ''}
            </div>
            <span class="hint">${h1t.configured ? (h1t.from_env ? 'From environment' : 'Saved') : 'Not set. Public list only.'}</span></div>
        </div>
        <div>
          <div class="label" style="margin-bottom:8px">Bugcrowd</div>
          <div class="field"><label for="set-bc-token">Hacker API token</label>
            <div class="row wrap" style="gap:6px">
              <input class="input mono" id="set-bc-token" type="password" autocomplete="off" spellcheck="false" placeholder="${esc(bct.configured ? 'Saved (' + (bct.masked || '') + ')' : 'Paste token (Token id:secret)')}" style="flex:1 1 200px"${bct.from_env ? ' disabled' : ''}>
              ${bct.saved && !bct.from_env ? '<button class="btn sm ghost" data-action="bounty-key-clear" data-key="bugcrowd_token">Clear</button>' : ''}
            </div>
            <span class="hint">${bct.configured ? (bct.from_env ? 'From environment' : 'Saved') : 'Not set. Public list only.'} <a href="https://bugcrowd.com/settings/api_credentials" target="_blank" rel="noopener noreferrer">Bugcrowd API credentials ${ic('external', 12)}</a></span></div>
          <div class="field"><label for="set-bc-region">Region</label>
            <select class="select" id="set-bc-region" style="width:auto"><option value="us"${bcRegion === 'eu' ? '' : ' selected'}>US</option><option value="eu"${bcRegion === 'eu' ? ' selected' : ''}>EU</option></select></div>
        </div>
      </div>
      <div class="row wrap" style="margin-top:6px"><button class="btn primary" data-action="settings-save-bounty">${ic('check', 15)} Save accounts</button><button class="btn ghost" data-action="goto" data-goto="bounty">${ic('target', 15)} Open Bug Bounty</button></div>
    </section>`;
  const keyRows = KEY_DEFS.map((k) => {
    const info = (s.keys && s.keys[k.id]) || {};
    const ph = info.configured ? `Saved (${info.masked}). Type a new key to replace it.` : 'Paste key here';
    return `<div class="field" style="margin-top:12px">
      <label for="key-${k.id}">${esc(k.label)}</label>
      <div class="row wrap">
        <input class="input mono" id="key-${k.id}" type="password" autocomplete="off" spellcheck="false" placeholder="${esc(ph)}" style="flex:1 1 260px"${info.from_env ? ' disabled' : ''}>
        ${info.saved && !info.from_env ? `<button class="btn sm ghost" data-action="key-clear" data-key="${esc(k.id)}">Clear saved key</button>` : ''}
      </div>
      <span class="hint">${info.configured ? (info.from_env ? 'From environment' : 'Configured') : 'Not set'} <a href="${esc(k.link)}" target="_blank" rel="noopener noreferrer">${esc(k.linkText)} ${ic('external', 12)}</a></span>
    </div>`;
  }).join('');
  view.innerHTML = `<div class="page-stack">
    <section class="card">
      <div class="card-head"><h3>Feed API keys</h3><span class="tag">${ic('key', 13)} Stored locally</span></div>
      ${keyRows}
      <div class="row wrap" style="margin-top:14px"><button class="btn primary" data-action="settings-save-keys">${ic('check', 15)} Save keys and refresh feeds</button></div>
    </section>
    <section class="card">
      <div class="card-head"><h3>Local AI helper</h3><span class="tag">Localhost / LAN only</span></div>
      <div class="note ${lai.online ? 'good' : 'warn'}">${lai.online ? `<b>Connected:</b> ${esc(lai.provider || 'local')} · ${esc(lai.base_url || '')} · ${esc(lai.selected_model || 'none')}` : `<b>No local model server</b> at ${esc(lai.base_url || '')}${lai.error ? ' (' + esc(String(lai.error).replace(/\.$/, '')) + ')' : ''}. Offline explainer in use.`}</div>
      <div class="field" style="margin-top:12px"><label for="set-ollama-url">Local model server URL</label><input class="input mono" id="set-ollama-url" value="${esc(s.ollama_url)}" placeholder="http://127.0.0.1:11434" spellcheck="false"${s.ollama_url_locked ? ' disabled' : ''}></div>
      <div class="field"><label for="set-ollama-model">Model name (optional)</label><input class="input mono" id="set-ollama-model" value="${esc(s.ollama_model || '')}" placeholder="e.g. llama3.2" spellcheck="false"${s.ollama_model_locked ? ' disabled' : ''}></div>
      <div class="row wrap"><button class="btn primary" data-action="settings-save-ai">Save</button><button class="btn" data-action="settings-test-ai">${ic('refresh', 15)} Check connection</button><button class="btn" data-action="settings-test-explain" data-offline="0">${ic('sparkles', 15)} Test alert explanation</button><button class="btn ghost" data-action="settings-test-explain" data-offline="1">Test offline explainer</button></div>
      <div id="ai-test-result" style="margin-top:12px"></div>
    </section>
    <section class="card">
      <div class="card-head"><h3>Threat intel</h3><span class="muted small">${sig.intel.feeds_ok}/${sig.intel.feeds_total} feeds live · updated ${fmtRel(sig.intel.updated_at)}</span></div>
      <div class="row wrap">
        <label class="label" for="set-refresh">Auto-refresh</label>
        <select class="select" id="set-refresh" style="width:auto">${[[0, 'Manual only'], [15, 'Every 15 minutes'], [30, 'Every 30 minutes'], [60, 'Every hour'], [120, 'Every 2 hours']].map(([v, l]) => `<option value="${v}"${Number(s.refresh_minutes) === v ? ' selected' : ''}>${l}</option>`).join('')}</select>
        <button class="btn" data-action="settings-save-intel">Save</button>
        <button class="btn" data-action="intel-refresh">${ic('refresh', 15)} Refresh now</button>
      </div>
    </section>
    ${bountyCard}
    ${openrouterCard}
    <section class="card">
      <div class="card-head"><h3>Theme</h3></div>
      <div class="theme-grid">${THEMES.map(([id, label, panel, a1, a2]) => `<button class="theme-swatch${document.documentElement.dataset.theme === id ? ' on' : ''}" type="button" data-action="theme-set" data-theme="${id}"><span class="sw" style="background:linear-gradient(135deg, ${panel} 46%, ${a1} 46%, ${a2})"></span>${esc(label)}</button>`).join('')}</div>
    </section>
    <section class="card">
      <div class="card-head"><h3>About</h3><span class="hint">${esc(sig.app)} ${esc(sig.version)}</span></div>
      ${sig.server.exposed ? `<div class="note warn" style="margin-bottom:10px"><b>Network exposed:</b> ${esc(sig.server.host)}:${sig.server.port}, no login.</div>` : ''}
      <dl class="dl">
        <dt>Data folder</dt><dd class="mono">${esc(sig.data_dir)}</dd>
        <dt>Listening on</dt><dd class="mono">${esc(sig.server.host)}:${sig.server.port}</dd>
        <dt>This device</dt><dd>${esc(sig.host.hostname)} · ${esc(sig.host.os)} ${esc(sig.host.release)}</dd>
        <dt>Feeds</dt><dd>${sig.intel.feeds_ok} live · ${sig.intel.feeds_needing_key} need a key · ${sig.intel.feeds_error} error</dd>
      </dl>
    </section>
  </div>`;
}
Sable.pages.settings = { title: 'Settings', subtitle: 'Keys, local AI and data', show: showSettings };

Sable.actions['key-clear'] = async (el) => {
  const key = el.dataset.key; const body = {}; body['clear_' + key] = true;
  await busy(el, 'Clearing...', async () => {
    await api('/api/settings', { method: 'POST', body });
    toast('Saved key cleared.', 'good'); await route(); refreshStatus();
  });
};
Sable.actions['bounty-key-clear'] = async (el) => {
  const key = el.dataset.key || ''; const body = {}; body['clear_' + key] = true;
  await busy(el, 'Clearing...', async () => {
    await api('/api/settings', { method: 'POST', body });
    toast('Saved value cleared.', 'good'); await route();
  });
};
Sable.actions['settings-save-bounty'] = async (el) => {
  const body = {};
  const u = $('#set-h1-user'), t = $('#set-h1-token'), b = $('#set-bc-token'), r = $('#set-bc-region');
  if (u && !u.disabled) body.hackerone_user = u.value.trim();
  if (t && !t.disabled && t.value.trim()) body.hackerone_token = t.value.trim();
  if (b && !b.disabled && b.value.trim()) body.bugcrowd_token = b.value.trim();
  if (r && !r.disabled) body.bugcrowd_region = r.value;
  await busy(el, 'Saving...', async () => {
    const res = await api('/api/settings', { method: 'POST', body });
    toast(res.note || 'Bug bounty accounts saved.', 'good');
    await route();
  });
};
Sable.actions['openrouter-key-clear'] = async (el) => {
  await busy(el, 'Clearing...', async () => {
    await api('/api/settings', { method: 'POST', body: { clear_openrouter_key: true } });
    toast('OpenRouter key cleared.', 'good'); await route();
  });
};
Sable.actions['openrouter-load-models'] = async (el) => {
  await busy(el, 'Loading...', async () => {
    try {
      const res = await api('/api/swarm/models?force=1');
      $state.orModels = res;
      const sel = $('#set-or-model'), hint = $('#or-models-hint');
      if (sel) sel.innerHTML = orModelOptions(res, sel.value || '');
      if (hint) hint.textContent = res.models.length + ' models · ' + res.free_count + ' free · live' + (res.note ? ' · ' + res.note : '');
      toast('Loaded ' + res.models.length + ' models (' + res.free_count + ' free).', 'good');
    } catch (e) { toast(e.message || String(e), 'error', 5500); }
  });
};
Sable.actions['settings-save-openrouter'] = async (el) => {
  const body = {};
  const k = $('#set-or-key'), m = $('#set-or-model');
  if (k && !k.disabled && k.value.trim()) body.openrouter_key = k.value.trim();
  if (m && !m.disabled) body.openrouter_model = m.value || '';
  if (!body.openrouter_key && !('openrouter_model' in body)) { toast('Paste a key or pick a model first.', 'warn'); return; }
  await busy(el, 'Saving...', async () => {
    const res = await api('/api/settings', { method: 'POST', body });
    toast(res.note || 'OpenRouter settings saved locally.', 'good');
    await route();
  });
};
Sable.actions['settings-save-keys'] = async (el) => {
  const body = {}; let any = false;
  for (const k of KEY_DEFS) { const inp = $('#key-' + k.id); if (!inp || inp.disabled) continue; const v = inp.value.trim(); if (v) { body[k.id] = v; any = true; } }
  if (!any) { toast('Paste at least one key first.', 'warn'); return; }
  await busy(el, 'Saving...', async () => {
    const res = await api('/api/settings', { method: 'POST', body });
    toast('Keys saved locally.', 'good');
    if (res.keys_changed && res.keys_changed.length) {
      el.innerHTML = `<span class="spinner sm"></span> Fetching keyed feeds...`;
      try {
        const rr = await api('/api/intel/refresh', { method: 'POST', body: {} });
        toast(rr.message || 'Feeds refreshed.', (rr.errors || []).length ? 'warn' : 'good', 5500);
      } catch (e) { toast('Keys saved, but the feed refresh failed: ' + e.message, 'warn', 5500); }
    }
    await route(); refreshStatus();
  });
};
Sable.actions['settings-save-ai'] = async (el) => {
  const url = $('#set-ollama-url'), model = $('#set-ollama-model'); const body = {};
  if (url && !url.disabled) body.ollama_url = url.value.trim();
  if (model && !model.disabled) body.ollama_model = model.value.trim();
  await busy(el, 'Saving...', async () => {
    const res = await api('/api/settings', { method: 'POST', body });
    toast('Local AI settings saved.' + (res.settings.local_ai_allowed ? '' : ' URL must be local - not saved.'), 'good');
    await route(); refreshStatus();
  });
};
Sable.actions['settings-save-intel'] = async (el) => {
  const sel = $('#set-refresh'); const v = sel ? Number(sel.value) : 30;
  await busy(el, 'Saving...', async () => {
    await api('/api/settings', { method: 'POST', body: { refresh_minutes: v } });
    toast(v === 0 ? 'Auto-refresh turned off.' : `Intel will refresh every ${v} minutes.`, 'good');
    await route();
  });
};
Sable.actions['settings-test-ai'] = async (el) => {
  await busy(el, 'Checking...', async () => {
    const res = await api('/api/localai/check', { method: 'POST', body: {} });
    const box = $('#ai-test-result');
    if (box) box.innerHTML = res.online
      ? `<div class="note good"><b>Connected.</b> ${esc(res.provider || 'local')} · ${esc(res.base_url || '')} · ${esc(res.selected_model || 'none')}${(res.models || []).length > 1 ? ` · ${res.models.length} models` : ''}</div>`
      : `<div class="note warn"><b>No local model server</b> at ${esc(res.base_url || '')}${res.error ? ': ' + esc(String(res.error).replace(/\.$/, '')) : ''}. Offline explainer in use.</div>`;
    toast(res.online ? 'Local AI helper is reachable.' : 'No local model server found.', res.online ? 'good' : 'warn');
    refreshStatus();
  });
};
Sable.actions['settings-test-explain'] = async (el) => {
  const offline = el.dataset.offline === '1';
  await busy(el, offline ? 'Running offline...' : 'Asking local AI...', async () => {
    const res = await api('/api/localai/test', { method: 'POST', body: { offline } });
    const box = $('#ai-test-result');
    if (box) box.innerHTML = `<div class="panel-box">
      <div class="row wrap" style="margin-bottom:6px"><span class="tag">${esc(res.model || (res.offline ? 'Built-in offline explainer' : 'Local model'))}</span>${res.alert ? `<span class="hint">Sample alert: ${esc(res.alert.title)}</span>` : ''}</div>
      <div class="explain-text" style="margin:4px 0 0">${esc(res.text || '')}</div>
      ${res.note ? `<div class="note warn" style="margin-top:8px">${esc(res.note)}</div>` : ''}
    </div>`;
    toast(offline ? 'Offline explainer works.' : (res.offline ? 'Used the offline explainer (no local model available).' : 'Local model answered.'), res.offline && !offline ? 'warn' : 'good', 4200);
    refreshStatus();
  });
};
