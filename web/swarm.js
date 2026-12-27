// Sable 2.3.0 - Agent swarm panel: OpenRouter agents on a shared board, queue and verifier. Drafts only.
const SWARM_CLASS_LABEL = { access: 'Access', logic: 'Logic', api_cloud: 'API & cloud', ai_llm: 'AI / LLM', chain: 'Chain' };
let swarmTimer = null;

function swarmState() {
  if (!$state.swarm) $state.swarm = { data: null, error: '' };
  return $state.swarm;
}

function swarmStatusBadge(s) {
  if (s === 'running') return '<span class="badge good">running</span>';
  if (s === 'paused') return '<span class="badge warn">paused</span>';
  if (s === 'done') return '<span class="tag violet">done</span>';
  if (s === 'stopped') return '<span class="badge muted">stopped</span>';
  if (s === 'error') return '<span class="badge bad">error</span>';
  return '<span class="badge muted">idle</span>';
}

function swarmAgentCard(a) {
  const st = a.status || 'idle';
  return `<div class="agent-card agent-${esc(st)}">
    <div class="agent-head"><span class="agent-dot"></span><strong>${esc(a.name || a.id)}</strong><span class="spacer"></span>${st === 'working' ? '<span class="spinner sm"></span>' : `<span class="hint">${esc(String(a.done || 0))} done</span>`}</div>
    <div class="agent-doing">${esc(a.doing || 'Waiting')}</div>
  </div>`;
}

function swarmCoverageHTML(d) {
  const run = d.status || {};
  const plan = run.plan || {};
  const total = plan.total || 0, covered = plan.covered || 0;
  const pct = total ? Math.round(100 * covered / total) : 0;
  const byClass = plan.by_class || {}, covClass = plan.covered_by_class || {};
  const chips = Object.keys(byClass).map((c) => `<span class="chip${(covClass[c] || 0) >= byClass[c] ? ' on' : ''}">${esc(SWARM_CLASS_LABEL[c] || c)} ${esc(String(covClass[c] || 0))}/${esc(String(byClass[c]))}</span>`).join('');
  return `<section class="card">
    <div class="card-head"><h3>Planner map coverage</h3><span class="chip">${esc(String(covered))}/${esc(String(total))} planned areas</span></div>
    <div class="coverage" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><span style="width:${pct}%"></span></div>
    <div class="chips" style="margin-top:10px">${chips || '<span class="hint">No plan yet.</span>'}</div>
    <div class="row wrap" style="margin-top:10px;gap:6px">
      <span class="chip">Requests ${esc(String(run.requests || 0))}/${esc(String(run.budget || 0))}</span>
      <span class="chip">Queue ${esc(String(((run.board || {}).queue || []).length))}</span>
      <span class="chip">LLM calls ${esc(String(run.llm_used || 0))}</span>
      ${(run.llm || {}).rate_limits ? `<span class="chip">429 retries ${esc(String(run.llm.rate_limits))}</span>` : ''}
      ${run.started_at ? `<span class="chip">Started ${esc(fmtRel(run.started_at))}</span>` : ''}
      ${run.elapsed ? `<span class="chip">${esc(String(run.elapsed))}s</span>` : ''}
      ${plan.llm_areas ? `<span class="chip on">Planner LLM areas ${esc(String(plan.llm_areas))}</span>` : ''}
      ${plan.refused_areas ? `<span class="chip">Refused outside scope ${esc(String(plan.refused_areas))}</span>` : ''}
    </div>
  </section>`;
}

function swarmInner(st) {
  const sw = swarmState();
  const d = sw.data;
  const p = st.program;
  if (sw.error) return `<section class="card"><div class="note bad">${esc(sw.error)}</div></section>`;
  if (!d) return `<section class="card"><div class="loading"><span class="spinner"></span> Loading swarm status...</div></section>`;
  const run = d.status || {};
  const status = run.status || 'idle';
  const active = status === 'running' || status === 'paused';
  const live = active && run.running !== false;
  const blocked = (p && p.blockers || []).length > 0;
  const sched = run.schedule || {};
  const schedOpts = (d.schedule_options || [[0, 'Off']]).map(([m, l]) => `<option value="${m}"${Number(sched.minutes || 0) === Number(m) ? ' selected' : ''}>${esc(l)}</option>`).join('');
  const orInfo = d.openrouter || {};
  const agents = run.agents || {};
  const order = run.agent_order || Object.keys(agents);
  const findings = run.findings || [];
  const leads = (run.board && run.board.leads || []).slice().reverse();
  const log = (run.log || []).slice(-12).reverse();
  const progName = (run.program && run.program.name) || '';
  const modeChip = run.llm_enabled ? `<span class="tag violet">${ic('bot', 13)} OpenRouter: ${esc(run.model || '')}</span>` : `<span class="chip">Rule-based agents${orInfo.key_set ? '' : ' · no OpenRouter key'}</span>`;
  return `
    ${blockersHTML(p)}
    <section class="card">
      <div class="card-head"><h3>Agent swarm</h3>${swarmStatusBadge(status)}${modeChip}
        <span class="spacer"></span>${run.mode ? `<span class="hint">${esc(run.mode)} run${progName ? ' · ' + esc(progName) : ''}</span>` : ''}</div>
      <div class="row wrap" style="gap:8px;align-items:center">
        <button class="btn primary" data-action="swarm-start"${active || blocked || !p ? ' disabled title="Resolve the blockers first."' : ''}>${ic('play', 15)} Start swarm</button>
        ${status === 'running' ? `<button class="btn" data-action="swarm-pause">${ic('target', 15)} Pause</button>` : ''}
        ${status === 'paused' ? `<button class="btn primary" data-action="swarm-resume">${ic('play', 15)} Resume</button>` : ''}
        <button class="btn ghost" data-action="swarm-stop"${active ? '' : ' disabled'}>${ic('x', 15)} Stop</button>
        <span class="spacer"></span>
        <label class="label" for="swarm-sched">Schedule</label>
        <select class="select" id="swarm-sched" data-change="swarm-schedule" style="width:auto"${!p ? ' disabled' : ''}>${schedOpts}</select>
      </div>
      ${run.stop_reason ? `<div class="note ${status === 'error' ? 'bad' : status === 'done' ? 'good' : ''}" style="margin-top:10px"><b>${esc(status)}:</b> ${esc(run.stop_reason)}</div>` : ''}
      ${run.llm_note ? `<div class="note ${run.llm_enabled ? 'warn' : ''}" style="margin-top:10px">${esc(run.llm_note)}</div>` : ''}
      ${sched.enabled ? `<div class="note" style="margin-top:10px">Scheduled: ${esc(sched.label || '')} for <b>${esc(sched.name || sched.handle || '')}</b>${sched.next_at ? ` · next run ${esc(new Date(sched.next_at * 1000).toLocaleString())}` : ''}.</div>` : ''}
    </section>
    ${swarmCoverageHTML(d)}
    <section class="card">
      <div class="card-head"><h3>Agents</h3><span class="hint">${esc(String(order.length))} roles</span></div>
      <div class="agent-grid">${order.map((id) => swarmAgentCard(agents[id] || { id, name: id, status: 'idle', doing: 'Waiting' })).join('')}</div>
    </section>
    <div class="two-col">
      <section class="card">
        <div class="card-head"><h3>Verified findings</h3><span class="chip on">${esc(String(findings.length))}</span></div>
        ${findings.length ? `<div class="list-rows">${findings.map((f) => `<div class="finding sev-${BOUNTY_SEV_ORDER.indexOf(f.severity) >= 0 ? esc(f.severity) : 'info'}">
          <div class="finding-head">${sevBadge(f.severity)}<strong>${esc(f.title)}</strong>${f.drafts ? '<span class="badge good">drafts</span>' : ''}</div>
          <div class="hint mono">${esc(f.endpoint || '')}</div>
          <div class="row wrap" style="margin-top:6px;gap:6px">
            <span class="chip on">${esc(f.class_label || SWARM_CLASS_LABEL[f.flaw_class] || f.flaw_class || '')}</span>
            <span class="chip">Confidence: ${esc(f.confidence || 'high')}</span>
            <span class="chip">Chain steps: ${esc(String(f.chain_steps || 0))}</span>
            ${f.llm_planned ? '<span class="chip">Planner LLM area</span>' : ''}
          </div>
          ${f.why ? `<p class="hint" style="margin:6px 0 0"><b>Why this matters:</b> ${esc(f.why)}</p>` : ''}
          <div class="row wrap" style="margin-top:8px;gap:6px">
            <button class="btn sm" data-action="bounty-draft" data-id="${esc(String(f.finding_id || ''))}"${f.finding_id ? '' : ' disabled'}>${ic('report', 14)} Open drafts</button>
            <button class="btn sm ghost" data-action="bounty-verify" data-id="${esc(String(f.finding_id || ''))}"${f.finding_id ? '' : ' disabled'}>${ic('check', 14)} Verify</button>
          </div>
        </div>`).join('')}</div>` : '<div class="hint">No verified findings yet.</div>'}
      </section>
      <section class="card">
        <div class="card-head"><h3>Lead board</h3><span class="chip">${esc(String(leads.length))}</span><span class="hint">newest first</span></div>
        ${leads.length ? `<div class="list-rows">${leads.slice(0, 16).map((b) => {
          const bcls = b.status === 'verified' ? 'badge good' : b.status === 'rejected' ? 'badge bad' : b.status === 'chained' ? 'tag violet' : 'badge warn';
          return `<div class="event-row">
            <div class="event-title">${sevBadge(b.severity)} <strong>${esc(b.title)}</strong></div>
            <div class="event-meta"><span class="${bcls}">${esc(b.status || 'claimed')}</span> <span class="chip">${esc((d.agents[b.agent] || {}).name || b.agent || '')}</span> <span class="chip">${esc(SWARM_CLASS_LABEL[b.flaw_class] || b.flaw_class || '')}</span> <span class="hint">${esc(b.note || '')}</span></div>
          </div>`;
        }).join('')}</div>` : '<div class="hint">No leads posted yet.</div>'}
        ${(run.board && run.board.queue || []).length ? `<details class="fix-box" style="margin-top:8px"><summary>Queue · ${(run.board.queue || []).length} waiting</summary><ul class="scope-list" style="margin-top:6px">${(run.board.queue || []).slice(0, 12).map((q) => `<li><span class="chip">${esc(SWARM_CLASS_LABEL[q.class] || q.class || '')}</span> <span class="mono">${esc(q.path || q.endpoint || '')}</span> <span class="hint">${esc(q.hypothesis || '')}</span></li>`).join('')}</ul></details>` : ''}
      </section>
    </div>
    <section class="card">
      <div class="card-head"><h3>Swarm log</h3><span class="hint">latest first</span></div>
      ${log.length ? `<div class="list-rows">${log.map((e) => `<div class="event-row"><div class="event-meta"><span class="chip">${esc(e.agent || '')}</span> <span class="hint">${esc(fmtRel(e.at || ''))}</span></div><div class="event-title">${esc(e.text || '')}</div></div>`).join('')}</div>` : '<div class="hint">Nothing yet.</div>'}
    </section>`;
}

function swarmHTML(st) {
  if (!st.handle) {
    return `<section class="card">${emptyBlock('No program selected')}</section>`;
  }
  if (!st.program) return `<section class="card"><div class="loading"><span class="spinner"></span> Loading program...</div></section>`;
  return `<div id="swarm-root">${swarmInner(st)}</div>`;
}

const SwarmUI = {
  async refresh() {
    const sw = swarmState();
    try { sw.data = await api('/api/swarm/overview'); sw.error = ''; } catch (e) { sw.error = e.message || String(e); }
    return sw.data;
  },
  async poll() {
    const sw = swarmState();
    try {
      const s = await api('/api/swarm/status');
      sw.data = Object.assign({}, sw.data || {}, { status: s });
      sw.error = '';
    } catch (e) { sw.error = e.message || String(e); }
    return sw.data;
  },
  render() {
    const root = document.getElementById('swarm-root');
    if (!root) return;
    root.innerHTML = swarmInner(bState());
  },
  begin() {
    if (swarmTimer) { clearTimeout(swarmTimer); swarmTimer = null; }
    const tick = async () => {
      const root = document.getElementById('swarm-root');
      const st = bState();
      if (!root || st.tab !== 'swarm') { swarmTimer = null; return; }
      const sw = swarmState();
      if (!sw.data) await SwarmUI.refresh(); else await SwarmUI.poll();
      SwarmUI.render();
      const s = (((sw.data || {}).status) || {}).status;
      swarmTimer = setTimeout(tick, (s === 'running' || s === 'paused') ? 1500 : 5000);
    };
    swarmTimer = setTimeout(tick, 10);
  },
};

Sable.actions['open-swarm'] = () => { const st = bState(); st.tab = 'swarm'; if (typeof go === 'function') go('bounty'); };

Sable.actions['swarm-start'] = async (el) => {
  const p = bState().program; if (!p) return;
  await busy(el, 'Starting...', async () => {
    await api('/api/swarm/start', { method: 'POST', body: { platform: p.platform, handle: p.handle } });
    toast('Swarm started.', 'good');
    await SwarmUI.refresh(); SwarmUI.render(); SwarmUI.begin();
  });
};
Sable.actions['swarm-pause'] = async (el) => {
  await busy(el, 'Pausing...', async () => { await api('/api/swarm/pause', { method: 'POST', body: {} }); toast('Swarm paused.', 'info'); await SwarmUI.poll(); SwarmUI.render(); });
};
Sable.actions['swarm-resume'] = async (el) => {
  await busy(el, 'Resuming...', async () => { await api('/api/swarm/resume', { method: 'POST', body: {} }); toast('Swarm resumed.', 'good'); await SwarmUI.poll(); SwarmUI.render(); });
};
Sable.actions['swarm-stop'] = async (el) => {
  await busy(el, 'Stopping...', async () => {
    await api('/api/swarm/stop', { method: 'POST', body: {} });
    toast('Stopping. Partial results are kept.', 'info', 5000);
    await SwarmUI.poll(); SwarmUI.render(); SwarmUI.begin();
  });
};
