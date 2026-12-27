'use strict';
/* Sable core: helpers, icons, router, chrome. */
const Sable = { pages: {}, actions: {}, state: { status: null, page: '', arg: '', pollTimer: null, world: null, dash: null, alertFilters: null, alertOpen: null } };
const $state = Sable.state;
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const MODULE_META = {
  'AI Shield': { page: 'ai', ic: 'sparkles' }, 'Phishing Check': { page: 'ai', ic: 'sparkles' },
  'Endpoint Check': { page: 'endpoint', ic: 'cpu' }, 'Log Analyzer': { page: 'endpoint', ic: 'report' },
  'Code Scan': { page: 'code', ic: 'code' }, 'Network Capture': { page: 'network', ic: 'network' },
  'Live Connections': { page: 'network', ic: 'network' }, 'File Signature Scan': { page: 'files', ic: 'file' },
  'File Triage': { page: 'files', ic: 'file' }, 'File Integrity': { page: 'files', ic: 'file' },
  'Hardening Check': { page: 'hardening', ic: 'lock' },
  'Advanced Detection': { page: 'detect', ic: 'radar' }, 'Detection Self-Test': { page: 'detect', ic: 'radar' },
  'Installed Software': { page: 'software', ic: 'box' },
  'AI Tool Guard': { page: 'ai', ic: 'sparkles' }, 'Scam & Voice Check': { page: 'ai', ic: 'sparkles' },
  'AI Tool Guard Self-Test': { page: 'ai', ic: 'sparkles' }
};
const ICONS = {
  dashboard: '<rect x="3" y="3" width="7.5" height="7.5" rx="1.8"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.8"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1.8"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.8"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.8 2.6 4.2 5.6 4.2 9s-1.4 6.4-4.2 9c-2.8-2.6-4.2-5.6-4.2-9S9.2 5.6 12 3z"/>',
  bell: '<path d="M18 8a6 6 0 10-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9z"/><path d="M10.3 21a2 2 0 003.4 0"/>',
  sparkles: '<path d="M12 3l1.9 4.9L18.8 9.8l-4.9 1.9L12 16.6l-1.9-4.9L5.2 9.8l4.9-1.9L12 3z"/><path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8L19 15z"/>',
  cpu: '<rect x="6" y="6" width="12" height="12" rx="2.2"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/><path d="M9 2.5v3.5M15 2.5v3.5M9 18v3.5M15 18v3.5M2.5 9H6M2.5 15H6M18 9h3.5M18 15h3.5"/>',
  code: '<path d="M8.5 7.5L4 12l4.5 4.5M15.5 7.5L20 12l-4.5 4.5M13.5 5.5l-3 13"/>',
  network: '<circle cx="12" cy="5" r="2.4"/><circle cx="5" cy="18" r="2.4"/><circle cx="19" cy="18" r="2.4"/><path d="M12 7.4v4.6M12 12l-5.6 4M12 12l5.6 4"/>',
  file: '<path d="M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8l-5-5z"/><path d="M14 3v5h5M9 13h6M9 17h4"/>',
  lock: '<rect x="4.5" y="10.5" width="15" height="10" rx="2.2"/><path d="M8 10.5V7.5a4 4 0 018 0v3M12 14.5v2.5"/>',
  report: '<path d="M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8l-5-5z"/><path d="M14 3v5h5M9 12h6M9 15.5h6"/>',
  book: '<path d="M4 5.5A2.5 2.5 0 016.5 3H20v15H6.5A2.5 2.5 0 004 20.5V5.5z"/><path d="M4 18.5A2.5 2.5 0 016.5 16H20"/>',
  gear: '<path d="M4 7h9M18.5 7H20M4 17h2M9.5 17H20"/><circle cx="15.5" cy="7" r="2.4"/><circle cx="7.5" cy="17" r="2.4"/>',
  refresh: '<path d="M20 12a8 8 0 11-2.3-5.6"/><path d="M20 4v4.5h-4.5"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 012-2h10"/>',
  check: '<path d="M4.5 12.5l5 5 10-11"/>',
  download: '<path d="M12 3.5v12M7 11l5 5 5-5M4 20.5h16"/>',
  external: '<path d="M14 4h6v6M20 4l-9 9M18 14v4a2 2 0 01-2 2H6a2 2 0 01-2-2V8a2 2 0 012-2h4"/>',
  play: '<path d="M7 4.5l12 7.5-12 7.5v-15z"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  image: '<rect x="3" y="4" width="18" height="16" rx="2.5"/><circle cx="8.5" cy="9.5" r="1.6"/><path d="M21 16l-5-5-9 9"/>',
  key: '<circle cx="7.5" cy="15.5" r="3.5"/><path d="M10 13L20 3M15.5 7.5l3 3M18 5l2 2"/>',
  radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.6"/><path d="M12 12l6-4.4"/>',
  shield: '<path d="M12 3l8 3v6c0 5-3.4 8.8-8 10-4.6-1.2-8-5-8-10V6l8-3z"/><path d="M12 8.5v4M12 15.8v.4"/>',
  target: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.2"/><path d="M12 1.8v3.4M12 18.8v3.4M1.8 12h3.4M18.8 12h3.4"/>',
  pin: '<path d="M12 21s7-5.5 7-11a7 7 0 10-14 0c0 5.5 7 11 7 11z"/><circle cx="12" cy="10" r="2.5"/>',
  box: '<path d="M21 8l-9-5-9 5 9 5 9-5z"/><path d="M3 8v8l9 5 9-5V8M12 13v8"/>',
  bot: '<rect x="4" y="8" width="16" height="11" rx="3"/><path d="M12 8V4.5M9 4.5h6"/><circle cx="9" cy="13.5" r="1.2"/><circle cx="15" cy="13.5" r="1.2"/><path d="M9.5 16.5h5"/>'
};
function ic(name, size = 18) {
  return `<svg class="ic" viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ''}</svg>`;
}
const THEMES = [
  ['midnight-blue', 'Midnight blue', '#101624', '#6ea8ff', '#8b7cf6'],
  ['forest-night', 'Forest night', '#101a14', '#7bd88f', '#d9c35a'],
  ['ocean-deep', 'Ocean deep', '#081a24', '#35d0d8', '#4f9cff'],
  ['monochrome', 'Monochrome', '#141414', '#f2f2f2', '#a8a8a8'],
  ['nord-frost', 'Nord frost', '#2e3440', '#88c0d0', '#a3be8c'],
  ['terminal-green', 'Terminal green', '#060d08', '#39ff88', '#b6ff5c']
];
function themeId(name) { return THEMES.some((t) => t[0] === name) ? name : 'midnight-blue'; }
function applyTheme(name, save = true) {
  const id = themeId(name);
  document.documentElement.dataset.theme = id;
  const meta = document.querySelector('meta[name="theme-color"]');
  const panel = getComputedStyle(document.documentElement).getPropertyValue('--panel').trim();
  if (meta && panel) meta.setAttribute('content', panel);
  if (save) { try { localStorage.setItem('sable.theme', id); } catch (e) { /* ignore */ } }
  const pick = $('#theme-pick'); if (pick && pick.value !== id) pick.value = id;
  $$('.theme-swatch').forEach((b) => b.classList.toggle('on', b.dataset.theme === id));
}
applyTheme((() => { try { return localStorage.getItem('sable.theme') || 'midnight-blue'; } catch (e) { return 'midnight-blue'; } })(), false);
function absTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
function fmtRel(iso) {
  if (!iso) return 'never';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '—';
  const diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 0) {
    const f = -diff;
    if (f < 3600) return 'in ' + Math.max(1, Math.round(f / 60)) + 'm';
    if (f < 86400) return 'in ' + Math.round(f / 3600) + 'h';
    return absTime(iso);
  }
  if (diff < 50) return 'just now';
  if (diff < 3600) return Math.round(diff / 60) + 'm ago';
  if (diff < 86400) return Math.round(diff / 3600) + 'h ago';
  if (diff < 86400 * 30) return Math.round(diff / 86400) + 'd ago';
  return absTime(iso);
}
function sevBadge(sev) {
  const s = ['critical', 'high', 'medium', 'low', 'info'].includes(sev) ? sev : 'info';
  return `<span class="badge sev-${s}">${esc(sev || 'info')}</span>`;
}
function statusPill(st) {
  if (st === 'resolved') return '<span class="badge good">resolved</span>';
  if (st === 'ack') return '<span class="badge muted">acknowledged</span>';
  return '<span class="badge warn">open</span>';
}
function options(list, current, labels = {}) {
  return list.map((v) => `<option value="${esc(v)}"${v === current ? ' selected' : ''}>${esc(labels[v] || v)}</option>`).join('');
}
function loadingHTML(text = 'Loading...') {
  return `<div class="loading"><span class="spinner"></span> ${esc(text)}</div>`;
}
function errorInline(e) {
  return `<div class="error-inline">${esc(e && e.message ? e.message : String(e))}</div>`;
}
function notesHTML(notes) {
  if (!Array.isArray(notes) || !notes.length) return '';
  return `<div class="note warn" style="margin-top:10px"><b>Notes</b><ul>${notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul></div>`;
}
function copyLine(text, label = 'Copy') {
  return `<button class="btn sm ghost" data-action="copy" data-copy="${esc(text)}" title="${esc(label)}">${ic('copy', 15)} ${esc(label)}</button>`;
}
async function api(path, opts = {}) {
  const init = { method: opts.method || 'GET', headers: {} };
  if (opts.body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(opts.body); }
  let res;
  try { res = await fetch(path, init); } catch (e) { throw new Error('Cannot reach the local Sable server. Is it still running?'); }
  let json;
  try { json = await res.json(); } catch (e) { throw new Error('Unexpected response from the server (HTTP ' + res.status + ').'); }
  if (!json || !json.ok) throw new Error((json && json.error) || ('Request failed (HTTP ' + res.status + ')'));
  return json.data;
}
function toast(msg, kind = 'info', ms = 4200) {
  const box = $('#toasts'); if (!box) return;
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .25s'; setTimeout(() => el.remove(), 260); }, ms);
}
function openModal(html, cls = '') {
  const root = $('#modal-root');
  root.innerHTML = `<div class="modal-backdrop" data-action="modal-close"><div class="modal ${cls}" role="dialog" aria-modal="true">${html}</div></div>`;
  document.body.classList.add('modal-open');
  const f = root.querySelector('button, a, input, select, textarea');
  if (f) try { f.focus({ preventScroll: true }); } catch (e) { /* ignore */ }
}
function closeModal() {
  const root = $('#modal-root'); if (!root) return;
  root.innerHTML = ''; document.body.classList.remove('modal-open');
}
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied to clipboard', 'good', 1800); return; } catch (e) { /* fall back */ }
  const ta = document.createElement('textarea');
  ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); toast('Copied to clipboard', 'good', 1800); } catch (e) { toast('Could not copy automatically.', 'error'); }
  ta.remove();
}
async function busy(el, label, fn) {
  const old = el ? el.innerHTML : '';
  if (el) { el.disabled = true; el.classList.add('is-busy'); el.innerHTML = `<span class="spinner sm"></span> ${esc(label || 'Working...')}`; }
  try { return await fn(); } finally {
    if (el && el.isConnected) { el.disabled = false; el.classList.remove('is-busy'); el.innerHTML = old; }
  }
}
function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result));
    r.onerror = () => reject(new Error('Could not read the file.'));
    r.readAsDataURL(file);
  });
}
function sortFindings(findings) {
  return (findings || []).slice().sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
}
function findingCard(f) {
  const sev = ['critical', 'high', 'medium', 'low', 'info'].includes(f.severity) ? f.severity : 'info';
  const ev = f.evidence !== undefined && f.evidence !== null && String(f.evidence).trim() !== '' ? String(f.evidence) : '';
  return `<div class="finding sev-${sev}">
    <div class="finding-head">${sevBadge(sev)} <strong>${esc(f.title || 'Finding')}</strong>${f.mitre ? `<span class="tag violet">${esc(f.mitre)}</span>` : ''}${f.rule ? `<span class="tag">${esc(f.rule)}</span>` : ''}</div>
    ${f.detail ? `<p>${esc(f.detail)}</p>` : ''}
    ${ev ? `<code class="evidence">${esc(ev)}</code>` : ''}
    ${f.advice ? `<p class="advice"><strong>Next:</strong> ${esc(f.advice)}</p>` : ''}
  </div>`;
}
function findingsBlock(findings) {
  if (!findings || !findings.length) return '<div class="note good">No findings from this check.</div>';
  return sortFindings(findings).map(findingCard).join('');
}
function recordedHTML(rec) {
  if (!rec) return '';
  if (rec.scan_id === undefined && rec.alert_id === undefined) return '';
  if (rec.alert_id !== undefined && rec.scan_id === undefined) {
    return rec.alert_id ? `<p class="hint" style="margin-top:8px">Alert #${rec.alert_id}${rec.created ? ' (new)' : ' (updated)'}.</p>` : '';
  }
  const parts = [];
  if (rec.alerts_created) parts.push(rec.alerts_created + ' new alert' + (rec.alerts_created === 1 ? '' : 's'));
  if (rec.alerts_updated) parts.push(rec.alerts_updated + ' updated');
  return `<p class="hint" style="margin-top:8px">Saved. ${parts.length ? 'Alerts: ' + parts.join(', ') + '.' : 'No new alerts.'}</p>${autoResponseHTML(rec)}`;
}
function autoResponseHTML(rec) {
  const auto = rec && rec.auto_response;
  if (!Array.isArray(auto) || !auto.length) return '';
  return `<div class="note" style="margin-top:8px"><b>Auto-response</b><ul style="margin:4px 0 0;padding-left:18px">${auto.map((a) => `<li><code>${esc(a.action)}</code> <span class="badge ${a.status === 'done' ? 'good' : a.status === 'failed' ? 'critical' : 'warn'}">${esc(a.status)}</span>${a.targets && a.targets.length ? ' — ' + esc(a.targets.join(', ')) : ''}${a.note ? ' · ' + esc(a.note) : ''}</li>`).join('')}</ul></div>`;
}
function verdictBanner(cls, word, sub, score) {
  return `<div class="verdict verdict-${cls}"><div><div class="verdict-word">${esc(word)}</div><div class="verdict-sub">${esc(sub)}</div></div><div class="score"><div class="score-num">${Number(score) || 0}<span>/100</span></div><div class="meter"><i style="width:${Math.max(2, Math.min(100, Number(score) || 0))}%"></i></div></div></div>`;
}
function errBox(e) {
  return `<div class="card error-card"><h3>Something went wrong</h3><p class="muted" style="margin-top:6px">${esc(e && e.message ? e.message : String(e))}</p><p style="margin-top:12px"><button class="btn" data-action="retry">Try again</button></p></div>`;
}
function go(page) { closeModal(); closeSidebar(); location.hash = '#/' + page; }

/* ---------- chrome & router ---------- */
function closeSidebar() {
  const sb = $('#sidebar'), sc = $('#sidebar-scrim');
  if (sb) sb.classList.remove('open'); if (sc) sc.classList.remove('show');
}
async function refreshStatus() {
  try {
    const s = await api('/api/status'); $state.status = s;
    const badge = $('#nav-alert-badge'); const open = s.counts.active_total || 0;
    if (badge) { badge.hidden = !open; badge.textContent = open > 99 ? '99+' : String(open); }
    const chip = $('#ai-chip'); const lai = s.local_ai || {}; const ok = !!lai.online;
    const dot = chip ? $('.dot', chip) : null; if (dot) dot.className = 'dot ' + (ok ? 'ok' : 'idle');
    const txt = $('#ai-chip-text'); if (txt) txt.textContent = ok ? ('Local AI: ' + (lai.selected_model || lai.provider || 'ready')) : 'Local AI: built-in';
    if (chip) chip.title = ok ? ('Local AI: ' + (lai.base_url || '')) : 'Local AI: built-in';
    const pill = $('#bind-pill');
    if (pill) {
      if (s.mode === 'desktop' && !s.server.exposed) { pill.textContent = 'Desktop app'; pill.className = 'pill'; pill.title = s.server.host + ':' + s.server.port; }
      else if (s.server.exposed) { pill.textContent = 'Network exposed'; pill.className = 'pill warn'; pill.title = 'Listening on ' + s.server.host + ', no login'; }
      else { pill.textContent = 'Local only'; pill.className = 'pill'; pill.title = s.server.host + ':' + s.server.port; }
    }
    const ver = $('#sidebar-version'); if (ver) { ver.textContent = 'v' + s.version; ver.title = s.app + ' ' + s.version; }
  } catch (e) {
    const dot = $('#ai-chip .dot'); if (dot) dot.className = 'dot err';
    const txt = $('#ai-chip-text'); if (txt) txt.textContent = 'Server offline';
  }
}
function parseHash() {
  const h = location.hash.replace(/^#\/?/, '');
  const [page, ...rest] = h.split('/');
  return { page: page || 'dashboard', arg: rest.join('/') || '' };
}
async function route() {
  if ($state.pollTimer) { clearTimeout($state.pollTimer); $state.pollTimer = null; }
  const { page, arg } = parseHash();
  const key = Sable.pages[page] ? page : 'dashboard';
  const def = Sable.pages[key];
  $state.page = key; $state.arg = arg;
  $$('.nav-item').forEach((a) => a.classList.toggle('active', a.dataset.page === key));
  const pt = $('#page-title'), ps = $('#page-subtitle');
  if (pt) pt.textContent = def.title; if (ps) ps.textContent = def.subtitle || '';
  document.title = def.title + ' - Sable';
  closeSidebar(); closeModal();
  const view = $('#view');
  view.innerHTML = loadingHTML('Loading ' + def.title.toLowerCase() + '...');
  try { await def.show(view, arg); } catch (e) { console.error(e); view.innerHTML = errBox(e); }
  window.scrollTo(0, 0);
}
function bindChrome() {
  $$('[data-ic]').forEach((el) => { el.innerHTML = ic(el.dataset.ic, 18); });
  const mb = $('#menu-btn'); if (mb) { mb.innerHTML = ic('menu', 20); mb.addEventListener('click', () => { $('#sidebar').classList.add('open'); $('#sidebar-scrim').classList.add('show'); }); }
  const sc = $('#sidebar-close'); if (sc) { sc.innerHTML = ic('x', 18); sc.addEventListener('click', closeSidebar); }
  const scrim = $('#sidebar-scrim'); if (scrim) scrim.addEventListener('click', closeSidebar);
  const chip = $('#ai-chip'); if (chip) chip.addEventListener('click', () => { location.hash = '#/settings'; });
  const pick = $('#theme-pick'); if (pick) pick.addEventListener('change', () => { applyTheme(pick.value); });
}
Sable.actions['theme-set'] = (el) => {
  const id = themeId(el.dataset.theme || 'midnight-blue');
  applyTheme(id);
  const t = THEMES.find((x) => x[0] === id);
  toast('Theme: ' + (t ? t[1] : id), 'good', 1800);
};
async function start() {
  bindChrome();
  refreshStatus();
  window.addEventListener('hashchange', route);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { closeModal(); closeSidebar(); } });
  if (!location.hash) location.hash = '#/dashboard'; else await route();
  setInterval(refreshStatus, 20000);
}
document.addEventListener('click', (ev) => {
  const t = ev.target.closest('[data-action]');
  if (!t) return;
  const action = t.dataset.action;
  if (action === 'modal-close') { if (t.classList.contains('modal-backdrop') && ev.target !== t) return; closeModal(); return; }
  if (action === 'goto') { go(t.dataset.goto || 'dashboard'); return; }
  if (action === 'retry') { route(); return; }
  if (action === 'copy') { copyText(t.dataset.copy || ''); return; }
  const fn = Sable.actions[action];
  if (!fn) { console.warn('No handler for action: ' + action); return; }
  Promise.resolve().then(() => fn(t, ev)).catch((e) => { console.error(e); toast(e && e.message ? e.message : String(e), 'error'); });
});
document.addEventListener('DOMContentLoaded', start);
