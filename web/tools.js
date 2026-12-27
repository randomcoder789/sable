'use strict';
/* Sable: Endpoint, Log analyzer, Code scan, Network, File triage */
$state.tools = $state.tools || { endpoint: null, logs: null, logText: '', logPath: '', logTab: 'paste', codeTab: 'path', codePath: '', codeText: '', codeFile: 'snippet.py', codeDeps: true, code: null, netTab: 'live', conn: null, pcap: null, pcapPath: '', filesTab: 'scan', fileScan: null, triage: null, fim: null, fimBase: null, eicar: null, scanPath: '', triagePath: '', fimPath: '' };
async function latestScanResult(moduleName) {
  try { const r = await api('/api/scans/latest?module=' + encodeURIComponent(moduleName)); return r && r.result ? r.result : null; } catch (e) { return null; }
}
function emptyBlock(title) { return `<div class="empty"><strong>${esc(title)}</strong></div>`; }
function fmtBytes(n) { n = Number(n || 0); if (n < 1024) return n + ' B'; if (n < 1048576) return (n / 1024).toFixed(1) + ' KB'; return (n / 1048576).toFixed(1) + ' MB'; }
function tabBtn(active, action, tab, label, extra = '') { return `<button class="tab${active ? ' active' : ''}" data-action="${action}" data-tab="${tab}"${extra}>${esc(label)}</button>`; }

/* ================= ENDPOINT + LOGS ================= */
async function showEndpoint(view) {
  const t = $state.tools;
  const [ep, lg] = await Promise.all([latestScanResult('Endpoint Check'), latestScanResult('Log Analyzer')]);
  if (!t.endpoint && ep) t.endpoint = ep; if (!t.logs && lg) t.logs = lg;
  const pasteInputs = `<textarea id="log-text" class="textarea mono lg" placeholder="Paste log lines here" spellcheck="false">${esc(t.logText)}</textarea>`;
  const fileInputs = `<div class="field" style="margin:0"><label for="log-path">Log file on this computer</label><input class="input mono" id="log-path" placeholder="C:\\Users\\61422\\logs\\auth.log  or  /var/log/syslog" value="${esc(t.logPath)}" spellcheck="false"></div>`;
  view.innerHTML = `<div class="page-stack">
    <section class="card">
      <div class="card-head"><h3>This device</h3><span class="tag">Read-only</span><span class="spacer"></span><button class="btn primary" data-action="endpoint-run">${ic('cpu', 16)} Run endpoint check</button></div>
      <div id="endpoint-result" style="margin-top:12px">${t.endpoint ? renderEndpointResult(t.endpoint) : emptyBlock('No device check yet')}</div>
    </section>
    <section class="card">
      <div class="card-head"><h3>Log analyzer</h3><span class="tag">18 Sigma-style rules</span></div>
      <div class="tabs" style="margin:12px 0">${tabBtn(t.logTab === 'paste', 'logs-tab', 'paste', 'Paste text')}${tabBtn(t.logTab === 'file', 'logs-tab', 'file', 'Local log file')}</div>
      ${t.logTab === 'file' ? fileInputs : pasteInputs}
      <div class="row wrap" style="margin-top:10px">
        <button class="btn primary" data-action="logs-run">${ic('report', 16)} Analyze logs</button>
        <button class="btn ghost" data-action="logs-sample">Load synthetic sample log</button>
      </div>
      <div id="logs-result" style="margin-top:12px">${t.logs ? renderLogResult(t.logs) : ''}</div>
    </section>
  </div>`;
}
Sable.pages.endpoint = { title: 'Endpoint', subtitle: 'Device check and log analysis', show: showEndpoint };

function renderEndpointResult(res) {
  const sys = res.system || {}; const procs = res.processes || []; const ports = res.ports || []; const startup = res.startup || []; const f = res.findings || []; const users = res.users || {};
  const moreProcs = res.process_count && res.process_count > procs.length;
  const procRows = procs.map((p) => `<tr><td class="num">${p.pid ?? ''}</td><td class="nowrap">${esc(p.user || '')}</td><td class="nowrap">${esc(p.name || '')}</td><td class="mono cell-wrap">${esc(p.cmd || p.exe || '')}</td></tr>`).join('');
  const portRows = ports.map((p) => `<tr><td>${esc((p.proto || '').toUpperCase())}</td><td class="mono">${esc(p.address || '')}</td><td class="num">${p.port ?? ''}</td><td>${esc(p.process || '—')}</td><td class="num">${p.pid ?? '—'}</td></tr>`).join('');
  const startRows = startup.map((s) => `<tr><td class="nowrap">${esc(s.name || '')}</td><td class="nowrap muted">${esc(s.location || '')}</td><td class="mono cell-wrap">${esc(s.command || '')}</td></tr>`).join('');
  const acc = `<dl class="dl"><dt>Administrators</dt><dd>${esc((users.admins || []).join(', ') || 'none listed')}</dd><dt>Human users</dt><dd>${esc((users.human_users || []).join(', ') || 'none listed')}</dd>${(users.uid0 || []).length ? `<dt>UID 0 accounts</dt><dd>${esc((users.uid0 || []).join(', '))}</dd>` : ''}</dl>`;
  return `<div class="metric-row">
      <div class="metric"><div class="v">${res.process_count ?? procs.length}</div><div class="l">Processes</div></div>
      <div class="metric"><div class="v">${ports.length}</div><div class="l">Listening ports</div></div>
      <div class="metric"><div class="v">${startup.length}</div><div class="l">Startup items</div></div>
      <div class="metric"><div class="v">${f.length}</div><div class="l">Findings</div></div>
    </div>
    <p class="hint" style="margin-bottom:8px">Target: <b>${esc(res.target || '')}</b> · ${esc(sys.os || '')} ${esc(sys.release || '')}${sys.machine ? ' · ' + esc(sys.machine) : ''} · checked ${absTime(res.checked_at)}${sys.user ? ' · run as ' + esc(sys.user) : ''}</p>
    ${f.length ? findingsBlock(f) : '<div class="note good"><b>No suspicious processes, ports or startup items stood out.</b></div>'}
    ${notesHTML(res.notes)}
    <details class="fold"><summary>Processes (${procs.length} shown${moreProcs ? ' of ' + res.process_count : ''})</summary><div class="table-wrap"><table class="table"><thead><tr><th class="num">PID</th><th>User</th><th>Name</th><th>Command</th></tr></thead><tbody>${procRows}</tbody></table></div></details>
    <details class="fold"><summary>Listening ports (${ports.length})</summary>${ports.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Proto</th><th>Address</th><th class="num">Port</th><th>Process</th><th class="num">PID</th></tr></thead><tbody>${portRows}</tbody></table></div>` : '<p class="muted small">No listening sockets found in this snapshot.</p>'}</details>
    <details class="fold"><summary>Startup items (${startup.length})</summary>${startup.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Location</th><th>Command</th></tr></thead><tbody>${startRows}</tbody></table></div>` : '<p class="muted small">No startup items found.</p>'}</details>
    <details class="fold"><summary>Accounts</summary>${acc}</details>
    ${recordedHTML(res.recorded)}`;
}
function renderLogResult(r) {
  if (!r) return '';
  const f = r.findings || [];
  return `<div class="chips" style="margin-bottom:8px">
      <span class="chip">${r.lines ?? '?'} lines analysed</span><span class="chip">${r.rules_total ?? 18} rules</span>
      <span class="chip">${r.matched_rules ?? 0} rules matched</span><span class="chip">${f.length} finding(s)</span>
      ${r.source ? `<span class="chip">${esc(r.source)}</span>` : ''}
    </div>
    ${r.truncated ? '<div class="note warn" style="margin-bottom:8px">Only the first part of the log was analysed (limit: 200,000 lines).</div>' : ''}
    ${f.length ? sortFindings(f).map(findingCard).join('') : '<div class="note good"><b>No suspicious patterns found.</b></div>'}
    ${notesHTML(r.notes)}${recordedHTML(r.recorded)}`;
}
function syncEndpointInputs() {
  const t = $state.tools; const tx = $('#log-text'); if (tx) t.logText = tx.value; const p = $('#log-path'); if (p) t.logPath = p.value;
}
Sable.actions['endpoint-run'] = async (el) => {
  await busy(el, 'Checking device...', async () => {
    const res = await api('/api/endpoint/check', { method: 'POST', body: {} });
    $state.tools.endpoint = res;
    const box = $('#endpoint-result'); if (box) box.innerHTML = renderEndpointResult(res);
    const n = (res.findings || []).length;
    toast(n ? `Endpoint check saved ${n} alert finding(s).` : 'Endpoint check done: no suspicious items found.', n ? 'warn' : 'good');
    refreshStatus();
  });
};
Sable.actions['logs-tab'] = async (el) => { syncEndpointInputs(); $state.tools.logTab = el.dataset.tab; await route(); };
Sable.actions['logs-run'] = async (el) => {
  const t = $state.tools; syncEndpointInputs();
  const body = t.logTab === 'file' ? { path: t.logPath.trim() } : { text: t.logText };
  if (t.logTab === 'file' && !body.path) { toast('Enter the path of a log file first.', 'warn'); return; }
  if (t.logTab === 'paste' && !body.text.trim()) { toast('Paste some log text first, or load the sample.', 'warn'); return; }
  await busy(el, 'Analysing...', async () => {
    const res = await api('/api/logs/analyze', { method: 'POST', body });
    t.logs = res;
    const box = $('#logs-result'); if (box) box.innerHTML = renderLogResult(res);
    toast(`${(res.findings || []).length} finding(s) from ${res.matched_rules ?? 0} matched rules.`, (res.findings || []).length ? 'warn' : 'good');
    refreshStatus();
  });
};
Sable.actions['logs-sample'] = async (el) => {
  const t = $state.tools;
  await busy(el, 'Loading sample...', async () => {
    const res = await api('/api/logs/analyze', { method: 'POST', body: { sample: true } });
    t.logs = res;
    const box = $('#logs-result'); if (box) box.innerHTML = renderLogResult(res);
    toast(`Synthetic sample log analysed: ${(res.findings || []).length} findings from ${res.matched_rules ?? 0} rules.`, 'info', 5000);
    refreshStatus();
  });
};

/* ================= CODE SCAN ================= */
async function showCode(view) {
  const t = $state.tools; if (!t.code) t.code = await latestScanResult('Code Scan');
  view.innerHTML = `<div class="page-stack">
    <section class="card">
      <div class="card-head"><h3>Code &amp; secret scan</h3><span class="tag">Offline rules + OSV.dev</span></div>
      <div class="tabs" style="margin:12px 0">${tabBtn(t.codeTab === 'path', 'code-tab', 'path', 'Folder or file')}${tabBtn(t.codeTab === 'text', 'code-tab', 'text', 'Paste code')}</div>
      ${t.codeTab === 'path' ? `
        <div class="field"><label for="code-path">Path on this computer</label>
          <div class="row wrap"><input class="input mono" id="code-path" style="flex:1 1 280px" placeholder="C:\\Users\\61422\\my-project  (or one file)" value="${esc(t.codePath)}" spellcheck="false"><button class="btn primary" data-action="code-run">${ic('code', 16)} Scan path</button></div>
        </div>
        <label class="check"><input type="checkbox" id="code-deps"${t.codeDeps ? ' checked' : ''}> Check dependencies (OSV.dev)</label>`
      : `<div class="field"><label for="code-file">File name (used for rule matching)</label><input class="input mono" id="code-file" placeholder="snippet.py" value="${esc(t.codeFile)}"></div>
        <div class="field"><label for="code-text">Code snippet</label><textarea class="textarea lg mono" id="code-text" placeholder="Paste code here..." spellcheck="false">${esc(t.codeText)}</textarea></div>
        <button class="btn primary" data-action="code-run">${ic('code', 16)} Scan snippet</button>`}
    </section>
    <section class="card">
      <div class="card-head"><h3>Result</h3><span class="muted small" id="code-caption"></span></div>
      <div id="code-result">${t.code ? renderCodeResult(t.code) : emptyBlock('No code scan yet')}</div>
    </section>
  </div>`;
}
Sable.pages.code = { title: 'Code Scan', subtitle: 'Secrets, risky code and dependencies', show: showCode };
function codeFindingCard(f) {
  const sev = ['critical', 'high', 'medium', 'low', 'info'].includes(f.severity) ? f.severity : 'info';
  const loc = f.file ? `${f.file}${f.line ? ':' + f.line : ''}` : '';
  return `<div class="finding sev-${sev}">
    <div class="finding-head">${sevBadge(sev)} <strong>${esc(f.title || 'Finding')}</strong>${loc ? `<span class="tag mono">${esc(loc)}</span>` : ''}${f.vuln_id ? `<span class="tag violet">${esc(f.vuln_id)}</span>` : ''}</div>
    ${f.detail ? `<p>${esc(f.detail)}</p>` : ''}
    ${f.evidence ? `<code class="evidence">${esc(f.evidence)}</code>` : ''}
    ${f.advice ? `<p class="advice"><strong>Next:</strong> ${esc(f.advice)}</p>` : ''}
    ${f.url ? `<p class="small"><a href="${esc(f.url)}" target="_blank" rel="noopener noreferrer">Open advisory ${ic('external', 13)}</a></p>` : ''}
  </div>`;
}
function renderCodeResult(res) {
  const f = res.findings || [];
  const secrets = f.filter((x) => x.category === 'secret');
  const code = f.filter((x) => x.category === 'code');
  const deps = f.filter((x) => x.category === 'dependency');
  const other = f.filter((x) => !['secret', 'code', 'dependency'].includes(x.category));
  const d = res.dependencies;
  const cap = document.getElementById('code-caption'); if (cap) cap.textContent = res.target ? String(res.target) : '';
  const group = (title, list) => list.length ? `<div class="eyebrow" style="margin-top:12px">${esc(title)} (${list.length})</div>${sortFindings(list).map(codeFindingCard).join('')}` : '';
  let depInfo = '';
  if (d) {
    const vulnPkgs = (d.packages || []).filter((p) => p.status === 'vulnerable').length;
    depInfo = `<div class="table-wrap" style="margin-top:10px"><table class="table"><thead><tr><th>Dependencies</th><th class="num">Checked</th><th class="num">Vulnerable</th><th class="num">Skipped</th><th class="num">Manifests</th></tr></thead><tbody><tr><td>OSV.dev lookup</td><td class="num">${d.checked ?? 0}</td><td class="num">${vulnPkgs}</td><td class="num">${d.skipped ?? 0}</td><td class="num">${d.manifest_files ?? 0}</td></tr></tbody></table></div>`;
  }
  return `<div class="chips">
      <span class="chip">${res.scanned_files ?? 0} file(s) scanned</span>
      ${res.skipped_files ? `<span class="chip">${res.skipped_files} skipped</span>` : ''}
      <span class="chip">${secrets.length} secret(s)</span><span class="chip">${code.length} code risk(s)</span><span class="chip">${deps.length} dependency finding(s)</span>
      ${res.truncated ? '<span class="chip on">file limit reached</span>' : ''}
    </div>
    ${f.length ? `${group('Secrets and keys', secrets)}${group('Risky code and config', [...code, ...other])}${group('Vulnerable dependencies', deps)}`
    : `<div class="note good" style="margin-top:10px"><b>No findings.</b></div>`}
    ${depInfo}
    ${notesHTML(res.notes)}${recordedHTML(res.recorded)}`;
}
function syncCodeInputs() {
  const t = $state.tools; const p = $('#code-path'); if (p) t.codePath = p.value;
  const tx = $('#code-text'); if (tx) t.codeText = tx.value; const fn = $('#code-file'); if (fn) t.codeFile = fn.value;
  const cb = $('#code-deps'); if (cb) t.codeDeps = cb.checked;
}
Sable.actions['code-tab'] = async (el) => { syncCodeInputs(); $state.tools.codeTab = el.dataset.tab; await route(); };
Sable.actions['code-run'] = async (el) => {
  const t = $state.tools; syncCodeInputs(); let body;
  if (t.codeTab === 'path') { if (!t.codePath.trim()) { toast('Enter a folder or file path first.', 'warn'); return; } body = { path: t.codePath.trim(), check_deps: t.codeDeps }; }
  else { if (!t.codeText.trim()) { toast('Paste some code first.', 'warn'); return; } body = { text: t.codeText, filename: (t.codeFile || 'snippet.txt').trim() }; }
  await busy(el, 'Scanning...', async () => {
    const res = await api('/api/code/scan', { method: 'POST', body });
    t.code = res;
    const box = $('#code-result'); if (box) box.innerHTML = renderCodeResult(res);
    const cap = $('#code-caption'); if (cap) cap.textContent = res.target || '';
    const n = (res.findings || []).length;
    toast(n ? `Code scan finished: ${n} finding(s).` : 'Code scan finished: no findings.', n ? 'warn' : 'good');
    refreshStatus();
  });
};

/* ================= NETWORK ================= */
async function showNetwork(view) {
  const t = $state.tools;
  const [conn, pcap] = await Promise.all([latestScanResult('Live Connections'), latestScanResult('Network Capture')]);
  if (!t.conn && conn) t.conn = conn; if (!t.pcap && pcap) t.pcap = pcap;
  view.innerHTML = `<div class="page-stack">
    <div class="tabs">${tabBtn(t.netTab === 'live', 'net-tab', 'live', 'Live connections')}${tabBtn(t.netTab === 'pcap', 'net-tab', 'pcap', 'Capture file (pcap)')}</div>
    <div id="net-panel">${t.netTab === 'live' ? liveHTML(t) : pcapHTML(t)}</div>
  </div>`;
  if (t.netTab === 'pcap') {
    const fi = $('#pcap-file'); if (fi) fi.addEventListener('change', () => { const lbl = $('#pcap-file-name'); if (lbl) lbl.textContent = fi.files && fi.files[0] ? 'Selected: ' + fi.files[0].name : ''; });
  }
}
Sable.pages.network = { title: 'Network', subtitle: 'Live connections and capture files', show: showNetwork };
function liveHTML(t) {
  return `<section class="card">
    <div class="card-head"><h3>Live connections</h3><span class="tag">Snapshot</span><span class="spacer"></span><button class="btn primary" data-action="net-conn">${ic('network', 16)} Snapshot connections now</button></div>
    <div id="live-result" style="margin-top:12px">${t.conn ? renderLiveResult(t.conn) : emptyBlock('No snapshot yet')}</div>
  </section>`;
}
function renderLiveResult(res) {
  if (res.supported === false) return `<div class="note warn"><b>Live connections are not supported on this system.</b><br>${esc(res.note || '')}</div>`;
  const conns = res.connections || []; const f = res.findings || [];
  const listening = conns.filter((c) => c.kind === 'listen').length;
  const rows = conns.map((c) => `<tr>
      <td class="nowrap">${esc(c.process || '—')}</td><td class="num">${c.pid ?? '—'}</td><td>${esc((c.proto || '').toUpperCase())}</td>
      <td class="mono">${esc(c.local_addr || '')}:${c.local_port ?? ''}</td>
      <td class="mono">${c.kind === 'listen' || !c.remote_addr || c.remote_addr === '0.0.0.0' ? '—' : esc(c.remote_addr) + ':' + (c.remote_port ?? '')}</td>
      <td class="nowrap">${c.kind === 'listen' ? '<span class="badge warn">listening</span>' : `<span class="tag">${esc(c.state || c.kind || 'open')}</span>`}</td>
    </tr>`).join('');
  return `<div class="metric-row">
      <div class="metric"><div class="v">${conns.length}</div><div class="l">Connections</div></div>
      <div class="metric"><div class="v">${listening}</div><div class="l">Listening</div></div>
      <div class="metric"><div class="v">${conns.length - listening}</div><div class="l">Outbound / open</div></div>
      <div class="metric"><div class="v">${f.length}</div><div class="l">Findings</div></div>
    </div>
    ${f.length ? findingsBlock(f) : '<div class="note good"><b>No risky listeners or blocklisted connections stood out.</b></div>'}
    ${notesHTML(res.notes)}
    ${conns.length ? `<details class="fold"><summary>All connections in this snapshot (${conns.length})</summary><div class="table-wrap"><table class="table"><thead><tr><th>Process</th><th class="num">PID</th><th>Proto</th><th>Local</th><th>Remote</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div></details>` : '<p class="muted small">No sockets returned.</p>'}
    ${recordedHTML(res.recorded)}`;
}
function pcapHTML(t) {
  return `<section class="card">
    <div class="card-head"><h3>Capture file analysis</h3><span class="tag">Offline only</span></div>
    <div class="dropzone" style="margin-top:10px">
      <label class="label" for="pcap-file">Choose a capture file</label><br>
      <input type="file" id="pcap-file" accept=".pcap,.pcapng,.cap"><div class="hint" id="pcap-file-name" style="margin-top:4px"></div>
    </div>
    <div class="field" style="margin-top:10px"><label for="pcap-path">...or a path on this computer</label>
      <div class="row wrap"><input class="input mono" id="pcap-path" style="flex:1 1 280px" placeholder="C:\\Users\\61422\\captures\\home.pcapng" value="${esc(t.pcapPath || '')}" spellcheck="false"><button class="btn primary" data-action="pcap-run">${ic('play', 15)} Analyze capture</button></div>
    </div>
    <div id="pcap-result" style="margin-top:12px">${t.pcap ? renderPcapResult(t.pcap) : emptyBlock('No capture analysed yet')}</div>
  </section>`;
}
function renderPcapResult(res) {
  const p = res.protocols || {}; const f = res.findings || [];
  const talkers = (res.top_talkers || []).map((x) => `<tr><td class="mono">${esc(x.ip)}</td><td class="num">${x.packets}</td><td class="num">${fmtBytes(x.bytes)}</td></tr>`).join('');
  const convs = (res.top_conversations || []).map((x) => `<tr><td class="mono break">${esc(x.src)} → ${esc(x.dst)}</td><td>${esc(x.proto)}</td><td class="num">${x.packets}</td><td class="num">${fmtBytes(x.bytes)}</td></tr>`).join('');
  const dns = (res.dns_queries || []).map((x) => `<tr><td class="mono break">${esc(x.name)}</td><td class="num">${x.count}</td></tr>`).join('');
  const http = (res.http_requests || []).map((x) => `<tr><td>${esc(x.method)}</td><td class="mono break">${esc(x.host)}${esc(x.path || '')}</td><td class="num">${x.count}</td><td class="muted small break">${esc(x.user_agent || '')}</td></tr>`).join('');
  const sni = (res.tls_sni || []).map((x) => `<tr><td class="mono break">${esc(x.name)}</td><td class="num">${x.count}</td></tr>`).join('');
  const dur = res.duration_seconds != null ? (res.duration_seconds < 1 ? Math.round(res.duration_seconds * 1000) + ' ms' : res.duration_seconds.toFixed(1) + ' s') : '—';
  return `<div class="metric-row">
      <div class="metric"><div class="v">${Number(res.packets || 0).toLocaleString()}</div><div class="l">Packets</div></div>
      <div class="metric"><div class="v">${fmtBytes(res.bytes)}</div><div class="l">Captured bytes</div></div>
      <div class="metric"><div class="v">${esc(dur)}</div><div class="l">Duration</div></div>
      <div class="metric"><div class="v">${f.length}</div><div class="l">Findings</div></div>
    </div>
    <div class="chips" style="margin-bottom:8px">
      <span class="chip">${esc(res.filename || 'capture')}</span><span class="chip">${esc(String(res.format || '').toUpperCase())}</span>
      <span class="chip">TCP ${p.TCP || 0}</span><span class="chip">UDP ${p.UDP || 0}</span><span class="chip">ICMP ${p.ICMP || 0}</span><span class="chip">other ${p.other || 0}</span>
      ${res.time_start ? `<span class="chip">${absTime(res.time_start)} → ${absTime(res.time_end)}</span>` : ''}
    </div>
    ${res.truncated ? '<div class="note warn" style="margin-bottom:8px">Only the first 200,000 packets were analysed.</div>' : ''}
    ${res.skipped_packets ? `<p class="hint">${res.skipped_packets} packet(s) could not be decoded and were skipped.</p>` : ''}
    ${f.length ? findingsBlock(f) : '<div class="note good"><b>No suspicious traffic found.</b></div>'}
    <div class="pcap-tables">
      <div class="panel-box"><h4>Top talkers</h4>${talkers ? `<div class="table-wrap"><table class="table"><thead><tr><th>IP</th><th class="num">Packets</th><th class="num">Bytes</th></tr></thead><tbody>${talkers}</tbody></table></div>` : '<p class="muted small">None</p>'}</div>
      <div class="panel-box"><h4>Top conversations</h4>${convs ? `<div class="table-wrap"><table class="table"><thead><tr><th>Flow</th><th>Proto</th><th class="num">Packets</th><th class="num">Bytes</th></tr></thead><tbody>${convs}</tbody></table></div>` : '<p class="muted small">None</p>'}</div>
      <div class="panel-box"><h4>DNS queries (${(res.dns_queries || []).length})</h4>${dns ? `<div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th class="num">Count</th></tr></thead><tbody>${dns}</tbody></table></div>` : '<p class="muted small">No DNS queries seen</p>'}</div>
      <div class="panel-box"><h4>TLS server names (SNI)</h4>${sni ? `<div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th class="num">Count</th></tr></thead><tbody>${sni}</tbody></table></div>` : '<p class="muted small">No TLS handshakes seen</p>'}</div>
    </div>
    ${http ? `<div class="panel-box" style="margin-top:14px"><h4>HTTP requests</h4><div class="table-wrap"><table class="table"><thead><tr><th>Method</th><th>Host and path</th><th class="num">Count</th><th>User agent</th></tr></thead><tbody>${http}</tbody></table></div></div>` : ''}
    ${notesHTML(res.notes)}${recordedHTML(res.recorded)}`;
}
function syncNetInputs() { const t = $state.tools; const p = $('#pcap-path'); if (p) t.pcapPath = p.value; }
Sable.actions['net-tab'] = async (el) => { syncNetInputs(); $state.tools.netTab = el.dataset.tab; await route(); };
Sable.actions['net-conn'] = async (el) => {
  await busy(el, 'Taking snapshot...', async () => {
    const res = await api('/api/network/connections', { method: 'POST', body: {} });
    $state.tools.conn = res;
    const box = $('#live-result'); if (box) box.innerHTML = renderLiveResult(res);
    const n = (res.findings || []).length;
    toast(n ? `Connections snapshot: ${n} finding(s).` : `Connections snapshot: ${(res.connections || []).length} sockets, nothing suspicious.`, n ? 'warn' : 'good');
    refreshStatus();
  });
};
Sable.actions['pcap-run'] = async (el) => {
  const t = $state.tools; syncNetInputs();
  const fi = $('#pcap-file'); const file = fi && fi.files && fi.files[0];
  let body;
  if (file) {
    if (file.size > 70 * 1024 * 1024) { toast('That capture is larger than 70 MB. Trim it first.', 'warn'); return; }
    body = { filename: file.name, data_base64: await fileToBase64(file) };
  } else if (t.pcapPath.trim()) body = { filename: t.pcapPath.trim().split(/[\\/]/).pop(), path: t.pcapPath.trim() };
  else { toast('Choose a capture file or enter its path.', 'warn'); return; }
  await busy(el, 'Analysing capture...', async () => {
    const box = $('#pcap-result'); if (box) box.innerHTML = loadingHTML('Reading packets...');
    try {
      const res = await api('/api/network/pcap', { method: 'POST', body });
      t.pcap = res;
      if (box) box.innerHTML = renderPcapResult(res);
      const n = (res.findings || []).length;
      toast(n ? `Capture analysed: ${n} finding(s).` : `Capture analysed: ${Number(res.packets || 0).toLocaleString()} packets, nothing suspicious.`, n ? 'warn' : 'good');
      refreshStatus();
    } catch (e) { if (box) box.innerHTML = `<div class="error-inline">${esc(e.message || String(e))}</div>`; }
  });
};

/* ================= FILES ================= */
async function showFiles(view) {
  const t = $state.tools;
  const [scan, triage, fim] = await Promise.all([latestScanResult('File Signature Scan'), latestScanResult('File Triage'), latestScanResult('File Integrity')]);
  if (!t.fileScan && scan) t.fileScan = scan; if (!t.triage && triage) t.triage = triage; if (!t.fim && fim) t.fim = fim;
  view.innerHTML = `<div class="page-stack">
    <div class="tabs">${tabBtn(t.filesTab === 'scan', 'files-tab', 'scan', 'Signature scan')}${tabBtn(t.filesTab === 'triage', 'files-tab', 'triage', 'Static triage')}${tabBtn(t.filesTab === 'fim', 'files-tab', 'fim', 'File integrity (FIM)')}</div>
    <div id="files-panel">${t.filesTab === 'scan' ? filesScanHTML(t) : t.filesTab === 'triage' ? filesTriageHTML(t) : filesFimHTML(t)}</div>
  </div>`;
}
Sable.pages.files = { title: 'File Triage', subtitle: 'Signature scan, triage and integrity', show: showFiles };

function filesScanHTML(t) {
  const eicar = t.eicar ? `<div class="note good" style="margin-top:10px"><b>EICAR self-test ran in memory.</b></div>${findingsBlock(t.eicar.findings)}${notesHTML(t.eicar.notes)}` : '';
  return `<section class="card">
    <div class="card-head"><h3>Signature scan</h3><span class="tag">YARA-style rules</span></div>
    <div class="field" style="margin-top:10px"><label for="scan-path">File or folder on this computer</label>
      <div class="row wrap"><input class="input mono" id="scan-path" style="flex:1 1 280px" placeholder="C:\\Users\\61422\\Downloads" value="${esc(t.scanPath || '')}" spellcheck="false"><button class="btn primary" data-action="file-scan">${ic('file', 16)} Scan for signatures</button><button class="btn ghost" data-action="file-eicar">Run EICAR self-test</button></div>
    </div>
    <div id="eicar-result">${eicar}</div>
    <div id="scan-result" style="margin-top:12px">${t.fileScan ? renderScanResult(t.fileScan) : emptyBlock('No signature scan yet')}</div>
  </section>`;
}
function renderScanResult(r) {
  const f = r.findings || [];
  return `<div class="chips" style="margin-bottom:8px"><span class="chip">${r.scanned_files ?? 0} file(s) scanned</span>${r.skipped_files ? `<span class="chip">${r.skipped_files} skipped</span>` : ''}${r.truncated ? '<span class="chip on">file limit reached</span>' : ''}<span class="chip">${f.length} finding(s)</span>${r.target ? `<span class="chip mono">${esc(String(r.target).length > 48 ? '…' + String(r.target).slice(-46) : r.target)}</span>` : ''}</div>
    ${f.length ? findingsBlock(f) : '<div class="note good"><b>No malware signatures matched.</b></div>'}
    ${notesHTML(r.notes)}${recordedHTML(r.recorded)}`;
}
function filesTriageHTML(t) {
  return `<section class="card">
    <div class="card-head"><h3>Static file triage</h3><span class="tag">Never runs the file</span></div>
    <div class="field" style="margin-top:10px"><label for="triage-path">Path to one file</label>
      <div class="row wrap"><input class="input mono" id="triage-path" style="flex:1 1 280px" placeholder="C:\\Users\\61422\\Downloads\\attachment.exe" value="${esc(t.triagePath || '')}" spellcheck="false"><button class="btn primary" data-action="triage-run">${ic('file', 16)} Triage file (static only)</button></div>
    </div>
    <div id="triage-result" style="margin-top:12px">${t.triage ? renderTriageResult(t.triage) : emptyBlock('No file triaged yet')}</div>
  </section>`;
}
function indicatorsHTML(ind) {
  if (!ind) return '';
  const groups = [['URLs', 'urls'], ['IP addresses', 'ips'], ['Email addresses', 'emails'], ['Crypto wallets', 'wallet_addresses'], ['Commands', 'commands'], ['Registry keys', 'registry']];
  const parts = [];
  for (const [label, key] of groups) {
    const list = ind[key] || [];
    if (!list.length) continue;
    parts.push(`<div style="margin-top:8px"><div class="label">${label} (${list.length})</div><div class="chips" style="margin-top:4px">${list.slice(0, 16).map((x) => `<span class="chip mono break">${esc(typeof x === 'string' ? x : JSON.stringify(x))}</span>`).join('')}</div></div>`);
  }
  return parts.length ? parts.join('') : '<p class="muted small" style="margin-top:8px">No indicators found.</p>';
}
function renderTriageResult(r) {
  const h = r.hashes || {}; const f = r.findings || [];
  const risk = r.risk || 'unknown';
  const rcls = risk === 'high' ? 'block' : risk === 'medium' ? 'flag' : 'allow';
  const badgeCls = risk === 'high' ? 'bad' : risk === 'medium' ? 'warn' : risk === 'low' ? 'good' : 'muted';
  const pe = r.pe;
  let peHTML = '';
  if (pe) {
    const secs = (pe.sections || []).map((s) => `<tr><td class="mono">${esc(s.name)}</td><td class="num">${Number(s.raw_size || 0).toLocaleString()}</td><td class="num">${typeof s.entropy === 'number' ? s.entropy.toFixed(2) : '—'}</td><td>${[s.readable ? 'R' : '', s.writable ? 'W' : '', s.executable ? 'X' : ''].filter(Boolean).join('') || '—'}</td></tr>`).join('');
    const imports = (pe.imports || []).map((imp) => `<div class="small" style="margin-top:4px"><b class="mono">${esc(imp.dll || 'imports')}</b> <span class="muted break">${esc((imp.functions || []).slice(0, 14).join(', '))}${(imp.functions || []).length > 14 ? ' …' : ''}</span></div>`).join('');
    peHTML = `<details class="fold" open><summary>Portable Executable (EXE/DLL) headers</summary>
      <dl class="dl"><dt>Machine</dt><dd>${esc(pe.machine_name || '')} (${esc(pe.machine || '')})${pe.is_64bit ? ' · 64-bit' : ' · 32-bit'}${pe.is_dll ? ' · DLL' : ''}</dd>
      <dt>Compiled</dt><dd>${esc(pe.compile_time || 'unknown')}${pe.timestamp_suspicious ? ' <span class="badge warn">suspicious timestamp</span>' : ''}</dd>
      <dt>Subsystem</dt><dd>${esc(pe.subsystem_name || '')}</dd></dl>
      ${secs ? `<div class="table-wrap"><table class="table"><thead><tr><th>Section</th><th class="num">Raw size</th><th class="num">Entropy</th><th>Flags</th></tr></thead><tbody>${secs}</tbody></table></div>` : ''}
      ${imports ? `<div class="label" style="margin-top:8px">Imports</div>${imports}` : ''}${pe.imports_error ? `<p class="hint">Import table could not be read: ${esc(pe.imports_error)}</p>` : ''}
    </details>`;
  }
  let mb = '';
  if (r.malwarebazaar) {
    const m = r.malwarebazaar;
    if (m.found === true) mb = `<div class="note bad" style="margin-top:10px"><b>Listed on MalwareBazaar.</b> Family: ${esc(m.signature || 'unknown')}${m.file_type ? ' · type ' + esc(m.file_type) : ''}${m.first_seen ? ' · first seen ' + esc(m.first_seen) : ''}${(m.tags || []).length ? ' · tags: ' + esc((m.tags || []).join(', ')) : ''}</div>`;
    else if (m.found === false) mb = `<div class="note good" style="margin-top:10px">${esc(m.note || 'No record in MalwareBazaar. This does not prove the file is clean.')}</div>`;
    else mb = `<div class="note warn" style="margin-top:10px">MalwareBazaar lookup failed: ${esc(m.error || 'unknown error')}</div>`;
  }
  return `<div class="verdict verdict-${rcls}">
      <div><div class="eyebrow">Static triage · risk</div><div class="verdict-word" style="font-size:22px">${esc(String(risk).toUpperCase())}</div><div class="verdict-sub">${esc(r.file_name || '')} · ${fmtBytes(r.size)} · ${esc(r.type_detail || r.type || '')}${typeof r.entropy === 'number' ? ' · entropy ' + r.entropy : ''}</div></div>
      <div class="score"><div class="score-num" style="font-size:16px;text-align:right"><span class="badge ${badgeCls}">${esc(risk)} risk</span></div><div class="verdict-sub" style="text-align:right">${f.length} finding(s)</div></div>
    </div>
    ${f.length ? findingsBlock(f) : '<div class="note good"><b>No strong malicious indicators found.</b></div>'}
    <dl class="dl" style="margin-top:10px">
      <dt>MD5</dt><dd class="row wrap"><span class="mono break">${esc(h.md5 || '—')}</span>${h.md5 ? copyLine(h.md5, 'Copy') : ''}</dd>
      <dt>SHA-1</dt><dd class="row wrap"><span class="mono break">${esc(h.sha1 || '—')}</span>${h.sha1 ? copyLine(h.sha1, 'Copy') : ''}</dd>
      <dt>SHA-256</dt><dd class="row wrap"><span class="mono break">${esc(h.sha256 || '—')}</span>${h.sha256 ? copyLine(h.sha256, 'Copy') : ''}</dd>
      <dt>Type</dt><dd>${esc(r.type_detail || '')} (${esc(r.type || '')})</dd>
    </dl>
    ${mb}
    ${peHTML}
    <div class="label" style="margin-top:12px">Embedded indicators</div>${indicatorsHTML(r.indicators)}
    ${(r.strings_sample || []).length ? `<details class="fold"><summary>Readable strings sample (${(r.strings_sample || []).length})</summary><pre class="clean">${esc((r.strings_sample || []).join('\n'))}</pre></details>` : ''}
    ${notesHTML(r.notes)}${recordedHTML(r.recorded)}`;
}
function filesFimHTML(t) {
  const base = t.fimBase ? `<div class="note" style="margin-top:10px"><b>Baseline saved</b> for <span class="mono">${esc(t.fimBase.path)}</span> · ${t.fimBase.file_count} file(s) · ${absTime(t.fimBase.created_at)}${t.fimBase.truncated ? ' · limit reached, some files not recorded' : ''}</div>` : '';
  return `<section class="card">
    <div class="card-head"><h3>File integrity check (FIM)</h3><span class="tag">SHA-256 baseline</span></div>
    <div class="field" style="margin-top:10px"><label for="fim-path">Folder (or single file) to watch</label>
      <div class="row wrap"><input class="input mono" id="fim-path" style="flex:1 1 280px" placeholder="C:\\Users\\61422\\scripts" value="${esc(t.fimPath || '')}" spellcheck="false"><button class="btn" data-action="fim-baseline">Save baseline</button><button class="btn primary" data-action="fim-check">Check for changes</button></div>
    </div>
    ${base}
    <div id="fim-result" style="margin-top:12px">${t.fim ? renderFimResult(t.fim) : emptyBlock('No integrity check yet')}</div>
  </section>`;
}
function fimList(title, items, sevList = false) {
  if (!items || !items.length) return '';
  return `<details class="fold" open><summary>${esc(title)} (${items.length})</summary><div class="chips">${items.slice(0, 120).map((x) => `<span class="chip mono break">${esc(typeof x === 'string' ? x : JSON.stringify(x))}</span>`).join('')}</div>${items.length > 120 ? `<p class="hint">Showing the first 120 of ${items.length}.</p>` : ''}</details>`;
}
function renderFimResult(r) {
  const f = r.findings || [];
  const added = (r.added || []).map((x) => typeof x === 'string' ? x : (x.path || x.file || x.rel || JSON.stringify(x)));
  const removed = (r.removed || []).map((x) => typeof x === 'string' ? x : (x.path || x.file || x.rel || JSON.stringify(x)));
  const modified = (r.modified || []).map((x) => typeof x === 'string' ? x : (x.path || x.file || x.rel || JSON.stringify(x)));
  return `<div class="chips" style="margin-bottom:8px">
      <span class="chip">${esc(r.path || '')}</span><span class="chip">checked ${absTime(r.checked_at)}</span>
      <span class="chip">${added.length} added</span><span class="chip">${removed.length} removed</span><span class="chip">${modified.length} modified</span><span class="chip">${r.unchanged ?? 0} unchanged</span>
    </div>
    ${f.length ? findingsBlock(f) : '<div class="note good"><b>No changes since the baseline.</b></div>'}
    ${fimList('Added files', added)}${fimList('Removed files', removed)}${fimList('Modified files', modified, true)}
    ${notesHTML(r.notes)}${recordedHTML(r.recorded)}`;
}
function syncFilesInputs() {
  const t = $state.tools; const a = $('#scan-path'); if (a) t.scanPath = a.value; const b = $('#triage-path'); if (b) t.triagePath = b.value; const c = $('#fim-path'); if (c) t.fimPath = c.value;
}
Sable.actions['files-tab'] = async (el) => { syncFilesInputs(); $state.tools.filesTab = el.dataset.tab; await route(); };
Sable.actions['file-scan'] = async (el) => {
  const t = $state.tools; syncFilesInputs();
  if (!t.scanPath.trim()) { toast('Enter a file or folder path first.', 'warn'); return; }
  await busy(el, 'Scanning...', async () => {
    const res = await api('/api/files/scan', { method: 'POST', body: { path: t.scanPath.trim() } });
    t.fileScan = res;
    const box = $('#scan-result'); if (box) box.innerHTML = renderScanResult(res);
    const n = (res.findings || []).length;
    toast(n ? `Signature scan: ${n} finding(s) in ${res.scanned_files} file(s).` : `Signature scan: ${res.scanned_files} file(s), no matches.`, n ? 'warn' : 'good');
    refreshStatus();
  });
};
Sable.actions['file-eicar'] = async (el) => {
  await busy(el, 'Testing...', async () => {
    const res = await api('/api/files/selftest', { method: 'POST', body: {} });
    $state.tools.eicar = res;
    const box = $('#eicar-result');
    if (box) box.innerHTML = `<div class="note good" style="margin-top:10px"><b>EICAR self-test ran in memory.</b></div>${findingsBlock(res.findings)}${notesHTML(res.notes)}`;
    toast((res.findings || []).length ? 'EICAR self-test passed: test string detected.' : 'EICAR self-test did not detect the test string.', (res.findings || []).length ? 'good' : 'error');
  });
};
Sable.actions['triage-run'] = async (el) => {
  const t = $state.tools; syncFilesInputs();
  if (!t.triagePath.trim()) { toast('Enter the path of one file first.', 'warn'); return; }
  await busy(el, 'Triaging...', async () => {
    const res = await api('/api/files/triage', { method: 'POST', body: { path: t.triagePath.trim() } });
    t.triage = res;
    const box = $('#triage-result'); if (box) box.innerHTML = renderTriageResult(res);
    toast(`Triage finished: risk ${res.risk || 'unknown'} · ${(res.findings || []).length} finding(s).`, res.risk === 'high' ? 'error' : res.risk === 'medium' ? 'warn' : 'good');
    refreshStatus();
  });
};
Sable.actions['fim-baseline'] = async (el) => {
  const t = $state.tools; syncFilesInputs();
  if (!t.fimPath.trim()) { toast('Enter a folder path first.', 'warn'); return; }
  await busy(el, 'Hashing files...', async () => {
    const res = await api('/api/files/fim/baseline', { method: 'POST', body: { path: t.fimPath.trim() } });
    t.fimBase = res;
    const box = $('#files-panel'); if (box) box.innerHTML = filesFimHTML(t);
    toast(`Baseline saved: ${res.file_count} file(s) in ${res.path}.`, res.file_count ? 'good' : 'warn');
  });
};
Sable.actions['fim-check'] = async (el) => {
  const t = $state.tools; syncFilesInputs();
  if (!t.fimPath.trim()) { toast('Enter the folder path you saved a baseline for.', 'warn'); return; }
  await busy(el, 'Comparing...', async () => {
    const res = await api('/api/files/fim/check', { method: 'POST', body: { path: t.fimPath.trim() } });
    t.fim = res;
    const box = $('#fim-result'); if (box) box.innerHTML = renderFimResult(res);
    const n = (res.findings || []).length;
    toast(n ? `Integrity check: ${n} change finding(s).` : 'Integrity check: no changes since the baseline.', n ? 'warn' : 'good');
    refreshStatus();
  });
};
