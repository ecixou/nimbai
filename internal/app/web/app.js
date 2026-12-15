'use strict';
const $ = (id) => document.getElementById(id);
const api = async (method, path, body) => {
  const r = await fetch(path, {
    method, headers: {'X-Nimbai': '1', 'Content-Type': 'application/json'},
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let j = {};
  try { j = await r.json(); } catch (e) { /* not JSON */ }
  if (!r.ok) throw new Error(j.error || r.status + ' ' + r.statusText);
  return j;
};
const el = (tag, props, ...kids) => {
  const e = document.createElement(tag);
  Object.assign(e, props || {});
  for (const k of kids) e.append(k);
  return e;
};
const money = (v) => '$' + Math.round(v).toLocaleString('en-US');
let state = {scans: [], notes: []};
let chosen = '';

// ---- tabs -------------------------------------------------------------------
// Setup holds the connections and choices; the rest of the menu is the work,
// in the order it is done: scan, then look at the map, the problems, the
// report and the AI reading.
const SETUP = ['start', 'aws', 'gcp', 'model', 'alerts', 'notes'];
const TABS = ['setup', ...SETUP, 'scan', 'map', 'problems', 'reports', 'ai', 'settings'];
document.querySelectorAll('#nav button').forEach((b) => b.addEventListener('click', () => show(b.dataset.tab)));
// the group heading opens Quick start until something is connected
const connected = () => targets().length > 0;
function show(tab) {
  if (tab === 'settings') tab = 'aws'; // old links
  if (tab === 'setup') tab = connected() ? 'aws' : 'start';
  if (tab === 'start' && window.quickStart) window.quickStart();
  document.querySelector('main').classList.toggle('wide', tab === 'map' || tab === 'problems');
  document.querySelectorAll('#nav button').forEach((b) => b.classList.toggle('on', b.dataset.tab === tab));
  document.querySelector('#nav .grp').classList.toggle('in', SETUP.includes(tab));
  if (tab === 'map') loadMap();
  if (tab === 'problems' && !$('probframe').getAttribute('src')) $('probframe').src = '/live?embed=1';
  document.querySelectorAll('main > section').forEach((s) => { s.hidden = s.id !== 'tab-' + tab; });
}
window.addEventListener('hashchange', () => {
  const t = location.hash.slice(1);
  if (TABS.includes(t)) show(t);
});

// ---- theme ------------------------------------------------------------------
const THEME_LABEL = {auto: '◐ Auto', light: '☀ Day', dark: '☾ Night'};
function renderTheme() {
  const t = window.nimbaiTheme.get();
  $('theme').textContent = THEME_LABEL[t];
  $('theme').title = 'Colours: ' + {auto: 'as the system', light: 'day', dark: 'night'}[t] + ' (click to change)';
}
$('theme').addEventListener('click', () => {
  const order = ['auto', 'dark', 'light'];
  window.nimbaiTheme.set(order[(order.indexOf(window.nimbaiTheme.get()) + 1) % order.length]);
  renderTheme();
  if ($('mapframe').getAttribute('src')) { $('mapframe').removeAttribute('src'); if (!$('tab-map').hidden) loadMap(); }
});
renderTheme();

// ---- profiles ---------------------------------------------------------------
// One list for both clouds; a value is "aws:NAME" or "gcp:NAME".
function targets() {
  return [...(state.profiles || []).map((p) => 'aws:' + p), ...(state.gcp || []).map((c) => 'gcp:' + c.name)];
}
function renderProfiles() {
  const sel = $('profile');
  const all = targets();
  let want = sel.value;
  if (!want) { try { want = localStorage.getItem('nimbai-profile') || ''; } catch (e) { /* storage off */ } }
  if (want && !/^(aws|gcp):/.test(want)) want = 'aws:' + want; // saved before Google Cloud
  sel.textContent = '';
  const aws = state.profiles || [], gcp = state.gcp || [];
  if (aws.length) {
    const g = el('optgroup', {label: 'AWS'});
    aws.forEach((p) => g.append(el('option', {value: 'aws:' + p, textContent: p})));
    sel.append(g);
  }
  if (gcp.length) {
    const g = el('optgroup', {label: 'Google Cloud'});
    gcp.forEach((c) => g.append(el('option', {value: 'gcp:' + c.name, textContent: c.name === c.project ? c.name : `${c.name} (${c.project})`})));
    sel.append(g);
  }
  if (all.includes(want)) sel.value = want;
  $('noprofile').hidden = all.length > 0;
  sel.closest('label').hidden = all.length === 0;
  if (!(state.job && state.job.state === 'running')) $('go').disabled = all.length === 0;
  showTargetOptions();
}
function target() {
  const v = $('profile').value, i = v.indexOf(':');
  return {cloud: v.slice(0, i), name: v.slice(i + 1)};
}
// SSM, SSO, Terraform state and Prowler are AWS things
function showTargetOptions() {
  const gcp = target().cloud === 'gcp';
  document.querySelectorAll('#tab-scan .aws-only').forEach((e) => { e.hidden = gcp; });
}
$('profile').addEventListener('change', () => {
  showTargetOptions();
  try { localStorage.setItem('nimbai-profile', $('profile').value); } catch (e) { /* storage off */ }
});

// ---- state ------------------------------------------------------------------
async function refresh() {
  try { state = Object.assign(state, await api('GET', '/api/state')); } catch (e) { return; }
  $('ver').textContent = 'v' + String(state.version).replace(/^v/, '');
  renderProfiles();
  renderScans(); renderJob(state.job); renderAIScans();
  if (!$('tab-map').hidden && !$('mapframe').getAttribute('src')) loadMap();
}
function renderScans() {
  const tb = document.querySelector('#scans tbody'); tb.textContent = '';
  $('noscans').hidden = state.scans.length > 0;
  $('scans').hidden = state.scans.length === 0;
  for (const s of state.scans) {
    const [acct, file] = s.id.split('/');
    const open = el('a', {href: '#map', textContent: 'Open map'});
    open.addEventListener('click', (ev) => { ev.preventDefault(); openMap(s.id); });
    const gen = el('button', {textContent: 'Generate report'});
    gen.addEventListener('click', () => pick(s));
    tb.append(el('tr', {},
      el('td', {textContent: new Date(s.time).toLocaleString()}),
      el('td', {}, el('span', {className: 'cloud', textContent: s.cloud === 'gcp' ? 'GCP' : 'AWS'}), document.createTextNode(' ' + (s.account || '—'))),
      el('td', {textContent: s.profile || '—'}),
      el('td', {className: 'n', textContent: s.resources}),
      el('td', {className: 'n', textContent: s.findings}),
      el('td', {className: 'n', textContent: money(s.waste)}),
      el('td', {}, open, document.createTextNode(' '), gen)));
  }
}

// ---- scan -------------------------------------------------------------------
let poll = null;
let shownJob = '';
let wasRunning = false;
function renderJob(j) {
  const running = !!j && j.state === 'running';
  $('go').disabled = running || !targets().length; $('stop').hidden = !running;
  $('log').hidden = !j;
  if (j) {
    $('log').textContent = (j.lines || []).join('\n');
    $('log').scrollTop = $('log').scrollHeight;
    $('jobstate').textContent = running ? 'running…' : j.state;
    const done = $('jobdone'); done.textContent = ''; done.hidden = true;
    if (j.state === 'failed') {
      done.hidden = false;
      done.append(el('p', {className: 'err', textContent: j.error}));
      if (j.cloud !== 'gcp' && /SSO|sso/.test(j.error)) done.append(el('p', {className: 'muted', textContent: 'Sign in in a terminal (aws sso login --profile NAME) or tick the box under “More options”, then start again.'}));
    } else if (j.state === 'done') {
      done.hidden = false;
      const s = state.scans.find((x) => x.id === j.scan);
      done.append(el('p', {className: 'ok', textContent: 'Scan finished.'}));
      if (j.scan && j.id !== shownJob) { shownJob = j.id; if (wasRunning) openMap(j.scan); }
      if (s) {
        const b = el('button', {className: 'primary', textContent: 'Generate report'});
        b.addEventListener('click', () => pick(s));
        done.append(b);
        // Scanning does not move the monitor; watching an account is its own choice.
        // a Google Cloud monitor is named by its connection, as the scan was
        const spec = j.cloud === 'gcp' ? {kind: 'gcp', name: j.profile} : {kind: 'aws', name: s.profile};
        const w = el('button', {textContent: j.cloud === 'gcp' ? 'Watch this project for problems' : 'Watch this account for problems'});
        w.style.marginLeft = '8px';
        w.addEventListener('click', async () => {
          w.disabled = true;
          try {
            try { await api('POST', '/api/live/start', spec); }
            catch (e) { if (e.message.indexOf('already') < 0) throw e; } // already watched: just show it
            try { sessionStorage.setItem('il-mon', spec.kind + ':' + spec.name); } catch (e) { /* private mode */ }
            $('probframe').removeAttribute('src');
            show('problems');
          } catch (e) { w.disabled = false; done.append(el('p', {className: 'err', textContent: e.message})); }
        });
        done.append(w);
      }
    }
  }
  if (running) wasRunning = true;
  if (running && !poll) poll = setInterval(refresh, 1500);
  if (!running && poll) { clearInterval(poll); poll = null; }
}
$('go').addEventListener('click', async () => {
  const t = target();
  $('jobstate').className = 'muted';
  try {
    await api('POST', '/api/scan', t.cloud === 'gcp' ? {cloud: 'gcp', profile: t.name} : {
      profile: t.name, regions: $('regions').value.trim(), services: $('services').value.trim(),
      tfstate: $('tfstate').value.trim(), prowler: $('prowler').value.trim(), sso_login: $('sso').checked,
      host_checks: $('hostchecks').checked,
    });
    await refresh();
  } catch (e) { $('jobstate').textContent = e.message; $('jobstate').className = 'err'; }
});
$('stop').addEventListener('click', async () => { await api('POST', '/api/job/cancel', {}); refresh(); });

// ---- audit ------------------------------------------------------------------
function pick(s) {
  chosen = s.id;
  $('auditbox').hidden = false;
  $('auditfor').textContent = `Scan of ${s.account || s.profile} taken ${new Date(s.time).toLocaleString()}`;
  $('a-out').textContent = '';
  show('reports');
  $('auditbox').scrollIntoView();
}
$('a-ai').addEventListener('change', async () => {
  $('aipreview').hidden = !$('a-ai').checked;
  if (!$('a-ai').checked) return;
  $('aiwhere').textContent = 'Preparing…';
  try {
    const p = await api('POST', '/api/ai/preview', {scan: chosen});
    $('aiwhere').textContent = p.local
      ? `${p.model} runs on this machine. ${p.bytes} bytes of facts are given to it.`
      : `${p.bytes} bytes (findings and totals, names/account numbers/ARNs removed) would be sent to ${p.model}.`;
    $('aipayload').textContent = p.system + '\n\n' + p.user;
  } catch (e) {
    $('aiwhere').textContent = e.message; $('aiwhere').className = 'err';
  }
});
const readLogo = (f) => new Promise((res, rej) => {
  if (!f) return res('');
  if (f.size > 256 * 1024) return rej(new Error('logo is larger than 256 KiB'));
  const r = new FileReader();
  r.onload = () => res(String(r.result).split(',')[1] || '');
  r.onerror = () => rej(new Error('cannot read the logo'));
  r.readAsDataURL(f);
});
$('a-go').addEventListener('click', async () => {
  const st = $('a-state'); st.className = 'muted'; st.textContent = 'working…';
  $('a-go').disabled = true;
  try {
    const logo = await readLogo($('a-logo').files[0]);
    const r = await api('POST', '/api/audit', {
      scan: chosen, client: $('a-client').value, consultant: $('a-consultant').value,
      anonymize: $('a-anon').checked, ai: $('a-ai').checked, ai_consent: $('a-consent').checked, logo_b64: logo,
    });
    st.textContent = '';
    const out = $('a-out'); out.textContent = '';
    out.append(el('p', {className: 'ok', textContent: 'Written to ' + r.path}));
    if (r.note) out.append(el('p', {className: 'err', textContent: r.note}));
    const ul = el('ul');
    for (const f of r.files) ul.append(el('li', {}, el('a', {href: `/out/${encodeURIComponent(r.dir)}/${f}`, target: '_blank', rel: 'noopener', textContent: f})));
    out.append(ul);
    if (r.anonymized) out.append(el('p', {className: 'muted', textContent: 'Identifiers are anonymised; the raw report and scan were not written here.'}));
  } catch (e) { st.className = 'err'; st.textContent = e.message; }
  $('a-go').disabled = false;
});

// ---- notes ------------------------------------------------------------------
function renderNotes() {
  const tb = document.querySelector('#notetable tbody'); tb.textContent = '';
  $('notetable').hidden = !state.notes.length; $('n-none').hidden = !!state.notes.length;
  const d = $('d-notes'); d.className = 'dot' + (state.notes.length ? ' ok' : ''); d.textContent = state.notes.length || '';
  state.notes.forEach((n, i) => {
    const m = Object.entries(n.match || {}).map(([k, v]) => `${k}=${v}`).join(', ');
    const rm = el('button', {textContent: 'Remove'});
    rm.addEventListener('click', () => { state.notes.splice(i, 1); renderNotes(); });
    tb.append(el('tr', {}, el('td', {textContent: m}), el('td', {textContent: n.note}), el('td', {textContent: n.until || ''}), el('td', {}, rm)));
  });
}
async function loadNotes() {
  try { state.notes = (await api('GET', '/api/context')).notes || []; renderNotes(); } catch (e) { /* ignore */ }
}
$('n-add').addEventListener('click', () => {
  const v = $('n-value').value.trim(), t = $('n-text').value.trim();
  if (!v || !t) { $('n-state').className = 'err'; $('n-state').textContent = 'a match value and a note are required'; return; }
  const n = {match: {[$('n-field').value]: v}, note: t};
  if ($('n-until').value) n.until = $('n-until').value;
  state.notes.push(n); renderNotes();
  $('n-value').value = ''; $('n-text').value = ''; $('n-state').textContent = '';
});
$('n-save').addEventListener('click', async () => {
  try {
    const r = await api('PUT', '/api/context', {notes: state.notes});
    $('n-state').className = 'ok'; $('n-state').textContent = `saved ${r.notes} note(s); applied the next time a report is opened`;
  } catch (e) { $('n-state').className = 'err'; $('n-state').textContent = e.message; }
});

// ---- start -------------------------------------------------------------------
(async () => {
  const t = location.hash.slice(1);
  if (TABS.includes(t)) show(t);
  await refresh(); await loadNotes();
  // a first run with nothing to scan starts in Settings
  if (state.needs_setup && !TABS.includes(t)) show('start');
})();

// ---- AI analysis ------------------------------------------------------------
function renderAIScans() {
  const sel = $('ai-scan'); const keep = sel.value; sel.textContent = '';
  state.scans.forEach((s) => sel.append(el('option', {value: s.id,
    textContent: `${new Date(s.time).toLocaleString()} · ${s.account || s.profile} · ${s.findings} findings`})));
  if (keep) sel.value = keep;
}
let aiRemote = true;
async function aiPreview() {
  $('ai-where').textContent = ''; $('ai-det').hidden = true; $('ai-consent-row').hidden = true;
  if (!$('ai-scan').value) return;
  try {
    const p = await api('POST', '/api/ai/preview', {scan: $('ai-scan').value});
    aiRemote = !p.local;
    $('ai-where').textContent = p.local
      ? `${p.model} runs on this machine; ${p.bytes} bytes of facts are given to it.`
      : `${p.bytes} bytes (findings and totals, names/account numbers/ARNs removed) would be sent to ${p.model}.`;
    $('ai-payload').textContent = p.system + '\n\n' + p.user;
    $('ai-det').hidden = false; $('ai-consent-row').hidden = p.local;
  } catch (e) { $('ai-where').className = 'err'; $('ai-where').textContent = e.message; }
}
$('ai-scan').addEventListener('change', aiPreview);
document.querySelector('#nav [data-tab=ai]').addEventListener('click', aiPreview);
$('ai-go').addEventListener('click', async () => {
  const st = $('ai-state'); st.className = 'muted'; st.textContent = 'asking the model… this can take a minute';
  $('ai-go').disabled = true; $('ai-out').hidden = true;
  try {
    const r = await api('POST', '/api/ai/report', {scan: $('ai-scan').value, question: $('ai-q').value, consent: $('ai-consent').checked});
    st.textContent = '';
    const out = $('ai-out'); out.textContent = ''; out.hidden = false;
    out.append(el('p', {className: 'muted', textContent: `Written by ${r.model}` + (r.removed ? `; ${r.removed} statement(s) removed during validation` : '')}));
    if (r.narrative) {
      if (r.narrative.headline) out.append(el('p', {}, el('b', {textContent: r.narrative.headline})));
      (r.narrative.paragraphs || []).forEach((t) => out.append(el('p', {textContent: t})));
    }
    if (r.answer) out.append(el('p', {textContent: r.answer.answer}));
    out.append(el('p', {}, el('a', {href: '/ai/' + encodeURIComponent(r.file), target: '_blank', rel: 'noopener', textContent: 'Open as a document (print or save)'}),
      document.createTextNode('  ·  ' + r.path)));
  } catch (e) { st.className = 'err'; st.textContent = e.message; }
  $('ai-go').disabled = false;
});

// ---- map in the same window -------------------------------------------------
let mapScan = '';
function mapURL(id) {
  const [acct, file] = id.split('/');
  // the map follows the colours chosen here
  const theme = encodeURIComponent(JSON.stringify({theme: window.nimbaiTheme.effective()}));
  return `/scan/${encodeURIComponent(acct)}/${encodeURIComponent(file)}/report#${theme}`;
}
function openMap(id) { mapScan = id; show('map'); }
function loadMap() {
  const sel = $('map-scan');
  sel.textContent = '';
  state.scans.forEach((s) => sel.append(el('option', {value: s.id,
    textContent: `${new Date(s.time).toLocaleString()} · ${s.account || s.profile} · ${s.resources} resources`})));
  $('map-empty').hidden = state.scans.length > 0;
  if (!state.scans.length) { $('mapframe').removeAttribute('src'); return; }
  if (!mapScan || !state.scans.some((s) => s.id === mapScan)) mapScan = state.scans[0].id;
  sel.value = mapScan;
  $('map-new').href = mapURL(mapScan);
  const want = mapURL(mapScan);
  if (!$('mapframe').src.endsWith(want)) $('mapframe').src = want;
}
$('map-scan').addEventListener('change', () => { mapScan = $('map-scan').value; loadMap(); });

// The map is an offline document with no network access of its own. When it
// is shown here it asks this page to put a question to the model.
window.addEventListener('message', async (ev) => {
  if (ev.origin !== location.origin || ev.source !== $('mapframe').contentWindow) return;
  const m = ev.data;
  if (!m || m.t !== 'nimbai-ask' || typeof m.node !== 'string') return;
  const reply = (body) => ev.source.postMessage(Object.assign({t: 'nimbai-answer', nonce: m.nonce}, body), location.origin);
  const send = (consent) => fetch('/api/ai/node', {
    method: 'POST', headers: {'X-Nimbai': '1', 'Content-Type': 'application/json'},
    body: JSON.stringify({scan: mapScan, node: m.node, question: String(m.q || ''), consent}),
  });
  try {
    let r = await send(false);
    let j = await r.json();
    if (r.status === 409 && j.needs_consent) {
      const ok = confirm(`${j.bytes} bytes of facts about this one resource (names, ARNs and account numbers removed) will be sent to ${j.model}.\n\nFirst lines:\n${String(j.payload).split('\n').slice(0, 12).join('\n')}\n\nSend?`);
      if (!ok) return reply({error: 'not sent: you declined'});
      r = await send(true); j = await r.json();
    }
    if (!r.ok) return reply({error: j.error || r.statusText});
    reply({answer: j.answer, findings: j.findings, model: j.model, removed: j.removed, based_on: j.based_on});
  } catch (e) { reply({error: String(e.message || e)}); }
});

// ---- problem badge ------------------------------------------------------------
// The count stays visible from every tab, so a problem is not missed while
// looking at something else. Nothing is shown when nothing is wrong.
async function pollBadge() {
  const b = $('pbadge');
  try {
    const r = await fetch('/api/live/monitors', {headers: {'X-Nimbai': '1'}});
    if (!r.ok) { b.hidden = true; return; }
    const ms = (await r.json()).monitors || [];
    const crit = ms.reduce((a, m) => a + m.crit, 0), warn = ms.reduce((a, m) => a + m.warn, 0);
    if (crit + warn) { b.hidden = false; b.className = 'badge ' + (crit ? 'crit' : 'warn'); b.textContent = String(crit + warn); b.title = ''; }
    else if (ms.some((m) => m.blind)) { b.hidden = false; b.className = 'badge blind'; b.textContent = '!'; b.title = 'A monitor cannot see everything'; }
    else b.hidden = true;
  } catch (e) { b.hidden = true; }
}
setInterval(pollBadge, 5000);
pollBadge();
