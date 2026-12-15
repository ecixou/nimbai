'use strict';
// The Settings tab: AWS access, language model, SSH and webhook, each with a
// test. It is also what a first run opens. Secrets typed here are stored
// encrypted and never shown again; the answers only say one is stored.
(() => {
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
  const say = (id, cls, text) => { const s = $(id); s.className = cls; s.textContent = text; };
  const pill = (id, ok, text) => { const p = $(id); p.className = 'pill ' + (ok ? 'ok' : ''); p.textContent = text; };
  // a green dot in the menu beside each part of Setup that is in use
  const dot = (id, ok) => { $(id).className = 'dot' + (ok ? ' ok' : ''); };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  let view = {};

  // ---- overview ---------------------------------------------------------------
  async function load() {
    view = await api('GET', '/api/setup');
    const names = view.profiles || [];
    pill('aws-pill', names.length > 0, names.length ? names.length + ' ready to use' : 'none yet');
    dot('d-aws', names.length > 0);
    const tb = document.querySelector('#aws-list tbody'); tb.textContent = '';
    $('aws-list').hidden = names.length === 0; $('aws-none').hidden = names.length > 0;
    const src = $('role-src'); const keep = src.value;
    src.length = 1;
    for (const n of names) {
      const res = el('td', {className: 'muted'});
      const b = el('button', {textContent: 'Test'});
      b.addEventListener('click', () => testAccess(n, res));
      tb.append(el('tr', {}, el('td', {textContent: n}), res, el('td', {}, b)));
      src.append(el('option', {value: n, textContent: n}));
    }
    src.value = keep;

    const l = view.llm || {};
    $('llm-provider').value = l.provider || '';
    $('llm-base').value = l.base_url || '';
    $('llm-model').value = l.model || '';
    $('llm-keyenv').value = (l.key_ref || '').startsWith('env:') ? l.key_ref.slice(4) : '';
    $('llm-profile').value = l.profile || ''; $('llm-region').value = l.region || ''; $('llm-lang').value = l.language || '';
    $('llm-keystate').textContent = l.provider ? 'Key: ' + l.key_state : '';
    showBase();
    pill('llm-pill', !!l.provider, l.provider ? l.provider + ', key ' + l.key_state : 'optional');
    dot('d-model', !!l.provider);

    const s = view.ssh || {};
    $('ssh-host').value = s.host || ''; $('ssh-port').value = s.port || ''; $('ssh-user').value = s.user || '';
    $('ssh-bastion').checked = !!s.bastion;
    $('ssh-key').placeholder = s.has_key ? 'a key is stored; paste another to replace it' : '-----BEGIN OPENSSH PRIVATE KEY-----\n…';
    pill('ssh-pill', !!s.host, s.host ? s.user + '@' + s.host : 'optional');
    showFingerprint(s.fingerprint, false);

    const h = view.webhook || {};
    $('hook-url').placeholder = h.has_url ? 'stored: ' + h.host + '/… (paste another to replace it)' : 'https://hooks.slack.com/services/…';
    $('hook-sig').placeholder = h.has_signing ? 'a signing secret is stored' : 'adds an X-Nimbai-Signature header your receiver can check';
    pill('hook-pill', h.has_url, h.has_url ? h.host : 'optional');
    dot('d-alerts', h.has_url);
    $('hook-min').value = h.min_severity || '';
    $('hook-qfrom').value = h.quiet_from || ''; $('hook-qto').value = h.quiet_to || '';
    const hs = $('hook-status');
    hs.hidden = !h.has_url;
    if (h.last_error) { hs.className = 'err'; hs.textContent = 'The last message did not go out: ' + h.last_error + ' (it will be tried again).'; }
    else {
      hs.className = 'muted';
      hs.textContent = (h.last_sent ? 'Last message sent ' + new Date(h.last_sent).toLocaleString() + '. ' : 'Nothing sent yet. ') +
        (h.open ? h.open + ' problem(s) announced and not yet resolved.' : 'Messages come from the monitors that are running.');
    }

    const sm = view.secrets_mode === 'passphrase'
      ? 'Secrets are encrypted with the passphrase from NIMBAI_PASSPHRASE; nothing on disk can open them.'
      : 'Secrets are encrypted in ~/.nimbai/secrets.enc with a key kept next to them. On a server, start Nimbai with NIMBAI_PASSPHRASE set so that no key is stored at all.';
    document.querySelectorAll('.secmode').forEach((p) => { p.textContent = sm; });
    await loadGCP();
  }

  async function testAccess(name, cell) {
    cell.className = 'muted'; cell.textContent = 'asking AWS…';
    try {
      const r = await api('POST', '/api/setup/aws/test', {name});
      cell.className = 'ok'; cell.textContent = 'works: account ' + r.account;
      cell.title = r.arn;
    } catch (e) { cell.className = 'err'; cell.textContent = e.message; }
  }

  // ---- AWS methods ------------------------------------------------------------
  document.querySelectorAll('#st-aws .methods button').forEach((b) => b.addEventListener('click', () => {
    document.querySelectorAll('#st-aws .methods button').forEach((x) => x.classList.toggle('on', x === b));
    document.querySelectorAll('#st-aws .method').forEach((m) => { m.hidden = m.id !== 'm-' + b.dataset.m; });
  }));

  const saveConn = (c, secret) => api('PUT', '/api/connections', Object.assign({}, c, secret ? {secret_access_key: secret} : {}));
  async function testConn(name, stateID) {
    say(stateID, 'muted', 'testing…');
    const r = await api('POST', '/api/connections/' + encodeURIComponent(name) + '/test');
    say(stateID, 'ok', 'works: account ' + r.account + ' (' + r.arn + ')');
    await load();
    // the Scan tab lists the same names
    if (typeof window.refresh === 'function') window.refresh();
  }

  $('keys-go').addEventListener('click', async () => {
    const name = $('keys-name').value.trim();
    try {
      await saveConn({name, method: 'keys', access_key_id: $('keys-id').value.trim(), region: $('keys-region').value.trim()}, $('keys-secret').value);
      $('keys-secret').value = '';
      await testConn(name, 'keys-state');
    } catch (e) { say('keys-state', 'err', e.message); await load(); }
  });

  $('role-go').addEventListener('click', async () => {
    const name = $('role-name').value.trim();
    try {
      await saveConn({name, method: 'role', role_arn: $('role-arn').value.trim(), external_id: $('role-ext').value.trim(), source: $('role-src').value});
      await testConn(name, 'role-state');
    } catch (e) { say('role-state', 'err', e.message); await load(); }
  });

  let tplURL = '';
  $('tpl-go').addEventListener('click', async () => {
    say('tpl-state', 'muted', 'making…');
    try {
      const r = await api('POST', '/api/connections/template', {
        trusted_account: $('tpl-acct').value.trim(), source: $('role-src').value,
        external_id: $('role-ext').value.trim(), watch: $('tpl-watch').checked, host_checks: $('tpl-host').checked,
      });
      if (tplURL) URL.revokeObjectURL(tplURL);
      tplURL = URL.createObjectURL(new Blob([r.template + '\n'], {type: 'application/json'}));
      const a = $('tpl-dl'); a.href = tplURL; a.hidden = false;
      $('tpl-acct').value = r.trusted_account; $('role-ext').value = r.external_id;
      $('tpl-help').hidden = false;
      $('cs-text').value = r.cloudshell || ''; $('cs-box').hidden = !r.cloudshell; say('cs-state', 'muted', '');
      say('tpl-state', 'ok', 'for account ' + r.trusted_account + '; external ID ' + r.external_id);
    } catch (e) { say('tpl-state', 'err', e.message); }
  });

  $('cs-copy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('cs-text').value);
      say('cs-state', 'ok', 'copied');
    } catch (e) {
      $('cs-text').select(); // no clipboard access (plain http on another host): select it for Ctrl+C
      say('cs-state', 'muted', 'selected: press Ctrl+C');
    }
  });

  $('sso-go').addEventListener('click', async () => {
    const name = $('sso-name').value.trim();
    $('sso-pick').hidden = true;
    try {
      await saveConn({name, method: 'sso', sso_start_url: $('sso-url').value.trim(), sso_region: $('sso-region').value.trim()});
      const p = '/api/connections/' + encodeURIComponent(name);
      const lg = await api('POST', p + '/login');
      $('sso-link').href = lg.url; $('sso-code').textContent = lg.code; $('sso-wait').hidden = false;
      window.open(lg.url, '_blank', 'noopener,noreferrer');
      say('sso-state', 'muted', '');
      let st = lg;
      while (st.state === 'pending') { await sleep(2000); st = await api('GET', p + '/login'); }
      $('sso-wait').hidden = true;
      if (st.state !== 'done') throw new Error(st.error || 'the sign-in did not finish');
      say('sso-state', 'ok', 'signed in; choose the account');
      const r = await api('GET', p + '/accounts');
      const sel = $('sso-choice'); sel.textContent = '';
      for (const a of r.accounts || []) {
        for (const role of a.roles || []) {
          sel.append(el('option', {value: a.id + '|' + role, textContent: `${a.name || a.id} (${a.id}) as ${role}`}));
        }
      }
      if (!sel.length) throw new Error('this sign-in gives access to no account');
      $('sso-pick').hidden = false;
    } catch (e) { $('sso-wait').hidden = true; say('sso-state', 'err', e.message); await load(); }
  });

  $('sso-use').addEventListener('click', async () => {
    const name = $('sso-name').value.trim();
    const [acct, role] = $('sso-choice').value.split('|');
    try {
      await saveConn({name, method: 'sso', sso_start_url: $('sso-url').value.trim(), sso_region: $('sso-region').value.trim(), account_id: acct, role_name: role});
      $('sso-pick').hidden = true;
      await testConn(name, 'sso-state');
    } catch (e) { say('sso-state', 'err', e.message); }
  });

  // ---- language model ---------------------------------------------------------
  function showBase() {
    $('llm-base-row').hidden = !['ollama', 'openai-compatible'].includes($('llm-provider').value);
  }
  $('llm-provider').addEventListener('change', showBase);
  const saveLLM = () => {
    const l = view.llm || {};
    const same = l.provider === $('llm-provider').value;
    return api('PUT', '/api/settings', {
      provider: $('llm-provider').value, model: same ? $('llm-model').value.trim() : '',
      base_url: $('llm-base').value.trim(), key: $('llm-key').value.trim(), key_env: $('llm-keyenv').value.trim(),
      profile: $('llm-profile').value.trim(), region: $('llm-region').value.trim(), language: $('llm-lang').value.trim(),
    });
  };
  $('llm-go').addEventListener('click', async () => {
    try {
      say('llm-state', 'muted', 'saving…');
      await saveLLM();
      $('llm-key').value = '';
      await load();
      if (!$('llm-provider').value) { say('llm-state', 'muted', 'no model: AI features are off'); return; }
      say('llm-state', 'muted', 'asking the model…');
      const r = await api('POST', '/api/llm/test', {});
      say('llm-state', 'ok', `${r.model} (${r.local ? 'local' : 'remote'}) answered: ${r.answer}`);
    } catch (e) { say('llm-state', 'err', e.message); }
  });
  $('llm-load').addEventListener('click', async () => {
    say('llm-loadstate', 'muted', 'loading…');
    try {
      await saveLLM(); $('llm-key').value = '';
      const r = await api('GET', '/api/llm/models');
      const dl = $('llm-models'); dl.textContent = '';
      (r.models || []).forEach((m) => dl.append(el('option', {value: m})));
      if (!$('llm-model').value && r.suggested) $('llm-model').placeholder = 'suggested: ' + r.suggested;
      say('llm-loadstate', 'ok', `${(r.models || []).length} models` + (r.suggested ? `; suggested ${r.suggested}` : ''));
      await load();
    } catch (e) { say('llm-loadstate', 'err', e.message); }
  });

  // ---- SSH --------------------------------------------------------------------
  function showFingerprint(fp, first) {
    const p = $('ssh-fp');
    p.hidden = !fp;
    if (!fp) return;
    p.textContent = (first ? 'First contact: the server key ' : 'Server key ') + fp +
      (first ? ' is now remembered. To be sure it is the right machine, compare it with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server.'
        : ' is remembered; a different key will be refused.');
  }
  async function sshTest(forget) {
    say('ssh-state', 'muted', 'connecting…');
    const r = await api('POST', '/api/setup/ssh/test', {forget_host_key: !!forget});
    say('ssh-state', 'ok', 'works: logged in and out (' + r.version + '); nothing was run');
    showFingerprint(r.fingerprint, r.first_seen || forget);
  }
  $('ssh-save').addEventListener('click', async () => {
    try {
      await api('PUT', '/api/setup/ssh', {
        host: $('ssh-host').value.trim(), port: Number($('ssh-port').value) || 0, user: $('ssh-user').value.trim(),
        bastion: $('ssh-bastion').checked, key: $('ssh-key').value,
      });
      $('ssh-key').value = '';
      await load();
      await sshTest(false);
    } catch (e) {
      say('ssh-state', 'err', e.message);
      if (/not the one seen before/.test(e.message)) {
        const b = el('button', {textContent: 'The machine was rebuilt: accept its new key'});
        b.addEventListener('click', async () => { try { await sshTest(true); } catch (e2) { say('ssh-state', 'err', e2.message); } b.remove(); });
        $('ssh-state').after(b);
      }
    }
  });
  $('ssh-clear').addEventListener('click', async () => {
    try { await api('PUT', '/api/setup/ssh', {clear: true}); say('ssh-state', 'muted', 'removed'); await load(); } catch (e) { say('ssh-state', 'err', e.message); }
  });

  // ---- webhook ------------------------------------------------------------------
  $('hook-save').addEventListener('click', async () => {
    try {
      await api('PUT', '/api/setup/webhook', {
        url: $('hook-url').value.trim(), signing: $('hook-sig').value.trim(),
        min_severity: $('hook-min').value, quiet_from: $('hook-qfrom').value, quiet_to: $('hook-qto').value,
      });
      $('hook-url').value = ''; $('hook-sig').value = '';
      await load();
      say('hook-state', 'muted', 'sending…');
      await api('POST', '/api/setup/webhook/test');
      say('hook-state', 'ok', 'sent: check that the test message arrived');
    } catch (e) { say('hook-state', 'err', e.message); }
  });
  $('hook-clear').addEventListener('click', async () => {
    try { await api('PUT', '/api/setup/webhook', {clear: true}); say('hook-state', 'muted', 'removed'); await load(); } catch (e) { say('hook-state', 'err', e.message); }
  });

  // ---- Google Cloud ---------------------------------------------------------------
  let gcpMethod = 'gcloud';
  const LOGIN = {gcloud: 'your gcloud login', key: 'stored key', file: 'key file'};
  async function loadGCP() {
    let g;
    try { g = await api('GET', '/api/gcp'); } catch (e) { $('tab-gcp').querySelector('.form').hidden = true; say('gcp-state', 'err', e.message); return; }
    const cs = g.connections || [];
    pill('gcp-pill', cs.length > 0, cs.length ? cs.length + ' ready to use' : 'none yet');
    dot('d-gcp', cs.length > 0);
    $('gcp-list').hidden = !cs.length; $('gcp-none').hidden = !!cs.length;
    const tb = document.querySelector('#gcp-list tbody'); tb.textContent = '';
    for (const c of cs) {
      const res = el('td', {className: 'muted'});
      const t = el('button', {textContent: 'Test'});
      t.addEventListener('click', async () => {
        res.className = 'muted'; res.textContent = 'asking Google…';
        try { const r = await api('POST', '/api/gcp/connections/' + encodeURIComponent(c.name) + '/test'); res.className = 'ok'; res.textContent = 'works: ' + (r.project_name || r.project); }
        catch (e) { res.className = 'err'; res.textContent = e.message; }
      });
      const ed = el('button', {textContent: 'Change'});
      ed.addEventListener('click', () => {
        $('gcp-name').value = c.name; $('gcp-project').value = c.project; $('gcp-as').value = c.act_as || '';
        pickGCP(c.login === 'key' ? 'key' : 'gcloud');
        $('gcp-key').placeholder = c.login === 'key' ? 'a key is stored; paste another to replace it' : '{"type": "service_account", …}';
        $('gcp-name').focus();
      });
      const rm = el('button', {textContent: 'Remove'});
      rm.addEventListener('click', async () => {
        if (!confirm('Forget ' + c.name + '? Scans already taken stay.')) return;
        try { await api('DELETE', '/api/gcp/connections/' + encodeURIComponent(c.name)); await loadGCP(); if (window.refresh) window.refresh(); }
        catch (e) { res.className = 'err'; res.textContent = e.message; }
      });
      tb.append(el('tr', {},
        el('td', {textContent: c.name}),
        el('td', {textContent: c.project, title: c.project_name ? c.project_name + ', number ' + c.project_number : ''}),
        el('td', {textContent: LOGIN[c.login] + (c.act_as ? ', acting as ' + c.act_as.split('@')[0] : '')}),
        res, el('td', {className: 'acts'}, t, ed, rm)));
    }
    const l = g.login || {};
    const who = {authorized_user: 'your Google user', service_account: 'service account ' + l.email,
      impersonated_service_account: 'your user acting as ' + l.email}[l.kind] || l.kind;
    $('gcp-login').textContent = l.found
      ? `Found on this machine: ${who} (gcloud application-default login). Nimbai uses it to get short-lived tokens; it is not copied anywhere.`
      : 'No gcloud login on this machine yet. Install the gcloud CLI and run: gcloud auth application-default login. Or use a service account key.';
    $('gcp-login').className = l.found ? 'muted' : 'err';
    gcpScript();
  }
  function pickGCP(m) {
    gcpMethod = m;
    document.querySelectorAll('#gcp-methods button').forEach((x) => x.classList.toggle('on', x.dataset.g === m));
    $('g-gcloud').hidden = m !== 'gcloud'; $('g-key').hidden = m !== 'key';
  }
  document.querySelectorAll('#gcp-methods button').forEach((b) => b.addEventListener('click', () => pickGCP(b.dataset.g)));
  $('gcp-keyfile').addEventListener('change', async () => {
    const f = $('gcp-keyfile').files[0];
    if (!f) return;
    if (f.size > 16384) { say('gcp-state', 'err', 'that file is too large to be a key'); return; }
    $('gcp-key').value = await f.text();
    $('gcp-keyfile').value = '';
  });
  // The Cloud Shell block (made by the server) follows the project typed above.
  let gcpTimer = 0;
  async function gcpScript() {
    const p = $('gcp-project').value.trim();
    try { $('gcp-cs').value = (await api('GET', '/api/gcp/script?project=' + encodeURIComponent(p))).script; } catch (e) { /* keep the last */ }
    if (!$('gcp-as').value && p) $('gcp-as').placeholder = `nimbai-reader@${p}.iam.gserviceaccount.com; empty = your login itself`;
  }
  $('gcp-project').addEventListener('input', () => { clearTimeout(gcpTimer); gcpTimer = setTimeout(gcpScript, 300); });
  $('gcp-cs-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('gcp-cs').value); say('gcp-cs-state', 'ok', 'copied'); }
    catch (e) { $('gcp-cs').select(); say('gcp-cs-state', 'muted', 'selected: press Ctrl+C'); }
  });
  $('gcp-go').addEventListener('click', async () => {
    const name = $('gcp-name').value.trim();
    $('gcp-go').disabled = true;
    say('gcp-state', 'muted', 'logging in and reading the project…');
    try {
      const r = await api('PUT', '/api/gcp/connections', {
        name, project: $('gcp-project').value.trim(), act_as: $('gcp-as').value.trim(),
        login: gcpMethod, key: gcpMethod === 'key' ? $('gcp-key').value.trim() : '',
      });
      $('gcp-key').value = '';
      say('gcp-state', 'ok', `works: ${r.project_name || r.project} (number ${r.project_number}). Saved as ${r.name}; it is in the list under Scan.`);
      await loadGCP();
      if (typeof window.refresh === 'function') window.refresh();
    } catch (e) { say('gcp-state', 'err', e.message); }
    $('gcp-go').disabled = false;
  });

  // ---- Quick start ------------------------------------------------------------------
  // Both blocks are made when the page is opened; the AWS one carries a new
  // external ID each time, which the line it prints brings back.
  const copyText = async (text, stateID) => {
    try { await navigator.clipboard.writeText(text); say(stateID, 'ok', 'copied: paste it into the terminal and press Enter'); return true; }
    catch (e) { say(stateID, 'muted', 'open “What it does” below and copy it from there'); return false; }
  };
  let qsTimer = 0;
  async function quickStart() {
    try {
      const q = await api('GET', '/api/quickstart?host=' + ($('qs-host').checked ? '1' : '0') + '&project=' + encodeURIComponent($('qs-project').value.trim()));
      $('qs-aws').value = q.aws || ''; $('qs-gcp').value = q.gcp || '';
      $('qs-aws-copy').disabled = !q.aws;
      if (q.aws_error) say('qs-aws-state', 'err', q.aws_error);
    } catch (e) { say('qs-state', 'err', e.message); }
  }
  window.quickStart = quickStart;
  $('qs-host').addEventListener('change', quickStart);
  $('qs-project').addEventListener('input', () => { clearTimeout(qsTimer); qsTimer = setTimeout(quickStart, 300); });
  $('qs-aws-copy').addEventListener('click', () => copyText($('qs-aws').value, 'qs-aws-state'));
  $('qs-gcp-copy').addEventListener('click', () => copyText($('qs-gcp').value, 'qs-gcp-state'));
  let qsTarget = '';
  $('qs-go').addEventListener('click', async () => {
    const code = $('qs-code').value.trim();
    if (!code) { say('qs-state', 'err', 'paste the line first'); return; }
    $('qs-go').disabled = true; $('qs-done').hidden = true;
    say('qs-state', 'muted', 'checking the access… (a new key can take half a minute to work)');
    try {
      const r = await api('POST', '/api/quickstart/connect', {code});
      $('qs-code').value = '';
      if (!r.ok) { say('qs-state', 'err', r.error); }
      else {
        say('qs-state', 'ok', r.cloud === 'aws' ? `Connected: AWS account ${r.account}, as “${r.name}”.` : `Connected: Google Cloud project ${r.project}, as “${r.name}”.`);
        qsTarget = r.cloud + ':' + r.name; $('qs-done').hidden = false;
      }
      await load();
      if (typeof window.refresh === 'function') await window.refresh();
    } catch (e) { say('qs-state', 'err', e.message); }
    $('qs-go').disabled = false;
  });
  $('qs-scan').addEventListener('click', () => {
    try { localStorage.setItem('nimbai-profile', qsTarget); } catch (e) { /* storage off */ }
    $('profile').value = qsTarget; $('profile').dispatchEvent(new Event('change'));
    location.hash = 'scan'; window.show('scan');
    $('go').click();
  });
  if (!$('tab-start').hidden) quickStart();

  // ---- done ---------------------------------------------------------------------
  document.querySelectorAll('.finish').forEach((b) => b.addEventListener('click', async () => {
    const st = b.parentElement.querySelector('.finish-state');
    try {
      await api('POST', '/api/setup/done', {done: true});
      location.hash = 'scan';
      window.show('scan');
    } catch (e) { st.className = 'err'; st.textContent = e.message; }
  }));

  load().catch((e) => { const st = document.querySelector('.finish-state'); st.className = 'err'; st.textContent = e.message; });
})();
