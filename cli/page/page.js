// Item 17 setup page: shows the screen the installer asks for and sends back the button pressed.
(function () {
  'use strict';
  let seq = -1, current = null, final = false, misses = 0, busy = false;
  const RAIL = { d: 'done', n: 'now', w: '', s: 'skip', x: 'stop' };
  const KINDS = { environment: 'service key', 'app-credential': 'app login', 'cloud-credential': 'cloud login',
                  'ssh-private-key': 'SSH key', 'private-key': 'private key' };
  const PARTS = { mint: 'Token service', gate: 'Gate', agentgateway: 'Gateway', credstore: 'Key store', jobs: 'Job identities' };

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function item(ok, label, sub) {
    const li = el('li', ok === true ? 'ok' : ok === false ? 'bad' : ok, label);
    if (sub) li.append(el('span', 'sub', sub));
    return li;
  }

  function progress(state) {
    const log = state.log.join('\n');
    const has = s => log.includes(s);
    const what = state.data.what;
    if (what === 'refresh') {
      const started = has('==> 1/5');
      return [[started ? 'ok' : 'run', 'Administrator rights granted'],
              [has('==> 4/5') ? 'ok' : started ? 'run' : 'wait', 'Undo saved'],
              [has('==> 5/5') ? 'ok' : has('==> 4/5') ? 'run' : 'wait', 'Updated Item 17 and restarted its services'],
              [has('==> done') ? 'ok' : has('==> 5/5') ? 'run' : 'wait', 'Test passed: agents cannot reach keys directly']];
    }
    if (what !== 'install') {
      const started = has('==> 1/5');
      return [[started ? 'ok' : 'run', 'Administrator rights granted'],
              [has('==> done') ? 'ok' : started ? 'run' : 'wait', what === 'phone' ? 'Turning on the phone page' : 'Undoing the partial setup']];
    }
    const steps = [['==> 1/5', 'Checked the download against its published fingerprint'],
                   ['==> 4/5', 'Undo saved'],
                   ['==> 5/5', 'Installed Item 17 and started its background services'],
                   ['==> done', 'Test passed: agents cannot reach keys directly']];
    let running = false;
    return steps.map(([mark, label]) => {
      if (has(mark)) return ['ok', label];
      if (!running) { running = true; return ['run', label]; }
      return ['wait', label];
    });
  }

  function fill(section, state) {
    const d = state.data;
    section.querySelectorAll('[data-fill]').forEach(node => {
      const key = node.dataset.fill;
      node.replaceChildren();
      if (key === 'items') d.items.forEach(i => node.append(item(i.ok, i.label, i.sub)));
      else if (key === 'detail') node.textContent = d.detail.join('\n');
      else if (key === 'log') { node.textContent = state.log.join('\n'); node.scrollTop = node.scrollHeight; }
      else if (key === 'client') node.textContent = state.client;
      else if (key === 'progress') progress(state).forEach(([cls, label]) => node.append(item(cls, label)));
      else if (key === 'present') Object.entries(d.present || {}).forEach(([k, v]) =>
        node.append(item(v ? 'ok' : 'bad', PARTS[k] + (v ? ': present' : ': missing'))));
      else if (key === 'findings') d.findings.forEach(f => {
        const row = el('div', 'finding');
        row.append(el('code', '', f.path), el('span', 'tag', (f.line ? 'line ' + f.line + ' · ' : '') + (KINDS[f.type] || f.type)));
        node.append(row);
      });
      else if (key === 'phone') node.textContent = d.phone ? 'Phone page is on. Enroll your phone with item17 approvals enroll.'
                                                           : 'Not set up. You can add it later with item17 approve-phone.';
      else if (key === 'keys') node.textContent = d.keys ? d.keys + ' left in plain files.' + (state.client ? ' ' + state.client + ' will remind you.' : '')
                                                         : 'None found in plain files.';
      else if (key === 'note') node.textContent = d.note || 'Installed, test passed';
      else node.textContent = d[key] === undefined ? '' : String(d[key]);
    });
    if (section.id === 'check') {
      section.classList.toggle('is-blocked', !d.ready);
      const h1 = section.querySelector('h1');
      h1.textContent = d.ready ? h1.dataset.ready : h1.dataset.blocked;
    }
    if (section.id === 'working') {
      const h1 = section.querySelector('h1');
      h1.textContent = h1.dataset['what' + d.what[0].toUpperCase() + d.what.slice(1)] || h1.textContent;
      const done = progress(state).filter(([c]) => c === 'ok').length, all = progress(state).length;
      section.querySelector('.bar i').style.width = Math.max(5, Math.round(100 * done / all)) + '%';
      const started = state.log.some(l => l.startsWith('==> '));
      section.querySelector('.wait-pw').hidden = started || !d.pkexec;
      section.querySelector('.wait-sudo').hidden = started || d.pkexec;
    }
    if (section.id === 'phone') {
      section.classList.toggle('no-tailscale', !d.tailscale);
      for (const k of ['hostname', 'listen']) {
        const input = section.querySelector('#' + k);
        if (!input.dataset.touched) input.value = d[k] || '';
      }
    }
  }

  function show(state) {
    const target = document.getElementById(state.screen) || document.getElementById('error');
    document.body.classList.toggle('has-client', !!state.client);
    const changed = current !== target;
    document.querySelectorAll('.screen').forEach(s => s.classList.toggle('on', s === target));
    fill(target, state);
    const rail = document.querySelector('.rail');
    [...rail.children].forEach((li, i) => { li.className = RAIL[target.dataset.rail[i]] || ''; });
    target.querySelectorAll('button[data-choice]').forEach(b => { b.disabled = final; });
    if (changed) {
      // The beta notice stays until the first question is answered.
      if (current && current.querySelector('[data-choice]')) document.getElementById('notice').hidden = true;
      current = target;
      document.title = (target.querySelector('h1') || {}).textContent + ' · Item 17 setup';
      const focus = target.querySelector('[autofocus]');
      if (focus && !final) focus.focus({ preventScroll: true });
      window.scrollTo(0, 0);
    }
  }

  async function poll() {
    try {
      const response = await fetch('state', { cache: 'no-store' });
      if (!response.ok) throw new Error(String(response.status));
      const state = await response.json();
      misses = 0;
      final = state.final;
      if (state.seq !== seq || state.screen === 'working') { seq = state.seq; show(state); }
      if (final) return;
    } catch (e) {
      if (final) return;
      if (++misses > 4) { show({ screen: 'lost', data: {}, log: [], client: '' }); return; }
    }
    setTimeout(poll, 1000);
  }

  async function answer(choice, fields) {
    if (busy || final) return;
    busy = true;
    current.querySelectorAll('button[data-choice]').forEach(b => { b.disabled = true; });
    try {
      await fetch('answer', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                              body: JSON.stringify({ seq: seq, choice: choice, fields: fields }) });
    } finally {
      busy = false;
    }
  }

  document.addEventListener('input', e => { if (e.target.name) e.target.dataset.touched = '1'; });
  document.addEventListener('click', e => {
    const button = e.target.closest('button');
    if (!button) return;
    if (button.dataset.copy) {
      navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent);
      button.textContent = 'Copied';
      return;
    }
    if (button.dataset.choice) {
      const fields = {};
      (button.dataset.fields || '').split(' ').filter(Boolean).forEach(name => {
        fields[name] = current.querySelector('[name="' + name + '"]').value;
      });
      answer(button.dataset.choice, fields);
    }
  });
  poll();
})();
