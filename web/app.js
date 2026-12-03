/* AMI Scan Console: single-page UI over the JSON API in webapp.py. No framework, no external requests.
   Every value that came from AWS or the API goes through esc() before it reaches innerHTML. */
'use strict';
(function () {
  const $ = (s, r) => (r || document).querySelector(s);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const SEV_COLOR = { CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--med)', LOW: 'var(--low)', UNKNOWN: 'var(--muted)' };
  const SEV_SHORT = { CRITICAL: 'C', HIGH: 'H', MEDIUM: 'M', LOW: 'L' };
  const STATUS_ORDER = { running: 0, queued: 1, failed: 2, done: 3, cancelled: 4 };

  const st = {
    cfg: null, token: null, source: null,
    art: { status: null, repos: null, repo: '', q: '', sort: 'pushed', dir: 'desc', page: 1, per_page: 25, data: null, error: null, busy: false },
    accounts: null, accountSort: { key: 'name', dir: 'asc' }, selAccounts: new Set(), region: '',
    amis: { page: 1, per_page: 25, sort: 'created', dir: 'desc', q: '', scannable: false, data: null, loading: false },
    sel: new Map(), reviewSort: { key: 'name', dir: 'asc' },
    batch: { id: null, data: null, timer: null, sort: { key: 'status', dir: 'asc' }, armed: false, active: null },
    hist: { page: 1, per_page: 25, sort: 'started_at', dir: 'desc', q: '', status: '', data: null },
    settings: { data: null, armed: false },
    scan: { id: null, data: null, findings: null, f: { page: 1, per_page: 50, sort: 'severity', dir: 'asc', severity: '', fixable: false, cve: '', package: '' } },
  };
  try { st.token = sessionStorage.getItem('ami-scan-token'); } catch (e) { /* storage may be blocked */ }

  // ------------------------------------------------------------------ helpers
  async function api(path, opts) {
    opts = opts || {};
    const headers = { 'X-Requested-With': 'ami-scan' };
    if (st.token) headers['X-Token'] = st.token;
    let body;
    if (opts.body !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.body); }
    const res = await fetch(path, { method: opts.method || 'GET', headers, body });
    let data = null;
    try { data = await res.json(); } catch (e) { /* not JSON */ }
    if (!res.ok) {
      const err = new Error((data && data.error && data.error.message) || res.statusText);
      err.status = res.status; err.code = data && data.error && data.error.code; err.hint = data && data.error && data.error.hint; err.fields = data && data.error && data.error.fields;
      throw err;
    }
    return data;
  }
  const qs = (o) => Object.entries(o).filter(([, v]) => v !== '' && v != null && v !== false).map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v === true ? '1' : v)).join('&');
  const fmtTime = (t) => (t ? new Date(t * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '-');
  const fmtIso = (iso) => (iso ? new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '-');
  const fmtAge = (h) => (h == null ? '' : h < 1 ? 'less than an hour ago' : h < 48 ? Math.round(h) + ' hours ago' : Math.round(h / 24) + ' days ago');
  const fmtDate = (iso) => (iso ? new Date(iso).toLocaleDateString([], { dateStyle: 'medium' }) : '-');
  const fmtDur = (s) => { if (s == null) return '-'; s = Math.round(s); return s < 60 ? s + 's' : Math.floor(s / 60) + 'm ' + String(s % 60).padStart(2, '0') + 's'; };
  const num = (n) => Number(n || 0).toLocaleString();
  function toast(msg) {
    const t = $('#toast'); t.textContent = msg; t.hidden = false;
    clearTimeout(toast.t); toast.t = setTimeout(() => { t.hidden = true; }, 4000);
  }
  const pill = (status, text) => `<span class="pill ${esc(status)}"><span class="dot"></span>${esc(text || status)}</span>`;
  const empty = (msg) => `<div class="empty">${esc(msg)}</div>`;
  function errBox(e) {
    return `<div class="banner bad"><b>${esc(e.message)}</b>${e.hint ? `<span class="note">${esc(e.hint)}</span>` : ''}</div>`;
  }
  function th(label, key, sort, act) {
    const on = sort.key === key;
    return `<button type="button" class="th${on ? ' on' : ''}" data-act="${act}" data-key="${esc(key)}" aria-label="Sort by ${esc(label)}"><span>${esc(label)}</span><span class="arr" aria-hidden="true">${on ? (sort.dir === 'asc' ? '▲' : '▼') : '↕'}</span></button>`;
  }
  function sortSelect(options, sort, act) {
    return `<label class="sortsel">Sort by <select data-act="${act}-select">${options.map(([k, l]) => `<option value="${esc(k)}"${sort.key === k ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select>
      <button type="button" class="btn" data-act="${act}-dir">${sort.dir === 'asc' ? 'Ascending' : 'Descending'}</button></label>`;
  }
  function toggleSort(sort, key, defaultDir) {
    if (sort.key === key) sort.dir = sort.dir === 'asc' ? 'desc' : 'asc'; else { sort.key = key; sort.dir = defaultDir || 'asc'; }
  }
  function cmp(a, b) { return a < b ? -1 : a > b ? 1 : 0; }
  function sortRows(rows, sort, getters) {
    const g = getters[sort.key] || (() => 0);
    return rows.slice().sort((x, y) => (sort.dir === 'asc' ? 1 : -1) * cmp(g(x), g(y)));
  }
  function pager(p, act) {
    const total = p.total || 0, pages = p.pages || 1;
    return `<div class="pager"><span class="note">${num(total)} result${total === 1 ? '' : 's'} · page ${p.page} of ${pages}</span>
      <span class="bar"><label class="note">Per page <select class="field" data-act="${act}-per">${[10, 25, 50, 100].map((n) => `<option${n === p.per_page ? ' selected' : ''}>${n}</option>`).join('')}</select></label>
      <button type="button" class="btn" data-act="${act}-prev"${p.page <= 1 ? ' disabled' : ''}>Previous</button>
      <button type="button" class="btn" data-act="${act}-next"${p.page >= pages ? ' disabled' : ''}>Next</button></span></div>`;
  }
  function sevButtons(s, scanId) {
    if (!s || s.status !== 'done') return '<span class="note">-</span>';
    if (!s.total && !(s.critical || s.high || s.medium || s.low)) return '<span class="note">none</span>';
    const c = { CRITICAL: s.critical, HIGH: s.high, MEDIUM: s.medium, LOW: s.low };
    return `<span class="sevs">${SEVS.map((k) => `<button type="button" class="sevbtn" data-act="open-scan" data-scan="${esc(scanId)}" data-sev="${k}"${c[k] ? '' : ' disabled'} title="${k}: ${c[k] || 0}"><i style="background:${SEV_COLOR[k]}"></i>${SEV_SHORT[k]} ${num(c[k])}</button>`).join('')}</span>`;
  }
  // event handler registry (filled below, dispatched by one delegated listener at the bottom)
  const debounce = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
  const H = {};
  const on = (name, type, fn) => { H[name] = { type, fn }; };

  const incomplete = (r) => (r.warnings || []).some((w) => String(w).startsWith('OS_NOT_DETECTED'));

  // ------------------------------------------------------------------ chrome
  const STEPS_AWS = [['source', 'Source'], ['accounts', 'Accounts'], ['amis', 'AMIs'], ['review', 'Review'], ['batch', 'Scanning']];
  const STEPS_ART = [['source', 'Source'], ['connect', 'Artifactory'], ['images', 'Images'], ['review', 'Review'], ['batch', 'Scanning']];
  const isArt = () => st.source === 'artifactory';
  const backHash = () => (isArt() ? '#/images' : '#/amis');
  function stepper(current) {
    const STEPS = isArt() ? STEPS_ART : STEPS_AWS;
    const sub = {
      source: st.source ? (isArt() ? 'Artifactory' : 'AWS') : 'choose',
      connect: st.art.status && st.art.status.connected ? 'connected' : 'sign in',
      images: st.sel.size ? st.sel.size + ' selected' : 'choose images',
      accounts: st.selAccounts.size ? st.selAccounts.size + ' selected' : 'choose accounts',
      amis: st.sel.size ? st.sel.size + ' selected' : 'choose AMIs',
      review: 'confirm', batch: st.batch.id ? 'live results' : 'not started',
    };
    const idx = STEPS.findIndex((s) => s[0] === current);
    return `<nav class="stepper" aria-label="Steps">${STEPS.map(([k, l], i) => {
      const href = k === 'batch' ? (st.batch.id ? '#/batch/' + st.batch.id : '#/batch') : '#/' + k;
      return `<a class="step${i < idx ? ' done' : ''}" href="${href}"${i === idx ? ' aria-current="step"' : ''}><span class="n">${i + 1}</span><span><span class="t">${l}</span><span class="s">${esc(sub[k])}</span></span></a>`;
    }).join('')}</nav>`;
  }
  const app = () => $('#app');
  function setNav(name) {
    const map = { scan: ['scan'], batch: ['batch'], history: ['history'], settings: ['settings'] };
    Object.entries({ 'nav-scan': 'scan', 'nav-batch': 'batch', 'nav-history': 'history', 'nav-settings': 'settings' }).forEach(([id, key]) => {
      const el = $('#' + id);
      if (map[key].includes(name)) el.setAttribute('aria-current', 'page'); else el.removeAttribute('aria-current');
    });
    const a = $('#nav-batch');
    a.hidden = !st.batch.active;
    if (st.batch.active) a.href = '#/batch/' + st.batch.active;
  }

  // ------------------------------------------------------------------ source (launch page)
  function viewSource() {
    setNav('scan');
    const art = st.cfg.artifactory || {};
    app().innerHTML = stepper('source') + `
      <div><h2>What do you want to scan?</h2><p class="lede">Pick where the targets come from. Both end in the same review step and the same results.</p></div>
      <div class="cards">
        <button type="button" class="card" data-act="pick-source" data-source="aws"><span class="t">AWS: AMIs and instances</span>
          <span class="d">Choose accounts from your AWS SSO profiles (sign in with <code>aws sso login</code> or go-aws-sso first), then pick AMIs. The disk is read from its EBS snapshot.</span></button>
        <button type="button" class="card" data-act="pick-source" data-source="artifactory"${art.enabled === false ? ' disabled' : ''}><span class="t">Artifactory: container images</span>
          <span class="d">Sign in with an Artifactory identity token, pick Docker images and tags. Layers are read from ${esc(art.url || 'Artifactory')}; nothing is run.</span>
          ${art.connected ? '<span class="pill done"><span class="dot"></span>connected</span>' : ''}</button>
      </div>`;
  }

  // ------------------------------------------------------------------ Artifactory: connect
  async function viewConnect() {
    if (!isArt()) { st.sel.clear(); st.source = 'artifactory'; }
    setNav('scan');
    app().innerHTML = stepper('connect') + '<p class="muted">Checking the connection...</p>';
    try { st.art.status = await api('/api/artifactory'); } catch (e) { return fail(e); }
    drawConnect();
  }
  function drawConnect(error) {
    const a = st.art.status || {};
    app().innerHTML = stepper('connect') + `
      <div><h2>Sign in to Artifactory</h2><p class="lede">${esc(a.url || '')}</p></div>
      ${error ? errBox(error) : ''}
      ${a.connected ? `<div class="panel"><div><b>Connected</b>${a.user ? ' as ' + esc(a.user) : ''} ${a.source === 'environment' ? '<span class="sub">(token from the server environment, not yet checked)</span>' : ''}</div>
          <p class="note">The token stays in the server's memory. It is not saved, logged or shown again. Disconnect to forget it.</p>
          <div class="bar"><button type="button" class="btn" data-act="art-disconnect">Disconnect</button><span class="grow"></span>
          <a class="btn" href="#/source">Back</a><a class="btn primary" href="#/images">Next: choose images</a></div></div>`
      : `<div class="panel form">
          <label>Identity token<input class="field mono" type="password" id="art-token" autocomplete="off" spellcheck="false" placeholder="Paste your identity token" aria-label="Artifactory identity token"></label>
          <label>User name <span class="sub">(optional: some registries need it to pull images)</span><input class="field" type="text" id="art-user" autocomplete="off" spellcheck="false" placeholder="you@example.com" aria-label="Artifactory user name"></label>
          <p class="note">Create one in Artifactory under your profile, Identity Tokens. The token is sent to ${esc(a.url || 'Artifactory')} only, and kept in this server's memory until you disconnect or stop the server.</p>
          <div class="bar"><span class="grow"></span><a class="btn" href="#/source">Back</a><button type="button" class="btn primary" data-act="art-connect"${st.art.busy ? ' disabled' : ''}>${st.art.busy ? 'Connecting...' : 'Connect'}</button></div></div>`}`;
  }
  on('pick-source', 'click', (el) => {
    const next = el.dataset.source;
    if (st.source !== next) st.sel.clear();
    st.source = next;
    location.hash = next === 'artifactory' ? '#/connect' : '#/accounts';
  });
  on('art-connect', 'click', async () => {
    const tokenEl = $('#art-token'), token = tokenEl.value.trim(), user = $('#art-user').value.trim();
    if (!token) { toast('Paste the identity token first'); return; }
    st.art.busy = true; drawConnect();
    try {
      const r = await api('/api/artifactory/connect', { method: 'POST', body: { token, user } });
      st.art.repos = r.repos; st.art.status = r; st.art.repo = ''; st.art.data = null; st.art.busy = false;
      location.hash = '#/images';
    } catch (e) { st.art.busy = false; drawConnect(e); }
  });
  on('art-disconnect', 'click', async () => {
    try { st.art.status = await api('/api/artifactory/disconnect', { method: 'POST', body: {} }); } catch (e) { toast(e.message); return; }
    st.art.repos = null; st.art.repo = ''; st.art.data = null; st.sel.clear(); drawConnect();
  });

  // ------------------------------------------------------------------ Artifactory: images
  async function viewImages() {
    if (!isArt()) { st.sel.clear(); st.source = 'artifactory'; }
    setNav('scan');
    app().innerHTML = stepper('images') + '<p class="muted">Loading repositories...</p>';
    try {
      st.art.status = await api('/api/artifactory');
      if (!st.art.status.connected) { location.hash = '#/connect'; return; }
      if (!st.art.repos) st.art.repos = (await api('/api/artifactory/repos')).repos;
    } catch (e) {
      if (e.code === 'AUTH_FAILED' || e.code === 'NOT_CONNECTED') { st.art.status = null; location.hash = '#/connect'; return; }
      app().innerHTML = stepper('images') + errBox(e) + '<div class="bar"><a class="btn" href="#/connect">Back</a><button type="button" class="btn" data-act="reload">Try again</button></div>'; return;
    }
    const a = st.art;
    if (!a.repo || !a.repos.some((r) => r.key === a.repo)) a.repo = a.repos.length ? a.repos[0].key : '';
    app().innerHTML = stepper('images') + `
      <div class="bar"><div class="grow"><h2>Choose images to scan</h2>
        <p class="lede">Newest first. You can select up to ${st.cfg.max_selection}; they are scanned ${st.cfg.max_parallel} at a time.</p></div>
        <button type="button" class="btn" data-act="img-refresh">Reload from Artifactory</button></div>
      ${a.repos.length ? `<div class="filters"><label>Repository <select class="field" data-act="img-repo" aria-label="Docker repository">${a.repos.map((r) => `<option value="${esc(r.key)}"${r.key === a.repo ? ' selected' : ''}>${esc(r.key)} (${esc(r.type)})</option>`).join('')}</select></label>
        <input class="field" type="search" id="img-q" placeholder="Filter by image name or tag" value="${esc(a.q)}" data-act="img-q" aria-label="Filter images"></div>`
        : '<div class="banner warn"><b>No Docker repositories are visible to this token</b><span class="note">Check that the user who owns the token has read access to a Docker repository.</span></div>'}
      <div id="img-errors"></div>
      ${sortSelect([['pushed', 'Pushed'], ['image', 'Image'], ['tag', 'Tag'], ['last_scanned', 'Last scanned'], ['last_total', 'Findings']], { key: a.sort, dir: a.dir }, 'img-sort')}
      <div id="img-list" class="list"></div><div id="img-pager"></div><div id="img-sel" class="bar"></div>`;
    if (a.repos.length) await loadImages();
  }
  async function loadImages(refresh) {
    const a = st.art;
    if (!$('#img-list')) return;
    const seq = (a.seq = (a.seq || 0) + 1);
    $('#img-list').innerHTML = empty('Loading images from Artifactory...');
    try {
      const data = await api('/api/artifactory/images?' + qs({ repo: a.repo, q: a.q, sort: a.sort, dir: a.dir, page: a.page, per_page: a.per_page, refresh }));
      if (seq !== a.seq) return;
      a.data = data; a.page = data.page;
    } catch (e) {
      if (seq !== a.seq || !$('#img-list')) return;
      if (e.code === 'AUTH_FAILED' || e.code === 'NOT_CONNECTED') { st.art.status = null; st.art.repos = null; location.hash = '#/connect'; toast(e.message); return; }
      $('#img-list').innerHTML = ''; $('#img-errors').innerHTML = errBox(e); return;
    }
    drawImageList();
  }
  const imgKey = (r) => 'art|' + r.repo + '|' + r.image + '|' + r.tag;
  function drawImageList() {
    const d = st.art.data, a = st.art;
    if (!d || !$('#img-list')) return;
    const srt = { key: a.sort, dir: a.dir };
    $('#img-errors').innerHTML = (d.truncated ? `<div class="banner warn"><b>Showing the newest ${num(d.max_rows)} images only</b><span class="note">Type part of an image name or tag in the filter to narrow the list.</span></div>` : '')
      + d.notes.map((n) => `<div class="banner warn"><span class="note">${esc(n)}</span></div>`).join('');
    const full = st.sel.size >= st.cfg.max_selection;
    $('#img-list').innerHTML = `<div class="row head g-img"><span></span>${th('Image', 'image', srt, 'img-sort')}${th('Pushed', 'pushed', srt, 'img-sort')}<span class="thp">Platform</span>${th('Last scan', 'last_scanned', srt, 'img-sort')}</div>`
      + (d.rows.length ? d.rows.map((r) => {
        const k = imgKey(r), checked = st.sel.has(k), blocked = full && !checked, last = r.last;
        return `<label class="row g-img${blocked ? ' off' : ''}">
          <input type="checkbox" data-act="img-toggle" data-key="${esc(k)}"${checked ? ' checked' : ''}${blocked ? ' disabled' : ''}>
          <span class="first"><span class="name">${esc(r.image)}</span> <span class="mono">:${esc(r.tag)}</span></span>
          <span data-l="Pushed">${esc(fmtDate(r.pushed))}</span>
          <span data-l="Platform">${r.multi_arch ? '<span class="pill warn" title="Several platforms: trivy scans the one matching the server">multi-arch</span>' : '<span class="sub">single</span>'}</span>
          <span data-l="Last scan">${last ? `${pill(last.status)} ${last.status === 'done' ? sevButtons(last, last.scan_id) : ''}<br><span class="sub">${esc(fmtTime(last.started_at))}</span>` : '<span class="sub">never</span>'}</span></label>`;
      }).join('') : empty(a.q ? 'No images match this filter.' : 'No tagged images in this repository.'));
    $('#img-pager').innerHTML = pager(d, 'img');
    const n = st.sel.size;
    $('#img-sel').innerHTML = `<span class="grow sel-summary${full ? ' full' : ''}">${n} of ${st.cfg.max_selection} selected${full ? ' (limit reached)' : ''}</span>
      <button type="button" class="btn" data-act="img-clear"${n ? '' : ' disabled'}>Clear</button><a class="btn" href="#/connect">Back</a>
      <button type="button" class="btn primary" data-act="amis-next"${n ? '' : ' disabled'}>Next: review</button>`;
    const sp = $('.stepper .step[aria-current="step"] .s'); if (sp) sp.textContent = n ? n + ' selected' : 'choose images';
  }
  const reloadImages = (reset) => { if (reset) st.art.page = 1; loadImages(); };
  const imgSort = () => ({ get key() { return st.art.sort; }, set key(v) { st.art.sort = v; }, get dir() { return st.art.dir; }, set dir(v) { st.art.dir = v; } });
  on('img-refresh', 'click', () => loadImages(true));
  on('img-repo', 'change', (el) => { st.art.repo = el.value; st.art.page = 1; st.sel.clear(); loadImages(); });
  on('img-q', 'input', debounce((el) => { st.art.q = el.value.trim(); reloadImages(true); }, 400));
  on('img-sort', 'click', (el) => { toggleSort(imgSort(), el.dataset.key, el.dataset.key === 'pushed' ? 'desc' : 'asc'); reloadImages(true); });
  on('img-sort-select', 'change', (el) => { st.art.sort = el.value; st.art.dir = el.value === 'pushed' ? 'desc' : 'asc'; reloadImages(true); });
  on('img-sort-dir', 'click', () => { st.art.dir = st.art.dir === 'asc' ? 'desc' : 'asc'; reloadImages(true); });
  on('img-per', 'change', (el) => { st.art.per_page = Number(el.value); reloadImages(true); });
  on('img-prev', 'click', () => { st.art.page = Math.max(1, st.art.page - 1); reloadImages(); });
  on('img-next', 'click', () => { st.art.page += 1; reloadImages(); });
  on('img-clear', 'click', () => { st.sel.clear(); drawImageList(); });
  on('img-toggle', 'change', (el) => {
    const r = st.art.data.rows.find((x) => imgKey(x) === el.dataset.key);
    if (!r) return;
    if (el.checked) {
      if (st.sel.size >= st.cfg.max_selection) { el.checked = false; toast('Limit of ' + st.cfg.max_selection + ' reached'); return; }
      st.sel.set(el.dataset.key, { source: 'artifactory', repo: r.repo, image: r.image, tag: r.tag, image_id: r.target.replace(/^image:/, ''), account_name: 'Artifactory', region: r.repo, label: r.image + ':' + r.tag, created: r.pushed, multi_arch: r.multi_arch });
    } else st.sel.delete(el.dataset.key);
    drawImageList();
  });

  // ------------------------------------------------------------------ accounts
  async function viewAccounts() {
    if (st.source !== 'aws') { st.sel.clear(); st.source = 'aws'; }
    setNav('scan');
    app().innerHTML = stepper('accounts') + '<p class="muted">Loading accounts...</p>';
    try {
      if (!st.accounts) st.accounts = (await api('/api/accounts')).accounts;
    } catch (e) { return fail(e); }
    if (!st.region) st.region = st.cfg.default_region || '';
    drawAccounts();
  }
  function drawAccounts() {
    const rows = sortRows(st.accounts, st.accountSort, {
      name: (a) => (a.name || a.profile || '').toLowerCase(), id: (a) => a.id, profile: (a) => (a.profile || '').toLowerCase(), usable: (a) => (a.usable ? 0 : 1),
    });
    const usable = st.accounts.filter((a) => a.usable).length;
    app().innerHTML = stepper('accounts') + `
      <div class="bar"><div class="grow"><h2>Choose AWS accounts</h2>
        <p class="lede">Accounts from ${esc(st.cfg.accounts_source)}. A scan uses the account's own profile. AMIs are listed per region.</p></div>
        <a class="btn" href="#/source">Change source</a><button type="button" class="btn" data-act="accounts-refresh">Refresh list</button></div>
      <div class="filters"><label>Region <input class="field mono" id="region" value="${esc(st.region)}" size="14" spellcheck="false" data-act="region"></label>
        <span class="note">${usable} of ${st.accounts.length} accounts can be scanned from here</span></div>
      ${sortSelect([['name', 'Name'], ['id', 'Account id'], ['profile', 'Profile']], st.accountSort, 'acct-sort')}
      <div class="list" role="table"><div class="row head g-acct" role="row"><span></span>${th('Account', 'name', st.accountSort, 'acct-sort')}${th('Id', 'id', st.accountSort, 'acct-sort')}${th('Profile', 'profile', st.accountSort, 'acct-sort')}${th('Status', 'usable', st.accountSort, 'acct-sort')}</div>
      ${rows.length ? rows.map((a) => `<label class="row g-acct${a.usable ? '' : ' off'}">
        <input type="checkbox" data-act="acct-toggle" data-id="${esc(a.id)}"${st.selAccounts.has(a.id) ? ' checked' : ''}${a.usable ? '' : ' disabled'}>
        <span class="name first">${esc(a.name || a.profile || a.id)}</span><span class="mono" data-l="Id">${esc(a.id)}</span>
        <span class="mono" data-l="Profile">${esc(a.profile || '-')}</span>
        <span data-l="Status">${a.usable ? pill('done', 'ready') : `<span class="err" title="${esc(a.hint)}">no profile</span>`}</span></label>`).join('') : empty('No accounts found.')}</div>
      ${st.accounts.some((a) => !a.usable) ? '<p class="note">Greyed-out accounts have no local profile. Run <code>aws configure sso</code> for them, then Refresh.</p>' : ''}
      <div class="bar"><span class="grow sel-summary">${st.selAccounts.size} account${st.selAccounts.size === 1 ? '' : 's'} selected</span>
        <button type="button" class="btn primary" data-act="accounts-next"${st.selAccounts.size ? '' : ' disabled'}>Next: choose AMIs</button></div>`;
  }

  // ------------------------------------------------------------------ AMIs
  async function viewAmis() {
    setNav('scan');
    if (!st.selAccounts.size) { location.hash = '#/accounts'; return; }
    const a = st.amis;
    app().innerHTML = stepper('amis') + `
      <div class="bar"><div class="grow"><h2>Choose AMIs to scan</h2>
        <p class="lede">Newest first, in ${esc(st.region)}. You can select up to ${st.cfg.max_selection}; they are scanned ${st.cfg.max_parallel} at a time.</p></div>
        <button type="button" class="btn" data-act="amis-refresh">Reload from AWS</button></div>
      <div class="filters"><input class="field" type="search" id="ami-q" placeholder="Filter by name or AMI id" value="${esc(a.q)}" data-act="ami-q" aria-label="Filter AMIs">
        <label><input type="checkbox" data-act="ami-scannable"${a.scannable ? ' checked' : ''}> Hide AMIs that cannot be scanned</label></div>
      <div id="ami-errors"></div>
      ${sortSelect([['created', 'Created'], ['name', 'Name'], ['image_id', 'AMI id'], ['account', 'Account'], ['last_scanned', 'Last scanned'], ['last_total', 'Findings'], ['size_gb', 'Size']], { key: a.sort, dir: a.dir }, 'ami-sort')}
      <div id="ami-list" class="list"></div><div id="ami-pager"></div><div id="ami-sel" class="bar"></div>`;
    await loadAmis();
  }
  async function loadAmis(refresh) {
    const a = st.amis;
    if (!$('#ami-list')) return; // a debounced keystroke can fire after the user moved on
    const seq = (a.seq = (a.seq || 0) + 1);
    $('#ami-list').innerHTML = empty('Loading AMIs from AWS...');
    try {
      const data = await api('/api/amis?' + qs({ accounts: [...st.selAccounts].join(','), region: st.region, q: a.q, sort: a.sort, dir: a.dir, page: a.page, per_page: a.per_page, scannable: a.scannable, refresh }));
      if (seq !== a.seq) return; // a newer request superseded this one
      a.data = data;
      a.page = data.page;
    } catch (e) {
      if (seq !== a.seq || !$('#ami-list')) return;
      $('#ami-list').innerHTML = ''; $('#ami-errors').innerHTML = errBox(e); return;
    }
    drawAmiList();
  }
  const amiKey = (r) => r.account_id + '|' + r.region + '|' + r.image_id;
  function drawAmiList() {
    const d = st.amis.data, a = st.amis;
    if (!d || !$('#ami-list')) return;
    $('#ami-errors').innerHTML = d.errors.map((e) => `<div class="banner bad"><b>${esc(e.account_id)}: ${esc(e.message)}</b>${e.hint ? `<span class="note">${esc(e.hint)}</span>` : ''}</div>`).join('');
    const full = st.sel.size >= st.cfg.max_selection;
    const head = `<div class="row head g-ami"><span></span>${th('AMI', 'name', { key: a.sort, dir: a.dir }, 'ami-sort')}${th('Account', 'account', { key: a.sort, dir: a.dir }, 'ami-sort')}${th('Created', 'created', { key: a.sort, dir: a.dir }, 'ami-sort')}${th('Platform', 'arch', { key: a.sort, dir: a.dir }, 'ami-sort')}${th('GiB', 'size_gb', { key: a.sort, dir: a.dir }, 'ami-sort')}<span class="thp">Disk</span>${th('Last scan', 'last_scanned', { key: a.sort, dir: a.dir }, 'ami-sort')}</div>`;
    $('#ami-list').innerHTML = head + (d.rows.length ? d.rows.map((r) => {
      const k = amiKey(r), checked = st.sel.has(k), blocked = !r.scannable || (full && !checked);
      const last = r.last;
      return `<label class="row g-ami${blocked ? ' off' : ''}"${r.scannable ? '' : ` title="${esc(r.unscannable_reason)}"`}>
        <input type="checkbox" data-act="ami-toggle" data-key="${esc(k)}"${checked ? ' checked' : ''}${blocked ? ' disabled' : ''}>
        <span class="first"><span class="name">${esc(r.name || '(no name)')}</span><br><span class="mono sub">${esc(r.image_id)}</span>${r.scannable ? '' : `<br><span class="err">${esc(r.unscannable_reason)}</span>`}</span>
        <span data-l="Account">${esc(r.account_name)}</span><span data-l="Created">${esc(fmtDate(r.created))}</span>
        <span data-l="Platform">${esc(r.arch || '')}<br><span class="sub">${esc(r.platform)}</span></span>
        <span data-l="GiB">${esc(r.size_gb == null ? '-' : r.size_gb)}</span>
        <span data-l="Disk">${r.encrypted ? '<span class="pill warn" title="Encrypted snapshot: scanning needs KMS access">enc</span>' : '<span class="sub">plain</span>'}</span>
        <span data-l="Last scan">${last ? `${pill(last.status)} ${last.status === 'done' ? sevButtons(last, last.scan_id) : ''}<br><span class="sub">${esc(fmtTime(last.started_at))}</span>` : '<span class="sub">never</span>'}</span></label>`;
    }).join('') : empty('No AMIs match.'));
    $('#ami-pager').innerHTML = pager(d, 'ami');
    drawSelBar('ami-sel', 'amis');
  }
  function drawSelBar(id, from) {
    const n = st.sel.size, full = n >= st.cfg.max_selection;
    $('#' + id).innerHTML = `<span class="grow sel-summary${full ? ' full' : ''}">${n} of ${st.cfg.max_selection} selected${full ? ' (limit reached)' : ''}</span>
      <button type="button" class="btn" data-act="sel-clear"${n ? '' : ' disabled'}>Clear</button>
      <a class="btn" href="#/accounts">Back</a>
      <button type="button" class="btn primary" data-act="amis-next"${n ? '' : ' disabled'}>Next: review</button>`;
    const sp = $('.stepper .step[aria-current="step"] .s'); if (sp && from) sp.textContent = n ? n + ' selected' : 'choose AMIs';
  }

  // ------------------------------------------------------------------ review
  function viewReview() {
    setNav('scan');
    if (!st.sel.size) { location.hash = backHash(); return; }
    drawReview();
  }
  function drawReview(error) {
    const rows = sortRows([...st.sel.entries()].map(([k, v]) => Object.assign({ key: k }, v)), st.reviewSort, {
      name: (r) => (r.label || '').toLowerCase(), account: (r) => r.account_name.toLowerCase(), created: (r) => r.created || '', size: (r) => r.size_gb || 0,
    });
    const enc = rows.filter((r) => r.encrypted).length, art = isArt(), noun = art ? 'image' : 'AMI', multi = rows.filter((r) => r.multi_arch).length;
    app().innerHTML = stepper('review') + `
      <div><h2>Review</h2><p class="lede">${rows.length} ${noun}${rows.length === 1 ? '' : 's'} will be scanned, ${st.cfg.max_parallel} at a time. ${art ? 'A scan pulls the image layers from Artifactory and reads them; nothing is run and nothing is changed in Artifactory.' : 'A scan reads the root snapshot only; nothing is changed in your accounts (scans of instances take a temporary snapshot).'}</p></div>
      ${error ? errBox(error) : ''}
      ${st.cfg.memory && st.cfg.memory.too_many ? memoryBanner(st.cfg.memory, st.cfg.max_parallel) : ''}
      ${multi ? `<div class="banner warn"><b>${multi} multi-arch image${multi === 1 ? '' : 's'} selected</b><span class="note">Trivy scans the platform that matches the machine the server runs on (linux/arm64 on an Apple-silicon Mac, linux/amd64 on most servers). Run the server on the architecture you deploy to.</span></div>` : ''}
      ${enc ? `<div class="banner warn"><b>${enc} encrypted AMI${enc === 1 ? '' : 's'} selected</b><span class="note">Encrypted snapshots need KMS access for the scanner. If one fails with ACCESS_DENIED, that is why; the other scans continue.</span></div>` : ''}
      ${sortSelect([['name', art ? 'Image' : 'AMI'], ['account', art ? 'Source' : 'Account'], ['created', art ? 'Pushed' : 'Created'], ['size', 'Size']], st.reviewSort, 'rev-sort')}
      <div class="list"><div class="row head g-rev">${th(noun === 'AMI' ? 'AMI' : 'Image', 'name', st.reviewSort, 'rev-sort')}${th(art ? 'Source' : 'Account', 'account', st.reviewSort, 'rev-sort')}${th(art ? 'Pushed' : 'Created', 'created', st.reviewSort, 'rev-sort')}${th('GiB', 'size', st.reviewSort, 'rev-sort')}<span></span></div>
      ${rows.map((r) => `<div class="row g-rev"><span class="first"><span class="name">${esc(r.label || '(no name)')}</span><br><span class="mono sub">${esc(r.image_id)}</span></span>
        <span data-l="Account">${esc(r.account_name)} <span class="sub">${esc(r.region)}</span></span><span data-l="Created">${esc(fmtDate(r.created))}</span><span data-l="GiB">${esc(r.size_gb == null ? '-' : r.size_gb)}</span>
        <button type="button" class="linkbtn" data-act="rev-remove" data-key="${esc(r.key)}" aria-label="Remove ${esc(r.image_id)}">Remove</button></div>`).join('')}</div>
      <div class="bar"><span class="grow note">Limits: ${st.cfg.max_selection} per batch, ${st.cfg.max_parallel} in parallel. Only one batch runs at a time.</span>
        <a class="btn" href="${backHash()}">Back</a><button type="button" class="btn primary" data-act="start">Start scanning</button></div>`;
  }
  async function startBatch(btn) {
    btn.disabled = true;
    try {
      const targets = [...st.sel.values()].map((v) => (v.source === 'artifactory'
        ? { source: 'artifactory', repo: v.repo, image: v.image, tag: v.tag, label: v.label }
        : { image_id: v.image_id, account_id: v.account_id, region: v.region, label: v.label }));
      const b = await api('/api/batches', { method: 'POST', body: { targets } });
      st.sel.clear(); st.batch.id = b.id; st.batch.active = b.id; st.batch.data = b;
      location.hash = '#/batch/' + b.id;
    } catch (e) {
      drawReview(e);
      if (e.code === 'NOT_CONNECTED' || e.code === 'AUTH_FAILED') { st.art.status = null; st.art.repos = null; }
      if (e.code === 'BATCH_RUNNING') {
        try { const l = await api('/api/batches'); const r = l.batches.find((x) => x.status === 'running'); if (r) { st.batch.active = r.id; setNav('scan'); toast('A batch is already running: see the Running tab.'); } } catch (_) { /* ignore */ }
      }
    }
  }

  // ------------------------------------------------------------------ dashboard
  async function viewBatch(id) {
    setNav('batch');
    stopPoll();
    if (!id) {
      try {
        const l = (await api('/api/batches')).batches;
        const pick = l.find((b) => b.status === 'running') || l[0];
        if (!pick) { app().innerHTML = stepper('batch') + empty('No batch has run since the server started. Choose AMIs to scan, or see History.'); return; }
        id = pick.id;
      } catch (e) { return fail(e); }
    }
    st.batch.id = id;
    app().innerHTML = stepper('batch') + '<p class="muted">Loading...</p>';
    await pollBatch();
  }
  function stopPoll() { if (st.batch.timer) { clearTimeout(st.batch.timer); st.batch.timer = null; } }
  async function pollBatch() {
    const id = st.batch.id;
    try {
      const b = await api('/api/batches/' + id);
      if (st.batch.id !== id || !location.hash.startsWith('#/batch')) return;
      st.batch.data = b;
      st.batch.active = b.status === 'running' ? b.id : null;
      drawBatch();
      if (b.status === 'running') st.batch.timer = setTimeout(pollBatch, 2000);
      else setNav('batch');
    } catch (e) {
      if (e.status === 404) { app().innerHTML = stepper('batch') + errBox(e); return; }
      if (e.status === 401) return fail(e);
      app().innerHTML = stepper('batch') + errBox(new Error('Lost contact with the server: ' + e.message + ' (retrying)'));
      st.batch.timer = setTimeout(pollBatch, 4000);
    }
  }
  function drawBatch() {
    const b = st.batch.data, items = b.items, running = b.status === 'running';
    const c = (k) => b.counts[k] || 0;
    const finished = c('done') + c('failed') + c('cancelled');
    const elapsed = (b.finished_at || Date.now() / 1000) - b.created_at;
    const rows = sortRows(items, st.batch.sort, {
      name: (i) => (i.label || i.image_id).toLowerCase(), account: (i) => i.account_name.toLowerCase(),
      status: (i) => STATUS_ORDER[i.result.status] == null ? 9 : STATUS_ORDER[i.result.status], progress: (i) => i.result.pct || 0, findings: (i) => i.result.total || 0,
    });
    const slots = Array.from({ length: b.max_parallel }, (_, i) => `<span class="slot${i < c('running') ? ' on' : ''}"></span>`).join('');
    app().innerHTML = stepper('batch') + `
      <div class="bar"><div class="grow"><h2>Batch <span class="mono">${esc(b.id)}</span> ${pill(running ? 'running' : b.status === 'cancelled' ? 'cancelled' : 'done', running ? 'running' : b.status)}</h2>
        <p class="note">Started ${esc(fmtTime(b.created_at))} · ${esc(fmtDur(elapsed))} elapsed · ${finished} of ${items.length} finished${running ? ' · updates every 2 s' : ''}</p></div>
        <span class="slots" title="${c('running')} of ${b.max_parallel} scan slots busy">${slots}</span>
        ${running ? `<button type="button" class="btn danger" data-act="cancel">${st.batch.armed ? 'Click again to cancel' : 'Cancel batch'}</button>` : ''}
        <a class="btn" href="#/history">History</a></div>
      <div class="tiles">${[['Queued', c('queued')], ['Running', c('running')], ['Done', c('done')], ['Failed', c('failed')], ['Cancelled', c('cancelled')]].map(([l, v]) => `<div class="tile"><span class="v">${v}</span><span class="l">${l}</span></div>`).join('')}</div>
      ${b.upload.state !== 'off' ? `<p class="note">Upload to ${esc(b.upload.uri)}: ${esc(b.upload.state)}${b.upload.error ? ' (' + esc(b.upload.error) + ')' : ''}</p>` : ''}
      ${sortSelect([['status', 'Status'], ['name', 'AMI'], ['account', 'Account'], ['progress', 'Progress'], ['findings', 'Findings']], st.batch.sort, 'dash-sort')}
      <div class="list"><div class="row head g-dash">${th('AMI', 'name', st.batch.sort, 'dash-sort')}${th('Account', 'account', st.batch.sort, 'dash-sort')}${th('Status', 'status', st.batch.sort, 'dash-sort')}${th('Progress', 'progress', st.batch.sort, 'dash-sort')}${th('Findings', 'findings', st.batch.sort, 'dash-sort')}</div>
      ${rows.map((i) => {
        const r = i.result, s = r.status === 'done' ? { status: 'done', total: r.total, critical: r.counts.CRITICAL, high: r.counts.HIGH, medium: r.counts.MEDIUM, low: r.counts.LOW } : null;
        return `<div class="row g-dash"><span class="first"><span class="name">${esc(i.label || '(no name)')}</span><br><span class="mono sub">${esc(i.image_id)}</span></span>
          <span data-l="Account">${esc(i.account_name)}<br><span class="sub">${esc(i.region)}</span></span>
          <span data-l="Status">${pill(r.status)}${incomplete(r) ? ' <span class="pill warn" title="OS not detected: only language packages were scanned. Rescan.">incomplete</span>' : ''}${r.attempts > 1 ? `<br><span class="sub">attempt ${r.attempts}</span>` : ''}</span>
          <span data-l="Progress" class="${esc(r.status)}">${r.status === 'failed' ? `<span class="err">${esc((r.error && r.error.code) || 'FAILED')}: ${esc((r.error && r.error.message) || '')}</span>${r.error && r.error.hint ? `<br><span class="note">${esc(r.error.hint)}</span>` : ''}`
            : `<span class="sub">${r.status === 'done' ? 'finished in ' + esc(fmtDur((r.finished_at || 0) - (r.started_at || 0))) : r.status === 'cancelled' ? 'cancelled' : esc(r.stage) + (r.message ? ': ' + esc(String(r.message).slice(0, 80)) : '')}</span><div class="prog"><div style="width:${r.status === 'done' ? 100 : (r.pct == null ? 8 : Math.max(3, r.pct))}%"></div></div>`}</span>
          <span data-l="Findings">${s ? sevButtons(s, r.scan_id) + `<br><span class="sub">${num(r.total)} rows, ${num(Object.values(r.fixable || {}).reduce((x, y) => x + y, 0))} fixable · <button type="button" class="linkbtn" data-act="open-scan" data-scan="${esc(r.scan_id)}">details</button></span>` : r.status === 'failed' && r.scan_id ? `<button type="button" class="linkbtn" data-act="open-scan" data-scan="${esc(r.scan_id)}">details</button>` : '<span class="note">-</span>'}</span></div>`;
      }).join('')}</div>`;
  }


  // ------------------------------------------------------------------ settings
  const SET_ORDER = ['max_parallel', 'max_selection', 'retries', 'retry_backoff_s', 'scan_timeout_s', 'prime_trivy_db', 'db_max_age_h', 'default_region'];
  const fmtMb = (mb) => (mb == null ? 'unknown' : mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : mb + ' MB');
  function memoryBanner(m, parallel) {
    return `<div class="banner warn"><b>${parallel} scans in parallel may run out of memory</b><span class="note">This machine has ${esc(fmtMb(m.machine_mb))} and the largest scan so far used ${esc(fmtMb(m.peak_mb))}, so about ${m.recommended_parallel} should fit. If a scan is killed (exit -9), lower <a href="#/settings">Parallel scans</a> or give the machine more memory.</span></div>`;
  }
  async function viewSettings() {
    setNav('settings');
    app().innerHTML = '<p class="muted">Loading settings...</p>';
    try { st.settings.data = await api('/api/settings'); } catch (e) { return fail(e); }
    st.settings.armed = false;
    drawSettings();
  }
  function setRow(name, d, errors) {
    const sp = d.spec[name], val = d.values[name], src = d.sources[name], err = errors && errors[name];
    let ctl;
    if (sp.type === 'bool') ctl = `<label><input type="checkbox" data-set="${name}" data-act="set-input"${val ? ' checked' : ''}> ${val ? 'On' : 'Off'}</label>`;
    else if (sp.type === 'int') ctl = `<input class="field" type="number" data-set="${name}" data-act="set-input" min="${sp.min}" max="${sp.max}" step="1" value="${esc(val)}" aria-label="${esc(sp.label)}">`;
    else ctl = `<input class="field" type="text" data-set="${name}" data-act="set-input" value="${esc(val)}" placeholder="eu-west-1" spellcheck="false" aria-label="${esc(sp.label)}">`;
    const range = sp.type === 'int' ? `${sp.min} to ${sp.max}, default ${sp.default}` : sp.type === 'bool' ? `default ${sp.default ? 'on' : 'off'}` : 'default: automatic';
    return `<div class="set${err ? ' bad' : ''}"><div><div class="lab">${esc(sp.label)}</div><div class="help">${esc(sp.help)}</div></div>
      <div><div class="ctl">${ctl}<span class="src${src === 'saved' ? ' saved' : ''}" title="Where the current value comes from">${esc(src)}</span></div>
      <div class="rng">${esc(range)}${src !== 'saved' && sp.env ? ` · env ${esc(sp.env)}` : ''}</div>${err ? `<div class="err" role="alert">${esc(err)}</div>` : ''}</div></div>`;
  }
  function dbPanel(d) {
    const x = d.database || {}, db = x.db, jdb = x.java_db, chk = x.last_check;
    const state = { fresh: ['done', 'Up to date'], stale: ['failed', 'Too old'], missing: ['queued', 'Not downloaded'] }[x.state] || ['queued', x.state || 'unknown'];
    const when = (m) => (m ? `${esc(fmtIso(m.updated_at))}<br><span class="sub">${esc(fmtAge(m.age_h))}</span>` : 'not downloaded');
    return `<div class="panel"><h3>Vulnerability database ${pill(state[0], state[1])}</h3>
      ${x.message ? `<div class="banner ${x.state === 'stale' ? 'bad' : 'warn'}"><b>${esc(x.message)}</b></div>` : ''}
      <dl class="facts">
        <div><dt>Trivy version</dt><dd class="mono">${esc(x.trivy_version || 'unknown')}</dd></div>
        <div><dt>Vulnerability DB built</dt><dd>${when(db)}</dd></div>
        <div><dt>Trivy looks for a newer one after</dt><dd>${db ? esc(fmtIso(db.next_update)) : '-'}</dd></div>
        <div><dt>Downloaded here</dt><dd>${db ? esc(fmtIso(db.downloaded_at)) : '-'}</dd></div>
        <div><dt>Java index DB built</dt><dd>${when(jdb)}</dd></div>
        <div><dt>Last refresh check</dt><dd>${chk ? `${esc(fmtTime(chk.at))}<br><span class="sub">${chk.download_error ? 'download problem: ' + esc(chk.download_error.slice(0, 160)) : 'downloaded'} · self-test ${chk.canary && chk.canary.ok ? 'passed' : 'FAILED: ' + esc((chk.canary && chk.canary.message) || '')}</span>` : 'none since this server started'}</dd></div></dl>
      <div class="bar"><span class="grow note">The database is refreshed automatically when a batch starts, and the self-test scans a built-in sample to prove detection works. The image uses the newest trivy at build time; rebuild it regularly.</span>
        <button type="button" class="btn" data-act="db-refresh"${d.running_batch || x.refreshing ? ' disabled' : ''}>${x.refreshing ? 'Refreshing...' : 'Refresh now'}</button></div></div>`;
  }
  function drawSettings(errors, banner) {
    const d = st.settings.data, m = d.memory;
    const ro = d.readonly;
    app().innerHTML = `
      <div><h2>Settings</h2><p class="lede">These apply to the next batch. A batch that is already running keeps the settings it started with. Changes are saved on this server and survive a restart when the results folder is kept.</p></div>
      ${d.running_batch ? `<div class="banner warn"><b>A batch is running</b><span class="note">Changes will apply from the next batch, not <a href="#/batch/${esc(d.running_batch)}">this one</a>.</span></div>` : ''}
      ${banner ? errBox(banner) : ''}
      ${m.too_many ? memoryBanner(m, st.cfg.max_parallel) : ''}
      <div class="sets">${SET_ORDER.map((n) => setRow(n, d, errors)).join('')}</div>
      <div class="bar"><span class="grow note">Only values you change are saved; everything else keeps following the environment and defaults.</span>
        <button type="button" class="btn" data-act="set-reset">${st.settings.armed ? 'Click again to reset' : 'Reset to defaults'}</button>
        <button type="button" class="btn primary" data-act="set-save">Save settings</button></div>
      ${dbPanel(d)}
      <div class="panel"><h3>This machine</h3>
        <dl class="facts"><div><dt>Memory available</dt><dd>${esc(fmtMb(m.machine_mb))}</dd></div>
          <div><dt>Largest scan so far</dt><dd>${m.peak_mb ? esc(fmtMb(m.peak_mb)) : 'not measured yet'}</dd></div>
          <div><dt>Fits in parallel</dt><dd>${m.recommended_parallel == null ? 'unknown' : m.recommended_parallel}</dd></div></dl>
        <p class="note">${m.peak_mb ? 'Estimate: 80% of the memory divided by the largest scan. It is a guide, not a guarantee.' : 'Run a small batch (one or two AMIs) and the scanner measures how much memory a scan uses; this panel then suggests how many fit.'}</p></div>
      <div class="panel"><h3>Fixed for this server (not editable here)</h3>
        <dl class="facts">${[['Scan mode', ro.mode], ['Results folder', ro.results_dir], ['Upload to S3', ro.upload], ['Accounts from', ro.accounts_source], ['Access token', ro.access_token], ['Settings file', ro.settings_file]]
          .map(([k, v]) => `<div><dt>${esc(k)}</dt><dd class="mono">${esc(v)}</dd></div>`).join('')}</dl>
        <p class="note">These decide where results go and who can open the console, so they are set when the server starts, not from the browser.</p></div>`;
  }
  function readSettingsForm() {
    const d = st.settings.data, patch = {};
    document.querySelectorAll('[data-set]').forEach((el) => {
      const name = el.dataset.set, sp = d.spec[name];
      let v;
      if (sp.type === 'bool') v = el.checked;
      else if (sp.type === 'int') v = el.value.trim() === '' ? NaN : Number(el.value);
      else v = el.value.trim();
      if (sp.type === 'int' && !Number.isInteger(v)) { patch[name] = el.value.trim() === '' ? 'blank' : el.value; return; }
      if (v !== d.values[name]) patch[name] = v;
    });
    return patch;
  }

  // ------------------------------------------------------------------ history
  async function viewHistory() {
    setNav('history');
    const h = st.hist;
    app().innerHTML = `<div class="bar"><div class="grow"><h2>Scan history</h2><p class="lede">Every scan this console has recorded, newest first. Click a count to see those vulnerabilities.</p></div></div>
      <div class="filters"><input class="field" type="search" id="hist-q" placeholder="Filter by AMI id or name" value="${esc(h.q)}" data-act="hist-q" aria-label="Filter history">
        <label>Status <select class="field" data-act="hist-status">${[['', 'any'], ['done', 'done'], ['failed', 'failed'], ['cancelled', 'cancelled']].map(([v, l]) => `<option value="${v}"${h.status === v ? ' selected' : ''}>${l}</option>`).join('')}</select></label></div>
      ${sortSelect([['started_at', 'Started'], ['target', 'AMI'], ['account_id', 'Account'], ['status', 'Status'], ['os', 'OS'], ['critical', 'Findings'], ['unique_cves', 'Unique CVEs'], ['duration_s', 'Duration']], { key: h.sort, dir: h.dir }, 'hist-sort')}
      <div id="hist-list" class="list"></div><div id="hist-pager"></div>`;
    await loadHistory();
  }
  async function loadHistory() {
    const h = st.hist;
    if (!$('#hist-list')) return;
    const seq = (h.seq = (h.seq || 0) + 1);
    try {
      const data = await api('/api/scans?' + qs({ q: h.q, status: h.status, sort: h.sort, dir: h.dir, page: h.page, per_page: h.per_page }));
      if (seq !== h.seq) return;
      h.data = data;
    } catch (e) { return seq === h.seq ? fail(e) : undefined; }
    const pages = Math.max(1, Math.ceil(h.data.total / h.per_page));
    h.data.page = Math.min(h.page, pages); h.data.pages = pages; h.data.per_page = h.per_page;
    drawHistory();
  }
  function drawHistory() {
    const h = st.hist, d = h.data, s = { key: h.sort, dir: h.dir };
    if (!$('#hist-list')) return;
    $('#hist-list').innerHTML = `<div class="row head g-hist">${th('Started', 'started_at', s, 'hist-sort')}${th('AMI', 'target', s, 'hist-sort')}${th('Account', 'account_id', s, 'hist-sort')}${th('Status', 'status', s, 'hist-sort')}${th('OS', 'os', s, 'hist-sort')}${th('Findings', 'critical', s, 'hist-sort')}${th('Unique', 'unique_cves', s, 'hist-sort')}${th('Time', 'duration_s', s, 'hist-sort')}</div>`
      + (d.rows.length ? d.rows.map((r) => `<div class="row g-hist"><span class="first">${esc(fmtTime(r.started_at))}</span>
        <span data-l="AMI"><button type="button" class="linkbtn" data-act="open-scan" data-scan="${esc(r.scan_id)}">${esc(r.label || r.target)}</button><br><span class="mono sub">${esc(r.target)}</span></span>
        <span data-l="Account" class="sub">${esc(r.account_id || '-')}<br>${esc(r.region || '')}</span>
        <span data-l="Status">${pill(r.status)}${(r.warnings || []).some((w) => w.startsWith('OS_NOT_DETECTED')) ? ' <span class="pill warn">incomplete</span>' : ''}</span>
        <span data-l="OS">${esc(r.os_family ? r.os_family + ' ' + r.os_name : '-')}${r.eosl ? ' <span class="pill failed">EOSL</span>' : ''}</span>
        <span data-l="Findings" class="${r.status === 'failed' ? 'err' : ''}">${r.status === 'failed' ? esc((r.error && r.error.code) || 'failed') : sevButtons(r, r.scan_id)}</span>
        <span data-l="Unique" class="mono">${r.status === 'done' ? num(r.unique_cves) : '-'}</span><span data-l="Time" class="mono">${esc(fmtDur(r.duration_s))}</span></div>`).join('') : empty('No scans recorded yet.'));
    $('#hist-pager').innerHTML = pager(d, 'hist');
  }

  // ------------------------------------------------------------------ scan detail and findings
  async function viewScan(id) {
    setNav('history');
    const sc = st.scan;
    if (sc.id !== id) { sc.id = id; sc.f = { page: 1, per_page: 50, sort: 'severity', dir: 'asc', severity: sc.f.severity || '', fixable: false, cve: '', package: '' }; }
    app().innerHTML = '<p class="muted">Loading...</p>';
    try { sc.data = await api('/api/scans/' + encodeURIComponent(id)); } catch (e) { return fail(e); }
    drawScan();
    if (sc.data.status === 'done') await loadFindings();
  }
  function drawScan() {
    const s = st.scan.data;
    const f = st.scan.f;
    const prev = (s.history || []).filter((h) => h.scan_id !== s.scan_id);
    app().innerHTML = `
      <div class="crumb"><a href="#/history">History</a><span class="muted">/</span><span class="mono">${esc(s.target)}</span></div>
      <div class="bar"><div class="grow"><h2>${esc(s.label || s.target)} ${pill(s.status)}</h2><p class="note mono">${esc(s.target)} · scan ${esc(s.scan_id)}</p></div>
        ${s.status === 'done' ? '<button type="button" class="btn" data-act="csv">Download CSV</button>' : ''}</div>
      ${(s.warnings || []).map((w) => `<div class="banner warn"><b>${w.startsWith('OS_NOT_DETECTED') ? 'Incomplete scan' : 'Warning'}</b><span class="note">${esc(w)}</span></div>`).join('')}
      ${s.error ? `<div class="banner bad"><b>${esc(s.error.code)}: ${esc(s.error.message)}</b>${s.error.hint ? `<span class="note">${esc(s.error.hint)}</span>` : ''}<span class="note">Stage: ${esc(s.error.stage || '-')}</span></div>` : ''}
      <div><button type="button" class="btn" data-act="log">Show scanner log</button><pre id="scan-log" class="logbox" hidden></pre></div>
      <dl class="panel facts"><div><dt>OS</dt><dd>${esc(s.os_family ? s.os_family + ' ' + s.os_name : 'not detected')}${s.eosl ? ' <span class="pill failed">end of support</span>' : ''}</dd></div>
        <div><dt>Started</dt><dd>${esc(fmtTime(s.started_at))}</dd></div><div><dt>Duration</dt><dd>${esc(fmtDur(s.duration_s))}</dd></div>
        <div><dt>Account / region</dt><dd class="mono">${esc(s.account_id || '-')} ${esc(s.region || '')}</dd></div><div><dt>Snapshot</dt><dd class="mono">${esc(s.snapshot_id || '-')}</dd></div>
        <div><dt>Scanned with</dt><dd>${s.trivy_version ? `trivy <span class="mono">${esc(s.trivy_version)}</span>, database built ${esc(fmtIso(s.db_updated_at))}` : '<span class="sub">not recorded (older scan)</span>'}</dd></div>
        <div><dt>Attempts</dt><dd>${esc(s.attempts)}</dd></div><div><dt>Rows / unique CVEs</dt><dd>${num(s.total)} / ${num(s.unique_cves)}</dd></div><div><dt>With a fix</dt><dd>${num(s.fixable)}</dd></div></dl>
      ${s.status === 'done' ? `
      <div class="chips" role="group" aria-label="Severity">${[['', 'All', s.total]].concat(SEVS.map((k) => [k, k[0] + k.slice(1).toLowerCase(), s[k.toLowerCase()]])).map(([k, l, n]) => `<button type="button" class="chip" data-act="sev" data-sev="${k}" aria-pressed="${f.severity === k}">${esc(l)} ${num(n)}</button>`).join('')}</div>
      <div class="filters"><label><input type="checkbox" data-act="find-fixable"${f.fixable ? ' checked' : ''}> Only with a fix</label>
        <input class="field" type="search" id="find-cve" placeholder="CVE id" value="${esc(f.cve)}" data-act="find-cve" aria-label="Filter by CVE"><input class="field" type="search" id="find-pkg" placeholder="Package" value="${esc(f.package)}" data-act="find-pkg" aria-label="Filter by package"></div>
      ${sortSelect([['severity', 'Severity'], ['cve', 'CVE'], ['package', 'Package'], ['installed', 'Installed'], ['fixed_version', 'Fixed in'], ['status', 'Status'], ['title', 'Title']], { key: f.sort, dir: f.dir }, 'find-sort')}
      <div id="find-list" class="list"></div><div id="find-pager"></div>
      <div class="panel"><h3>Packages with a fix, by number of CVEs</h3>${s.top_packages.length ? `<div class="list" style="border:0"><div class="row head g-pkg"><span class="thp">Package</span><span class="thp">CVEs</span><span class="thp">Worst</span></div>${s.top_packages.map((p) => `<div class="row g-pkg"><span class="mono first">${esc(p.package)}</span><span data-l="CVEs">${p.cves}</span><span data-l="Worst"><span class="sevtag ${esc(p.worst)}">${esc(p.worst)}</span></span></div>`).join('')}</div>` : '<p class="note">None.</p>'}</div>` : ''}
      <div class="panel"><h3>Other scans of this AMI</h3>${prev.length ? `<div class="list" style="border:0"><div class="row head g-mini"><span class="thp">Started</span><span class="thp">Status</span><span class="thp">Rows</span><span class="thp">Findings</span><span class="thp">Change</span></div>${prev.map((h) => `<div class="row g-mini"><span class="first"><button type="button" class="linkbtn" data-act="open-scan" data-scan="${esc(h.scan_id)}">${esc(fmtTime(h.started_at))}</button></span><span data-l="Status">${pill(h.status)}</span><span data-l="Rows" class="mono">${h.status === 'done' ? num(h.total) : '-'}</span><span data-l="Findings">${sevButtons(h, h.scan_id)}</span>
        <span data-l="Change" class="delta">${h.delta_total == null ? '-' : h.delta_total > 0 ? `<span class="up">+${num(h.delta_total)}</span>` : h.delta_total < 0 ? `<span class="down">${num(h.delta_total)}</span>` : '<span class="same">0</span>'}</span></div>`).join('')}</div>` : '<p class="note">This is the only scan of this AMI so far.</p>'}</div>`;
  }
  async function loadFindings() {
    const sc = st.scan, f = sc.f;
    if (!$('#find-list')) return;
    const seq = (sc.seq = (sc.seq || 0) + 1), id = sc.id;
    let data;
    try { data = await api('/api/scans/' + encodeURIComponent(id) + '/findings?' + qs({ severity: f.severity, fixable: f.fixable, cve: f.cve, package: f.package, sort: f.sort, dir: f.dir, page: f.page, per_page: f.per_page })); } catch (e) { return toast(e.message); }
    if (seq !== sc.seq || id !== sc.id) return;
    sc.findings = data;
    f.page = data.page;
    drawFindings();
  }
  function drawFindings() {
    const d = st.scan.findings, f = st.scan.f, s = { key: f.sort, dir: f.dir };
    if (!$('#find-list')) return;
    $('#find-list').innerHTML = `<div class="row head g-find">${th('Severity', 'severity', s, 'find-sort')}${th('CVE', 'cve', s, 'find-sort')}${th('Package', 'package', s, 'find-sort')}${th('Installed', 'installed', s, 'find-sort')}${th('Fixed in', 'fixed_version', s, 'find-sort')}${th('Status', 'status', s, 'find-sort')}${th('Title', 'title', s, 'find-sort')}</div>`
      + (d.rows.length ? d.rows.map((r) => `<div class="row g-find"><span class="first"><span class="sevtag ${esc(r.severity)}">${esc(r.severity)}</span></span>
        <span class="mono" data-l="CVE">${/^CVE-\d{4}-\d+$/.test(r.cve) ? `<a href="https://nvd.nist.gov/vuln/detail/${esc(r.cve)}" target="_blank" rel="noopener noreferrer">${esc(r.cve)}</a>` : esc(r.cve)}</span>
        <span class="mono" data-l="Package">${esc(r.package)}</span><span class="mono" data-l="Installed">${esc(r.installed)}</span><span class="mono" data-l="Fixed in">${esc(r.fixed_version || '-')}</span>
        <span data-l="Status" class="sub">${esc(r.status)}</span><span data-l="Title" class="sub">${esc(r.title)}</span></div>`).join('') : empty('No findings match these filters.'));
    $('#find-pager').innerHTML = pager(d, 'find');
  }
  async function downloadCsv() {
    try {
      const res = await fetch('/api/scans/' + encodeURIComponent(st.scan.id) + '/findings.csv', { headers: st.token ? { 'X-Token': st.token } : {} });
      if (!res.ok) throw new Error('download failed (' + res.status + ')');
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement('a'); a.href = url; a.download = st.scan.data.target + '-' + st.scan.id + '.csv';
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (e) { toast(e.message); }
  }

  // ------------------------------------------------------------------ events

  on('accounts-refresh', 'click', async () => { try { st.accounts = (await api('/api/accounts?refresh=1')).accounts; drawAccounts(); } catch (e) { toast(e.message); } });
  on('acct-sort', 'click', (el) => { toggleSort(st.accountSort, el.dataset.key); drawAccounts(); });
  on('acct-sort-select', 'change', (el) => { st.accountSort.key = el.value; drawAccounts(); });
  on('acct-sort-dir', 'click', () => { st.accountSort.dir = st.accountSort.dir === 'asc' ? 'desc' : 'asc'; drawAccounts(); });
  on('acct-toggle', 'change', (el) => { if (el.checked) st.selAccounts.add(el.dataset.id); else st.selAccounts.delete(el.dataset.id); drawAccounts(); });
  on('region', 'input', (el) => { st.region = el.value.trim(); });
  on('accounts-next', 'click', () => {
    if (!/^[a-z]{2}(-[a-z0-9]+)+-\d$/.test(st.region)) { toast('Enter a region such as eu-west-1'); return; }
    st.amis.page = 1; st.amis.data = null; st.sel.clear(); location.hash = '#/amis';
  });

  const reloadAmis = (reset) => { if (reset) st.amis.page = 1; loadAmis(); };
  on('amis-refresh', 'click', () => loadAmis(true));
  on('ami-q', 'input', debounce((el) => { st.amis.q = el.value.trim(); reloadAmis(true); }, 300));
  on('ami-scannable', 'change', (el) => { st.amis.scannable = el.checked; reloadAmis(true); });
  on('ami-sort', 'click', (el) => { toggleSort({ get key() { return st.amis.sort; }, set key(v) { st.amis.sort = v; }, get dir() { return st.amis.dir; }, set dir(v) { st.amis.dir = v; } }, el.dataset.key, el.dataset.key === 'created' ? 'desc' : 'asc'); reloadAmis(true); });
  on('ami-sort-select', 'change', (el) => { st.amis.sort = el.value; st.amis.dir = el.value === 'created' ? 'desc' : 'asc'; reloadAmis(true); });
  on('ami-sort-dir', 'click', () => { st.amis.dir = st.amis.dir === 'asc' ? 'desc' : 'asc'; reloadAmis(true); });
  on('ami-per', 'change', (el) => { st.amis.per_page = Number(el.value); reloadAmis(true); });
  on('ami-prev', 'click', () => { st.amis.page = Math.max(1, st.amis.page - 1); reloadAmis(); });
  on('ami-next', 'click', () => { st.amis.page += 1; reloadAmis(); });
  on('ami-toggle', 'change', (el) => {
    const r = st.amis.data.rows.find((x) => amiKey(x) === el.dataset.key);
    if (!r) return;
    if (el.checked) {
      if (st.sel.size >= st.cfg.max_selection) { el.checked = false; toast('Limit of ' + st.cfg.max_selection + ' reached'); return; }
      st.sel.set(el.dataset.key, { image_id: r.image_id, account_id: r.account_id, account_name: r.account_name, region: r.region, label: r.name, created: r.created, encrypted: r.encrypted, size_gb: r.size_gb });
    } else st.sel.delete(el.dataset.key);
    drawAmiList();
  });
  on('sel-clear', 'click', () => { st.sel.clear(); drawAmiList(); });
  on('amis-next', 'click', () => { location.hash = '#/review'; });

  on('rev-sort', 'click', (el) => { toggleSort(st.reviewSort, el.dataset.key); drawReview(); });
  on('rev-sort-select', 'change', (el) => { st.reviewSort.key = el.value; drawReview(); });
  on('rev-sort-dir', 'click', () => { st.reviewSort.dir = st.reviewSort.dir === 'asc' ? 'desc' : 'asc'; drawReview(); });
  on('rev-remove', 'click', (el) => { st.sel.delete(el.dataset.key); if (st.sel.size) drawReview(); else location.hash = backHash(); });
  on('start', 'click', (el) => startBatch(el));

  on('dash-sort', 'click', (el) => { toggleSort(st.batch.sort, el.dataset.key); drawBatch(); });
  on('dash-sort-select', 'change', (el) => { st.batch.sort.key = el.value; drawBatch(); });
  on('dash-sort-dir', 'click', () => { st.batch.sort.dir = st.batch.sort.dir === 'asc' ? 'desc' : 'asc'; drawBatch(); });
  on('cancel', 'click', async () => {
    if (!st.batch.armed) { st.batch.armed = true; drawBatch(); setTimeout(() => { st.batch.armed = false; if (st.batch.data && st.batch.data.status === 'running') drawBatch(); }, 4000); return; }
    st.batch.armed = false;
    try { await api('/api/batches/' + st.batch.id + '/cancel', { method: 'POST', body: {} }); toast('Cancelling: running scans clean up first.'); } catch (e) { toast(e.message); }
  });
  on('open-scan', 'click', (el) => {
    st.scan.f.severity = el.dataset.sev || '';
    st.scan.id = null; // forces a fresh load even when the hash is unchanged
    if (location.hash === '#/scan/' + encodeURIComponent(el.dataset.scan)) route(); else location.hash = '#/scan/' + encodeURIComponent(el.dataset.scan);
  });


  on('set-input', 'input', (el) => {
    const row = el.closest('.set'); if (row) row.classList.remove('bad');
    const e = row && row.querySelector('.err'); if (e) e.remove();
    if (el.type === 'checkbox') el.parentElement.lastChild.textContent = el.checked ? ' On' : ' Off';
  });
  on('set-save', 'click', async () => {
    const patch = readSettingsForm();
    if (!Object.keys(patch).length) { toast('Nothing changed.'); return; }
    try {
      st.settings.data = await api('/api/settings', { method: 'POST', body: { values: patch } });
      st.cfg = await api('/api/config');
      $('#cfg-note').textContent = st.cfg.mode + ' mode · up to ' + st.cfg.max_parallel + ' parallel';
      if (st.sel.size > st.cfg.max_selection) { [...st.sel.keys()].slice(st.cfg.max_selection).forEach((k) => st.sel.delete(k)); toast('Saved. Your selection was trimmed to ' + st.cfg.max_selection + '.'); } else toast('Saved. Applies to the next batch.');
      st.settings.armed = false; drawSettings();
    } catch (e) {
      if (e.fields) drawSettingsWithEdits(e); else drawSettings(null, e);
    }
  });
  function drawSettingsWithEdits(e) {
    // redraw with the user's unsaved input kept, and each field's message beside it
    const typed = {};
    document.querySelectorAll('[data-set]').forEach((el) => { typed[el.dataset.set] = el.type === 'checkbox' ? el.checked : el.value; });
    const saved = JSON.parse(JSON.stringify(st.settings.data.values));
    Object.assign(st.settings.data.values, typed);
    drawSettings(e.fields);
    st.settings.data.values = saved;
  }
  on('db-refresh', 'click', async (el) => {
    el.disabled = true; el.textContent = 'Refreshing...';
    try {
      await api('/api/db/refresh', { method: 'POST', body: {} });
      if (location.hash === '#/settings') { st.settings.data = await api('/api/settings'); drawSettings(); }
      const x = st.settings.data.database, c = x.last_check;
      toast(c && c.canary && c.canary.ok && !c.download_error ? 'Vulnerability database refreshed.' : 'Refresh finished with a problem: see the panel.');
    } catch (e) { toast(e.message); if (location.hash === '#/settings') drawSettings(); }
  });
  on('set-reset', 'click', async () => {
    if (!st.settings.armed) { st.settings.armed = true; drawSettings(); setTimeout(() => { st.settings.armed = false; if (location.hash === '#/settings' && st.settings.data) drawSettings(); }, 4000); return; }
    try {
      st.settings.data = await api('/api/settings/reset', { method: 'POST', body: {} });
      st.cfg = await api('/api/config');
      $('#cfg-note').textContent = st.cfg.mode + ' mode · up to ' + st.cfg.max_parallel + ' parallel';
      st.settings.armed = false; drawSettings(); toast('Saved values removed. Back to environment and defaults.');
    } catch (e) { toast(e.message); }
  });

  const reloadHist = (reset) => { if (reset) st.hist.page = 1; loadHistory(); };
  on('hist-q', 'input', debounce((el) => { st.hist.q = el.value.trim(); reloadHist(true); }, 300));
  on('hist-status', 'change', (el) => { st.hist.status = el.value; reloadHist(true); });
  on('hist-sort', 'click', (el) => { toggleSort({ get key() { return st.hist.sort; }, set key(v) { st.hist.sort = v; }, get dir() { return st.hist.dir; }, set dir(v) { st.hist.dir = v; } }, el.dataset.key, el.dataset.key === 'started_at' ? 'desc' : 'asc'); reloadHist(true); });
  on('hist-sort-select', 'change', (el) => { st.hist.sort = el.value; st.hist.dir = el.value === 'started_at' ? 'desc' : 'asc'; reloadHist(true); });
  on('hist-sort-dir', 'click', () => { st.hist.dir = st.hist.dir === 'asc' ? 'desc' : 'asc'; reloadHist(true); });
  on('hist-per', 'change', (el) => { st.hist.per_page = Number(el.value); reloadHist(true); });
  on('hist-prev', 'click', () => { st.hist.page = Math.max(1, st.hist.page - 1); reloadHist(); });
  on('hist-next', 'click', () => { st.hist.page += 1; reloadHist(); });

  const reloadFind = (reset) => { if (reset) st.scan.f.page = 1; loadFindings(); };
  const fsort = () => ({ get key() { return st.scan.f.sort; }, set key(v) { st.scan.f.sort = v; }, get dir() { return st.scan.f.dir; }, set dir(v) { st.scan.f.dir = v; } });
  on('sev', 'click', (el) => { st.scan.f.severity = el.dataset.sev; drawScan(); reloadFind(true); });
  on('find-fixable', 'change', (el) => { st.scan.f.fixable = el.checked; reloadFind(true); });
  on('find-cve', 'input', debounce((el) => { st.scan.f.cve = el.value.trim(); reloadFind(true); }, 300));
  on('find-pkg', 'input', debounce((el) => { st.scan.f.package = el.value.trim(); reloadFind(true); }, 300));
  on('find-sort', 'click', (el) => { toggleSort(fsort(), el.dataset.key); drawFindingsHeaderSync(); reloadFind(true); });
  on('find-sort-select', 'change', (el) => { st.scan.f.sort = el.value; st.scan.f.dir = 'asc'; drawFindingsHeaderSync(); reloadFind(true); });
  on('find-sort-dir', 'click', () => { st.scan.f.dir = st.scan.f.dir === 'asc' ? 'desc' : 'asc'; drawFindingsHeaderSync(); reloadFind(true); });
  on('find-per', 'change', (el) => { st.scan.f.per_page = Number(el.value); reloadFind(true); });
  on('find-prev', 'click', () => { st.scan.f.page = Math.max(1, st.scan.f.page - 1); reloadFind(); });
  on('find-next', 'click', () => { st.scan.f.page += 1; reloadFind(); });
  on('csv', 'click', downloadCsv);
  on('log', 'click', async (el) => {
    const box = $('#scan-log');
    if (!box.hidden) { box.hidden = true; el.textContent = 'Show scanner log'; return; }
    box.hidden = false; box.textContent = 'Loading...'; el.textContent = 'Hide scanner log';
    try {
      const res = await fetch('/api/scans/' + encodeURIComponent(st.scan.id) + '/log?lines=300', { headers: st.token ? { 'X-Token': st.token } : {} });
      if (res.ok) { box.textContent = await res.text(); box.scrollTop = box.scrollHeight; return; }
      let msg = res.statusText; try { const j = await res.json(); msg = j.error.message + (j.error.hint ? ' ' + j.error.hint : ''); } catch (e) { /* not JSON */ }
      box.textContent = msg;
    } catch (e) { box.textContent = 'Could not load the log: ' + e.message; }
  });
  function drawFindingsHeaderSync() { if (st.scan.findings) drawFindings(); }

  ['click', 'change', 'input'].forEach((type) => {
    document.addEventListener(type, (e) => {
      const el = e.target.closest('[data-act]');
      if (!el) return;
      const h = H[el.dataset.act];
      if (h && h.type === type) h.fn(el, e);
    });
  });

  // ------------------------------------------------------------------ routing
  function fail(e) {
    stopPoll();
    if (e.status === 401) {
      app().innerHTML = `<div class="panel login"><h2>Sign in</h2><p class="note">This console needs its access token (AMI_SCAN_UI_TOKEN on the server).</p>
        <input class="field" type="password" id="token" placeholder="Token" autocomplete="off" aria-label="Access token"><button type="button" class="btn primary" data-act="login">Continue</button></div>`;
      return;
    }
    app().innerHTML = errBox(e) + '<div class="bar"><button type="button" class="btn" data-act="reload">Try again</button></div>';
  }
  on('login', 'click', () => {
    st.token = $('#token').value;
    try { sessionStorage.setItem('ami-scan-token', st.token); } catch (e) { /* ignore */ }
    boot();
  });
  on('reload', 'click', () => route());

  async function route() {
    stopPoll();
    const parts = (location.hash || '#/source').replace(/^#\/?/, '').split('/');
    const [view, arg] = [parts[0] || 'source', parts[1] ? decodeURIComponent(parts[1]) : ''];
    if (view === 'source') return viewSource();
    if (view === 'connect') return viewConnect();
    if (view === 'images') return viewImages();
    if (view === 'accounts') return viewAccounts();
    if (view === 'amis') return viewAmis();
    if (view === 'review') return viewReview();
    if (view === 'batch') return viewBatch(arg);
    if (view === 'history') return viewHistory();
    if (view === 'settings') return viewSettings();
    if (view === 'scan' && arg) return viewScan(arg);
    location.hash = '#/source';
  }

  function applyTheme(mode) {
    if (mode === 'light' || mode === 'dark') document.documentElement.dataset.theme = mode; else delete document.documentElement.dataset.theme;
    $('#theme').textContent = mode === 'light' ? 'Light' : mode === 'dark' ? 'Dark' : 'Auto';
  }
  $('#theme').addEventListener('click', () => {
    let cur = 'auto'; try { cur = localStorage.getItem('ami-scan-theme') || 'auto'; } catch (e) { /* ignore */ }
    const next = { auto: 'light', light: 'dark', dark: 'auto' }[cur];
    try { localStorage.setItem('ami-scan-theme', next); } catch (e) { /* ignore */ }
    applyTheme(next);
  });
  try { applyTheme(localStorage.getItem('ami-scan-theme') || 'auto'); } catch (e) { applyTheme('auto'); }

  async function boot() {
    try {
      st.cfg = await api('/api/config');
      $('#cfg-note').textContent = st.cfg.mode + ' mode · up to ' + st.cfg.max_parallel + ' parallel';
      const l = await api('/api/batches');
      const running = l.batches.find((b) => b.status === 'running');
      st.batch.active = running ? running.id : null;
    } catch (e) { return fail(e); }
    if (!boot.bound) { boot.bound = true; window.addEventListener('hashchange', route); }
    route();
  }
  boot();
})();
