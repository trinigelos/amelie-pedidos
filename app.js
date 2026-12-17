/* amélie · agenda de pedidos
   Datos cifrados (AES-GCM, clave derivada de tu contraseña con PBKDF2) y guardados
   en la rama "datos" de este mismo repo, a través de la API de GitHub. */
(function () {
  'use strict';

  /* ---------- utilidades ---------- */
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => Array.from(el.querySelectorAll(s));
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const num = v => { const n = parseFloat(String(v).replace(',', '.')); return isFinite(n) ? n : 0; };
  const r2 = n => Math.round(n * 100) / 100;
  const money = n => { n = r2(n); return '€' + n.toLocaleString('es-AR', { minimumFractionDigits: n % 1 ? 2 : 0, maximumFractionDigits: 2 }); };
  const qtyFmt = n => { n = Math.round(n * 100) / 100; return n.toLocaleString('es-AR', { maximumFractionDigits: 2 }); };
  const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
  const now = () => Date.now();

  const pad = n => String(n).padStart(2, '0');
  const ymd = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const parseD = s => { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d); };
  const addDays = (s, n) => { const d = parseD(s); d.setDate(d.getDate() + n); return ymd(d); };
  const mondayOf = s => { const d = parseD(s); d.setDate(d.getDate() - ((d.getDay() + 6) % 7)); return ymd(d); };
  const todayS = () => ymd(new Date());
  const DOW = ['Dom', 'Lun', 'Mar', 'Mié', 'Jue', 'Vie', 'Sáb'];
  const DOWL = ['Domingo', 'Lunes', 'Martes', 'Miércoles', 'Jueves', 'Viernes', 'Sábado'];
  const MON = ['ene', 'feb', 'mar', 'abr', 'may', 'jun', 'jul', 'ago', 'sep', 'oct', 'nov', 'dic'];
  const MONL = ['Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio', 'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre'];
  const dayShort = s => { const d = parseD(s); return `${DOW[d.getDay()]} ${d.getDate()} ${MON[d.getMonth()]}`; };
  const dayLong = s => { const d = parseD(s); return `${DOWL[d.getDay()]} ${d.getDate()} de ${MON[d.getMonth()]}`; };

  const STATUS = {
    pedido: 'Pedido', listo: 'Listo', entregado: 'Entregado', cancelado: 'Cancelado'
  };

  /* ---------- estado ---------- */
  const APP = {
    data: null, key: null, salt: null, pw: null, sha: null,
    dirty: false, syncing: false, again: false,
    week: mondayOf(todayS()), view: 'week', numMode: 'week'
  };
  const CFG_KEY = 'amelie-pedidos:cfg';
  const CACHE_KEY = 'amelie-pedidos:cache';
  const loadCfg = () => { try { return JSON.parse(localStorage.getItem(CFG_KEY)) || {}; } catch (e) { return {}; } };
  let cfg = loadCfg();
  const saveCfg = () => localStorage.setItem(CFG_KEY, JSON.stringify(cfg));

  function repoGuess() {
    const h = location.hostname;
    if (h.endsWith('.github.io')) return { owner: h.split('.')[0], repo: location.pathname.split('/')[1] || h };
    return { owner: 'trinigelos', repo: 'amelie-pedidos' };
  }
  const repoOf = () => ({ ...repoGuess(), ...(cfg.owner ? { owner: cfg.owner } : {}), ...(cfg.repo ? { repo: cfg.repo } : {}) });
  const BRANCH = 'datos', FILE = 'pedidos.enc.json';
  const isLocalHost = /^(localhost|127\.0\.0\.1)$/.test(location.hostname);
  const API = (isLocalHost && new URLSearchParams(location.search).get('api')) || 'https://api.github.com';

  /* ---------- cifrado ---------- */
  const te = new TextEncoder(), td = new TextDecoder();
  const b64 = buf => { const b = new Uint8Array(buf); let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const ITER = 310000;
  async function deriveKey(pw, salt, iter = ITER) {
    const base = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function encryptData(obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, APP.key, te.encode(JSON.stringify(obj)));
    return { app: 'amelie-pedidos', v: 1, iter: ITER, salt: b64(APP.salt), iv: b64(iv), ct: b64(ct) };
  }
  async function decryptEnv(env, key) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(env.iv) }, key, unb64(env.ct));
    return JSON.parse(td.decode(pt));
  }
  async function keyForEnv(env) {
    if (APP.salt && b64(APP.salt) === env.salt) return APP.key;
    return deriveKey(APP.pw, unb64(env.salt), env.iter || ITER);
  }

  /* ---------- caché local (cifrada) ---------- */
  const readCache = () => { try { return JSON.parse(localStorage.getItem(CACHE_KEY)); } catch (e) { return null; } };
  async function writeCache() {
    if (!APP.key || !APP.data) return;
    const env = await encryptData(APP.data);
    localStorage.setItem(CACHE_KEY, JSON.stringify({ env, sha: APP.sha, dirty: APP.dirty }));
  }

  /* ---------- GitHub ---------- */
  async function gh(path, opts = {}) {
    const headers = { 'Accept': 'application/vnd.github+json', 'Authorization': 'Bearer ' + cfg.token, 'X-GitHub-Api-Version': '2022-11-28' };
    if (opts.body) headers['Content-Type'] = 'application/json';
    return fetch(API + path, { ...opts, headers, cache: 'no-store' });
  }
  const repoPath = () => { const r = repoOf(); return `/repos/${encodeURIComponent(r.owner)}/${encodeURIComponent(r.repo)}`; };
  async function httpError(r) {
    let msg = ''; try { msg = (await r.json()).message || ''; } catch (e) { }
    const e = new Error(r.status === 401 ? 'El token no es válido o venció.' : r.status === 403 ? 'El token no tiene permiso de escritura (Contents: Read and write).' : r.status === 404 ? 'No encuentro el repo. Revisá el token y el nombre del repo.' : `GitHub respondió ${r.status} ${msg}`);
    e.status = r.status; return e;
  }
  async function remoteGet() {
    const r = await gh(`${repoPath()}/contents/${FILE}?ref=${BRANCH}`);
    if (r.status === 404) return null;
    if (!r.ok) throw await httpError(r);
    const j = await r.json();
    let text;
    if (j.content && j.encoding === 'base64') text = atob(j.content.replace(/\s/g, ''));
    else { const b = await gh(`${repoPath()}/git/blobs/${j.sha}`); text = atob((await b.json()).content.replace(/\s/g, '')); }
    return { sha: j.sha, env: JSON.parse(text) };
  }
  async function ensureBranch() {
    const r = await gh(`${repoPath()}/git/ref/heads/${BRANCH}`);
    if (r.ok) return;
    if (r.status !== 404) throw await httpError(r);
    const repo = await gh(repoPath()); if (!repo.ok) throw await httpError(repo);
    const def = (await repo.json()).default_branch || 'main';
    const ref = await gh(`${repoPath()}/git/ref/heads/${def}`); if (!ref.ok) throw await httpError(ref);
    const sha = (await ref.json()).object.sha;
    const c = await gh(`${repoPath()}/git/refs`, { method: 'POST', body: JSON.stringify({ ref: 'refs/heads/' + BRANCH, sha }) });
    if (!c.ok && c.status !== 422) throw await httpError(c);
  }
  async function remotePut(env, sha) {
    if (!sha) await ensureBranch();
    const body = { message: 'Actualizar pedidos (cifrado)', content: btoa(JSON.stringify(env)), branch: BRANCH };
    if (sha) body.sha = sha;
    return gh(`${repoPath()}/contents/${FILE}`, { method: 'PUT', body: JSON.stringify(body) });
  }

  /* ---------- combinar cambios de dos dispositivos ---------- */
  function merge(local, remote) {
    const out = { ...remote };
    const map = new Map();
    (remote.orders || []).forEach(o => map.set(o.id, o));
    (local.orders || []).forEach(o => { const r = map.get(o.id); if (!r || (o.updated || 0) > (r.updated || 0)) map.set(o.id, o); });
    const cutoff = now() - 90 * 864e5;
    out.orders = Array.from(map.values()).filter(o => !(o.deleted && (o.updated || 0) < cutoff));
    if ((local.catUpdated || 0) > (remote.catUpdated || 0)) { out.products = local.products; out.preps = local.preps; out.catUpdated = local.catUpdated; }
    out.done = { ...(remote.done || {}) };
    Object.entries(local.done || {}).forEach(([k, v]) => { const r = out.done[k]; if (!r || v.t > r.t) out.done[k] = v; });
    return out;
  }

  /* ---------- guardar / sincronizar ---------- */
  let saveTimer = null;
  function changed() {
    APP.dirty = true; writeCache(); setSync('pending');
    clearTimeout(saveTimer); saveTimer = setTimeout(sync, 2000);
  }
  async function sync() {
    clearTimeout(saveTimer);
    if (!APP.key) return;
    if (!cfg.token) { APP.dirty = false; await writeCache(); setSync('local'); return; }
    if (APP.syncing) { APP.again = true; return; }
    APP.syncing = true; setSync('pending');
    try {
      for (let tries = 0; tries < 4; tries++) {
        const env = await encryptData(APP.data);
        const res = await remotePut(env, APP.sha);
        if (res.ok) { APP.sha = (await res.json()).content.sha; APP.dirty = false; break; }
        if (res.status === 409 || res.status === 422 || (res.status === 404 && APP.sha)) {
          const rem = await remoteGet();
          if (rem) {
            const k = await keyForEnv(rem.env);
            const rd = await decryptEnv(rem.env, k).catch(() => null);
            if (!rd) throw new Error('La contraseña cambió en otro dispositivo. Bloqueá y volvé a entrar.');
            APP.data = merge(APP.data, rd); APP.sha = rem.sha; renderView();
          } else APP.sha = null;
          continue;
        }
        throw await httpError(res);
      }
      await writeCache();
      setSync(APP.dirty ? 'error' : 'ok');
    } catch (e) {
      console.warn(e); setSync('error', e.message);
    } finally {
      APP.syncing = false;
      if (APP.again) { APP.again = false; sync(); }
    }
  }
  async function pull() {
    if (!cfg.token || !APP.key || APP.syncing || APP.dirty || drag.active) return;
    try {
      const rem = await remoteGet();
      if (!rem || rem.sha === APP.sha) { setSync('ok'); return; }
      const k = await keyForEnv(rem.env);
      const rd = await decryptEnv(rem.env, k);
      APP.data = merge(APP.data, rd); APP.sha = rem.sha;
      if (k !== APP.key) { APP.key = k; APP.salt = unb64(rem.env.salt); }
      await writeCache(); setSync('ok'); renderView();
    } catch (e) { setSync('error', e.message); }
  }
  function setSync(state, msg) {
    const el = $('#sync'); if (!el) return;
    const label = { ok: 'Guardado', pending: 'Guardando…', error: 'Sin sincronizar', local: 'Solo este equipo' }[state];
    el.className = 'sync s-' + state; el.querySelector('span').textContent = label;
    el.title = msg || label; APP.syncMsg = msg || '';
  }

  /* ---------- datos ---------- */
  function freshData() {
    const d = JSON.parse(JSON.stringify(window.AMELIE_DEFAULTS));
    return { v: 1, products: d.products, preps: d.preps, orders: [], done: {}, catUpdated: now() };
  }
  const D = () => APP.data;
  const prod = id => D().products.find(p => p.id === id);
  const prep = id => D().preps.find(p => p.id === id);
  const live = () => D().orders.filter(o => !o.deleted);
  const productCost = p => (num(p.extra)) + (p.parts || []).reduce((s, [id, q]) => { const pr = prep(id); return s + (pr ? num(pr.cost) * num(q) : 0); }, 0);
  const lineCost = l => { const p = l.pid && prod(l.pid); return (p ? productCost(p) : num(l.cost)) * num(l.qty); };
  function totals(o) {
    const sub = o.items.reduce((s, l) => s + num(l.price) * num(l.qty), 0);
    const total = Math.max(0, sub + num(o.ship) - num(o.disc));
    const cost = o.items.reduce((s, l) => s + lineCost(l), 0);
    const paid = o.paid ? total : Math.min(total, num(o.deposit));
    return { sub, total, cost, profit: total - cost, paid, due: total - paid };
  }
  const itemsText = o => o.items.map(l => `${qtyFmt(l.qty)} ${l.name}`).join(' · ');
  const ordersOn = day => live().filter(o => o.date === day).sort((a, b) => (a.time || '99').localeCompare(b.time || '99') || a.created - b.created);

  /* plan de producción para un día */
  function planFor(day) {
    const preps = new Map(), make = new Map();
    for (const o of live()) {
      if (o.status === 'cancelado' || o.status === 'entregado' && o.date < day) continue;
      for (const l of o.items) {
        const p = l.pid && prod(l.pid);
        const lead = p ? num(p.lead) : 0;
        if (addDays(o.date, -lead) === day) {
          const k = p ? p.id : 'free:' + l.name;
          const m = make.get(k) || { name: p ? p.name : l.name, unit: p ? p.unit : '', qty: 0, dates: new Set() };
          m.qty += num(l.qty); m.dates.add(o.date); make.set(k, m);
        }
        if (!p) continue;
        for (const [pid, q] of p.parts || []) {
          const pr = prep(pid); if (!pr) continue;
          if (addDays(o.date, -num(pr.lead)) === day) {
            const m = preps.get(pid) || { name: pr.name, unit: pr.unit, qty: 0, dates: new Set() };
            m.qty += num(q) * num(l.qty); m.dates.add(o.date); preps.set(pid, m);
          }
        }
      }
    }
    return { preps, make, deliveries: ordersOn(day).filter(o => o.status !== 'cancelado') };
  }
  const isDone = k => !!(D().done[k] && D().done[k].v);
  const setDone = (k, v) => { D().done[k] = { v, t: now() }; changed(); };

  /* ---------- pantallas de entrada ---------- */
  const gate = $('#gate'), gateBody = $('#gate-body');
  function showGate(html) { $('#app').hidden = true; gate.hidden = false; gateBody.innerHTML = html; const f = $('input', gateBody); if (f) setTimeout(() => f.focus(), 50); }
  const gateLoading = msg => showGate(`<p class="g-msg"><span class="spin"></span>${esc(msg)}</p>`);

  async function boot() {
    APP.key = APP.data = APP.pw = null; APP.sha = null;
    if (!cfg.token && !cfg.local) return gateConnect();
    const cache = readCache();
    if (cfg.token) {
      gateLoading('Conectando…');
      try {
        const rem = await remoteGet();
        if (rem) return gatePassword(rem, cache);
        if (cache) return gatePassword(null, cache);
        return gateCreate();
      } catch (e) {
        if (cache) return gatePassword(null, cache, 'No pude conectar con GitHub (' + e.message + '). Abro la copia guardada en este equipo; si el token venció, cambialo en Ajustes.');
        return gateConnect(e.message);
      }
    }
    return cache ? gatePassword(null, cache) : gateCreate();
  }

  function gateConnect(err) {
    const r = repoOf();
    showGate(`
      <h1 class="g-title">Conectar con GitHub</h1>
      <p class="g-text">Tus pedidos se guardan <b>cifrados</b> en tu repo. Para que este celu o compu pueda guardarlos, pegá un token de GitHub. Se hace una sola vez por dispositivo.</p>
      <details class="g-help"><summary>¿Cómo saco el token?</summary>
        <ol>
          <li>Entrá a <a href="https://github.com/settings/personal-access-tokens/new" target="_blank" rel="noopener">github.com → Fine-grained token</a>.</li>
          <li><b>Token name:</b> pedidos amelie. <b>Expiration:</b> la más larga que te deje.</li>
          <li><b>Repository access:</b> Only select repositories → <b>${esc(r.repo)}</b>.</li>
          <li><b>Permissions → Contents:</b> Read and write.</li>
          <li>Generate token, copialo y pegalo acá.</li>
        </ol>
      </details>
      <form id="g-form" class="g-form">
        <label class="f"><span>Token de GitHub</span><input type="password" name="token" autocomplete="off" placeholder="github_pat_…" required></label>
        <details class="g-adv"><summary>Repo</summary>
          <div class="row2"><label class="f"><span>Usuario</span><input name="owner" value="${esc(r.owner)}"></label>
          <label class="f"><span>Repo</span><input name="repo" value="${esc(r.repo)}"></label></div>
        </details>
        ${err ? `<p class="g-err">${esc(err)}</p>` : ''}
        <button class="btn primary big" type="submit">Conectar</button>
      </form>
      <button class="link" id="g-local">Usar sin sincronizar (solo este equipo)</button>`);
    $('#g-form').onsubmit = async e => {
      e.preventDefault();
      const f = e.target;
      cfg.token = f.token.value.trim(); cfg.owner = f.owner.value.trim(); cfg.repo = f.repo.value.trim(); delete cfg.local;
      gateLoading('Probando el token…');
      try {
        const rr = await gh(repoPath()); if (!rr.ok) throw await httpError(rr);
        saveCfg(); boot();
      } catch (er) { cfg = loadCfg(); gateConnect(er.message); }
    };
    $('#g-local').onclick = () => { cfg.local = true; saveCfg(); boot(); };
  }

  function gatePassword(rem, cache, note) {
    showGate(`
      <form id="g-form" class="g-form">
        ${note ? `<p class="g-note">${esc(note)}</p>` : ''}
        <label class="f"><span>Contraseña</span><input type="password" name="pw" autocomplete="current-password" required></label>
        <p class="g-err" id="g-err" hidden></p>
        <button class="btn primary big" type="submit">Entrar</button>
      </form>
      <button class="link" id="g-reset">Cambiar token / dispositivo</button>`);
    $('#g-form').onsubmit = async e => {
      e.preventDefault();
      const pw = e.target.pw.value, btn = $('button[type=submit]', e.target);
      btn.disabled = true; btn.textContent = 'Abriendo…';
      try {
        const env = rem ? rem.env : cache.env;
        const key = await deriveKey(pw, unb64(env.salt), env.iter || ITER);
        let data = await decryptEnv(env, key);
        APP.pw = pw; APP.key = key; APP.salt = unb64(env.salt); APP.sha = rem ? rem.sha : (cache && cache.sha) || null;
        // si había cambios sin subir en este equipo, los combino
        if (rem && cache && cache.dirty) {
          try { const ck = cache.env.salt === env.salt ? key : await deriveKey(pw, unb64(cache.env.salt)); data = merge(await decryptEnv(cache.env, ck), data); APP.dirty = true; } catch (er) { }
        }
        if (!rem && cache && cache.dirty) APP.dirty = true;
        APP.data = upgrade(data);
        enterApp();
        if (APP.dirty) sync(); else { writeCache(); setSync(cfg.token ? 'ok' : 'local'); }
      } catch (er) {
        btn.disabled = false; btn.textContent = 'Entrar';
        const m = $('#g-err'); m.hidden = false; m.textContent = 'Contraseña incorrecta.';
        e.target.pw.select();
      }
    };
    $('#g-reset').onclick = () => { if (confirm('¿Desconectar este dispositivo? (tus pedidos en GitHub no se borran)')) { localStorage.removeItem(CFG_KEY); localStorage.removeItem(CACHE_KEY); cfg = {}; boot(); } };
  }

  function gateCreate() {
    showGate(`
      <h1 class="g-title">Elegí tu contraseña</h1>
      <p class="g-text">Es la que vas a poner siempre para entrar. Con ella se cifran tus pedidos: <b>si la olvidás no se pueden recuperar</b>, así que anotala en un lugar seguro.</p>
      <form id="g-form" class="g-form">
        <label class="f"><span>Contraseña</span><input type="password" name="pw" autocomplete="new-password" minlength="6" required></label>
        <label class="f"><span>Repetila</span><input type="password" name="pw2" autocomplete="new-password" minlength="6" required></label>
        <p class="g-err" id="g-err" hidden></p>
        <button class="btn primary big" type="submit">Crear y entrar</button>
      </form>`);
    $('#g-form').onsubmit = async e => {
      e.preventDefault();
      const f = e.target, m = $('#g-err');
      if (f.pw.value !== f.pw2.value) { m.hidden = false; m.textContent = 'Las contraseñas no coinciden.'; return; }
      $('button[type=submit]', f).disabled = true;
      APP.pw = f.pw.value; APP.salt = crypto.getRandomValues(new Uint8Array(16));
      APP.key = await deriveKey(APP.pw, APP.salt); APP.sha = null;
      APP.data = freshData();
      enterApp(); changed(); sync();
    };
  }

  function upgrade(d) {
    d.products = d.products || []; d.preps = d.preps || []; d.orders = d.orders || []; d.done = d.done || {};
    return d;
  }

  function lock() {
    const finish = () => { APP.data = APP.key = APP.pw = null; closeSheet(); boot(); };
    if (APP.dirty && cfg.token) sync().finally(finish); else finish();
  }

  /* ---------- app ---------- */
  function enterApp() {
    gate.hidden = true; $('#app').hidden = false;
    setSync(cfg.token ? 'ok' : 'local');
    renderView();
  }

  function setView(v) {
    APP.view = v;
    $$('#tabs button').forEach(b => b.classList.toggle('on', b.dataset.view === v));
    renderView(); window.scrollTo(0, 0);
  }

  function renderView() {
    if (!APP.data) return;
    const v = APP.view;
    $('#weekbar').hidden = v === 'set';
    $('#fab').hidden = v === 'set';
    renderRange();
    if (v === 'week') renderWeek();
    else if (v === 'prod') renderProd();
    else if (v === 'num') renderNum();
    else renderSet();
  }

  function renderRange() {
    const a = parseD(APP.week), b = parseD(addDays(APP.week, 6));
    let txt;
    if (APP.view === 'num' && APP.numMode === 'month') { const m = parseD(addDays(APP.week, 3)); txt = `${MONL[m.getMonth()]} ${m.getFullYear()}`; }
    else txt = a.getMonth() === b.getMonth() ? `${a.getDate()} – ${b.getDate()} ${MON[b.getMonth()]}` : `${a.getDate()} ${MON[a.getMonth()]} – ${b.getDate()} ${MON[b.getMonth()]}`;
    $('#range').textContent = txt;
    $('#today').classList.toggle('dim', APP.week === mondayOf(todayS()));
  }

  function changeWeek(n) {
    if (APP.view === 'num' && APP.numMode === 'month') {
      const m = parseD(addDays(APP.week, 3)); m.setDate(1); m.setMonth(m.getMonth() + n);
      APP.week = mondayOf(ymd(new Date(m.getFullYear(), m.getMonth(), 4)));
    } else APP.week = addDays(APP.week, 7 * n);
    const v = $('#view'); v.classList.remove('slide-l', 'slide-r'); void v.offsetWidth; v.classList.add(n > 0 ? 'slide-l' : 'slide-r');
    renderView();
  }

  /* ----- semana ----- */
  function cardHTML(o) {
    const t = totals(o);
    const flags = [];
    if (o.status !== 'pedido') flags.push(`<span class="chip st">${STATUS[o.status]}</span>`);
    if (o.status !== 'cancelado') flags.push(t.due > 0.001 ? `<span class="chip due">Debe ${money(t.due)}</span>` : `<span class="chip ok">Pagado</span>`);
    return `<article class="card st-${o.status}" data-id="${o.id}" tabindex="0">
      <div class="c-top">${o.time ? `<span class="c-time">${esc(o.time)}</span>` : ''}<span class="c-name">${esc(o.client || 'Sin nombre')}</span><span class="c-total">${money(t.total)}</span></div>
      <div class="c-items">${esc(itemsText(o)) || '<i>sin productos</i>'}</div>
      ${o.address ? `<div class="c-addr">${o.pickup ? '🏠' : '📍'} ${esc(o.address)}</div>` : o.pickup ? '<div class="c-addr">🏠 Retira</div>' : ''}
      <div class="c-flags">${flags.join('')}</div>
    </article>`;
  }

  function renderWeek() {
    const t = todayS();
    let html = '<div class="week">';
    for (let i = 0; i < 7; i++) {
      const day = addDays(APP.week, i), d = parseD(day);
      const os = ordersOn(day), act = os.filter(o => o.status !== 'cancelado');
      const rev = act.reduce((s, o) => s + totals(o).total, 0);
      const plan = planFor(day), nPrep = plan.preps.size + plan.make.size;
      html += `<section class="day${day === t ? ' today' : ''}${day < t ? ' past' : ''}" data-day="${day}">
        <header class="day-h">
          <div class="day-n"><span>${DOW[d.getDay()]}</span><b>${d.getDate()}</b><em>${MON[d.getMonth()]}</em></div>
          <div class="day-meta">${act.length ? `${act.length} ${act.length === 1 ? 'pedido' : 'pedidos'} · ${money(rev)}` : ''}</div>
          ${nPrep ? `<button class="day-plan" data-plan="${day}" title="Qué preparar este día">🥐 ${nPrep}</button>` : ''}
        </header>
        <div class="day-list">${os.map(cardHTML).join('')}</div>
        <button class="day-add" data-new="${day}">＋ pedido</button>
      </section>`;
    }
    html += '</div>';
    const wk = live().filter(o => o.date >= APP.week && o.date <= addDays(APP.week, 6) && o.status !== 'cancelado');
    const s = wk.reduce((a, o) => { const x = totals(o); a.t += x.total; a.p += x.profit; a.d += x.due; return a; }, { t: 0, p: 0, d: 0 });
    html += `<div class="wk-sum"><span><b>${wk.length}</b> pedidos</span><span>Ventas <b>${money(s.t)}</b></span><span>Ganancia <b>${money(s.p)}</b></span><span>A cobrar <b>${money(s.d)}</b></span></div>
      <p class="hint">Mantené apretado un pedido y arrastralo a otro día para moverlo. Deslizá a los costados para cambiar de semana.</p>`;
    $('#view').innerHTML = html;
  }

  /* ----- producción ----- */
  function planHTML(day, compact) {
    const p = planFor(day);
    const rows = (map, kind) => Array.from(map.entries()).sort((a, b) => a[1].name.localeCompare(b[1].name)).map(([id, m]) => {
      const k = `${day}|${kind}|${id}`, dn = isDone(k);
      const fors = Array.from(m.dates).sort().filter(x => x !== day).map(dayShort);
      return `<label class="pl-row${dn ? ' done' : ''}"><input type="checkbox" data-done="${esc(k)}"${dn ? ' checked' : ''}>
        <span class="pl-q">${qtyFmt(m.qty)}<small>${esc(m.unit)}</small></span>
        <span class="pl-n">${esc(m.name)}${fors.length ? `<small>para ${fors.join(', ')}</small>` : ''}</span></label>`;
    }).join('');
    const del = p.deliveries.map(o => `<div class="pl-del${o.status === 'entregado' ? ' done' : ''}" data-id="${o.id}">
        <span class="pl-dt">${esc(o.time || '—')}</span>
        <span class="pl-dn"><b>${esc(o.client)}</b>${o.address ? `<small>${o.pickup ? '🏠' : '📍'} ${esc(o.address)}</small>` : ''}<small>${esc(itemsText(o))}</small></span>
        <button class="mini${o.status === 'entregado' ? ' on' : ''}" data-deliver="${o.id}">${o.status === 'entregado' ? '✓ Entregado' : 'Entregar'}</button>
      </div>`).join('');
    const empty = !p.preps.size && !p.make.size && !p.deliveries.length;
    if (empty) return `<p class="pl-empty">Nada para este día ✨</p>`;
    return `${p.preps.size ? `<h4>Pre-preparar</h4><div class="pl-list">${rows(p.preps, 'p')}</div>` : ''}
      ${p.make.size ? `<h4>Armar / hornear</h4><div class="pl-list">${rows(p.make, 'm')}</div>` : ''}
      ${p.deliveries.length && !compact ? `<h4>Entregas</h4><div class="pl-list">${del}</div>` : ''}`;
  }

  function renderProd() {
    const t = todayS();
    let html = '<div class="prod">';
    for (let i = 0; i < 7; i++) {
      const day = addDays(APP.week, i);
      html += `<section class="pday${day === t ? ' today' : ''}${day < t ? ' past' : ''}">
        <h3>${dayLong(day)}${day === t ? ' <span class="tag">hoy</span>' : ''}</h3>${planHTML(day)}</section>`;
    }
    html += `</div><p class="hint">Las cantidades salen de cada producto (Ajustes → Productos). Los días de anticipación de cada preparación también se cambian en Ajustes.</p>`;
    $('#view').innerHTML = html;
  }

  /* ----- números ----- */
  function renderNum() {
    let from, to;
    if (APP.numMode === 'month') { const m = parseD(addDays(APP.week, 3)); from = ymd(new Date(m.getFullYear(), m.getMonth(), 1)); to = ymd(new Date(m.getFullYear(), m.getMonth() + 1, 0)); }
    else { from = APP.week; to = addDays(APP.week, 6); }
    const os = live().filter(o => o.date >= from && o.date <= to && o.status !== 'cancelado');
    const s = { t: 0, c: 0, p: 0, d: 0, paid: 0 };
    const byP = new Map(); let noCost = new Set();
    for (const o of os) {
      const x = totals(o); s.t += x.total; s.c += x.cost; s.p += x.profit; s.d += x.due; s.paid += x.paid;
      for (const l of o.items) {
        const p = l.pid && prod(l.pid); const k = p ? p.id : 'free:' + l.name;
        const m = byP.get(k) || { name: p ? p.name : l.name, q: 0, rev: 0, cost: 0 };
        m.q += num(l.qty); m.rev += num(l.price) * num(l.qty); m.cost += lineCost(l); byP.set(k, m);
        if (p && productCost(p) === 0) noCost.add(p.name);
      }
    }
    const margin = s.t ? Math.round(s.p / s.t * 100) : 0;
    const list = Array.from(byP.values()).sort((a, b) => b.rev - a.rev);
    const max = Math.max(1, ...list.map(x => x.rev));
    $('#view').innerHTML = `
      <div class="seg" id="num-mode"><button data-m="week"${APP.numMode === 'week' ? ' class="on"' : ''}>Semana</button><button data-m="month"${APP.numMode === 'month' ? ' class="on"' : ''}>Mes</button></div>
      <div class="tiles">
        <div class="tile hero"><span>Ventas</span><b>${money(s.t)}</b><small>${os.length} pedidos</small></div>
        <div class="tile"><span>Costos</span><b>${money(s.c)}</b></div>
        <div class="tile good"><span>Ganancia</span><b>${money(s.p)}</b><small>margen ${margin}%</small></div>
        <div class="tile"><span>Cobrado</span><b>${money(s.paid)}</b></div>
        <div class="tile warn"><span>A cobrar</span><b>${money(s.d)}</b></div>
      </div>
      ${noCost.size ? `<p class="note">⚠︎ Sin costo cargado: ${Array.from(noCost).map(esc).join(', ')}. La ganancia va a dar más alta de lo real hasta que cargues los costos en <a href="#" data-goto="set">Ajustes</a>.</p>` : ''}
      <h3 class="sec-t">Por producto</h3>
      ${list.length ? `<div class="ptable">
        <div class="pt-h"><span>Producto</span><span>Cant.</span><span>Ventas</span><span>Ganancia</span></div>
        ${list.map(x => `<div class="pt-r" title="${esc(x.name)}: ventas ${money(x.rev)}, costo ${money(x.cost)}, ganancia ${money(x.rev - x.cost)}">
          <span class="pt-n">${esc(x.name)}<i class="bar"><i style="width:${(x.rev / max * 100).toFixed(1)}%"></i></i></span>
          <span>${qtyFmt(x.q)}</span><span>${money(x.rev)}</span><span>${money(x.rev - x.cost)}</span></div>`).join('')}
      </div>` : '<p class="pl-empty">Todavía no hay pedidos en este período.</p>'}`;
  }

  /* ----- ajustes ----- */
  function renderSet() {
    const cats = {};
    D().products.forEach(p => { (cats[p.cat || 'Otros'] = cats[p.cat || 'Otros'] || []).push(p); });
    const r = repoOf();
    $('#view').innerHTML = `
      <div class="set">
        <section class="box"><div class="box-h"><h3>Productos</h3><button class="btn sm" data-newprod>＋ Producto</button></div>
          ${Object.entries(cats).map(([c, ps]) => `<h4>${esc(c)}</h4>${ps.map(p => { const c2 = productCost(p); return `<button class="srow" data-prod="${p.id}"><span>${esc(p.name)}</span><span class="sr-r">${money(p.price)}<small>${c2 ? 'costo ' + money(c2) : 'sin costo'}</small></span></button>`; }).join('')}`).join('')}
        </section>
        <section class="box"><div class="box-h"><h3>Preparaciones</h3><button class="btn sm" data-newprep>＋ Preparación</button></div>
          <p class="hint left">Masa, almíbar, cremas… con cuántos días antes de la entrega hay que tenerlas listas.</p>
          ${D().preps.map(p => `<button class="srow" data-prep="${p.id}"><span>${esc(p.name)}</span><span class="sr-r">${num(p.lead) ? num(p.lead) + (num(p.lead) === 1 ? ' día antes' : ' días antes') : 'el mismo día'}<small>${num(p.cost) ? money(p.cost) + ' / ' + esc(p.unit) : 'sin costo'}</small></span></button>`).join('')}
        </section>
        <section class="box"><h3>Seguridad y datos</h3>
          <div class="srow static"><span>Sincronización</span><span class="sr-r">${cfg.token ? `${esc(r.owner)}/${esc(r.repo)}` : 'Solo este equipo'}<small>${esc(APP.syncMsg || '')}</small></span></div>
          <div class="btns">
            <button class="btn" data-act="sync">Sincronizar ahora</button>
            <button class="btn" data-act="token">${cfg.token ? 'Cambiar token' : 'Conectar con GitHub'}</button>
            <button class="btn" data-act="pw">Cambiar contraseña</button>
            <button class="btn" data-act="export">Descargar copia</button>
            <button class="btn" data-act="import">Restaurar copia</button>
            <button class="btn danger" data-act="lock">Bloquear</button>
          </div>
          <input type="file" id="imp" accept="application/json" hidden>
        </section>
      </div>`;
  }

  /* ---------- hojas (modales) ---------- */
  const wrap = $('#sheet-wrap'), sheet = $('#sheet');
  function openSheet(html) { sheet.innerHTML = html; wrap.hidden = false; document.body.classList.add('noscroll'); requestAnimationFrame(() => wrap.classList.add('open')); }
  function closeSheet() { wrap.classList.remove('open'); document.body.classList.remove('noscroll'); setTimeout(() => { if (!wrap.classList.contains('open')) { wrap.hidden = true; sheet.innerHTML = ''; } }, 220); }
  wrap.addEventListener('click', e => { if (e.target.closest('[data-close]')) closeSheet(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && !wrap.hidden) closeSheet(); });

  /* ----- pedido ----- */
  let draft = null;
  function productOptions() {
    const cats = {};
    D().products.forEach(p => { (cats[p.cat || 'Otros'] = cats[p.cat || 'Otros'] || []).push(p); });
    return Object.entries(cats).map(([c, ps]) => `<optgroup label="${esc(c)}">${ps.map(p => `<option value="${p.id}">${esc(p.name)} — ${money(p.price)}</option>`).join('')}</optgroup>`).join('');
  }
  function openOrder(id, day) {
    const o = id && D().orders.find(x => x.id === id);
    draft = o ? JSON.parse(JSON.stringify(o)) : { id: uid(), client: '', phone: '', address: '', pickup: false, date: day || todayS(), time: '', items: [], ship: 0, disc: 0, paid: false, deposit: 0, status: 'pedido', notes: '', created: now() };
    const clients = Array.from(new Set(live().map(x => x.client).filter(Boolean))).sort();
    openSheet(`
      <div class="sh-h"><h2>${o ? 'Pedido' : 'Nuevo pedido'}</h2><button class="x" data-close aria-label="Cerrar">✕</button></div>
      <form class="sh-b" id="of" autocomplete="off">
        <label class="f"><span>Cliente</span><input name="client" list="clients" value="${esc(draft.client)}" placeholder="Nombre" required></label>
        <datalist id="clients">${clients.map(c => `<option value="${esc(c)}">`).join('')}</datalist>
        <div class="row2">
          <label class="f"><span>Teléfono</span><input name="phone" type="tel" value="${esc(draft.phone)}" placeholder="+39 …"></label>
          <label class="f"><span>Hora</span><input name="time" type="time" value="${esc(draft.time)}"></label>
        </div>
        <label class="f"><span>Fecha de entrega</span>
          <div class="date-row"><button type="button" class="btn sq" data-dd="-1">‹</button><input name="date" type="date" value="${draft.date}" required><button type="button" class="btn sq" data-dd="1">›</button></div>
          <small class="f-sub" id="date-lbl">${dayLong(draft.date)}</small></label>
        <div class="seg small" id="pick"><button type="button" data-pk="0" class="${draft.pickup ? '' : 'on'}">📍 Envío</button><button type="button" data-pk="1" class="${draft.pickup ? 'on' : ''}">🏠 Retira</button></div>
        <label class="f" id="addr-f"><span>${draft.pickup ? 'Dónde retira (opcional)' : 'Domicilio'}</span><input name="address" value="${esc(draft.address)}" placeholder="Calle, número, ciudad"></label>

        <div class="f"><span>Pedido</span>
          <div id="lines"></div>
          <div class="add-row"><select id="addp"><option value="">＋ Agregar producto…</option>${productOptions()}</select><button type="button" class="btn" id="addfree">Otro</button></div>
        </div>
        <div class="row2">
          <label class="f"><span>Envío €</span><input name="ship" inputmode="decimal" value="${draft.ship || ''}" placeholder="0"></label>
          <label class="f"><span>Descuento €</span><input name="disc" inputmode="decimal" value="${draft.disc || ''}" placeholder="0"></label>
        </div>
        <div class="f"><span>Estado</span>
          <div class="seg small" id="stat">${Object.entries(STATUS).map(([k, v]) => `<button type="button" data-st="${k}" class="${draft.status === k ? 'on' : ''}">${v}</button>`).join('')}</div></div>
        <div class="row2 pay">
          <label class="chk"><input type="checkbox" name="paid"${draft.paid ? ' checked' : ''}> Pagado completo</label>
          <label class="f"><span>Seña €</span><input name="deposit" inputmode="decimal" value="${draft.deposit || ''}" placeholder="0"${draft.paid ? ' disabled' : ''}></label>
        </div>
        <label class="f"><span>Notas</span><textarea name="notes" rows="2" placeholder="Alergias, dedicatoria, cómo entregar…">${esc(draft.notes)}</textarea></label>
        <div class="tot" id="tot"></div>
      </form>
      <div class="sh-f">
        ${o ? '<button class="btn danger" id="o-del">Eliminar</button>' : ''}
        <a class="btn" id="o-wa" target="_blank" rel="noopener" hidden>WhatsApp</a>
        <button class="btn primary" id="o-save">Guardar</button>
      </div>`);
    const f = $('#of');
    const sync2 = () => {
      draft.client = f.client.value.trim(); draft.phone = f.phone.value.trim(); draft.time = f.time.value;
      draft.address = f.address.value.trim(); if (f.date.value) draft.date = f.date.value;
      draft.ship = num(f.ship.value); draft.disc = num(f.disc.value); draft.paid = f.paid.checked;
      draft.deposit = num(f.deposit.value); draft.notes = f.notes.value;
      f.deposit.disabled = draft.paid; $('#date-lbl').textContent = dayLong(draft.date);
      const wa = $('#o-wa'), ph = draft.phone.replace(/[^\d]/g, '');
      wa.hidden = ph.length < 6; wa.href = 'https://wa.me/' + ph;
      renderTotals();
    };
    f.addEventListener('input', sync2);
    f.addEventListener('change', e => {
      if (e.target.name === 'client') {
        const prev = live().filter(x => x.client === f.client.value.trim()).sort((a, b) => b.created - a.created)[0];
        if (prev) { if (!f.phone.value) f.phone.value = prev.phone || ''; if (!f.address.value) f.address.value = prev.address || ''; sync2(); }
      }
    });
    f.addEventListener('submit', e => { e.preventDefault(); saveOrder(); });
    f.addEventListener('click', e => {
      const dd = e.target.closest('[data-dd]'); if (dd) { f.date.value = addDays(f.date.value || draft.date, +dd.dataset.dd); sync2(); }
      const st = e.target.closest('[data-st]'); if (st) { draft.status = st.dataset.st; $$('#stat button').forEach(b => b.classList.toggle('on', b === st)); }
      const pk = e.target.closest('[data-pk]'); if (pk) { draft.pickup = pk.dataset.pk === '1'; $$('#pick button').forEach(b => b.classList.toggle('on', b === pk)); $('#addr-f span').textContent = draft.pickup ? 'Dónde retira (opcional)' : 'Domicilio'; }
    });
    $('#addp').onchange = e => {
      const p = prod(e.target.value); e.target.value = ''; if (!p) return;
      const ex = draft.items.find(l => l.pid === p.id && num(l.price) === num(p.price));
      if (ex) ex.qty = num(ex.qty) + 1; else draft.items.push({ pid: p.id, name: p.name, qty: 1, price: p.price });
      renderLines();
    };
    $('#addfree').onclick = () => { draft.items.push({ pid: '', name: '', qty: 1, price: 0, cost: 0 }); renderLines(); const ins = $$('#lines .ln-name'); if (ins.length) ins[ins.length - 1].focus(); };
    $('#o-save').onclick = saveOrder;
    if (o) $('#o-del').onclick = () => {
      const prevO = D().orders.find(x => x.id === o.id);
      const backup = JSON.parse(JSON.stringify(prevO));
      prevO.deleted = true; prevO.updated = now(); changed(); closeSheet(); renderView();
      toast(`Pedido de ${backup.client || 'cliente'} eliminado`, () => { Object.assign(prevO, backup, { deleted: false, updated: now() }); changed(); renderView(); });
    };
    renderLines(); sync2();
  }
  function renderLines() {
    const box = $('#lines');
    box.innerHTML = draft.items.length ? draft.items.map((l, i) => `
      <div class="ln" data-i="${i}">
        ${l.pid ? `<span class="ln-n">${esc(l.name)}</span>` : `<input class="ln-name" data-k="name" value="${esc(l.name)}" placeholder="Producto">`}
        <div class="ln-ctrl">
          <div class="step"><button type="button" data-q="-1">−</button><input data-k="qty" inputmode="decimal" value="${qtyFmt(l.qty)}"><button type="button" data-q="1">＋</button></div>
          <label class="ln-p">€<input data-k="price" inputmode="decimal" value="${l.price}"></label>
          ${l.pid ? '' : `<label class="ln-p cost" title="Costo por unidad">costo €<input data-k="cost" inputmode="decimal" value="${l.cost || 0}"></label>`}
          <span class="ln-t">${money(num(l.price) * num(l.qty))}</span>
          <button type="button" class="ln-x" data-rm aria-label="Quitar">✕</button>
        </div>
      </div>`).join('') : '<p class="ln-empty">Elegí productos abajo.</p>';
    box.oninput = e => {
      const row = e.target.closest('.ln'), k = e.target.dataset.k; if (!row || !k) return;
      const l = draft.items[+row.dataset.i];
      l[k] = k === 'name' ? e.target.value : num(e.target.value);
      $('.ln-t', row).textContent = money(num(l.price) * num(l.qty)); renderTotals();
    };
    box.onclick = e => {
      const row = e.target.closest('.ln'); if (!row) return; const i = +row.dataset.i;
      const q = e.target.closest('[data-q]');
      if (q) { draft.items[i].qty = Math.max(0, num(draft.items[i].qty) + +q.dataset.q); if (!draft.items[i].qty) draft.items.splice(i, 1); renderLines(); }
      if (e.target.closest('[data-rm]')) { draft.items.splice(i, 1); renderLines(); }
    };
    renderTotals();
  }
  function renderTotals() {
    const t = totals(draft);
    $('#tot').innerHTML = `<div><span>Total</span><b>${money(t.total)}</b></div><div><span>Costo</span><b>${money(t.cost)}</b></div><div class="g"><span>Ganancia</span><b>${money(t.profit)}</b></div><div class="${t.due > 0.001 ? 'd' : ''}"><span>A cobrar</span><b>${money(t.due)}</b></div>`;
  }
  function saveOrder() {
    const f = $('#of');
    draft.items = draft.items.filter(l => num(l.qty) > 0 && (l.pid || l.name.trim()));
    if (!f.client.value.trim()) { f.client.focus(); f.client.classList.add('bad'); return; }
    draft.updated = now();
    const i = D().orders.findIndex(x => x.id === draft.id);
    if (i >= 0) D().orders[i] = draft; else D().orders.push(draft);
    const wk = mondayOf(draft.date), moved = wk !== APP.week;
    changed(); closeSheet();
    if (moved && APP.view === 'week') { APP.week = wk; }
    renderView();
    toast(moved ? `Guardado · ${dayShort(draft.date)}` : 'Pedido guardado');
  }

  /* ----- producto ----- */
  function openProduct(id) {
    const p = id ? JSON.parse(JSON.stringify(prod(id))) : { id: 'p-' + uid(), cat: 'Otros', name: '', unit: 'unidad', price: 0, extra: 0, lead: 0, parts: [] };
    const cats = Array.from(new Set(D().products.map(x => x.cat)));
    const prepOpts = sel => D().preps.map(x => `<option value="${x.id}"${x.id === sel ? ' selected' : ''}>${esc(x.name)} (${esc(x.unit)})</option>`).join('');
    const drawCost = () => {
      const tmp = { ...p, price: num($('#pf').price.value), extra: num($('#pf').extra.value) };
      const c = productCost(tmp);
      $('#pcost').innerHTML = `Costo por ${esc(p.unit || 'unidad')}: <b>${money(c)}</b> · ganancia <b>${money(tmp.price - c)}</b>${tmp.price ? ` (${Math.round((tmp.price - c) / tmp.price * 100)}%)` : ''}`;
    };
    const draw = () => {
      $('#parts').innerHTML = p.parts.map(([pid, q], i) => `<div class="part" data-i="${i}"><select data-k="0">${prepOpts(pid)}</select><input data-k="1" inputmode="decimal" value="${q}"><span class="u">${esc((prep(pid) || {}).unit || '')}</span><button type="button" class="ln-x" data-rm>✕</button></div>`).join('') || '<p class="ln-empty">Sin preparaciones.</p>';
      drawCost();
    };
    openSheet(`
      <div class="sh-h"><h2>${id ? 'Producto' : 'Nuevo producto'}</h2><button class="x" data-close>✕</button></div>
      <form class="sh-b" id="pf">
        <label class="f"><span>Nombre</span><input name="name" value="${esc(p.name)}" required></label>
        <div class="row2"><label class="f"><span>Categoría</span><input name="cat" list="cats" value="${esc(p.cat)}"></label>
          <label class="f"><span>Se vende por</span><input name="unit" value="${esc(p.unit)}" placeholder="unidad, docena, caja…"></label></div>
        <datalist id="cats">${cats.map(c => `<option value="${esc(c)}">`).join('')}</datalist>
        <div class="row2"><label class="f"><span>Precio €</span><input name="price" inputmode="decimal" value="${p.price}"></label>
          <label class="f"><span>Otros costos € <small>(caja, packaging…)</small></span><input name="extra" inputmode="decimal" value="${p.extra || 0}"></label></div>
        <label class="f"><span>Se arma / hornea</span><select name="lead">${[0, 1, 2, 3].map(n => `<option value="${n}"${num(p.lead) === n ? ' selected' : ''}>${n ? n + (n === 1 ? ' día antes' : ' días antes') : 'el mismo día'} de la entrega</option>`).join('')}</select></label>
        <div class="f"><span>Lleva (por cada ${esc(p.unit || 'unidad')})</span><div id="parts"></div>
          <button type="button" class="btn sm" id="addpart">＋ Preparación</button></div>
        <p class="pcost" id="pcost"></p>
      </form>
      <div class="sh-f">${id ? '<button class="btn danger" id="p-del">Eliminar</button>' : ''}<button class="btn primary" id="p-save">Guardar</button></div>`);
    const f = $('#pf');
    f.oninput = e => {
      const row = e.target.closest('.part');
      if (row && e.target.dataset.k === '1') p.parts[+row.dataset.i][1] = num(e.target.value);
      if (e.target.name === 'unit') p.unit = e.target.value;
      drawCost();
    };
    f.onchange = e => {
      const row = e.target.closest('.part');
      if (row && e.target.dataset.k === '0') { p.parts[+row.dataset.i][0] = e.target.value; draw(); }
    };
    $('#parts').onclick = e => { const row = e.target.closest('.part'); if (row && e.target.closest('[data-rm]')) { p.parts.splice(+row.dataset.i, 1); draw(); } };
    $('#addpart').onclick = () => { if (D().preps[0]) { p.parts.push([D().preps[0].id, 1]); draw(); } };
    $('#p-save').onclick = () => {
      if (!f.name.value.trim()) { f.name.focus(); return; }
      Object.assign(p, { name: f.name.value.trim(), cat: f.cat.value.trim() || 'Otros', unit: f.unit.value.trim() || 'unidad', price: num(f.price.value), extra: num(f.extra.value), lead: num(f.lead.value) });
      const i = D().products.findIndex(x => x.id === p.id);
      if (i >= 0) D().products[i] = p; else D().products.push(p);
      D().catUpdated = now(); changed(); closeSheet(); renderView(); toast('Producto guardado');
    };
    if (id) $('#p-del').onclick = () => {
      if (!confirm(`¿Eliminar "${p.name}"? Los pedidos que ya lo tienen lo conservan.`)) return;
      D().products = D().products.filter(x => x.id !== p.id); D().catUpdated = now(); changed(); closeSheet(); renderView();
    };
    draw();
  }

  /* ----- preparación ----- */
  function openPrep(id) {
    const p = id ? { ...prep(id) } : { id: 'x-' + uid(), name: '', unit: 'g', lead: 1, cost: 0 };
    const used = D().products.filter(x => (x.parts || []).some(([pid]) => pid === p.id)).map(x => x.name);
    openSheet(`
      <div class="sh-h"><h2>${id ? 'Preparación' : 'Nueva preparación'}</h2><button class="x" data-close>✕</button></div>
      <form class="sh-b" id="xf">
        <label class="f"><span>Nombre</span><input name="name" value="${esc(p.name)}" placeholder="Ej: Almíbar" required></label>
        <div class="row2"><label class="f"><span>Se mide en</span><input name="unit" value="${esc(p.unit)}" placeholder="g, porciones, tapas…"></label>
          <label class="f"><span>Costo € por unidad</span><input name="cost" inputmode="decimal" value="${p.cost || 0}"></label></div>
        <label class="f"><span>Tenerla lista</span><select name="lead">${[0, 1, 2, 3, 4, 5, 7].map(n => `<option value="${n}"${num(p.lead) === n ? ' selected' : ''}>${n ? n + (n === 1 ? ' día antes' : ' días antes') : 'el mismo día'} de la entrega</option>`).join('')}</select></label>
        <p class="hint left">Tip para el costo: si 1 kg de crema pastelera te cuesta €3, poné 0,003 por g.</p>
        ${used.length ? `<p class="hint left">Se usa en: ${used.map(esc).join(', ')}.</p>` : ''}
      </form>
      <div class="sh-f">${id ? '<button class="btn danger" id="x-del">Eliminar</button>' : ''}<button class="btn primary" id="x-save">Guardar</button></div>`);
    const f = $('#xf');
    $('#x-save').onclick = () => {
      if (!f.name.value.trim()) { f.name.focus(); return; }
      Object.assign(p, { name: f.name.value.trim(), unit: f.unit.value.trim() || 'unidades', cost: num(f.cost.value), lead: num(f.lead.value) });
      const i = D().preps.findIndex(x => x.id === p.id);
      if (i >= 0) D().preps[i] = p; else D().preps.push(p);
      D().catUpdated = now(); changed(); closeSheet(); renderView(); toast('Preparación guardada');
    };
    if (id) $('#x-del').onclick = () => {
      if (!confirm(`¿Eliminar "${p.name}"? Se quita de los productos que la usan.`)) return;
      D().preps = D().preps.filter(x => x.id !== p.id);
      D().products.forEach(x => { x.parts = (x.parts || []).filter(([pid]) => pid !== p.id); });
      D().catUpdated = now(); changed(); closeSheet(); renderView();
    };
  }

  function openDayPlan(day) {
    openSheet(`<div class="sh-h"><h2>${dayLong(day)}</h2><button class="x" data-close>✕</button></div>
      <div class="sh-b plan-sheet">${planHTML(day)}</div>`);
  }

  function openPassword() {
    openSheet(`<div class="sh-h"><h2>Cambiar contraseña</h2><button class="x" data-close>✕</button></div>
      <form class="sh-b" id="cp">
        <label class="f"><span>Contraseña actual</span><input type="password" name="old" autocomplete="current-password" required></label>
        <label class="f"><span>Nueva</span><input type="password" name="pw" minlength="6" autocomplete="new-password" required></label>
        <label class="f"><span>Repetila</span><input type="password" name="pw2" minlength="6" autocomplete="new-password" required></label>
        <p class="g-err" id="cp-err" hidden></p>
        <p class="hint left">En los otros dispositivos te va a pedir la contraseña nueva.</p>
        <button class="btn primary big" type="submit">Cambiar</button>
      </form>`);
    $('#cp').onsubmit = async e => {
      e.preventDefault(); const f = e.target, m = $('#cp-err');
      if (f.old.value !== APP.pw) { m.hidden = false; m.textContent = 'La contraseña actual no es correcta.'; return; }
      if (f.pw.value !== f.pw2.value) { m.hidden = false; m.textContent = 'Las contraseñas nuevas no coinciden.'; return; }
      APP.pw = f.pw.value; APP.salt = crypto.getRandomValues(new Uint8Array(16)); APP.key = await deriveKey(APP.pw, APP.salt);
      changed(); await sync(); closeSheet(); toast('Contraseña cambiada');
    };
  }

  function openToken() {
    const r = repoOf();
    openSheet(`<div class="sh-h"><h2>Conectar con GitHub</h2><button class="x" data-close>✕</button></div>
      <form class="sh-b" id="tk">
        <p class="hint left">Token fine-grained con acceso solo al repo <b>${esc(r.repo)}</b> y permiso <b>Contents: Read and write</b>. <a href="https://github.com/settings/personal-access-tokens/new" target="_blank" rel="noopener">Crear token</a></p>
        <label class="f"><span>Token</span><input type="password" name="token" autocomplete="off" placeholder="github_pat_…" required></label>
        <div class="row2"><label class="f"><span>Usuario</span><input name="owner" value="${esc(r.owner)}"></label><label class="f"><span>Repo</span><input name="repo" value="${esc(r.repo)}"></label></div>
        <p class="g-err" id="tk-err" hidden></p>
        <button class="btn primary big" type="submit">Guardar token</button>
        ${cfg.token ? '<button class="link" type="button" id="tk-off">Desconectar este dispositivo</button>' : ''}
      </form>`);
    $('#tk').onsubmit = async e => {
      e.preventDefault(); const f = e.target, old = { ...cfg };
      cfg.token = f.token.value.trim(); cfg.owner = f.owner.value.trim(); cfg.repo = f.repo.value.trim(); delete cfg.local;
      try {
        const rr = await gh(repoPath()); if (!rr.ok) throw await httpError(rr);
        saveCfg();
        const rem = await remoteGet();
        if (rem) { const k = await keyForEnv(rem.env); const rd = await decryptEnv(rem.env, k).catch(() => null); if (!rd) throw new Error('En ese repo hay datos con otra contraseña.'); APP.data = merge(APP.data, rd); APP.sha = rem.sha; APP.key = k; APP.salt = unb64(rem.env.salt); }
        else APP.sha = null;
        changed(); await sync(); closeSheet(); renderView(); toast('Conectado con GitHub');
      } catch (er) { cfg = old; saveCfg(); const m = $('#tk-err'); m.hidden = false; m.textContent = er.message; }
    };
    const off = $('#tk-off');
    if (off) off.onclick = () => { if (!confirm('¿Desconectar? En este equipo queda solo la copia local.')) return; delete cfg.token; cfg.local = true; saveCfg(); closeSheet(); setSync('local'); renderView(); };
  }

  function exportData() {
    const blob = new Blob([JSON.stringify(APP.data, null, 1)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `pedidos-amelie-${todayS()}.json`;
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    toast('Copia descargada (este archivo NO está cifrado: guardalo bien)');
  }
  function importData(file) {
    const rd = new FileReader();
    rd.onload = () => {
      try {
        const d = JSON.parse(rd.result);
        if (!Array.isArray(d.orders) || !Array.isArray(d.products)) throw 0;
        if (!confirm(`¿Restaurar esta copia? (${d.orders.filter(o => !o.deleted).length} pedidos). Reemplaza lo que hay ahora.`)) return;
        const t = now(); d.orders.forEach(o => o.updated = t); d.catUpdated = t;
        const ids = new Set(d.orders.map(o => o.id));
        D().orders.forEach(o => { if (!ids.has(o.id)) d.orders.push({ ...o, deleted: true, updated: t }); });
        APP.data = upgrade(d); changed(); renderView(); toast('Copia restaurada');
      } catch (e) { alert('Ese archivo no es una copia válida.'); }
    };
    rd.readAsText(file);
  }

  /* ---------- toast ---------- */
  let toastT;
  function toast(msg, undo) {
    const t = $('#toast');
    t.innerHTML = `<span>${esc(msg)}</span>${undo ? '<button>Deshacer</button>' : ''}`;
    t.hidden = false; t.classList.remove('show'); void t.offsetWidth; t.classList.add('show');
    if (undo) t.querySelector('button').onclick = () => { undo(); t.classList.remove('show'); };
    clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove('show'), undo ? 6000 : 2600);
  }

  /* ---------- arrastrar pedidos ---------- */
  const drag = { active: false };
  const view = $('#view');
  function startDrag(card, x, y) {
    const o = D().orders.find(z => z.id === card.dataset.id); if (!o) return;
    drag.active = true; drag.id = o.id; drag.x = x; drag.y = y;
    const r = card.getBoundingClientRect(); drag.dx = x - r.left; drag.dy = y - r.top;
    const g = card.cloneNode(true); g.classList.add('ghost'); g.style.width = r.width + 'px';
    document.body.append(g); drag.ghost = g;
    card.classList.add('dragging'); document.body.classList.add('is-dragging');
    if (navigator.vibrate) navigator.vibrate(25);
    moveDrag(x, y); drag.raf = requestAnimationFrame(autoScroll);
  }
  function dayAt(x, y) {
    const el = document.elementFromPoint(x, y);
    return el && el.closest('[data-day]');
  }
  function moveDrag(x, y) {
    drag.x = x; drag.y = y;
    drag.ghost.style.transform = `translate(${x - drag.dx}px, ${y - drag.dy}px) rotate(-2deg)`;
    const d = dayAt(x, y);
    $$('.day.over').forEach(el => { if (el !== d) el.classList.remove('over'); });
    if (d) d.classList.add('over');
    const edge = x < 44 ? -1 : x > innerWidth - 44 ? 1 : 0;
    $('#edge-prev').classList.toggle('hot', edge === -1); $('#edge-next').classList.toggle('hot', edge === 1);
    if (edge !== drag.edge) {
      clearTimeout(drag.edgeT); drag.edge = edge;
      if (edge) { const flip = () => { changeWeek(edge); markDragging(); drag.edgeT = setTimeout(flip, 1000); }; drag.edgeT = setTimeout(flip, 650); }
    }
  }
  function markDragging() { const c = $(`.card[data-id="${drag.id}"]`); if (c) c.classList.add('dragging'); }
  function autoScroll() {
    if (!drag.active) return;
    const m = 80; let dy = 0;
    if (drag.y < m + 60) dy = -Math.ceil((m + 60 - drag.y) / 6); else if (drag.y > innerHeight - m) dy = Math.ceil((drag.y - innerHeight + m) / 6);
    if (dy) { window.scrollBy(0, dy); moveDrag(drag.x, drag.y); }
    drag.raf = requestAnimationFrame(autoScroll);
  }
  function endDrag(x, y, cancel) {
    const d = cancel ? null : dayAt(x, y);
    cleanupDrag();
    const o = D().orders.find(z => z.id === drag.id);
    if (d && o && d.dataset.day !== o.date) {
      const prev = o.date; o.date = d.dataset.day; o.updated = now(); changed(); renderView();
      toast(`${o.client || 'Pedido'} → ${dayShort(o.date)}`, () => { o.date = prev; o.updated = now(); changed(); renderView(); });
    } else renderView();
    drag.justDropped = true; setTimeout(() => drag.justDropped = false, 50);
  }
  function cleanupDrag() {
    drag.active = false; cancelAnimationFrame(drag.raf); clearTimeout(drag.edgeT); drag.edge = 0;
    if (drag.ghost) drag.ghost.remove(); drag.ghost = null;
    document.body.classList.remove('is-dragging'); $$('.over,.dragging,.edge.hot').forEach(el => el.classList.remove('over', 'dragging', 'hot'));
  }
  // mouse
  view.addEventListener('mousedown', e => {
    const card = e.target.closest('.card'); if (!card || e.button !== 0 || APP.view !== 'week') return;
    const sx = e.clientX, sy = e.clientY; e.preventDefault();
    const mm = ev => { if (!drag.active && Math.hypot(ev.clientX - sx, ev.clientY - sy) > 6) startDrag(card, ev.clientX, ev.clientY); else if (drag.active) moveDrag(ev.clientX, ev.clientY); };
    const mu = ev => { document.removeEventListener('mousemove', mm); document.removeEventListener('mouseup', mu); if (drag.active) endDrag(ev.clientX, ev.clientY); };
    document.addEventListener('mousemove', mm); document.addEventListener('mouseup', mu);
  });
  // touch: mantener apretado para arrastrar; deslizar para cambiar de semana
  const sw = {};
  view.addEventListener('touchstart', e => {
    if (e.touches.length > 1) return;
    const t = e.touches[0]; sw.x = t.clientX; sw.y = t.clientY; sw.t = now(); sw.moved = false;
    const card = e.target.closest('.card');
    if (card && APP.view === 'week') drag.timer = setTimeout(() => { drag.timer = null; startDrag(card, sw.cx || sw.x, sw.cy || sw.y); }, 380);
    sw.cx = sw.x; sw.cy = sw.y;
  }, { passive: true });
  document.addEventListener('touchmove', e => {
    const t = e.touches[0]; if (!t) return;
    sw.cx = t.clientX; sw.cy = t.clientY;
    if (drag.active) { e.preventDefault(); moveDrag(t.clientX, t.clientY); return; }
    if (Math.hypot(t.clientX - sw.x, t.clientY - sw.y) > 10) { sw.moved = true; if (drag.timer) { clearTimeout(drag.timer); drag.timer = null; } }
  }, { passive: false });
  document.addEventListener('touchend', e => {
    if (drag.timer) { clearTimeout(drag.timer); drag.timer = null; }
    if (drag.active) { const t = e.changedTouches[0]; e.preventDefault(); endDrag(t.clientX, t.clientY); return; }
    if (!e.target.closest || !e.target.closest('#view') || !wrap.hidden) return;
    const t = e.changedTouches[0], dx = t.clientX - sw.x, dy = t.clientY - sw.y;
    if (APP.view !== 'set' && Math.abs(dx) > 70 && Math.abs(dx) > Math.abs(dy) * 1.8 && now() - sw.t < 700) changeWeek(dx < 0 ? 1 : -1);
  }, { passive: false });
  document.addEventListener('touchcancel', () => { if (drag.timer) clearTimeout(drag.timer); drag.timer = null; if (drag.active) endDrag(0, 0, true); });
  view.addEventListener('contextmenu', e => { if (e.target.closest('.card')) e.preventDefault(); });

  /* ---------- clicks ---------- */
  view.addEventListener('click', e => {
    if (drag.justDropped) return;
    const t = e.target;
    const card = t.closest('.card'); if (card) return openOrder(card.dataset.id);
    const nw = t.closest('[data-new]'); if (nw) return openOrder(null, nw.dataset.new);
    const pl = t.closest('[data-plan]'); if (pl) return openDayPlan(pl.dataset.plan);
    const dv = t.closest('[data-deliver]'); if (dv) return toggleDeliver(dv.dataset.deliver);
    const dl = t.closest('.pl-del'); if (dl && !t.closest('button')) return openOrder(dl.dataset.id);
    const nm = t.closest('#num-mode [data-m]'); if (nm) { APP.numMode = nm.dataset.m; return renderView(); }
    const gt = t.closest('[data-goto]'); if (gt) { e.preventDefault(); return setView(gt.dataset.goto); }
    const pr = t.closest('[data-prod]'); if (pr) return openProduct(pr.dataset.prod);
    if (t.closest('[data-newprod]')) return openProduct(null);
    const px = t.closest('[data-prep]'); if (px) return openPrep(px.dataset.prep);
    if (t.closest('[data-newprep]')) return openPrep(null);
    const act = t.closest('[data-act]');
    if (act) {
      const a = act.dataset.act;
      if (a === 'sync') { if (cfg.token) { APP.dirty ? sync() : pull(); toast('Sincronizando…'); } else openToken(); }
      if (a === 'token') openToken();
      if (a === 'pw') openPassword();
      if (a === 'export') exportData();
      if (a === 'import') $('#imp').click();
      if (a === 'lock') lock();
    }
  });
  view.addEventListener('change', e => {
    if (e.target.id === 'imp' && e.target.files[0]) importData(e.target.files[0]);
    if (e.target.dataset.done) { setDone(e.target.dataset.done, e.target.checked); e.target.closest('.pl-row').classList.toggle('done', e.target.checked); }
  });
  sheet.addEventListener('change', e => {
    if (e.target.dataset.done) { setDone(e.target.dataset.done, e.target.checked); e.target.closest('.pl-row').classList.toggle('done', e.target.checked); renderView(); }
  });
  sheet.addEventListener('click', e => {
    const dv = e.target.closest('[data-deliver]'); if (dv) { toggleDeliver(dv.dataset.deliver); const day = D().orders.find(o => o.id === dv.dataset.deliver).date; openDayPlan(day); }
  });
  function toggleDeliver(id) {
    const o = D().orders.find(x => x.id === id); if (!o) return;
    o.status = o.status === 'entregado' ? 'pedido' : 'entregado'; o.updated = now(); changed(); renderView();
  }
  $$('#tabs button').forEach(b => b.onclick = () => setView(b.dataset.view));
  $('#prev').onclick = () => changeWeek(-1);
  $('#next').onclick = () => changeWeek(1);
  $('#today').onclick = () => { APP.week = mondayOf(todayS()); renderView(); };
  $('#fab').onclick = () => {
    const t = todayS(), inWeek = t >= APP.week && t <= addDays(APP.week, 6);
    openOrder(null, inWeek ? t : APP.week);
  };
  $('#sync').onclick = () => { if (!cfg.token) return openToken(); if (APP.syncMsg && !APP.dirty) toast(APP.syncMsg); APP.dirty ? sync() : pull(); };
  document.addEventListener('keydown', e => {
    if (!wrap.hidden || !APP.data || /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) return;
    if (e.key === 'ArrowLeft') changeWeek(-1);
    if (e.key === 'ArrowRight') changeWeek(1);
    if (e.key === 'Enter' && document.activeElement.classList.contains('card')) openOrder(document.activeElement.dataset.id);
  });

  /* ---------- traer cambios del otro dispositivo + bloqueo automático ---------- */
  setInterval(() => { if (document.visibilityState === 'visible') pull(); }, 45000);
  let hiddenAt = 0;
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') { hiddenAt = now(); if (APP.dirty) sync(); }
    else if (APP.data) { if (hiddenAt && now() - hiddenAt > 30 * 60000) lock(); else pull(); }
  });
  let idleT; const idle = () => { clearTimeout(idleT); idleT = setTimeout(() => { if (APP.data) lock(); }, 30 * 60000); };
  ['click', 'keydown', 'touchstart'].forEach(ev => document.addEventListener(ev, idle, { passive: true })); idle();
  window.addEventListener('beforeunload', e => { if (APP.dirty && cfg.token) { sync(); e.preventDefault(); e.returnValue = ''; } });

  if (!window.crypto || !crypto.subtle) { showGate('<p class="g-err">Este navegador no permite cifrar. Abrí la página con https.</p>'); return; }
  if (isLocalHost) window.__app = { APP, changed, renderView, sync, pull, merge };
  boot();
})();
