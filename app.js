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

  const PAY = { efectivo: '💶 Efectivo', fineco: '🏦 Fineco', revolut: '💳 Revolut' };
  const STATUS = {
    pedido: 'Pedido', listo: 'Listo', entregado: 'Entregado', cancelado: 'Cancelado'
  };

  /* ---------- estado ---------- */
  const APP = {
    data: null, key: null, salt: null, pw: null, sha: null,
    dirty: false, syncing: false, again: false,
    week: mondayOf(todayS()), view: 'hoy', numMode: 'week'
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
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }
  /* recordar en este equipo: guardo la clave (no la contraseña) */
  const RK = 'amelie-pedidos:rk';
  async function rememberKey() { try { const raw = new Uint8Array(await crypto.subtle.exportKey('raw', APP.key)); localStorage.setItem(RK, JSON.stringify({ salt: b64(APP.salt), k: b64(raw) })); } catch (e) { } }
  const forgetKey = () => localStorage.removeItem(RK);
  const remembered = () => { try { return JSON.parse(localStorage.getItem(RK)); } catch (e) { return null; } };
  async function rememberedKey(salt) { const r = remembered(); if (!r || r.salt !== salt) return null; return crypto.subtle.importKey('raw', unb64(r.k), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']); }
  async function sameKey(a, b) { const [x, y] = await Promise.all([a, b].map(k => crypto.subtle.exportKey('raw', k))); return b64(new Uint8Array(x)) === b64(new Uint8Array(y)); }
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
    if (!APP.pw) throw new Error('NEEDPW');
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
    const cm = new Map(); (remote.clients || []).forEach(c => cm.set(c.id, c));
    (local.clients || []).forEach(c => { const r = cm.get(c.id); if (!r || (c.updated || 0) > (r.updated || 0)) cm.set(c.id, c); });
    out.clients = Array.from(cm.values());
    const rm = new Map(); (remote.reminders || []).forEach(r => rm.set(r.id, r));
    (local.reminders || []).forEach(r => { const x = rm.get(r.id); if (!x || (r.updated || 0) > (x.updated || 0)) rm.set(r.id, r); });
    out.reminders = Array.from(rm.values()).filter(r => !(r.deleted && (r.updated || 0) < cutoff));
    if ((local.catUpdated || 0) > (remote.catUpdated || 0)) { out.products = local.products; out.preps = local.preps; out.ingredients = local.ingredients; out.settings = local.settings; out.catUpdated = local.catUpdated; }
    out.done = { ...(remote.done || {}) };
    Object.entries(local.done || {}).forEach(([k, v]) => { const r = out.done[k]; if (!r || v.t > r.t) out.done[k] = v; });
    return upgrade(out);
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
      if (e.message === 'NEEDPW') { forgetKey(); APP.dirty = false; lock(); return; }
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
    } catch (e) { if (e.message === 'NEEDPW') { forgetKey(); lock(); return; } setSync('error', e.message); }
  }
  function setSync(state, msg) {
    const el = $('#sync'); if (!el) return;
    const label = { ok: 'Guardado', pending: 'Guardando…', error: 'Sin sincronizar', local: 'Solo este equipo' }[state];
    el.className = 'sync s-' + state; el.querySelector('span').textContent = label;
    el.title = msg || label; APP.syncMsg = msg || '';
  }

  /* ---------- datos ---------- */
  const defaults = () => JSON.parse(JSON.stringify(window.AMELIE_DEFAULTS));
  function freshData() {
    const d = defaults();
    return { v: 6, settings: d.settings, ingredients: d.ingredients, products: d.products, preps: d.preps, orders: [], done: {}, catUpdated: now() };
  }
  const D = () => APP.data;
  const normName = x => String(x || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/\s+/g, ' ').trim();
  const clients = () => (D().clients || []).filter(c => !c.deleted);
  const clientByName = n => clients().find(c => normName(c.name) === normName(n));
  const clientOf = o => (o.clientId && clients().find(c => c.id === o.clientId)) || clientByName(o.client);
  const ordersOf = c => live().filter(o => o.clientId === c.id || (!o.clientId && normName(o.client) === normName(c.name)));
  function upsertClient(o) {
    if (!o.client || !o.client.trim()) return;
    D().clients = D().clients || [];
    let c = (o.clientId && D().clients.find(x => x.id === o.clientId && !x.deleted)) || clientByName(o.client);
    if (!c) { c = { id: 'c-' + uid(), name: o.client.trim(), phone: '', address: '', notes: '' }; D().clients.push(c); }
    if (o.phone) c.phone = o.phone;
    if (o.address && !o.pickup) { c.address = o.address; if (o.dist && o.dist.q === o.address) c.dist = o.dist; }
    c.updated = now(); o.clientId = c.id;
  }
  const prod = id => D().products.find(p => p.id === id);
  const prep = id => D().preps.find(p => p.id === id);
  const ing = id => D().ingredients.find(p => p.id === id);
  const live = () => D().orders.filter(o => !o.deleted);
  const GS = () => num((D().settings || {}).gs);
  /* costo de una tanda de receta: insumos + gastos indirectos + mano de obra */
  function recipeBatch(pr) {
    const sub = (pr.items || []).reduce((s, [id, q]) => { const i = ing(id); return s + (i ? num(i.price) * num(q) : 0); }, 0);
    const gs = sub * GS();
    return { sub, gs, labor: num(pr.labor), total: sub + gs + num(pr.labor) };
  }
  const recipeUnitCost = pr => (pr.items && pr.items.length) ? recipeBatch(pr).total / Math.max(num(pr.yield) || 1, 1e-9) : num(pr.cost);
  const partCost = (id, q) => { const pr = prep(id); if (pr) return recipeUnitCost(pr) * num(q); const i = ing(id); return i ? num(i.price) * num(q) * (1 + GS()) : 0; };
  const partUnit = id => { const pr = prep(id); if (pr) return pr.unit; const i = ing(id); return i ? i.unit : ''; };
  const scrapCost = p => p.scraps && num(p.scraps.cost) && prep(p.scraps.prep) ? partCost(p.scraps.prep, num(p.scraps.cost)) : 0;
  /* cajas con gustos: cada gusto tiene su costo; los que faltan elegir cuentan como el promedio de la caja clásica */
  const byFlv = (p, id) => !!(p.flavorCost && p.flavors && id === p.flavorPrep);
  const flvAvg = p => { const c = p.classic && p.classic.length ? p.classic : p.flavors.map(f => f[0]); return c.reduce((s, id) => s + num(p.flavorCost[id]), 0) / c.length; };
  const flvPicked = (p, l) => p.flavors.map(([id, name]) => ({ name, n: num(((l && l.flavors) || {})[id]), c: num(p.flavorCost[id]) })).filter(x => x.n > 0);
  const productCost = p => num(p.extra) + scrapCost(p) + (p.parts || []).reduce((s, [id, q]) => s + (byFlv(p, id) ? flvAvg(p) * num(q) : partCost(id, q)), 0);
  const hasCost = p => productCost(p) > 0;
  const lineCost = l => { const p = l.pid && prod(l.pid); if (!p) return num(l.cost) * num(l.qty);
    return productCost(p) * num(l.qty) + (p.flavorCost && p.flavors ? flvPicked(p, l).reduce((s, x) => s + x.n * (x.c - flvAvg(p)), 0) : 0); };
  function totals(o) {
    const sub = o.items.reduce((s, l) => s + num(l.price) * num(l.qty), 0);
    const total = Math.max(0, sub + num(o.ship) - num(o.disc));
    const ml = o.items.reduce((s, l) => { const p = l.pid && prod(l.pid); return s + (p ? num(p.mlBox) * num(l.qty) : 0); }, 0);
    const boxes = Math.ceil(ml / 12 - 1e-9), bi = ing('i-caja-ml');
    const cost = o.items.reduce((s, l) => s + lineCost(l), 0) + boxes * (bi ? num(bi.price) : 0);
    const paid = o.paid ? total : Math.min(total, num(o.deposit));
    return { sub, total, cost, profit: total - cost, paid, due: total - paid, boxes };
  }
  const flvSum = l => Object.values(l.flavors || {}).reduce((a, b) => a + num(b), 0);
  const flvNeed = (l, p) => num(l.qty) * num(p.box || 0);
  const flvName = (p, id) => { const f = (p.flavors || []).find(x => x[0] === id); return f ? f[1] : id; };
  const flvText = l => { const p = l.pid && prod(l.pid); if (!p || !p.flavors || !l.flavors) return ''; const parts = p.flavors.filter(([id]) => num(l.flavors[id])).map(([id, n]) => `${l.flavors[id]} ${n}`); const miss = flvNeed(l, p) - flvSum(l); return parts.length || miss ? ` (${parts.join(', ')}${miss > 0 ? (parts.length ? ', ' : '') + miss + ' sin elegir' : ''})` : ''; };
  const flvMissing = o => o.items.reduce((a, l) => { const p = l.pid && prod(l.pid); return a + (p && p.flavors ? Math.max(0, flvNeed(l, p) - flvSum(l)) : 0); }, 0);
  const itemsText = o => o.items.map(l => `${qtyFmt(l.qty)} ${l.name}${flvText(l)}`).join(' · ');
  /* reparte los gustos en cada caja (para armarlas), mezclando lo más parejo posible */
  function boxSplit(l, p) {
    const n = Math.max(1, Math.round(num(l.qty))), size = num(p.box) || 1, boxes = Array.from({ length: n }, () => ({})), tot = Array(n).fill(0);
    (p.flavors || []).map(([id]) => [id, num((l.flavors || {})[id])]).filter(x => x[1] > 0).sort((a, b) => b[1] - a[1]).forEach(([id, c]) => {
      for (let k = 0; k < c; k++) {
        let best = -1;
        for (let b = 0; b < n; b++) { if (tot[b] >= size) continue; const hb = boxes[b][id] || 0, hx = best < 0 ? 0 : boxes[best][id] || 0; if (best < 0 || hb < hx || (hb === hx && tot[b] < tot[best])) best = b; }
        if (best < 0) best = tot.indexOf(Math.min(...tot));
        boxes[best][id] = (boxes[best][id] || 0) + 1; tot[best]++;
      }
    });
    return boxes.map((b, i) => ({ txt: (p.flavors || []).filter(([id]) => b[id]).map(([id, nm]) => `${b[id]} ${nm}`).join(', '), miss: size - tot[i] }));
  }
  const boxLines = (l, p) => boxSplit(l, p).map((b, i, a) => `${a.length > 1 ? `Caja ${i + 1}: ` : ''}${b.txt || 'sin gustos'}${b.miss > 0 && b.txt ? ` (+${b.miss} sin elegir)` : ''}`);
  /* stock de medialunas y facturas de la semana (lo que hacés el lunes) */
  const STOCK_KIND = { ml: 'medialunas', fa: 'facturas' };
  const stockOfLine = (l, kind) => { const p = l.pid && prod(l.pid); if (!p || !num(p.mlBox)) return 0; return kind === 'fa' ? (p.scraps ? num(l.qty) : 0) : (p.scraps ? 0 : num(p.mlBox) * num(l.qty)); };
  const stockSet = (mon, kind) => { const v = (D().done[`stock|${mon}|${kind}`] || {}).v; return v === '' || v == null || v === false ? null : num(v); };
  const stockUsed = (mon, kind, upto) => live().filter(o => o.status !== 'cancelado' && o.date >= mon && o.date <= upto).reduce((s, o) => s + o.items.reduce((a, l) => a + stockOfLine(l, kind), 0), 0);
  const stockLeft = (mon, kind, upto) => { const s = stockSet(mon, kind); return s == null ? null : s - stockOwn(mon, kind) - stockUsed(mon, kind, upto); };
  /* las que no son para vender (para vos, regalos): sale de lo que hiciste menos lo que decís que te queda */
  const stockOwn = (mon, kind) => num((D().done[`stock|${mon}|${kind}|mio`] || {}).v);
  /* las que ya salieron: pedidos listos, entregados o de días que ya pasaron */
  const stockOut = (mon, kind) => { const t = todayS(), end = addDays(mon, 6); return live().filter(o => o.status !== 'cancelado' && o.date >= mon && o.date <= end && (isOut(o) || o.date < t)).reduce((s, o) => s + o.items.reduce((a, l) => a + stockOfLine(l, kind), 0), 0); };
  const lastStock = (mon, kind) => { for (let i = 1; i <= 8; i++) { const v = stockSet(addDays(mon, -7 * i), kind); if (v != null) return v; } return kind === 'ml' ? 128 : ''; };
  /* recordatorios que escribís vos */
  /* alfajores de Navidad hechos: un solo stock que no vence. Hechos en total menos los de pedidos listos o entregados.
     Antes se anotaba por semana (xr|lunes|gusto): eso se suma hasta el primer toque nuevo. */
  const flvCount = (keep, id) => live().filter(keep).reduce((s, o) => s + o.items.reduce((a, l) => { const p = l.pid && prod(l.pid); return a + (p && p.flavors ? num((l.flavors || {})[id]) : 0); }, 0), 0);
  const isOut = o => o.status === 'entregado' || o.status === 'listo';
  const xmasStock = id => {
    const used = flvCount(isOut, id), all = D().done['xr|all|' + id];
    if (all) return { used, left: Math.max(0, num(all.v) - used) };
    const old = Object.keys(D().done).filter(k => /^xr\|\d/.test(k) && k.split('|')[2] === id).sort();
    if (!old.length) return { used, left: 0 };
    const from = old[0].split('|')[1];
    return { used, left: Math.max(0, old.reduce((s, k) => s + num(D().done[k].v), 0) - flvCount(o => isOut(o) && o.date >= from, id)) };
  };
  const reminders = () => (D().reminders || []).filter(r => !r.deleted);
  const remDue = day => reminders().filter(r => r.day === day || (r.day < day && !r.done)).sort((a, b) => a.day.localeCompare(b.day) || a.created - b.created);
  const ordersOn = day => live().filter(o => o.date === day).sort((a, b) => (a.time || '99').localeCompare(b.time || '99') || a.created - b.created);

  /* plan de producción para un día */
  function planFor(day) {
    const preps = new Map(), make = new Map(), scraps = [], direct = new Map(), directBy = new Map(), lineSeen = new Set();
    for (const o of live()) {
      if (['cancelado', 'entregado', 'listo'].includes(o.status)) continue; // lo listo o entregado ya no se produce
      for (const l of o.items) {
        const p = l.pid && prod(l.pid);
        const lead = p ? num(p.lead) : 0;
        if (addDays(o.date, -lead) === day) {
          const k = p ? p.id : 'free:' + l.name;
          const m = make.get(k) || { name: p ? p.name : l.name, unit: p ? p.unit : '', qty: 0, dates: new Set() };
          m.qty += num(l.qty); m.dates.add(o.date); make.set(k, m);
          if (p && p.flavors && p.box) (m.boxes = m.boxes || []).push({ client: o.client || 'Sin nombre', list: boxLines(l, p) });
        }
        if (!p) continue;
        for (const [pid, q] of p.parts || []) {
          const pr = prep(pid); if (!pr) continue;
          if (addDays(o.date, -num(pr.lead)) === day) {
            const add = (key, name, n) => { if (n <= 0) return; const m = preps.get(key) || { name, unit: pr.unit, qty: 0, dates: new Set(), yield: num(pr.yield) || 1, by: new Map(), ings: new Map(), pid }; m.qty += n; m.dates.add(o.date); m.by.set(p.name, (m.by.get(p.name) || 0) + n);
              (p.parts || []).forEach(([iid, iq]) => { if (!prep(iid) && ing(iid)) m.ings.set(iid, (m.ings.get(iid) || 0) + num(iq) * num(l.qty)); });
              if (!lineSeen.has(l)) { lineSeen.add(l); (p.parts || []).forEach(([iid, iq]) => { if (!prep(iid) && ing(iid)) { const v = num(iq) * num(l.qty); direct.set(iid, (direct.get(iid) || 0) + v); const k = iid + '|' + p.name; directBy.set(k, (directBy.get(k) || 0) + v); } }); }
              preps.set(key, m); };
            add(pid, pr.name, num(q) * num(l.qty));
            if (p.flavors && p.flavorPrep === pid) {
              const m = preps.get(pid); m.flv = m.flv || new Map(); let rest = num(q) * num(l.qty);
              p.flavors.forEach(([fid, fname]) => { const n = Math.min(rest, num((l.flavors || {})[fid])); if (n > 0) { m.flv.set(fname, (m.flv.get(fname) || 0) + n); rest -= n; } });
              if (rest > 0) m.flv.set('sin elegir', (m.flv.get('sin elegir') || 0) + rest);
            }
          }
        }
        // facturas que salen de recortes de otra masa
        if (p.scraps && prep(p.scraps.prep) && addDays(o.date, -num(prep(p.scraps.prep).lead)) === day) {
          scraps.push({ pid: p.id, name: p.name, qty: num(l.qty), prep: p.scraps.prep, per: num(p.scraps.per) || 1, date: o.date });
        }
      }
    }
    // ¿alcanzan los recortes?
    const warn = [];
    const byPrep = {};
    scraps.forEach(s => { const k = s.prep + '|' + s.pid; byPrep[k] = byPrep[k] || { ...s, qty: 0, dates: new Set() }; byPrep[k].qty += s.qty; byPrep[k].dates.add(s.date); });
    Object.values(byPrep).forEach(s => {
      const pr = prep(s.prep), m = preps.get(s.prep);
      const batches = m ? Math.ceil(m.qty / (num(pr.yield) || 1)) : 0;
      const need = Math.ceil(s.qty / s.per);
      if (need > batches) warn.push(`${qtyFmt(s.qty)} ${s.name}: salen de los recortes de ${pr.name.toLowerCase()} (${s.per} por tanda), así que necesitás ${need} tandas. Con las medialunas pedidas hacés ${batches} ${batches === 1 ? 'tanda' : 'tandas'}: te faltan ${need - batches}.`);
    });
    // facturas dentro del bloque de su masa
    Object.values(byPrep).forEach(sc => { let m = preps.get(sc.prep); const pr = prep(sc.prep);
      if (!m) { m = { name: pr.name, unit: pr.unit, qty: 0, dates: new Set(), yield: num(pr.yield) || 1, by: new Map(), ings: new Map(), pid: sc.prep }; preps.set(sc.prep, m); }
      sc.dates.forEach(d => m.dates.add(d)); (m.scraps = m.scraps || []).push(sc); });
    // insumos destacados (los que se agregan a mano: dulce de leche, chocolate…), sumando también lo que va dentro de las recetas
    const hl = new Set(); D().products.forEach(p => (p.parts || []).forEach(([iid]) => { if (!prep(iid) && ing(iid)) hl.add(iid); }));
    const totalIng = new Map(direct);
    const inRec = new Map(directBy);
    preps.forEach(m => { const pr = prep(m.pid); if (!pr || !(pr.items || []).length) return; (pr.items || []).forEach(([iid, q]) => { if (!hl.has(iid)) return; const v = num(q) * m.qty / (num(pr.yield) || 1); totalIng.set(iid, (totalIng.get(iid) || 0) + v); const k = iid + '|' + pr.name; inRec.set(k, (inRec.get(k) || 0) + v); }); });
    return { preps, make, warn, totalIng, inRec, deliveries: ordersOn(day).filter(o => o.status !== 'cancelado') };
  }
  const ingQty = (iid, q) => { const i = ing(iid), u = i ? i.unit : ''; if ((u === 'kg' || u === 'l') && q < 1) return `${Math.round(q * 1000)} ${u === 'kg' ? 'g' : 'ml'}`; return `${qtyFmt(Math.round(q * 100) / 100)} ${u === 'u' ? (q === 1 ? 'unidad' : 'unidades') : u}`; };
  const ingName = iid => { const i = ing(iid); return i ? i.name : iid; };
  /* insumos necesarios entre dos fechas (según el día en que se prepara cada receta) */
  function shoppingFor(from, to) {
    const need = new Map();
    for (let d = from; d <= to; d = addDays(d, 1)) {
      const p = planFor(d);
      p.preps.forEach((m, key) => {
        const pr = prep(String(key).split(':')[0]); if (!pr || !(pr.items || []).length) return;
        const f = m.qty / (num(pr.yield) || 1);
        pr.items.forEach(([iid, q]) => need.set(iid, (need.get(iid) || 0) + num(q) * f));
      });
    }
    // insumos que van directo en productos (ej. dulce de leche en medialunas)
    live().forEach(o => {
      if (o.status === 'cancelado' || o.date < from || o.date > to) return;
      o.items.forEach(l => { const p = l.pid && prod(l.pid); if (!p) return; (p.parts || []).forEach(([id, q]) => { if (ing(id)) need.set(id, (need.get(id) || 0) + num(q) * num(l.qty)); }); });
    });
    return Array.from(need.entries()).map(([id, q]) => ({ ing: ing(id), q })).filter(x => x.ing).sort((a, b) => a.ing.name.localeCompare(b.ing.name));
  }
  const batchText = m => { const y = m.yield || 1; if (y <= 1) return ''; const n = Math.ceil(Math.round(m.qty / y * 100) / 100); const pr = prep(m.pid); return `${n} ${n === 1 ? 'tanda' : 'tandas'} (salen ${qtyFmt(n * y)}${pr && pr.unit ? ' ' + pr.unit : ''})`; };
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
        if (rem) return (await autoOpen(rem, cache)) || gatePassword(rem, cache);
        if (cache) return (await autoOpen(null, cache)) || gatePassword(null, cache);
        return gateCreate();
      } catch (e) {
        if (cache && await autoOpen(null, cache)) return;
        if (cache) return gatePassword(null, cache, 'No pude conectar con GitHub (' + e.message + '). Abro la copia guardada en este equipo; si el token venció, cambialo en Ajustes.');
        return gateConnect(e.message);
      }
    }
    return cache ? ((await autoOpen(null, cache)) || gatePassword(null, cache)) : gateCreate();
  }
  async function autoOpen(rem, cache) {
    const env = rem ? rem.env : cache.env;
    try { const key = await rememberedKey(env.salt); if (!key) return false; await openWith(rem, cache, key, null); return true; }
    catch (e) { forgetKey(); return false; }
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
        <label class="chk g-rem"><input type="checkbox" name="rem" checked> Recordarme en este equipo</label>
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
        await openWith(rem, cache, key, pw);
        if (e.target.rem.checked) rememberKey(); else forgetKey();
      } catch (er) {
        btn.disabled = false; btn.textContent = 'Entrar';
        const m = $('#g-err'); m.hidden = false; m.textContent = 'Contraseña incorrecta.';
        e.target.pw.select();
      }
    };
    $('#g-reset').onclick = () => { if (confirm('¿Desconectar este dispositivo? (tus pedidos en GitHub no se borran)')) { localStorage.removeItem(CFG_KEY); localStorage.removeItem(CACHE_KEY); forgetKey(); cfg = {}; boot(); } };
  }
  async function openWith(rem, cache, key, pw) {
        const env = rem ? rem.env : cache.env;
        let data = await decryptEnv(env, key);
        APP.pw = pw; APP.key = key; APP.salt = unb64(env.salt); APP.sha = rem ? rem.sha : (cache && cache.sha) || null;
        // si había cambios sin subir en este equipo, los combino
        if (rem && cache && cache.dirty) {
          try { const ck = cache.env.salt === env.salt ? key : await deriveKey(pw || '', unb64(cache.env.salt)); data = merge(await decryptEnv(cache.env, ck), data); APP.dirty = true; } catch (er) { }
        }
        if (!rem && cache && cache.dirty) APP.dirty = true;
        APP.migrated = false; APP.data = upgrade(data); if (APP.migrated) APP.dirty = true;
        enterApp();
        if (APP.dirty) sync(); else { writeCache(); setSync(cfg.token ? 'ok' : 'local'); }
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
      APP.data = freshData(); rememberKey();
      enterApp(); changed(); sync();
    };
  }

  const OLD_PREPS = ['masa-manteca', 'almibar', 'crema-pastelera', 'ddl', 'tapas-maicena', 'tapas-choco', 'tapas-brownie', 'rellenos-navidad', 'base-helado', 'masa-sablee', 'crema-limon', 'merengue', 'base-marquise', 'bizcocho-carrot', 'frosting', 'bizcocho-nuez'];
  function upgrade(d) {
    d.products = d.products || []; d.preps = d.preps || []; d.orders = d.orders || []; d.done = d.done || {}; d.reminders = d.reminders || [];
    if (!d.ingredients) { // versión 1 → 2: insumos y recetas
      const def = defaults();
      d.ingredients = def.ingredients; d.settings = def.settings;
      const custom = d.preps.filter(p => !OLD_PREPS.includes(p.id));
      d.preps = def.preps.concat(custom.filter(c => !def.preps.some(x => x.id === c.id)));
      const old = d.products;
      d.products = def.products.map(p => { const o = old.find(x => x.id === p.id); return o ? { ...p, name: o.name, price: o.price, cat: o.cat, extra: o.extra || 0 } : p; })
        .concat(old.filter(o => !def.products.some(p => p.id === o.id)));
      d.products.forEach(p => { p.parts = (p.parts || []).filter(([id]) => d.preps.some(x => x.id === id) || d.ingredients.some(x => x.id === id)); });
      d.v = 2; d.catUpdated = now(); APP.migrated = true;
    }
    d.settings = d.settings || { gs: 0.15, markup: 0.8 };
    if ((d.v || 1) < 3) { // versión 3: brownie, caja de navidad y medialuna con ddl
      const def = defaults(), dp = id => def.preps.find(x => x.id === id), up = id => d.preps.find(x => x.id === id);
      const tb = up('tapas-brownie'); if (tb && !(tb.items || []).length) Object.assign(tb, dp('tapas-brownie'), { name: tb.name });
      const al = up('almibar'); if (al && !(al.items || []).length && !num(al.cost)) Object.assign(al, dp('almibar'), { name: al.name });
      const rn = up('rellenos-navidad'); if (rn && !(rn.items || []).length && !num(rn.cost)) { rn.cost = 0.9; rn.notes = dp('rellenos-navidad').notes; }
      const fix = (pid, from, to, ref) => { const p = d.products.find(x => x.id === pid); if (!p) return; (p.parts || []).forEach(pt => { if (pt[0] === ref && num(pt[1]) === from) pt[1] = to; }); };
      fix('medialuna-ddl', 0.03, 0.04, 'i-ddl');
      fix('alfajor-brownie', 10, 5, 'tapas-brownie'); fix('alfajor-brownie-blanco', 10, 5, 'tapas-brownie'); fix('alfajor-brownie-u', 2, 1, 'tapas-brownie');
      d.v = 3; d.catUpdated = now(); APP.migrated = true;
    }
    if (d.v < 4) { // versión 4: alfajor brownie = 20 g ddl + 10 g chocolate
      const def = defaults();
      ['alfajor-brownie', 'alfajor-brownie-blanco', 'alfajor-brownie-u'].forEach(id => {
        const p = d.products.find(x => x.id === id), dp = def.products.find(x => x.id === id);
        if (p && dp && (p.parts || []).every(([r]) => r === 'tapas-brownie' || r === 'i-ddl')) p.parts = JSON.parse(JSON.stringify(dp.parts));
      });
      const tb = d.preps.find(x => x.id === 'tapas-brownie'); if (tb && /se suma en cada producto/.test(tb.notes || '')) tb.notes = def.preps.find(x => x.id === 'tapas-brownie').notes;
      d.v = 4; d.catUpdated = now(); APP.migrated = true;
    }
    if (d.v < 6) { const f = d.products.find(x => x.id === 'factura-crema'); if (f && f.scraps && f.scraps.cost == null) { f.scraps.cost = 0.81; f.scraps.g = '50–55 g'; } }
    if (d.v < 6 && d.v >= 5) { d.v = 6; d.catUpdated = now(); APP.migrated = true; }
    if (d.v < 5) { // versión 5: caja de medialunas por pedido y almíbar como pregunta
      const def = defaults();
      if (!d.ingredients.some(i => i.id === 'i-caja-ml')) d.ingredients.push(def.ingredients.find(i => i.id === 'i-caja-ml'));
      def.products.forEach(dp => { if (dp.mlBox) { const p = d.products.find(x => x.id === dp.id); if (p && p.mlBox == null) p.mlBox = dp.mlBox; } });
      const al = d.preps.find(x => x.id === 'almibar'); if (al) al.ask = true;
      d.v = 6; d.catUpdated = now(); APP.migrated = true;
    }
    const defBox = defaults().products.find(p => p.id === 'caja-navidad'), box = d.products.find(p => p.id === 'caja-navidad');
    if (defBox && box && !box.flavors) { Object.assign(box, { box: defBox.box, flavorPrep: defBox.flavorPrep, classic: defBox.classic, flavors: defBox.flavors }); d.catUpdated = now(); APP.migrated = true; }
    if (box && box.flavors && !box.flavorCost) { // costo de cada alfajor navideño
      box.flavorCost = { bonobon: 0.67, praline: 0.56, nutella: 0.68, chocotorta: 0.64, frutal: 0.55, lemon: 0.49, brownierojo: 0.59, maicena: 0.3, chocolate: 0.3, blanco: 0.4, negro: 0.4 };
      const rn = d.preps.find(x => x.id === 'rellenos-navidad'); if (rn && num(rn.cost) === 0.9) { rn.cost = 0.6; rn.notes = 'El costo de cada gusto se carga en Ajustes → Productos → Caja de Navidad. Promedio: €0,60 por alfajor.'; }
      d.catUpdated = now(); APP.migrated = true;
    }
    if (!d.clients) {
      d.clients = [];
      d.orders.filter(o => !o.deleted && o.client).sort((a, b) => (a.created || 0) - (b.created || 0)).forEach(o => {
        let c = d.clients.find(x => normName(x.name) === normName(o.client));
        if (!c) { c = { id: 'c-' + uid(), name: o.client.trim(), phone: '', address: '', notes: '', updated: now() }; d.clients.push(c); }
        if (o.phone) c.phone = o.phone; if (o.address && !o.pickup) { c.address = o.address; if (o.dist) c.dist = o.dist; }
        o.clientId = c.id;
      });
      APP.migrated = true;
    }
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
    $$('[data-view]').forEach(b => b.classList.toggle('on', b.dataset.view === v));
    renderView(); window.scrollTo(0, 0);
  }

  function renderView() {
    if (!APP.data) return;
    const v = APP.view;
    $('#weekbar').hidden = ['set', 'hoy', 'rec', 'cli'].includes(v);
    $('#fab').hidden = ['set', 'rec', 'cli'].includes(v);
    renderRange();
    if (v === 'hoy') renderToday();
    else if (v === 'week') renderWeek();
    else if (v === 'prod') renderProd();
    else if (v === 'rec') renderRecipes();
    else if (v === 'num') renderNum();
    else if (v === 'cli') renderClients();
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

  /* ----- distancia (OpenStreetMap, sin cuenta ni clave) ----- */
  const ORIGIN = 'Via Renato Serra 5, 42123 Reggio Emilia, Italia (v2)';
  async function geocode(q, st) {
    const qs = st ? 'street=' + encodeURIComponent(st.street) + '&city=' + encodeURIComponent(st.city) : 'q=' + encodeURIComponent(q);
    const r = await fetch('https://nominatim.openstreetmap.org/search?format=jsonv2&limit=1&countrycodes=it&accept-language=it&addressdetails=1&' + qs);
    if (!r.ok) throw new Error('mapa no disponible');
    const j = await r.json(); const x = j[0]; if (!x) return null; const a = x.address || {}; const lbl = [[a.road, a.house_number].filter(Boolean).join(' '), a.city || a.town || a.village || a.county].filter(Boolean).join(', '); return { lat: +x.lat, lon: +x.lon, label: lbl || x.display_name };
  }
  const withCity = a => { const parts = a.split(',').map(x => x.trim()).filter(Boolean); const last = parts[parts.length - 1] || ''; return parts.length > 1 && /[a-zà-ú]{3}/i.test(last.replace(/\d+/g, '')) ? a + ', Italia' : a + ', Reggio Emilia, Italia'; };
  async function distanceTo(address) {
    try {
      const st = D().settings;
      if (!st.origin || st.origin.q !== ORIGIN) { const o = await geocode('', { street: 'Via Renato Serra 5', city: 'Reggio Emilia' }) || await geocode(ORIGIN); if (!o) throw new Error('no encuentro el origen'); st.origin = { ...o, q: ORIGIN }; }
      const parts = address.split(',').map(x => x.trim()).filter(Boolean);
      const hasCity = withCity(address).endsWith(address + ', Italia');
      const street = parts[0], city = hasCity ? parts[parts.length - 1].replace(/^\d{5}\s*/, '') : 'Reggio Emilia';
      let dst = await geocode('', { street, city });
      if (!dst) dst = await geocode(withCity(address));
      if (!dst) return { err: 'No encontré esa dirección en el mapa. Probá con calle, número y ciudad.' };
      const label = dst.label;
      try {
        const r = await fetch(`https://router.project-osrm.org/route/v1/driving/${st.origin.lon},${st.origin.lat};${dst.lon},${dst.lat}?overview=false`);
        const j = await r.json(); const rt = j.routes && j.routes[0];
        if (rt) return { km: Math.round(rt.distance / 100) / 10, min: rt.duration / 60, road: true, label };
      } catch (e) { }
      const R = 6371, toR = x => x * Math.PI / 180, dLa = toR(dst.lat - st.origin.lat), dLo = toR(dst.lon - st.origin.lon);
      const h = Math.sin(dLa / 2) ** 2 + Math.cos(toR(st.origin.lat)) * Math.cos(toR(dst.lat)) * Math.sin(dLo / 2) ** 2;
      return { km: Math.round(2 * R * Math.asin(Math.sqrt(h)) * 10) / 10, road: false, label };
    } catch (e) { return { err: 'No pude calcular la distancia (¿sin internet?).' }; }
  }
  const normS = x => String(x || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z ]/g, ' ').replace(/\b(via|viale|piazza|vicolo|strada|largo|corso|v|p|za)\b/g, ' ').replace(/\s+/g, ' ').trim();
  const streetMatches = (addr, label) => { const a = normS(String(addr).split(',')[0]), l = normS(String(label).split(',')[0]); return !a || !l || l.includes(a) || a.includes(l); };
  const distTag = o => (!o.pickup && o.dist && !o.dist.err && o.dist.q === o.address) ? ` · <b class=km>${qtyFmt(o.dist.km)} km</b>` : '';

  /* ----- leer un pedido desde un mensaje pegado (reglas fijas, sin programas externos) ----- */
  const NUMW = { un: 1, uno: 1, una: 1, dos: 2, tres: 3, cuatro: 4, cinco: 5, seis: 6, siete: 7, ocho: 8, nueve: 9, diez: 10, once: 11, doce: 12, quince: 15, veinte: 20, treinta: 30,
    due: 2, tre: 3, quattro: 4, cinque: 5, sei: 6, sette: 7, otto: 8, nove: 9, dieci: 10, dodici: 12 };
  const WD = { domingo: 0, lunes: 1, martes: 2, miercoles: 3, jueves: 4, viernes: 5, sabado: 6, domenica: 0, lunedi: 1, martedi: 2, mercoledi: 3, giovedi: 4, venerdi: 5, sabato: 6 };
  const MONTHS = { enero: 1, febrero: 2, marzo: 3, abril: 4, mayo: 5, junio: 6, julio: 7, agosto: 8, septiembre: 9, setiembre: 9, octubre: 10, noviembre: 11, diciembre: 12,
    ene: 1, feb: 2, mar: 3, abr: 4, may: 5, jun: 6, jul: 7, ago: 8, sep: 9, sept: 9, oct: 10, nov: 11, dic: 12,
    gennaio: 1, febbraio: 2, aprile: 4, maggio: 5, giugno: 6, luglio: 7, settembre: 9, ottobre: 10, novembre: 11, dicembre: 12 };
  const plain = s => String(s).toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '');
  const ADDR_RE = /\b(via|viale|v\.le|piazza|p\.?za|piazzale|vicolo|strada|largo|corso|calle|avenida|av\.)\s+\S/i;

  function parseDate(t) {
    const p = plain(t), today = todayS();
    if (/pasado manana|dopodomani/.test(p)) return addDays(today, 2);
    if (/\b(manana|domani)\b/.test(p)) return addDays(today, 1);
    if (/\b(hoy|oggi)\b/.test(p)) return today;
    let m = p.match(/\b(\d{1,2})[\/.-](\d{1,2})(?:[\/.-](\d{2,4}))?\b/);
    const mk = (d, mo, y) => {
      const now = parseD(today); let yy = y ? (y < 100 ? 2000 + y : y) : now.getFullYear();
      let s = `${yy}-${pad(mo)}-${pad(d)}`; if (!y && s < addDays(today, -7)) s = `${yy + 1}-${pad(mo)}-${pad(d)}`;
      return mo >= 1 && mo <= 12 && d >= 1 && d <= 31 ? s : null;
    };
    if (m) { const r = mk(+m[1], +m[2], m[3] ? +m[3] : 0); if (r) return r; }
    m = p.match(/\b(\d{1,2})\s*(?:de\s+|di\s+)?(enero|febrero|marzo|abril|mayo|junio|julio|agosto|septiembre|setiembre|octubre|noviembre|diciembre|gennaio|febbraio|aprile|maggio|giugno|luglio|settembre|ottobre|novembre|dicembre|ene|feb|mar|abr|may|jun|jul|ago|sept?|oct|nov|dic)\b/);
    if (m) { const r = mk(+m[1], MONTHS[m[2]]); if (r) return r; }
    m = p.match(/\b(domingo|lunes|martes|miercoles|jueves|viernes|sabado|domenica|lunedi|martedi|mercoledi|giovedi|venerdi|sabato)\b/);
    if (m) { const want = WD[m[1]], d = parseD(today); let add = (want - d.getDay() + 7) % 7; if (/\b(proximo|que viene|prossimo)\b/.test(p) && add === 0) add = 7; return addDays(today, add); }
    m = p.match(/\b(?:el|il|para el|per il)\s+(\d{1,2})\b(?![:.h]\d)/);
    if (m) { const d = parseD(today); let s = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(+m[1])}`; if (s < today) { const n = new Date(d.getFullYear(), d.getMonth() + 1, +m[1]); s = ymd(n); } return s; }
    return null;
  }
  function parseTime(t) {
    const p = plain(t);
    let m = p.match(/\b(\d{1,2})[:.](\d{2})\s*(hs|h|am|pm)?\b/);
    if (m && +m[1] < 24) { let h = +m[1]; if (m[3] === 'pm' && h < 12) h += 12; return `${pad(h)}:${m[2]}`; }
    m = p.match(/\b(?:a las|alle|las|ore|tipo|a eso de|verso le)?\s*(\d{1,2})\s*(hs|h|horas|am|pm)\b/) || p.match(/\b(?:a las|alle ore|alle)\s+(\d{1,2})\b/);
    if (m && +m[1] < 24) { let h = +m[1]; if (m[2] === 'pm' && h < 12) h += 12; if (/tarde|pomeriggio/.test(p) && h < 12) h += 12; return `${pad(h)}:00`; }
    return null;
  }
  const qtyBefore = (s, idx) => {
    const pre = plain(s.slice(Math.max(0, idx - 28), idx));
    if (/media docena\s*(de\s*)?$/.test(pre)) return { n: 6, units: true };
    let m = pre.match(/(\d+(?:[.,]\d+)?|un|uno|una|dos|tres|cuatro|cinco|seis|siete|ocho|nueve|diez|once|doce|quince|veinte|treinta|due|tre|quattro|cinque|sei|sette|otto|nove|dieci|dodici)\s*(docenas?|cajas?|cajitas?|scatol[ae]|unidades|u\.?|x)?\s*(?:de|di|del|della)?\s*(?:alfajor(?:es)?\s*(?:de|di)?)?\s*$/);
    if (!m) return null;
    const n = /\d/.test(m[1]) ? num(m[1]) : NUMW[m[1]];
    return { n, doz: /docena/.test(m[2] || ''), box: /caja|cajita|scatol/.test(m[2] || '') };
  };
  /* reglas de productos: [patrón, (cantidad, contexto) => [id, cantidad]] */
  function productRules() {
    const exists = id => !!prod(id);
    const pack = (boxId, unitId, size) => (q, c) => {
      if (c.box || !exists(unitId)) return [boxId, q.n];
      if (c.doz && size === 12) return [boxId, q.n];
      if (q.given && q.n >= size && q.n % size === 0) return [boxId, q.n / size];
      return q.given ? [unitId, q.n] : [boxId, q.n];
    };
    return [
      [/medialunas?\s+(?:con|rellenas? de|al)\s+dulce de leche|medialunas? de dulce de leche|cornetti? al dulce de leche/, (q, c) => ['medialuna-ddl', c.doz && !q.units ? q.n * 12 : q.n]],
      [/facturas?|crema pastelera|cornetti alla crema/, (q, c) => ['factura-crema', c.doz && !q.units ? q.n * 12 : q.n]],
      [/medialunas?|cornetti|croissants?/, (q, c) => { const U = exists('medialuna-unidad') ? 'medialuna-unidad' : null; if (c.doz) return ['medialunas', q.n]; if (q.units) return U ? [U, q.n] : ['medialunas', q.n / 12]; if (!q.given) return ['medialunas', 1]; if (q.n % 12 === 0 && !c.unitsWord) return ['medialunas', q.n / 12]; return U ? [U, q.n] : ['medialunas', q.n / 12]; }],
      [/caja (?:de )?navidad|navidad|navidena|natale|natalizi/, q => ['caja-navidad', q.n]],
      [/brownie blanco|brownie bianco/, (q, c) => [c.box || !q.given || q.n % 5 === 0 ? 'alfajor-brownie-blanco' : 'alfajor-brownie-u', c.box || !q.given ? q.n : (q.n % 5 === 0 ? q.n / 5 : q.n)]],
      [/brownie/, (q, c) => pack('alfajor-brownie', 'alfajor-brownie-u', 5)(q, c)],
      [/maicena|maizena/, (q, c) => pack('alfajor-maicena', 'alfajor-maicena-u', 12)(q, c)],
      [/mardel|mar del plata/, (q, c) => pack('alfajor-mardel', 'alfajor-mardel-u', 10)(q, c)],
      [/lemon\s*pie.*petit|petit.*lemon/, q => ['lemonpie-petit', q.n]],
      [/lemon\s*pie.*bites?|lemon bites?/, q => ['lemonpie-bite', q.n]],
      [/lemon\s*pie|torta de limon|tarta de limon|crostata al limone/, q => ['lemonpie-signature', q.n]],
      [/marquis(?:e|ita|ite)\s*xl|marquisite/, q => ['marquise-xl', q.n]],
      [/marquise\s*bites?/, q => ['marquise-bite', q.n]],
      [/marquise|marquisse/, q => ['marquise-signature', q.n]],
      [/carrot|torta de zanahoria|torta di carote/, q => ['carrot-cake', q.n]],
      [/torta de nuez|nuez|noci/, q => ['torta-nuez', q.n]],
      [/helado|gelato/, q => ['helado-ddl', q.n]]
    ];
  }
  const FLV_ALIAS = [['blanco', ['brownie blanco', 'brownie bianco']], ['negro', ['brownie negro', 'brownie fondente']], ['brownierojo', ['brownie frutos rojos', 'brownie ai frutti rossi', 'brownie frutti rossi']],
    ['frutal', ['bosque nevado', 'bosco innevato', 'frutal']], ['nutella', ['nutella']], ['bonobon', ['bonobon']], ['praline', ['praline', 'pralinato']], ['chocotorta', ['chocotorta']],
    ['lemon', ['lemon', 'limone', 'limon']], ['maicena', ['maicena', 'maizena']], ['chocolate', ['chocolate', 'cioccolato', 'mardel']], ['blanco', ['blanco', 'bianco']], ['negro', ['negro', 'fondente']]];
  function parseFlavors(p, txt) {
    const fl = {};
    plain(txt).split(/,|;|\+|\s+y\s+|\s+e\s+/).forEach(piece => {
      const s = piece.replace(/[—–-]\s*€?\s*\d+([.,]\d+)?\s*€?/g, '').trim(); if (!s) return;
      const own = (p.flavors || []).map(([id, name]) => [id, [plain(name)]]);
      const hit = [...FLV_ALIAS, ...own].find(([id, al]) => (p.flavors || []).some(x => x[0] === id) && al.some(a => s.includes(a)));
      if (!hit) return;
      const m = s.match(/^(\d+)\s*(?:x\b)?/) || s.match(/\bx\s*(\d+)\s*$/) || s.match(/(\d+)\s*$/);
      fl[hit[0]] = (fl[hit[0]] || 0) + (m ? +m[1] : 1);
    });
    return fl;
  }
  function findProducts(line) {
    const out = [], p = plain(line);
    const xm = p.match(/caja (?:de )?navidad|scatola (?:di )?natale|caja navidena|navidad|natale/);
    if (xm && prod('caja-navidad')) {
      const P = prod('caja-navidad'), qb = qtyBefore(p, xm.index);
      const rest = line.slice(line.toLowerCase().indexOf(':') > -1 && line.indexOf(':') > xm.index ? line.indexOf(':') + 1 : 0);
      const fl = line.indexOf(':') > -1 ? parseFlavors(P, rest) : {};
      const it = { pid: 'caja-navidad', qty: qb ? qb.n : 1 };
      if (Object.keys(fl).length) it.flavors = fl;
      return [it];
    }
    const pieces = p.split(/,|;|\+|\s+y\s+|\s+e\s+|\s+mas\s+|\s+piu\s+/);
    for (const piece of pieces) {
      let hit = false;
      for (const [re, fn] of productRules()) {
        const m = piece.match(re); if (!m) continue;
        const qb = qtyBefore(piece, m.index);
        const after = piece.slice(m.index + m[0].length).match(/^\s*(?:x|por)\s*(\d+)/);
        const q = qb ? { n: qb.n, given: true, units: qb.units } : after ? { n: +after[1], given: true } : { n: 1, given: false };
        const c = { doz: !!(qb && qb.doz) || /docena/.test(piece), box: !!(qb && qb.box) || /\b(caja|cajas|cajita|scatola)\b/.test(piece), unitsWord: /unidad|sueltas?|sciolt/.test(piece) };
        const [id, n] = fn(q, c);
        if (prod(id) && n > 0) { out.push({ pid: id, qty: Math.round(n * 100) / 100 }); hit = true; }
        break;
      }
      if (!hit) {
        // productos que agregaste vos: por nombre
        const prd = D().products.find(x => { const w = plain(x.name).replace(/\(.*?\)/g, '').split(/\s+/).filter(t => t.length > 3 && !['alfajor', 'torta', 'caja'].includes(t)); return w.length && w.every(t => piece.includes(t)); });
        if (prd) { const m = piece.indexOf(plain(prd.name).split(' ')[0]); const qb = qtyBefore(piece, Math.max(0, m)); out.push({ pid: prd.id, qty: qb ? qb.n : 1 }); }
      }
    }
    return out;
  }
  function parseMessage(text) {
    const r = { client: '', phone: '', address: '', pickup: null, date: null, time: null, items: [], notes: [] };
    const lines = String(text).replace(/\r/g, '').split('\n').map(l => l.replace(/^[\s\-•*·>]+/, '').trim()).filter(Boolean);
    const label = (l, re) => { const m = l.match(re); return m ? l.slice(m[0].length).trim() : null; };
    const used = new Set();
    lines.forEach((l, i) => {
      const pl = plain(l);
      let v;
      if ((v = label(l, /^(nombre|cliente|name|nome|a nombre de)\s*[:\-–]\s*/i)) != null) { r.client = v; used.add(i); return; }
      if ((v = label(l, /^(tel[eé]fono|tel|cel(?:ular)?|whatsapp|wa|telefono|cellulare)\s*[:\-–.]?\s*/i)) != null && /\d{6}/.test(v.replace(/\D/g, ''))) { r.phone = v; used.add(i); return; }
      if ((v = label(l, /^(direcci[oó]n|domicilio|dir|indirizzo|zona|entrega en|consegna a|envio a|env[ií]o)(?:\s*\/\s*[a-zà-ú]+)?\s*[:\-–]\s*/i)) != null) { if (v) r.address = v; used.add(i); return; }
      if ((v = label(l, /^(modalidad|modalit[aà]|entrega|consegna)\s*[:\-–]\s*/i)) != null) { const pv = plain(v); if (/retir|ritir/.test(pv)) { r.pickup = true; if (/parma/.test(pv)) r.pickupAt = /stazione/.test(pv) ? 'Stazione dei Treni di Parma' : 'Estación de trenes de Parma'; } else if (/envio|domicilio|consegna/.test(pv)) r.pickup = false; used.add(i); return; }
      if (/^(total|totale)\b\s*[:\-–]?/i.test(pl) || /^[!¡,.\s]*(hola|ciao)?[!¡,.\s]*(quiero hacer|quisiera hacer|vorrei fare|vorrei prenotare)\b/.test(pl)) { used.add(i); return; }
      if ((v = label(l, /^(mensaje|messaggio)\s*[:\-–]\s*/i)) != null) { if (v) r.notes.push(v); used.add(i); return; }
      if ((v = label(l, /^(notas?|aclaraci[oó]n(?:es)?|obs(?:ervaciones)?|alergias?|dedicatoria)\s*[:\-–]\s*/i)) != null) { r.notes.push(l); used.add(i); return; }
      if (!r.date) { const d = parseDate(l); if (d) { r.date = d; if (/^(fecha|entrega|dia|día|data|para el|per il)\b/i.test(pl) || l.length < 40) used.add(i); } }
      if (!r.time) { const t = parseTime(l); if (t) { r.time = t; if (l.length < 30) used.add(i); } }
      if (r.pickup !== false && /\b(retira|retiro|paso a buscar|lo busco|ritiro|passo a prendere|vengo a buscar)\b/.test(pl)) { r.pickup = true; used.add(i); }
      if (!r.phone) { const m = l.match(/(\+?\d[\d\s.\-]{7,}\d)/); if (m && m[1].replace(/\D/g, '').length >= 9) { r.phone = m[1].trim(); if (l.replace(m[1], '').trim().length < 12) used.add(i); } }
      if (!r.address && ADDR_RE.test(l)) { r.address = l.replace(/^(en|a|in|entrega en|consegna in)\s+/i, '').replace(/\s*(por favor|grazie|gracias)\.?$/i, '').trim(); used.add(i); }
      const its = findProducts(l);
      if (its.length) { its.forEach(x => { const e = !x.flavors && r.items.find(y => y.pid === x.pid && !y.flavors); if (e) { e.qty += x.qty; if (x.flavors) { e.flavors = e.flavors || {}; Object.entries(x.flavors).forEach(([k, n]) => e.flavors[k] = (e.flavors[k] || 0) + n); } } else r.items.push(x); }); used.add(i); }
    });
    // el nombre: primera línea corta sin números ni productos, o "soy …"
    if (!r.client) {
      const m = String(text).match(/\b(?:soy|me llamo|sono|mi chiamo|de parte de|a nombre de)\s+([A-ZÁÉÍÓÚÑ][\wáéíóúñ']+(?:\s+[A-ZÁÉÍÓÚÑ][\wáéíóúñ']+)?)/i);
      if (m) { const w = m[1].split(/\s+/); if (w[1] && w[1][0] !== w[1][0].toUpperCase()) w.length = 1; r.client = w.map(x => x[0].toUpperCase() + x.slice(1)).join(' '); const k = lines.findIndex(l => l.includes(m[1])); if (k >= 0 && lines[k].replace(m[0], '').replace(/^(hola|ciao|buen[oa]s?\s*\w*)[!,.\s]*/i, '').trim().length < 3) r.notes = r.notes.filter(n => n !== lines[k]), used.add(k); }
      else {
        const i = lines.findIndex((l, k) => !used.has(k) && !/\d/.test(l) && l.split(/\s+/).length <= 4 && !/^(hola|buen[oa]s?|ciao|salve|gracias|grazie|pedido|ordine)\b/i.test(plain(l)));
        if (i >= 0) { r.client = lines[i].replace(/[.,!]+$/, ''); used.add(i); }
      }
    }
    if (r.pickup && !r.address && r.pickupAt) r.address = r.pickupAt;
    lines.forEach((l, i) => { if (!used.has(i) && !/^(hola|buen[oa]s?|ciao|salve|gracias|grazie|saludos|un saludo|besos?)\b[!.,\s]*$/i.test(plain(l))) r.notes.push(l); });
    return r;
  }

  /* ----- clientes ----- */
  APP.cliQ = '';
  function clientStats(c) {
    const os = ordersOf(c).filter(o => o.status !== 'cancelado');
    const tot = os.reduce((s, o) => s + totals(o).total, 0), due = os.reduce((s, o) => s + totals(o).due, 0);
    const last = os.map(o => o.date).sort().pop();
    return { n: os.length, tot, due, last };
  }
  function renderClients() {
    const q = normName(APP.cliQ);
    const list = clients().filter(c => !q || normName(c.name + ' ' + c.phone + ' ' + c.address).includes(q)).sort((a, b) => a.name.localeCompare(b.name));
    $('#view').innerHTML = `
      <div class="cli">
        <div class="cli-top"><input type="search" id="cli-q" placeholder="Buscar por nombre, teléfono o calle…" value="${esc(APP.cliQ)}"><button class="btn primary" data-newcli>＋ Cliente</button></div>
        <p class="hint left">${clients().length} ${clients().length === 1 ? 'cliente' : 'clientes'}. Se guardan solas cuando cargás un pedido.</p>
        <div class="clist">${list.map(c => { const s = clientStats(c); return `
          <button class="ccard" data-cli="${c.id}">
            <span class="cc-av">${esc((c.name || '?').trim()[0] || '?').toUpperCase()}</span>
            <span class="cc-n">${esc(c.name)}<small>${[c.phone, c.address].filter(Boolean).map(esc).join(' · ') || 'sin datos de contacto'}</small></span>
            <span class="cc-s">${s.n ? `${s.n} ${s.n === 1 ? 'pedido' : 'pedidos'}<small>${money(s.tot)}${s.due > 0.001 ? ` · <b>debe ${money(s.due)}</b>` : ''}</small>` : '<small>sin pedidos</small>'}</span>
          </button>`; }).join('') || '<p class="pl-empty">No encontré clientes con esa búsqueda.</p>'}</div>
      </div>`;
    const qi = $('#cli-q');
    qi.oninput = () => { APP.cliQ = qi.value; const pos = qi.selectionStart; renderClients(); const n = $('#cli-q'); n.focus(); n.setSelectionRange(pos, pos); };
  }
  function openClient(id) {
    const isNew = !id;
    const c = isNew ? { id: 'c-' + uid(), name: '', phone: '', address: '', notes: '' } : { ...clients().find(x => x.id === id) };
    const os = isNew ? [] : ordersOf(c).sort((a, b) => b.date.localeCompare(a.date));
    const s = isNew ? null : clientStats(c);
    const ph = String(c.phone || '').replace(/[^\d]/g, '');
    openSheet(`
      <div class="sh-h"><h2>${isNew ? 'Nuevo cliente' : esc(c.name)}</h2><button class="x" data-close>✕</button></div>
      <form class="sh-b" id="cf" autocomplete="off">
        ${s && s.n ? `<div class="tot"><div><span>Pedidos</span><b>${s.n}</b></div><div><span>Gastó</span><b>${money(s.tot)}</b></div><div class="${s.due > 0.001 ? 'd' : ''}"><span>Debe</span><b>${money(s.due)}</b></div><div><span>Último</span><b>${s.last ? dayShort(s.last).replace(/^\S+ /, '') : '—'}</b></div></div>` : ''}
        <label class="f"><span>Nombre</span><input name="name" value="${esc(c.name)}" required></label>
        <label class="f"><span>Teléfono</span><input name="phone" type="tel" value="${esc(c.phone)}" placeholder="+39 …"></label>
        <label class="f"><span>Dirección</span><input name="address" value="${esc(c.address)}" placeholder="Calle y número (ciudad solo si no es Reggio)">${c.dist && c.dist.q === c.address && !c.dist.err ? `<small class="f-sub dist">🚗 ${qtyFmt(c.dist.km)} km desde amélie</small>` : ''}</label>
        <label class="f"><span>Notas</span><textarea name="notes" rows="2" placeholder="Alergias, cómo le gusta, cumpleaños…">${esc(c.notes || '')}</textarea></label>
        ${os.length ? `<h4 class="r-h4">Pedidos</h4><div class="chist">${os.map(o => `<button type="button" class="ch-r" data-order="${o.id}"><span class="ch-d">${dayShort(o.date)}</span><span class="ch-i">${esc(itemsText(o))}</span><span class="ch-t">${money(totals(o).total)}</span></button>`).join('')}</div>` : ''}
      </form>
      <div class="sh-f">
        ${isNew ? '' : '<button class="btn danger" id="c-del">Eliminar</button>'}
        ${ph.length >= 6 ? `<a class="btn" href="https://wa.me/${ph}" target="_blank" rel="noopener">WhatsApp</a>` : ''}
        ${isNew ? '' : '<button class="btn" id="c-order">＋ Pedido</button>'}
        <button class="btn primary" id="c-save">Guardar</button>
      </div>`);
    const f = $('#cf');
    const save = () => {
      if (!f.name.value.trim()) { f.name.focus(); return false; }
      const other = clientByName(f.name.value);
      if (other && other.id !== c.id) { alert(`Ya tenés un cliente que se llama "${other.name}".`); return false; }
      const oldName = c.name;
      Object.assign(c, { name: f.name.value.trim(), phone: f.phone.value.trim(), address: f.address.value.trim(), notes: f.notes.value, updated: now() });
      D().clients = D().clients || [];
      const i = D().clients.findIndex(x => x.id === c.id);
      if (i >= 0) D().clients[i] = c; else D().clients.push(c);
      // si cambió el nombre, actualizo sus pedidos
      if (oldName && oldName !== c.name) live().forEach(o => { if (o.clientId === c.id || normName(o.client) === normName(oldName)) { o.client = c.name; o.clientId = c.id; o.updated = now(); } });
      changed(); return true;
    };
    $('#c-save').onclick = () => { if (save()) { closeSheet(); renderView(); toast('Guardado en tus clientes'); } };
    if (!isNew) {
      $('#c-order').onclick = () => { if (save()) openOrder(null, todayS(), c); };
      $('#c-del').onclick = () => {
        if (!confirm(`¿Eliminar a ${c.name} de tus clientes? Sus pedidos no se borran.`)) return;
        const x = D().clients.find(y => y.id === c.id); x.deleted = true; x.updated = now();
        changed(); closeSheet(); renderView();
      };
    }
    f.addEventListener('click', e => { const r = e.target.closest('[data-order]'); if (r) openOrder(r.dataset.order); });
  }

  /* ----- semana ----- */
  function cardHTML(o) {
    const t = totals(o);
    const flags = [];
    if (o.status !== 'pedido') flags.push(`<span class="chip st">${STATUS[o.status]}</span>`);
    if (o.status !== 'cancelado') flags.push(t.due > 0.001 ? `<span class="chip due">Debe ${money(t.due)}</span>` : `<span class="chip ok">Pagado${o.payMethod ? ' · ' + PAY[o.payMethod].split(' ')[1] : ''}</span>`);
    return `<article class="card st-${o.status}" data-id="${o.id}" tabindex="0">
      <div class="c-top">${o.time ? `<span class="c-time">${esc(o.time)}</span>` : ''}<span class="c-name">${esc(o.client || 'Sin nombre')}</span><span class="c-total">${money(t.total)}</span></div>
      <div class="c-items">${esc(itemsText(o)) || '<i>sin productos</i>'}</div>
      ${o.address ? `<div class="c-addr">${o.pickup ? '🏠' : '📍'} ${esc(o.address)}${distTag(o)}</div>` : o.pickup ? '<div class="c-addr">🏠 Retira</div>' : ''}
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
  const isAsk = pr => pr && (pr.ask || pr.id === 'almibar');
  const prepList = (day, p, keep) => Array.from(p.preps.entries()).filter(([, m]) => !keep || keep(m)).map(([id, m]) => [day, id, m]);
  const minDate = m => Array.from(m.dates).sort()[0];
  /* si cargaste el stock del lunes, en vez de tandas te digo cuántas quedan */
  function stockNote(m, kind) {
    const last = Array.from(m.dates).sort().pop(); if (!last) return '';
    const left = stockLeft(mondayOf(last), kind, last); if (left == null) return '';
    return left < 0 ? `📦 Del stock del lunes: te faltan ${qtyFmt(-left)} ${STOCK_KIND[kind]}` : `📦 Del stock del lunes: después de esto te quedan ${qtyFmt(left)}`;
  }
  function prepRows(day, p) { return prepRowsL(prepList(day, p)); }
  function prepRowsL(list) {
    return list.sort((a, b) => a[2].name.localeCompare(b[2].name)).map(([day, id, m, note]) => {
      const k = `${day}|p|${id}`, dn = isDone(k), pr = prep(m.pid);
      const fors = Array.from(m.dates).sort().filter(x => x !== day).map(dayShort);
      const para = [note, fors.length ? 'para el ' + fors.join(' y el ') : ''].filter(Boolean).join(' · ');
      if (isAsk(pr)) return `<label class="pl-row ask${dn ? ' done' : ''}"><input type="checkbox" data-done="${esc(k)}"${dn ? ' checked' : ''}>
        <span class="pl-n">¿Tenés ${esc(pr.name.toLowerCase())}?${para ? `<small>${esc(para)}</small>` : ''}</span></label>`;
      if (m.scraps || m.pid === 'medialunas') {
        const y = m.yield || 1, tandas = Math.ceil(Math.round(m.qty / y * 100) / 100);
        const row = (key, q, unit, title, lines, scale) => { const kk = `${day}|p|${key}`, dd = isDone(kk);
          return `<label class="pl-row big${dd ? ' done' : ''}"><input type="checkbox" data-done="${esc(kk)}"${dd ? ' checked' : ''}>
          <span class="pl-q">${qtyFmt(q)}<small>${esc(unit)}</small></span>
          <span class="pl-n">${title}${para ? `<small>${esc(para)}</small>` : ''}${lines.map(d => `<small class="pl-det">${esc(d)}</small>`).join('')}</span>${scale ? `<button type="button" class="rec-link" data-recipe="${m.pid}" data-scale="${scale}">receta</button>` : ''}</label>`; };
        let out = '';
        if (m.qty) {
          const l1 = [];
          if (m.by.size > 1) l1.push(Array.from(m.by.entries()).map(([n, q]) => `${qtyFmt(q)} ${/dulce/i.test(n) ? 'con dulce de leche' : 'de manteca'}`).join(' · '));
          m.ings.forEach((q, iid) => l1.push(`${ingName(iid)}: ${ingQty(iid, q)}`));
          const sl = stockNote(m, 'ml'); if (sl) l1.push(sl); else l1.push(`Masa: ${tandas} ${tandas === 1 ? 'tanda' : 'tandas'} (salen ${qtyFmt(tandas * y)})`);
          out += row(id, m.qty, m.qty === 1 ? 'medialuna' : 'medialunas', '🥐 Medialunas', l1, tandas);
        }
        (m.scraps || []).forEach(sc => {
          const need = Math.ceil(sc.qty / sc.per), l2 = [`Salen de los recortes de la masa (${sc.per} por tanda)`];
          const sf = stockNote(m, 'fa'); if (sf) l2.splice(0, 1, sf); else l2.push(need > tandas ? `⚠︎ Para ${qtyFmt(sc.qty)} necesitás recortes de ${need} tandas; con las medialunas hacés ${tandas}` : `Te alcanzan los recortes de las ${tandas} tandas`);
          out += row(id + ':' + sc.pid, sc.qty, sc.qty === 1 ? 'factura' : 'facturas', `🥮 ${esc(sc.name)}`, l2, 0);
        });
        return out;
      }
      const sub = [batchText(m), para].filter(Boolean).join(' · ');
      const det = [];
      if (m.by && (m.by.size > 1 || m.scraps || m.flv || (m.ings.size && (m.pid === 'medialunas' || (pr && pr.showIngs))))) {
        if (m.by.size > 1) det.push(Array.from(m.by.entries()).map(([n, q]) => `${qtyFmt(q)} ${n.toLowerCase().replace(/^(masa de )/, '')}`).join(' · '));
        if (m.flv) det.push(Array.from(m.flv.entries()).map(([n, q]) => `${qtyFmt(q)} ${n}`).join(' · '));
        (m.scraps || []).forEach(sc => det.push(`＋ ${qtyFmt(sc.qty)} ${sc.name.toLowerCase()} (de los recortes)`));
        if (m.pid === 'medialunas' || (pr && pr.showIngs)) m.ings.forEach((q, iid) => det.push(`${ingName(iid)}: ${ingQty(iid, q)}`));
      }
      const rec = pr && (pr.items || []).length ? `<button type="button" class="rec-link" data-recipe="${m.pid}" data-scale="${m.qty / (m.yield || 1)}">receta</button>` : '';
      return `<label class="pl-row${dn ? ' done' : ''}"><input type="checkbox" data-done="${esc(k)}"${dn ? ' checked' : ''}>
        <span class="pl-q">${qtyFmt(m.qty)}<small>${esc(m.qty === 1 ? sing(m.unit) : m.unit)}</small></span>
        <span class="pl-n">${esc(m.name)}${sub ? `<small>${esc(sub)}</small>` : ''}${det.map(d => `<small class="pl-det">${esc(d)}</small>`).join('')}</span>${rec}</label>`;
    }).join('');
  }
  function ingTotals(p) {
    if (!p.totalIng || !p.totalIng.size) return '';
    return `<div class="pl-ings">${Array.from(p.totalIng.entries()).map(([iid, q]) => {
      const parts = []; p.inRec.forEach((v, k) => { const [i, n] = k.split('|'); if (i === iid) parts.push([ingQty(iid, v), n]); });
      return `<p>🍯 <b>${esc(ingName(iid))} en total: ${ingQty(iid, q)}</b>${parts.length > 1 ? `<small>${parts.map(([g, n]) => `<br>· ${esc(g)} ${esc(n)}`).join('')}</small>` : parts.length ? `<small> · para ${esc(parts[0][1])}</small>` : ''}</p>`;
    }).join('')}</div>`;
  }
  /* filas de "armar / hornear": list = [[día, id, m, nota]] */
  function makeRowsL(list) {
    return list.sort((a, b) => a[2].name.localeCompare(b[2].name)).map(([day, id, m, note]) => {
      const k = `${day}|m|${id}`, dn = isDone(k);
      const fors = Array.from(m.dates).sort().filter(x => x !== day).map(dayShort);
      const sub = [note, fors.length ? 'para ' + fors.join(', ') : ''].filter(Boolean).join(' · ');
      const det = [];
      (m.boxes || []).forEach(b => { if (b.list.length === 1) det.push(`${b.client}: ${b.list[0]}`); else { det.push(`${b.client} (${b.list.length} cajas):`); b.list.forEach(x => det.push('· ' + x)); } });
      return `<label class="pl-row${dn ? ' done' : ''}"><input type="checkbox" data-done="${esc(k)}"${dn ? ' checked' : ''}>
        <span class="pl-q">${qtyFmt(m.qty)}<small>${esc(m.qty === 1 ? sing(m.unit) : m.unit)}</small></span>
        <span class="pl-n">${esc(m.name)}${sub ? `<small>${esc(sub)}</small>` : ''}${det.map(d => `<small class="pl-det">${esc(d)}</small>`).join('')}</span></label>`;
    }).join('');
  }
  function planHTML(day, compact, noWarn, mainList) {
    const p = planFor(day);
    const rows = map => makeRowsL(Array.from(map.entries()).map(([id, m]) => [day, id, m]));
    const del = p.deliveries.map(o => `<div class="pl-del${o.status === 'entregado' ? ' done' : ''}" data-id="${o.id}">
        <span class="pl-dt">${esc(o.time || '—')}</span>
        <span class="pl-dn"><b>${esc(o.client)}</b>${o.address ? `<small>${o.pickup ? '🏠' : '📍'} ${esc(o.address)}${distTag(o)}</small>` : ''}<small>${esc(itemsText(o))}</small></span>
        <button class="mini${o.status === 'entregado' ? ' on' : ''}" data-deliver="${o.id}">${o.status === 'entregado' ? '✓ Entregado' : 'Entregar'}</button>
      </div>`).join('');
    const empty = !(mainList ? mainList.length : p.preps.size) && !p.make.size && !p.deliveries.length;
    if (empty && !mainList) return `<p class="pl-empty">Nada para este día ✨</p>`;
    return `${true ? '' : p.warn.map(w => `<p class="alert">⚠︎ ${esc(w)}</p>`).join('')}
      ${mainList ? (mainList.length ? `<h4>${day === todayS() ? "Preparar hoy" : "Preparar este día"}</h4><div class="pl-list">${prepRowsL(mainList)}</div>` : '') : p.preps.size ? `<h4>Preparar para lo que viene</h4><div class="pl-list">${prepRows(day, p)}</div>` : ''}
      ${p.make.size ? `<h4>Armar / hornear</h4><div class="pl-list">${rows(p.make)}</div>` : ''}
      ${p.deliveries.length && !compact ? `<h4>Entregas</h4><div class="pl-list">${del}</div>` : ''}`;
  }
  /* lo que se puede adelantar hoy: lo que toca preparar mañana */
  function aheadHTML(list, day) {
    if (!list.length) return '';
    return `<div class="ahead"><h4>Si te da el tiempo, podés adelantar</h4><p class="hint left">Es para el ${esc(dayShort(addDays(day, 2)))} o después. Si lo hacés hoy, tachalo y ya no te aparece.</p>
      <div class="pl-list">${prepRowsL(list)}</div></div>`;
  }


  function renderProd() {
    const t = todayS();
    let html = '<div class="prod">';
    const mon = APP.week, hasStock = live().some(o => o.status !== 'cancelado' && o.date >= mon && o.date <= addDays(mon, 6) && o.items.some(l => stockOfLine(l, 'ml') || stockOfLine(l, 'fa'))) || Object.keys(STOCK_KIND).some(k => stockSet(mon, k) != null);
    for (let i = 0; i < 7; i++) {
      const day = addDays(APP.week, i);
      html += `<section class="pday${day === t ? ' today' : ''}${day < t ? ' past' : ''}">
        <h3>${dayLong(day)}${day === t ? ' <span class="tag">hoy</span>' : ''}</h3>${planHTML(day)}</section>`;
    }
    const shop = shoppingFor(APP.week, addDays(APP.week, 6));
    const xm = { boxes: 0, by: {}, miss: 0, orders: [], P: null };
    live().filter(o => !['cancelado', 'entregado', 'listo'].includes(o.status) && o.date >= APP.week && o.date <= addDays(APP.week, 6)).forEach(o => o.items.forEach(l => {
      const p = l.pid && prod(l.pid); if (!p || !p.flavors) return;
      xm.P = p; xm.boxes += num(l.qty); Object.entries(l.flavors || {}).forEach(([id, n]) => { xm.by[id] = (xm.by[id] || 0) + num(n); });
      const m = flvNeed(l, p) - flvSum(l); if (m > 0) { xm.miss += m; xm.orders.push(o.client); }
    }));
    // stock de alfajores hechos; en semanas que vienen, primero se cubren los pedidos de antes
    const wEnd = addDays(APP.week, 6), nowMon = mondayOf(todayS());
    const before = id => APP.week > nowMon ? flvCount(o => !isOut(o) && o.status !== 'cancelado' && o.date >= nowMon && o.date < APP.week, id) : 0;
    const rdy = {}, ready = id => id in rdy ? rdy[id] : (rdy[id] = Math.max(0, xmasStock(id).left - before(id)));
    const hadBox = live().some(o => isOut(o) && o.date >= APP.week && o.date <= wEnd && o.items.some(l => { const p = l.pid && prod(l.pid); return p && p.flavors; }));
    const rTot = Object.keys(xm.by).reduce((s, id) => s + Math.min(ready(id), xm.by[id]), 0), nTot = Object.values(xm.by).reduce((s, n) => s + n, 0);
    const xp = xm.P || D().products.find(p => !p.deleted && p.flavors && p.flavorPrep) || D().products.find(p => p.flavors);
    // también los gustos que nadie pidió, por si quedaron hechos de más
    const xIds = xp ? Array.from(new Set([...Object.keys(xm.by).sort((x, y) => xm.by[y] - xm.by[x]), ...xp.flavors.map(f => f[0]).filter(id => ready(id) > 0)])) : [];
    const xOver = xIds.reduce((s, id) => s + Math.max(0, ready(id) - (xm.by[id] || 0)), 0);
    const xBtn = (sg, id, txt, lab) => `<button type="button" data-xr="${sg}|${id}"${sg === '-' && !ready(id) ? ' disabled' : ''} aria-label="${lab} ${esc(flvName(xp, id))}">${txt}</button>`;
    if (xp && (xm.boxes || (wEnd >= todayS() && (xOver || hadBox)))) html = html.replace('<div class="prod">', () => `<section class="box xmas-sum"><h3>🎄 ${xm.boxes ? `Cajas de Navidad de esta semana: ${qtyFmt(xm.boxes)}` : 'Alfajores de Navidad de más'}</h3>
      ${xm.boxes ? `<p class="xs-sub">Tocá ＋ a medida que tenés alfajores listos de cada gusto · <b>${rTot} de ${nTot}</b> listos</p>` : ''}
      ${xOver ? `<p class="xs-sub">✨ Te sobran <b>${xOver}</b>: ${xIds.filter(id => ready(id) > (xm.by[id] || 0)).map(id => `${ready(id) - (xm.by[id] || 0)} ${esc(flvName(xp, id))}`).join(', ')}</p>` : ''}
      ${xIds.some(id => before(id)) ? '<p class="xs-sub">Los que tenés hechos cubren primero los pedidos de las semanas de antes.</p>' : ''}
      <div class="xs-r">${xIds.map(id => { const r = ready(id), n = xm.by[id] || 0; return `<div class="xs-i${r >= n ? ' ok' : ''}"><span class="xs-n">${esc(flvName(xp, id))}</span><span class="xs-c"><b>${r}</b>${n ? `/${n}` : ''}${r > n ? `<small class="xs-x">+${r - n} de más</small>` : ''}</span>
        <span class="flv-s">${xBtn('-', id, '−', 'uno menos de')}${xBtn('+', id, '＋', 'uno más de')}</span></div>`; }).join('')}</div>
      ${xp.flavors.some(f => !xIds.includes(f[0])) ? `<p class="xs-sub xs-ot">¿Hiciste de otro gusto? Tocalo para sumarlo</p><div class="xs-add">${xp.flavors.filter(f => !xIds.includes(f[0])).map(f => xBtn('+', f[0], '＋ ' + esc(f[1]), 'sumar')).join('')}</div>` : ''}
      ${xm.miss ? `<p class="alert">⚠︎ Faltan elegir ${xm.miss} gustos (${Array.from(new Set(xm.orders)).map(esc).join(', ')})</p>` : ''}</section><div class="prod">`);
    if (hasStock) html = html.replace('<div class="prod">', `<section class="box stock-box">${stockHTML(mon, mon < todayS() ? (todayS() > addDays(mon, 6) ? addDays(mon, 6) : todayS()) : addDays(mon, -1), true)}</section><div class="prod">`);
    html += `</div>
      <h3 class="sec-t">🛒 Insumos para esta semana</h3>
      ${shop.length ? `<div class="ptable shop">${shop.map(x => `<div class="pt-r"><span class="pt-n">${esc(x.ing.name)}</span><span>${qtyFmt(Math.round(x.q * 1000) / 1000)} ${esc(x.ing.unit)}</span><span>${money(x.q * num(x.ing.price))}</span></div>`).join('')}</div>` : '<p class="pl-empty">Todavía no hay recetas para preparar esta semana.</p>'}
      <p class="hint">Las cantidades salen de las recetas (pestaña Recetas) y de lo que lleva cada producto (Ajustes → Productos).</p>`;
    $('#view').innerHTML = html;
  }

  /* ----- hoy ----- */
  /* lo que quedó sin tachar de días anteriores (y todavía sirve): se queda en su día */
  function overdue(day, back = 7) {
    const out = [];
    for (let i = back; i >= 1; i--) {
      const d = addDays(day, -i), pp = planFor(d), still = m => Array.from(m.dates).some(x => x >= day);
      const preps = Array.from(pp.preps.entries()).filter(([id, m]) => !isDone(`${d}|p|${id}`) && still(m)).map(([id, m]) => [d, id, m]);
      const makes = Array.from(pp.make.entries()).filter(([id, m]) => !isDone(`${d}|m|${id}`) && still(m)).map(([id, m]) => [d, id, m]);
      // medialunas + facturas comparten fila: si una quedó tachada y la otra no, igual muestro el bloque
      const mlOpen = pp.preps.get('medialunas'); if (mlOpen && still(mlOpen) && !preps.some(x => x[1] === 'medialunas') && (mlOpen.scraps || []).some(sc => !isDone(`${d}|p|medialunas:${sc.pid}`))) preps.push([d, 'medialunas', mlOpen]);
      if (preps.length || makes.length) out.push({ d, preps, makes });
    }
    return out;
  }
  function dayBrief(day) {
    const p = planFor(day);
    const dl = p.deliveries;
    const alerts = [];
    dl.forEach(o => {
      const t = totals(o);
      if (o.status !== 'entregado' && t.due > 0.001) alerts.push(`${o.client}: cobrar ${money(t.due)}`);
      if (!o.pickup && !o.address) alerts.push(`${o.client}: falta el domicilio`);
      const fm = flvMissing(o); if (fm && o.status !== 'entregado') alerts.push(`${o.client}: faltan elegir ${fm} gustos de la Caja de Navidad`);
    });
    const main = prepList(day, p);
    const old = overdue(day);
    const rem = remDue(day);
    const left = Array.from(p.make.keys()).filter(id => !isDone(`${day}|m|${id}`)).length + main.filter(([d, id]) => !isDone(`${d}|p|${id}`)).length + dl.filter(o => o.status !== 'entregado').length + rem.filter(r => !r.done).length;
    const oldN = old.reduce((s, x) => s + x.preps.length + x.makes.length, 0);
    const html = planHTML(day, false, true, main);
    return { p, dl, alerts, left, old, oldN, rem, html: html.trim() ? html : '' };
  }
  function remHTML(day) {
    const due = remDue(day), next = reminders().filter(r => r.day > day && !r.done).sort((a, b) => a.day.localeCompare(b.day));
    return `<div class="rem">
      <h4>📝 Recordatorios</h4>
      ${due.length ? `<div class="pl-list">${due.map(r => `<label class="pl-row rem-r${r.done ? ' done' : ''}"><input type="checkbox" data-rem="${r.id}"${r.done ? ' checked' : ''}>
        <span class="pl-n">${esc(r.text)}${r.day < day ? `<small>del ${esc(dayShort(r.day))}</small>` : ''}</span><button type="button" class="rem-x" data-rem-del="${r.id}" aria-label="Borrar">✕</button></label>`).join('')}</div>` : ''}
      <form class="rem-f" id="rem-f" autocomplete="off"><input name="text" placeholder="Escribí un recordatorio…" maxlength="300"><input name="day" type="date" value="${day}" aria-label="Para qué día"><button class="btn sm primary">Agregar</button></form>
      ${next.length ? `<p class="rem-next">Próximos: ${next.map(r => `<span>${esc(dayShort(r.day))} · ${esc(r.text)} <button type="button" class="rem-x" data-rem-del="${r.id}" aria-label="Borrar">✕</button></span>`).join('')}</p>` : ''}
    </div>`;
  }
  function stockHTML(mon, upto, editable) {
    const rows = Object.keys(STOCK_KIND).map(kind => {
      const s = stockSet(mon, kind), end = addDays(mon, 6);
      const used = stockUsed(mon, kind, end), own = stockOwn(mon, kind), out = stockOut(mon, kind), have = s == null ? null : s - own - out, leftNow = stockLeft(mon, kind, upto), leftEnd = stockLeft(mon, kind, end);
      const name = STOCK_KIND[kind], box = (key, lab, v, ph) => `<label class="st-f"><span>${lab}</span>${editable ? `<input type="number" inputmode="numeric" min="0" data-stock="${mon}|${kind}${key}" value="${v == null ? '' : v}" placeholder="${ph}">` : `<b>${v == null ? '—' : qtyFmt(v)}</b>`}</label>`;
      const info = s == null ? `<small>${editable ? 'Poné cuántas hiciste el lunes, o cuántas te quedan' : 'Sin cargar'} · pedidas esta semana: ${qtyFmt(used)}</small>`
        : `<small>${own > 0 ? `Para vos o regalos: <b>${qtyFmt(own)}</b> · ` : own < 0 ? `Tenés ${qtyFmt(-own)} más de las que anotaste · ` : ''}Pedidas en la semana: ${qtyFmt(used)}, faltan entregar ${qtyFmt(used - out)}<br>${upto >= mon && upto < end ? `Después de hoy quedan <b>${qtyFmt(leftNow)}</b> · ` : ''}${leftEnd < 0 ? `<b class="neg">Te faltan ${qtyFmt(-leftEnd)} para los pedidos</b>` : `Libres para vender: <b>${qtyFmt(leftEnd)}</b>`}</small>`;
      return `<div class="st-r"><span class="st-k">${kind === 'ml' ? '🥐' : '🥮'} ${name[0].toUpperCase() + name.slice(1)}</span><div class="st-fs">${box('', 'Hice', s, lastStock(mon, kind))}${box('|hay', 'Me quedan ahora', have, '')}</div>${info}</div>`;
    }).join('');
    return `<div class="stock"><h4>📦 Stock de la semana (lo que hiciste el lunes)</h4>${rows}${editable ? '<p class="hint left">¿Comiste o regalaste? Corregí “Me quedan ahora”: contá todas las que tenés, menos las de pedidos ya listos. La diferencia no se cuenta para vender.</p>' : ''}</div>`;
  }
  function briefText(day) {
    const x = dayBrief(day), p = x.p, lines = [`amélie · ${dayLong(day)}`];
    if (x.rem.filter(r => !r.done).length) { lines.push('', 'RECORDATORIOS'); x.rem.filter(r => !r.done).forEach(r => lines.push(`• ${r.text}${r.day < day ? ' (del ' + dayShort(r.day) + ')' : ''}`)); }
    if (x.alerts.length) { lines.push('', 'ATENCIÓN'); x.alerts.forEach(a => lines.push('• ' + a)); }
    if (p.deliveries.length) { lines.push('', 'ENTREGAS'); p.deliveries.forEach(o => lines.push(`• ${o.time || '--:--'} ${o.client}${o.address ? ' — ' + o.address : o.pickup ? ' — retira' : ''}: ${itemsText(o)}`)); }
    const mk = m => { lines.push(`• ${qtyFmt(m.qty)} ${m.name}`); (m.boxes || []).forEach(b => b.list.forEach(t => lines.push(`  ${b.client}: ${t}`))); };
    if (p.make.size) { lines.push('', 'ARMAR / HORNEAR'); p.make.forEach(mk); }
    const pr = (m, d) => { const pp = prep(m.pid); if (isAsk(pp)) return lines.push(`• ¿Tenés ${pp.name.toLowerCase()}?`); const b = batchText(m); if (m.qty) lines.push(`• ${qtyFmt(m.qty)} ${m.unit} ${m.name}${b && !stockNote(m, 'ml') ? ' (' + b + ')' : ''}${d ? ' — quedó del ' + dayShort(d) : ''}`); (m.scraps || []).forEach(sc => lines.push(`  ${m.qty ? '＋ ' : '• '}${qtyFmt(sc.qty)} ${sc.name.toLowerCase()}`)); };
    if (p.preps.size) { lines.push('', 'PREPARAR HOY'); p.preps.forEach(m => pr(m)); }
    if (x.old.length) { lines.push('', 'QUEDÓ DE DÍAS ANTERIORES'); x.old.forEach(o => { o.preps.forEach(([d, , m]) => pr(m, d)); o.makes.forEach(([d, , m]) => lines.push(`• ${qtyFmt(m.qty)} ${m.name} — quedó del ${dayShort(d)}`)); }); }
    const mon = mondayOf(day), st = Object.keys(STOCK_KIND).filter(k => stockSet(mon, k) != null);
    if (st.length) { lines.push('', 'STOCK'); st.forEach(k => lines.push(`• ${STOCK_KIND[k]}: después de hoy quedan ${qtyFmt(stockLeft(mon, k, day))}, al domingo ${qtyFmt(stockLeft(mon, k, addDays(mon, 6)))}`)); }
    if (lines.length === 1) lines.push('', 'Nada para hoy ✨');
    return lines.join('\n');
  }
  function renderToday() {
    const t = todayS(), x = dayBrief(t), mon = mondayOf(t);
    const showStock = live().some(o => o.status !== 'cancelado' && o.date >= mon && o.date <= addDays(mon, 6) && o.items.some(l => stockOfLine(l, 'ml') || stockOfLine(l, 'fa'))) || Object.keys(STOCK_KIND).some(k => stockSet(mon, k) != null);
    $('#view').innerHTML = `<div class="briefs one">
      <section class="brief today">
        <div class="br-h"><div><span class="br-k">Hoy</span><h2>${dayLong(t)}</h2></div>
          <div class="br-stats"><span><b>${x.dl.length}</b> ${x.dl.length === 1 ? 'entrega' : 'entregas'}</span><span><b>${x.left}</b> pendientes</span></div></div>
        ${x.alerts.length ? `<div class="alerts">${x.alerts.map(s => `<p class="alert">⚠︎ ${esc(s)}</p>`).join('')}</div>` : ''}
        ${remHTML(t)}
        ${x.html || '<p class="pl-empty">Nada para preparar ni entregar hoy ✨</p>'}
        ${showStock ? stockHTML(mon, t, true) : ''}
        <div class="br-f"><button class="btn sm" data-share="${t}">Compartir resumen</button><button class="btn sm" data-goto-day="${t}">Ver en la semana</button></div>
      </section>
      ${x.old.length ? `<section class="brief late">
        <div class="br-h"><div><span class="br-k">Quedó sin tachar</span><h2>De días anteriores</h2></div><div class="br-stats"><span><b>${x.oldN}</b> pendientes</span></div></div>
        ${x.old.map(o => `<h4>${esc(dayLong(o.d))}</h4><div class="pl-list">${prepRowsL(o.preps)}${makeRowsL(o.makes)}</div>`).join('')}
        <p class="hint left">Si ya lo hiciste, tachalo y desaparece. Se queda en su día para que no se mezcle con lo de hoy.</p>
      </section>` : ''}
    </div>
    <p class="hint">Tachá lo que vas haciendo. Lo que te quede sin tachar te aparece aparte, en su día.</p>`;
  }

  /* ----- números ----- */
  function renderNum() {
    let from, to;
    if (APP.numMode === 'month') { const m = parseD(addDays(APP.week, 3)); from = ymd(new Date(m.getFullYear(), m.getMonth(), 1)); to = ymd(new Date(m.getFullYear(), m.getMonth() + 1, 0)); }
    else { from = APP.week; to = addDays(APP.week, 6); }
    const os = live().filter(o => o.date >= from && o.date <= to && o.status !== 'cancelado');
    const s = { t: 0, c: 0, p: 0, d: 0, paid: 0 }, byPay = {};
    const byP = new Map(); let noCost = new Set();
    for (const o of os) {
      const x = totals(o); s.t += x.total; s.c += x.cost; s.p += x.profit; s.d += x.due; s.paid += x.paid; if (x.paid > 0) { const k = o.payMethod || 'sin'; byPay[k] = (byPay[k] || 0) + x.paid; }
      for (const l of o.items) {
        const p = l.pid && prod(l.pid); const k = p ? p.id : 'free:' + l.name;
        const m = byP.get(k) || { name: p ? p.name : l.name, q: 0, rev: 0, cost: 0 };
        m.q += num(l.qty); m.rev += num(l.price) * num(l.qty); m.cost += lineCost(l); byP.set(k, m);
        if (p && (productCost(p) === 0 || missing(p).length)) noCost.add(p.name);
      }
    }
    const oldDebt = live().filter(o => o.status !== 'cancelado' && o.date < from && totals(o).due > 0.001).sort((a, b) => a.date.localeCompare(b.date));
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
        <button type="button" class="tile warn${APP.payOpen === 'debe' ? ' on' : ''}" data-paylist="debe"><span>A cobrar ▾</span><b>${money(s.d)}</b>${oldDebt.length ? `<small>+ ${money(oldDebt.reduce((a, o) => a + totals(o).due, 0))} de antes</small>` : ''}</button>
      </div>
      ${Object.keys(byPay).length ? `<div class="paysum">${Object.entries(byPay).sort((a, b) => b[1] - a[1]).map(([k, v]) => `<button type="button" class="${APP.payOpen === k ? 'on' : ''}" data-paylist="${k}">${k === 'sin' ? 'Sin indicar' : PAY[k]} <b>${money(v)}</b> ▾</button>`).join('')}</div>` : ''}
      ${payListHTML(os, oldDebt)}
      ${noCost.size ? `<p class="note">⚠︎ Costo incompleto (falta alguna receta): ${Array.from(noCost).map(esc).join(', ')}. La ganancia va a dar más alta de lo real hasta que cargues esas recetas en <a href="#" data-goto="rec">Recetas</a>.</p>` : ''}
      <h3 class="sec-t">Por producto</h3>
      ${list.length ? `<div class="ptable">
        <div class="pt-h"><span>Producto</span><span>Cant.</span><span>Ventas</span><span>Ganancia</span></div>
        ${list.map(x => `<div class="pt-r" title="${esc(x.name)}: ventas ${money(x.rev)}, costo ${money(x.cost)}, ganancia ${money(x.rev - x.cost)}">
          <span class="pt-n">${esc(x.name)}<i class="bar"><i style="width:${(x.rev / max * 100).toFixed(1)}%"></i></i></span>
          <span>${qtyFmt(x.q)}</span><span>${money(x.rev)}</span><span>${money(x.rev - x.cost)}</span></div>`).join('')}
      </div>` : '<p class="pl-empty">Todavía no hay pedidos en este período.</p>'}`;
  }

  /* lista de quién pagó con cada medio, o quién debe */
  function payListHTML(os, oldDebt) {
    const k = APP.payOpen; if (!k) return '';
    const row = (o, v, extra) => `<button type="button" class="pay-r" data-oid="${o.id}"><span class="pay-d">${esc(dayShort(o.date))}</span><span class="pay-n">${esc(o.client || 'Sin nombre')}<small>${esc(itemsText(o))}</small></span><span class="pay-v">${money(v)}${extra ? `<small>${extra}</small>` : ''}</span></button>`;
    if (k === 'debe') {
      const due = os.filter(o => totals(o).due > 0.001).sort((a, b) => a.date.localeCompare(b.date));
      const st = o => { const x = totals(o); return [x.paid > 0 ? 'pagó ' + money(x.paid) : '', o.status === 'entregado' ? 'ya entregado' : o.date < todayS() ? 'ya pasó' : ''].filter(Boolean).join(' · '); };
      return `<div class="paylist"><h4>Deben · este período</h4>${due.length ? due.map(o => row(o, totals(o).due, st(o))).join('') : '<p class="pl-empty">Nadie debe nada en este período ✨</p>'}
        ${oldDebt.length ? `<h4>Deben · de antes</h4>${oldDebt.map(o => row(o, totals(o).due, st(o))).join('')}` : ''}</div>`;
    }
    const list = os.filter(o => totals(o).paid > 0 && (o.payMethod || 'sin') === k).sort((a, b) => a.date.localeCompare(b.date));
    return `<div class="paylist"><h4>${k === 'sin' ? 'Pagaron sin indicar cómo' : 'Pagaron con ' + PAY[k].replace(/^\S+ /, '')}</h4>${list.map(o => { const x = totals(o); return row(o, x.paid, x.due > 0.001 ? 'seña · debe ' + money(x.due) : ''); }).join('')}</div>`;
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
  function openOrder(id, day, preset) {
    const o = id && D().orders.find(x => x.id === id);
    draft = o ? JSON.parse(JSON.stringify(o)) : { id: uid(), client: '', phone: '', address: '', pickup: false, date: day || todayS(), time: '', items: [], ship: 0, disc: 0, paid: false, deposit: 0, status: 'pedido', notes: '', created: now() };
    if (preset && !o) Object.assign(draft, { client: preset.name, phone: preset.phone || '', address: preset.address || '', clientId: preset.id, dist: preset.dist && preset.dist.q === preset.address ? preset.dist : undefined });
    const cl = clients().map(c => c.name).sort((a, b) => a.localeCompare(b));
    openSheet(`
      <div class="sh-h"><h2>${o ? 'Pedido' : 'Nuevo pedido'}</h2><button class="x" data-close aria-label="Cerrar">✕</button></div>
      <form class="sh-b" id="of" autocomplete="off">
        <div class="paste" id="paste"><button type="button" class="btn paste-btn" id="paste-open">📋 Pegar mensaje del cliente</button>
          <div id="paste-box" hidden><textarea id="paste-text" rows="5" placeholder="Pegá acá el mensaje (WhatsApp, Instagram…). Ej:&#10;Hola! Soy Lucía&#10;Para el sábado a las 10&#10;2 docenas de medialunas y un lemon pie&#10;Via Roma 3&#10;+39 333 1234567"></textarea>
          <div class="paste-act"><button type="button" class="btn primary" id="paste-go">Completar pedido</button><button type="button" class="btn" id="paste-cancel">Cancelar</button></div></div>
          <p class="paste-res" id="paste-res" hidden></p></div>
        <label class="f"><span>Cliente</span><input name="client" list="clients" value="${esc(draft.client)}" placeholder="Nombre (elegí de tus clientes o escribí uno nuevo)" required><small class="f-sub" id="cli-hint"></small></label>
        <datalist id="clients">${cl.map(c => `<option value="${esc(c)}">`).join('')}</datalist>
        <div class="row2">
          <label class="f"><span>Teléfono</span><input name="phone" type="tel" value="${esc(draft.phone)}" placeholder="+39 …"></label>
          <label class="f"><span>Hora</span><input name="time" type="time" value="${esc(draft.time)}"></label>
        </div>
        <label class="f"><span>Fecha de entrega</span>
          <div class="date-row"><button type="button" class="btn sq" data-dd="-1">‹</button><input name="date" type="date" value="${draft.date}" required><button type="button" class="btn sq" data-dd="1">›</button></div>
          <small class="f-sub" id="date-lbl">${dayLong(draft.date)}</small></label>
        <div class="seg small" id="pick"><button type="button" data-pk="0" class="${draft.pickup ? '' : 'on'}">📍 Envío</button><button type="button" data-pk="1" class="${draft.pickup ? 'on' : ''}">🏠 Retira</button></div>
        <label class="f" id="addr-f"><span>${draft.pickup ? 'Dónde retira (opcional)' : 'Domicilio'}</span><input name="address" value="${esc(draft.address)}" placeholder="Calle y número (ciudad solo si no es Reggio)"><small class="f-sub dist" id="dist"></small></label>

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
        <div class="f"><span>Paga con</span>
          <div class="seg small" id="paym">${Object.entries(PAY).map(([k, v]) => `<button type="button" data-pm="${k}" class="${draft.payMethod === k ? 'on' : ''}">${v}</button>`).join('')}</div></div>
        <label class="f"><span>Notas</span><textarea name="notes" rows="2" placeholder="Alergias, dedicatoria, cómo entregar…">${esc(draft.notes)}</textarea></label>
        <div class="tot" id="tot"></div>
        <div class="cost-det" id="cost-det" hidden></div>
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
      showDist();
      renderTotals();
    };
    f.addEventListener('input', sync2);
    const fillFromClient = force => {
      const c = clientByName(f.client.value); if (!c) return false;
      if (c.phone && (force || !f.phone.value)) f.phone.value = c.phone;
      if (c.address && (force || !f.address.value)) { f.address.value = c.address; if (c.dist && c.dist.q === c.address) draft.dist = c.dist; }
      if (c.notes && !f.notes.value && !draft.notes) f.notes.value = c.notes;
      draft.clientId = c.id; sync2(); runDist();
      const t = $('#cli-hint'); if (t) { const n = ordersOf(c).filter(o => o.id !== draft.id).length; t.textContent = n ? `Ya es cliente · ${n} ${n === 1 ? 'pedido anterior' : 'pedidos anteriores'}` : 'Ya es cliente'; }
      return true;
    };
    f.addEventListener('change', e => {
      if (e.target.name === 'client') {
        fillFromClient(false);
      }
    });
    const showDist = () => {
      const el = $('#dist'); if (!el) return;
      if (draft.pickup || !draft.address) { el.textContent = ''; return; }
      const d = draft.dist;
      el.innerHTML = d && d.q === draft.address ? (d.err ? '⚠︎ ' + esc(d.err) : `🚗 <b>${qtyFmt(d.km)} km</b>${d.min ? ' · ' + Math.round(d.min) + ' min' : ''} desde amélie${d.road ? '' : ' (en línea recta)'}<br><span class="dist-where">${streetMatches(draft.address, d.label) ? 'Encontré: ' : '⚠︎ Revisá, encontré: '}${esc(d.label || '')}</span>`) : '<span class="dist-where">Calculo la distancia al salir del campo…</span>';
    };
    const runDist = async () => {
      if (draft.pickup || !draft.address || (draft.dist && draft.dist.q === draft.address)) return showDist();
      const q = draft.address; $('#dist').innerHTML = '<span class="dist-where">Buscando la dirección…</span>';
      const r = await distanceTo(q); if (draft.address !== q) return;
      draft.dist = { ...r, q }; showDist(); if (D().orders.includes(draft)) { draft.updated = now(); changed(); renderView(); }
    };
    f.address.addEventListener('change', runDist);
    const pbox = $('#paste-box'), pres = $('#paste-res');
    $('#paste-open').onclick = async () => { pbox.hidden = false; $('#paste-open').hidden = true; const ta = $('#paste-text'); try { const c = navigator.clipboard && navigator.clipboard.readText ? await navigator.clipboard.readText() : ''; if (c && c.length > 8 && !ta.value) ta.value = c; } catch (e) { } ta.focus(); };
    $('#paste-cancel').onclick = () => { pbox.hidden = true; $('#paste-open').hidden = false; };
    $('#paste-go').onclick = () => {
      const r = parseMessage($('#paste-text').value); const got = [], miss = [];
      if (r.client) { f.client.value = r.client; got.push('nombre'); } else if (!f.client.value) miss.push('nombre');
      if (r.phone) { f.phone.value = r.phone; got.push('teléfono'); }
      if (r.date) { f.date.value = r.date; got.push('fecha (' + dayShort(r.date) + ')'); } else miss.push('fecha');
      if (r.time) { f.time.value = r.time; got.push('hora'); }
      if (r.pickup) { draft.pickup = true; $$('#pick button').forEach(b => b.classList.toggle('on', b.dataset.pk === '1')); $('#addr-f span').textContent = 'Dónde retira (opcional)'; got.push('retira'); }
      if (r.address) { f.address.value = r.address; got.push('dirección'); } else if (!r.pickup && !f.address.value) miss.push('dirección');
      r.items.forEach(x => {
        const p = prod(x.pid); let e = !x.flavors && draft.items.find(l => l.pid === p.id);
        if (e) e.qty = num(e.qty) + x.qty; else { e = { pid: p.id, name: p.name, qty: x.qty, price: p.price }; draft.items.push(e); }
        if (x.flavors) { e.flavors = e.flavors || {}; Object.entries(x.flavors).forEach(([k, n]) => e.flavors[k] = num(e.flavors[k]) + n); }
      });
      if (r.items.some(x => x.flavors)) got.push('gustos de la caja');
      if (r.items.length) got.push(r.items.length + (r.items.length === 1 ? ' producto' : ' productos')); else miss.push('productos');
      if (r.notes.length) { f.notes.value = (f.notes.value ? f.notes.value + '\n' : '') + r.notes.join('\n'); got.push('notas'); }
      if (clientByName(f.client.value)) { fillFromClient(false); got.push('datos de cliente'); const k = miss.indexOf('dirección'); if (k >= 0 && f.address.value) miss.splice(k, 1); }
      sync2(); renderLines(); runDist();
      pbox.hidden = true; $('#paste-open').hidden = false; $('#paste-open').textContent = '📋 Pegar otro mensaje';
      pres.hidden = false; pres.innerHTML = '✓ Entendí: ' + esc(got.join(', ') || 'nada') + (miss.length ? '<br><b>Falta o no entendí: ' + esc(miss.join(', ')) + '</b>. Completalo a mano.' : '') + '<br><small>Revisá todo antes de guardar.</small>';
    };
    f.address.addEventListener('blur', runDist);
    f.addEventListener('submit', e => { e.preventDefault(); saveOrder(); });
    f.addEventListener('click', e => {
      const dd = e.target.closest('[data-dd]'); if (dd) { f.date.value = addDays(f.date.value || draft.date, +dd.dataset.dd); sync2(); }
      const pm = e.target.closest('[data-pm]'); if (pm) { draft.payMethod = draft.payMethod === pm.dataset.pm ? '' : pm.dataset.pm; $$('#paym button').forEach(b => b.classList.toggle('on', b.dataset.pm === draft.payMethod)); }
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
        ${flvHTML(l)}
      </div>`).join('') : '<p class="ln-empty">Elegí productos abajo.</p>';
    box.oninput = e => {
      const row = e.target.closest('.ln'), k = e.target.dataset.k; if (!row || !k) return;
      const l = draft.items[+row.dataset.i];
      l[k] = k === 'name' ? e.target.value : num(e.target.value);
      $('.ln-t', row).textContent = money(num(l.price) * num(l.qty)); renderTotals();
      const fh = $('.flv-h b', row); if (fh) { const p = prod(l.pid); fh.textContent = `${flvSum(l)}/${flvNeed(l, p)}`; fh.classList.toggle('ok', flvSum(l) === flvNeed(l, p)); }
    };
    box.onclick = e => {
      const row = e.target.closest('.ln'); if (!row) return; const i = +row.dataset.i;
      const q = e.target.closest('[data-q]');
      if (q) { draft.items[i].qty = Math.max(0, num(draft.items[i].qty) + +q.dataset.q); if (!draft.items[i].qty) draft.items.splice(i, 1); renderLines(); }
      if (e.target.closest('[data-rm]')) { draft.items.splice(i, 1); renderLines(); }
      const l = draft.items[i], p = l && l.pid && prod(l.pid);
      if (!p || !p.flavors) return;
      const fb = e.target.closest('[data-fl]'), need = flvNeed(l, p);
      if (fb) {
        l.flavors = l.flavors || {}; const id = fb.dataset.fl.slice(1), up = fb.dataset.fl[0] === '+';
        if (up && flvSum(l) >= need) { toast(`Ya elegiste los ${need} alfajores${num(l.qty) > 1 ? ' de las ' + qtyFmt(l.qty) + ' cajas' : ''}`); return; }
        l.flavors[id] = Math.max(0, num(l.flavors[id]) + (up ? 1 : -1)); if (!l.flavors[id]) delete l.flavors[id];
        renderLines();
      }
      if (e.target.closest('[data-fl-classic]')) {
        l.flavors = l.flavors || {}; let left = need - flvSum(l), k = 0;
        if (left <= 0) { toast('La caja ya está completa'); return; }
        const cl = p.classic && p.classic.length ? p.classic : p.flavors.map(x => x[0]);
        while (left > 0) { const id = cl[k++ % cl.length]; l.flavors[id] = num(l.flavors[id]) + 1; left--; }
        renderLines();
      }
      if (e.target.closest('[data-fl-clear]')) { l.flavors = {}; renderLines(); }
    };
    renderTotals();
  }
  function flvHTML(l) {
    const p = l.pid && prod(l.pid); if (!p || !p.flavors || !p.box) return '';
    const need = flvNeed(l, p), got = flvSum(l), fl = l.flavors || {};
    return `<div class="flv">
      <div class="flv-h"><span>Gustos <b class="${got === need ? 'ok' : ''}">${got}/${need}</b></span>
        <button type="button" class="mini" data-fl-classic>${got ? 'Completar con la clásica' : 'Caja clásica'}</button>
        ${got ? '<button type="button" class="mini ghostb" data-fl-clear>Vaciar</button>' : ''}</div>
      <div class="flv-g">${p.flavors.map(([id, name]) => `<div class="flv-c${fl[id] ? ' on' : ''}"><span>${esc(name)}</span>
        <div class="flv-s"><button type="button" data-fl="-${id}" aria-label="menos">−</button><b>${fl[id] || 0}</b><button type="button" data-fl="+${id}" aria-label="más">＋</button></div></div>`).join('')}</div>
      ${num(l.qty) >= 2 && got ? `<div class="flv-boxes"><b>Cómo armar cada caja</b>${boxLines(l, p).map(x => `<span>${esc(x)}</span>`).join('')}</div>` : ''}
    </div>`;
  }
  /* desglose de costos: de dónde sale cada número */
  const qU = (q, u) => `${qtyFmt(Math.round(q * 1000) / 1000)} ${u}`;
  function partLines(p, mult, l) {
    const out = [];
    (p.parts || []).forEach(([id, q]) => {
      const n = num(q) * mult, pr = prep(id), ig = !pr && ing(id);
      if (byFlv(p, id)) {
        const got = flvPicked(p, l), rest = n - got.reduce((a, x) => a + x.n, 0), av = flvAvg(p);
        got.forEach(x => out.push({ t: `${qtyFmt(x.n)} ${x.name}`, d: `${moneyU(x.c)} cada uno`, c: x.c * x.n }));
        if (rest > 0) out.push({ t: `${qtyFmt(rest)} alfajores${l ? ' sin elegir gusto' : ''}`, d: `promedio de la caja clásica: ${moneyU(av)} cada uno`, c: av * rest });
        return;
      }
      if (pr) {
        const uc = recipeUnitCost(pr);
        let how;
        if ((pr.items || []).length) { const b = recipeBatch(pr); how = `tanda ${money(b.total)} (insumos ${money(b.sub)} + gastos ${Math.round(GS() * 100)}% ${money(b.gs)}${b.labor ? ' + mano de obra ' + money(b.labor) : ''}) ÷ ${qtyFmt(num(pr.yield) || 1)} ${pr.unit} = ${moneyU(uc)} c/u`; }
        else how = uc ? `costo cargado a mano: ${moneyU(uc)} por ${sing(pr.unit)}` : '⚠︎ sin costo: falta la receta';
        out.push({ t: `${qU(n, pr.unit)} de ${pr.name}`, d: how, c: uc * n });
      } else if (ig) {
        const c = num(ig.price) * n * (1 + GS());
        out.push({ t: `${ingQty(id, n)} de ${ig.name}`, d: `${money(ig.price)} por ${ig.unit} + ${Math.round(GS() * 100)}% gastos`, c });
      }
    });
    if (scrapCost(p)) { const pr = prep(p.scraps.prep), f = num(p.scraps.cost); out.push({ t: `Masa de ${pr.name.replace(/^masa de /i, '')} (recorte${p.scraps.g ? ', ' + p.scraps.g : ''})`, d: `${qtyFmt(f)} de la masa de una ${sing(pr.unit)} × ${moneyU(recipeUnitCost(pr))}${mult !== 1 ? ' × ' + qtyFmt(mult) : ''}`, c: scrapCost(p) * mult }); }
    if (num(p.extra)) out.push({ t: 'Otros costos', d: 'cargado en el producto', c: num(p.extra) * mult });
    return out;
  }
  const lineRowsHTML = rows => rows.map(r => `<div class="cd-r"><span>${esc(r.t)}<small>${esc(r.d)}</small></span><b>${moneyU(r.c)}</b></div>`).join('');
  function orderCostHTML(o) {
    const t = totals(o); let h = '';
    o.items.forEach(l => {
      const p = l.pid && prod(l.pid);
      if (p) h += `<div class="cd-g"><div class="cd-h"><b>${qtyFmt(l.qty)} × ${esc(p.name)}</b><b>${money(lineCost(l))}</b></div>${lineRowsHTML(partLines(p, num(l.qty), l))}</div>`;
      else h += `<div class="cd-g"><div class="cd-h"><b>${qtyFmt(l.qty)} × ${esc(l.name)}</b><b>${money(lineCost(l))}</b></div><div class="cd-r"><span>costo cargado a mano<small>${money(l.cost || 0)} c/u</small></span><b></b></div></div>`;
    });
    if (t.boxes) { const bi = ing('i-caja-ml'), pz = o.items.reduce((s2, l) => { const p = l.pid && prod(l.pid); return s2 + (p ? num(p.mlBox) * num(l.qty) : 0); }, 0);
      h += `<div class="cd-g"><div class="cd-h"><b>${t.boxes} ${t.boxes === 1 ? 'caja' : 'cajas'} de medialunas</b><b>${money(t.boxes * num(bi && bi.price))}</b></div><div class="cd-r"><span>${qtyFmt(pz)} piezas, hasta 12 por caja<small>${money(bi && bi.price)} cada caja</small></span><b></b></div></div>`; }
    return h + `<div class="cd-tot"><span>Costo total</span><b>${money(t.cost)}</b></div>`;
  }
  function renderTotals() {
    const t = totals(draft);
    const open = $('#cost-det') && !$('#cost-det').hidden;
    $('#tot').innerHTML = `<div><span>Total</span><b>${money(t.total)}</b></div><div class="cd-btn" id="cd-btn" role="button" title="Ver desglose"><span>Costo ▾${t.boxes ? ` <small>(${t.boxes} ${t.boxes === 1 ? "caja" : "cajas"})</small>` : ""}</span><b>${money(t.cost)}</b></div><div class="g"><span>Ganancia</span><b>${money(t.profit)}</b></div><div class="${t.due > 0.001 ? 'd' : ''}"><span>A cobrar</span><b>${money(t.due)}</b></div>`;
    const cd = $('#cost-det'); if (cd) { cd.hidden = !open; if (open) cd.innerHTML = orderCostHTML(draft); }
    $('#cd-btn').onclick = () => { const c = $('#cost-det'); c.hidden = !c.hidden; if (!c.hidden) c.innerHTML = orderCostHTML(draft); };
  }
  function saveOrder() {
    const f = $('#of');
    draft.items = draft.items.filter(l => num(l.qty) > 0 && (l.pid || l.name.trim()));
    if (!f.client.value.trim()) { f.client.focus(); f.client.classList.add('bad'); return; }
    draft.updated = now();
    upsertClient(draft);
    const i = D().orders.findIndex(x => x.id === draft.id);
    if (i >= 0) D().orders[i] = draft; else D().orders.push(draft);
    const wk = mondayOf(draft.date), moved = wk !== APP.week;
    changed(); closeSheet();
    if (moved && APP.view === 'week') { APP.week = wk; }
    renderView();
    const fm = flvMissing(draft);
    toast((moved ? `Guardado · ${dayShort(draft.date)}` : 'Pedido guardado') + (fm ? ` · faltan elegir ${fm} gustos` : ''));
  }

  /* ----- producto ----- */
  function openProduct(id) {
    const p = id ? JSON.parse(JSON.stringify(prod(id))) : { id: 'p-' + uid(), cat: 'Otros', name: '', unit: 'unidad', price: 0, extra: 0, lead: 0, parts: [] };
    const cats = Array.from(new Set(D().products.map(x => x.cat)));
    const prepOpts = sel => `<optgroup label="Recetas">${D().preps.map(x => `<option value="${x.id}"${x.id === sel ? ' selected' : ''}>${esc(x.name)} (${esc(x.unit)})</option>`).join('')}</optgroup><optgroup label="Insumos">${D().ingredients.map(x => `<option value="${x.id}"${x.id === sel ? ' selected' : ''}>${esc(x.name)} (${esc(x.unit)})</option>`).join('')}</optgroup>`;
    const drawCost = () => {
      const tmp = { ...p, price: num($('#pf').price.value), extra: num($('#pf').extra.value) };
      const c = productCost(tmp);
      $('#pcd').innerHTML = `<h4 class="r-h4">De dónde sale el costo</h4>${lineRowsHTML(partLines(tmp, 1))}${tmp.mlBox ? `<div class="cd-r"><span>Caja de medialunas<small>se suma en cada pedido: ${money((ing('i-caja-ml') || {}).price)} cada 12 piezas</small></span><b></b></div>` : ''}<div class="cd-tot"><span>Costo por ${esc(p.unit || 'unidad')}</span><b>${money(c)}</b></div>`;
      $('#pcost').innerHTML = `Costo por ${esc(p.unit || 'unidad')}: <b>${money(c)}</b> · ganancia <b>${money(tmp.price - c)}</b>${tmp.price ? ` (${Math.round((tmp.price - c) / tmp.price * 100)}%)` : ''}`;
    };
    const draw = () => {
      $('#parts').innerHTML = p.parts.map(([pid, q], i) => `<div class="part" data-i="${i}"><select data-k="0">${prepOpts(pid)}</select><input data-k="1" inputmode="decimal" value="${q}"><span class="u">${esc(partUnit(pid))}</span><button type="button" class="ln-x" data-rm>✕</button></div>`).join('') || '<p class="ln-empty">No lleva recetas ni insumos.</p>';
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
        <label class="f"><span>Va en caja de medialunas <small>(cuántas cuenta cada unidad; 0 = no)</small></span><input name="mlBox" inputmode="decimal" value="${p.mlBox || 0}"></label>
        <label class="f"><span>Se arma / hornea</span><select name="lead">${[0, 1, 2, 3].map(n => `<option value="${n}"${num(p.lead) === n ? ' selected' : ''}>${n ? n + (n === 1 ? ' día antes' : ' días antes') : 'el mismo día'} de la entrega</option>`).join('')}</select></label>
        <div class="f"><span>Lleva (por cada ${esc(p.unit || 'unidad')})</span><div id="parts"></div>
          <button type="button" class="btn sm" id="addpart">＋ Receta o insumo</button></div>
        ${p.flavors && p.flavorCost ? `<div class="f"><span>Costo de cada gusto € <small>(por alfajor)</small></span><div class="fc-g">${p.flavors.map(([fid, nm]) => `<label><span>${esc(nm)}</span><input data-fc="${fid}" inputmode="decimal" value="${num(p.flavorCost[fid])}"></label>`).join('')}</div></div>` : ''}
        <p class="pcost" id="pcost"></p><div class="cost-det" id="pcd"></div>
      </form>
      <div class="sh-f">${id ? '<button class="btn danger" id="p-del">Eliminar</button>' : ''}<button class="btn primary" id="p-save">Guardar</button></div>`);
    const f = $('#pf');
    f.oninput = e => {
      const row = e.target.closest('.part');
      if (row && e.target.dataset.k === '1') p.parts[+row.dataset.i][1] = num(e.target.value);
      if (e.target.dataset.fc) p.flavorCost[e.target.dataset.fc] = num(e.target.value);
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
      Object.assign(p, { name: f.name.value.trim(), cat: f.cat.value.trim() || 'Otros', unit: f.unit.value.trim() || 'unidad', price: num(f.price.value), extra: num(f.extra.value), lead: num(f.lead.value), mlBox: num(f.mlBox.value) });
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

  /* ----- recetas ----- */
  const SING = { medialunas: 'medialuna', alfajores: 'alfajor', tortas: 'torta', porciones: 'porción', tapas: 'tapa', potes: 'pote', facturas: 'factura', unidades: 'unidad', bases: 'base' };
  const sing = u => SING[u] || u;
  const pct = n => Math.round(num(n) * 100) + '%';
  const missing = p => (p.parts || []).map(([id]) => prep(id)).filter(pr => pr && !recipeUnitCost(pr)).map(pr => pr.name);
  const moneyU = n => n > 0 && n < 0.1 ? '€' + n.toLocaleString('es-AR', { maximumFractionDigits: 4 }) : money(n);
  const markupOf = pr => pr && pr.markup != null && pr.markup !== '' ? num(pr.markup) : num(D().settings.markup);

  function renderRecipes() {
    const st = D().settings;
    const list = D().preps.slice().sort((a, b) => a.name.localeCompare(b.name));
    const card = p => {
      const has = (p.items || []).length, b = recipeBatch(p), u = recipeUnitCost(p);
      return `<button class="rcard" data-recipe="${p.id}">
        <span class="rc-n">${esc(p.name)}<small>${has ? `rinde ${qtyFmt(p.yield)} ${esc(num(p.yield) === 1 ? sing(p.unit) : p.unit)} · tanda ${money(b.total)}` : (num(p.cost) ? 'costo cargado a mano' : 'falta cargar la receta')}</small></span>
        <span class="rc-c">${u ? moneyU(u) : '—'}<small>por ${esc(sing(p.unit))}</small></span></button>`;
    };
    const miss = Array.from(new Set(D().products.flatMap(missing)));
    const rows = D().products.map(p => {
      const c = productCost(p), g = num(p.price) - c, sug = c * (1 + num(st.markup));
      return `<button class="pt-r prow" data-prod="${p.id}"><span class="pt-n">${esc(p.name)}</span><span>${money(p.price)}</span><span>${c ? money(c) + (missing(p).length ? '*' : '') : '—'}</span><span class="${g < 0 ? 'neg' : ''}">${c && !missing(p).length ? Math.round(g / (num(p.price) || 1) * 100) + '%' : '—'}</span></button>`;
    }).join('');
    $('#view').innerHTML = `
      <div class="rec">
        <section class="box"><div class="box-h"><h3>Recetas</h3><button class="btn sm" data-newrecipe>＋ Receta</button></div>
          <div class="rlist">${list.map(card).join('')}</div>
        </section>
        <section class="box"><h3>Costo de cada producto</h3>
          <p class="hint left">Sale de las recetas + ${pct(st.gs)} de gastos indirectos. Tocá un producto para cambiar qué lleva.</p>
          <div class="ptable flat"><div class="pt-h"><span>Producto</span><span>Precio</span><span>Costo</span><span>Margen</span></div>${rows}</div>${miss.length ? `<p class="note">* Costo incompleto: faltan cargar las recetas de ${miss.map(esc).join(', ')}.</p>` : ''}
        </section>
        <section class="box"><div class="box-h"><h3>Precios de insumos</h3><button class="btn sm" data-newing>＋ Insumo</button></div>
          <p class="hint left">Cambiás un precio y se recalculan todas las recetas.</p>
          <div class="ilist">${D().ingredients.slice().sort((a, b) => a.name.localeCompare(b.name)).map(i => `
            <div class="irow"><button class="i-n" data-ingedit="${i.id}">${esc(i.name)}</button>
              <label class="i-p">€<input data-ing="${i.id}" inputmode="decimal" value="${num(i.price) || ''}" placeholder="0"><span>/ ${esc(i.unit)}</span></label></div>`).join('')}</div>
        </section>
        <section class="box"><h3>Cálculo</h3>
          <div class="row2">
            <label class="f"><span>Gastos indirectos %</span><input data-setting="gs" inputmode="decimal" value="${Math.round(num(st.gs) * 100)}"></label>
            <label class="f"><span>Ganancia buscada %</span><input data-setting="markup" inputmode="decimal" value="${Math.round(num(st.markup) * 100)}"></label>
          </div>
          <p class="hint left">Gastos indirectos: gas, luz, etc. sobre el costo de los insumos (en tus planillas, 15%). La ganancia buscada se usa para el precio sugerido de cada receta.</p>
        </section>
      </div>`;
  }

  function openRecipe(id, scale) {
    const isNew = !id;
    let p = isNew ? { id: 'r-' + uid(), name: '', unit: 'unidades', yield: 1, lead: 1, labor: 0, items: [], notes: '' } : JSON.parse(JSON.stringify(prep(id)));
    p.items = p.items || [];
    let mode = isNew ? 'edit' : 'view', k = scale ? Math.round(num(scale) * 100) / 100 : 1;
    const used = () => D().products.filter(x => (x.parts || []).some(([pid]) => pid === p.id));
    const ingOpts = sel => D().ingredients.slice().sort((a, b) => a.name.localeCompare(b.name)).map(x => `<option value="${x.id}"${x.id === sel ? ' selected' : ''}>${esc(x.name)} (${esc(x.unit)})</option>`).join('');
    const sumHTML = () => {
      const b = recipeBatch(p), y = num(p.yield) || 1, u = (p.items.length ? b.total / y : num(p.cost)), mk = markupOf(p);
      return `<div class="rsum">
        ${p.items.length ? `<div><span>Insumos</span><b>${money(b.sub * k)}</b></div>
        <div><span>Gastos indirectos ${pct(GS())}</span><b>${money(b.gs * k)}</b></div>
        ${b.labor ? `<div><span>Mano de obra</span><b>${money(b.labor * k)}</b></div>` : ''}
        <div class="tt"><span>Costo ${k === 1 ? 'de la tanda' : `de ${qtyFmt(k)} tandas`}</span><b>${money(b.total * k)}</b></div>` : ''}
        <div class="tt"><span>Costo por ${esc(sing(p.unit))}</span><b>${moneyU(u)}</b></div>
        <div><span>Precio sugerido (+${pct(mk)})</span><b>${moneyU(u * (1 + mk))}</b></div>
      </div>`;
    };
    const viewHTML = () => `
      <div class="sh-h"><h2>${esc(p.name)}</h2><button class="x" data-close>✕</button></div>
      <div class="sh-b" id="rv">
        <p class="r-meta">Rinde <b>${qtyFmt(p.yield)} ${esc(p.unit)}</b> por tanda · ${num(p.lead) ? `lista <b>${num(p.lead)} ${num(p.lead) === 1 ? 'día' : 'días'} antes</b> de la entrega` : 'se hace <b>el mismo día</b>'}</p>
        ${p.items.length ? `
        <div class="scaler"><span>Tandas</span><div class="step"><button type="button" data-k="-0.5">−</button><input id="rk" inputmode="decimal" value="${qtyFmt(k)}"><button type="button" data-k="0.5">＋</button></div><span class="sc-y">= ${qtyFmt(num(p.yield) * k)} ${esc(p.unit)}</span></div>
        <div class="ptable flat rtab"><div class="pt-h"><span>Insumo</span><span>Cantidad</span><span>Costo</span></div>
          ${p.items.map(([iid, q]) => { const i = ing(iid) || { name: '¿?', unit: '', price: 0 }; return `<div class="pt-r"><span class="pt-n">${esc(i.name)}</span><span>${qtyFmt(Math.round(num(q) * k * 1000) / 1000)} ${esc(i.unit)}</span><span>${money(num(i.price) * num(q) * k)}</span></div>`; }).join('')}
        </div>` : `<p class="note">Esta receta todavía no tiene insumos cargados${num(p.cost) ? ` (costo a mano: ${money(p.cost)} por ${esc(sing(p.unit))})` : ''}. Tocá Editar para cargarla.</p>`}
        <div id="rsum">${sumHTML()}</div>
        ${p.notes ? `<p class="r-notes">📝 ${esc(p.notes)}</p>` : ''}
        ${used().length ? `<h4 class="r-h4">Se usa en</h4><div class="r-used">${used().map(x => { const q = x.parts.find(([pid]) => pid === p.id)[1]; return `<span>${esc(x.name)} <small>(${qtyFmt(q)} ${esc(p.unit)} · ${money(productCost(x))})</small></span>`; }).join('')}</div>` : ''}
      </div>
      <div class="sh-f"><button class="btn primary" id="r-edit">Editar receta</button></div>`;
    const editHTML = () => `
      <div class="sh-h"><h2>${isNew ? 'Nueva receta' : 'Editar receta'}</h2><button class="x" data-close>✕</button></div>
      <form class="sh-b" id="rf">
        <label class="f"><span>Nombre</span><input name="name" value="${esc(p.name)}" placeholder="Ej: Masa de medialunas" required></label>
        <div class="row2"><label class="f"><span>Rinde por tanda</span><input name="yield" inputmode="decimal" value="${num(p.yield) || 1}"></label>
          <label class="f"><span>Unidad</span><input name="unit" value="${esc(p.unit)}" placeholder="medialunas, g, tortas…"></label></div>
        <label class="f"><span>Tenerla lista</span><select name="lead">${[0, 1, 2, 3, 4, 5, 7].map(n => `<option value="${n}"${num(p.lead) === n ? ' selected' : ''}>${n ? n + (n === 1 ? ' día antes' : ' días antes') : 'el mismo día'} de la entrega</option>`).join('')}</select></label>
        <div class="f"><span>Insumos (por tanda)</span><div id="ritems"></div>
          <button type="button" class="btn sm" id="r-add">＋ Insumo</button></div>
        <div class="row2"><label class="f"><span>Mano de obra € <small>(por tanda, opcional)</small></span><input name="labor" inputmode="decimal" value="${num(p.labor) || ''}" placeholder="0"></label>
          <label class="f"><span>Ganancia buscada % <small>(vacío = general)</small></span><input name="markup" inputmode="decimal" value="${p.markup != null && p.markup !== '' ? Math.round(num(p.markup) * 100) : ''}" placeholder="${Math.round(num(D().settings.markup) * 100)}"></label></div>
        <label class="f" id="r-manual"${p.items.length ? ' hidden' : ''}><span>Costo a mano € por ${esc(sing(p.unit))} <small>(si no cargás insumos)</small></span><input name="cost" inputmode="decimal" value="${num(p.cost) || ''}" placeholder="0"></label>
        <label class="f"><span>Notas</span><textarea name="notes" rows="2" placeholder="Tips, tiempos, temperatura…">${esc(p.notes || '')}</textarea></label>
        <div id="rsum"></div>
      </form>
      <div class="sh-f">${isNew ? '' : '<button class="btn danger" id="r-del">Eliminar</button>'}<button class="btn" id="r-cancel">${isNew ? 'Cancelar' : 'Volver'}</button><button class="btn primary" id="r-save">Guardar</button></div>`;
    const readForm = () => {
      const f = $('#rf'); if (!f) return;
      Object.assign(p, { name: f.name.value.trim(), unit: f.unit.value.trim() || 'unidades', yield: num(f.yield.value) || 1, lead: num(f.lead.value), labor: num(f.labor.value), cost: num(f.cost.value), notes: f.notes.value, markup: f.markup.value.trim() === '' ? null : num(f.markup.value) / 100 });
    };
    const drawItems = () => {
      $('#ritems').innerHTML = p.items.map(([iid, q], i) => { const g = ing(iid) || {}; return `<div class="part" data-i="${i}"><select data-k="0">${ingOpts(iid)}</select><input data-k="1" inputmode="decimal" value="${q}"><span class="u">${esc(g.unit || '')}</span><span class="u c">${money(num(g.price) * num(q))}</span><button type="button" class="ln-x" data-rm>✕</button></div>`; }).join('') || '<p class="ln-empty">Sin insumos.</p>';
      $('#r-manual').hidden = !!p.items.length; $('#rsum').innerHTML = sumHTML();
    };
    const show = () => {
      openSheet(mode === 'view' ? viewHTML() : editHTML());
      if (mode === 'view') {
        $('#r-edit').onclick = () => { mode = 'edit'; k = 1; show(); };
        const rv = $('#rv');
        rv.onclick = e => { const b = e.target.closest('[data-k]'); if (!b) return; k = Math.max(0.5, Math.round((k + num(b.dataset.k)) * 100) / 100); show(); };
        const rk = $('#rk'); if (rk) rk.onchange = () => { k = Math.max(0.01, num(rk.value) || 1); show(); };
        return;
      }
      const f = $('#rf');
      f.oninput = e => {
        const row = e.target.closest('.part');
        if (row && e.target.dataset.k === '1') { p.items[+row.dataset.i][1] = num(e.target.value); const g = ing(p.items[+row.dataset.i][0]) || {}; $('.u.c', row).textContent = money(num(g.price) * num(e.target.value)); }
        if (!row) readForm();
        $('#rsum').innerHTML = sumHTML();
      };
      f.onchange = e => { const row = e.target.closest('.part'); if (row && e.target.dataset.k === '0') { p.items[+row.dataset.i][0] = e.target.value; drawItems(); } };
      $('#ritems').onclick = e => { const row = e.target.closest('.part'); if (row && e.target.closest('[data-rm]')) { p.items.splice(+row.dataset.i, 1); drawItems(); } };
      $('#r-add').onclick = () => { p.items.push([D().ingredients[0].id, 1]); drawItems(); const s = $$('#ritems select'); s[s.length - 1].focus(); };
      $('#r-cancel').onclick = () => { if (isNew) return closeSheet(); p = JSON.parse(JSON.stringify(prep(id))); p.items = p.items || []; mode = 'view'; show(); };
      $('#r-save').onclick = () => {
        readForm(); if (!p.name) { f.name.focus(); return; }
        p.items = p.items.filter(([, q]) => num(q) > 0);
        const i = D().preps.findIndex(x => x.id === p.id);
        if (i >= 0) D().preps[i] = p; else D().preps.push(p);
        D().catUpdated = now(); changed(); renderView(); toast('Receta guardada');
        if (isNew) return closeSheet();
        id = p.id; p = JSON.parse(JSON.stringify(p)); mode = 'view'; show();
      };
      if (!isNew) $('#r-del').onclick = () => {
        const u = used(); if (!confirm(`¿Eliminar la receta "${p.name}"?${u.length ? ' Se quita de: ' + u.map(x => x.name).join(', ') + '.' : ''}`)) return;
        D().preps = D().preps.filter(x => x.id !== p.id);
        D().products.forEach(x => { x.parts = (x.parts || []).filter(([pid]) => pid !== p.id); });
        D().catUpdated = now(); changed(); closeSheet(); renderView();
      };
      drawItems();
    };
    show();
  }

  function openIngredient(id) {
    const i = id ? { ...ing(id) } : { id: 'i-' + uid(), name: '', unit: 'kg', price: 0 };
    const usedIn = D().preps.filter(p => (p.items || []).some(([x]) => x === i.id)).map(p => p.name)
      .concat(D().products.filter(p => (p.parts || []).some(([x]) => x === i.id)).map(p => p.name));
    openSheet(`<div class="sh-h"><h2>${id ? 'Insumo' : 'Nuevo insumo'}</h2><button class="x" data-close>✕</button></div>
      <form class="sh-b" id="if">
        <label class="f"><span>Nombre</span><input name="name" value="${esc(i.name)}" required></label>
        <div class="row2"><label class="f"><span>Se compra por</span><input name="unit" value="${esc(i.unit)}" placeholder="kg, l, u, paq…"></label>
          <label class="f"><span>Precio €</span><input name="price" inputmode="decimal" value="${num(i.price) || ''}"></label></div>
        <p class="hint left">Las recetas usan esta misma unidad: si es "kg", 250 g se cargan como 0,25.</p>
        ${usedIn.length ? `<p class="hint left">Se usa en: ${usedIn.map(esc).join(', ')}.</p>` : ''}
      </form>
      <div class="sh-f">${id ? '<button class="btn danger" id="i-del">Eliminar</button>' : ''}<button class="btn primary" id="i-save">Guardar</button></div>`);
    const f = $('#if');
    $('#i-save').onclick = () => {
      if (!f.name.value.trim()) { f.name.focus(); return; }
      Object.assign(i, { name: f.name.value.trim(), unit: f.unit.value.trim() || 'u', price: num(f.price.value) });
      const k = D().ingredients.findIndex(x => x.id === i.id);
      if (k >= 0) D().ingredients[k] = i; else D().ingredients.push(i);
      D().catUpdated = now(); changed(); closeSheet(); renderView(); toast('Insumo guardado');
    };
    if (id) $('#i-del').onclick = () => {
      if (usedIn.length && !confirm(`"${i.name}" se usa en ${usedIn.join(', ')}. ¿Eliminarlo igual?`)) return;
      D().ingredients = D().ingredients.filter(x => x.id !== i.id);
      D().preps.forEach(p => { p.items = (p.items || []).filter(([x]) => x !== i.id); });
      D().products.forEach(p => { p.parts = (p.parts || []).filter(([x]) => x !== i.id); });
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
      if (APP.pw ? f.old.value !== APP.pw : !(await sameKey(await deriveKey(f.old.value, APP.salt), APP.key))) { m.hidden = false; m.textContent = 'La contraseña actual no es correcta.'; return; }
      if (f.pw.value !== f.pw2.value) { m.hidden = false; m.textContent = 'Las contraseñas nuevas no coinciden.'; return; }
      APP.pw = f.pw.value; APP.salt = crypto.getRandomValues(new Uint8Array(16)); APP.key = await deriveKey(APP.pw, APP.salt);
      if (remembered()) rememberKey();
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
    const plb = t.closest('[data-paylist]'); if (plb) { APP.payOpen = APP.payOpen === plb.dataset.paylist ? '' : plb.dataset.paylist; return renderView(); }
    const por = t.closest('.pay-r'); if (por) return openOrder(por.dataset.oid);
    const nm = t.closest('#num-mode [data-m]'); if (nm) { APP.numMode = nm.dataset.m; return renderView(); }
    const gt = t.closest('[data-goto]'); if (gt) { e.preventDefault(); return setView(gt.dataset.goto); }
    const pr = t.closest('[data-prod]'); if (pr) return openProduct(pr.dataset.prod);
    if (t.closest('[data-newprod]')) return openProduct(null);
    const cc = t.closest('[data-cli]'); if (cc) return openClient(cc.dataset.cli);
    if (t.closest('[data-newcli]')) return openClient(null);
    const rc = t.closest('[data-recipe]'); if (rc) { e.preventDefault(); return openRecipe(rc.dataset.recipe, rc.dataset.scale); }
    if (t.closest('[data-newrecipe]')) return openRecipe(null);
    const ie = t.closest('[data-ingedit]'); if (ie) return openIngredient(ie.dataset.ingedit);
    if (t.closest('[data-newing]')) return openIngredient(null);
    const rd = t.closest('[data-rem-del]'); if (rd) { e.preventDefault(); const r = reminders().find(x => x.id === rd.dataset.remDel); if (r) { r.deleted = true; r.updated = now(); changed(); renderView(); toast('Recordatorio borrado', () => { r.deleted = false; r.updated = now(); changed(); renderView(); }); } return; }
    const xr = t.closest('[data-xr]'); if (xr) { const [sg, fid] = xr.dataset.xr.split('|'), st = xmasStock(fid); if (sg === '+' || st.left > 0) { setDone('xr|all|' + fid, st.used + st.left + (sg === '+' ? 1 : -1)); renderView(); } return; }
    const sh = t.closest('[data-share]'); if (sh) return shareBrief(sh.dataset.share);
    const gd = t.closest('[data-goto-day]'); if (gd) { APP.week = mondayOf(gd.dataset.gotoDay); return setView('week'); }
    const act = t.closest('[data-act]');
    if (act) {
      const a = act.dataset.act;
      if (a === 'sync') { if (cfg.token) { APP.dirty ? sync() : pull(); toast('Sincronizando…'); } else openToken(); }
      if (a === 'token') openToken();
      if (a === 'pw') openPassword();
      if (a === 'export') exportData();
      if (a === 'import') $('#imp').click();
      if (a === 'lock') { forgetKey(); lock(); }
    }
  });
  view.addEventListener('submit', e => {
    if (e.target.id !== 'rem-f') return; e.preventDefault();
    const f = e.target, text = f.text.value.trim(); if (!text) { f.text.focus(); return; }
    D().reminders = D().reminders || [];
    D().reminders.push({ id: 'r-' + uid(), day: f.day.value || todayS(), text, done: false, created: now(), updated: now() });
    changed(); renderView(); toast(f.day.value && f.day.value !== todayS() ? 'Te lo recuerdo el ' + dayShort(f.day.value) : 'Recordatorio agregado');
  });
  view.addEventListener('change', e => {
    if (e.target.id === 'imp' && e.target.files[0]) importData(e.target.files[0]);
    if (e.target.dataset.done) { setDone(e.target.dataset.done, e.target.checked); e.target.closest('.pl-row').classList.toggle('done', e.target.checked); if (APP.view === 'hoy') renderView(); }
    if (e.target.dataset.rem) { const r = reminders().find(x => x.id === e.target.dataset.rem); if (r) { r.done = e.target.checked; r.updated = now(); changed(); renderView(); } }
    if (e.target.dataset.stock) {
      const [mon, kind, hay] = e.target.dataset.stock.split('|'), v = e.target.value.trim(), n = Math.max(0, Math.round(num(v))), k = `stock|${mon}|${kind}`, made = stockSet(mon, kind);
      if (!hay) setDone(k, v === '' ? '' : n);
      else if (v === '') setDone(k + '|mio', 0);
      else if (made == null) { setDone(k, n + stockOut(mon, kind)); setDone(k + '|mio', 0); }
      else setDone(k + '|mio', made - stockOut(mon, kind) - n);
      renderView();
    }
    if (e.target.dataset.ing) { const i = ing(e.target.dataset.ing); if (i) { i.price = num(e.target.value); D().catUpdated = now(); changed(); renderView(); toast(`${i.name}: ${money(i.price)} / ${i.unit}`); } }
    if (e.target.dataset.setting) { D().settings[e.target.dataset.setting] = num(e.target.value) / 100; D().catUpdated = now(); changed(); renderView(); toast('Cálculo actualizado'); }
  });
  async function shareBrief(day) {
    const text = briefText(day);
    try {
      if (navigator.share) await navigator.share({ text });
      else { await navigator.clipboard.writeText(text); toast('Resumen copiado: pegalo donde quieras'); }
    } catch (e) { if (e.name !== 'AbortError') { try { await navigator.clipboard.writeText(text); toast('Resumen copiado'); } catch (er) { } } }
  }
  sheet.addEventListener('change', e => {
    if (e.target.dataset.done) { setDone(e.target.dataset.done, e.target.checked); e.target.closest('.pl-row').classList.toggle('done', e.target.checked); renderView(); }
  });
  sheet.addEventListener('click', e => {
    const dv = e.target.closest('[data-deliver]'); if (dv) { toggleDeliver(dv.dataset.deliver); const day = D().orders.find(o => o.id === dv.dataset.deliver).date; openDayPlan(day); }
    const rc = e.target.closest('.plan-sheet [data-recipe]'); if (rc) { e.preventDefault(); openRecipe(rc.dataset.recipe, rc.dataset.scale); }
  });
  function toggleDeliver(id) {
    const o = D().orders.find(x => x.id === id); if (!o) return;
    o.status = o.status === 'entregado' ? 'pedido' : 'entregado'; o.updated = now(); changed(); renderView();
  }
  $$('#tabs button, #gear, #people').forEach(b => b.onclick = () => setView(b.dataset.view));
  $('#prev').onclick = () => changeWeek(-1);
  $('#next').onclick = () => changeWeek(1);
  $('#today').onclick = () => { APP.week = mondayOf(todayS()); renderView(); };
  /* modo nocturno */
  const applyTheme = t => { document.documentElement.dataset.theme = t; const m = document.querySelector('meta[name=theme-color]'); if (m) m.content = t === 'dark' ? '#191315' : '#6D2233'; const b = $('#theme'); if (b) { b.textContent = t === 'dark' ? '☀︎' : '🌙'; b.title = t === 'dark' ? 'Modo de día' : 'Modo nocturno'; } };
  applyTheme(document.documentElement.dataset.theme || 'light');
  $('#theme').onclick = () => { const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; localStorage.setItem('amelie-pedidos:theme', t); applyTheme(t); };
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', e => { if (!localStorage.getItem('amelie-pedidos:theme')) applyTheme(e.matches ? 'dark' : 'light'); });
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
    else if (APP.data) { if (hiddenAt && now() - hiddenAt > 24 * 3600000 && !remembered()) lock(); else pull(); }
  });
  let idleT; const idle = () => { clearTimeout(idleT); idleT = setTimeout(() => { if (APP.data && !remembered()) lock(); }, 24 * 3600000); };
  ['click', 'keydown', 'touchstart'].forEach(ev => document.addEventListener(ev, idle, { passive: true })); idle();
  window.addEventListener('beforeunload', e => { if (APP.dirty && cfg.token) { sync(); e.preventDefault(); e.returnValue = ''; } });

  if (!window.crypto || !crypto.subtle) { showGate('<p class="g-err">Este navegador no permite cifrar. Abrí la página con https.</p>'); return; }
  if (isLocalHost) window.__app = { APP, changed, renderView, sync, pull, merge, parseMessage };
  boot();
})();
