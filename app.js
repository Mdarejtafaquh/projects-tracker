'use strict';
/* =========================================================
   لوحة متابعة المشاريع — رابط واحد بكلمتَي مرور
   - المحرِّر: إدارة المشاريع  ·  الشيخ: صفحة المتابعة + التوجيهات
   - البيانات مشفّرة (AES-GCM) في data.enc.json على فرع data
   - keys.json: مفتاح البيانات مغلَّف بكل كلمة مرور (PBKDF2)
   ========================================================= */

const DEFAULT_TEMPLATE = ['تصميم الجرافيكس', 'مراجعة الجرافيكس', 'اعتماد الجرافيكس', 'إخراج الفيديو', 'مراجعة الفيديو', 'مراجعة الشيخ', 'التسليم'];
const PSTATUS = {
  active: { label: 'جارٍ العمل', cls: 's-active', rank: 0 },
  queued: { label: 'في الانتظار', cls: 's-queued', rank: 1 },
  paused: { label: 'متوقف مؤقتًا', cls: 's-paused', rank: 2 },
  done:   { label: 'مكتمل', cls: 's-done', rank: 3 },
};
const SSTATUS = { todo: 'لم تبدأ', doing: 'جارية الآن', done: 'تمّت' };
const NEXT_STATUS = { todo: 'doing', doing: 'done', done: 'todo' };
const PRIO = { normal: { label: 'عادي', cls: 'pr-normal' }, important: { label: 'مهم', cls: 'pr-imp' }, urgent: { label: 'عاجل', cls: 'pr-urg' } };
const DSTATUS = { new: { label: 'لم يُطَّلع عليه', cls: 'ds-new' }, seen: { label: 'تم الاطلاع', cls: 'ds-seen' }, done: { label: 'تم التنفيذ', cls: 'ds-done' } };
const ROLE = { editor: 'المحرِّر', sheikh: 'الشيخ' };
const K_SESSION = 'pt_session_v2', K_SEEN = 'pt_seen_v2', K_KEYS = 'pt_keys_v2';
const DATA_FILE = 'data.enc.json', KEYS_FILE = 'keys.json', DATA_BRANCH = 'data', ITER = 310000;

let DATA = null, SES = null, CK = null, SHA = null;
const UI = { pages: {}, drawers: {}, pageCount: {}, hero: 0, filter: 'all', dfilter: 'open', adminSel: null, collapsed: new Set(), modal: null, mainKey: null, dirty: false };
const SYNC = { pending: [], running: false, error: '' };

/* ---------- helpers ---------- */
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = n => Number(n).toLocaleString('ar-EG');
const P = f => Math.round(f * 100);
const uid = () => Math.random().toString(36).slice(2, 10);
const today = () => { const d = new Date(); return new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 10); };
const nowIso = () => new Date().toISOString();
const readLS = k => { try { return JSON.parse(localStorage.getItem(k)); } catch { return null; } };
const debounce = (f, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => f(...a), ms); }; };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const isEditor = () => SES?.role === 'editor';

function fmtDate(d, long) {
  if (!d) return '';
  const x = new Date(d.length === 10 ? d + 'T12:00:00' : d);
  if (isNaN(x)) return '';
  return x.toLocaleDateString('ar-EG', long ? { weekday: 'long', day: 'numeric', month: 'long' } : { day: 'numeric', month: 'long', year: 'numeric' });
}
function ago(d) {
  const x = new Date(d); if (isNaN(x)) return '';
  const mins = Math.round((Date.now() - x) / 6e4);
  if (mins < 2) return 'الآن';
  if (mins < 60) return `منذ ${num(mins)} دقيقة`;
  const a = new Date(); a.setHours(0, 0, 0, 0);
  const b = new Date(x); b.setHours(0, 0, 0, 0);
  const days = Math.round((a - b) / 864e5);
  if (days <= 0) return 'اليوم ' + x.toLocaleTimeString('ar-EG', { hour: 'numeric', minute: '2-digit' });
  if (days === 1) return 'أمس';
  if (days === 2) return 'منذ يومين';
  if (days <= 10) return `منذ ${num(days)} أيام`;
  return fmtDate(d);
}

/* ---------- crypto ---------- */
const TE = new TextEncoder(), TD = new TextDecoder();
const toB64 = buf => { const b = new Uint8Array(buf); let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(s); };
const fromB64 = s => Uint8Array.from(atob(String(s).replace(/\s/g, '')), c => c.charCodeAt(0));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
async function kek(pw, salt, iter) {
  const base = await crypto.subtle.importKey('raw', TE.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(key, obj) {
  const iv = rnd(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, TE.encode(JSON.stringify(obj)));
  return { iv: toB64(iv), ct: toB64(ct) };
}
async function unseal(key, box) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(box.iv) }, key, fromB64(box.ct));
  return JSON.parse(TD.decode(pt));
}
const importK = raw => crypto.subtle.importKey('raw', fromB64(raw), 'AES-GCM', false, ['encrypt', 'decrypt']);
async function makeVault(role, pw, rawK) {
  const salt = rnd(16);
  const k = await kek(pw, salt, ITER);
  return { role, salt: toB64(salt), iter: ITER, ...(await seal(k, { role, k: rawK })) };
}
const secretOf = s => ({ token: s.token, owner: s.owner, repo: s.repo, branch: s.branch, dataBranch: s.dataBranch });

/* ---------- GitHub API ---------- */
async function ghError(r) {
  let m = ''; try { m = (await r.json()).message || ''; } catch { }
  return ({ 401: 'مفتاح GitHub غير صحيح أو انتهت صلاحيته', 403: 'مفتاح GitHub لا يملك صلاحية الكتابة (Contents: Read and write)', 404: 'المستودع أو الملف غير موجود، أو المفتاح لا يصل إليه', 409: 'تعارض مع نسخة أحدث', 422: 'تعارض مع نسخة أحدث' }[r.status]) || `خطأ ${r.status} ${m}`;
}
async function api(path, opt = {}, ctx = SES) {
  let r;
  try {
    r = await fetch(`https://api.github.com/repos/${encodeURIComponent(ctx.owner)}/${encodeURIComponent(ctx.repo)}${path ? '/' + path : ''}`, {
      method: opt.method || 'GET', body: opt.body, cache: 'no-store',
      headers: { Authorization: 'Bearer ' + ctx.token, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' },
    });
  } catch { const e = new Error('لا يوجد اتصال بالإنترنت'); e.status = 0; throw e; }
  if (!r.ok) { const e = new Error(await ghError(r)); e.status = r.status; throw e; }
  return r.status === 204 ? null : r.json();
}
const putFile = (path, branch, text, sha, message, ctx) => api(`contents/${path}`, { method: 'PUT', body: JSON.stringify({ message, content: toB64(TE.encode(text)), branch, ...(sha ? { sha } : {}) }) }, ctx);
async function getSha(path, branch, ctx) {
  try { return (await api(`contents/${path}?ref=${encodeURIComponent(branch)}`, {}, ctx)).sha; }
  catch (e) { if (e.status === 404) return null; throw e; }
}
async function pullData() {
  try {
    const j = await api(`contents/${DATA_FILE}?ref=${encodeURIComponent(SES.dataBranch)}`);
    const env = JSON.parse(TD.decode(fromB64(j.content)));
    return { data: normalize(await unseal(CK, env)), sha: j.sha };
  } catch (e) { if (e.status === 404) return { data: normalize({}), sha: null }; throw e; }
}
async function pushData(data, sha) {
  const env = { v: 2, ...(await seal(CK, data)) };
  const msg = (isEditor() ? 'تحديث من المحرر' : 'تحديث من الشيخ') + ' — ' + new Date().toLocaleString('ar-EG');
  const j = await putFile(DATA_FILE, SES.dataBranch, JSON.stringify(env), sha, msg);
  return j.content.sha;
}
async function ensureDataBranch(ctx, mainBranch) {
  try { await api(`git/ref/heads/${DATA_BRANCH}`, {}, ctx); }
  catch (e) {
    if (e.status !== 404) throw e;
    const m = await api(`git/ref/heads/${encodeURIComponent(mainBranch)}`, {}, ctx);
    await api('git/refs', { method: 'POST', body: JSON.stringify({ ref: 'refs/heads/' + DATA_BRANCH, sha: m.object.sha }) }, ctx);
  }
}
async function updateKeys(fn) {
  const j = await api(`contents/${KEYS_FILE}?ref=${encodeURIComponent(SES.branch)}`);
  const keys = JSON.parse(TD.decode(fromB64(j.content)));
  await fn(keys);
  await putFile(KEYS_FILE, SES.branch, JSON.stringify(keys, null, 1), j.sha, 'تحديث مفاتيح الدخول');
  localStorage.setItem(K_KEYS, JSON.stringify(keys));
}

/* ---------- الشجرة: مشروع ← عناصر ← عناصر فرعية (بأي عمق) ← مراحل العمل ---------- */
const kids = n => n.children || [];
const isGroup = n => kids(n).length > 0;
const doneCount = n => n.stages.filter(s => s.status === 'done').length;
function walk(list, fn, path = []) { for (const n of list) { fn(n, path); walk(kids(n), fn, [...path, n]); } }
function locate(p, id) {
  if (!p || !id) return null;
  let r = null;
  (function f(list, path) {
    for (const n of list) {
      if (n.id === id) { r = { node: n, path, list }; return true; }
      if (f(kids(n), [...path, n])) return true;
    }
    return false;
  })(p.items, []);
  return r;
}
function leaves(p) { const a = []; walk(p.items, (n, path) => { if (!isGroup(n)) a.push({ n, path }); }); return a; }
function nodeProgress(n) {
  if (isGroup(n)) { const c = kids(n); return c.reduce((s, x) => s + nodeProgress(x), 0) / c.length; }
  if (n.stages.length) return doneCount(n) / n.stages.length;
  return n.status === 'done' ? 1 : 0;
}
const nodeDone = n => nodeProgress(n) >= 0.9999;
const nodeActive = n => isGroup(n) ? kids(n).some(nodeActive) : (n.stages.some(s => s.status === 'doing') || (!n.stages.length && n.status === 'doing'));
const nodeStarted = n => nodeProgress(n) > 0 || nodeActive(n);
function projectProgress(p) {
  return p.items.length ? p.items.reduce((s, n) => s + nodeProgress(n), 0) / p.items.length : (p.status === 'done' ? 1 : 0);
}
function currentLeaf(p) {
  const L = leaves(p);
  return L.find(x => x.n.id === p.currentItemId && !nodeDone(x.n))
    || L.find(x => nodeActive(x.n))
    || L.find(x => !nodeDone(x.n)) || null;
}
const pathOf = (p, id) => { const l = locate(p, id); return l ? [...l.path, l.node] : []; };
const pathName = (p, id) => pathOf(p, id).map(n => n.name).join(' ‹ ');
// الخطوة الحالية في عنصر نهائي
function leafStep(n) {
  if (n.stages.length) {
    const s = n.stages.find(s => s.status === 'doing') || n.stages.find(s => s.status !== 'done');
    return s ? { label: s.name, status: s.status } : null;
  }
  return n.status === 'done' ? null : { label: n.status === 'doing' ? 'جارٍ العمل عليه' : 'لم يبدأ', status: n.status };
}
const unitOf = p => (p && p.unit) || 'عنصر';
const findP = id => DATA.projects.find(p => p.id === id);
const sortedProjects = list => [...list].sort((a, b) => PSTATUS[a.status].rank - PSTATUS[b.status].rank);
function globalStats() {
  let items = 0, itemsDone = 0, f = 0;
  DATA.projects.forEach(p => { p.items.forEach(n => { items++; if (nodeDone(n)) itemsDone++; }); });
  const ps = DATA.projects.filter(p => p.items.length);
  if (ps.length) f = ps.reduce((s, p) => s + projectProgress(p), 0) / ps.length;
  return { f, items, itemsDone };
}
const openDirs = () => DATA.directives.filter(x => x.status !== 'done');
const newDirs = () => DATA.directives.filter(x => x.status === 'new');

/* ---------- data ---------- */
function normNode(i) {
  return {
    id: String(i.id || uid()), name: i.name || '', note: i.note || '',
    status: SSTATUS[i.status] ? i.status : 'todo',
    stages: (Array.isArray(i.stages) ? i.stages : []).map(s => ({
      id: String(s.id || uid()), name: s.name || '', status: SSTATUS[s.status] ? s.status : 'todo', date: s.date || '', note: s.note || '',
    })),
    children: (Array.isArray(i.children) ? i.children : []).map(normNode),
  };
}
function normalize(d) {
  d = d && typeof d === 'object' ? d : {};
  const site = Object.assign({ title: 'متابعة المشاريع', subtitle: 'لوحة متابعة الأعمال الجارية' }, d.site);
  const stageTemplate = Array.isArray(d.stageTemplate) && d.stageTemplate.length ? d.stageTemplate.map(String) : [...DEFAULT_TEMPLATE];
  const projects = (Array.isArray(d.projects) ? d.projects : []).map(p => ({
    id: String(p.id || uid()), name: p.name || 'مشروع', desc: p.desc || '', unit: p.unit || '',
    status: PSTATUS[p.status] ? p.status : 'queued', currentItemId: p.currentItemId || null,
    items: (Array.isArray(p.items) ? p.items : []).map(normNode),
  }));
  const directives = (Array.isArray(d.directives) ? d.directives : []).map(x => ({
    id: String(x.id || uid()), date: x.date || nowIso(), text: x.text || '', priority: PRIO[x.priority] ? x.priority : 'normal',
    kind: x.kind === 'focus' ? 'focus' : 'note', pid: x.pid || null, iid: x.iid || null,
    status: DSTATUS[x.status] ? x.status : 'new', reply: x.reply || '', replyDate: x.replyDate || '', doneDate: x.doneDate || '',
  }));
  const log = (Array.isArray(d.log) ? d.log : []).slice(0, 300);
  return { site, stageTemplate, projects, directives, log, updated: d.updated || '' };
}
const newStages = (d, ids) => d.stageTemplate.map((name, k) => ({ id: ids[k] || uid(), name, status: 'todo', date: '', note: '' }));
function find(d, pid, iid, sid) {
  const p = pid ? d.projects.find(x => x.id === pid) : null;
  const l = p && iid ? locate(p, iid) : null;
  const i = l ? l.node : null;
  const s = i && sid ? i.stages.find(x => x.id === sid) : null;
  return { p, i, s, l };
}
const subtreeIds = n => { const a = [n.id]; walk(kids(n), x => a.push(x.id)); return a; };

/* ---------- sync: كل تعديل يُحفظ فورًا ---------- */
function mutate(fn) {
  try { fn(DATA); } catch (e) { console.error(e); }
  SYNC.pending.push(fn);
  renderChrome();
  kick();
}
async function kick() {
  if (SYNC.running) return;
  SYNC.running = true; SYNC.error = ''; renderChrome();
  while (SYNC.pending.length) {
    const ops = SYNC.pending.splice(0);
    let ok = false, err = null;
    for (let a = 0; a < 4 && !ok; a++) {
      try {
        const { data, sha } = await pullData();
        ops.forEach(f => { try { f(data); } catch (e) { console.error(e); } });
        data.updated = nowIso();
        SHA = await pushData(data, sha);
        if (!SYNC.pending.length) DATA = data;
        else { DATA = data; SYNC.pending.forEach(f => { try { f(DATA); } catch { } }); }
        ok = true;
      } catch (e) {
        err = e;
        if (e.status === 409 || e.status === 422) { await sleep(600 * (a + 1)); continue; }
        break;
      }
    }
    if (!ok) { SYNC.pending.unshift(...ops); SYNC.error = err?.message || 'خطأ غير معروف'; break; }
  }
  SYNC.running = false;
  renderChrome();
  if (!SYNC.error) softRender();
}
async function poll() {
  if (!SES || !DATA || document.hidden || SYNC.running || SYNC.pending.length) return;
  try {
    const { data, sha } = await pullData();
    if (sha !== SHA && !SYNC.running && !SYNC.pending.length) { DATA = data; SHA = sha; checkNotices(false); softRender(); }
  } catch { }
}

/* ---------- notices ---------- */
function checkNotices(initial) {
  const seen = readLS(K_SEEN) || {};
  const fresh = [];
  DATA.directives.forEach(x => {
    const prev = seen[x.id];
    if (isEditor()) { if (prev === undefined && x.status === 'new') fresh.push(x); }
    else if (prev && prev !== x.status && x.status !== 'new') fresh.push(x);
    seen[x.id] = x.status;
  });
  localStorage.setItem(K_SEEN, JSON.stringify(seen));
  if (initial || !fresh.length) return;
  if (isEditor()) toast(fresh.length === 1 ? `📩 توجيه جديد من الشيخ: ${fresh[0].text.slice(0, 60)}` : `📩 ${num(fresh.length)} توجيهات جديدة من الشيخ`, fresh.some(x => x.priority === 'urgent') ? 'err' : 'ok');
  else toast(fresh.length === 1 ? `✓ ${DSTATUS[fresh[0].status].label}: ${fresh[0].text.slice(0, 60)}` : `✓ تحديث على ${num(fresh.length)} من توجيهاتك`, 'ok');
}

/* ---------- small UI pieces ---------- */
function ring(f, size = 120, sw = 10) {
  const r = (size - sw) / 2, c = 2 * Math.PI * r, h = size / 2;
  return `<svg class="ring" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" aria-hidden="true">
    <circle class="ring-bg" cx="${h}" cy="${h}" r="${r}" stroke-width="${sw}"/>
    <circle class="ring-fg" cx="${h}" cy="${h}" r="${r}" stroke-width="${sw}" stroke-dasharray="${c.toFixed(2)}" stroke-dashoffset="${(c * (1 - f)).toFixed(2)}" transform="rotate(-90 ${h} ${h})"/>
  </svg>`;
}
const ringBox = (f, size, sw, label, small) => `<div class="ring-wrap">${ring(f, size, sw)}<div class="ring-c ${small ? 'sm' : ''}"><b>${num(P(f))}٪</b>${label ? `<span>${label}</span>` : ''}</div></div>`;
const pill = s => `<span class="pill ${PSTATUS[s].cls}">${s === 'active' ? '<i class="dot"></i>' : ''}${PSTATUS[s].label}</span>`;
const bar = f => `<div class="bar"><i style="width:${P(f)}%"></i></div>`;
function pipeline(n, compact) {
  const c = compact ? 'compact' : '';
  if (isGroup(n)) {
    return `<div class="pipe ${c}">${kids(n).map(x => { const st = nodeDone(x) ? 'done' : nodeStarted(x) ? 'doing' : 'todo';
      return `<span class="seg ${st}" title="${esc(x.name)} — ${num(P(nodeProgress(x)))}٪">${compact ? '' : `<span>${st === 'done' ? '✓ ' : ''}${esc(x.name)}</span>`}</span>`; }).join('')}</div>`;
  }
  if (!n.stages.length) return `<div class="pipe ${c}"><span class="seg ${n.status}">${compact ? '' : `<span>${n.status === 'done' ? '✓ تمّ' : n.status === 'doing' ? 'جارٍ العمل عليه' : 'لم يبدأ'}</span>`}</span></div>`;
  return `<div class="pipe ${c}">${n.stages.map(s =>
    `<span class="seg ${s.status}" title="${esc(s.name)} — ${SSTATUS[s.status]}${s.date ? ' — ' + fmtDate(s.date) : ''}">${compact ? '' : `<span>${s.status === 'done' ? '✓ ' : ''}${esc(s.name)}</span>`}</span>`).join('')}</div>`;
}
function stageLine(n) {
  if (nodeDone(n)) return '<span class="stage-tag done">✓ مكتمل</span>';
  if (isGroup(n)) {
    const c = kids(n), d = c.filter(nodeDone).length;
    return `<span class="stage-tag ${nodeActive(n) ? 'doing' : 'todo'}">${num(d)} من ${num(c.length)} مكتملة</span>`;
  }
  const s = leafStep(n);
  if (!n.stages.length) return `<span class="stage-tag ${n.status}">${s.label}</span>`;
  return s.status === 'doing'
    ? `<span class="stage-tag doing">الآن: ${esc(s.label)}</span>`
    : `<span class="stage-tag todo">${doneCount(n) ? 'التالي' : 'لم يبدأ'}: ${esc(s.label)}</span>`;
}
function toast(msg, kind = '') {
  const t = $('#toast'); t.textContent = msg; t.className = 'show ' + kind;
  clearTimeout(toast.t); toast.t = setTimeout(() => t.className = kind, kind === 'err' ? 6500 : 3800);
}
const MARK = '<svg viewBox="0 0 32 32" width="26" height="26"><rect x="3" y="18" width="6" height="10" rx="1.6" fill="#8FD3C3"/><rect x="13" y="11" width="6" height="17" rx="1.6" fill="#37A496"/><rect x="23" y="4" width="6" height="24" rx="1.6" fill="#fff"/></svg>';

/* ---------- pagination (بدل التمرير) ---------- */
function paged(key, el, list, o) {
  if (!el) return;
  el.innerHTML = '<div class="pgrid"></div><div class="pager"></div>';
  const grid = el.children[0], pager = el.children[1];
  const draw = () => {
    if (!el.isConnected) return;
    const gap = o.gap ?? 12, w = grid.clientWidth, h = grid.clientHeight;
    const cols = o.cols || Math.max(1, Math.floor((w + gap) / (o.minW + gap)));
    const rows = Math.max(1, Math.floor((h + gap) / (o.h + gap)));
    const per = cols * rows, pages = Math.max(1, Math.ceil(list.length / per));
    const p = Math.min(Math.max(UI.pages[key] || 0, 0), pages - 1);
    UI.pages[key] = p; UI.pageCount[key] = pages;
    grid.style.gridTemplateColumns = `repeat(${cols},minmax(0,1fr))`;
    grid.style.gridAutoRows = o.h + 'px';
    grid.innerHTML = list.length
      ? list.slice(p * per, p * per + per).map((x, k) => o.render(x, p * per + k)).join('')
      : `<div class="empty">${o.empty || 'لا شيء هنا بعد'}</div>`;
    if (pages > 1) {
      const dots = pages <= 9
        ? `<div class="pdots">${Array.from({ length: pages }, (_, k) => `<button class="${k === p ? 'on' : ''}" data-act="pgto" data-key="${key}" data-p="${k}" aria-label="صفحة ${num(k + 1)}"></button>`).join('')}</div>`
        : `<span class="pcount">${num(p + 1)} / ${num(pages)}</span>`;
      pager.innerHTML = `<button class="pg" data-act="pg" data-key="${key}" data-d="-1" ${p === 0 ? 'disabled' : ''} aria-label="الصفحة السابقة">→</button>${dots}<button class="pg" data-act="pg" data-key="${key}" data-d="1" ${p === pages - 1 ? 'disabled' : ''} aria-label="الصفحة التالية">←</button>`;
    } else pager.innerHTML = '';
  };
  UI.drawers[key] = draw;
  draw();
}
function turnPage(key, d, abs) {
  if (!UI.drawers[key]) return;
  const max = (UI.pageCount[key] || 1) - 1;
  UI.pages[key] = abs != null ? abs : Math.min(max, Math.max(0, (UI.pages[key] || 0) + d));
  UI.drawers[key]();
}

/* ---------- routing ---------- */
function route() {
  const h = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(decodeURIComponent);
  if (!h.length) return { name: 'home' };
  if (['projects', 'log', 'admin', 'inbox', 'notes'].includes(h[0])) return { name: h[0] };
  if (h[0] === 'p' && h[1]) return h[2] === 'v' && h[3] ? { name: 'item', pid: h[1], iid: h[3] } : { name: 'project', pid: h[1] };
  return { name: 'home' };
}
const NAV = {
  editor: [['admin', '#/admin', 'إدارة المشاريع'], ['inbox', '#/inbox', 'توجيهات الشيخ'], ['home', '#/', 'صفحة المتابعة'], ['log', '#/log', 'السجل']],
  sheikh: [['home', '#/', 'الرئيسية'], ['projects', '#/projects', 'المشاريع'], ['log', '#/log', 'سجل الإنجاز'], ['notes', '#/notes', 'توجيهاتي']],
};

function renderChrome() {
  const nav = $('#nav'), end = $('#topEnd'), bar_ = $('#noticeBar');
  if (!SES || !DATA) { nav.innerHTML = ''; end.innerHTML = ''; bar_.hidden = true; return; }
  const r = route();
  const key = { home: 'home', projects: isEditor() ? 'home' : 'projects', project: isEditor() ? 'home' : 'projects', item: isEditor() ? 'home' : 'projects', log: 'log', admin: 'admin', inbox: 'inbox', notes: 'notes' }[r.name];
  const nNew = newDirs().length, nOpen = openDirs().length;
  nav.innerHTML = NAV[SES.role].map(([k, h, l]) => {
    const badge = k === 'inbox' && nNew ? `<em>${num(nNew)}</em>` : k === 'notes' && nOpen ? `<em class="soft">${num(nOpen)}</em>` : '';
    return `<a href="${h}" class="${k === key ? 'on' : ''}">${l}${badge}</a>`;
  }).join('');
  const sync = SYNC.error ? `<button class="sync err" data-act="retry" title="${esc(SYNC.error)}">⚠ لم يُحفظ — أعد المحاولة</button>`
    : (SYNC.running || SYNC.pending.length) ? '<span class="sync busy">جارٍ الحفظ…</span>'
    : '<span class="sync ok" title="كل التعديلات محفوظة">✓ محفوظ</span>';
  end.innerHTML = `${sync}
    ${!isEditor() ? '<button class="btn sm compose-btn" data-act="compose">＋ توجيه جديد</button>' : ''}
    <span class="who">${ROLE[SES.role]}</span>
    <button class="ico-top" data-act="logout" title="خروج"><svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3"/><path d="M10 17l-5-5 5-5"/><path d="M5 12h11"/></svg></button>`;
  // شريط التنبيه
  let note = '';
  if (SYNC.error) note = `<div class="nb err">⚠ تعذّر حفظ آخر التعديلات: ${esc(SYNC.error)} <button data-act="retry">إعادة المحاولة</button></div>`;
  else if (isEditor() && nNew && r.name !== 'inbox') {
    const urgent = newDirs().some(x => x.priority === 'urgent');
    note = `<div class="nb ${urgent ? 'urg' : ''}">📩 لديك ${num(nNew)} ${nNew === 1 ? 'توجيه جديد' : 'توجيهات جديدة'} من الشيخ${urgent ? ' — منها عاجل' : ''} <a href="#/inbox">عرض التوجيهات</a></div>`;
  }
  bar_.innerHTML = note; bar_.hidden = !note;
  document.title = (isEditor() && nNew ? `(${num(nNew)}) ` : '') + DATA.site.title;
}

function render() {
  if (!SES || !DATA) return;
  let r = route();
  if (!isEditor() && ['admin', 'inbox'].includes(r.name)) { location.replace('#/'); return; }
  if (isEditor() && r.name === 'notes') { location.replace('#/inbox'); return; }
  UI.drawers = {}; UI.mainKey = null; UI.itemNav = null; UI.dirty = false;
  $('#siteTitle').textContent = DATA.site.title;
  $('#siteSub').textContent = DATA.site.subtitle;
  renderChrome();
  const v = $('#view');
  v.className = 'view-' + r.name;
  ({ home: viewHome, projects: viewProjects, project: viewProject, item: viewItem, log: viewLog, admin: viewAdmin, inbox: viewInbox, notes: viewNotes })[r.name](v, r);
}
function renderKeep() {
  const a = $('.aed')?.scrollTop, b = $('.alist')?.scrollTop;
  render();
  if ($('.aed')) $('.aed').scrollTop = a || 0;
  if ($('.alist')) $('.alist').scrollTop = b || 0;
}
function softRender() {
  if (!SES || !DATA) return;
  renderChrome();
  if ($('#dlg').open) { if (UI.modal?.type === 'item') drawModal(); UI.dirty = true; return; }
  const ae = document.activeElement;
  if (ae && ae.matches('input,textarea,select') && $('#view').contains(ae)) { UI.dirty = true; return; }
  renderKeep();
}

/* =================== الدخول والإعداد =================== */
function lock(html) {
  document.body.classList.add('locked');
  $('#siteTitle').textContent = 'متابعة المشاريع'; $('#siteSub').textContent = '';
  renderChrome();
  $('#view').className = 'view-gate';
  $('#view').innerHTML = html;
}
function siteRepo() {
  const host = location.hostname, seg = location.pathname.split('/').filter(Boolean)[0];
  const owner = host.endsWith('.github.io') ? host.split('.')[0] : '';
  return { owner, repo: owner ? (seg && !seg.includes('.') ? seg : `${owner}.github.io`) : '' };
}
// مفاتيح الدخول: من الموقع، فإن لم تظهر بعدُ (GitHub ينشر خلال دقيقة) فمن GitHub مباشرة، ثم من نسخة محفوظة على الجهاز
async function fetchKeys() {
  let pagesStatus = 0;
  try {
    const r = await fetch('keys.json?t=' + Date.now(), { cache: 'no-store' });
    pagesStatus = r.status;
    if (r.ok) { const k = await r.json(); localStorage.setItem(K_KEYS, JSON.stringify(k)); return { keys: k }; }
  } catch { }
  const { owner, repo } = siteRepo();
  if (owner) {
    try {
      const r = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${KEYS_FILE}?t=${Date.now()}`, { cache: 'no-store', headers: { Accept: 'application/vnd.github.raw+json' } });
      if (r.ok) { const k = await r.json(); localStorage.setItem(K_KEYS, JSON.stringify(k)); return { keys: k }; }
      if (r.status === 404 && pagesStatus === 404 && !readLS(K_KEYS)) return { none: true };
    } catch { }
  } else if (pagesStatus === 404 && !readLS(K_KEYS)) return { none: true };
  const cached = readLS(K_KEYS);
  return cached ? { keys: cached } : { error: true };
}
async function showGate(msg) {
  lock('<div class="loading">جارٍ التحميل…</div>');
  const got = await fetchKeys();
  if (got.error) {
    return lock(`<div class="gate"><div class="card gate-card"><div class="gate-mark">${MARK}</div><h1>تعذّر الاتصال</h1><p>تأكد من اتصال الإنترنت ثم أعد المحاولة.</p><button class="btn primary big" onclick="location.reload()">إعادة المحاولة</button></div></div>`);
  }
  if (got.none) return showSetup();
  UI.keys = got.keys;
  lock(`<div class="gate"><form class="card gate-card" id="loginForm" autocomplete="on">
    <div class="gate-mark">${MARK}</div>
    <h1>${esc(UI.keys.title || 'متابعة المشاريع')}</h1>
    <p>أدخل كلمة المرور للدخول</p>
    <input type="text" name="username" autocomplete="username" value="projects" hidden>
    <input type="password" id="pw" autocomplete="current-password" placeholder="كلمة المرور" required>
    <label class="chk"><input type="checkbox" id="remember" checked> تذكّرني على هذا الجهاز</label>
    <button class="btn primary big" id="loginBtn">دخول</button>
    <p class="gate-err" id="gateErr">${esc(msg || '')}</p>
  </form></div>`);
  setTimeout(() => $('#pw')?.focus(), 50);
}
async function doLogin() {
  const pw = $('#pw').value, btn = $('#loginBtn'), err = $('#gateErr');
  if (!pw) return;
  btn.disabled = true; btn.textContent = 'جارٍ التحقق…'; err.textContent = '';
  let ses = null;
  for (const v of UI.keys.vaults || []) {
    try {
      const inner = await unseal(await kek(pw, fromB64(v.salt), v.iter || ITER), v);
      const K = await importK(inner.k);
      const sec = await unseal(K, UI.keys.secret);
      ses = { role: inner.role, k: inner.k, ...sec }; CK = K; break;
    } catch { }
  }
  if (!ses) { btn.disabled = false; btn.textContent = 'دخول'; err.textContent = 'كلمة المرور غير صحيحة'; $('#pw').select(); return; }
  SES = ses;
  saveSession($('#remember').checked);
  if (!location.hash || location.hash === '#' || location.hash === '#/') location.hash = isEditor() ? '#/admin' : '#/';
  enterApp();
}
function saveSession(remember) {
  localStorage.removeItem(K_SESSION); sessionStorage.removeItem(K_SESSION);
  (remember ? localStorage : sessionStorage).setItem(K_SESSION, JSON.stringify(SES));
}
function updateSession() { (localStorage.getItem(K_SESSION) ? localStorage : sessionStorage).setItem(K_SESSION, JSON.stringify(SES)); }
function logout(msg) {
  localStorage.removeItem(K_SESSION); sessionStorage.removeItem(K_SESSION);
  SES = null; CK = null; DATA = null; SHA = null; SYNC.pending = []; SYNC.error = '';
  if ($('#dlg').open) $('#dlg').close();
  history.replaceState(null, '', location.pathname);
  showGate(msg);
}

function showSetup() {
  const host = location.hostname, seg = location.pathname.split('/').filter(Boolean)[0];
  const owner = host.endsWith('.github.io') ? host.split('.')[0] : '';
  const repo = owner ? (seg && !seg.includes('.') ? seg : `${owner}.github.io`) : '';
  lock(`<div class="gate"><form class="card gate-card wide" id="setupForm">
    <div class="gate-mark">${MARK}</div>
    <h1>الإعداد لأول مرة</h1>
    <p>مرة واحدة فقط: اربط الصفحة بمستودعها، واختر كلمتَي المرور.<br>كل البيانات تُحفظ مشفّرة، ولا يفتحها إلا من يعرف إحدى الكلمتين.</p>
    <div class="form-grid">
      <label>اسم الحساب على GitHub<input dir="ltr" id="sOwner" value="${esc(owner)}" required></label>
      <label>اسم المستودع<input dir="ltr" id="sRepo" value="${esc(repo)}" required></label>
      <label style="grid-column:1/-1">مفتاح GitHub (Fine-grained token)<input dir="ltr" type="password" id="sToken" placeholder="github_pat_…" autocomplete="off" required></label>
      <label>كلمة مرورك (المحرِّر)<input type="password" id="sP1" autocomplete="new-password" minlength="6" required></label>
      <label>تأكيدها<input type="password" id="sP1b" autocomplete="new-password" required></label>
      <label>كلمة مرور الشيخ<input type="password" id="sP2" autocomplete="new-password" minlength="6" required></label>
      <label>تأكيدها<input type="password" id="sP2b" autocomplete="new-password" required></label>
    </div>
    <details class="howto"><summary>كيف أُنشئ مفتاح GitHub؟</summary><ol>
      <li>GitHub ← Settings ← Developer settings ← Personal access tokens ← <b>Fine-grained tokens</b> ← Generate new token.</li>
      <li>Expiration: أطول مدة متاحة. Repository access: <b>Only select repositories</b> ← مستودع هذه الصفحة وحده.</li>
      <li>Permissions ← Repository permissions ← <b>Contents</b>: <b>Read and write</b>.</li>
      <li>انسخ المفتاح والصقه في الخانة أعلاه.</li>
    </ol></details>
    <button class="btn primary big" id="setupBtn">حفظ وبدء الاستخدام</button>
    <p class="gate-err" id="gateErr"></p>
  </form></div>`);
}
async function doSetup() {
  const g = id => $('#' + id).value.trim();
  const err = $('#gateErr'), btn = $('#setupBtn');
  const owner = g('sOwner'), repo = g('sRepo'), token = g('sToken');
  const p1 = $('#sP1').value, p1b = $('#sP1b').value, p2 = $('#sP2').value, p2b = $('#sP2b').value;
  if (p1.length < 6 || p2.length < 6) return err.textContent = 'كلمة المرور ٦ أحرف على الأقل (والأطول أأمن)';
  if (p1 !== p1b) return err.textContent = 'تأكيد كلمة مرورك غير مطابق';
  if (p2 !== p2b) return err.textContent = 'تأكيد كلمة مرور الشيخ غير مطابق';
  if (p1 === p2) return err.textContent = 'اجعل كلمة مرورك مختلفة عن كلمة مرور الشيخ';
  btn.disabled = true; err.textContent = '';
  const step = t => btn.textContent = t;
  try {
    const ctx = { owner, repo, token };
    step('التحقق من المفتاح…');
    const info = await api('', {}, ctx);
    if (info.permissions && !info.permissions.push) throw new Error('المفتاح لا يملك صلاحية الكتابة على المستودع');
    const main = info.default_branch || 'main';
    if (await getSha(KEYS_FILE, main, ctx)) {
      const e = new Error('الإعداد تم من قبل — لن يُعاد. ادخل بكلمة المرور.'); e.done = true; throw e;
    }
    step('تجهيز مكان البيانات…');
    await ensureDataBranch(ctx, main);
    const raw = toB64(rnd(32));
    CK = await importK(raw);
    SES = { role: 'editor', k: raw, token, owner, repo, branch: main, dataBranch: DATA_BRANCH };
    step('تشفير البيانات…');
    DATA = normalize({});
    SHA = await pushData(DATA, await getSha(DATA_FILE, DATA_BRANCH, ctx));
    step('حفظ كلمات المرور…');
    const keys = { v: 2, title: DATA.site.title, vaults: [await makeVault('editor', p1, raw), await makeVault('sheikh', p2, raw)], secret: await seal(CK, secretOf(SES)) };
    await putFile(KEYS_FILE, main, JSON.stringify(keys, null, 1), null, 'إعداد الدخول', ctx);
    localStorage.setItem(K_KEYS, JSON.stringify(keys));
    saveSession(true);
    location.hash = '#/admin';
    await enterApp();
    toast('تم الإعداد ✓ — كلمة مرور الشيخ تعمل خلال دقيقة أو دقيقتين', 'ok');
  } catch (e) {
    SES = null; CK = null; DATA = null;
    btn.disabled = false; step('حفظ وبدء الاستخدام');
    err.textContent = 'تعذّر الإعداد: ' + e.message;
    if (e.done) { localStorage.removeItem(K_KEYS); setTimeout(() => showGate('الإعداد موجود بالفعل — ادخل بكلمة المرور'), 2500); }
  }
}

async function enterApp() {
  lock('<div class="loading">جارٍ تحميل البيانات…</div>');
  try {
    const { data, sha } = await pullData();
    DATA = data; SHA = sha;
  } catch (e) {
    if (e.status === 401 && await refreshSecret()) return enterApp();
    if (e.status === 401 && isEditor()) return showTokenFix();
    return lock(`<div class="gate"><div class="card gate-card"><div class="gate-mark">${MARK}</div><h1>تعذّر تحميل البيانات</h1><p>${esc(e.message)}${e.status === 401 ? '<br>أبلغ المحرِّر ليجدّد مفتاح GitHub.' : ''}</p><button class="btn primary big" onclick="location.reload()">إعادة المحاولة</button><button class="btn ghost" data-act="logout">خروج</button></div></div>`);
  }
  document.body.classList.remove('locked');
  checkNotices(true);
  if (!location.hash || location.hash === '#') location.replace(isEditor() ? '#/admin' : '#/');
  render();
}
async function refreshSecret() {
  try {
    const got = await fetchKeys();
    if (!got.keys) return false;
    const sec = await unseal(CK, got.keys.secret);
    if (sec.token && sec.token !== SES.token) { Object.assign(SES, sec); updateSession(); return true; }
  } catch { }
  return false;
}
function showTokenFix() {
  lock(`<div class="gate"><form class="card gate-card" id="tokenForm">
    <div class="gate-mark">${MARK}</div><h1>انتهت صلاحية مفتاح GitHub</h1>
    <p>أنشئ مفتاحًا جديدًا بنفس الطريقة (Contents: Read and write على مستودع الصفحة) والصقه هنا. كلمات المرور لا تتغير.</p>
    <input dir="ltr" type="password" id="newToken" placeholder="github_pat_…" autocomplete="off" required>
    <button class="btn primary big" id="tokenBtn">حفظ المفتاح الجديد</button>
    <button class="btn ghost" type="button" data-act="logout">خروج</button>
    <p class="gate-err" id="gateErr"></p></form></div>`);
}
async function replaceToken(token) {
  const ctx = { owner: SES.owner, repo: SES.repo, token };
  const info = await api('', {}, ctx);
  if (info.permissions && !info.permissions.push) throw new Error('المفتاح الجديد لا يملك صلاحية الكتابة');
  SES.token = token;
  await updateKeys(async k => { k.secret = await seal(CK, secretOf(SES)); });
  updateSession();
}

/* =================== صفحات المتابعة =================== */
function viewHome(v) {
  const ps = sortedProjects(DATA.projects);
  const act = ps.filter(p => p.status === 'active');
  const st = globalStats();
  const hp = act.length ? act[UI.hero % act.length] : null;
  v.innerHTML = `<section class="home">
    <article class="card hero">${hp ? heroHTML(hp, act) : heroEmpty()}</article>
    <aside class="side">
      <div class="stats">
        <div class="card tile"><b>${num(ps.length)}</b><span>مشروع<br>${num(act.length)} قيد العمل</span></div>
        <div class="card tile"><b>${num(st.itemsDone)}<small> / ${num(st.items)}</small></b><span>عنصر رئيسي<br>اكتمل</span></div>
        <div class="card tile"><b>${num(P(st.f))}٪</b><span>نسبة الإنجاز<br>في كل المشاريع</span></div>
      </div>
      <div class="card recent">
        <div class="sec-h"><h3>آخر ما أُنجز</h3><a href="#/log">السجل كاملًا ←</a></div>
        <div class="paged" id="pg-recent"></div>
      </div>
    </aside>
    <article class="card others">
      <div class="sec-h"><h3>${hp ? 'بقية المشاريع' : 'المشاريع'}</h3><a href="#/projects">كل المشاريع ←</a></div>
      <div class="paged" id="pg-others"></div>
    </article>
  </section>`;
  if (hp) {
    const cl = currentLeaf(hp), top = cl ? (cl.path[0] || cl.n) : null;
    paged('hero-items', $('#pg-hero'), hp.items, {
      minW: 400, h: 40, gap: 8, empty: 'لم تُضَف عناصر لهذا المشروع بعد',
      render: n => `<a class="hrow" href="#/p/${hp.id}/v/${n.id}" title="${esc(n.name)}"><span class="hname">${top === n && hp.status === 'active' ? '<i class="dot"></i>' : ''}${esc(n.name)}</span>${pipeline(n, true)}<span class="hp">${num(P(nodeProgress(n)))}٪</span></a>`,
    });
  }
  paged('recent', $('#pg-recent'), DATA.log, { cols: 1, h: 52, gap: 0, empty: 'لم يُسجَّل إنجاز بعد', render: logMini });
  paged('others', $('#pg-others'), ps.filter(p => p !== hp), {
    minW: 220, h: 96, empty: DATA.projects.length ? 'لا مشاريع أخرى' : 'لا مشاريع بعد',
    render: p => { const f = projectProgress(p); return `<a class="mcard" href="#/p/${p.id}"><div class="mcard-t"><b>${esc(p.name)}</b>${pill(p.status)}</div>${bar(f)}<div class="mcard-f"><span>اكتمل ${num(P(f))}٪</span><span>${num(p.items.length)} ${esc(unitOf(p))}</span></div></a>`; },
  });
  UI.mainKey = 'others';
}
function nowLine(p) {
  const cl = currentLeaf(p); if (!cl) return '';
  const s = leafStep(cl.n);
  return `<div class="now"><span class="now-l">العمل الآن على:</span><b>${esc(pathName(p, cl.n.id))}</b>${s && cl.n.stages.length ? `<span class="arrow">←</span><span class="stage-tag ${s.status === 'doing' ? 'doing' : 'todo'}">${esc(s.label)}</span>` : ''}</div>`;
}
function heroHTML(p, act) {
  const f = projectProgress(p);
  const delivered = p.items.filter(nodeDone).length;
  return `
  ${act.length > 1 ? `<div class="hero-switch">${act.map((a, k) => `<button data-act="hero" data-i="${k}" class="${a === p ? 'on' : ''}">${esc(a.name)}</button>`).join('')}</div>` : ''}
  <div class="hero-body">
    ${ringBox(f, 190, 15, 'مُنجَز')}
    <div class="hero-info">
      <span class="pill live"><i class="dot"></i>جارٍ العمل الآن</span>
      <h1>${esc(p.name)}</h1>
      ${p.desc ? `<p class="desc">${esc(p.desc)}</p>` : ''}
      <div class="split">
        <div><b>${num(P(f))}٪</b><span>اكتمل</span></div>
        <div class="rem"><b>${num(100 - P(f))}٪</b><span>متبقٍّ</span></div>
        <div><b>${num(delivered)} / ${num(p.items.length)}</b><span>${esc(unitOf(p))} مكتمل</span></div>
      </div>
      ${nowLine(p)}
    </div>
  </div>
  <div class="hero-items-h"><h3>محتوى المشروع</h3><a class="btn sm" href="#/p/${p.id}">التفاصيل الكاملة ←</a></div>
  <div class="paged" id="pg-hero"></div>`;
}
function heroEmpty() {
  const none = !DATA.projects.length;
  return `<div class="hero-empty">
    <h2>${none ? 'لا توجد مشاريع بعد' : 'لا يوجد مشروع قيد العمل الآن'}</h2>
    <p>${none ? (isEditor() ? 'ابدأ بإضافة مشروعك الأول من «إدارة المشاريع».' : 'ستظهر المشاريع هنا فور إضافتها.') : 'المشاريع الحالية في القائمة بالأسفل، ويمكن فتح أي منها لرؤية تفاصيله.'}</p>
    ${none && isEditor() ? '<a class="btn primary" href="#/admin">إدارة المشاريع ←</a>' : ''}
  </div>`;
}
const logMini = l => `<div class="lmini"><span class="ck">✓</span><div><b>${l.stage ? `${esc(l.stage)} — ${esc(l.item)}` : `اكتمل: ${esc(l.item)}`}</b><small>${esc(l.project)} · ${ago(l.date)}</small></div></div>`;

function viewProjects(v) {
  const f = UI.filter;
  const all = sortedProjects(DATA.projects);
  const list = all.filter(p => f === 'all' || p.status === f);
  const opts = [['all', 'الكل'], ...Object.entries(PSTATUS).map(([k, s]) => [k, s.label])];
  v.innerHTML = `<div class="page-h">
      <div><h2>المشاريع</h2><p>${num(all.length)} مشروع · ${num(all.filter(p => p.status === 'active').length)} قيد العمل الآن</p></div>
      <div class="filters">${opts.map(([k, l]) => { const c = k === 'all' ? all.length : all.filter(p => p.status === k).length; return `<button data-act="filter" data-f="${k}" class="${f === k ? 'on' : ''}">${l}<small>${num(c)}</small></button>`; }).join('')}</div>
    </div>
    <div class="paged grow" id="pg-projects"></div>`;
  paged('projects-' + f, $('#pg-projects'), list, { minW: 300, h: 196, gap: 16, render: projectCard, empty: DATA.projects.length ? 'لا مشاريع في هذا التصنيف' : 'لا مشاريع بعد' });
  UI.mainKey = 'projects-' + f;
}
function projectCard(p) {
  const f = projectProgress(p), cl = currentLeaf(p);
  const delivered = p.items.filter(nodeDone).length;
  const s = cl && leafStep(cl.n);
  const now = p.items.length && delivered === p.items.length ? 'اكتمل المشروع كله'
    : cl ? `${p.status === 'active' ? 'الآن' : 'متوقف عند'}: <b>${esc(pathName(p, cl.n.id))}</b>${s && cl.n.stages.length ? ' ← ' + esc(s.label) : ''}` : 'لم يُضَف محتوى بعد';
  return `<a class="card pcard" href="#/p/${p.id}">
    <div class="pc-head">${pill(p.status)}<span class="pc-count">${num(delivered)} من ${num(p.items.length)} ${esc(unitOf(p))} مكتمل</span></div>
    <h3>${esc(p.name)}</h3>
    ${p.desc ? `<p class="desc">${esc(p.desc)}</p>` : '<p class="desc">&nbsp;</p>'}
    ${bar(f)}
    <div class="pc-foot"><span>اكتمل <b>${num(P(f))}٪</b></span><span>متبقٍّ <b>${num(100 - P(f))}٪</b></span></div>
    <div class="pc-now">${now}</div>
  </a>`;
}
function actionsFor(pid, iid) {
  if (isEditor()) return `<button class="btn sm" data-act="goto-admin" data-pid="${pid}">✎ تعديل في الإدارة</button>`;
  return `<button class="btn sm" data-act="compose" data-pid="${pid}" ${iid ? `data-iid="${iid}"` : ''}>✉ توجيه بخصوص هذا</button>
    <button class="btn sm primary" data-act="compose" data-pid="${pid}" ${iid ? `data-iid="${iid}"` : ''} data-focus="1">⚑ اطلب العمل عليه الآن</button>`;
}
// صفوف قائمة من العناصر (للمشروع أو لعنصر فيه عناصر فرعية)
function nodeRows(key, el, p, list) {
  const cl = currentLeaf(p), curIds = cl ? new Set([...cl.path, cl.n].map(n => n.id)) : new Set();
  paged(key, el, list, {
    cols: 1, h: innerWidth <= 860 ? 92 : 78, gap: 10, empty: 'لم يُضَف محتوى هنا بعد',
    render: (n, k) => {
      const cur = curIds.has(n.id);
      return `<a class="irow ${cur ? 'cur' : ''}" href="#/p/${p.id}/v/${n.id}">
        <span class="inum">${num(k + 1)}</span>
        <div class="iname"><b title="${esc(n.name)}">${isGroup(n) ? '<i class="fold">▤</i>' : ''}${esc(n.name)}</b><div>${stageLine(n)}${cur && p.status === 'active' ? '<span class="pill live sm"><i class="dot"></i>جارٍ</span>' : ''}</div></div>
        ${pipeline(n)}
        <div class="ipct"><b>${num(P(nodeProgress(n)))}٪</b>${bar(nodeProgress(n))}</div>
      </a>`;
    },
  });
}
function countsBox(list) {
  const done = list.filter(nodeDone).length, prog = list.filter(n => !nodeDone(n) && nodeStarted(n)).length;
  return `<div class="ph-stats">
    <div class="ms"><b>${num(list.length)}</b><span>العدد</span></div>
    <div class="ms"><b>${num(done)}</b><span>مكتمل</span></div>
    <div class="ms"><b>${num(prog)}</b><span>قيد العمل</span></div>
    <div class="ms"><b>${num(list.length - done - prog)}</b><span>لم يبدأ</span></div>
  </div>`;
}
const legendHTML = '<div class="legend"><span><i class="l-done"></i>تمّت</span><span><i class="l-doing"></i>جارية الآن</span><span><i class="l-todo"></i>لم تبدأ</span><span class="sp"></span><span>اضغط على أي عنصر لفتح تفاصيله</span></div>';

function viewProject(v, r) {
  const p = findP(r.pid);
  if (!p) return notFound(v);
  const f = projectProgress(p);
  v.innerHTML = `<div class="crumbs"><a href="#/projects">المشاريع</a><span>‹</span><b>${esc(p.name)}</b><span class="sp"></span>${actionsFor(p.id)}</div>
    <section class="card phead">
      ${ringBox(f, 108, 10, '', true)}
      <div class="ph-info">
        <div class="ph-t"><h2>${esc(p.name)}</h2>${pill(p.status)}</div>
        ${p.desc ? `<p class="desc">${esc(p.desc)}</p>` : ''}
        <div class="ph-bar"><div class="bar big"><i style="width:${P(f)}%"></i></div>
          <div class="ph-legend"><span>اكتمل <b>${num(P(f))}٪</b></span><span class="rem">متبقٍّ <b>${num(100 - P(f))}٪</b></span></div></div>
      </div>
      ${countsBox(p.items)}
    </section>
    ${legendHTML}
    <div class="paged grow" id="pg-items"></div>`;
  nodeRows('items-' + p.id, $('#pg-items'), p, p.items);
  UI.mainKey = 'items-' + p.id;
}

function crumbsFor(p, l, extra) {
  return `<div class="crumbs"><a href="#/projects">المشاريع</a><span>‹</span><a href="#/p/${p.id}">${esc(p.name)}</a>${l.path.map(a => `<span>‹</span><a href="#/p/${p.id}/v/${a.id}">${esc(a.name)}</a>`).join('')}<span>‹</span><b>${esc(l.node.name)}</b><span class="sp"></span>${extra}</div>`;
}
function viewItem(v, r) {
  const p = findP(r.pid), l = p && locate(p, r.iid);
  if (!l) return notFound(v);
  const it = l.node, k = l.list.indexOf(it), prev = l.list[k - 1], next = l.list[k + 1];
  const f = nodeProgress(it);
  const nav = `<div class="inav">
      ${prev ? `<a class="btn ghost" href="#/p/${p.id}/v/${prev.id}" title="${esc(prev.name)}">→ <span>${esc(prev.name)}</span></a>` : ''}
      ${next ? `<a class="btn ghost" href="#/p/${p.id}/v/${next.id}" title="${esc(next.name)}"><span>${esc(next.name)}</span> ←</a>` : ''}
    </div>`;
  UI.itemNav = { prev: prev && `#/p/${p.id}/v/${prev.id}`, next: next && `#/p/${p.id}/v/${next.id}` };
  if (isGroup(it)) {
    v.innerHTML = `${crumbsFor(p, l, actionsFor(p.id, it.id))}
      <section class="card ihead">
        ${ringBox(f, 108, 10, '', true)}
        <div class="ph-info"><h2>${esc(it.name)}</h2><p class="desc">${stageLine(it)}</p>${it.note ? `<div class="note">${esc(it.note)}</div>` : ''}</div>
        ${countsBox(kids(it))}
        ${nav}
      </section>
      ${legendHTML}
      <div class="paged grow" id="pg-kids"></div>`;
    nodeRows('kids-' + it.id, $('#pg-kids'), p, kids(it));
    UI.mainKey = 'kids-' + it.id;
    return;
  }
  const s = leafStep(it);
  const line = nodeDone(it) ? 'اكتمل بحمد الله.'
    : !it.stages.length ? (it.status === 'doing' ? 'جارٍ العمل عليه الآن.' : 'لم يبدأ العمل عليه بعد.')
    : s.status === 'doing' ? `جارٍ الآن: ${esc(s.label)} — أُنجزت ${num(doneCount(it))} من ${num(it.stages.length)} مراحل.`
    : `${doneCount(it) ? 'المرحلة التالية' : 'لم يبدأ العمل بعد — أول مرحلة'}: ${esc(s.label)}`;
  v.innerHTML = `${crumbsFor(p, l, actionsFor(p.id, it.id))}
    <section class="card ihead">
      ${ringBox(f, 108, 10, '', true)}
      <div class="ph-info">
        <h2>${esc(it.name)}</h2>
        <p class="desc">${line}</p>
        ${it.note ? `<div class="note">${esc(it.note)}</div>` : ''}
      </div>
      ${nav}
    </section>
    <section class="card steps-card">
      <h3>${it.stages.length ? 'مراحل العمل' : 'الحالة'}</h3>
      ${it.stages.length ? `<ol class="steps" style="--n:${it.stages.length}">${it.stages.map((s, n) => `<li class="step ${s.status}">
        <div class="sc">${s.status === 'done' ? '✓' : num(n + 1)}</div>
        <b>${esc(s.name)}</b>
        <span class="ss">${SSTATUS[s.status]}</span>
        ${s.date ? `<time>${fmtDate(s.date)}</time>` : ''}
        ${s.note ? `<p title="${esc(s.note)}">${esc(s.note)}</p>` : ''}
      </li>`).join('')}</ol>` : `<div class="solo ${it.status}"><div class="sc">${it.status === 'done' ? '✓' : it.status === 'doing' ? '●' : '…'}</div><b>${it.status === 'done' ? 'تمّ' : it.status === 'doing' ? 'جارٍ العمل عليه' : 'لم يبدأ'}</b></div>`}
    </section>`;
}

function viewLog(v) {
  v.innerHTML = `<div class="page-h"><div><h2>سجل الإنجاز</h2><p>كل ما تمّ، الأحدث أولًا · ${num(DATA.log.length)} إنجاز</p></div></div>
    <div class="paged grow" id="pg-log"></div>`;
  paged('log', $('#pg-log'), DATA.log, {
    cols: 1, h: 58, gap: 8, empty: 'لم يُسجَّل إنجاز بعد',
    render: l => {
      const p = findP(l.pid), ok = p && locate(p, l.iid);
      return `<a class="lrow" ${ok ? `href="#/p/${l.pid}/v/${l.iid}"` : ''}><time>${fmtDate(l.date, true)}</time><span class="ck">✓</span><div>${l.stage ? `تمّت مرحلة <b>${esc(l.stage)}</b> في <b>${esc(l.item)}</b>` : `اكتمل <b>${esc(l.item)}</b>`} <span>— ${esc(l.project)}</span></div></a>`;
    },
  });
  UI.mainKey = 'log';
}
function notFound(v) {
  v.innerHTML = `<div class="hero-empty"><h2>الصفحة غير موجودة</h2><p>ربما حُذف هذا العنصر. <a href="#/" style="color:var(--teal)">العودة للرئيسية</a></p></div>`;
}

/* =================== التوجيهات =================== */
function dirCard(x) {
  const p = x.pid && findP(x.pid), i = p && x.iid ? locate(p, x.iid)?.node : null;
  const ref = p ? `<a class="dc-ref" href="#/p/${p.id}${i ? '/v/' + i.id : ''}">↳ ${esc(p.name)}${i ? ' ‹ ' + esc(pathName(p, i.id)) : ''}</a>` : '';
  let acts = '';
  if (isEditor()) {
    if (x.kind === 'focus' && x.status !== 'done' && p) acts += `<button class="btn sm primary" data-act="dfocus" data-id="${x.id}">▶ ابدأ العمل عليه</button>`;
    if (x.status === 'new') acts += `<button class="btn sm" data-act="dstatus" data-id="${x.id}" data-s="seen">تم الاطلاع</button>`;
    if (x.status !== 'done') acts += `<button class="btn sm" data-act="dstatus" data-id="${x.id}" data-s="done">✓ تم التنفيذ</button>`;
    else acts += `<button class="btn sm ghost" data-act="dstatus" data-id="${x.id}" data-s="seen">إعادة فتحه</button>`;
    acts += `<button class="btn sm ghost" data-act="dreply" data-id="${x.id}">${x.reply ? 'تعديل الرد' : '↩ رد'}</button>`;
  } else {
    acts += `<button class="btn sm ghost danger" data-act="ddel" data-id="${x.id}">حذف</button>`;
  }
  return `<div class="dcard ${x.priority} st-${x.status}">
    <div class="dc-h"><span class="pill ${PRIO[x.priority].cls}">${PRIO[x.priority].label}</span>${x.kind === 'focus' ? '<span class="pill pr-focus">⚑ طلب بدء العمل</span>' : ''}<span class="dc-date" title="${fmtDate(x.date, true)}">${ago(x.date)}</span><span class="sp"></span><span class="pill ${DSTATUS[x.status].cls}">${DSTATUS[x.status].label}</span></div>
    <p class="dc-t" title="${esc(x.text)}">${esc(x.text)}</p>
    ${ref}
    ${x.reply ? `<div class="dc-reply" title="${esc(x.reply)}"><b>${isEditor() ? 'ردّك' : 'الرد'}:</b> ${esc(x.reply)}</div>` : ''}
    <div class="dc-act">${acts}</div>
  </div>`;
}
function dirList(v, title, sub, extra) {
  const f = UI.dfilter;
  const all = DATA.directives;
  const opts = [['open', 'المفتوحة', all.filter(x => x.status !== 'done').length], ['new', 'الجديدة', all.filter(x => x.status === 'new').length], ['done', 'المنفَّذة', all.filter(x => x.status === 'done').length], ['all', 'الكل', all.length]];
  const list = all.filter(x => f === 'all' || (f === 'open' ? x.status !== 'done' : x.status === f));
  v.innerHTML = `<div class="page-h"><div><h2>${title}</h2><p>${sub}</p></div>
      <div class="filters">${opts.map(([k, l, c]) => `<button data-act="dfilter" data-f="${k}" class="${f === k ? 'on' : ''}">${l}<small>${num(c)}</small></button>`).join('')}${extra || ''}</div></div>
    <div class="paged grow" id="pg-dirs"></div>`;
  paged('dirs-' + f, $('#pg-dirs'), list, { minW: 380, h: 196, gap: 14, render: dirCard, empty: isEditor() ? 'لا توجيهات هنا' : 'لا توجيهات هنا — أرسل توجيهًا من زر «＋ توجيه جديد»' });
  UI.mainKey = 'dirs-' + f;
}
const viewInbox = v => dirList(v, 'توجيهات الشيخ', 'ما يطلبه الشيخ أو ينبّه عليه — يرى الشيخ حالة كل توجيه وردّك عليه.');
const viewNotes = v => dirList(v, 'توجيهاتي', 'ما أرسلتَه للمحرِّر وحالته: لم يُطَّلع عليه ← تم الاطلاع ← تم التنفيذ.', '<button class="btn sm primary" data-act="compose">＋ توجيه جديد</button>');

function openCompose(pre = {}) {
  UI.modal = { type: 'compose' };
  const ps = sortedProjects(DATA.projects);
  const d = $('#dlg');
  d.innerHTML = `<form method="dialog" class="modal" style="width:min(640px,94vw)">
    <div class="m-h"><h3>${pre.focus ? '⚑ طلب بدء العمل' : '✉ توجيه جديد'}</h3><button class="ico" value="close" aria-label="إغلاق">✕</button></div>
    <label class="fl">النص<textarea id="dText" rows="4" placeholder="${pre.focus ? 'ملاحظة مع الطلب (اختياري)…' : 'اكتب التوجيه أو التنبيه…'}"></textarea></label>
    <div class="form-grid">
      <label>بخصوص مشروع (اختياري)<select id="dProj"><option value="">— عام —</option>${ps.map(p => `<option value="${p.id}" ${pre.pid === p.id ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select></label>
      <label>فيديو محدد (اختياري)<select id="dItem">${itemOptions(pre.pid, pre.iid)}</select></label>
    </div>
    <div class="fl">الأهمية<div class="seg-status" id="dPrio">${Object.entries(PRIO).map(([k, s]) => `<label class="segr"><input type="radio" name="prio" value="${k}" ${k === (pre.focus ? 'important' : 'normal') ? 'checked' : ''}><span>${s.label}</span></label>`).join('')}</div></div>
    <label class="chk"><input type="checkbox" id="dFocus" ${pre.focus ? 'checked' : ''}> اطلب البدء في العمل عليه الآن</label>
    <div class="m-f"><span class="sp"></span><button class="btn ghost" value="close">إلغاء</button><button type="button" class="btn primary" data-act="send-dir">إرسال</button></div>
  </form>`;
  if (!d.open) d.showModal();
  setTimeout(() => $('#dText')?.focus(), 30);
}
function itemOptions(pid, iid) {
  const p = pid && findP(pid);
  const opts = [];
  if (p) walk(p.items, (n, path) => opts.push(`<option value="${n.id}" ${iid === n.id ? 'selected' : ''}>${'\u00a0\u00a0'.repeat(path.length)}${path.length ? '↳ ' : ''}${esc(n.name)}</option>`));
  return `<option value="">— المشروع كله —</option>${opts.join('')}`;
}
function sendDirective() {
  const text = $('#dText').value.trim(), pid = $('#dProj').value || null, iid = $('#dItem').value || null;
  const focus = $('#dFocus').checked, priority = (document.querySelector('input[name=prio]:checked') || {}).value || 'normal';
  if (focus && !pid) return toast('اختر المشروع الذي تطلب البدء فيه', 'err');
  if (!text && !focus) return toast('اكتب نص التوجيه أولًا', 'err');
  let t = text;
  if (focus && !t) { const p = findP(pid); t = `اعمل على «${iid ? pathName(p, iid) : p.name}» الآن.`; }
  const x = { id: uid(), date: nowIso(), text: t, priority, kind: focus ? 'focus' : 'note', pid, iid, status: 'new', reply: '', replyDate: '', doneDate: '' };
  $('#dlg').close();
  mutate(d => { if (!d.directives.some(y => y.id === x.id)) d.directives.unshift({ ...x }); });
  toast('أُرسل التوجيه ✓', 'ok');
}
function openReply(id) {
  const x = DATA.directives.find(y => y.id === id); if (!x) return;
  UI.modal = { type: 'reply', id };
  const d = $('#dlg');
  d.innerHTML = `<form method="dialog" class="modal" style="width:min(600px,94vw)">
    <div class="m-h"><h3>↩ الرد على التوجيه</h3><button class="ico" value="close">✕</button></div>
    <div class="note" style="margin:0">${esc(x.text)}</div>
    <textarea id="rText" rows="4" placeholder="اكتب ردّك…">${esc(x.reply)}</textarea>
    <div class="m-f"><span class="sp"></span><button class="btn ghost" value="close">إلغاء</button><button type="button" class="btn primary" data-act="save-reply" data-id="${id}">حفظ الرد</button></div>
  </form>`;
  if (!d.open) d.showModal();
  setTimeout(() => $('#rText')?.focus(), 30);
}

/* =================== إدارة المشاريع (المحرِّر) =================== */
function viewAdmin(v) {
  let sel = UI.adminSel;
  if (!(sel === 'settings' || (sel && findP(sel)))) sel = sortedProjects(DATA.projects)[0]?.id || null;
  UI.adminSel = sel;
  const nNew = newDirs().length;
  v.innerHTML = `<div class="card admin-bar">
      <div><h2>إدارة المشاريع</h2><p class="hint" style="margin:0">كل تعديل يُحفظ تلقائيًا ويظهر للشيخ مباشرة.</p></div>
      <div class="admin-actions">
        ${nNew ? `<a class="btn ${newDirs().some(x => x.priority === 'urgent') ? 'danger' : ''}" href="#/inbox">📩 ${num(nNew)} توجيه جديد</a>` : ''}
        <a class="btn ghost" href="#/">صفحة المتابعة كما يراها الشيخ ←</a>
      </div>
    </div>
    <div class="admin">
      <nav class="card alist">
        <h4>المشاريع</h4>
        ${sortedProjects(DATA.projects).map(p => `<button class="aitem ${sel === p.id ? 'on' : ''}" data-act="asel" data-id="${p.id}"><span>${esc(p.name)}</span>${pill(p.status)}</button>`).join('') || '<p class="hint" style="margin:4px 8px">لا مشاريع بعد — أضف أول مشروع ↓</p>'}
        <div class="anew"><input id="newProject" placeholder="اسم مشروع جديد…" data-enter="add-project"><button class="btn sm primary" data-act="add-project">إضافة</button></div>
        <hr>
        <button class="aitem ${sel === 'settings' ? 'on' : ''}" data-act="asel" data-id="settings"><span>⚙ الإعدادات وكلمات المرور</span></button>
      </nav>
      <section class="card aed">${sel === 'settings' ? settingsEd() : projectEd(findP(sel))}</section>
    </div>`;
}

function projectEd(p) {
  if (!p) return `<div class="hero-empty"><h2>أضف مشروعك الأول</h2><p>اكتب اسم المشروع في القائمة الجانبية ثم «إضافة».</p></div>`;
  const f = projectProgress(p);
  const dirs = DATA.directives.filter(x => x.pid === p.id && x.status !== 'done');
  return `<div class="ed-h">
      <input class="title-in" data-bind="p.name" data-pid="${p.id}" value="${esc(p.name)}" aria-label="اسم المشروع">
      <button class="btn ghost danger sm" data-act="del-project" data-pid="${p.id}">حذف المشروع</button>
    </div>
    <div class="form-grid ed-meta">
      <label>وصف مختصر يظهر للشيخ (اختياري)<input data-bind="p.desc" data-pid="${p.id}" value="${esc(p.desc)}"></label>
      <label>اسم العنصر الرئيسي في هذا المشروع<input data-bind="p.unit" data-pid="${p.id}" value="${esc(p.unit)}" placeholder="مثل: فيديو، مرحلة، درس، باب" list="unitList"></label>
      <datalist id="unitList"><option value="فيديو"><option value="مرحلة"><option value="درس"><option value="باب"><option value="مجلس"><option value="حلقة"></datalist>
    </div>
    <div class="workrow">
      <div class="seg-status">${Object.entries(PSTATUS).map(([k, s]) => `<button class="${p.status === k ? 'on ' + s.cls : ''}" data-act="pstatus" data-pid="${p.id}" data-s="${k}">${s.label}</button>`).join('')}</div>
      ${p.status !== 'active' ? `<button class="btn primary" data-act="pstatus" data-pid="${p.id}" data-s="active">▶ أعمل عليه الآن</button>` : '<span class="pill live"><i class="dot"></i>يظهر في الرئيسية كمشروع جارٍ</span>'}
      <span class="hint" style="margin:0 auto 0 0">الإنجاز: <b>${num(P(f))}٪</b></span>
    </div>
    ${dirs.length ? `<div class="ed-dirs"><h4>📩 توجيهات الشيخ على هذا المشروع</h4>${dirs.map(x => `<div class="ed-dir ${x.priority}"><span class="pill ${PRIO[x.priority].cls}">${PRIO[x.priority].label}</span><span class="t">${esc(x.text)}</span><a href="#/inbox" class="hint" style="margin:0">في صندوق التوجيهات ←</a></div>`).join('')}</div>` : ''}
    <div class="ed-sec">
      <div class="tree-h"><h4>محتوى المشروع</h4><button class="btn primary" data-act="add-kids" data-pid="${p.id}">＋ إضافة ${esc(unitOf(p))}</button></div>
      <div class="howbox">
        <b>كيف أرتّب المشروع؟</b>
        <span><b>＋</b> بجوار أي عنصر يضيف بداخله عناصر فرعية (مرحلة كبيرة ← مراحل فرعية ← …) بلا حدّ.</span>
        <span>العنصر الذي ليس بداخله شيء: إمّا له <b>مراحل عمل</b> تضغط عليها (لم تبدأ ← جارية ← تمّت)، أو تعلّمه كله <b>تمّ</b> بضغطة.</span>
        <span>النسبة تُحسب تلقائيًا من الأسفل إلى الأعلى. <b>●</b> = ما تعمل عليه الآن، <b>✎</b> = تعديل المراحل والملاحظات.</span>
      </div>
      ${p.items.length ? `<div class="tree">${treeRows(p, p.items, '', 0)}</div>` : `<div class="empty" style="height:auto;margin-top:10px">المشروع فارغ — اضغط «＋ إضافة ${esc(unitOf(p))}» لتضيف أول عناصره</div>`}
    </div>`;
}
function treeRows(p, list, prefix, depth) {
  const cl = currentLeaf(p);
  return list.map((n, k) => {
    const no = prefix ? `${prefix}.${num(k + 1)}` : num(k + 1);
    const group = isGroup(n), closed = UI.collapsed.has(n.id), cur = cl && cl.n === n;
    const ids = `data-pid="${p.id}" data-iid="${n.id}"`;
    let body;
    if (group) body = closed ? `<div class="hint grp-sum">${stageLine(n)} · ${num(kids(n).length)} عنصر بداخله (مطويّ)</div>` : `<div class="kids">${treeRows(p, kids(n), no, depth + 1)}</div>`;
    else if (n.stages.length) body = `<div class="chips">${n.stages.map(s => `<button class="chip ${s.status}" data-act="cycle" ${ids} data-sid="${s.id}" title="${SSTATUS[s.status]}${s.date ? ' — ' + fmtDate(s.date) : ''}">${s.status === 'done' ? '✓ ' : s.status === 'doing' ? '● ' : ''}${esc(s.name)}</button>`).join('')}</div>`;
    else body = `<div class="chips"><button class="chip ${n.status}" data-act="cycle-node" ${ids}>${n.status === 'done' ? '✓ تمّ' : n.status === 'doing' ? '● جارٍ العمل عليه' : 'لم يبدأ — اضغط للتغيير'}</button><span class="hint" style="margin:0">بلا مراحل عمل (أضفها من ✎ إن أردت)</span></div>`;
    return `<div class="arow ${cur ? 'cur' : ''} ${group ? 'grp' : ''} d${Math.min(depth, 3)}">
      <div class="ar-top">
        ${group ? `<button class="ico tog" data-act="toggle" data-id="${n.id}" title="${closed ? 'فتح' : 'طيّ'}">${closed ? '◂' : '▾'}</button>` : ''}
        <span class="inum">${no}</span>
        <input data-bind="i.name" ${ids} value="${esc(n.name)}" aria-label="الاسم">
        <span class="pct">${num(P(nodeProgress(n)))}٪</span>
        ${group ? '' : `<button class="ico ${cur ? 'on' : ''}" data-act="set-current" ${ids} title="هذا ما أعمل عليه الآن">●</button>`}
        <button class="ico add" data-act="add-kids" ${ids} title="إضافة عناصر فرعية داخل «${esc(n.name)}»">＋</button>
        <button class="ico" data-act="edit-item" ${ids} title="تعديل: المراحل والملاحظات">✎</button>
        <button class="ico" data-act="move" ${ids} data-d="-1" title="تحريك لأعلى" ${k === 0 ? 'disabled' : ''}>↑</button>
        <button class="ico" data-act="move" ${ids} data-d="1" title="تحريك لأسفل" ${k === list.length - 1 ? 'disabled' : ''}>↓</button>
        <button class="ico danger" data-act="del-item" ${ids} title="حذف">✕</button>
      </div>
      ${body}
    </div>`;
  }).join('');
}
function settingsEd() {
  const pwBox = (role, title) => `<div class="secbox"><h4>${title}</h4>
    <div class="form-grid"><input type="password" id="pw-${role}-1" placeholder="كلمة المرور الجديدة" autocomplete="new-password"><input type="password" id="pw-${role}-2" placeholder="تأكيدها" autocomplete="new-password"></div>
    <button class="btn sm" data-act="sec-pw" data-role="${role}">تغيير</button></div>`;
  return `<div class="ed-sec" style="margin-top:0">
      <h3>إعدادات الصفحة</h3>
      <div class="form-grid" style="margin-top:10px">
        <label>عنوان الصفحة<input data-bind="site.title" value="${esc(DATA.site.title)}"></label>
        <label>السطر الفرعي<input data-bind="site.subtitle" value="${esc(DATA.site.subtitle)}"></label>
      </div>
      <label class="fl" style="margin-top:14px">مراحل العمل الافتراضية لكل فيديو جديد (كل مرحلة في سطر)
        <textarea data-bind="tpl" rows="8">${esc(DATA.stageTemplate.join('\n'))}</textarea></label>
      <p class="hint">تغييرها لا يمسّ الفيديوهات الموجودة؛ لتطبيقها على فيديو قائم افتح ✎ ثم «إعادة للمراحل الافتراضية».</p>
    </div>
    <div class="ed-sec">
      <h3>كلمات المرور</h3>
      <p class="hint">التغيير يسري خلال دقيقة أو دقيقتين. من دخل قبل التغيير وفعّل «تذكّرني» يبقى داخلًا على جهازه حتى يخرج.</p>
      <div class="secgrid">${pwBox('editor', 'كلمة مرورك (المحرِّر)')}${pwBox('sheikh', 'كلمة مرور الشيخ')}</div>
    </div>
    <div class="ed-sec">
      <h3>مفتاح GitHub</h3>
      <p class="hint">المستودع: <code>${esc(SES.owner)}/${esc(SES.repo)}</code> — المفتاح محفوظ مشفّرًا. جدّده هنا قبل انتهاء صلاحيته.</p>
      <div class="workrow" style="margin-top:0"><input dir="ltr" type="password" id="newToken" placeholder="github_pat_… (مفتاح جديد)" autocomplete="off" style="flex:1;min-width:220px"><button class="btn sm" data-act="sec-token">حفظ المفتاح الجديد</button></div>
    </div>
    <div class="ed-sec">
      <h3>نسخة احتياطية</h3>
      <div class="workrow" style="margin-top:6px">
        <button class="btn sm" data-act="download">تنزيل نسخة (JSON)</button>
        <label class="btn sm ghost">استعادة من نسخة<input type="file" accept=".json,application/json" data-file="import" hidden></label>
      </div>
    </div>`;
}

/* ---------- add dialog ---------- */
function openAdd(pid, parentId) {
  const p = findP(pid); if (!p) return;
  const par = parentId ? locate(p, parentId)?.node : null;
  UI.modal = { type: 'add', pid, parentId: par ? par.id : null };
  const d = $('#dlg');
  d.innerHTML = `<form method="dialog" class="modal" style="width:min(640px,94vw)">
    <div class="m-h"><h3>${par ? `＋ إضافة داخل «${esc(par.name)}»` : `＋ إضافة إلى «${esc(p.name)}»`}</h3><button class="ico" value="close" aria-label="إغلاق">✕</button></div>
    <label class="fl">الأسماء — كل سطر عنصر مستقل
      <textarea id="aNames" rows="6" placeholder="${par ? 'مثال:\nالمرحلة الفرعية الأولى\nالمرحلة الفرعية الثانية' : 'مثال:\nالفيديو الأول\nالفيديو الثاني\nالفيديو الثالث'}"></textarea></label>
    <div class="fl">كيف تُتابَع هذه العناصر؟
      <label class="opt"><input type="radio" name="aMode" value="tpl" checked><span><b>بمراحل العمل</b><small>${DATA.stageTemplate.map(esc).join(' ← ')}</small></span></label>
      <label class="opt"><input type="radio" name="aMode" value="none"><span><b>بدون مراحل</b><small>تعلّم العنصر كله: لم يبدأ / جارٍ / تمّ — أو تضيف بداخله عناصر فرعية لاحقًا</small></span></label>
    </div>
    ${par && !isGroup(par) && par.stages.length ? `<p class="hint" style="margin:0">«${esc(par.name)}» له مراحل عمل الآن؛ بعد الإضافة تُحسب نسبته من العناصر الفرعية بدلًا منها.</p>` : ''}
    <div class="m-f"><span class="hint" style="margin:0">مراحل العمل الافتراضية تُعدَّل من الإعدادات.</span><span class="sp"></span><button class="btn ghost" value="close">إلغاء</button><button type="button" class="btn primary" data-act="do-add">إضافة</button></div>
  </form>`;
  if (!d.open) d.showModal();
  setTimeout(() => $('#aNames')?.focus(), 30);
}
function doAdd() {
  const { pid, parentId } = UI.modal || {};
  const names = ($('#aNames').value || '').split('\n').map(x => x.trim()).filter(Boolean);
  if (!names.length) { $('#aNames').focus(); return toast('اكتب اسمًا واحدًا على الأقل', 'err'); }
  const withStages = (document.querySelector('input[name=aMode]:checked') || {}).value !== 'none';
  const items = names.map(name => ({ id: uid(), name, sids: Array.from({ length: 30 }, uid) }));
  $('#dlg').close();
  if (parentId) UI.collapsed.delete(parentId);
  mutate(d => {
    const p = d.projects.find(x => x.id === pid); if (!p) return;
    const target = parentId ? locate(p, parentId)?.node : null;
    if (parentId && !target) return;
    const list = target ? (target.children = target.children || []) : p.items;
    items.forEach(it => { if (!locate(p, it.id)) list.push({ id: it.id, name: it.name, note: '', status: 'todo', stages: withStages ? newStages(d, it.sids) : [], children: [] }); });
  });
  renderKeep();
  toast(`أُضيف ${num(items.length)} ✓`, 'ok');
}

/* ---------- item editor (dialog) ---------- */
function openItem(pid, iid) { UI.modal = { type: 'item', pid, iid }; drawModal(); const d = $('#dlg'); if (!d.open) d.showModal(); }
function drawModal() {
  const p = findP(UI.modal.pid), l = p && locate(p, UI.modal.iid), i = l && l.node;
  if (!i) return $('#dlg').close();
  const ids = `data-pid="${p.id}" data-iid="${i.id}"`;
  const group = isGroup(i);
  $('#dlg').innerHTML = `<form method="dialog" class="modal">
    <div class="m-h"><h3>${esc(pathName(p, i.id))}</h3><button class="ico" value="close" aria-label="إغلاق">✕</button></div>
    <div class="form-grid">
      <label>الاسم<input data-bind="i.name" ${ids} value="${esc(i.name)}"></label>
      <label>ملاحظة تظهر للشيخ (اختياري)<input data-bind="i.note" ${ids} value="${esc(i.note)}" placeholder="مثال: بانتظار تسجيل الصوت"></label>
    </div>
    ${group ? `<p class="hint" style="margin:0">بداخله ${num(kids(i).length)} عنصر، ونسبته (${num(P(nodeProgress(i)))}٪) تُحسب منها. أضف أو عدّل العناصر الداخلية من الشجرة.</p>`
    : `<h4 style="color:var(--navy);margin-top:6px">مراحل العمل</h4>
    ${!i.stages.length ? `<div class="workrow" style="margin:0"><span class="hint" style="margin:0">بلا مراحل — حالته:</span><select data-bind="i.status" ${ids}>${Object.entries({ todo: 'لم يبدأ', doing: 'جارٍ العمل عليه', done: 'تمّ' }).map(([v, t]) => `<option value="${v}" ${i.status === v ? 'selected' : ''}>${t}</option>`).join('')}</select></div>` : ''}
    <div class="stage-ed">${i.stages.map((s, k) => `<div class="se-row">
      <span class="inum">${num(k + 1)}</span>
      <input data-bind="s.name" ${ids} data-sid="${s.id}" value="${esc(s.name)}" aria-label="اسم المرحلة">
      <select data-bind="s.status" ${ids} data-sid="${s.id}">${Object.entries(SSTATUS).map(([v, t]) => `<option value="${v}" ${s.status === v ? 'selected' : ''}>${t}</option>`).join('')}</select>
      <input type="date" data-bind="s.date" ${ids} data-sid="${s.id}" value="${esc(s.date)}" title="تاريخ الإنجاز">
      <input data-bind="s.note" ${ids} data-sid="${s.id}" value="${esc(s.note)}" placeholder="ملاحظة على المرحلة">
      <button type="button" class="ico" data-act="smove" ${ids} data-sid="${s.id}" data-d="-1" ${k === 0 ? 'disabled' : ''} title="لأعلى">↑</button>
      <button type="button" class="ico" data-act="smove" ${ids} data-sid="${s.id}" data-d="1" ${k === i.stages.length - 1 ? 'disabled' : ''} title="لأسفل">↓</button>
      <button type="button" class="ico danger" data-act="sdel" ${ids} data-sid="${s.id}" title="حذف المرحلة">✕</button>
    </div>`).join('')}</div>`}
    <div class="m-f">
      ${group ? '' : `<button type="button" class="btn ghost" data-act="sadd" ${ids}>+ مرحلة</button>
      <button type="button" class="btn ghost" data-act="sreset" ${ids}>${i.stages.length ? 'إعادة للمراحل الافتراضية' : 'إضافة المراحل الافتراضية'}</button>`}
      <span class="sp"></span>
      <button class="btn primary" value="close">تم</button>
    </div>
  </form>`;
}

/* ---------- mutations (كلها بالمعرّفات لتُعاد على أحدث نسخة) ---------- */
function addLog(d, p, i, s, m) {
  const key = s ? s.id : i.id;
  d.log = d.log.filter(l => s ? l.sid !== key : !(l.iid === key && !l.sid));
  d.log.unshift({ id: m.logId, date: m.now, pid: p.id, iid: i.id, sid: s ? s.id : '', project: p.name, item: pathName(p, i.id), stage: s ? s.name : '' });
  d.log = d.log.slice(0, 300);
}
function setStage(d, pid, iid, sid, st, m) {
  const { p, i, s } = find(d, pid, iid, sid);
  if (!s || s.status === st) return;
  const was = s.status;
  s.status = st;
  if (st === 'done') { if (!s.date) s.date = m.day; addLog(d, p, i, s, m); }
  else if (was === 'done') { s.date = ''; d.log = d.log.filter(l => l.sid !== sid); }
  if (st === 'doing') p.currentItemId = iid;
}
function setNodeStatus(d, pid, iid, st, m) {
  const { p, i } = find(d, pid, iid);
  if (!i || i.status === st) return;
  const was = i.status;
  i.status = st;
  if (st === 'done') addLog(d, p, i, null, m);
  else if (was === 'done') d.log = d.log.filter(l => !(l.iid === iid && !l.sid));
  if (st === 'doing') p.currentItemId = iid;
}
const meta = () => ({ logId: uid(), now: nowIso(), day: today() });
function moveIn(arr, id, dir) {
  const k = arr.findIndex(x => x.id === id), j = k + dir;
  if (k < 0 || j < 0 || j >= arr.length) return;
  [arr[k], arr[j]] = [arr[j], arr[k]];
}
function addProject() {
  const inp = $('#newProject'), name = inp?.value.trim();
  if (!name) { inp?.focus(); return toast('اكتب اسم المشروع أولًا'); }
  const id = uid();
  UI.adminSel = id;
  mutate(d => { if (!d.projects.some(x => x.id === id)) d.projects.push({ id, name, desc: '', unit: '', status: 'queued', currentItemId: null, items: [] }); });
  renderKeep();
  setTimeout(() => openAdd(id, null), 120);
}

/* ---------- backup ---------- */
function download() {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(DATA, null, 2)], { type: 'application/json' }));
  a.download = `نسخة-المتابعة-${today()}.json`; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
async function importFile(file) {
  if (!file) return;
  try {
    const nd = normalize(JSON.parse(await file.text()));
    if (!confirm('سيُستبدل كل ما في الصفحة بمحتوى هذا الملف. متابعة؟')) return;
    mutate(d => { Object.keys(d).forEach(k => delete d[k]); Object.assign(d, JSON.parse(JSON.stringify(nd))); });
    UI.adminSel = null; renderKeep(); toast('تمت الاستعادة ✓', 'ok');
  } catch { toast('الملف ليس نسخة صالحة', 'err'); }
}

/* ---------- events ---------- */
async function onClick(e) {
  const el = e.target.closest('[data-act]');
  if (!el || el.disabled) return;
  const a = el.dataset.act, { pid, iid, sid, id } = el.dataset;
  switch (a) {
    case 'pg': return turnPage(el.dataset.key, +el.dataset.d);
    case 'pgto': return turnPage(el.dataset.key, 0, +el.dataset.p);
    case 'hero': UI.hero = +el.dataset.i; return render();
    case 'filter': UI.filter = el.dataset.f; return render();
    case 'dfilter': UI.dfilter = el.dataset.f; return render();
    case 'logout':
      if (SYNC.pending.length && !confirm('هناك تعديلات لم تُحفظ بعد. الخروج الآن؟')) return;
      return logout();
    case 'retry': return kick();
    case 'compose': return openCompose({ pid, iid, focus: el.dataset.focus === '1' });
    case 'send-dir': return sendDirective();
    case 'dreply': return openReply(id);
    case 'save-reply': {
      const text = $('#rText').value.trim(), when = nowIso();
      $('#dlg').close();
      mutate(d => { const x = d.directives.find(y => y.id === id); if (x) { x.reply = text; x.replyDate = when; if (x.status === 'new') x.status = 'seen'; } });
      return softRender();
    }
    case 'dstatus': {
      const s = el.dataset.s, when = nowIso();
      mutate(d => { const x = d.directives.find(y => y.id === id); if (x) { x.status = s; x.doneDate = s === 'done' ? when : ''; } });
      return softRender();
    }
    case 'dfocus': {
      const x = DATA.directives.find(y => y.id === id); if (!x) return;
      const when = nowIso();
      mutate(d => {
        const y = d.directives.find(z => z.id === id); if (!y) return;
        const p = d.projects.find(q => q.id === y.pid);
        if (p) {
          p.status = 'active';
          const l = y.iid && locate(p, y.iid);
          if (l) { if (!isGroup(l.node)) p.currentItemId = l.node.id; else { let lf = null; walk(kids(l.node), n => { if (!lf && !isGroup(n) && !nodeDone(n)) lf = n; }); if (lf) p.currentItemId = lf.id; } }
        }
        y.status = 'done'; y.doneDate = when;
      });
      toast('بدأ العمل عليه ✓ — ظهر للشيخ في الرئيسية', 'ok');
      return softRender();
    }
    case 'ddel':
      if (!confirm('حذف هذا التوجيه؟')) return;
      mutate(d => { d.directives = d.directives.filter(y => y.id !== id); });
      return softRender();
    case 'goto-admin': UI.adminSel = pid; location.hash = '#/admin'; return;
    case 'asel': UI.adminSel = id; return renderKeep();
    case 'add-project': return addProject();
    case 'download': return download();
    case 'sec-pw': {
      const role = el.dataset.role, p1 = $(`#pw-${role}-1`).value, p2 = $(`#pw-${role}-2`).value;
      if (p1.length < 6) return toast('كلمة المرور ٦ أحرف على الأقل', 'err');
      if (p1 !== p2) return toast('التأكيد غير مطابق', 'err');
      el.disabled = true;
      try {
        await updateKeys(async k => { const v = await makeVault(role, p1, SES.k); k.vaults = (k.vaults || []).filter(x => x.role !== role).concat(v); });
        $(`#pw-${role}-1`).value = $(`#pw-${role}-2`).value = '';
        toast(`تم تغيير ${role === 'editor' ? 'كلمة مرورك' : 'كلمة مرور الشيخ'} ✓`, 'ok');
      } catch (er) { toast('تعذّر التغيير: ' + er.message, 'err'); }
      el.disabled = false; return;
    }
    case 'sec-token': {
      const t = $('#newToken').value.trim(); if (!t) return toast('الصق المفتاح الجديد أولًا', 'err');
      el.disabled = true;
      try { await replaceToken(t); $('#newToken').value = ''; toast('تم حفظ المفتاح الجديد ✓', 'ok'); }
      catch (er) { toast('تعذّر الحفظ: ' + er.message, 'err'); }
      el.disabled = false; return;
    }
  }
  if (a === 'do-add') return doAdd();
  if (a === 'toggle') { UI.collapsed.has(id) ? UI.collapsed.delete(id) : UI.collapsed.add(id); return renderKeep(); }
  if (!isEditor() || !pid) return;
  const P_ = findP(pid); if (!P_) return;
  switch (a) {
    case 'pstatus': {
      const s = el.dataset.s;
      mutate(d => { const { p } = find(d, pid); if (p) p.status = s; });
      if (s === 'active') toast(`«${P_.name}» يظهر الآن في الرئيسية كمشروع جارٍ`);
      break;
    }
    case 'del-project':
      if (!confirm(`حذف مشروع «${P_.name}» بكل فيديوهاته نهائيًا؟`)) return;
      UI.adminSel = null;
      mutate(d => { d.projects = d.projects.filter(x => x.id !== pid); d.log = d.log.filter(l => l.pid !== pid); });
      break;
    case 'add-kids': return openAdd(pid, iid || null);
    case 'cycle': {
      const { s: st0 } = find(DATA, pid, iid, sid); if (!st0) return;
      const st = NEXT_STATUS[st0.status], m = meta();
      mutate(d => setStage(d, pid, iid, sid, st, m));
      break;
    }
    case 'cycle-node': {
      const { i: n0 } = find(DATA, pid, iid); if (!n0) return;
      const st = NEXT_STATUS[n0.status], m = meta();
      mutate(d => setNodeStatus(d, pid, iid, st, m));
      break;
    }
    case 'set-current': {
      const val = P_.currentItemId === iid ? null : iid;
      mutate(d => { const { p } = find(d, pid); if (p) p.currentItemId = val; });
      break;
    }
    case 'move': { const dir = +el.dataset.d; mutate(d => { const { l } = find(d, pid, iid); if (l) moveIn(l.list, iid, dir); }); break; }
    case 'del-item': {
      const l0 = locate(P_, iid); if (!l0) return;
      const n = subtreeIds(l0.node).length - 1;
      if (!confirm(`حذف «${l0.node.name}»${n ? ` وما بداخله (${num(n)} عنصر)` : ''}؟`)) return;
      mutate(d => { const { l } = find(d, pid, iid); if (!l) return; const gone = new Set(subtreeIds(l.node)); l.list.splice(l.list.indexOf(l.node), 1); d.log = d.log.filter(x => !gone.has(x.iid)); });
      break;
    }
    case 'edit-item': return openItem(pid, iid);
    case 'sadd': { const nid = uid(); mutate(d => { const { i } = find(d, pid, iid); if (i && !i.stages.some(x => x.id === nid)) i.stages.push({ id: nid, name: 'مرحلة جديدة', status: 'todo', date: '', note: '' }); }); return drawModal(); }
    case 'sdel': mutate(d => { const { i } = find(d, pid, iid); if (i) i.stages = i.stages.filter(x => x.id !== sid); d.log = d.log.filter(l => l.sid !== sid); }); return drawModal();
    case 'smove': { const dir = +el.dataset.d; mutate(d => { const { i } = find(d, pid, iid); if (i) moveIn(i.stages, sid, dir); }); return drawModal(); }
    case 'sreset': {
      if (!confirm('ستُستبدل مراحل هذا الفيديو بالمراحل الافتراضية وتضيع حالاتها. متابعة؟')) return;
      const sids = Array.from({ length: 30 }, uid);
      mutate(d => { const { i } = find(d, pid, iid); if (!i) return; d.log = d.log.filter(l => l.iid !== iid); i.stages = newStages(d, sids); });
      return drawModal();
    }
    default: return;
  }
  renderKeep();
}

function onChange(e) {
  const t = e.target;
  if (t.id === 'dProj') { $('#dItem').innerHTML = itemOptions(t.value, null); return; }
  if (t.dataset.file === 'import') { importFile(t.files[0]); t.value = ''; return; }
  const b = t.dataset.bind; if (!b || !isEditor()) return;
  const [kind, field] = b.split('.');
  const val = t.value, { pid, iid, sid } = t.dataset;
  if (kind === 'site') mutate(d => { d.site[field] = val; });
  else if (kind === 'tpl') { const tpl = val.split('\n').map(x => x.trim()).filter(Boolean); if (tpl.length) mutate(d => { d.stageTemplate = tpl; }); }
  else if (kind === 'p') { mutate(d => { const { p } = find(d, pid); if (p) p[field] = val; }); if (field === 'name') { const sp = $('.aitem.on span'); if (sp) sp.textContent = val; } }
  else if (kind === 'i') {
    if (field === 'status') { const m = meta(); mutate(d => setNodeStatus(d, pid, iid, val, m)); return drawModal(); }
    mutate(d => { const { i } = find(d, pid, iid); if (i) i[field] = val; });
  }
  else if (kind === 's') {
    if (field === 'status') { const m = meta(); mutate(d => setStage(d, pid, iid, sid, val, m)); return drawModal(); }
    mutate(d => { const { s } = find(d, pid, iid, sid); if (s) s[field] = val; });
  }
}

async function onSubmit(e) {
  const f = e.target;
  if (f.id === 'loginForm') { e.preventDefault(); return doLogin(); }
  if (f.id === 'setupForm') { e.preventDefault(); return doSetup(); }
  if (f.id === 'tokenForm') {
    e.preventDefault();
    const btn = $('#tokenBtn'); btn.disabled = true;
    try { await replaceToken($('#newToken').value.trim()); await enterApp(); toast('تم حفظ المفتاح الجديد ✓', 'ok'); }
    catch (er) { $('#gateErr').textContent = er.message; btn.disabled = false; }
  }
}

function onKey(e) {
  if (e.key === 'Enter' && e.target.dataset?.enter === 'add-project') { e.preventDefault(); return addProject(); }
  if (!SES || /INPUT|TEXTAREA|SELECT/.test(e.target.tagName) || $('#dlg').open) return;
  if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
    const d = e.key === 'ArrowLeft' ? 1 : -1;  // في الواجهة العربية: الأيسر = التالي
    if (route().name === 'item' && UI.itemNav) { const go = d > 0 ? UI.itemNav.next : UI.itemNav.prev; if (go) location.hash = go; return; }
    if (UI.mainKey) turnPage(UI.mainKey, d);
  }
}

/* ---------- boot ---------- */
async function boot() {
  window.addEventListener('hashchange', () => { if ($('#dlg').open) $('#dlg').close(); render(); });
  window.addEventListener('resize', debounce(() => Object.values(UI.drawers).forEach(f => f()), 120));
  window.addEventListener('beforeunload', e => { if (SYNC.pending.length || SYNC.running) { e.preventDefault(); e.returnValue = ''; } });
  document.addEventListener('click', onClick);
  document.addEventListener('change', onChange);
  document.addEventListener('submit', onSubmit);
  document.addEventListener('keydown', onKey);
  document.addEventListener('focusout', () => setTimeout(() => { if (UI.dirty && !$('#dlg').open && !document.activeElement?.matches('input,textarea,select')) renderKeep(); }, 0));
  document.addEventListener('visibilitychange', () => { if (!document.hidden) poll(); });
  $('#dlg').addEventListener('close', () => { UI.modal = null; if (UI.dirty || route().name === 'admin') renderKeep(); });
  if (!window.crypto?.subtle) return lock('<div class="hero-empty"><h2>المتصفح غير مدعوم</h2><p>افتح الصفحة من رابطها على https.</p></div>');
  const s = readLS(K_SESSION) || (() => { try { return JSON.parse(sessionStorage.getItem(K_SESSION)); } catch { return null; } })();
  if (s && s.k && s.token) {
    try { CK = await importK(s.k); SES = s; } catch { SES = null; }
  }
  if (SES) await enterApp(); else await showGate();
  if (document.fonts?.ready) document.fonts.ready.then(() => Object.values(UI.drawers).forEach(f => f()));
  setInterval(poll, 40 * 1000);
}
boot();
