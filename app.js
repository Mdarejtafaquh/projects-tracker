'use strict';
/* =========================================================
   لوحة متابعة المشاريع — رابط واحد بكلمتَي مرور
   - المحرِّر: إدارة المشاريع  ·  الشيخ: صفحة المتابعة + التوجيهات
   - البيانات مشفّرة (AES-GCM) في data.enc.json على فرع data
   - keys.json: مفتاح البيانات مغلَّف بكل كلمة مرور (PBKDF2)
   ========================================================= */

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
const UI = { pages: {}, drawers: {}, pageCount: {}, hero: 0, filter: 'all', dfilter: 'open', adminSel: null, adminNode: null, modal: null, mainKey: null, dirty: false };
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
const unitOf = p => (p && p.unit) || 'مرحلة';
const findP = id => DATA.projects.find(p => p.id === id);
const isTask = p => p && p.kind === 'task';
const realProjects = () => DATA.projects.filter(p => !isTask(p));
// المهمة المباشرة داخل مشروع كبير تُعامَل كخطوة واحدة
const taskAsNode = p => ({ id: '', name: p.name, note: '', stages: [], children: [], status: p.status === 'done' ? 'done' : p.status === 'active' ? 'doing' : 'todo' });
const secName = id => (DATA.sections.find(s => s.id === id) || {}).name || '';
function groups() {
  const g = DATA.sections.map(s => ({ id: s.id, name: s.name, projects: sortedProjects(DATA.projects.filter(p => p.sectionId === s.id)) }));
  const rest = sortedProjects(DATA.projects.filter(p => !DATA.sections.some(s => s.id === p.sectionId)));
  if (rest.length) g.push({ id: '', name: 'مشاريع أخرى', projects: rest });
  return g;
}
const groupProgress = g => g.projects.length ? g.projects.reduce((a, p) => a + projectProgress(p), 0) / g.projects.length : 0;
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
// كل مرحلة: اسم + حالة + مراحل فرعية بداخلها (والمراحل القديمة تتحوّل إلى فرعية)
function normNode(i) {
  const ch = Array.isArray(i.children) && i.children.length ? i.children : (Array.isArray(i.stages) ? i.stages : []);
  return {
    id: String(i.id || uid()), name: i.name || '', note: i.note || '',
    status: SSTATUS[i.status] ? i.status : 'todo',
    kind: i.kind === 'project' || i.kind === 'task' ? i.kind : (ch.length ? 'project' : 'task'),
    stages: [],
    children: ch.map(normNode),
  };
}
function normalize(d) {
  d = d && typeof d === 'object' ? d : {};
  const site = Object.assign({ title: 'متابعة المشاريع', subtitle: 'لوحة متابعة الأعمال الجارية' }, d.site);
  const projects = (Array.isArray(d.projects) ? d.projects : []).map(p => ({
    id: String(p.id || uid()), name: p.name || 'مشروع', desc: p.desc || '', unit: p.unit || '', sectionId: p.sectionId || '', kind: p.kind === 'task' ? 'task' : 'project',
    status: PSTATUS[p.status] ? p.status : 'queued', currentItemId: p.currentItemId || null,
    items: (Array.isArray(p.items) ? p.items : []).map(normNode),
  }));
  const directives = (Array.isArray(d.directives) ? d.directives : []).map(x => ({
    id: String(x.id || uid()), date: x.date || nowIso(), text: x.text || '', priority: PRIO[x.priority] ? x.priority : 'normal',
    kind: x.kind === 'focus' ? 'focus' : 'note', pid: x.pid || null, iid: x.iid || null,
    status: DSTATUS[x.status] ? x.status : 'new', reply: x.reply || '', replyDate: x.replyDate || '', doneDate: x.doneDate || '',
  }));
  const log = (Array.isArray(d.log) ? d.log : []).slice(0, 300);
  const sections = (Array.isArray(d.sections) ? d.sections : []).map(x => ({ id: String(x.id || uid()), name: x.name || 'مشروع كبير' }));
  const days = (Array.isArray(d.days) ? d.days : []).filter(x => x && /^\d{4}-\d\d-\d\d$/.test(x.date))
    .map(x => ({ date: x.date, tasks: (Array.isArray(x.tasks) ? x.tasks : []).map(t => ({ pid: String(t.pid), iid: String(t.iid), since: t.since || x.date })) }))
    .sort((a, b) => a.date < b.date ? -1 : 1).slice(-150);
  return { site, sections, projects, directives, log, days, updated: d.updated || '' };
}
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
    const cs = getComputedStyle(grid), px = k => parseFloat(cs[k]) || 0;
    const gap = o.gap ?? 12, w = grid.clientWidth - px('paddingLeft') - px('paddingRight'), h = grid.clientHeight - px('paddingTop') - px('paddingBottom');
    const cols = o.cols || Math.max(1, Math.floor((w + gap) / (o.minW + gap)));
    const rows = Math.max(1, Math.floor((h + gap) / (o.h + gap)));
    const per = cols * rows, pages = Math.max(1, Math.ceil(list.length / per));
    const p = Math.min(Math.max(UI.pages[key] || 0, 0), pages - 1);
    UI.pages[key] = p; UI.pageCount[key] = pages;
    grid.style.gridTemplateColumns = `repeat(${cols},minmax(0,1fr))`;
    o.rowH = o.fill && list.length > cols ? Math.floor((h - gap * (rows - 1)) / rows) : o.h;
    grid.style.gridAutoRows = o.rowH + 'px';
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
  if (h[0] === 'today') return { name: 'today', date: /^\d{4}-\d\d-\d\d$/.test(h[1] || '') ? h[1] : null };
  if (h[0] === 's' && h[1]) return { name: 'section', sid: h[1] };
  if (h[0] === 'p' && h[1]) return h[2] === 'v' && h[3] ? { name: 'item', pid: h[1], iid: h[3] } : { name: 'project', pid: h[1] };
  return { name: 'home' };
}
const NAV = {
  editor: [['today', '#/today', 'جدول اليوم'], ['admin', '#/admin', 'إدارة المشاريع'], ['inbox', '#/inbox', 'توجيهات الشيخ'], ['home', '#/', 'صفحة المتابعة'], ['log', '#/log', 'السجل']],
  sheikh: [['home', '#/', 'الرئيسية'], ['today', '#/today', 'جدول اليوم'], ['projects', '#/projects', 'المشاريع'], ['log', '#/log', 'سجل الإنجاز'], ['notes', '#/notes', 'توجيهاتي']],
};

function renderChrome() {
  const nav = $('#nav'), end = $('#topEnd'), bar_ = $('#noticeBar');
  if (!SES || !DATA) { nav.innerHTML = ''; end.innerHTML = ''; bar_.hidden = true; return; }
  const r = route();
  const key = { home: 'home', projects: isEditor() ? 'home' : 'projects', project: isEditor() ? 'home' : 'projects', item: isEditor() ? 'home' : 'projects', log: 'log', admin: 'admin', inbox: 'inbox', notes: 'notes', today: 'today', section: 'home' }[r.name];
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
  if (document.body.classList.contains('menu-open')) { document.body.classList.remove('menu-open'); const mb = $('.menu-btn'); if (mb) { mb.textContent = '☰'; mb.setAttribute('aria-expanded', 'false'); } }
  $('#siteTitle').textContent = DATA.site.title;
  $('#siteSub').textContent = DATA.site.subtitle;
  renderChrome();
  const v = $('#view');
  v.className = 'view-' + r.name;
  ({ home: viewHome, today: viewToday, section: viewSection, projects: viewProjects, project: viewProject, item: viewItem, log: viewLog, admin: viewAdmin, inbox: viewInbox, notes: viewNotes })[r.name](v, r);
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
  if ($('#dlg').open) { UI.dirty = true; return; }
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
  const G = groups(), T = today();
  const day = DATA.days.filter(x => x.date <= T).pop() || null;
  const tasks = dayTasks(day);
  const done = tasks.filter(x => nodeDone(x.r.n)).length;
  const act = realProjects().filter(p => p.status === 'active').length, nTask = DATA.projects.length - realProjects().length;
  v.innerHTML = `<section class="home2">
    <div class="secs">
      <div class="page-h"><div><h2>المشاريع</h2><p>${num(DATA.sections.length)} مشروع كبير · ${num(realProjects().length)} مشروع${nTask ? ` · ${num(nTask)} مهمة` : ''} · ${num(act)} جارٍ العمل</p></div></div>
      <div class="paged grow" id="pg-secs"></div>
    </div>
    <aside class="card tcard">
      <div class="sec-h"><h3>${day && day.date === T ? 'جدول اليوم' : 'آخر جدول'}</h3><a href="#/today">الجدول كاملًا ←</a></div>
      <p class="tc-date">${day ? fmtDate(day.date, true) : 'لم يُعمل جدول بعد'}</p>
      ${tasks.length ? `<div class="tc-prog"><span>تمّ <b>${num(done)}</b> من ${num(tasks.length)}</span>${bar(done / tasks.length)}</div>` : ''}
      <div class="paged" id="pg-tmini"></div>
    </aside>
  </section>`;
  paged('tmini', $('#pg-tmini'), tasks, {
    cols: 1, h: 50, gap: 6, empty: isEditor() ? 'افتح «جدول اليوم» وأضف مهامك' : 'لم يُضَف جدول بعد',
    render: x => { const dn = nodeDone(x.r.n); return `<a class="tmini ${dn ? 'done' : ''}" href="${x.r.task ? '#/s/' + (x.r.p.sectionId || 'other') : `#/p/${x.r.p.id}/v/${x.r.n.id}`}"><span class="tck sm">${dn ? '✓' : ''}</span><div><b>${esc(x.r.n.name)}</b><small>${esc(x.r.task ? (secName(x.r.p.sectionId) || 'مهمة') : x.r.p.name)}</small></div></a>`; },
  });
  const so = {
    minW: 340, h: 210, gap: 14, fill: true, render: g => secCard(g, so.rowH),
    empty: isEditor() ? 'لا مشاريع بعد — أضفها من «إدارة المشاريع»' : 'لا مشاريع بعد',
  };
  paged('secs', $('#pg-secs'), G, so);
  UI.mainKey = 'secs';
}
function secCard(g, hh) {
  const fit = Math.max(1, Math.floor(((hh || 300) - 100) / 54));
  const f = groupProgress(g), shown = g.projects.slice(0, fit), more = g.projects.length - shown.length, sid = g.id || 'other';
  return `<article class="card scard">
    <div class="sc-h"><a href="#/s/${sid}"><h3>${esc(g.name)}</h3></a><span class="sc-p">${num(P(f))}٪</span></div>
    ${bar(f)}
    <div class="sc-list">${shown.map(p => { if (isTask(p)) { const dn = p.status === 'done'; return `<div class="sc-row sc-task ${dn ? 'done' : ''}"><span class="tck sm">${dn ? '✓' : ''}</span><span class="sc-n">${esc(p.name)}</span><span class="kind-tag t">مهمة</span></div>`; } const pf = projectProgress(p); return `<a class="sc-row" href="#/p/${p.id}"><span class="sc-n">${esc(p.name)}</span>${pill(p.status)}<span class="sc-pct">${num(P(pf))}٪</span>${bar(pf)}</a>`; }).join('') || '<p class="hint">لم يُضَف شيء بداخله بعد</p>'}</div>
    ${more > 0 ? `<a class="sc-more" href="#/s/${sid}">+ ${num(more)} ${more === 1 ? 'مشروع آخر' : 'مشاريع أخرى'} ←</a>` : ''}
  </article>`;
}
function viewSection(v, r) {
  const g = groups().find(x => (x.id || 'other') === r.sid);
  if (!g) return notFound(v);
  v.innerHTML = `<div class="crumbs"><a href="#/">الرئيسية</a><span>‹</span><b>${esc(g.name)}</b></div>
    <div class="page-h"><div><h2>${esc(g.name)}</h2><p>${num(g.projects.length)} مشروع · الإنجاز ${num(P(groupProgress(g)))}٪</p></div></div>
    <div class="paged grow" id="pg-sec"></div>`;
  paged('sec-' + r.sid, $('#pg-sec'), g.projects, { minW: 300, h: 196, gap: 16, render: p => isTask(p) ? taskCard(p) : projectCard(p), empty: 'لم يُضَف شيء بداخله بعد' });
  UI.mainKey = 'sec-' + r.sid;
}

/* =================== جدول اليوم =================== */
const taskNode = (d, t) => {
  const p = d.projects.find(x => x.id === t.pid); if (!p) return null;
  if (isTask(p)) return t.iid ? null : { p, l: { path: [] }, n: taskAsNode(p), task: true };
  const l = locate(p, t.iid); return l ? { p, l, n: l.node } : null;
};
const dayTasks = day => day ? day.tasks.map(t => ({ t, r: taskNode(DATA, t) })).filter(x => x.r) : [];
// يُنشئ جدول اليوم وينقل إليه ما لم يتمّ من آخر جدول قبله
function ensureDay(d, date) {
  let day = d.days.find(x => x.date === date);
  if (day) return day;
  const prev = d.days.filter(x => x.date < date).pop();
  const carry = prev ? prev.tasks.filter(t => { const r = taskNode(d, t); return r && !nodeDone(r.n); }).map(t => ({ ...t })) : [];
  day = { date, tasks: carry };
  d.days.push(day);
  d.days.sort((a, b) => a.date < b.date ? -1 : 1);
  if (d.days.length > 150) d.days.splice(0, d.days.length - 150);
  return day;
}
function maybeCarry(date) {
  if (DATA.days.some(x => x.date === date)) return;
  const prev = DATA.days.filter(x => x.date < date).pop();
  if (prev && dayTasks(prev).some(x => !nodeDone(x.r.n))) mutate(d => { ensureDay(d, date); });
}
function viewToday(v, r) {
  const T = today();
  if (isEditor() && !r.date) maybeCarry(T);
  const date = r.date || (isEditor() ? T : (DATA.days.filter(x => x.date <= T).pop()?.date || T));
  const day = DATA.days.find(x => x.date === date) || null;
  const tasks = dayTasks(day), isToday = date === T;
  const done = tasks.filter(x => nodeDone(x.r.n)).length;
  const dates = DATA.days.map(x => x.date);
  const prev = dates.filter(x => x < date).pop();
  const next = dates.filter(x => x > date && x <= T)[0] || (date < T && (isEditor() || dates.includes(T)) ? T : null);
  const link = x => x === T ? '#/today' : '#/today/' + x;
  v.innerHTML = `<section class="card today-h">
      <div class="th-nav">
        ${prev ? `<a class="btn ghost sm" href="${link(prev)}" title="الجدول السابق">→</a>` : '<span class="th-sp"></span>'}
        <div class="th-t"><h2>${isToday ? 'جدول اليوم' : 'جدول يوم'}</h2><p>${fmtDate(date, true)}</p></div>
        ${next ? `<a class="btn ghost sm" href="${link(next)}" title="الجدول التالي">←</a>` : '<span class="th-sp"></span>'}
      </div>
      <div class="th-prog">${tasks.length ? `<span>تمّ <b>${num(done)}</b> من ${num(tasks.length)}</span>${bar(done / tasks.length)}` : '<span class="hint" style="margin:0">لا مهام في هذا الجدول</span>'}</div>
      ${isEditor() && isToday ? '<button class="btn primary" data-act="pick">＋ أضف من المشاريع</button>' : ''}
    </section>
    <div class="paged grow" id="pg-today"></div>`;
  paged('today-' + date, $('#pg-today'), tasks, {
    cols: 1, h: 66, gap: 12,
    empty: isEditor() && isToday ? 'اضغط «＋ أضف من المشاريع» واختر ما ستعمل عليه اليوم' : 'لا مهام',
    render: x => taskRow(x, date, isToday),
  });
  UI.mainKey = 'today-' + date;
}
function taskRow(x, date, isToday) {
  const { p, l, n } = x.r, dn = nodeDone(n), grp = isGroup(n);
  const ids = `data-pid="${p.id}" data-iid="${n.id}"`;
  const path = (x.r.task ? [secName(p.sectionId), 'مهمة'] : [secName(p.sectionId), p.name, ...l.path.map(a => a.name)]).filter(Boolean).map(esc).join(' ‹ ');
  const ck = grp ? `<span class="tck pct">${num(P(nodeProgress(n)))}٪</span>`
    : isEditor() ? `<button class="tck" data-act="tick" ${ids} title="${dn ? 'إلغاء العلامة' : 'تمّت'}">${dn ? '✓' : ''}</button>`
    : `<span class="tck">${dn ? '✓' : ''}</span>`;
  return `<div class="trow ${dn ? 'done' : ''}">
    ${ck}
    <a class="tmain" ${x.r.task ? (p.sectionId ? `href="#/s/${p.sectionId}"` : '') : `href="#/p/${p.id}/v/${n.id}"`}><b>${esc(n.name)}</b><small>${path}</small></a>
    ${x.t.since < date ? `<span class="tag-carry" title="لم تتمّ في جدول سابق فنُقلت">منقولة من ${fmtDate(x.t.since, true)}</span>` : ''}
    ${isEditor() && isToday ? `<button class="ico danger" data-act="untask" ${ids} data-date="${date}" title="إزالة من الجدول">✕</button>` : ''}
  </div>`;
}
function openPick() {
  UI.modal = { type: 'pick' }; UI.pick = new Set();
  if (!findP(UI.pickPid)) UI.pickPid = (DATA.projects.find(p => p.status === 'active') || DATA.projects[0] || {}).id || null;
  drawPick();
  const d = $('#dlg'); if (!d.open) d.showModal();
}
function drawPick() {
  const T = today(), day = DATA.days.find(x => x.date === T);
  const inDay = new Set((day ? day.tasks : []).map(t => t.pid + ':' + t.iid));
  const p = findP(UI.pickPid);
  const opts = groups().map(g => `<optgroup label="${esc(g.name)}">${g.projects.map(q => `<option value="${q.id}" ${q.id === UI.pickPid ? 'selected' : ''}>${isTask(q) ? 'مهمة: ' : ''}${esc(q.name)}</option>`).join('')}</optgroup>`).join('');
  let taskPick = '';
  if (p && isTask(p)) {
    const key = p.id + ':', inn = inDay.has(key), dn = p.status === 'done';
    taskPick = `<label class="pk-l ${dn ? 'dn' : ''}" style="--d:0"><input type="checkbox" data-pk="${key}" ${inn || UI.pick.has(key) ? 'checked' : ''} ${inn || dn ? 'disabled' : ''}><span>${esc(p.name)}</span><small>${inn ? 'في الجدول' : dn ? '✓ تمّت' : 'مهمة'}</small></label>`;
  }
  const rows = (list, dp) => list.map(n => {
    if (isGroup(n) || n.kind === 'project') return `<div class="pk-g" style="--d:${dp}">${esc(n.name)}</div>${rows(kids(n), dp + 1)}`;
    const key = p.id + ':' + n.id, inn = inDay.has(key), dn = nodeDone(n);
    return `<label class="pk-l ${dn ? 'dn' : ''}" style="--d:${dp}"><input type="checkbox" data-pk="${key}" ${inn || UI.pick.has(key) ? 'checked' : ''} ${inn || dn ? 'disabled' : ''}><span>${esc(n.name)}</span>${inn ? '<small>في الجدول</small>' : dn ? '<small>✓ تمّت</small>' : ''}</label>`;
  }).join('');
  $('#dlg').innerHTML = `<form method="dialog" class="modal" style="width:min(640px,94vw)">
    <div class="m-h"><h3>أضف لجدول اليوم</h3><button class="ico" value="close" aria-label="إغلاق">✕</button></div>
    <label class="fl">المشروع أو المهمة<select id="pkProj">${opts || '<option value="">لا مشاريع بعد</option>'}</select></label>
    <div class="pk-tree">${p && isTask(p) ? taskPick : p ? (p.items.length ? rows(p.items, 0) : '<p class="hint">لا توجد مراحل في هذا المشروع بعد.</p>') : '<p class="hint">لا توجد مشاريع بعد.</p>'}</div>
    <div class="m-f"><span class="hint" style="margin:0">المختار: <b id="pkCount">${num(UI.pick.size)}</b></span><span class="sp"></span><button class="btn ghost" value="close">إلغاء</button><button type="button" class="btn primary" id="pkAdd" data-act="pick-add" ${UI.pick.size ? '' : 'disabled'}>إضافة للجدول</button></div>
  </form>`;
}
function pickAdd() {
  const items = [...UI.pick].map(k => k.split(':')), T = today();
  if (!items.length) return;
  $('#dlg').close();
  mutate(d => {
    const day = ensureDay(d, T);
    items.forEach(([pid, iid]) => { if (!day.tasks.some(t => t.pid === pid && t.iid === iid)) day.tasks.push({ pid, iid, since: T }); });
  });
  UI.pick = new Set();
  render();
  toast(`أُضيف ${num(items.length)} إلى جدول اليوم ✓`, 'ok');
}

function taskCard(p) {
  const dn = p.status === 'done';
  return `<div class="card pcard tcard2 ${dn ? 'done' : ''}"><div class="pc-head"><span class="kind-tag t">مهمة</span></div><h3>${esc(p.name)}</h3><div class="tc2"><span class="tck">${dn ? '✓' : ''}</span><b>${dn ? 'تمّت' : p.status === 'active' ? 'جارية الآن' : 'لم تبدأ'}</b></div></div>`;
}
function projectCrumb(p) {
  const s = DATA.sections.find(x => x.id === p.sectionId);
  return s ? `<a href="#/s/${s.id}">${esc(s.name)}</a>` : '<a href="#/projects">المشاريع</a>';
}
function viewProjects(v) {
  const f = UI.filter;
  const all = sortedProjects(realProjects());
  const list = all.filter(p => f === 'all' || p.status === f);
  const opts = [['all', 'الكل'], ...Object.entries(PSTATUS).map(([k, s]) => [k, s.label])];
  v.innerHTML = `<div class="page-h">
      <div><h2>المشاريع</h2><p>${num(all.length)} مشروع · ${num(all.filter(p => p.status === 'active').length)} قيد العمل الآن</p></div>
      <div class="filters">${opts.map(([k, l]) => { const c = k === 'all' ? all.length : all.filter(p => p.status === k).length; return `<button data-act="filter" data-f="${k}" class="${f === k ? 'on' : ''}">${l}<small>${num(c)}</small></button>`; }).join('')}</div>
    </div>
    <div class="paged grow" id="pg-projects"></div>`;
  paged('projects-' + f, $('#pg-projects'), list, { minW: 300, h: 196, gap: 16, render: projectCard, empty: all.length ? 'لا مشاريع في هذا التصنيف' : 'لا مشاريع بعد' });
  UI.mainKey = 'projects-' + f;
}
function projectCard(p) {
  const f = projectProgress(p), cl = currentLeaf(p);
  const delivered = p.items.filter(nodeDone).length;
  const s = cl && leafStep(cl.n);
  const now = p.items.length && delivered === p.items.length ? 'اكتمل المشروع كله'
    : cl ? `${p.status === 'active' ? 'الآن' : 'متوقف عند'}: <b>${esc(pathName(p, cl.n.id))}</b>${s && cl.n.stages.length ? ' ← ' + esc(s.label) : ''}` : 'لم تُضَف مراحل بعد';
  return `<a class="card pcard" href="#/p/${p.id}">
    <div class="pc-head">${pill(p.status)}<span class="pc-count">مكتمل ${num(delivered)} من ${num(p.items.length)}</span></div>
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
    cols: 1, h: innerWidth <= 860 ? 92 : 78, gap: 10, empty: 'لم تُضَف مراحل هنا بعد',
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
const legendHTML = '<div class="legend"><span><i class="l-done"></i>تمّت</span><span><i class="l-doing"></i>جارية الآن</span><span><i class="l-todo"></i>لم تبدأ</span><span class="sp"></span><span>اضغط على أي سطر لفتح تفاصيله</span></div>';

function viewProject(v, r) {
  const p = findP(r.pid);
  if (!p) return notFound(v);
  const f = projectProgress(p);
  v.innerHTML = `<div class="crumbs">${projectCrumb(p)}<span>‹</span><b>${esc(p.name)}</b><span class="sp"></span>${actionsFor(p.id)}</div>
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
  return `<div class="crumbs">${projectCrumb(p)}<span>‹</span><a href="#/p/${p.id}">${esc(p.name)}</a>${l.path.map(a => `<span>‹</span><a href="#/p/${p.id}/v/${a.id}">${esc(a.name)}</a>`).join('')}<span>‹</span><b>${esc(l.node.name)}</b><span class="sp"></span>${extra}</div>`;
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
      <label>بخصوص مشروع (اختياري)<select id="dProj"><option value="">— عام —</option>${groups().map(g => `<optgroup label="${esc(g.name)}">${g.projects.map(p => `<option value="${p.id}" ${pre.pid === p.id ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</optgroup>`).join('')}</select></label>
      <label>مرحلة محددة (اختياري)<select id="dItem">${itemOptions(pre.pid, pre.iid)}</select></label>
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
  const ok = sel === 'settings' || (sel && sel.startsWith('s:') && DATA.sections.some(s => 's:' + s.id === sel)) || (sel && findP(sel));
  if (ok && sel !== 'settings' && !sel.startsWith('s:') && isTask(findP(sel))) { const t = findP(sel); sel = t.sectionId ? 's:' + t.sectionId : null; }
  if (!ok) sel = DATA.sections[0] ? 's:' + DATA.sections[0].id : (realProjects()[0]?.id || null);
  UI.adminSel = sel;
  const nNew = newDirs().length;
  const G = groups();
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
        ${G.map(g => `<div class="agrp">
          ${g.id ? `<button class="aitem asec ${sel === 's:' + g.id ? 'on' : ''}" data-act="asel" data-id="s:${g.id}"><span>${esc(g.name)}</span><small>${num(g.projects.length)}</small></button>` : `<div class="asec-x">${esc(g.name)}</div>`}
          ${g.projects.filter(p => !isTask(p)).map(p => `<button class="aitem sub ${sel === p.id ? 'on' : ''}" data-act="asel" data-id="${p.id}"><span>${esc(p.name)}</span>${pill(p.status)}</button>`).join('')}
        </div>`).join('') || '<p class="hint" style="margin:4px 8px">لا مشاريع بعد</p>'}
        <div class="anew"><input id="newSection" placeholder="اسم مشروع كبير جديد" data-enter="add-section"><button class="btn sm primary" data-act="add-section">إضافة</button></div>
        <hr>
        <button class="aitem ${sel === 'settings' ? 'on' : ''}" data-act="asel" data-id="settings"><span>⚙ الإعدادات وكلمات المرور</span></button>
      </nav>
      <section class="card aed">${sel === 'settings' ? settingsEd() : sel && sel.startsWith('s:') ? sectionEd(sel.slice(2)) : projectEd(findP(sel))}</section>
    </div>`;
}
// على الشاشات الضيقة: انزل مباشرة إلى محتوى ما اخترته
function showEd() { if (innerWidth <= 860) $('.aed')?.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
function sectionEd(sid) {
  const s = DATA.sections.find(x => x.id === sid);
  const ps = sortedProjects(DATA.projects.filter(p => p.sectionId === sid));
  const row = (p, k) => isTask(p)
    ? `<div class="lv-row is-task">
        <span class="inum">${num(k + 1)}</span>
        <button class="kind-tag t" data-act="pkind" data-pid="${p.id}" title="اضغط للتحويل إلى مشروع">مهمة</button>
        <input data-bind="p.name" data-pid="${p.id}" value="${esc(p.name)}" aria-label="اسم المهمة">
        <button class="chip ${p.status === 'done' ? 'done' : p.status === 'active' ? 'doing' : 'todo'}" data-act="ptick" data-pid="${p.id}" title="اضغط لتغيير الحالة">${p.status === 'done' ? '✓ تمّت' : p.status === 'active' ? '● جارية' : 'لم تبدأ'}</button>
        <button class="ico danger" data-act="del-project" data-pid="${p.id}" title="حذف">✕</button>
      </div>`
    : `<div class="lv-row">
        <span class="inum">${num(k + 1)}</span>
        <button class="kind-tag" data-act="pkind" data-pid="${p.id}" title="اضغط للتحويل إلى مهمة">مشروع</button>
        <span class="lv-name">${esc(p.name)}</span>
        ${pill(p.status)}
        <span class="lv-pct">${num(P(projectProgress(p)))}٪</span>
        <button class="btn sm lv-open" data-act="asel" data-id="${p.id}">فتح ←</button>
      </div>`;
  return `<div class="ed-h">
      <input class="title-in" data-bind="sec.name" data-sid="${sid}" value="${esc(s.name)}" aria-label="اسم المشروع الكبير">
      <button class="btn ghost danger sm" data-act="del-section" data-sid="${sid}">حذف</button>
    </div>
    <div class="ed-sec">
      <h4 class="lv-title">داخل «${esc(s.name)}»</h4>
      <div class="lv-list">${ps.map(row).join('') || '<p class="hint" style="margin:6px 0">لم يُضَف شيء بعد.</p>'}</div>
      <div class="lv-add"><input id="newProject" placeholder="الاسم" data-enter="add-project" data-sid="${sid}">
        <button class="btn primary" data-act="add-project" data-sid="${sid}" data-kind="project">＋ مشروع</button>
        <button class="btn primary alt" data-act="add-project" data-sid="${sid}" data-kind="task">＋ مهمة</button></div>
      <p class="hint" style="margin:8px 2px 0">المشروع يُفتح وتضيف بداخله، والمهمة تُعلَّم ✓ مباشرة. اضغط على كلمة «مشروع» أو «مهمة» في أي سطر لتحويله.</p>
    </div>`;
}
function addSection() {
  const inp = $('#newSection'), name = inp?.value.trim();
  if (!name) { inp?.focus(); return toast('اكتب اسم المشروع الكبير أولًا'); }
  const id = uid();
  UI.adminSel = 's:' + id;
  mutate(d => { if (!d.sections.some(x => x.id === id)) d.sections.push({ id, name }); });
  render();
  setTimeout(() => $('#newProject')?.focus(), 60);
}
function projectEd(p) {
  if (!p) return `<div class="hero-empty"><h2>أضف مشروعك الأول</h2><p>اكتب اسم المشروع الكبير في القائمة الجانبية ثم «إضافة»، ثم أضف بداخله مشاريعه.</p></div>`;
  const l = UI.adminNode ? locate(p, UI.adminNode) : null;
  if (!l) UI.adminNode = null;
  const lvl = l ? l.node : null, list = lvl ? kids(lvl) : p.items;
  const dirs = lvl ? [] : DATA.directives.filter(x => x.pid === p.id && x.status !== 'done');
  const trail = [{ id: '', name: p.name }, ...(l ? [...l.path, lvl] : [])];
  const secB = DATA.sections.find(x => x.id === p.sectionId);
  const crumbs = `<div class="lv-crumbs">${secB ? `<button data-act="asel" data-id="s:${secB.id}">${esc(secB.name)}</button><span>‹</span>` : ''}${trail.map((t, k) => k === trail.length - 1 ? `<b>${esc(t.name)}</b>` : `<button data-act="anode" data-id="${t.id}">${esc(t.name)}</button><span>‹</span>`).join('')}</div>`;
  const head = lvl
    ? `<div class="ed-h">
        <button class="btn ghost sm" data-act="anode" data-id="${l.path.length ? l.path[l.path.length - 1].id : ''}">→ رجوع</button>
        <input class="title-in" data-bind="i.name" data-pid="${p.id}" data-iid="${lvl.id}" value="${esc(lvl.name)}" aria-label="اسم المرحلة">
      </div>`
    : `<div class="ed-h">
        <input class="title-in" data-bind="p.name" data-pid="${p.id}" value="${esc(p.name)}" aria-label="اسم المشروع">
        <button class="btn ghost danger sm" data-act="del-project" data-pid="${p.id}">حذف المشروع</button>
      </div>
      <div class="workrow">
        <div class="seg-status">${Object.entries(PSTATUS).map(([k, s]) => `<button class="${p.status === k ? 'on ' + s.cls : ''}" data-act="pstatus" data-pid="${p.id}" data-s="${k}">${s.label}</button>`).join('')}</div>
        <label class="hint sec-pick" style="margin:0">ضمن: <select data-bind="p.sectionId" data-pid="${p.id}"><option value="">— بدون —</option>${DATA.sections.map(x => `<option value="${x.id}" ${x.id === p.sectionId ? 'selected' : ''}>${esc(x.name)}</option>`).join('')}</select></label>
        <span class="hint" style="margin:0 auto 0 0">الإنجاز: <b>${num(P(projectProgress(p)))}٪</b></span>
      </div>
      ${dirs.length ? `<div class="ed-dirs"><h4>📩 توجيهات الشيخ على هذا المشروع</h4>${dirs.map(x => `<div class="ed-dir ${x.priority}"><span class="pill ${PRIO[x.priority].cls}">${PRIO[x.priority].label}</span><span class="t">${esc(x.text)}</span><a href="#/inbox" class="hint" style="margin:0">في صندوق التوجيهات ←</a></div>`).join('')}</div>` : ''}`;
  const rows = list.map((n, k) => {
    const ids = `data-pid="${p.id}" data-iid="${n.id}"`, c = kids(n).length, proj = n.kind === 'project';
    const kindBtn = `<button class="kind-tag ${proj ? '' : 't'}" data-act="nkind" ${ids} title="اضغط للتحويل إلى ${proj ? 'مهمة' : 'مشروع'}">${proj ? 'مشروع' : 'مهمة'}</button>`;
    const st = proj
      ? `<span class="lv-pct">${num(P(nodeProgress(n)))}٪</span><button class="btn sm lv-open" data-act="anode" data-id="${n.id}">فتح${c ? ` (${num(c)})` : ''} ←</button>`
      : `<button class="chip ${n.status}" data-act="cycle-node" ${ids} title="اضغط لتغيير الحالة">${n.status === 'done' ? '✓ تمّت' : n.status === 'doing' ? '● جارية' : 'لم تبدأ'}</button>`;
    return `<div class="lv-row ${proj ? '' : 'is-task'}">
      <span class="inum">${num(k + 1)}</span>
      ${kindBtn}
      <input data-bind="i.name" ${ids} value="${esc(n.name)}" aria-label="الاسم">
      ${st}
      <button class="ico" data-act="move" ${ids} data-d="-1" title="لأعلى" ${k === 0 ? 'disabled' : ''}>↑</button>
      <button class="ico" data-act="move" ${ids} data-d="1" title="لأسفل" ${k === list.length - 1 ? 'disabled' : ''}>↓</button>
      <button class="ico danger" data-act="del-item" ${ids} title="حذف">✕</button>
    </div>`;
  }).join('');
  return `${l || DATA.sections.some(x => x.id === p.sectionId) ? crumbs : ''}${head}
    <div class="ed-sec">
      <h4 class="lv-title">داخل «${esc(lvl ? lvl.name : p.name)}»</h4>
      <div class="lv-list">${rows || '<p class="hint" style="margin:6px 0">لم يُضَف شيء بعد.</p>'}</div>
      <div class="lv-add"><input id="newStage" placeholder="الاسم" data-enter="add-stage" data-pid="${p.id}">
        <button class="btn primary" data-act="add-stage" data-pid="${p.id}" data-kind="project">＋ مشروع</button>
        <button class="btn primary alt" data-act="add-stage" data-pid="${p.id}" data-kind="task">＋ مهمة</button></div>
      <p class="hint" style="margin:8px 2px 0">المشروع يُفتح وتضيف بداخله، والمهمة تُعلَّم ✓ مباشرة. اضغط على كلمة «مشروع» أو «مهمة» في أي سطر لتحويله.</p>
    </div>`;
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

/* ---------- mutations (كلها بالمعرّفات لتُعاد على أحدث نسخة) ---------- */
function addLog(d, p, i, s, m) {
  const key = s ? s.id : i.id;
  d.log = d.log.filter(l => s ? l.sid !== key : !(l.iid === key && !l.sid));
  d.log.unshift({ id: m.logId, date: m.now, pid: p.id, iid: i.id, sid: s ? s.id : '', project: p.name, item: pathName(p, i.id), stage: s ? s.name : '' });
  d.log = d.log.slice(0, 300);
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
function setTaskStatus(d, pid, st, m) {
  const p = d.projects.find(x => x.id === pid);
  if (!p || p.status === st) return;
  const was = p.status;
  p.status = st;
  if (st === 'done') { d.log = d.log.filter(l => !(l.pid === pid && !l.iid)); d.log.unshift({ id: m.logId, date: m.now, pid, iid: '', sid: '', project: secName(p.sectionId) || p.name, item: p.name, stage: '' }); d.log = d.log.slice(0, 300); }
  else if (was === 'done') d.log = d.log.filter(l => !(l.pid === pid && !l.iid));
}
const meta = () => ({ logId: uid(), now: nowIso(), day: today() });
function moveIn(arr, id, dir) {
  const k = arr.findIndex(x => x.id === id), j = k + dir;
  if (k < 0 || j < 0 || j >= arr.length) return;
  [arr[k], arr[j]] = [arr[j], arr[k]];
}
function addProject(sid, kind) {
  const inp = $('#newProject'), name = inp?.value.trim();
  if (!name) { inp?.focus(); return toast('اكتب الاسم أولًا'); }
  if (!kind) return toast('اختر: «＋ مشروع» أو «＋ مهمة»');
  const id = uid(), k = kind === 'task' ? 'task' : 'project';
  mutate(d => { if (!d.projects.some(x => x.id === id)) d.projects.push({ id, name, desc: '', unit: '', sectionId: sid || '', kind: k, status: 'queued', currentItemId: null, items: [] }); });
  renderKeep();
  setTimeout(() => $('#newProject')?.focus(), 30);
}
function addStage(pid, kind) {
  const inp = $('#newStage'), name = inp?.value.trim();
  if (!name) { inp?.focus(); return toast('اكتب الاسم أولًا'); }
  if (!kind) return toast('اختر: «＋ مشروع» أو «＋ مهمة»');
  const id = uid(), parent = UI.adminNode, k = kind === 'project' ? 'project' : 'task';
  mutate(d => {
    const p = d.projects.find(x => x.id === pid); if (!p || locate(p, id)) return;
    const t = parent ? locate(p, parent)?.node : null;
    if (parent && !t) return;
    if (t) t.kind = 'project';
    (t ? t.children : p.items).push({ id, name, note: '', status: 'todo', kind: k, stages: [], children: [] });
  });
  renderKeep();
  setTimeout(() => $('#newStage')?.focus(), 30);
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
    case 'menu': { const o = document.body.classList.toggle('menu-open'); el.setAttribute('aria-expanded', o); el.textContent = o ? '✕' : '☰'; return; }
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
    case 'goto-admin': {
      const l = iid && findP(pid) ? locate(findP(pid), iid) : null;
      UI.adminSel = pid; UI.adminNode = l ? (isGroup(l.node) ? l.node.id : (l.path.length ? l.path[l.path.length - 1].id : null)) : null;
      location.hash = '#/admin'; return;
    }
    case 'asel': UI.adminSel = id; UI.adminNode = null; render(); return showEd();
    case 'anode': UI.adminNode = id || null; render(); return showEd();
    case 'add-project': return addProject(el.dataset.sid, el.dataset.kind);
    case 'add-section': return addSection();
    case 'del-section': {
      const sid = el.dataset.sid, n = DATA.projects.filter(p => p.sectionId === sid).length;
      if (!confirm(`حذف «${secName(sid)}»${n ? ` ومعه ${num(n)} مشروع بكل مراحله` : ''} نهائيًا؟`)) return;
      UI.adminSel = null;
      mutate(d => { const gone = new Set(d.projects.filter(p => p.sectionId === sid).map(p => p.id)); d.sections = d.sections.filter(x => x.id !== sid); d.projects = d.projects.filter(p => !gone.has(p.id)); d.log = d.log.filter(l => !gone.has(l.pid)); });
      return render();
    }
    case 'pick': if (isEditor()) openPick(); return;
    case 'pick-add': return pickAdd();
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
      if (!confirm(isTask(P_) ? `حذف مهمة «${P_.name}»؟` : `حذف مشروع «${P_.name}» بكل مراحله نهائيًا؟`)) return;
      UI.adminSel = null;
      mutate(d => { d.projects = d.projects.filter(x => x.id !== pid); d.log = d.log.filter(l => l.pid !== pid); });
      break;
    case 'add-stage': return addStage(pid, el.dataset.kind);
    case 'nkind': {
      const { i: n0 } = find(DATA, pid, iid); if (!n0) return;
      if (n0.kind === 'project' && kids(n0).length) return toast('بداخله عناصر — احذفها أولًا لتحويله إلى مهمة', 'err');
      const k = n0.kind === 'project' ? 'task' : 'project';
      mutate(d => { const { i } = find(d, pid, iid); if (i && !(k === 'task' && kids(i).length)) i.kind = k; });
      break;
    }
    case 'pkind': {
      if (!isTask(P_) && P_.items.length) return toast('بداخله محتوى — احذفه أولًا لتحويله إلى مهمة', 'err');
      const k = isTask(P_) ? 'project' : 'task';
      mutate(d => { const p = d.projects.find(x => x.id === pid); if (p && !(k === 'task' && p.items.length)) p.kind = k; });
      break;
    }
    case 'ptick': {
      const st = { queued: 'active', paused: 'active', active: 'done', done: 'queued' }[P_.status] || 'active', m = meta();
      mutate(d => setTaskStatus(d, pid, st, m));
      break;
    }
    case 'tick': {
      if (isTask(P_)) { const st = P_.status === 'done' ? 'queued' : 'done', m = meta(); mutate(d => setTaskStatus(d, pid, st, m)); return renderKeep(); }
      const { i: n0 } = find(DATA, pid, iid); if (!n0) return;
      const st = nodeDone(n0) ? 'todo' : 'done', m = meta();
      mutate(d => setNodeStatus(d, pid, iid, st, m));
      return renderKeep();
    }
    case 'untask': {
      const date = el.dataset.date;
      mutate(d => { const day = d.days.find(x => x.date === date); if (day) day.tasks = day.tasks.filter(t => !(t.pid === pid && t.iid === iid)); });
      return renderKeep();
    }
    case 'cycle-node': {
      const { i: n0 } = find(DATA, pid, iid); if (!n0) return;
      const st = NEXT_STATUS[n0.status], m = meta();
      mutate(d => setNodeStatus(d, pid, iid, st, m));
      break;
    }
    case 'move': { const dir = +el.dataset.d; mutate(d => { const { l } = find(d, pid, iid); if (l) moveIn(l.list, iid, dir); }); break; }
    case 'del-item': {
      const l0 = locate(P_, iid); if (!l0) return;
      const n = subtreeIds(l0.node).length - 1;
      if (!confirm(`حذف «${l0.node.name}»${n ? ` ومعها ${num(n)} مرحلة فرعية` : ''}؟`)) return;
      mutate(d => { const { l } = find(d, pid, iid); if (!l) return; const gone = new Set(subtreeIds(l.node)); l.list.splice(l.list.indexOf(l.node), 1); d.log = d.log.filter(x => !gone.has(x.iid)); });
      break;
    }
    default: return;
  }
  renderKeep();
}

function onChange(e) {
  const t = e.target;
  if (t.id === 'dProj') { $('#dItem').innerHTML = itemOptions(t.value, null); return; }
  if (t.id === 'pkProj') { UI.pickPid = t.value; return drawPick(); }
  if (t.dataset.pk) { t.checked ? UI.pick.add(t.dataset.pk) : UI.pick.delete(t.dataset.pk); $('#pkCount').textContent = num(UI.pick.size); $('#pkAdd').disabled = !UI.pick.size; return; }
  if (t.dataset.file === 'import') { importFile(t.files[0]); t.value = ''; return; }
  const b = t.dataset.bind; if (!b || !isEditor()) return;
  const [kind, field] = b.split('.');
  const val = t.value, { pid, iid, sid } = t.dataset;
  if (kind === 'site') mutate(d => { d.site[field] = val; });
  else if (kind === 'sec') { mutate(d => { const x = d.sections.find(y => y.id === t.dataset.sid); if (x) x.name = val; }); const sp = $('.aitem.on span'); if (sp) sp.textContent = val; }
  else if (kind === 'p') { mutate(d => { const { p } = find(d, pid); if (p) p[field] = val; }); if (field === 'sectionId') return renderKeep(); if (field === 'name') { const sp = $('.aitem.on span'); if (sp) sp.textContent = val; } }
  else if (kind === 'i') { mutate(d => { const { i } = find(d, pid, iid); if (i) i[field] = val; }); const c = $('.lv-crumbs b'); if (c && t.classList.contains('title-in')) c.textContent = val; }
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
  if (e.key === 'Enter' && e.target.dataset?.enter === 'add-project') { e.preventDefault(); return addProject(e.target.dataset.sid); }
  if (e.key === 'Enter' && e.target.dataset?.enter === 'add-section') { e.preventDefault(); return addSection(); }
  if (e.key === 'Enter' && e.target.dataset?.enter === 'add-stage') { e.preventDefault(); return addStage(e.target.dataset.pid); }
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
