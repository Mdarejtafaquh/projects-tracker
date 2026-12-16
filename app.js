'use strict';
/* =========================================================
   لوحة متابعة المشاريع — صفحة ثابتة تعمل على GitHub Pages
   البيانات في data.json — التحرير من #/admin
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
const K_DRAFT = 'pt_draft_v1', K_PUB = 'pt_lastpub_v1', K_GH = 'pt_github_v1', K_EDITOR = 'pt_editor_v1';

let DATA = null;
const UI = { pages: {}, drawers: {}, hero: 0, filter: 'all', adminSel: null, modal: null, mainKey: null, busy: false };

/* ---------- helpers ---------- */
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = n => Number(n).toLocaleString('ar-EG');
const P = f => Math.round(f * 100);
const uid = () => Math.random().toString(36).slice(2, 9);
const today = () => { const d = new Date(); return new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 10); };
const readLS = k => { try { return JSON.parse(localStorage.getItem(k)); } catch { return null; } };
const hasDraft = () => !!localStorage.getItem(K_DRAFT);
const debounce = (f, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => f(...a), ms); }; };

function fmtDate(d, long) {
  if (!d) return '';
  const x = new Date(d.length === 10 ? d + 'T12:00:00' : d);
  if (isNaN(x)) return '';
  return x.toLocaleDateString('ar-EG', long ? { weekday: 'long', day: 'numeric', month: 'long' } : { day: 'numeric', month: 'long', year: 'numeric' });
}
function ago(d) {
  const x = new Date(d); if (isNaN(x)) return '';
  const a = new Date(); a.setHours(0, 0, 0, 0);
  const b = new Date(x); b.setHours(0, 0, 0, 0);
  const days = Math.round((a - b) / 864e5);
  if (days <= 0) return 'اليوم';
  if (days === 1) return 'أمس';
  if (days === 2) return 'منذ يومين';
  if (days <= 10) return `منذ ${num(days)} أيام`;
  return fmtDate(d);
}

/* ---------- progress ---------- */
const doneCount = i => i.stages.filter(s => s.status === 'done').length;
const itemProgress = i => i.stages.length ? doneCount(i) / i.stages.length : 0;
const itemDelivered = i => i.stages.length > 0 && doneCount(i) === i.stages.length;
function projectProgress(p) {
  let t = 0, d = 0;
  p.items.forEach(i => { t += i.stages.length; d += doneCount(i); });
  return t ? d / t : (p.status === 'done' ? 1 : 0);
}
const currentStage = i => i.stages.find(s => s.status === 'doing') || i.stages.find(s => s.status !== 'done') || null;
function currentItem(p) {
  return p.items.find(i => i.id === p.currentItemId && !itemDelivered(i))
    || p.items.find(i => i.stages.some(s => s.status === 'doing'))
    || p.items.find(i => !itemDelivered(i)) || null;
}
const findP = id => DATA.projects.find(p => p.id === id);
const sortedProjects = list => [...list].sort((a, b) => PSTATUS[a.status].rank - PSTATUS[b.status].rank);
function globalStats() {
  let t = 0, d = 0, items = 0, itemsDone = 0;
  DATA.projects.forEach(p => p.items.forEach(i => { t += i.stages.length; d += doneCount(i); items++; if (itemDelivered(i)) itemsDone++; }));
  return { f: t ? d / t : 0, items, itemsDone, stagesDone: d, stages: t };
}

/* ---------- data ---------- */
function normalize(d) {
  d = d && typeof d === 'object' ? d : {};
  const site = Object.assign({ title: 'متابعة المشاريع', subtitle: 'لوحة متابعة الأعمال الجارية' }, d.site);
  const stageTemplate = Array.isArray(d.stageTemplate) && d.stageTemplate.length ? d.stageTemplate.map(String) : [...DEFAULT_TEMPLATE];
  const projects = (Array.isArray(d.projects) ? d.projects : []).map(p => ({
    id: String(p.id || uid()), name: p.name || 'مشروع', desc: p.desc || '',
    status: PSTATUS[p.status] ? p.status : 'queued', currentItemId: p.currentItemId || null,
    items: (Array.isArray(p.items) ? p.items : []).map(i => ({
      id: String(i.id || uid()), name: i.name || '', note: i.note || '',
      stages: (Array.isArray(i.stages) ? i.stages : []).map(s => ({
        id: String(s.id || uid()), name: s.name || '', status: SSTATUS[s.status] ? s.status : 'todo', date: s.date || '', note: s.note || '',
      })),
    })),
  }));
  const log = (Array.isArray(d.log) ? d.log : []).slice(0, 300);
  return { site, stageTemplate, projects, log, updated: d.updated || '' };
}
const newStages = () => DATA.stageTemplate.map(name => ({ id: uid(), name, status: 'todo', date: '', note: '' }));

async function fetchPublished() {
  try {
    const r = await fetch('data.json?t=' + Date.now(), { cache: 'no-store' });
    if (!r.ok) throw new Error(r.status);
    return normalize(await r.json());
  } catch { return null; }
}
async function loadData() {
  let pub = await fetchPublished();
  const last = readLS(K_PUB);  // نسخة نشرتَها من هذا الجهاز ولم تظهر بعدُ على الموقع
  if (last && (!pub || (last.updated || '') > (pub.updated || ''))) pub = normalize(last);
  const draft = readLS(K_DRAFT);
  DATA = draft ? normalize(draft) : (pub || normalize({}));
  UI.loadFailed = !pub && !draft;
}
function commit() {
  localStorage.setItem(K_DRAFT, JSON.stringify(DATA));
  localStorage.setItem(K_EDITOR, '1');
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
function pipeline(i, compact) {
  if (!i.stages.length) return `<div class="pipe ${compact ? 'compact' : ''}"><span class="seg"></span></div>`;
  return `<div class="pipe ${compact ? 'compact' : ''}">${i.stages.map(s =>
    `<span class="seg ${s.status}" title="${esc(s.name)} — ${SSTATUS[s.status]}${s.date ? ' — ' + fmtDate(s.date) : ''}">${compact ? '' : `<span>${s.status === 'done' ? '✓ ' : ''}${esc(s.name)}</span>`}</span>`).join('')}</div>`;
}
function stageLine(i) {
  if (itemDelivered(i)) return '<span class="stage-tag done">✓ تم التسليم</span>';
  const s = currentStage(i);
  if (!s) return '<span class="stage-tag todo">لم تُحدَّد مراحل</span>';
  return s.status === 'doing'
    ? `<span class="stage-tag doing">الآن: ${esc(s.name)}</span>`
    : `<span class="stage-tag todo">${doneCount(i) ? 'التالي' : 'لم يبدأ'}: ${esc(s.name)}</span>`;
}
function toast(msg, kind = '') {
  const t = $('#toast'); t.textContent = msg; t.className = 'show ' + kind;
  clearTimeout(toast.t); toast.t = setTimeout(() => t.className = kind, kind === 'err' ? 6000 : 3200);
}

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
    UI.pages[key] = p;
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
    UI.pageCount = UI.pageCount || {}; UI.pageCount[key] = pages;
  };
  UI.drawers[key] = draw;
  draw();
}
function turnPage(key, d, abs) {
  if (!UI.drawers[key]) return;
  const max = (UI.pageCount?.[key] || 1) - 1;
  UI.pages[key] = abs != null ? abs : Math.min(max, Math.max(0, (UI.pages[key] || 0) + d));
  UI.drawers[key]();
}

/* ---------- routing ---------- */
function route() {
  const h = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(decodeURIComponent);
  if (!h.length) return { name: 'home' };
  if (h[0] === 'projects') return { name: 'projects' };
  if (h[0] === 'log') return { name: 'log' };
  if (h[0] === 'admin') return { name: 'admin' };
  if (h[0] === 'p' && h[1]) return h[2] === 'v' && h[3] ? { name: 'item', pid: h[1], iid: h[3] } : { name: 'project', pid: h[1] };
  return { name: 'home' };
}

function render() {
  const r = route();
  UI.drawers = {}; UI.mainKey = null;
  document.title = DATA.site.title;
  $('#siteTitle').textContent = DATA.site.title;
  $('#siteSub').textContent = DATA.site.subtitle;
  $('#updated').textContent = DATA.updated ? 'آخر تحديث: ' + fmtDate(DATA.updated, true) : '';
  const navKey = { home: 'home', projects: 'projects', project: 'projects', item: 'projects', log: 'log' }[r.name];
  document.querySelectorAll('[data-nav]').forEach(a => a.classList.toggle('on', a.dataset.nav === navKey));
  const gear = $('#gear');
  gear.hidden = !(localStorage.getItem(K_EDITOR) || r.name === 'admin');
  gear.classList.toggle('on', r.name === 'admin');
  if (r.name === 'admin') localStorage.setItem(K_EDITOR, '1');

  const db = $('#draftBar');
  db.hidden = !(hasDraft() && r.name !== 'admin');
  if (!db.hidden) db.innerHTML = `<span>● لديك تعديلات لم تُنشر بعد — محفوظة على هذا الجهاز فقط، ولا يراها الشيخ حتى تنشرها.</span><button data-act="publish">نشر الآن</button><a href="#/admin">لوحة التحرير</a>`;

  const v = $('#view');
  v.className = 'view-' + r.name;
  ({ home: viewHome, projects: viewProjects, project: viewProject, item: viewItem, log: viewLog, admin: viewAdmin })[r.name](v, r);
}

/* =================== الصفحات =================== */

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
        <div class="card tile"><b>${num(st.itemsDone)}<small> / ${num(st.items)}</small></b><span>فيديو<br>تم تسليمه</span></div>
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
  if (hp) paged('hero-items', $('#pg-hero'), hp.items, {
    minW: 400, h: 40, gap: 8, empty: 'لم تُضَف فيديوهات لهذا المشروع بعد',
    render: i => `<a class="hrow" href="#/p/${hp.id}/v/${i.id}" title="${esc(i.name)}"><span class="hname">${currentItem(hp) === i ? '<i class="dot"></i>' : ''}${esc(i.name)}</span>${pipeline(i, true)}<span class="hp">${num(P(itemProgress(i)))}٪</span></a>`,
  });
  paged('recent', $('#pg-recent'), DATA.log, { cols: 1, h: 52, gap: 0, empty: 'لم يُسجَّل إنجاز بعد', render: logMini });
  paged('others', $('#pg-others'), ps.filter(p => p !== hp), {
    minW: 220, h: 96, empty: 'لا مشاريع أخرى',
    render: p => { const f = projectProgress(p); return `<a class="mcard" href="#/p/${p.id}"><div class="mcard-t"><b>${esc(p.name)}</b>${pill(p.status)}</div>${bar(f)}<div class="mcard-f"><span>اكتمل ${num(P(f))}٪</span><span>${num(p.items.length)} فيديو</span></div></a>`; },
  });
  UI.mainKey = 'others';
}
function heroHTML(p, act) {
  const f = projectProgress(p), ci = currentItem(p), cs = ci && currentStage(ci);
  const delivered = p.items.filter(itemDelivered).length;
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
        <div><b>${num(delivered)} / ${num(p.items.length)}</b><span>فيديو سُلِّم</span></div>
      </div>
      ${ci && cs ? `<div class="now"><span class="now-l">العمل الآن على:</span><b>${esc(ci.name)}</b><span class="arrow">←</span><span class="stage-tag ${cs.status === 'doing' ? 'doing' : 'todo'}">${esc(cs.name)}</span></div>` : ''}
    </div>
  </div>
  <div class="hero-items-h"><h3>فيديوهات المشروع</h3><a class="btn sm" href="#/p/${p.id}">التفاصيل الكاملة ←</a></div>
  <div class="paged" id="pg-hero"></div>`;
}
function heroEmpty() {
  return `<div class="hero-empty">
    <h2>${DATA.projects.length ? 'لا يوجد مشروع قيد العمل الآن' : 'لم تُضَف مشاريع بعد'}</h2>
    <p>${DATA.projects.length ? 'المشاريع الحالية في القائمة بالأسفل، ويمكن فتح أي منها لرؤية تفاصيله.' : (UI.loadFailed ? 'تعذّر تحميل ملف البيانات data.json.' : 'ستظهر المشاريع هنا فور إضافتها ونشرها.')}</p>
  </div>`;
}
const logMini = l => `<div class="lmini"><span class="ck">✓</span><div><b>${esc(l.stage)} — ${esc(l.item)}</b><small>${esc(l.project)} · ${ago(l.date)}</small></div></div>`;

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
  paged('projects-' + f, $('#pg-projects'), list, { minW: 300, h: 196, gap: 16, render: projectCard, empty: 'لا مشاريع في هذا التصنيف' });
  UI.mainKey = 'projects-' + f;
}
function projectCard(p) {
  const f = projectProgress(p), ci = currentItem(p), cs = ci && currentStage(ci);
  const delivered = p.items.filter(itemDelivered).length;
  const now = p.status === 'done' || (p.items.length && delivered === p.items.length)
    ? 'تم تسليم كل الفيديوهات'
    : ci && cs ? `${p.status === 'active' ? 'الآن' : 'متوقف عند'}: <b>${esc(ci.name)}</b> ← ${esc(cs.name)}` : 'لم تُضَف فيديوهات بعد';
  return `<a class="card pcard" href="#/p/${p.id}">
    <div class="pc-head">${pill(p.status)}<span class="pc-count">${num(delivered)} من ${num(p.items.length)} فيديو سُلِّم</span></div>
    <h3>${esc(p.name)}</h3>
    ${p.desc ? `<p class="desc">${esc(p.desc)}</p>` : '<p class="desc">&nbsp;</p>'}
    ${bar(f)}
    <div class="pc-foot"><span>اكتمل <b>${num(P(f))}٪</b></span><span>متبقٍّ <b>${num(100 - P(f))}٪</b></span></div>
    <div class="pc-now">${now}</div>
  </a>`;
}

function viewProject(v, r) {
  const p = findP(r.pid);
  if (!p) return notFound(v);
  const f = projectProgress(p), ci = currentItem(p);
  const delivered = p.items.filter(itemDelivered).length;
  const inprog = p.items.filter(i => !itemDelivered(i) && doneCount(i) + i.stages.filter(s => s.status === 'doing').length > 0).length;
  v.innerHTML = `<div class="crumbs"><a href="#/projects">المشاريع</a><span>‹</span><b>${esc(p.name)}</b></div>
    <section class="card phead">
      ${ringBox(f, 108, 10, '', true)}
      <div class="ph-info">
        <div class="ph-t"><h2>${esc(p.name)}</h2>${pill(p.status)}</div>
        ${p.desc ? `<p class="desc">${esc(p.desc)}</p>` : ''}
        <div class="ph-bar"><div class="bar big"><i style="width:${P(f)}%"></i></div>
          <div class="ph-legend"><span>اكتمل <b>${num(P(f))}٪</b></span><span class="rem">متبقٍّ <b>${num(100 - P(f))}٪</b></span></div></div>
      </div>
      <div class="ph-stats">
        <div class="ms"><b>${num(p.items.length)}</b><span>عدد الفيديوهات</span></div>
        <div class="ms"><b>${num(delivered)}</b><span>تم تسليمه</span></div>
        <div class="ms"><b>${num(inprog)}</b><span>قيد العمل</span></div>
        <div class="ms"><b>${num(p.items.length - delivered - inprog)}</b><span>لم يبدأ</span></div>
      </div>
    </section>
    <div class="legend"><span><i class="l-done"></i>تمّت</span><span><i class="l-doing"></i>جارية الآن</span><span><i class="l-todo"></i>لم تبدأ</span><span class="sp"></span><span>اضغط على أي فيديو لرؤية مراحله بالتفصيل</span></div>
    <div class="paged grow" id="pg-items"></div>`;
  paged('items-' + p.id, $('#pg-items'), p.items, {
    cols: 1, h: innerWidth <= 860 ? 92 : 78, gap: 10, empty: 'لم تُضَف فيديوهات لهذا المشروع بعد',
    render: (i, k) => {
      const cur = ci === i;
      return `<a class="irow ${cur ? 'cur' : ''}" href="#/p/${p.id}/v/${i.id}">
        <span class="inum">${num(k + 1)}</span>
        <div class="iname"><b title="${esc(i.name)}">${esc(i.name)}</b><div>${stageLine(i)}${cur && p.status === 'active' ? '<span class="pill live sm"><i class="dot"></i>جارٍ</span>' : ''}</div></div>
        ${pipeline(i)}
        <div class="ipct"><b>${num(P(itemProgress(i)))}٪</b>${bar(itemProgress(i))}</div>
      </a>`;
    },
  });
  UI.mainKey = 'items-' + p.id;
}

function viewItem(v, r) {
  const p = findP(r.pid), it = p && p.items.find(i => i.id === r.iid);
  if (!it) return notFound(v);
  const k = p.items.indexOf(it), prev = p.items[k - 1], next = p.items[k + 1];
  const f = itemProgress(it), cs = currentStage(it);
  const line = itemDelivered(it) ? 'اكتملت كل المراحل وتم التسليم.'
    : !cs ? 'لم تُحدَّد مراحل لهذا الفيديو بعد.'
    : cs.status === 'doing' ? `جارٍ الآن: ${esc(cs.name)} — أُنجزت ${num(doneCount(it))} من ${num(it.stages.length)} مراحل.`
    : `${doneCount(it) ? 'المرحلة التالية' : 'لم يبدأ العمل بعد — أول مرحلة'}: ${esc(cs.name)}`;
  v.innerHTML = `<div class="crumbs"><a href="#/projects">المشاريع</a><span>‹</span><a href="#/p/${p.id}">${esc(p.name)}</a><span>‹</span><b>${esc(it.name)}</b></div>
    <section class="card ihead">
      ${ringBox(f, 108, 10, '', true)}
      <div class="ph-info">
        <h2>${esc(it.name)}</h2>
        <p class="desc">${line}</p>
        ${it.note ? `<div class="note">${esc(it.note)}</div>` : ''}
      </div>
      <div class="inav">
        ${prev ? `<a class="btn ghost" href="#/p/${p.id}/v/${prev.id}" title="${esc(prev.name)}">→ <span>${esc(prev.name)}</span></a>` : ''}
        ${next ? `<a class="btn ghost" href="#/p/${p.id}/v/${next.id}" title="${esc(next.name)}"><span>${esc(next.name)}</span> ←</a>` : ''}
        <a class="btn ghost" href="#/p/${p.id}">كل فيديوهات المشروع</a>
      </div>
    </section>
    <section class="card steps-card">
      <h3>مراحل العمل</h3>
      ${it.stages.length ? `<ol class="steps" style="--n:${it.stages.length}">${it.stages.map((s, n) => `<li class="step ${s.status}">
        <div class="sc">${s.status === 'done' ? '✓' : num(n + 1)}</div>
        <b>${esc(s.name)}</b>
        <span class="ss">${SSTATUS[s.status]}</span>
        ${s.date ? `<time>${fmtDate(s.date)}</time>` : ''}
        ${s.note ? `<p title="${esc(s.note)}">${esc(s.note)}</p>` : ''}
      </li>`).join('')}</ol>` : '<div class="empty">لا مراحل</div>'}
    </section>`;
  UI.itemNav = { prev: prev && `#/p/${p.id}/v/${prev.id}`, next: next && `#/p/${p.id}/v/${next.id}` };
}

function viewLog(v) {
  v.innerHTML = `<div class="page-h"><div><h2>سجل الإنجاز</h2><p>كل مرحلة تمّت، الأحدث أولًا · ${num(DATA.log.length)} إنجاز</p></div></div>
    <div class="paged grow" id="pg-log"></div>`;
  paged('log', $('#pg-log'), DATA.log, {
    cols: 1, h: 58, gap: 8, empty: 'لم يُسجَّل إنجاز بعد',
    render: l => {
      const p = findP(l.pid), ok = p && p.items.some(i => i.id === l.iid);
      return `<a class="lrow" ${ok ? `href="#/p/${l.pid}/v/${l.iid}"` : ''}><time>${fmtDate(l.date, true)}</time><span class="ck">✓</span><div>تمّت مرحلة <b>${esc(l.stage)}</b> في <b>${esc(l.item)}</b> <span>— ${esc(l.project)}</span></div></a>`;
    },
  });
  UI.mainKey = 'log';
}

function notFound(v) {
  v.innerHTML = `<div class="hero-empty"><h2>الصفحة غير موجودة</h2><p>ربما حُذف هذا العنصر. <a href="#/" style="color:var(--teal)">العودة للرئيسية</a></p></div>`;
}

/* =================== لوحة التحرير =================== */

function getGH() {
  const g = readLS(K_GH) || {};
  const host = location.hostname, seg = location.pathname.split('/').filter(Boolean)[0];
  const owner = host.endsWith('.github.io') ? host.split('.')[0] : '';
  return {
    owner: g.owner ?? owner, repo: g.repo ?? (owner ? (seg && !seg.includes('.') ? seg : `${owner}.github.io`) : ''),
    branch: g.branch || 'main', path: g.path || 'data.json', token: g.token || '',
  };
}
const setGH = g => localStorage.setItem(K_GH, JSON.stringify(g));

function viewAdmin(v) {
  let sel = UI.adminSel;
  if (!(sel === 'settings' || (sel && findP(sel)))) sel = sortedProjects(DATA.projects)[0]?.id || 'settings';
  UI.adminSel = sel;
  v.innerHTML = `<div class="card admin-bar">
      <div><h2>لوحة التحرير</h2><p>${hasDraft() ? '<span class="warn">● تعديلات غير منشورة — محفوظة على هذا الجهاز فقط</span>' : '<span class="ok">● لا تعديلات معلّقة — ما تراه هو المنشور</span>'}</p></div>
      <div class="admin-actions">
        <button class="btn primary" data-act="publish" ${UI.busy ? 'disabled' : ''}>${UI.busy ? 'جارٍ النشر…' : '⇪ نشر التحديث للشيخ'}</button>
        <button class="btn ghost" data-act="download">تنزيل data.json</button>
        <label class="btn ghost">استيراد ملف<input type="file" accept=".json,application/json" data-file="import" hidden></label>
        ${hasDraft() ? '<button class="btn ghost danger" data-act="discard">تجاهل التعديلات</button>' : ''}
        <a class="btn ghost" href="#/">معاينة الصفحة ←</a>
      </div>
    </div>
    <div class="admin">
      <nav class="card alist">
        <h4>المشاريع</h4>
        ${sortedProjects(DATA.projects).map(p => `<button class="aitem ${sel === p.id ? 'on' : ''}" data-act="asel" data-id="${p.id}"><span>${esc(p.name)}</span>${pill(p.status)}</button>`).join('') || '<p class="hint" style="margin:4px 8px">لا مشاريع بعد</p>'}
        <div class="anew"><input id="newProject" placeholder="اسم مشروع جديد…" data-enter="add-project"><button class="btn sm" data-act="add-project">إضافة</button></div>
        <hr>
        <button class="aitem ${sel === 'settings' ? 'on' : ''}" data-act="asel" data-id="settings"><span>⚙ الإعدادات والربط بـ GitHub</span></button>
      </nav>
      <section class="card aed">${sel === 'settings' ? settingsEd() : projectEd(findP(sel))}</section>
    </div>`;
}

function projectEd(p) {
  const f = projectProgress(p);
  return `<div class="ed-h">
      <input class="title-in" data-bind="p.name" data-pid="${p.id}" value="${esc(p.name)}" aria-label="اسم المشروع">
      <button class="btn ghost danger sm" data-act="del-project" data-pid="${p.id}">حذف المشروع</button>
    </div>
    <textarea class="ed-desc" rows="2" data-bind="p.desc" data-pid="${p.id}" placeholder="وصف مختصر يظهر للشيخ (اختياري)">${esc(p.desc)}</textarea>
    <div class="workrow">
      <div class="seg-status">${Object.entries(PSTATUS).map(([k, s]) => `<button class="${p.status === k ? 'on ' + s.cls : ''}" data-act="pstatus" data-pid="${p.id}" data-s="${k}">${s.label}</button>`).join('')}</div>
      ${p.status !== 'active' ? `<button class="btn primary" data-act="pstatus" data-pid="${p.id}" data-s="active">▶ أعمل عليه الآن</button>` : '<span class="pill live"><i class="dot"></i>يظهر في الرئيسية كمشروع جارٍ</span>'}
      <span class="hint" style="margin:0 auto 0 0">الإنجاز: <b>${num(P(f))}٪</b></span>
    </div>
    <div class="ed-sec">
      <h4>الفيديوهات / النقاط (${num(p.items.length)})</h4>
      <p class="hint">اضغط على أي مرحلة لتغيير حالتها: لم تبدأ ← جارية ← تمّت ← لم تبدأ. زر ● يحدد ما تعمل عليه الآن، وزر ✎ لتعديل المراحل والتواريخ والملاحظات.</p>
      ${p.items.map((i, k) => {
        const cur = currentItem(p) === i;
        return `<div class="arow ${cur ? 'cur' : ''}">
          <div class="ar-top">
            <span class="inum">${num(k + 1)}</span>
            <input data-bind="i.name" data-pid="${p.id}" data-iid="${i.id}" value="${esc(i.name)}" aria-label="اسم الفيديو">
            <span class="pct">${num(P(itemProgress(i)))}٪</span>
            <button class="ico ${cur ? 'on' : ''}" data-act="set-current" data-pid="${p.id}" data-iid="${i.id}" title="هذا ما أعمل عليه الآن">●</button>
            <button class="ico" data-act="edit-item" data-pid="${p.id}" data-iid="${i.id}" title="المراحل والتواريخ والملاحظات">✎</button>
            <button class="ico" data-act="move" data-pid="${p.id}" data-iid="${i.id}" data-d="-1" title="تحريك لأعلى" ${k === 0 ? 'disabled' : ''}>↑</button>
            <button class="ico" data-act="move" data-pid="${p.id}" data-iid="${i.id}" data-d="1" title="تحريك لأسفل" ${k === p.items.length - 1 ? 'disabled' : ''}>↓</button>
            <button class="ico danger" data-act="del-item" data-pid="${p.id}" data-iid="${i.id}" title="حذف">✕</button>
          </div>
          <div class="chips">${i.stages.map(s => `<button class="chip ${s.status}" data-act="cycle" data-pid="${p.id}" data-iid="${i.id}" data-sid="${s.id}" title="${SSTATUS[s.status]}${s.date ? ' — ' + fmtDate(s.date) : ''}">${s.status === 'done' ? '✓ ' : s.status === 'doing' ? '● ' : ''}${esc(s.name)}</button>`).join('') || '<span class="hint">لا مراحل — أضفها من ✎</span>'}</div>
        </div>`;
      }).join('')}
      <div class="add-items">
        <textarea id="newItems" rows="2" placeholder="اسم الفيديو الجديد… (لإضافة أكثر من فيديو اكتب كل اسم في سطر)"></textarea>
        <button class="btn primary" data-act="add-items" data-pid="${p.id}">إضافة</button>
      </div>
      <p class="hint">كل فيديو جديد يأخذ المراحل الافتراضية من الإعدادات، ويمكن تعديل مراحل أي فيديو وحده.</p>
    </div>`;
}

function settingsEd() {
  const g = getGH();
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
      <h3>الربط بـ GitHub — للنشر بضغطة زر</h3>
      <p class="hint">هذه البيانات تُحفظ في متصفح هذا الجهاز فقط، ولا تُكتب في data.json ولا يراها أحد.</p>
      <div class="form-grid">
        <label>اسم الحساب (owner)<input dir="ltr" data-bind="gh.owner" value="${esc(g.owner)}" placeholder="username"></label>
        <label>اسم المستودع (repo)<input dir="ltr" data-bind="gh.repo" value="${esc(g.repo)}" placeholder="projects-tracker"></label>
        <label>الفرع (branch)<input dir="ltr" data-bind="gh.branch" value="${esc(g.branch)}"></label>
        <label>مسار ملف البيانات<input dir="ltr" data-bind="gh.path" value="${esc(g.path)}"></label>
        <label style="grid-column:1/-1">مفتاح الوصول (Fine-grained token)<input dir="ltr" type="password" autocomplete="off" data-bind="gh.token" value="${esc(g.token)}" placeholder="github_pat_…"></label>
      </div>
      <div class="workrow"><button class="btn" data-act="test-gh">اختبار الاتصال</button><button class="btn ghost danger sm" data-act="forget-gh">مسح المفتاح من هذا الجهاز</button></div>
      <details class="howto"><summary>كيف أُنشئ المفتاح؟ (مرة واحدة)</summary><ol>
        <li>افتح في GitHub: Settings ← Developer settings ← Personal access tokens ← <b>Fine-grained tokens</b> ← Generate new token.</li>
        <li>في Repository access اختر <b>Only select repositories</b> ثم اختر مستودع هذه الصفحة وحده.</li>
        <li>في Permissions ← Repository permissions اجعل <b>Contents</b> على <b>Read and write</b>.</li>
        <li>اختر مدة الصلاحية، ثم انسخ المفتاح والصقه في الخانة أعلاه بنفسك.</li>
      </ol></details>
    </div>`;
}

/* ---------- item editor (dialog) ---------- */
function openItem(pid, iid) { UI.modal = { pid, iid }; drawModal(); const d = $('#dlg'); if (!d.open) d.showModal(); }
function drawModal() {
  const p = findP(UI.modal.pid), i = p && p.items.find(x => x.id === UI.modal.iid);
  if (!i) return $('#dlg').close();
  const ids = `data-pid="${p.id}" data-iid="${i.id}"`;
  $('#dlg').innerHTML = `<form method="dialog" class="modal">
    <div class="m-h"><h3>${esc(p.name)} ‹ ${esc(i.name)}</h3><button class="ico" value="close" aria-label="إغلاق">✕</button></div>
    <div class="form-grid">
      <label>اسم الفيديو<input data-bind="i.name" ${ids} value="${esc(i.name)}"></label>
      <label>ملاحظة تظهر للشيخ (اختياري)<input data-bind="i.note" ${ids} value="${esc(i.note)}" placeholder="مثال: بانتظار تسجيل الصوت"></label>
    </div>
    <h4 style="color:var(--navy);margin-top:6px">المراحل</h4>
    <div class="stage-ed">${i.stages.map((s, k) => `<div class="se-row">
      <span class="inum">${num(k + 1)}</span>
      <input data-bind="s.name" ${ids} data-sid="${s.id}" value="${esc(s.name)}" aria-label="اسم المرحلة">
      <select data-bind="s.status" ${ids} data-sid="${s.id}">${Object.entries(SSTATUS).map(([v, l]) => `<option value="${v}" ${s.status === v ? 'selected' : ''}>${l}</option>`).join('')}</select>
      <input type="date" data-bind="s.date" ${ids} data-sid="${s.id}" value="${esc(s.date)}" title="تاريخ الإنجاز">
      <input data-bind="s.note" ${ids} data-sid="${s.id}" value="${esc(s.note)}" placeholder="ملاحظة على المرحلة">
      <button type="button" class="ico" data-act="smove" ${ids} data-sid="${s.id}" data-d="-1" ${k === 0 ? 'disabled' : ''} title="لأعلى">↑</button>
      <button type="button" class="ico" data-act="smove" ${ids} data-sid="${s.id}" data-d="1" ${k === i.stages.length - 1 ? 'disabled' : ''} title="لأسفل">↓</button>
      <button type="button" class="ico danger" data-act="sdel" ${ids} data-sid="${s.id}" title="حذف المرحلة">✕</button>
    </div>`).join('') || '<p class="hint">لا مراحل.</p>'}</div>
    <div class="m-f">
      <button type="button" class="btn ghost" data-act="sadd" ${ids}>+ مرحلة</button>
      <button type="button" class="btn ghost" data-act="sreset" ${ids}>إعادة للمراحل الافتراضية</button>
      <span class="sp"></span>
      <button class="btn primary" value="close">تم</button>
    </div>
  </form>`;
}

/* ---------- mutations ---------- */
function setStage(p, i, s, st) {
  if (s.status === st) return;
  const was = s.status;
  s.status = st;
  if (st === 'done') {
    if (!s.date) s.date = today();
    DATA.log.unshift({ id: uid(), date: new Date().toISOString(), pid: p.id, iid: i.id, sid: s.id, project: p.name, item: i.name, stage: s.name });
    DATA.log = DATA.log.slice(0, 300);
  } else if (was === 'done') {
    s.date = '';
    DATA.log = DATA.log.filter(l => l.sid !== s.id);
  }
  if (st === 'doing') p.currentItemId = i.id;
}
function ctx(el) {
  const p = findP(el.dataset.pid);
  const i = p && p.items.find(x => x.id === el.dataset.iid);
  const s = i && i.stages.find(x => x.id === el.dataset.sid);
  return { p, i, s };
}
function rerenderAdmin() {
  const a = $('.aed')?.scrollTop, b = $('.alist')?.scrollTop;
  render();
  if ($('.aed')) $('.aed').scrollTop = a || 0;
  if ($('.alist')) $('.alist').scrollTop = b || 0;
}
function addProject() {
  const inp = $('#newProject'), name = inp?.value.trim();
  if (!name) { inp?.focus(); return toast('اكتب اسم المشروع أولًا'); }
  const p = { id: uid(), name, desc: '', status: 'queued', currentItemId: null, items: [] };
  DATA.projects.push(p); UI.adminSel = p.id; commit(); rerenderAdmin();
  setTimeout(() => $('#newItems')?.focus(), 50);
}
function moveIn(arr, x, d) {
  const k = arr.indexOf(x), j = k + d;
  if (k < 0 || j < 0 || j >= arr.length) return;
  [arr[k], arr[j]] = [arr[j], arr[k]];
}

/* ---------- publish ---------- */
const b64 = s => { const bytes = new TextEncoder().encode(s); let bin = ''; for (let k = 0; k < bytes.length; k += 0x8000) bin += String.fromCharCode(...bytes.subarray(k, k + 0x8000)); return btoa(bin); };
async function ghError(r) {
  let m = ''; try { m = (await r.json()).message || ''; } catch { }
  return ({ 401: 'المفتاح غير صحيح أو انتهت صلاحيته', 403: 'المفتاح لا يملك صلاحية الكتابة (Contents: Read and write)', 404: 'المستودع أو الفرع غير موجود، أو المفتاح لا يصل إليه', 409: 'تعارض مع نسخة أحدث — أعد المحاولة', 422: 'بيانات غير مقبولة: ' + m }[r.status]) || `خطأ ${r.status} ${m}`;
}
async function publish() {
  const g = getGH();
  if (!g.owner || !g.repo || !g.token) {
    toast('أكمل بيانات الربط بـ GitHub أولًا — أو نزّل data.json وارفعه بنفسك', 'err');
    UI.adminSel = 'settings'; location.hash = '#/admin'; render(); return;
  }
  if (UI.busy) return;
  UI.busy = true; if (route().name === 'admin') rerenderAdmin();
  const out = { ...DATA, updated: new Date().toISOString() };
  try {
    const api = `https://api.github.com/repos/${encodeURIComponent(g.owner)}/${encodeURIComponent(g.repo)}/contents/${g.path.split('/').map(encodeURIComponent).join('/')}`;
    const H = { Authorization: 'Bearer ' + g.token, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
    let sha;
    const r0 = await fetch(`${api}?ref=${encodeURIComponent(g.branch)}`, { headers: H, cache: 'no-store' });
    if (r0.ok) sha = (await r0.json()).sha; else if (r0.status !== 404) throw new Error(await ghError(r0));
    const r = await fetch(api, {
      method: 'PUT', headers: H,
      body: JSON.stringify({ message: 'تحديث المتابعة — ' + new Date().toLocaleString('ar-EG'), content: b64(JSON.stringify(out, null, 2)), branch: g.branch, ...(sha ? { sha } : {}) }),
    });
    if (!r.ok) throw new Error(await ghError(r));
    DATA = out;
    localStorage.setItem(K_PUB, JSON.stringify(out));
    localStorage.removeItem(K_DRAFT);
    toast('تم النشر ✓ — يظهر للشيخ خلال دقيقة أو دقيقتين', 'ok');
  } catch (e) {
    toast('تعذّر النشر: ' + (e.message === 'Failed to fetch' ? 'لا يوجد اتصال بالإنترنت' : e.message), 'err');
  } finally {
    UI.busy = false; render();
  }
}
async function testGH() {
  const g = getGH();
  if (!g.owner || !g.repo || !g.token) return toast('املأ الحساب والمستودع والمفتاح أولًا', 'err');
  try {
    const r = await fetch(`https://api.github.com/repos/${encodeURIComponent(g.owner)}/${encodeURIComponent(g.repo)}`, { headers: { Authorization: 'Bearer ' + g.token, Accept: 'application/vnd.github+json' }, cache: 'no-store' });
    if (!r.ok) throw new Error(await ghError(r));
    const j = await r.json();
    if (j.permissions && !j.permissions.push) throw new Error('المفتاح يقرأ المستودع لكن لا يملك صلاحية الكتابة');
    toast(`الاتصال سليم ✓ — المستودع ${j.full_name}${j.private ? ' (خاص)' : ''}`, 'ok');
  } catch (e) { toast('فشل الاختبار: ' + e.message, 'err'); }
}
function download() {
  const out = { ...DATA, updated: new Date().toISOString() };
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(out, null, 2)], { type: 'application/json' }));
  a.download = 'data.json'; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  toast('نُزِّل الملف — ارفعه مكان data.json في المستودع');
}
async function importFile(file) {
  if (!file) return;
  try {
    const d = JSON.parse(await file.text());
    if (!confirm('سيُستبدل كل ما في الصفحة بمحتوى هذا الملف. متابعة؟')) return;
    DATA = normalize(d); commit(); UI.adminSel = null; render(); toast('تم الاستيراد ✓', 'ok');
  } catch { toast('الملف ليس JSON صالحًا', 'err'); }
}

/* ---------- events ---------- */
async function onClick(e) {
  const el = e.target.closest('[data-act]');
  if (!el || el.disabled) return;
  const a = el.dataset.act;
  const { p, i, s } = ctx(el);
  switch (a) {
    case 'pg': return turnPage(el.dataset.key, +el.dataset.d);
    case 'pgto': return turnPage(el.dataset.key, 0, +el.dataset.p);
    case 'hero': UI.hero = +el.dataset.i; return render();
    case 'filter': UI.filter = el.dataset.f; return render();
    case 'publish': return publish();
    case 'download': return download();
    case 'test-gh': return testGH();
    case 'forget-gh': { const g = getGH(); g.token = ''; setGH(g); toast('مُسح المفتاح من هذا الجهاز'); return rerenderAdmin(); }
    case 'discard':
      if (!confirm('ستُحذف كل التعديلات غير المنشورة ويعود العرض للنسخة المنشورة. متابعة؟')) return;
      localStorage.removeItem(K_DRAFT); await loadData(); return render();
    case 'asel': UI.adminSel = el.dataset.id; return rerenderAdmin();
    case 'add-project': return addProject();
  }
  if (!p) return;
  switch (a) {
    case 'pstatus':
      p.status = el.dataset.s;
      if (p.status === 'active') toast(`«${p.name}» يظهر الآن في الرئيسية كمشروع جارٍ`);
      break;
    case 'del-project':
      if (!confirm(`حذف مشروع «${p.name}» بكل فيديوهاته؟ (يمكن التراجع بـ «تجاهل التعديلات» ما دمت لم تنشر)`)) return;
      DATA.projects = DATA.projects.filter(x => x !== p); UI.adminSel = null; break;
    case 'add-items': {
      const names = ($('#newItems')?.value || '').split('\n').map(x => x.trim()).filter(Boolean);
      if (!names.length) { $('#newItems')?.focus(); return toast('اكتب اسم الفيديو أولًا'); }
      names.forEach(name => p.items.push({ id: uid(), name, note: '', stages: newStages() }));
      break;
    }
    case 'cycle': if (s) setStage(p, i, s, NEXT_STATUS[s.status]); break;
    case 'set-current': p.currentItemId = p.currentItemId === i.id ? null : i.id; break;
    case 'move': moveIn(p.items, i, +el.dataset.d); break;
    case 'del-item':
      if (!confirm(`حذف «${i.name}»؟`)) return;
      p.items = p.items.filter(x => x !== i); DATA.log = DATA.log.filter(l => l.iid !== i.id); break;
    case 'edit-item': return openItem(p.id, i.id);
    case 'sadd': i.stages.push({ id: uid(), name: 'مرحلة جديدة', status: 'todo', date: '', note: '' }); commit(); return drawModal();
    case 'sdel': i.stages = i.stages.filter(x => x !== s); DATA.log = DATA.log.filter(l => l.sid !== s.id); commit(); return drawModal();
    case 'smove': moveIn(i.stages, s, +el.dataset.d); commit(); return drawModal();
    case 'sreset':
      if (!confirm('ستُستبدل مراحل هذا الفيديو بالمراحل الافتراضية وتضيع حالاتها. متابعة؟')) return;
      DATA.log = DATA.log.filter(l => l.iid !== i.id); i.stages = newStages(); commit(); return drawModal();
    default: return;
  }
  commit(); rerenderAdmin();
}

function onChange(e) {
  const t = e.target;
  if (t.dataset.file === 'import') { importFile(t.files[0]); t.value = ''; return; }
  const b = t.dataset.bind; if (!b) return;
  const [kind, field] = b.split('.');
  const val = t.value;
  if (kind === 'gh') { const g = getGH(); g[field] = val.trim(); setGH(g); toast('حُفظ على هذا الجهاز'); return; }
  if (kind === 'site') DATA.site[field] = val;
  else if (kind === 'tpl') DATA.stageTemplate = val.split('\n').map(x => x.trim()).filter(Boolean);
  else {
    const { p, i, s } = ctx(t);
    if (kind === 'p' && p) { p[field] = val; if (field === 'name') { const sp = $('.aitem.on span'); if (sp) sp.textContent = val; } }
    else if (kind === 'i' && i) i[field] = val;
    else if (kind === 's' && s) {
      if (field === 'status') { setStage(p, i, s, val); commit(); return drawModal(); }
      s[field] = val;
    }
  }
  commit();
  if (route().name !== 'admin') render();
  else { const db = $('.admin-bar p'); if (db) db.innerHTML = '<span class="warn">● تعديلات غير منشورة — محفوظة على هذا الجهاز فقط</span>'; }
}

function onKey(e) {
  const tag = e.target.tagName;
  if (e.key === 'Enter' && e.target.dataset.enter === 'add-project') { e.preventDefault(); return addProject(); }
  if (/INPUT|TEXTAREA|SELECT/.test(tag) || $('#dlg').open) return;
  const r = route();
  // في الواجهة العربية: السهم الأيسر = التالي، والأيمن = السابق
  if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
    const d = e.key === 'ArrowLeft' ? 1 : -1;
    if (r.name === 'item' && UI.itemNav) { const go = d > 0 ? UI.itemNav.next : UI.itemNav.prev; if (go) location.hash = go; return; }
    if (UI.mainKey) turnPage(UI.mainKey, d);
  }
}

/* ---------- boot ---------- */
async function boot() {
  window.addEventListener('hashchange', () => { $('#dlg').open && $('#dlg').close(); render(); });
  window.addEventListener('resize', debounce(() => Object.values(UI.drawers).forEach(f => f()), 120));
  document.addEventListener('click', onClick);
  document.addEventListener('change', onChange);
  document.addEventListener('keydown', onKey);
  $('#dlg').addEventListener('close', () => { UI.modal = null; if (route().name === 'admin') rerenderAdmin(); });
  await loadData();
  render();
  if (document.fonts?.ready) document.fonts.ready.then(() => Object.values(UI.drawers).forEach(f => f()));
  // تحديث تلقائي للشيخ كل ٥ دقائق إن نُشر جديد
  setInterval(async () => {
    if (hasDraft() || route().name === 'admin' || $('#dlg').open) return;
    const d = await fetchPublished();
    if (d && d.updated && d.updated > (DATA.updated || '')) { DATA = d; render(); }
  }, 5 * 60 * 1000);
}
boot();
