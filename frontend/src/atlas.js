/* Vulnerability atlas: every open finding the scanners stored, folded into
   unique vulnerabilities and drawn on one radial map.

   Outer ring: one strip per vulnerability, grouped by the chosen key (ID year,
   severity, ecosystem or image). Strip length encodes how many findings share
   it. Inner ring: the packages that carry the most findings, with curved links
   to their vulnerabilities. Click a group to open it as a grid (one square per
   finding), click a strip or square to inspect it. Nothing here is estimated:
   every mark maps to stored findings, and the legend says what each mark is. */

import { api, postJson, esc, shortId, signedIn, signInPrompt, skeleton, errorNotice, emptyState, toast, sevLabel, reducedMotion } from './ui.js';

const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NEGLIGIBLE', 'UNKNOWN'];
const SEV_VAR = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', NEGLIGIBLE: 'unknown', UNKNOWN: 'unknown' };
const VEX_LABEL = { affected: 'Affected', under_investigation: 'Under investigation', fixed: 'Fixed', not_affected: 'Not affected', mixed: 'Mixed' };
const MODES = {
    year: { label: 'ID year', key: v => (v.year ? String(v.year) : 'No year'), sort: (a, b) => (b === 'No year' ? -1 : a === 'No year' ? 1 : b.localeCompare(a)) },
    severity: { label: 'Severity', key: v => v.severity, sort: (a, b) => SEV_ORDER.indexOf(a) - SEV_ORDER.indexOf(b) },
    ecosystem: { label: 'Ecosystem', key: v => (v.findings[0] && v.findings[0].type) || 'unknown', sort: (a, b) => a.localeCompare(b) },
    image: { label: 'Image', key: v => v.images[0], sort: (a, b) => a.localeCompare(b) },
    published: { label: 'Published', key: v => pubKey(v), sort: (a, b) => lastSort(a, b) || b.localeCompare(a) },
    cwe: { label: 'CWE', key: v => cweKey(v), sort: (a, b) => lastSort(a, b) || a.localeCompare(b, undefined, { numeric: true }) },
    exploitation: { label: 'Exploitation', key: v => exploitKey(v), sort: (a, b) => EXPLOIT_ORDER.indexOf(a) - EXPLOIT_ORDER.indexOf(b) },
    priority: { label: 'Priority', key: v => TIER_LABEL[(v.intel || {}).tier] || 'Not a CVE', sort: (a, b) => TIER_ORDER.indexOf(a) - TIER_ORDER.indexOf(b) },
};
/* Groups built from stored public intelligence (CVE List V5, CISA ADP, EPSS). A CVE whose record has not
   been fetched yet sits in its own group instead of being guessed into one. */
const NOT_FETCHED = 'Not fetched';
const LAST = [NOT_FETCHED, 'No CWE', 'Not a CVE', 'No date'];
const lastSort = (a, b) => (LAST.includes(a) || LAST.includes(b) ? LAST.indexOf(a) - LAST.indexOf(b) : 0);
const pubKey = v => { const i = v.intel || {}; return i.record !== 'ok' ? NOT_FETCHED : (i.published ? i.published.slice(0, 4) : 'No date'); };
const cweKey = v => { const i = v.intel || {}; return i.record !== 'ok' ? NOT_FETCHED : (i.cwes[0] || 'No CWE'); };
const EXPLOIT_ORDER = ['Known exploited', 'SSVC active', 'SSVC PoC', 'EPSS top 5%', 'No signal', NOT_FETCHED];
function exploitKey(v) {
    const i = v.intel || {};
    if (v.kev || i.kev_adp) return EXPLOIT_ORDER[0];
    if (i.ssvc_exploitation === 'active') return EXPLOIT_ORDER[1];
    if (i.ssvc_exploitation === 'poc') return EXPLOIT_ORDER[2];
    if (i.epss_percentile != null && i.epss_percentile >= 0.95) return EXPLOIT_ORDER[3];
    if (i.record !== 'ok' && i.epss_percentile == null) return NOT_FETCHED;
    return EXPLOIT_ORDER[4];
}
export const TIER_LABEL = { act_now: 'Act now', high: 'High', medium: 'Medium', low: 'Low', insufficient_evidence: 'Insufficient evidence' };
const TIER_ORDER = [...Object.values(TIER_LABEL), 'Not a CVE'];
const R0 = 210, R1 = 316, HUB_R = 132, VB = 1060, MAX_HUBS = 14;

let st = { data: null, mode: 'year', group: null, sel: null, pkg: null, imgLabel: {} };
let keyHandler = null;

const el = () => document.getElementById('atlas-body');
const sevColor = s => `var(--${SEV_VAR[s] || 'unknown'})`;
const groupName = (k) => (st.mode === 'image' ? (st.imgLabel[k] || shortId(k)) : st.mode === 'severity' ? sevLabel(k) : k);

export function stopAtlas() {
    if (keyHandler) document.removeEventListener('keydown', keyHandler);
    keyHandler = null;
}

export async function renderAtlas(params = []) {
    const root = el();
    if (!root) return;
    if (!signedIn()) return signInPrompt(root, 'the vulnerability atlas', () => renderAtlas(params));
    root.innerHTML = skeleton(5);
    try {
        const r = await api('/api/vuln/atlas');
        st.data = r.data;
        st.imgLabel = Object.fromEntries(r.data.images.map(i => [i.image_id, i.label]));
    } catch (e) {
        root.innerHTML = errorNotice('Could not load the atlas.', e);
        return;
    }
    if (!st.data.vulns.length) {
        root.innerHTML = emptyState('No open findings yet',
            'Scan an image on the <a href="#/vulnerabilities">Vulnerabilities</a> page. The atlas draws only findings the scanners stored.');
        return;
    }
    st.group = params[0] ? decodeURIComponent(params[0]) : null;
    st.sel = null; st.pkg = null;
    shell(root);
    draw();
    bindKeys();
}

/* ── Layout ─────────────────────────────────────────────────────────────── */

function shell(root) {
    const t = st.data.totals, kev = st.data.kev || {};
    root.innerHTML = `
    <div class="atlas">
        <div class="atlas-bar">
            <nav class="crumbs" aria-label="Atlas level" id="atlas-crumbs"></nav>
            <div class="segmented" role="radiogroup" aria-label="Group by">
                ${Object.entries(MODES).map(([k, m]) => `<button role="radio" aria-checked="${k === st.mode}" data-mode="${k}">${m.label}</button>`).join('')}
            </div>
            <div class="atlas-keys">
                <button class="btn btn-sm btn-outline" id="atlas-back" title="Back (Esc)">Back <kbd>Esc</kbd></button>
                <button class="btn btn-sm btn-outline" id="atlas-find-btn" title="Find (F)">Find <kbd>F</kbd></button>
                <button class="btn btn-sm btn-cream" id="atlas-reset" title="Reset (R)">Reset <kbd>R</kbd></button>
            </div>
        </div>
        <div class="atlas-main">
            <div class="atlas-stage" id="atlas-stage"></div>
            <aside class="atlas-inspector" id="atlas-inspector" aria-live="polite"></aside>
        </div>
        <div class="atlas-foot">
            <dl class="atlas-stats">
                <div><dt>unique vulnerabilities</dt><dd>${t.unique_vulns.toLocaleString()}</dd></div>
                <div><dt>open findings</dt><dd>${t.findings.toLocaleString()}</dd></div>
                <div><dt>images</dt><dd>${t.images}</dd></div>
                <div><dt>packages</dt><dd>${t.packages}</dd></div>
                <div><dt>known exploited (KEV)</dt><dd class="${t.kev_listed ? 'is-crit' : ''}">${kev.available ? t.kev_listed : '—'}</dd></div>
                <div><dt>fix available</dt><dd>${t.with_fix}</dd></div>
            </dl>
            <p class="muted small atlas-legend">Each strip is one vulnerability; its length is how many findings share it, its colour the worst severity any scanner gave.
                ${kev.available ? 'A red dot past a strip means CISA lists it as exploited in the wild.' : 'The CISA KEV catalogue is not loaded on the API yet, so no exploited-in-the-wild marks are shown.'}
                The year is the one in the ID, which is when the ID was assigned.</p>
        </div>
        <dialog class="finder" id="atlas-finder" aria-label="Find in atlas">
            <form method="dialog" id="atlas-find-form">
                <input id="atlas-find" list="atlas-find-list" placeholder="CVE id or package" autocomplete="off" spellcheck="false" aria-label="CVE id or package">
                <datalist id="atlas-find-list">${st.data.vulns.slice(0, 1500).map(v => `<option value="${esc(v.id)}">`).join('')}${st.data.packages.slice(0, 500).map(p => `<option value="${esc(p.name)}">`).join('')}</datalist>
                <p class="muted small" id="atlas-find-msg">Enter to jump. Esc to close.</p>
            </form>
        </dialog>
        <details class="panel disclosure"><summary>Table view</summary><div id="atlas-table"></div></details>
    </div>`;
    root.querySelectorAll('[data-mode]').forEach(b => b.onclick = () => setMode(b.dataset.mode));
    root.querySelector('#atlas-back').onclick = back;
    root.querySelector('#atlas-reset').onclick = reset;
    root.querySelector('#atlas-find-btn').onclick = openFind;
    root.querySelector('#atlas-find-form').onsubmit = (e) => { e.preventDefault(); find(root.querySelector('#atlas-find').value); };
    root.querySelector('#atlas-table').innerHTML = tableHtml(st.data.vulns);
}

function groups() {
    const m = MODES[st.mode];
    const map = new Map();
    for (const v of st.data.vulns) {
        const k = m.key(v);
        if (!map.has(k)) map.set(k, []);
        map.get(k).push(v);
    }
    for (const arr of map.values()) arr.sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) || b.count - a.count || a.id.localeCompare(b.id));
    return [...map.entries()].sort((a, b) => m.sort(a[0], b[0]));
}

/* Deterministic angles: each group gets a span proportional to its size (with a floor), strips evenly inside. */
function layout() {
    const gs = groups();
    const n = st.data.vulns.length;
    const gap = Math.min(3, 60 / Math.max(gs.length, 1));
    const usable = 360 - gap * gs.length;
    const floor = Math.min(10, usable / gs.length / 2);
    const extra = usable - floor * gs.length;
    let a = -90;                                   // start at 12 o'clock
    const segs = [], pos = new Map();
    for (const [k, arr] of gs) {
        const span = floor + extra * (arr.length / n);
        const step = span / arr.length;
        arr.forEach((v, i) => pos.set(v.id, a + step * (i + 0.5)));
        segs.push({ key: k, start: a, end: a + span, vulns: arr });
        a += span + gap;
    }
    return { segs, pos };
}

const rad = d => (d * Math.PI) / 180;
const pt = (r, deg) => [r * Math.cos(rad(deg)), r * Math.sin(rad(deg))];
function arc(r, a0, a1) {
    const [x0, y0] = pt(r, a0), [x1, y1] = pt(r, a1);
    return `M${x0.toFixed(1)},${y0.toFixed(1)} A${r},${r} 0 ${a1 - a0 > 180 ? 1 : 0} 1 ${x1.toFixed(1)},${y1.toFixed(1)}`;
}

/* ── Drawing ────────────────────────────────────────────────────────────── */

function draw() {
    crumbs();
    const stage = document.getElementById('atlas-stage');
    if (st.group != null) { stage.innerHTML = gridHtml(); bindGrid(stage); inspect(); return; }
    const { segs, pos } = layout();
    const maxC = Math.max(...st.data.vulns.map(v => v.count));
    const len = c => 10 + (R1 - R0 - 10) * Math.sqrt(c / maxC);
    const t = st.data.totals, kev = st.data.kev || {};

    const strips = st.data.vulns.map(v => {
        const a = pos.get(v.id);
        const l = len(v.count);
        return `<g class="strip${v.kev ? ' is-kev' : ''}" data-id="${esc(v.id)}" style="transform: rotate(${a.toFixed(2)}deg)">
            <line x1="${R0}" y1="0" x2="${(R0 + l).toFixed(1)}" y2="0" stroke="${sevColor(v.severity)}"${v.fix ? '' : ' stroke-dasharray="2 2"'}/>
            ${v.kev ? `<circle cx="${(R0 + l + 7).toFixed(1)}" cy="0" r="2.6" class="kev-dot"/>` : ''}
            <line class="hit" x1="${R0 - 4}" y1="0" x2="${R1 + 10}" y2="0"/>
            <title>${esc(v.id)} · ${esc(sevLabel(v.severity))} · ${v.count} finding${v.count === 1 ? '' : 's'} · ${esc(v.packages.join(', '))}</title></g>`;
    }).join('');

    const labels = segs.map(s => {
        const mid = (s.start + s.end) / 2;
        const [lx, ly] = pt(R1 + 40, mid);
        const right = Math.cos(rad(mid)) >= 0;
        const findings = s.vulns.reduce((n, v) => n + v.count, 0);
        const [tx, ty] = pt(R1 + 16, mid);
        return `<g class="seg-label" data-group="${esc(s.key)}" tabindex="0" role="button" aria-label="Open ${esc(groupName(s.key))}: ${s.vulns.length} vulnerabilities">
            <path class="seg-arc" d="${arc(R1 + 14, s.start, s.end)}"/>
            <path class="seg-arc inner" d="${arc(R0 - 8, s.start, s.end)}"/>
            <line class="leader" x1="${tx.toFixed(1)}" y1="${ty.toFixed(1)}" x2="${lx.toFixed(1)}" y2="${ly.toFixed(1)}"/>
            <text x="${lx.toFixed(1)}" y="${(ly - 3).toFixed(1)}" text-anchor="${right ? 'start' : 'end'}" class="g-name">${esc(groupName(s.key))}</text>
            <text x="${lx.toFixed(1)}" y="${(ly + 13).toFixed(1)}" text-anchor="${right ? 'start' : 'end'}" class="g-sub">${s.vulns.length} vulns · ${findings} findings${s.vulns.some(v => v.kev) ? ` · ${s.vulns.filter(v => v.kev).length} exploited` : ''}</text>
        </g>`;
    }).join('');

    // Package hubs at the mean angle of their vulnerabilities, then spread so they don't overlap.
    const hubs = st.data.packages.slice(0, MAX_HUBS).map(p => {
        const as = p.cves.map(id => pos.get(id)).filter(x => x != null);
        const sx = as.reduce((s, d) => s + Math.cos(rad(d)), 0), sy = as.reduce((s, d) => s + Math.sin(rad(d)), 0);
        return { ...p, a: (Math.atan2(sy, sx) * 180) / Math.PI };
    }).sort((x, y) => x.a - y.a);
    // Even spacing in mean-angle order, rotated as a whole to sit as close as possible to those means.
    const step = 360 / Math.max(hubs.length, 1);
    let ox = 0, oy = 0;
    hubs.forEach((h, i) => { const d = rad(h.a - i * step); ox += Math.cos(d); oy += Math.sin(d); });
    const off = hubs.length ? (Math.atan2(oy, ox) * 180) / Math.PI : 0;
    hubs.forEach((h, i) => { h.a = off + i * step; });
    const maxF = Math.max(...hubs.map(h => h.findings), 1);
    const links = hubs.map(h => {
        const [hx, hy] = pt(HUB_R, h.a);
        return h.cves.map(id => {
            const a = pos.get(id); if (a == null) return '';
            const [x, y] = pt(R0 - 10, a);
            return `<path class="link" data-pkg="${esc(h.name)}" data-id="${esc(id)}" d="M${hx.toFixed(1)},${hy.toFixed(1)} Q0,0 ${x.toFixed(1)},${y.toFixed(1)}"/>`;
        }).join('');
    }).join('');
    const hubEls = hubs.map(h => {
        const [hx, hy] = pt(HUB_R, h.a);
        const r = 4 + 8 * Math.sqrt(h.findings / maxF);
        const [lx, ly] = pt(HUB_R + r + 8, h.a);
        const right = Math.cos(rad(h.a)) < 0;
        return `<g class="hub" data-pkg="${esc(h.name)}" tabindex="0" role="button" aria-label="Package ${esc(h.name)}: ${h.findings} findings">
            <circle cx="${hx.toFixed(1)}" cy="${hy.toFixed(1)}" r="${(r + 4).toFixed(1)}" class="hub-ring"/>
            <circle cx="${hx.toFixed(1)}" cy="${hy.toFixed(1)}" r="${r.toFixed(1)}" class="hub-dot"/>
            <text x="${lx.toFixed(1)}" y="${(ly + 3).toFixed(1)}" text-anchor="${right ? 'end' : 'start'}" class="hub-name">${esc(h.name.length > 16 ? h.name.slice(0, 15) + '…' : h.name)}</text>
        </g>`;
    }).join('');

    stage.innerHTML = `<svg class="atlas-svg" viewBox="${-VB / 2} ${-VB / 2} ${VB} ${VB}" role="img" aria-label="Radial map of ${t.unique_vulns} vulnerabilities grouped by ${MODES[st.mode].label.toLowerCase()}">
        <circle r="${R1 + 52}" class="guide"/><circle r="${R0 - 24}" class="guide"/>
        <g class="links">${links}</g>
        <g class="strips">${strips}</g>
        <g class="labels">${labels}</g>
        <g class="hubs">${hubEls}</g>
        <g class="center" aria-hidden="true">
            <text y="-16" class="c-num">${t.unique_vulns.toLocaleString()}</text>
            <text y="10" class="c-sub">unique vulnerabilities</text>
            <text y="30" class="c-sub">${t.findings.toLocaleString()} findings · ${t.images} image${t.images === 1 ? '' : 's'}</text>
            <text y="52" class="c-kev">${kev.available ? `${t.kev_listed} exploited in the wild` : 'KEV not loaded'}</text>
        </g>
    </svg>
    <div class="atlas-tip" id="atlas-tip" hidden></div>`;
    bindRadial(stage);
    highlight();
    inspect();
}

function bindRadial(stage) {
    const tip = stage.querySelector('#atlas-tip');
    stage.querySelectorAll('.strip').forEach(g => {
        g.onclick = () => select(g.dataset.id);
        g.onmouseenter = (e) => {
            const v = byId(g.dataset.id);
            tip.innerHTML = `<strong class="mono">${esc(v.id)}</strong><span>${esc(sevLabel(v.severity))} · ${v.count} finding${v.count === 1 ? '' : 's'}</span><span class="muted">${esc(v.packages.slice(0, 3).join(', '))}</span>`;
            tip.hidden = false; moveTip(e, stage, tip);
            stage.classList.add('hovering'); g.classList.add('hot');
            stage.querySelectorAll(`.link[data-id="${cssq(v.id)}"]`).forEach(l => l.classList.add('hot'));
        };
        g.onmousemove = (e) => moveTip(e, stage, tip);
        g.onmouseleave = () => {
            tip.hidden = true; stage.classList.remove('hovering'); g.classList.remove('hot');
            stage.querySelectorAll('.link.hot').forEach(l => l.classList.remove('hot'));
        };
    });
    stage.querySelectorAll('.seg-label').forEach(g => {
        const open = () => openGroup(g.dataset.group);
        g.onclick = open; g.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } };
    });
    stage.querySelectorAll('.hub').forEach(g => {
        const pick = () => selectPkg(g.dataset.pkg);
        g.onclick = pick; g.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } };
    });
}

function moveTip(e, stage, tip) {
    const b = stage.getBoundingClientRect();
    tip.style.left = `${Math.min(e.clientX - b.left + 14, b.width - 220)}px`;
    tip.style.top = `${e.clientY - b.top + 14}px`;
}

function highlight() {
    const stage = document.getElementById('atlas-stage');
    if (!stage) return;
    const on = new Set();
    if (st.sel) on.add(st.sel);
    if (st.pkg) (st.data.packages.find(p => p.name === st.pkg)?.cves || []).forEach(id => on.add(id));
    stage.classList.toggle('focused', on.size > 0);
    stage.querySelectorAll('.strip, .sq').forEach(g => g.classList.toggle('on', on.has(g.dataset.id)));
    stage.querySelectorAll('.link').forEach(l => l.classList.toggle('on', st.pkg ? l.dataset.pkg === st.pkg : on.has(l.dataset.id)));
    stage.querySelectorAll('.hub').forEach(h => h.classList.toggle('on', h.dataset.pkg === st.pkg));
}

/* Level 2: one square per finding, grouped by package, labels on the left. */
function gridHtml() {
    const arr = groups().find(([k]) => k === st.group);
    if (!arr) return emptyState('Nothing in this group', 'Choose another group.');
    const vulns = arr[1];
    const byPkg = new Map();
    for (const v of vulns) for (const f of v.findings) {
        const k = f.package || '?';
        if (!byPkg.has(k)) byPkg.set(k, []);
        byPkg.get(k).push({ v, f });
    }
    const rows = [...byPkg.entries()].sort((a, b) => b[1].length - a[1].length);
    const total = rows.reduce((n, [, r]) => n + r.length, 0);
    return `<div class="grid-view">
        <div class="grid-head"><span class="mono muted small">${esc(MODES[st.mode].label)}</span>
            <h2>${esc(groupName(st.group))}</h2>
            <p class="small"><span class="is-crit">${vulns.filter(v => v.kev).length ? `${vulns.filter(v => v.kev).length} exploited · ` : ''}</span>${vulns.length} vulnerabilities · ${total} findings in ${rows.length} packages</p>
            <p class="muted small">Each square is one finding (a vulnerability in one package of one image). Colour is its worst severity; a dark outline means no fix is published.</p></div>
        <div class="grid-rows">${rows.map(([pkg, items]) => `
            <div class="grid-row">
                <button class="grid-label" data-pkg="${esc(pkg)}"><span>${esc(pkg)}</span><span class="mono muted small">${items.length}</span></button>
                <div class="squares">${items.sort((a, b) => SEV_ORDER.indexOf(a.v.severity) - SEV_ORDER.indexOf(b.v.severity)).map(({ v, f }) =>
                    `<button class="sq${f.fixed_version ? '' : ' nofix'}${v.kev ? ' is-kev' : ''}" data-id="${esc(v.id)}" style="--c:${sevColor(v.severity)}" title="${esc(v.id)} · ${esc(f.package)} ${esc(f.version || '')} · ${esc(st.imgLabel[f.image_id] || shortId(f.image_id))}" aria-label="${esc(v.id)} in ${esc(f.package)}"></button>`).join('')}</div>
            </div>`).join('')}</div>
    </div>`;
}

function bindGrid(stage) {
    stage.querySelectorAll('.sq').forEach(b => b.onclick = () => select(b.dataset.id));
    stage.querySelectorAll('.grid-label').forEach(b => b.onclick = () => selectPkg(b.dataset.pkg));
    highlight();
}

/* ── Inspector ──────────────────────────────────────────────────────────── */

function inspect() {
    const box = document.getElementById('atlas-inspector');
    if (!box) return;
    if (st.sel) return void (box.innerHTML = vulnPanel(byId(st.sel)), bindInspector(box));
    if (st.pkg) return void (box.innerHTML = pkgPanel(st.data.packages.find(p => p.name === st.pkg)), bindInspector(box));
    const gs = groups();
    const t = st.data.totals;
    box.innerHTML = `<p class="mono muted small">${st.group != null ? esc(MODES[st.mode].label) : 'atlas'}</p>
        <h2>${st.group != null ? esc(groupName(st.group)) : 'Open vulnerabilities'}</h2>
        <p class="small muted">${st.group != null ? 'Pick a square to inspect it, or a package to see all its findings.' : 'Pick a strip to inspect a vulnerability, a package in the middle to trace it, or a group name to open it.'}</p>
        <h3 class="small-head">By severity</h3>
        <ul class="insp-list">${SEV_ORDER.filter(s => t.by_severity[s]).map(s => `<li><span><span class="sw" style="--c:${sevColor(s)}"></span>${esc(sevLabel(s))}</span><span class="mono">${t.by_severity[s]}</span></li>`).join('')}</ul>
        <h3 class="small-head">${esc(MODES[st.mode].label)} groups</h3>
        <ul class="insp-list">${gs.slice(0, 14).map(([k, a]) => `<li><button class="link-btn" data-group="${esc(k)}">${esc(groupName(k))}</button><span class="mono">${a.length}</span></li>`).join('')}</ul>`;
    bindInspector(box);
}

function vulnPanel(v) {
    if (!v) return '';
    const srcs = {};
    v.findings.forEach(f => Object.entries(f.severity_by_source || {}).forEach(([k, s]) => { srcs[k] = s; }));
    const cases = [...new Set(v.findings.map(f => f.case_id).filter(Boolean))];
    return `<p class="mono muted small">${v.year ? `ID year ${v.year}` : 'vulnerability'}</p>
        <h2 class="mono">${esc(v.id)}</h2>
        <p class="sev-line"><span class="sev sev-${SEV_VAR[v.severity]}">${esc(sevLabel(v.severity))}</span>
            ${v.conflict ? '<span class="status status-stale">Scanners disagree</span>' : ''}
            ${v.kev ? '<span class="status kev-tag">Known exploited (CISA KEV)</span>' : ''}
            ${v.vex ? `<span class="status vex-${esc(v.vex)}">${esc(VEX_LABEL[v.vex] || v.vex)}</span>` : '<span class="status">Not assessed</span>'}</p>
        ${v.title ? `<p class="small">${esc(v.title)}</p>` : ''}
        <dl class="kv">
            <div><dt>Findings</dt><dd>${v.count} in ${v.images.length} image${v.images.length === 1 ? '' : 's'}</dd></div>
            <div><dt>Severity by scanner</dt><dd>${Object.entries(srcs).map(([k, s]) => `${esc(k)}: ${esc(sevLabel(s))}`).join(' · ') || '—'}</dd></div>
            <div><dt>Fix</dt><dd>${v.fix ? 'Published for at least one package' : 'No fixed version published'}</dd></div>
            ${v.intel && v.intel.tier ? `<div><dt>Priority</dt><dd>${esc(TIER_LABEL[v.intel.tier])}${v.intel.record === 'ok' ? '' : ' (CVE record not fetched yet)'}</dd></div>` : ''}
            ${v.intel && v.intel.cwes.length ? `<div><dt>Weakness</dt><dd class="mono">${v.intel.cwes.map(esc).join(', ')}</dd></div>` : ''}
            ${v.intel && v.intel.epss_percentile != null ? `<div><dt>EPSS percentile</dt><dd>${v.intel.epss_percentile.toFixed(2)}</dd></div>` : ''}
        </dl>
        <h3 class="small-head">Affected packages</h3>
        <ul class="insp-list">${v.findings.map(f => `<li><span><button class="link-btn" data-pkg="${esc(f.package)}">${esc(f.package)}</button> <span class="mono muted small">${esc(f.version || '')}</span></span>
            <span class="small ${f.fixed_version ? '' : 'muted'}">${f.fixed_version ? `fix ${esc(f.fixed_version)}` : 'no fix'}</span></li>`).join('')}</ul>
        <h3 class="small-head">Images</h3>
        <ul class="insp-list">${v.images.map(i => `<li><a href="#/vulnerabilities/${encodeURIComponent(i)}">${esc(st.imgLabel[i] || shortId(i))}</a></li>`).join('')}</ul>
        <div class="insp-actions">
            ${cases.length ? `<a class="btn btn-sm btn-outline" href="#/agent/${encodeURIComponent(cases[0])}">Replay agent case</a>` : ''}
            ${/^CVE-/i.test(v.id) ? `<a class="btn btn-sm btn-cream" href="#/observatory/${encodeURIComponent(v.id)}">Open CVE workspace</a>` : ''}
            <button class="btn btn-sm btn-outline" data-investigate="${esc(v.images[0])}">Investigate image</button>
            ${v.url ? `<a class="btn btn-sm btn-outline" href="${esc(v.url)}" target="_blank" rel="noopener noreferrer">Advisory</a>` : ''}
        </div>`;
}

function pkgPanel(p) {
    if (!p) return '';
    const vs = p.cves.map(byId).filter(Boolean);
    return `<p class="mono muted small">package${p.type ? ` · ${esc(p.type)}` : ''}</p>
        <h2>${esc(p.name)}</h2>
        <p class="small">${p.findings} finding${p.findings === 1 ? '' : 's'} · ${vs.length} vulnerabilit${vs.length === 1 ? 'y' : 'ies'}${vs.some(v => v.kev) ? ` · <span class="is-crit">${vs.filter(v => v.kev).length} exploited</span>` : ''}</p>
        <ul class="insp-list">${vs.map(v => `<li><button class="link-btn mono" data-sel="${esc(v.id)}">${esc(v.id)}</button><span class="sev sev-${SEV_VAR[v.severity]}">${esc(sevLabel(v.severity))}</span></li>`).join('')}</ul>`;
}

function bindInspector(box) {
    box.querySelectorAll('[data-group]').forEach(b => b.onclick = () => openGroup(b.dataset.group));
    box.querySelectorAll('[data-pkg]').forEach(b => b.onclick = () => selectPkg(b.dataset.pkg));
    box.querySelectorAll('[data-sel]').forEach(b => b.onclick = () => select(b.dataset.sel));
    box.querySelectorAll('[data-investigate]').forEach(b => b.onclick = async () => {
        b.disabled = true; b.textContent = 'Investigating…';
        try {
            const r = await postJson('/api/vuln/investigations', { image_id: b.dataset.investigate, max_findings: 10 });
            toast('Agent case opened', 'success');
            location.hash = `#/agent/${encodeURIComponent(r.data.case_id)}`;
        } catch (e) { toast(e.message, 'error'); b.disabled = false; b.textContent = 'Investigate image'; }
    });
}

/* ── State changes ──────────────────────────────────────────────────────── */

function byId(id) { return st.data.vulns.find(v => v.id === id); }
function cssq(s) { return String(s).replace(/["\\]/g, '\\$&'); }

function hideTip() { const t = document.getElementById('atlas-tip'); if (t) t.hidden = true; }
function select(id) { hideTip(); st.sel = id; st.pkg = null; highlight(); inspect(); crumbs(); }
function selectPkg(name) { hideTip(); st.pkg = name; st.sel = null; highlight(); inspect(); crumbs(); }
function openGroup(k) { st.group = k; st.sel = null; st.pkg = null; history.replaceState(null, '', `#/atlas/${encodeURIComponent(k)}`); transition(); }
function setMode(m) {
    if (m === st.mode) return;
    st.mode = m; st.group = null;
    document.querySelectorAll('[data-mode]').forEach(b => b.setAttribute('aria-checked', String(b.dataset.mode === m)));
    history.replaceState(null, '', '#/atlas');
    const stage = document.getElementById('atlas-stage');
    // Morph: move existing strips to their new angles before redrawing the labels.
    if (stage && stage.querySelector('.strips') && !reducedMotion()) {
        const { pos } = layout();
        stage.querySelectorAll('.strip').forEach(g => { g.style.transform = `rotate(${pos.get(g.dataset.id).toFixed(2)}deg)`; });
        stage.querySelector('.labels').style.opacity = '0';
        stage.querySelector('.hubs').style.opacity = '0';
        stage.querySelector('.links').style.opacity = '0';
        setTimeout(draw, 620);
    } else draw();
}
function back() {
    if (st.sel || st.pkg) { st.sel = null; st.pkg = null; highlight(); inspect(); crumbs(); return; }
    if (st.group != null) { st.group = null; history.replaceState(null, '', '#/atlas'); transition(); }
}
function reset() { st.sel = null; st.pkg = null; st.group = null; history.replaceState(null, '', '#/atlas'); transition(); }
function transition() {
    const stage = document.getElementById('atlas-stage');
    if (!stage || reducedMotion()) return draw();
    stage.classList.add('leaving');
    setTimeout(() => { draw(); stage.classList.remove('leaving'); }, 160);
}

function crumbs() {
    const c = document.getElementById('atlas-crumbs');
    if (!c) return;
    const parts = [`<button class="crumb" data-crumb="root">Atlas</button>`];
    if (st.group != null) parts.push(`<button class="crumb" data-crumb="group">${esc(groupName(st.group))}</button>`);
    if (st.pkg) parts.push(`<span class="crumb is-here">${esc(st.pkg)}</span>`);
    if (st.sel) parts.push(`<span class="crumb is-here mono">${esc(st.sel)}</span>`);
    c.innerHTML = parts.join('<span class="crumb-sep" aria-hidden="true">/</span>');
    c.querySelector('[data-crumb="root"]').onclick = reset;
    c.querySelector('[data-crumb="group"]')?.addEventListener('click', () => { st.sel = null; st.pkg = null; highlight(); inspect(); crumbs(); });
}

function openFind() {
    const d = document.getElementById('atlas-finder');
    if (!d || d.open) return;
    d.showModal();
    const i = d.querySelector('#atlas-find');
    i.value = ''; i.focus();
}
function find(q) {
    q = (q || '').trim();
    const msg = document.getElementById('atlas-find-msg');
    if (!q) return;
    const v = st.data.vulns.find(x => x.id.toLowerCase() === q.toLowerCase());
    const p = !v && st.data.packages.find(x => x.name.toLowerCase() === q.toLowerCase());
    if (!v && !p) { msg.textContent = `Nothing called ${q} in the stored findings.`; return; }
    document.getElementById('atlas-finder').close();
    if (v) { if (st.group != null && MODES[st.mode].key(v) !== st.group) { st.group = null; draw(); } select(v.id); }
    else selectPkg(p.name);
}

function bindKeys() {
    stopAtlas();
    keyHandler = (e) => {
        if (!document.getElementById('atlas-stage')) return stopAtlas();
        const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) || e.target.isContentEditable;
        if (e.key === 'Escape') {
            const d = document.getElementById('atlas-finder');
            if (d && d.open) return;              // the dialog closes itself
            back(); return;
        }
        if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
        if (e.key === 'f' || e.key === 'F') { e.preventDefault(); openFind(); }
        else if (e.key === 'r' || e.key === 'R') { e.preventDefault(); reset(); }
    };
    document.addEventListener('keydown', keyHandler);
}

function tableHtml(vulns) {
    return `<div class="table-wrap"><table class="data-table"><thead><tr><th>Vulnerability</th><th>Severity</th><th class="num">Findings</th><th>Packages</th><th>Fix</th><th>KEV</th><th>VEX</th></tr></thead><tbody>${
        vulns.slice(0, 500).map(v => `<tr><td><code>${esc(v.id)}</code></td><td><span class="sev sev-${SEV_VAR[v.severity]}">${esc(sevLabel(v.severity))}</span></td>
            <td class="num">${v.count}</td><td class="small">${esc(v.packages.join(', '))}</td><td class="small">${v.fix ? 'yes' : '<span class="muted">no</span>'}</td>
            <td class="small">${v.kev ? '<span class="is-crit">listed</span>' : '<span class="muted">—</span>'}</td><td class="small">${v.vex ? esc(VEX_LABEL[v.vex] || v.vex) : '<span class="muted">—</span>'}</td></tr>`).join('')
    }</tbody></table></div>${vulns.length > 500 ? `<p class="muted small">Showing 500 of ${vulns.length}.</p>` : ''}`;
}
