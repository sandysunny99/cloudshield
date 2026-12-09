/* Agent investigations: the LangGraph case list, a replay of one case's
   hash-chained trace on a 3D graph of the agents, and the VEX candidates it
   proposed. The replay only re-plays recorded events; nothing is re-run. */

import { api, esc, shortId, signedIn, skeleton, emptyState, errorNotice, signInPrompt, getImages, timeAgo,
    fullTime, reducedMotion, sevChip } from './ui.js';

const NODES = {
    load: { x: -250, y: -130, label: 'Load evidence' },
    supervisor: { x: 0, y: -20, label: 'Supervisor' },
    researcher: { x: -215, y: 90, label: 'Advisory researcher' },
    container_analyzer: { x: -75, y: 160, label: 'Container analyzer' },
    threat_intel: { x: 85, y: 160, label: 'Threat intel' },
    verifier: { x: 220, y: 90, label: 'Verifier' },
    finish: { x: 250, y: -130, label: 'Finish' },
};
const EDGES = [['load', 'supervisor'], ['supervisor', 'researcher'], ['supervisor', 'container_analyzer'],
    ['supervisor', 'threat_intel'], ['supervisor', 'verifier'], ['supervisor', 'finish']];
const VEX_LABEL = { affected: 'Affected', under_investigation: 'Under investigation', fixed: 'Fixed', not_affected: 'Not affected' };
const label = (n) => (NODES[n] && NODES[n].label) || n;

let player = null;

const el = () => document.getElementById('agent-body');

export async function renderAgentPage(params = []) {
    stopPlayer();
    const root = el();
    if (!root) return;
    if (!signedIn()) return signInPrompt(root, 'agent investigations', () => renderAgentPage(params));
    root.innerHTML = skeleton(8);
    try {
        const [list, imgs] = await Promise.all([api('/api/vuln/investigations'), getImages().catch(() => [])]);
        const cases = list.data || [];
        const names = Object.fromEntries(imgs.map(i => [i.image_id, i.label]));
        if (!cases.length) {
            root.innerHTML = `<p class="lead">The agent is a LangGraph state machine: a supervisor routes each finding to specialists, every tool call passes a deny-by-default policy, and every step is written to a hash-chained trace.</p>` +
                emptyState('No investigations yet', 'Open an image on the Vulnerabilities page and press <strong>Investigate top findings</strong>.',
                    '<a class="btn btn-primary" href="#/vulnerabilities">Go to vulnerabilities</a>');
            return;
        }
        const id = params[0] ? decodeURIComponent(params[0]) : cases[0].case_id;
        const full = await api(`/api/vuln/investigations/${encodeURIComponent(id)}`);
        const c = full.data;
        const vex = await api(`/api/vuln/vex?image_id=${encodeURIComponent(c.image_id)}`).catch(() => ({ data: [] }));
        root.innerHTML = layout(c, cases, names, (vex.data || []).filter(v => v.case_id === c.case_id));
        bindCases(root);
        player = makePlayer(root, c);
    } catch (e) {
        root.innerHTML = errorNotice('Could not load investigations.', e);
    }
}

function layout(c, cases, names, vexRows) {
    const v = c.vex_candidates || {};
    const integ = c.trace_integrity;
    const caseOpts = cases.map(x => `<option value="${esc(x.case_id)}" ${x.case_id === c.case_id ? 'selected' : ''}>
        ${esc(names[x.image_id] || shortId(x.image_id))} · ${esc(new Date(x.created_at).toLocaleString())} · ${x.findings_assessed}/${x.findings_selected} assessed</option>`).join('');
    return `
        <div class="page-head">
            <p class="lead">Replay of a recorded case. A supervisor routes each finding to specialists; every tool call passed a deny-by-default policy. Nothing is re-run.</p>
            <label class="field-inline">Case <select id="agent-case" aria-label="Choose a case">${caseOpts}</select></label>
        </div>
        <section class="kpis kpis-6">
            ${kpi('Image', esc(names[c.image_id] || shortId(c.image_id)), `<a href="#/vulnerabilities/${encodeURIComponent(c.image_id)}">open findings</a>`)}
            ${kpi('Assessed', `${c.findings_assessed}/${c.findings_selected}`, c.not_evaluated ? `${c.not_evaluated} not evaluated` : 'all selected findings')}
            ${kpi('VEX candidates', `${v.affected || 0} affected`, `${v.under_investigation || 0} under investigation`)}
            ${kpi('Planner', esc((c.planner_used || []).join(', ') || '—'), 'llm or fixed rules')}
            ${kpi('Stopped because', esc((c.stop_reason || '—').replace(/_/g, ' ')), `${Array.isArray(c.tool_calls) ? c.tool_calls.length : (c.tool_calls ?? 0)} tool calls · ${(c.denials || []).length} denied`)}
            ${kpi('Trace', integ ? (integ.intact ? 'Hash chain intact' : 'Hash chain broken') : `${(c.trace || []).length} events`,
                integ && !integ.intact ? 'do not trust this case' : `${(c.trace || []).length} events`, integ && !integ.intact ? 'bad' : '')}
        </section>
        <section class="panel graph-panel">
            <div class="panel-head">
                <h2>Decision path</h2>
                <div class="toolbar compact">
                    <button class="btn btn-sm btn-primary" data-ctl="play" aria-label="Play replay">Play</button>
                    <button class="btn btn-sm btn-outline" data-ctl="back" aria-label="Previous step">Previous</button>
                    <button class="btn btn-sm btn-outline" data-ctl="next" aria-label="Next step">Next</button>
                    <button class="btn btn-sm btn-outline" data-ctl="restart">Restart</button>
                    <select data-ctl="speed" aria-label="Replay speed"><option value="1">1×</option><option value="2" selected>2×</option><option value="4">4×</option></select>
                    <span class="divider"></span>
                    <div class="segmented" role="group" aria-label="View">
                        <button data-view="3d" aria-pressed="true">3D</button><button data-view="2d" aria-pressed="false">Flat</button></div>
                </div>
            </div>
            <div class="graph-grid">
                <div>
                    ${graphHtml()}
                    <p class="muted small graph-hint">Drag or use the arrow keys to turn the view. Column height is how often each agent acted.</p>
                    <div class="now" id="agent-now" aria-live="polite"></div>
                </div>
                <ol class="steps" id="agent-steps"></ol>
            </div>
        </section>
        <section class="panel">
            <div class="panel-head"><h2>Proposed VEX statuses</h2><span class="muted small">candidates until an admin reviews them</span></div>
            ${vexTable(vexRows)}
        </section>
        <p class="muted small">Case <code>${esc(c.case_id)}</code> · opened by ${esc(c.actor || '—')} · <span title="${fullTime(c.created_at)}">${timeAgo(c.created_at)}</span> · policy ${esc(c.policy_version || '—')}</p>`;
}

const kpi = (title, value, sub = '', tone = '') =>
    `<div class="kpi ${tone ? 'kpi-' + tone : ''}"><div class="kpi-label">${title}</div><div class="kpi-value kpi-text">${value}</div><div class="kpi-sub">${sub}</div></div>`;

function vexTable(rows) {
    if (!rows.length) return emptyState('No assessments recorded for this case');
    return `<div class="table-wrap"><table class="data-table"><thead><tr><th>Vulnerability</th><th>Component</th><th>Proposed</th><th>Why it is not settled</th><th class="num">Evidence items</th></tr></thead><tbody>${
        rows.map(a => `<tr><td><code>${esc(a.vuln_id)}</code></td><td>${esc(a.component.name)} <span class="muted small">${esc(a.component.version)}</span></td>
            <td><span class="status vex-${esc(a.candidate_status)}">${esc(VEX_LABEL[a.candidate_status] || a.candidate_status)}</span></td>
            <td class="small why">${esc([...(a.conflicts || []), ...(a.gaps || [])].slice(0, 3).join('; ') || '—')}</td>
            <td class="small num">${(a.evidence_ids || []).length}</td></tr>`).join('')}</tbody></table></div>`;
}

function graphHtml() {
    const lines = EDGES.map(([a, b]) => `<line data-edge="${a}-${b}" x1="${NODES[a].x}" y1="${NODES[a].y}" x2="${NODES[b].x}" y2="${NODES[b].y}"/>`).join('');
    const nodes = Object.entries(NODES).map(([k, n]) => `
        <div class="g-node" data-node="${k}" style="--x:${n.x}px;--y:${n.y}px">
            <div class="g-pad"></div>
            <div class="g-col"><i class="f top"></i><i class="f n"></i><i class="f s"></i><i class="f e"></i><i class="f w"></i></div>
            <div class="g-label"><span>${esc(n.label)} <b data-n="${k}">0</b></span></div>
        </div>`).join('');
    return `<div class="graph3d" id="agent-graph" tabindex="0" role="img" aria-label="Agent graph: supervisor connected to four specialists">
        <div class="g-stage" style="--rx:56deg;--rz:-24deg">
            <div class="g-plane">
                <svg class="g-edges" viewBox="-320 -210 640 420" width="640" height="420" aria-hidden="true">${lines}</svg>
                ${nodes}
                <div class="g-token" hidden></div>
            </div>
        </div></div>`;
}

function bindCases(root) {
    root.querySelector('#agent-case')?.addEventListener('change', (e) => { location.hash = `#/agent/${encodeURIComponent(e.target.value)}`; });
}

/* ── Replay ─────────────────────────────────────────────────────────────── */

function toSteps(trace) {
    const steps = [];
    for (const e of trace || []) {
        const actor = e.actor;
        if (e.kind === 'case_opened') steps.push({ node: 'load', edge: 'load-supervisor', text: `Case opened for image ${shortId(e.image_id)}.`, tag: 'open' });
        else if (e.kind === 'route') steps.push({ node: e.chose, edge: `supervisor-${e.chose}`, count: 'supervisor', finding: e.finding,
            text: `Supervisor sends <code>${esc(e.finding)}</code> to ${esc(label(e.chose))}.`, sub: `${esc(e.planner || '')}${e.rationale ? ' · ' + esc(e.rationale) : ''}`, tag: e.planner || 'route' });
        else if (e.kind === 'tool_call') steps.push({ node: actor, count: actor, text: `${esc(label(actor))} called <code>${esc(e.tool)}</code>.`, sub: e.output_hash ? `output ${esc(String(e.output_hash).slice(0, 12))}` : '', tag: 'tool' });
        else if (e.kind === 'tool_denied') steps.push({ node: actor, count: actor, bad: true, text: `Policy denied <code>${esc(e.tool)}</code> for ${esc(label(actor))}.`, sub: esc(e.detail || ''), tag: 'denied' });
        else if (e.kind === 'incident') steps.push({ node: 'supervisor', bad: true, text: `Defence monitor: ${esc(e.detail || 'incident')} (${esc(e.tool || '')}).`, tag: 'incident' });
        else if (e.kind === 'assessment') steps.push({ node: 'verifier', count: 'verifier', finding: e.finding,
            text: `Verifier proposes <strong>${esc(VEX_LABEL[e.status] || e.status)}</strong> for <code>${esc(e.finding)}</code>.`, sub: `${e.conflicts || 0} conflicts · ${e.gaps || 0} gaps`, tag: 'assessment' });
        else if (e.kind === 'case_closed') steps.push({ node: 'finish', edge: 'supervisor-finish', text: `Case closed: ${esc((e.stop_reason || '').replace(/_/g, ' '))}.`, tag: 'close' });
    }
    return steps;
}

function makePlayer(root, c) {
    const steps = toSteps(c.trace);
    const graph = root.querySelector('#agent-graph');
    const stage = graph.querySelector('.g-stage');
    const token = graph.querySelector('.g-token');
    const list = root.querySelector('#agent-steps');
    const now = root.querySelector('#agent-now');
    const playBtn = root.querySelector('[data-ctl="play"]');
    const finals = {};
    steps.forEach(s => { if (s.count) finals[s.count] = (finals[s.count] || 0) + 1; if (!s.count && s.node) finals[s.node] = finals[s.node] || 0; });
    const max = Math.max(1, ...Object.values(finals));
    let i = -1, timer = null, speed = 2, at = 'load', anim = null;
    let rx = 56, rz = -24;

    list.innerHTML = steps.length ? steps.map((s, k) => `<li data-k="${k}" class="${s.bad ? 'bad' : ''}"><span class="step-tag tag-${esc(s.tag)}">${esc(s.tag)}</span><div>${s.text}${s.sub ? `<div class="muted small">${s.sub}</div>` : ''}</div></li>`).join('')
        : '<li class="muted">This case has no recorded steps.</li>';

    function setHeights(upTo) {
        const counts = {};
        for (let k = 0; k <= upTo; k++) { const s = steps[k]; if (s && s.count) counts[s.count] = (counts[s.count] || 0) + 1; }
        Object.keys(NODES).forEach(n => {
            const node = graph.querySelector(`[data-node="${n}"]`);
            const v = counts[n] || 0;
            node.style.setProperty('--h', `${6 + Math.round(84 * v / max)}px`);
            node.querySelector('[data-n]').textContent = v;
            node.classList.toggle('visited', v > 0 || (upTo >= 0 && steps.slice(0, upTo + 1).some(s => s.node === n)));
        });
    }

    function moveToken(from, to) {
        const path = [from];
        if (from !== to && from !== 'supervisor' && to !== 'supervisor') path.push('supervisor');
        path.push(to);
        const pts = path.map(n => NODES[n] || NODES.supervisor);
        cancelAnimationFrame(anim);
        token.hidden = false;
        const place = (p) => { token.style.transform = `translate3d(${320 + p.x}px, ${210 + p.y}px, 10px)`; };
        if (reducedMotion() || pts.length < 2) { place(pts[pts.length - 1]); return; }
        const dur = 700 / speed, t0 = performance.now();
        const seg = pts.length - 1;
        const tick = (t) => {
            const p = Math.max(0, Math.min(1, (t - t0) / dur)) * seg; // rAF time can precede t0
            const k = Math.min(seg - 1, Math.floor(p)), f = p - k;
            const e = f < 0.5 ? 2 * f * f : 1 - Math.pow(-2 * f + 2, 2) / 2;
            place({ x: pts[k].x + (pts[k + 1].x - pts[k].x) * e, y: pts[k].y + (pts[k + 1].y - pts[k].y) * e });
            if (p < seg) anim = requestAnimationFrame(tick);
        };
        anim = requestAnimationFrame(tick);
    }

    function show(k) {
        i = Math.max(-1, Math.min(steps.length - 1, k));
        const s = steps[i];
        graph.querySelectorAll('.g-node').forEach(n => n.classList.toggle('active', !!s && n.dataset.node === s.node));
        graph.querySelectorAll('[data-edge]').forEach(e => e.classList.toggle('active', !!s && (e.dataset.edge === s.edge
            || (s.node && s.node !== 'supervisor' && e.dataset.edge === `supervisor-${s.node}`))));
        graph.classList.toggle('is-bad', !!(s && s.bad));
        setHeights(i);
        if (s) { moveToken(at, s.node); at = s.node; } else { token.hidden = true; at = 'load'; }
        list.querySelectorAll('li').forEach(li => li.classList.toggle('current', Number(li.dataset.k) === i));
        const cur = list.querySelector('li.current');
        if (cur) list.scrollTop = cur.offsetTop - list.clientHeight / 2 + cur.clientHeight / 2;
        now.innerHTML = s ? `<span class="muted small">Step ${i + 1} of ${steps.length}</span> ${s.text}` : `<span class="muted small">${steps.length} recorded steps. Press Play to replay them.</span>`;
    }

    function play() {
        if (timer) return pause();
        if (i >= steps.length - 1) show(-1);
        playBtn.textContent = 'Pause'; playBtn.setAttribute('aria-label', 'Pause replay');
        const tick = () => { if (i >= steps.length - 1) return pause(); show(i + 1); timer = setTimeout(tick, 1100 / speed); };
        tick();
    }
    function pause() { clearTimeout(timer); timer = null; playBtn.textContent = 'Play'; playBtn.setAttribute('aria-label', 'Play replay'); }

    root.querySelector('[data-ctl="play"]').onclick = play;
    root.querySelector('[data-ctl="next"]').onclick = () => { pause(); show(i + 1); };
    root.querySelector('[data-ctl="back"]').onclick = () => { pause(); show(i - 1); };
    root.querySelector('[data-ctl="restart"]').onclick = () => { pause(); show(-1); };
    root.querySelector('[data-ctl="speed"]').onchange = (e) => { speed = Number(e.target.value) || 1; };
    list.addEventListener('click', (e) => { const li = e.target.closest('li[data-k]'); if (li) { pause(); show(Number(li.dataset.k)); } });

    const apply = () => { stage.style.setProperty('--rx', `${rx}deg`); stage.style.setProperty('--rz', `${rz}deg`); };
    root.querySelectorAll('[data-view]').forEach(b => b.onclick = () => {
        const flat = b.dataset.view === '2d';
        root.querySelectorAll('[data-view]').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
        graph.classList.toggle('flat', flat);
        if (flat) { rx = 0; rz = 0; } else { rx = 56; rz = -24; }
        apply();
    });
    let drag = null;
    graph.addEventListener('pointerdown', (e) => {
        if (graph.classList.contains('flat')) return;
        drag = { x: e.clientX, y: e.clientY, rx, rz }; graph.setPointerCapture(e.pointerId); graph.classList.add('dragging');
    });
    graph.addEventListener('pointermove', (e) => {
        if (!drag) return;
        rz = drag.rz + (e.clientX - drag.x) * 0.3;
        rx = Math.max(15, Math.min(72, drag.rx - (e.clientY - drag.y) * 0.25));
        apply();
    });
    const end = () => { drag = null; graph.classList.remove('dragging'); };
    graph.addEventListener('pointerup', end); graph.addEventListener('pointercancel', end);
    graph.addEventListener('keydown', (e) => {
        if (graph.classList.contains('flat')) return;
        const d = { ArrowLeft: [0, -8], ArrowRight: [0, 8], ArrowUp: [-4, 0], ArrowDown: [4, 0] }[e.key];
        if (!d) return;
        e.preventDefault(); rx = Math.max(15, Math.min(72, rx + d[0])); rz += d[1]; apply();
    });

    show(-1);
    return { stop: () => { pause(); cancelAnimationFrame(anim); } };
}

function stopPlayer() { if (player) { player.stop(); player = null; } }
export { stopPlayer, sevChip };
