/* CVE observatory: public intelligence for the CVEs open in your scanned images.

   Scope is the detected set only. The global CVE catalogue is not ingested, so
   no number on this page is a global statistic, and the page says so. Every value
   comes from a stored record (CVE List V5 with its CNA and ADP containers, FIRST
   EPSS, CISA KEV) and keeps the source that said it. Missing data is shown as
   missing, never as zero or "not exploited". */

import { api, postJson, esc, signedIn, signInPrompt, skeleton, errorNotice, emptyState, toast, sevLabel, timeAgo, fullTime } from './ui.js';

const TIERS = [
    { id: 'act_now', label: 'Act now', cls: 'critical' },
    { id: 'high', label: 'High', cls: 'high' },
    { id: 'medium', label: 'Medium', cls: 'medium' },
    { id: 'low', label: 'Low', cls: 'low' },
    { id: 'insufficient_evidence', label: 'Insufficient evidence', cls: 'unknown' },
];
const TIER = Object.fromEntries(TIERS.map(t => [t.id, t]));
const VEX_LABEL = { affected: 'Affected', under_investigation: 'Under investigation', fixed: 'Fixed', not_affected: 'Not affected' };
const REC_LABEL = { ok: 'Record stored', not_found: 'Not in CVE List', pending: 'Not fetched yet' };

let st = { data: null, sources: null, tier: null, year: null, cwe: null, q: '', olderMax: 0 };
const el = () => document.getElementById('observatory-body');
const tierChip = (t) => `<span class="sev sev-${(TIER[t] || TIER.insufficient_evidence).cls}">${esc((TIER[t] || { label: t }).label)}</span>`;
const cweLink = (id) => {
    const n = String(id).replace(/^CWE-/, '');
    return /^\d+$/.test(n) ? `<a class="mono" href="https://cwe.mitre.org/data/definitions/${n}.html" target="_blank" rel="noopener noreferrer">${esc(id)}</a>` : esc(id);
};
const pct = (p) => (p == null ? '—' : p.toFixed(2));

export async function renderObservatory(params = []) {
    const root = el();
    if (!root) return;
    if (!signedIn()) return signInPrompt(root, 'the CVE observatory', () => renderObservatory(params));
    if (params[0]) return renderWorkspace(root, decodeURIComponent(params[0]));
    root.innerHTML = skeleton(6);
    try {
        const [c, s] = await Promise.all([api('/api/intel/cves'), api('/api/intel/sources')]);
        st.data = c.data; st.sources = s.data;
    } catch (e) {
        root.innerHTML = errorNotice('Could not load the observatory.', e);
        return;
    }
    if (!st.data.cves.length) {
        root.innerHTML = emptyState('No CVEs found in your images yet',
            'Scan an image on the <a href="#/vulnerabilities">Vulnerabilities</a> page. The observatory only covers CVEs the scanners found.');
        return;
    }
    root.innerHTML = overviewHtml();
    bindOverview(root);
}

/* ── Overview ───────────────────────────────────────────────────────────── */

function overviewHtml() {
    const t = st.data.totals, last = st.data.last_refresh;
    const kev = st.data.kev || {};
    return `
    <div class="obs">
        <div class="page-head">
            <p class="lead">${esc(st.data.scope_note)} Each CVE carries its public record, exploitation signals and where it is open, with the source of every value.</p>
            <div class="obs-refresh">
                <button class="btn btn-cream" id="obs-refresh">Fetch public records</button>
                <p class="muted small">${last ? `Last fetch ${timeAgo(last.finished_at)}: ${last.fetched} records${last.remaining ? `, ${last.remaining} left` : ''}` : 'Not fetched yet from this API.'}</p>
            </div>
        </div>
        <div class="kpis obs-kpis">
            ${kpi('CVEs in your images', t.detected)}
            ${kpi('With a CVE record', t.with_record, t.pending ? `${t.pending} not fetched yet` : (t.not_found ? `${t.not_found} not in CVE List` : 'all fetched'))}
            ${kpi('Known exploited', kev.available || t.kev ? t.kev : '—', kev.available ? 'CISA KEV or CISA ADP' : 'KEV catalogue not loaded', t.kev ? 'kpi-bad' : '')}
            ${kpi('SSVC exploitation active', t.ssvc_active, 'CISA ADP decision points')}
            ${kpi('EPSS top 5%', t.with_epss ? t.epss_top5 : '—', t.with_epss ? `${t.with_epss} scored` : 'EPSS not fetched yet')}
            ${kpi('Act now', t.by_tier.act_now || 0, 'exploited and open here', t.by_tier.act_now ? 'kpi-critical' : '')}
        </div>
        <div class="grid-main obs-row">
            <section class="panel">
                <div class="panel-head"><h2>Priority</h2><span class="muted small">Rule-based tiers, reasons on every CVE</span></div>
                ${tierBar(t.by_tier)}
                <details class="obs-rules" open><summary class="small">How tiers are set</summary>
                    <ul class="small">${(st.sources.tiers || []).map(r => `<li>${tierChip(r.tier)} ${esc(r.rule)}</li>`).join('')}</ul>
                </details>
            </section>
            <section class="panel">
                <div class="panel-head"><h2>Weaknesses</h2><span class="muted small">CWE in the CVE record</span></div>
                ${cweBars(t.top_cwes)}
            </section>
        </div>
        <section class="panel obs-row">
            <div class="panel-head"><h2>Publication timeline</h2><span class="muted small">CVEs in your images by the year the record was published</span></div>
            ${yearColumns()}
        </section>
        <section class="panel obs-row">
            <div class="panel-head"><h2>CVEs in your images</h2>
                <div class="filters obs-filters">
                    <input type="search" id="obs-q" placeholder="Filter by CVE, package or CWE" value="${esc(st.q)}" aria-label="Filter CVEs">
                    <span id="obs-active"></span>
                </div>
            </div>
            <div id="obs-table"></div>
        </section>
        <section class="panel obs-row">
            <div class="panel-head"><h2>Sources</h2><span class="muted small">What each feed is, its licence and when it last answered</span></div>
            ${sourcesTable(st.sources.sources)}
        </section>
    </div>`;
}

const kpi = (label, value, sub = '', cls = '') =>
    `<div class="kpi ${cls}"><div class="kpi-label">${esc(label)}</div><div class="kpi-value">${typeof value === 'number' ? value.toLocaleString() : esc(value)}</div>${sub ? `<div class="kpi-sub">${esc(sub)}</div>` : ''}</div>`;

function tierBar(by) {
    const total = TIERS.reduce((a, t) => a + (by[t.id] || 0), 0);
    if (!total) return '<div class="sevbar sevbar-empty"></div>';
    const parts = TIERS.filter(t => by[t.id]).map(t =>
        `<button class="sevbar-part sev-bg-${t.cls} obs-tier-part${st.tier === t.id ? ' is-on' : ''}" data-tier="${t.id}" style="--w:${(by[t.id] / total * 100).toFixed(2)}%" title="${esc(t.label)}: ${by[t.id]}" aria-label="${esc(t.label)}: ${by[t.id]} CVEs"></button>`).join('');
    const leg = `<ul class="legend">${TIERS.filter(t => by[t.id]).map(t =>
        `<li><button class="link-btn obs-tier-leg${st.tier === t.id ? ' is-on' : ''}" data-tier="${t.id}"><span class="swatch sev-bg-${t.cls}"></span>${esc(t.label)} <strong>${by[t.id]}</strong></button></li>`).join('')}</ul>`;
    return `<div class="sevbar obs-tierbar" role="group" aria-label="CVEs by priority tier">${parts}</div>${leg}`;
}

function cweBars(top) {
    if (!top || !top.length) return '<p class="muted small">No CWE ids yet. They appear once CVE records are fetched; many records carry none.</p>';
    const max = top[0][1];
    const names = {};
    st.data.cves.forEach(c => Object.entries(c.cwe_names || {}).forEach(([k, v]) => { if (v) names[k] = v; }));
    return `<ul class="hbars">${top.slice(0, 8).map(([id, n]) =>
        `<li><button class="hbar${st.cwe === id ? ' is-on' : ''}" data-cwe="${esc(id)}" title="${esc(id)} ${esc(names[id] || '')}: ${n} CVEs">
            <span class="hbar-l"><span class="mono">${esc(id)}</span> <span class="muted">${esc(names[id] || '')}</span></span>
            <span class="hbar-track"><span class="hbar-fill" style="--w:${(n / max * 100).toFixed(1)}%"></span></span>
            <span class="hbar-n">${n}</span></button></li>`).join('')}</ul>`;
}

function yearColumns() {
    const counts = new Map();
    let unknown = 0;
    st.data.cves.forEach(c => { if (c.year) counts.set(c.year, (counts.get(c.year) || 0) + 1); else unknown += 1; });
    const years = [...counts.keys()].sort((a, b) => a - b);
    if (!years.length) return `<p class="muted small">No publication dates yet: ${unknown} CVE records not fetched. Use "Fetch public records".</p>`;
    let cols = years.map(y => ({ k: y, label: String(y), n: counts.get(y) }));
    if (cols.length > 14) {
        const older = cols.slice(0, cols.length - 13);
        st.olderMax = older[older.length - 1].k;
        cols = [{ k: 'older', label: `≤${older[older.length - 1].label}`, n: older.reduce((a, c) => a + c.n, 0), years: older.map(c => c.k) }, ...cols.slice(-13)];
    }
    const max = Math.max(...cols.map(c => c.n));
    return `<div class="columns obs-years" role="group" aria-label="CVEs by publication year">${cols.map(c =>
        `<button class="column${st.year === c.k ? ' is-on' : ''}" data-year="${c.k}" title="${esc(c.label)}: ${c.n} CVEs">
            <span class="column-bar" style="--bh:${Math.max(3, c.n / max * 100).toFixed(1)}%"></span>
            <span class="column-n">${c.n}</span><span class="column-l">${esc(c.label)}</span></button>`).join('')}</div>
        ${unknown ? `<p class="muted small obs-note">${unknown} CVEs have no publication date yet (record not fetched or not in the CVE List).</p>` : ''}`;
}

function filtered() {
    const q = st.q.trim().toLowerCase();
    return st.data.cves.filter(c => {
        if (st.tier && c.priority.tier !== st.tier) return false;
        if (st.cwe && !c.cwes.includes(st.cwe)) return false;
        if (st.year === 'older') { if (!c.year || c.year > st.olderMax) return false; }
        else if (st.year && c.year !== st.year) return false;
        if (q && ![c.id, c.title, ...c.cwes, ...c.exposure.packages].some(s => String(s || '').toLowerCase().includes(q))) return false;
        return true;
    });
}

function tableHtml(rows) {
    if (!rows.length) return '<p class="muted small">No CVEs match these filters.</p>';
    const shown = rows.slice(0, 300);
    return `<div class="table-wrap"><table class="data-table obs-table"><thead><tr>
        <th>Priority</th><th>CVE</th><th>Weakness</th><th class="num">CVSS</th><th class="num">EPSS pct</th><th>Exploitation</th><th class="num">Images</th><th>Fix</th>
    </tr></thead><tbody>${shown.map(c => {
        const ex = [];
        if (c.kev) ex.push('<span class="status kev-tag">KEV</span>');
        else if (c.kev_adp) ex.push('<span class="status kev-tag">KEV (ADP)</span>');
        if (c.ssvc && c.ssvc.exploitation) ex.push(`<span class="status">SSVC ${esc(c.ssvc.exploitation)}</span>`);
        return `<tr data-cve="${esc(c.id)}" tabindex="0">
            <td>${tierChip(c.priority.tier)}</td>
            <td><a class="mono" href="#/observatory/${encodeURIComponent(c.id)}">${esc(c.id)}</a><div class="small muted obs-title">${esc(c.title || REC_LABEL[c.record_status] || '')}</div></td>
            <td>${c.cwes.length ? c.cwes.map(cweLink).join(' ') : '<span class="muted">—</span>'}</td>
            <td class="num">${c.top_cvss ? `${c.top_cvss.score.toFixed(1)}<div class="small muted">${esc(c.top_cvss.source)}</div>` : '<span class="muted">—</span>'}</td>
            <td class="num">${c.epss && c.epss.percentile != null ? pct(c.epss.percentile) : '<span class="muted">—</span>'}</td>
            <td>${ex.join(' ') || (c.record_status === 'pending' ? '<span class="muted small">not fetched</span>' : '<span class="muted small">no signal</span>')}</td>
            <td class="num">${c.exposure.images}</td>
            <td>${c.fix ? 'Yes' : '<span class="muted">No</span>'}</td></tr>`;
    }).join('')}</tbody></table></div>${rows.length > shown.length ? `<p class="muted small">Showing ${shown.length} of ${rows.length}. Filter to narrow.</p>` : ''}`;
}

function sourcesTable(rows) {
    return `<div class="table-wrap"><table class="data-table"><thead><tr><th>Source</th><th>Licence</th><th>Last answered</th><th class="num">Records</th><th>Coverage</th></tr></thead><tbody>${
        rows.map(s => `<tr>
            <td><a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.name)}</a><div class="small muted">${esc(s.provider)}</div></td>
            <td><a href="${esc(s.licence_url)}" target="_blank" rel="noopener noreferrer">${esc(s.licence)}</a>${s.notice ? `<div class="small muted">${esc(s.notice)}</div>` : ''}</td>
            <td>${s.last_success ? `<span title="${fullTime(s.last_success)}">${timeAgo(s.last_success)}</span>` : '<span class="muted">never</span>'}
                ${s.last_error ? `<div class="small text-bad">Last error: ${esc(s.last_error)}</div>` : ''}${s.stale ? '<div class="small muted">stale</div>' : ''}</td>
            <td class="num">${s.records == null ? '—' : s.records.toLocaleString()}</td>
            <td class="small">${esc(s.coverage)}<div class="muted">${esc(s.refresh)}</div></td></tr>`).join('')
    }</tbody></table></div>`;
}

function bindOverview(root) {
    const redraw = () => {
        root.querySelector('#obs-table').innerHTML = tableHtml(filtered());
        const act = [];
        if (st.tier) act.push(TIER[st.tier].label);
        if (st.cwe) act.push(st.cwe);
        if (st.year) act.push(st.year === 'older' ? 'older years' : String(st.year));
        root.querySelector('#obs-active').innerHTML = act.length ? `<span class="muted small">${act.map(esc).join(' · ')}</span> <button class="link-btn small" id="obs-clear">Clear</button>` : '';
        const clr = root.querySelector('#obs-clear');
        if (clr) clr.onclick = () => { st.tier = st.cwe = st.year = null; root.innerHTML = overviewHtml(); bindOverview(root); };
        root.querySelectorAll('[data-tier]').forEach(b => b.classList.toggle('is-on', b.dataset.tier === st.tier));
        root.querySelectorAll('[data-cwe]').forEach(b => b.classList.toggle('is-on', b.dataset.cwe === st.cwe));
        root.querySelectorAll('[data-year]').forEach(b => b.classList.toggle('is-on', String(st.year) === b.dataset.year));
    };
    root.querySelectorAll('[data-tier]').forEach(b => b.onclick = () => { st.tier = st.tier === b.dataset.tier ? null : b.dataset.tier; redraw(); });
    root.querySelectorAll('[data-cwe]').forEach(b => b.onclick = () => { st.cwe = st.cwe === b.dataset.cwe ? null : b.dataset.cwe; redraw(); });
    root.querySelectorAll('[data-year]').forEach(b => b.onclick = () => {
        const y = b.dataset.year === 'older' ? 'older' : Number(b.dataset.year);
        st.year = st.year === y ? null : y; redraw();
    });
    const q = root.querySelector('#obs-q');
    q.oninput = () => { st.q = q.value; redraw(); };
    root.querySelector('#obs-table').addEventListener('keydown', (e) => {
        const tr = e.target.closest('tr[data-cve]');
        if (tr && e.key === 'Enter') location.hash = `#/observatory/${encodeURIComponent(tr.dataset.cve)}`;
    });
    root.querySelector('#obs-refresh').onclick = () => refresh(root.querySelector('#obs-refresh'), () => renderObservatory());
    redraw();
}

async function refresh(btn, after) {
    btn.disabled = true;
    const label = btn.textContent;
    btn.textContent = 'Fetching…';
    try {
        const r = await postJson('/api/intel/cves/refresh', {});
        const d = r.data;
        const errs = (d.errors || []).length;
        toast(`Fetched ${d.fetched} CVE records${d.remaining ? `, ${d.remaining} left for the next fetch` : ''}. EPSS stored for ${(d.epss || {}).stored || 0}.${errs ? ` ${errs} failed.` : ''}`, errs ? 'error' : 'success');
        after();
    } catch (e) {
        toast(e.message, 'error');
        btn.disabled = false; btn.textContent = label;
    }
}

/* ── CVE workspace ──────────────────────────────────────────────────────── */

async function renderWorkspace(root, id) {
    root.innerHTML = skeleton(8);
    let d;
    try { d = (await api(`/api/intel/cves/${encodeURIComponent(id)}`)).data; } catch (e) {
        root.innerHTML = `<p><a href="#/observatory">← Observatory</a></p>` + errorNotice('Could not load this CVE.', e);
        return;
    }
    const rec = d.record && d.record.status === 'ok' ? d.record : null;
    const ep = d.epss_record;
    const k = d.kev_entry;
    root.innerHTML = `
    <div class="obs cve-ws">
        <nav class="crumbs" aria-label="Breadcrumb"><a href="#/observatory">Observatory</a><span aria-hidden="true">/</span><span class="mono">${esc(d.id)}</span></nav>
        <header class="panel cve-head">
            <div>
                <p class="mono muted small">${rec ? `${rec.state === 'PUBLISHED' ? '' : `${esc(rec.state.toLowerCase())} · `}published ${esc((rec.published || '').slice(0, 10))} · updated ${esc((rec.updated || '').slice(0, 10))} · assigner ${esc(rec.assigner || '—')}` : esc(REC_LABEL[d.record_status] || d.record_status)}</p>
                <h2 class="mono cve-id">${esc(d.id)}</h2>
                ${rec && rec.title ? `<p class="cve-title">${esc(rec.title)}</p>` : ''}
                <p class="sev-line">${tierChip(d.priority.tier)}
                    ${d.kev ? '<span class="status kev-tag">Known exploited (CISA KEV)</span>' : d.kev_adp ? '<span class="status kev-tag">KEV per CISA ADP</span>' : ''}
                    ${d.in_your_images ? `<span class="status">Open in ${d.exposure.images} image${d.exposure.images === 1 ? '' : 's'}</span>` : '<span class="status">Not open in your images</span>'}
                    ${d.conflicts.disagree ? '<span class="status status-stale">Sources disagree on severity</span>' : ''}</p>
            </div>
            <div class="cve-why">
                <h3 class="small-head">Why this tier</h3>
                <ul class="small">${d.priority.reasons.map(r => `<li>${esc(r)}</li>`).join('') || '<li class="muted">No evidence yet.</li>'}</ul>
                ${d.priority.missing.length ? `<p class="small muted">Missing: ${d.priority.missing.map(esc).join('; ')}.</p>` : ''}
            </div>
        </header>
        ${!rec ? `<div class="notice">${d.record_status === 'not_found' ? 'The CVE List has no record for this id at the path checked. It may be reserved or the scanners may use an alias.' : 'The public record has not been fetched yet. Use "Fetch public records" on the observatory page.'}</div>` : ''}
        <div class="grid-main obs-row">
            <section class="panel">
                <div class="panel-head"><h2>In your images</h2></div>
                ${d.findings.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Image</th><th>Package</th><th>Installed</th><th>Fixed in</th><th>Scanners</th><th>VEX</th><th></th></tr></thead><tbody>${
                    d.findings.map(f => `<tr><td><a href="#/vulnerabilities/${encodeURIComponent(f.image_id)}">${esc(f.image)}</a></td>
                        <td class="mono">${esc(f.package)}<div class="small muted">${esc(f.type || '')}</div></td><td class="mono">${esc(f.version || '')}</td>
                        <td class="mono">${f.fixed_version ? esc(f.fixed_version) : '<span class="muted">none published</span>'}</td>
                        <td class="small">${Object.entries(f.severity_by_source).map(([s, v]) => `${esc(s)}: ${esc(sevLabel(v))}`).join('<br>') || '—'}</td>
                        <td>${f.vex ? `<span class="status vex-${esc(f.vex)}">${esc(VEX_LABEL[f.vex] || f.vex)}</span>` : '<span class="status">Not assessed</span>'}</td>
                        <td class="actions">${f.case_id ? `<a class="btn btn-sm btn-outline" href="#/agent/${encodeURIComponent(f.case_id)}">Case</a>` : ''}
                            <button class="btn btn-sm btn-cream" data-assess="${esc(f.image_id)}">Assess</button></td></tr>`).join('')
                }</tbody></table></div>
                <p class="muted small">Assess opens an agent case for this CVE in that image only. The agent reads stored evidence and public advisories; it changes nothing.</p>`
                : '<p class="muted small">No open finding names this CVE.</p>'}
                <h3 class="small-head obs-sub">Recommended actions</h3>
                <ul class="small">${d.actions.map(a => `<li>${esc(a)}</li>`).join('') || '<li class="muted">None derived from stored evidence.</li>'}</ul>
                ${d.cases.length ? `<h3 class="small-head obs-sub">Agent cases</h3><ul class="insp-list">${d.cases.map(c => `<li><a class="mono" href="#/agent/${encodeURIComponent(c.case_id)}">${esc(c.case_id)}</a><span class="small muted">${timeAgo(c.created_at)} · ${c.findings_assessed ?? 0} assessed</span></li>`).join('')}</ul>` : ''}
            </section>
            <section class="panel">
                <div class="panel-head"><h2>Exploitation signals</h2></div>
                <dl class="kv">
                    <div><dt>CISA KEV</dt><dd>${k ? `Listed ${esc(k.date_added || '')}${k.due_date ? `, due ${esc(k.due_date)}` : ''}${k.known_ransomware === 'Known' ? ', used in ransomware' : ''}` : d.kev_feed && d.kev_feed.available ? 'Not listed in the stored catalogue' : 'Catalogue not loaded'}</dd></div>
                    ${d.kev_adp ? `<div><dt>CISA ADP KEV</dt><dd>Added ${esc(d.kev_adp.date_added || '')}</dd></div>` : ''}
                    <div><dt>SSVC</dt><dd>${d.ssvc ? `Exploitation ${esc(d.ssvc.exploitation || '—')}, automatable ${esc(d.ssvc.automatable || '—')}, technical impact ${esc(d.ssvc.technical_impact || '—')}<div class="small muted">${esc(d.ssvc.source)}${d.ssvc.timestamp ? `, ${esc(d.ssvc.timestamp.slice(0, 10))}` : ''}</div>` : (rec ? 'No SSVC in the record' : '—')}</dd></div>
                    <div><dt>EPSS</dt><dd>${ep && ep.scored ? `${ep.epss.toFixed(4)} (percentile ${pct(ep.percentile)})<div class="small muted">FIRST, model date ${esc(ep.date || '')}</div>` : ep ? 'Not scored by FIRST' : 'Not fetched yet'}</dd></div>
                </dl>
                <p class="muted small obs-note">EPSS is the probability of exploitation activity in the next 30 days across the internet. It is not proof that your images can be exploited.</p>
                <h3 class="small-head obs-sub">Scores by source</h3>
                ${scoresTable(d)}
                <h3 class="small-head obs-sub">Weakness</h3>
                ${rec && rec.cwes.length ? `<ul class="insp-list">${rec.cwes.map(c => `<li><span>${cweLink(c.id)} ${esc(c.name || '')}</span><span class="small muted">${esc(c.source)}</span></li>`).join('')}</ul>` : '<p class="muted small">No CWE in the record.</p>'}
            </section>
        </div>
        ${rec ? `<section class="panel obs-row">
            <div class="panel-head"><h2>Record</h2><span class="muted small">From the CVE List; the CNA wrote it</span></div>
            <p class="cve-desc">${esc(rec.description)}</p>
            ${rec.affected.length ? `<details class="obs-sub obs-more"${rec.affected.length <= 4 ? ' open' : ''}><summary class="small-head">Affected, as the CNA lists it (${rec.affected.length})</summary><div class="table-wrap"><table class="data-table"><thead><tr><th>Vendor</th><th>Product or package</th><th>Versions</th></tr></thead><tbody>${
                rec.affected.map(a => `<tr><td>${esc(a.vendor || '—')}</td><td class="mono">${esc(a.package || a.product || '—')}</td><td class="small mono">${a.versions.map(v => esc([v.status, v.version, v.lessThan ? `< ${v.lessThan}` : '', v.lessThanOrEqual ? `≤ ${v.lessThanOrEqual}` : ''].filter(Boolean).join(' '))).join('<br>') || '—'}${a.more_versions ? `<div class="muted">+${a.more_versions} more</div>` : ''}</td></tr>`).join('')
            }</tbody></table></div></details>` : ''}
            <h3 class="small-head obs-sub">References (${rec.references.length})</h3>
            <ul class="refs small">${rec.references.slice(0, 8).map(r => `<li><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.url)}</a>${r.tags.length ? ` <span class="muted">${r.tags.map(esc).join(', ')}</span>` : ''} <span class="muted">· ${esc(r.source)}</span></li>`).join('')}</ul>
            ${rec.references.length > 8 ? `<details class="obs-more"><summary class="small">Show ${rec.references.length - 8} more</summary><ul class="refs small">${rec.references.slice(8).map(r => `<li><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.url)}</a>${r.tags.length ? ` <span class="muted">${r.tags.map(esc).join(', ')}</span>` : ''} <span class="muted">· ${esc(r.source)}</span></li>`).join('')}</ul></details>` : ''}
        </section>` : ''}
        <details class="panel disclosure obs-row"><summary>Provenance</summary>
            <dl class="kv">
                ${d.record ? `<div><dt>CVE record</dt><dd class="small"><a href="${esc(d.record.source.url)}" target="_blank" rel="noopener noreferrer">${esc(d.record.source.url)}</a><br>fetched ${fullTime(d.record.source.fetched_at)}${d.record.source.sha256 ? `<br><span class="mono">sha256 ${esc(d.record.source.sha256.slice(0, 16))}…</span>` : ''}</dd></div>` : ''}
                ${rec && rec.adp.length ? `<div><dt>ADP containers</dt><dd class="small">${rec.adp.map(a => `${esc(a.source)}${a.title ? ` (${esc(a.title)})` : ''}, updated ${esc((a.updated || '').slice(0, 10))}`).join('<br>')}</dd></div>` : ''}
                ${ep ? `<div><dt>EPSS</dt><dd class="small">${esc(ep.source)}<br>fetched ${fullTime(ep.fetched_at)}</dd></div>` : ''}
                <div><dt>KEV</dt><dd class="small">${d.kev_feed && d.kev_feed.available ? `catalogue ${esc(d.kev_feed.catalog_version || '')}, retrieved ${fullTime(d.kev_feed.retrieved_at)}` : 'not loaded'}</dd></div>
            </dl>
            <p class="muted small obs-note">CVE records are copyright The MITRE Corporation, used under the CVE Terms of Use. CWE is a trademark of The MITRE Corporation. CISA KEV and Vulnrichment data are CC0. See EPSS at first.org/epss.</p>
        </details>
    </div>`;
    root.querySelectorAll('[data-assess]').forEach(b => b.onclick = async () => {
        b.disabled = true; b.textContent = 'Assessing…';
        try {
            const r = await postJson('/api/vuln/investigations', { image_id: b.dataset.assess, vuln_id: d.id, max_findings: 10 });
            toast(`Case ${r.data.case_id} opened: ${r.data.findings_assessed} assessed.`, 'success');
            location.hash = `#/agent/${encodeURIComponent(r.data.case_id)}`;
        } catch (e) { toast(e.message, 'error'); b.disabled = false; b.textContent = 'Assess'; }
    });
}

function scoresTable(d) {
    const rows = Object.entries(d.conflicts.values || {});
    const cvss = (d.record && d.record.cvss) || [];
    if (!rows.length && !cvss.length) return '<p class="muted small">No scores stored.</p>';
    return `<ul class="insp-list">${cvss.map(m => `<li><span>${esc(m.source)} <span class="muted small">CVSS ${esc(m.version)}</span></span><span><strong>${m.score.toFixed(1)}</strong> ${m.severity ? esc(sevLabel(m.severity)) : ''}</span></li>`).join('')}
        ${rows.filter(([k]) => k.startsWith('scanner ')).map(([k, v]) => `<li><span>${esc(k)}</span><span>${esc(sevLabel(v))}</span></li>`).join('')}</ul>
        ${d.conflicts.disagree ? '<p class="muted small obs-note">Sources disagree. Each value is kept with its source; none overwrites another.</p>' : ''}`;
}
