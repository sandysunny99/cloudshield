/* Overview: one screen built only from what the API stored. */

import { api, esc, shortId, signedIn, sevBar, timeAgo, fullTime, skeleton, emptyState, errorNotice, getImages,
    countUp, SEVERITIES, sevLabel, cs, download, toast, API_BASE } from './ui.js';
import { imagesTable } from './vuln.js';

const el = () => document.getElementById('page-overview');

export async function renderOverview() {
    const root = el();
    if (!root) return;
    if (!signedIn()) {
        root.innerHTML = `
            <section class="panel intro">
                <h2>Container vulnerabilities, checked by an agent that shows its work</h2>
                <p class="muted">CloudShield stores Trivy, Syft and Grype reports for your images, merges them into one list of findings, and lets a LangGraph agent propose a VEX status for each, with every step recorded in a hash-chained trace.</p>
                <ol class="how">
                    <li><strong>Scan</strong><span>Your scan box or the scheduled GitHub job runs the scanners and pushes the reports.</span></li>
                    <li><strong>Merge</strong><span>Findings from each scanner are matched to the same image, package and CVE.</span></li>
                    <li><strong>Investigate</strong><span>The agent reads advisories, the SBOM and threat intel. It can read and assess, never change.</span></li>
                    <li><strong>Review</strong><span>An admin confirms or rejects each proposed status before it is exported as OpenVEX.</span></li>
                </ol>
                <div class="toolbar"><button class="btn btn-primary" data-signin>Sign in to see results</button></div>
            </section>`;
        root.querySelector('[data-signin]').onclick = () => cs().promptSignIn('Sign in as an analyst or admin to see scan results.', () => renderOverview());
        return;
    }
    root.innerHTML = skeleton(10);
    try {
        const [st, imgs, runs, cases] = await Promise.all([
            api('/api/vuln/status'), getImages(true), api('/api/vuln/scans'), api('/api/vuln/investigations')]);
        const counts = st.data.counts;
        const sev = {};
        imgs.forEach(i => Object.entries(i.severity || {}).forEach(([k, v]) => { sev[k] = (sev[k] || 0) + v; }));
        const assessed = imgs.reduce((a, i) => a + i.assessed, 0);
        const last = (runs.data || []).find(r => r.status === 'completed');
        const latestCase = (cases.data || [])[0];
        const names = Object.fromEntries(imgs.map(i => [i.image_id, i.label]));
        root.innerHTML = `
            <div class="page-head">
                <p class="lead">Everything below comes from stored scanner reports. Nothing is estimated.</p>
                <button class="btn btn-outline" id="ov-export">Export report</button>
            </div>
            <section class="kpis">
                ${kpi('Images scanned', counts.images, `${counts.scan_runs} scan runs`)}
                ${kpi('Open findings', counts.open_findings, `${counts.findings} stored in total`)}
                ${kpi('Critical', sev.CRITICAL || 0, 'open', sev.CRITICAL ? 'critical' : '')}
                ${kpi('High', sev.HIGH || 0, 'open', sev.HIGH ? 'high' : '')}
                ${kpi('Assessed by agent', assessed, counts.findings ? `of ${counts.findings} findings` : 'nothing to assess')}
                <div class="kpi"><div class="kpi-label">Last scan</div><div class="kpi-value kpi-text" title="${fullTime(last && last.completed_at)}">${last ? timeAgo(last.completed_at) : '—'}</div>
                    <div class="kpi-sub">${last ? `${esc(last.scanner)} · ${esc(last.provenance || '')}` : 'no completed scans'}</div></div>
            </section>
            <div class="grid-main">
                <section class="panel">
                    <div class="panel-head"><h2>Open findings by severity</h2><span class="muted small">all images</span></div>
                    ${counts.open_findings ? sevBar(sev, { legend: true }) + sevColumns(sev) : emptyState('No open findings', 'Either nothing has been scanned yet, or every finding is closed.')}
                </section>
                <section class="panel">
                    <div class="panel-head"><h2>Latest agent case</h2>${latestCase ? `<a class="link" href="#/agent/${encodeURIComponent(latestCase.case_id)}">Replay</a>` : ''}</div>
                    ${latestCase ? caseCard(latestCase, names) : emptyState('No investigations yet', 'Open an image and press Investigate top findings.', '<a class="btn btn-sm btn-outline" href="#/vulnerabilities">Open vulnerabilities</a>')}
                </section>
            </div>
            <section class="panel">
                <div class="panel-head"><h2>Images</h2><a class="link" href="#/vulnerabilities">All images</a></div>
                ${imagesTable(imgs, 5)}
            </section>
            <section class="panel">
                <div class="panel-head"><h2>Recent scan runs</h2></div>
                ${runsList((runs.data || []).slice(0, 8), names)}
            </section>`;
        countUp(root);
        root.querySelectorAll('.row-link').forEach(r => {
            r.onclick = () => { location.hash = r.dataset.href; };
            r.onkeydown = (e) => { if (e.key === 'Enter') location.hash = r.dataset.href; };
        });
        root.querySelector('#ov-export').onclick = exportReport;
    } catch (e) {
        root.innerHTML = errorNotice('Could not load the overview.', e);
    }
}

const kpi = (title, n, sub = '', tone = '') =>
    `<div class="kpi ${tone ? 'kpi-' + tone : ''}"><div class="kpi-label">${title}</div><div class="kpi-value" data-count="${Number(n) || 0}">${Number(n) || 0}</div><div class="kpi-sub">${sub}</div></div>`;

function sevColumns(sev) {
    const keys = SEVERITIES.filter(k => sev[k]);
    const max = Math.max(1, ...keys.map(k => sev[k]));
    return `<div class="columns" role="img" aria-label="${keys.map(k => `${sevLabel(k)} ${sev[k]}`).join(', ')}">${keys.map(k =>
        `<div class="column"><div class="column-bar sev-bg-${k.toLowerCase()}" style="--bh:${Math.max(3, sev[k] / max * 100).toFixed(1)}%"></div>
            <div class="column-n">${sev[k]}</div><div class="column-l">${sevLabel(k)}</div></div>`).join('')}</div>`;
}

function caseCard(c, names) {
    const v = c.vex_candidates || {};
    return `<dl class="facts">
        <div><dt>Image</dt><dd>${esc(names[c.image_id] || shortId(c.image_id))}</dd></div>
        <div><dt>Assessed</dt><dd>${c.findings_assessed} of ${c.findings_selected}</dd></div>
        <div><dt>Proposed</dt><dd>${v.affected || 0} affected · ${v.under_investigation || 0} under investigation${v.not_affected ? ` · ${v.not_affected} not affected` : ''}</dd></div>
        <div><dt>Planner</dt><dd>${esc((c.planner_used || []).join(', ') || '—')}</dd></div>
        <div><dt>Stopped</dt><dd>${esc((c.stop_reason || '—').replace(/_/g, ' '))}</dd></div>
        <div><dt>When</dt><dd title="${fullTime(c.created_at)}">${timeAgo(c.created_at)}</dd></div>
    </dl>`;
}

function runsList(runs, names) {
    if (!runs.length) return emptyState('No scan runs yet');
    return `<div class="table-wrap"><table class="data-table"><thead><tr><th>Scanner</th><th>Image</th><th>Result</th><th>Source</th><th>When</th></tr></thead><tbody>${
        runs.map(r => `<tr><td>${esc(r.scanner)} <span class="muted small">${esc(r.tool_version || '')}</span></td>
            <td>${esc(names[r.image_id] || shortId(r.image_id))}</td>
            <td><span class="status run-${esc(r.status)}">${esc(String(r.status || '').replace(/_/g, ' '))}</span>
                <span class="muted small">${r.finding_count != null ? `${r.finding_count} findings` : r.package_count != null ? `${r.package_count} packages` : esc(r.message || '')}</span></td>
            <td class="small">${esc(r.provenance || '—')}${r.identity_via === 'repo_digest' ? ' <span class="muted">· matched by repo digest</span>' : ''}</td>
            <td class="small" title="${fullTime(r.completed_at)}">${timeAgo(r.completed_at || r.started_at)}</td></tr>`).join('')}</tbody></table></div>`;
}

async function exportReport() {
    const btn = document.getElementById('ov-export');
    btn.disabled = true; btn.textContent = 'Preparing…';
    try {
        const [imgs, f, v, runs, cases] = await Promise.all([getImages(true), api('/api/vuln/findings'), api('/api/vuln/vex'),
            api('/api/vuln/scans'), api('/api/vuln/investigations')]);
        download(`cloudshield-report-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.json`, {
            generated_at: new Date().toISOString(), api: API_BASE,
            note: 'Only data the backend stored. VEX statuses are candidates unless review_state is reviewed.',
            images: imgs, findings: f.data, findings_total: f.total, vex_candidates: v.data, scan_runs: runs.data, cases: cases.data,
        });
        toast('Report downloaded.', 'success');
    } catch (e) { toast('Export failed: ' + e.message, 'error'); }
    finally { btn.disabled = false; btn.textContent = 'Export report'; }
}
