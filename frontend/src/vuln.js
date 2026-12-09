/* Vulnerabilities: scanned images, Docker discovery, report import, and the
   findings of one image. Shows only what the backend stored; every empty or
   missing state is said plainly (Docker not connected, not scanned yet). */

import { api, postJson, esc, shortId, cs, signedIn, sevChip, sevBar, timeAgo, fullTime, skeleton,
    emptyState, errorNotice, signInPrompt, getImages, clearImagesCache, toast, download, SEVERITIES, sevLabel } from './ui.js';

const DOCKER_TEXT = {
    connected: 'Docker connected',
    not_connected: 'The API host cannot reach a Docker engine.',
    cli_missing: 'The Docker CLI is not installed on the API host.',
    partial: 'Docker reachable, but listing containers failed.',
};
const VEX_LABEL = { affected: 'Affected', under_investigation: 'Under investigation', fixed: 'Fixed', not_affected: 'Not affected' };
const PAGE = 50;
let view = { image: null, sev: 'ALL', q: '', fixOnly: false, page: 0, rows: [], vex: {} };

const el = () => document.getElementById('vuln-body');

export async function renderVulnPage(params = []) {
    const root = el();
    if (!root) return;
    if (!signedIn()) return signInPrompt(root, 'container vulnerabilities', () => renderVulnPage(params));
    const image = params[0] ? decodeURIComponent(params[0]) : null;
    if (image) return renderImage(root, image);
    view.image = null;
    root.innerHTML = skeleton(6);
    try {
        const [st, imgs, assets, remote] = await Promise.all([api('/api/vuln/status'), getImages(true), api('/api/vuln/assets'),
            api('/api/vuln/remote-scans').catch(() => null)]);
        const docker = assets.docker || st.data.docker;
        const hostScan = docker && docker.state === 'connected';
        root.innerHTML = `
            <div class="page-head">
                <div><p class="lead">Scan a container image, then open it to see every finding and run the agent. Each finding links to the raw scanner report it came from.</p></div>
            </div>
            ${scanBlock(remote && remote.data)}
            <section class="panel">
                <div class="panel-head"><h2>Scanned images</h2><span class="muted small">${imgs.length} with evidence</span></div>
                ${imagesTable(imgs)}
            </section>
            <div id="vuln-jobs"></div>
            ${hostScan ? '' : '<details class="panel disclosure"><summary>API host: Docker and scanners</summary>'}
            <div class="grid-2">
                <section class="${hostScan ? 'panel' : 'subpanel'}">
                    <div class="panel-head"><h2>Containers on the API host</h2>
                        <button class="btn btn-sm btn-outline" id="vuln-refresh">Refresh discovery</button></div>
                    ${assetsBlock(assets.data, docker)}
                </section>
                <section class="${hostScan ? 'panel' : 'subpanel'}">
                    <div class="panel-head"><h2>Scanners on the API host</h2></div>
                    ${toolsBlock(st.data)}
                </section>
            </div>
            ${hostScan ? '' : '</details>'}
            ${importBlock()}`;
        bindList(root);
    } catch (e) {
        root.innerHTML = errorNotice('Could not load vulnerabilities.', e);
    }
}

export function imagesTable(imgs, limit) {
    if (!imgs.length) {
        return emptyState('No scanned images yet',
            'Scan an image above, push results from your scan box (<code>push_to_render.py --slim</code>), or import a report below.');
    }
    const rows = (limit ? imgs.slice(0, limit) : imgs).map(i => `
        <tr class="row-link" data-href="#/vulnerabilities/${encodeURIComponent(i.image_id)}" tabindex="0">
            <td><div class="cell-title">${esc(i.label)}</div><div class="mono muted small">${shortId(i.image_id)}</div></td>
            <td class="num">${i.open_findings}</td>
            <td class="bar-cell">${sevBar(i.severity)}</td>
            <td class="small">${esc(i.scanners.join(', ') || '—')}${i.has_sbom ? '' : ' <span class="muted">· no SBOM</span>'}</td>
            <td class="small">${i.assessed ? `${i.assessed} assessed` : '<span class="muted">not yet</span>'}</td>
            <td class="small" title="${fullTime(i.last_scan_at)}">${timeAgo(i.last_scan_at)}<div class="muted">${esc(i.provenance.join(', '))}</div></td>
            <td class="actions"><a class="btn btn-sm btn-outline" href="#/vulnerabilities/${encodeURIComponent(i.image_id)}">View findings</a></td>
        </tr>`).join('');
    return `<div class="table-wrap"><table class="data-table"><thead><tr>
        <th>Image</th><th class="num">Open</th><th>Severity</th><th>Scanners</th><th>Agent</th><th>Last scan</th><th><span class="sr-only">Open</span></th>
        </tr></thead><tbody>${rows}</tbody></table></div>`;
}

/* Public images that are old enough to carry real, published CVEs. Scanning them
   gives real findings to test with; nothing here is generated. */
const TEST_IMAGES = ['nginx:1.21', 'node:16-bullseye-slim', 'debian:10', 'alpine:3.14'];
const RUN_TEXT = { queued: 'Queued', in_progress: 'Running', completed: 'Finished', waiting: 'Waiting', requested: 'Queued', pending: 'Queued' };

function runsList(runs) {
    if (!runs) return '<p class="muted small">Could not read the scan runs from GitHub just now.</p>';
    if (!runs.length) return '<p class="muted small">No scan runs yet.</p>';
    return `<ul class="run-list">${runs.slice(0, 5).map(r => {
        const done = r.status === 'completed';
        const cls = done ? (r.conclusion === 'success' ? 'dot-on' : 'dot-bad') : 'dot-busy';
        const label = done ? (r.conclusion === 'success' ? 'Finished' : `Finished: ${esc(r.conclusion || 'unknown')}`) : (RUN_TEXT[r.status] || esc(r.status));
        return `<li><span class="dot ${cls}"></span><a href="${esc(r.url)}" target="_blank" rel="noopener">Run #${esc(r.number)}</a>
            <span class="small">${label}</span><span class="muted small">${r.event === 'schedule' ? 'scheduled' : 'on request'} · ${timeAgo(r.created_at)}</span></li>`;
    }).join('')}</ul>`;
}

function scanBlock(rs) {
    const configured = rs && rs.configured;
    const runsUrl = rs ? rs.runs_url : '';
    return `<section class="panel" id="scan-panel">
        <div class="panel-head"><h2>Scan a container image</h2>${runsUrl ? `<a class="small" href="${esc(runsUrl)}" target="_blank" rel="noopener">All runs on GitHub</a>` : ''}</div>
        <div class="scan-grid">
            <form id="scan-form" class="scan-form" novalidate>
                <label for="scan-images">Public image, or up to 3 separated by commas</label>
                <div class="toolbar">
                    <input id="scan-images" class="grow" autocomplete="off" spellcheck="false" placeholder="nginx:1.21" ${configured ? '' : 'disabled'}>
                    <button class="btn btn-primary" id="scan-go" ${configured ? '' : 'disabled'}>Scan</button>
                </div>
                <div class="chips" aria-label="Real public images to test with">
                    <span class="muted small">Try a real image:</span>
                    ${TEST_IMAGES.map(i => `<button type="button" class="chip" data-img="${esc(i)}" ${configured ? '' : 'disabled'}>${esc(i)}</button>`).join('')}
                </div>
                <p class="muted small">Trivy, Syft and Grype scan the image on a GitHub Actions runner, then the reports come back here, usually in 3 to 5 minutes per image.
                    Only public images work, and the image name shows in the repository's public Actions log.</p>
                <div id="scan-msg" role="status"></div>
            </form>
            <div>
                <h3 class="small-head">Recent scan runs</h3>
                <div id="scan-runs">${configured || rs ? runsList(rs && rs.runs) : ''}</div>
            </div>
        </div>
        ${rs && !configured ? `<div class="notice notice-warn"><strong>Scanning from here is not set up yet.</strong>
            Add <code>GITHUB_DISPATCH_TOKEN</code> to the API's environment on Render: a fine-grained GitHub token for this repository with
            <em>Actions: read and write</em>. Until then, scans still run every 6 hours on their own.</div>` : ''}
        ${!rs ? '<p class="muted small">This API version cannot start scans yet.</p>' : ''}
    </section>`;
}

let runsTimer = null;
function watchRuns(until) {
    clearTimeout(runsTimer);
    const tick = async () => {
        const box = document.getElementById('scan-runs');
        if (!box) return;                        // left the page
        try {
            const r = await api('/api/vuln/remote-scans');
            box.innerHTML = runsList(r.data.runs);
            const busy = (r.data.runs || []).some(x => x.status !== 'completed');
            if (busy || Date.now() < until) { runsTimer = setTimeout(tick, 15000); return; }
            clearImagesCache();
            renderVulnPage();                    // a finished run has pushed new reports
        } catch (_) { runsTimer = setTimeout(tick, 30000); }
    };
    runsTimer = setTimeout(tick, 5000);
}

function toolsBlock(st) {
    const tool = (name, t) => `<li><span class="dot ${t && t.installed ? 'dot-on' : ''}"></span>${esc(name)}
        <span class="muted small">${t && t.installed ? esc(t.version || 'version unknown') + (t.db ? (t.db.stale ? ' · database stale' : ' · database current') : '') : 'not installed here'}</span></li>`;
    const kev = st.kev || {};
    const none = !['trivy', 'syft', 'grype'].some(k => st.scanners[k] && st.scanners[k].installed);
    return `<ul class="integrations">${tool('Trivy', st.scanners.trivy)}${tool('Syft', st.scanners.syft)}${tool('Grype', st.scanners.grype)}
        <li><span class="dot ${kev.available ? 'dot-on' : ''}"></span>CISA KEV <span class="muted small">${kev.available ? `${kev.count} entries${kev.stale ? ', stale' : ''}${kev.fixture ? ', test fixture' : ''}` : 'not downloaded'}</span></li></ul>
        ${none ? '<p class="muted small">Scans run elsewhere (your scan box or GitHub Actions) and are pushed here as reports.</p>' : ''}`;
}

function assetsBlock(rows, docker) {
    const user = cs().currentUser();
    const isAdmin = user && user.role === 'admin';
    const state = docker && docker.state;
    const head = `<p class="small"><span class="dot ${state === 'connected' ? 'dot-on' : ''}"></span>${esc(DOCKER_TEXT[state] || state || 'Unknown')}
        ${docker && docker.server_version ? `<span class="muted"> · engine ${esc(docker.server_version)}</span>` : ''}</p>`;
    if (!rows.length) {
        return head + `<p class="muted small">${state === 'connected' ? 'No containers discovered yet. Press Refresh discovery.' : 'Nothing to discover from here. Scanned images above come from pushed or imported reports.'}</p>`;
    }
    return head + `<div class="table-wrap"><table class="data-table"><thead><tr><th>Container</th><th>Image</th><th class="num">Open</th><th></th></tr></thead><tbody>${
        rows.map(a => {
            const acts = [];
            if (isAdmin) acts.push(`<button class="btn btn-sm btn-outline" data-approve="${esc(a.asset_id)}" data-on="${a.approved ? '0' : '1'}">${a.approved ? 'Revoke' : 'Approve scan'}</button>`);
            if (a.approved) acts.push(`<button class="btn btn-sm btn-primary" data-scan="${esc(a.asset_id)}">Scan</button>`);
            return `<tr><td>${esc(a.name)}<div class="muted small">${esc(a.status)}${a.present === false ? ' · not seen lately' : ''}</div></td>
                <td>${esc(a.image_ref)}<div class="mono muted small">${shortId(a.image_id)}</div></td>
                <td class="num">${a.open_findings}</td><td class="actions">${acts.join(' ')}</td></tr>`;
        }).join('')}</tbody></table></div>`;
}

function importBlock() {
    return `<details class="panel disclosure"><summary>Import a scanner report</summary>
        <p class="muted small">For an API without Docker: run the scanner on your machine, then upload its JSON. Imported reports are labelled as imported.</p>
        <pre class="code-block">trivy image --format json -o trivy.json &lt;image&gt;
syft &lt;image&gt; -o syft-json=syft.json
grype sbom:syft.json -o json --file grype.json</pre>
        <div class="toolbar"><select id="vuln-import-kind" aria-label="Report type"><option value="trivy">Trivy</option><option value="syft">Syft SBOM</option><option value="grype">Grype</option></select>
        <input type="file" id="vuln-import-file" accept="application/json,.json" aria-label="Report file">
        <button class="btn btn-sm btn-primary" id="vuln-import-go">Import</button></div></details>`;
}

function notice(msg, cls = 'notice-error') {
    const box = document.getElementById('vuln-jobs');
    if (box) box.innerHTML = `<div class="notice ${cls}">${esc(msg)}</div>`;
}

function bindList(root) {
    const form = root.querySelector('#scan-form');
    if (form) {
        const input = form.querySelector('#scan-images');
        const msg = form.querySelector('#scan-msg');
        form.querySelectorAll('[data-img]').forEach(c => c.onclick = () => { input.value = c.dataset.img; input.focus(); });
        form.onsubmit = async (e) => {
            e.preventDefault();
            const images = input.value.split(',').map(x => x.trim()).filter(Boolean);
            if (!images.length) { msg.innerHTML = '<p class="small text-bad">Type an image name, for example nginx:1.21.</p>'; return; }
            const btn = form.querySelector('#scan-go');
            btn.disabled = true; btn.textContent = 'Starting…';
            try {
                const r = await postJson('/api/vuln/remote-scans', { images });
                msg.innerHTML = `<p class="small text-good">Scan started for ${r.data.images.map(i => `<code>${esc(i)}</code>`).join(', ')}. This page refreshes when the results arrive.</p>`;
                input.value = '';
                toast('Scan started on GitHub Actions', 'success');
                watchRuns(Date.now() + 60000);
            } catch (err) {
                msg.innerHTML = `<p class="small text-bad">${esc(err.message)}</p>`;
            } finally { btn.disabled = false; btn.textContent = 'Scan'; }
        };
        const busy = root.querySelector('#scan-runs .dot-busy');
        if (busy) watchRuns(0);
    }
    root.querySelectorAll('.row-link').forEach(r => {
        r.onclick = (e) => { if (!e.target.closest('a,button')) location.hash = r.dataset.href; };
        r.onkeydown = (e) => { if (e.key === 'Enter') location.hash = r.dataset.href; };
    });
    root.querySelector('#vuln-refresh')?.addEventListener('click', async (e) => {
        e.target.disabled = true; e.target.textContent = 'Discovering…';
        try { await api('/api/vuln/assets?refresh=1'); } catch (err) { notice(err.message); }
        renderVulnPage();
    });
    root.querySelectorAll('[data-approve]').forEach(b => b.onclick = async () => {
        try { await postJson(`/api/vuln/assets/${encodeURIComponent(b.dataset.approve)}/approve`, { approved: b.dataset.on === '1' }); }
        catch (err) { notice(err.message); }
        renderVulnPage();
    });
    root.querySelectorAll('[data-scan]').forEach(b => b.onclick = async () => {
        b.disabled = true; b.textContent = 'Queued…';
        try { await postJson('/api/vuln/scans', { asset_id: b.dataset.scan }); pollJobs(); }
        catch (err) { notice(err.message); b.disabled = false; b.textContent = 'Scan'; }
    });
    root.querySelector('#vuln-import-go')?.addEventListener('click', async () => {
        const file = root.querySelector('#vuln-import-file').files[0];
        if (!file) return notice('Choose a JSON report first.');
        let report;
        try { report = JSON.parse(await file.text()); } catch (_) { return notice('That file is not valid JSON.'); }
        try {
            const r = await postJson('/api/vuln/import', { kind: root.querySelector('#vuln-import-kind').value, report });
            clearImagesCache();
            if (r.data.status === 'completed') {
                toast(`Imported ${r.data.finding_count ?? r.data.package_count ?? 0} ${r.data.scanner === 'syft' ? 'packages' : 'findings'}.`, 'success');
                location.hash = `#/vulnerabilities/${encodeURIComponent(r.data.image_id)}`;
            } else notice(r.data.message || r.data.status, 'notice-warn');
        } catch (err) { notice(err.message); }
    });
}

function pollJobs() {
    const tick = async () => {
        try {
            const r = await api('/api/vuln/scans');
            const jobs = (r.jobs || []).slice(-5).reverse();
            const box = document.getElementById('vuln-jobs');
            if (box) box.innerHTML = jobs.length ? `<section class="panel"><div class="panel-head"><h2>Scan jobs</h2></div><ul class="integrations">${jobs.map(j =>
                `<li><span class="dot ${j.status === 'completed' ? 'dot-on' : 'dot-busy'}"></span><code>${shortId(j.image_id)}</code> ${esc(j.status)}
                <span class="muted small">${(j.runs || []).map(x => `${esc(x.scanner)}: ${esc(x.status)}${x.finding_count != null ? ` (${x.finding_count})` : ''}`).join(' · ')}</span></li>`).join('')}</ul></section>` : '';
            if (jobs.some(j => ['queued', 'running'].includes(j.status))) setTimeout(tick, 3000);
            else { clearImagesCache(); renderVulnPage(); }
        } catch (_) { /* keep the last view */ }
    };
    tick();
}

/* ── One image ─────────────────────────────────────────────────────────── */

async function renderImage(root, imageId) {
    if (view.image !== imageId) view = { image: imageId, sev: 'ALL', q: '', fixOnly: false, page: 0, rows: [], vex: {} };
    root.innerHTML = skeleton(8);
    try {
        const [imgs, f, v] = await Promise.all([getImages(),
            api(`/api/vuln/findings?image_id=${encodeURIComponent(imageId)}`),
            api(`/api/vuln/vex?image_id=${encodeURIComponent(imageId)}`)]);
        const img = imgs.find(i => i.image_id === imageId) || { image_id: imageId, label: imageId.replace('sha256:', '').slice(0, 12), scanners: [], provenance: [], severity: {} };
        view.rows = f.data || [];
        view.total = f.total || view.rows.length;
        view.vex = Object.fromEntries((v.data || []).map(x => [x.finding_id, x]));
        root.innerHTML = `
            <nav class="crumbs" aria-label="Breadcrumb"><a href="#/vulnerabilities">Vulnerabilities</a><span>/</span><span>${esc(img.label)}</span></nav>
            <section class="panel image-head">
                <div>
                    <h2 class="image-title">${esc(img.label)}</h2>
                    <p class="mono muted small">${esc(imageId)}</p>
                    <p class="small">${esc(img.scanners.join(' · ') || 'no completed scans')}${img.last_scan_at ? ` · last scan ${timeAgo(img.last_scan_at)}` : ''}${img.provenance.length ? ` · ${esc(img.provenance.join(', '))}` : ''}</p>
                </div>
                <div class="image-head-side">${sevBar(img.severity, { legend: true })}</div>
            </section>
            <section class="panel">
                <div class="toolbar">
                    <button class="btn btn-primary" id="vuln-investigate">Investigate top findings</button>
                    <button class="btn btn-outline" id="vuln-export">Export OpenVEX (candidates)</button>
                    <span class="muted small">The agent reads evidence and proposes a VEX status. It cannot scan, change or publish anything.</span>
                </div>
                <div id="vuln-case"></div>
            </section>
            <section class="panel">
                <div class="panel-head"><h2>Findings</h2><span class="muted small" id="vuln-count"></span></div>
                <div class="filters">
                    <div class="segmented" role="group" aria-label="Severity filter">${['ALL', ...SEVERITIES].map(s =>
                        `<button data-sev="${s}" aria-pressed="${view.sev === s}">${s === 'ALL' ? 'All' : sevLabel(s)}</button>`).join('')}</div>
                    <input type="search" id="vuln-q" placeholder="Filter by CVE or package" value="${esc(view.q)}" aria-label="Filter findings">
                    <label class="check"><input type="checkbox" id="vuln-fix" ${view.fixOnly ? 'checked' : ''}> Has a fix</label>
                </div>
                <div id="vuln-table"></div>
            </section>`;
        bindImage(root);
        drawTable();
    } catch (e) {
        root.innerHTML = `<nav class="crumbs"><a href="#/vulnerabilities">Vulnerabilities</a></nav>` + errorNotice('Could not load this image.', e);
    }
}

function fixOf(f) { return Object.values(f.observations || {}).map(o => o.fixed_version).find(Boolean); }
function titleOf(f) { return Object.values(f.observations || {}).map(o => o.title).find(Boolean) || ''; }

function filtered() {
    const q = view.q.trim().toLowerCase();
    return view.rows.filter(f => (view.sev === 'ALL' || (f.severity || 'UNKNOWN') === view.sev)
        && (!view.fixOnly || fixOf(f))
        && (!q || f.vuln_id.toLowerCase().includes(q) || (f.component.name || '').toLowerCase().includes(q)
            || (f.aliases || []).some(a => a.toLowerCase().includes(q))));
}

function drawTable() {
    const box = document.getElementById('vuln-table');
    if (!box) return;
    const rows = filtered();
    const pages = Math.max(1, Math.ceil(rows.length / PAGE));
    view.page = Math.min(view.page, pages - 1);
    const slice = rows.slice(view.page * PAGE, (view.page + 1) * PAGE);
    const count = document.getElementById('vuln-count');
    if (count) count.textContent = `${rows.length} of ${view.total}${view.total > view.rows.length ? ` (first ${view.rows.length} loaded)` : ''}`;
    if (!view.rows.length) {
        box.innerHTML = emptyState('No findings stored for this image',
            'A completed scan with zero findings shows here as zero rows. An image that was never scanned has no scan runs.');
        return;
    }
    if (!rows.length) { box.innerHTML = emptyState('Nothing matches these filters'); return; }
    box.innerHTML = `<div class="table-wrap"><table class="data-table findings"><thead><tr>
        <th>Vulnerability</th><th>Component</th><th>Severity</th><th>Fixed in</th><th>Reported by</th><th>VEX</th></tr></thead><tbody>${
        slice.map(f => {
            const a = view.vex[f.finding_id] || f.assessment;
            const bySrc = Object.entries(f.severity_by_source || {});
            const conflict = new Set(bySrc.map(([, v]) => v)).size > 1;
            const st = a ? `<span class="status vex-${esc(a.candidate_status)}">${esc(VEX_LABEL[a.candidate_status] || a.candidate_status)}</span>
                <div class="muted small">${a.review_state === 'reviewed' ? 'reviewed' : 'candidate'}</div>` : '<span class="muted small">not assessed</span>';
            return `<tr>
                <td><code>${esc(f.vuln_id)}</code><div class="muted small clamp">${esc(titleOf(f))}</div></td>
                <td>${esc(f.component.name)} <span class="muted small">${esc(f.component.version)}</span></td>
                <td>${sevChip(f.severity)}${conflict ? `<div class="muted small">${esc(bySrc.map(([k, v]) => `${k}: ${sevLabel(v)}`).join(', '))}</div>` : ''}</td>
                <td class="small">${esc(fixOf(f) || '—')}</td>
                <td class="small">${esc((f.scanner_agreement || []).join(' + '))}</td>
                <td>${st}</td></tr>`;
        }).join('')}</tbody></table></div>
        ${pages > 1 ? `<div class="pager"><button class="btn btn-sm btn-outline" data-page="-1" ${view.page === 0 ? 'disabled' : ''}>Previous</button>
            <span class="small muted">Page ${view.page + 1} of ${pages}</span>
            <button class="btn btn-sm btn-outline" data-page="1" ${view.page >= pages - 1 ? 'disabled' : ''}>Next</button></div>` : ''}`;
    box.querySelectorAll('[data-page]').forEach(b => b.onclick = () => { view.page += Number(b.dataset.page); drawTable(); });
}

function bindImage(root) {
    root.querySelectorAll('[data-sev]').forEach(b => b.onclick = () => {
        view.sev = b.dataset.sev; view.page = 0;
        root.querySelectorAll('[data-sev]').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
        drawTable();
    });
    const q = root.querySelector('#vuln-q');
    q.oninput = () => { view.q = q.value; view.page = 0; drawTable(); };
    root.querySelector('#vuln-fix').onchange = (e) => { view.fixOnly = e.target.checked; view.page = 0; drawTable(); };
    root.querySelector('#vuln-investigate').onclick = async (e) => {
        const box = root.querySelector('#vuln-case');
        e.target.disabled = true;
        box.innerHTML = `<div class="loading-state"><span class="spinner"></span> Investigating the top findings. Advisory lookups send CVE ids only.</div>`;
        try {
            const r = await postJson('/api/vuln/investigations', { image_id: view.image, max_findings: 10 });
            clearImagesCache();
            location.hash = `#/agent/${encodeURIComponent(r.data.case_id)}`;
        } catch (err) {
            box.innerHTML = errorNotice('Investigation failed.', err);
            e.target.disabled = false;
        }
    };
    root.querySelector('#vuln-export').onclick = async () => {
        try {
            const r = await api(`/api/vuln/vex/export?image_id=${encodeURIComponent(view.image)}`);
            if (!r.validation.valid) return toast('Export failed validation: ' + r.validation.errors.join('; '), 'error');
            download(`openvex-candidates-${view.image.replace('sha256:', '').slice(0, 12)}.json`, r.data);
        } catch (err) { toast(err.message, 'error'); }
    };
}
