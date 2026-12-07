/* Container vulnerabilities: discovery, scans, findings, investigation and VEX.
   Shows only what the backend collected. Every empty or missing state is said
   plainly (Docker not connected, scanner not installed, not scanned yet). */

let API = '';
let selectedImage = null;
let pollTimer = null;

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const short = (id) => esc(String(id || '').replace('sha256:', '').slice(0, 12));
const body = () => document.getElementById('vuln-body');
const cs = () => window.CS;

const DOCKER_TEXT = {
    connected: 'Docker connected',
    not_connected: 'Docker not connected: the backend host cannot reach a Docker engine.',
    cli_missing: 'Docker not connected: the Docker CLI is not installed on the backend host.',
    partial: 'Docker reachable, but listing containers failed.',
};
const VEX_CLASS = { affected: 'status-pending_approval', under_investigation: 'status-approved', fixed: 'status-executed', not_affected: 'status-rolled_back' };

async function api(path, opts = {}) {
    const res = await cs().authFetch(`${API}${path}`, opts);
    const json = await res.json().catch(() => ({}));
    if (!res.ok) { const e = new Error(json.message || `Server returned ${res.status}`); e.status = res.status; e.body = json; throw e; }
    return json;
}

function toolRow(name, t) {
    if (!t || !t.installed) return `<li><span class="dot"></span>${esc(name)} <span class="muted small">not installed on the backend host</span></li>`;
    const db = t.db ? (t.db.stale ? ' · database stale or unknown age' : ' · database current') : '';
    return `<li><span class="dot dot-on"></span>${esc(name)} <span class="muted small">${esc(t.version || 'version unknown')}${db}</span></li>`;
}

function statusBlock(st) {
    const d = st.docker || {};
    const kev = st.kev || {};
    const kevText = !kev.available ? 'not downloaded (unavailable)' : `${kev.count} entries${kev.stale ? ', stale' : ''}${kev.fixture ? ', TEST FIXTURE' : ''}`;
    return `<div class="inv-summary">
        <div><div class="muted small">Docker</div>${esc(DOCKER_TEXT[d.state] || d.state)}${d.server_version ? ` <span class="muted small">engine ${esc(d.server_version)} · ${esc(d.context || '')}</span>` : ''}</div>
        <div><div class="muted small">Assets</div>${st.counts.assets}</div>
        <div><div class="muted small">Scan runs</div>${st.counts.scan_runs}</div>
        <div><div class="muted small">Open findings</div>${st.counts.open_findings}</div>
    </div>
    <ul class="integrations">${toolRow('Trivy', st.scanners.trivy)}${toolRow('Syft', st.scanners.syft)}${toolRow('Grype', st.scanners.grype)}
        <li><span class="dot ${kev.available ? 'dot-on' : ''}"></span>CISA KEV <span class="muted small">${esc(kevText)}</span></li></ul>`;
}

function assetsTable(rows, docker) {
    const user = cs().currentUser();
    const isAdmin = user && user.role === 'admin';
    if (!rows.length) {
        const why = docker && docker.state !== 'connected'
            ? esc(DOCKER_TEXT[docker.state] || 'Docker not connected.') + ' Run the backend on a host with Docker, or import scanner reports below.'
            : 'No containers discovered yet. Press Refresh discovery.';
        return `<div class="empty-state"><p>${why}</p></div>`;
    }
    return `<table class="data-table"><thead><tr><th>Container</th><th>Image</th><th>Runtime</th><th>Findings</th><th></th></tr></thead><tbody>${
        rows.map(a => {
            const rt = a.runtime || {};
            const flags = [rt.privileged ? 'privileged' : '', rt.readonly_rootfs ? 'read-only root' : '',
                (rt.published_ports || []).length ? `${rt.published_ports.length} published port(s)` : '',
                rt.user ? `user ${rt.user}` : 'user not set (root)'].filter(Boolean).join(' · ');
            const acts = [];
            if (isAdmin) acts.push(`<button class="btn btn-sm btn-outline" data-approve="${esc(a.asset_id)}" data-on="${a.approved ? '0' : '1'}">${a.approved ? 'Revoke approval' : 'Approve for scanning'}</button>`);
            if (a.approved) acts.push(`<button class="btn btn-sm btn-primary" data-scan="${esc(a.asset_id)}">Scan</button>`);
            acts.push(`<button class="btn btn-sm btn-outline" data-image="${esc(a.image_id)}">Findings</button>`);
            return `<tr><td>${esc(a.name)}<div class="muted small">${esc(a.status)}${a.present === false ? ' · not seen in last discovery' : ''}</div></td>
                <td>${esc(a.image_ref)}<div class="mono muted">${short(a.image_id)}${(a.image?.repo_digests || []).length ? '' : ' · local image, no registry digest'}</div></td>
                <td class="small">${esc(flags)}</td><td>${a.open_findings}</td><td class="actions">${acts.join(' ')}</td></tr>`;
        }).join('')}</tbody></table>`;
}

function importBlock() {
    return `<details class="vuln-import"><summary>Import a scanner report</summary>
        <p class="muted small">For a backend without Docker (for example Render): run the scanner on your machine, then upload its JSON here. Imported reports are labelled as imported.</p>
        <pre class="mono muted">trivy image --format json -o trivy.json &lt;image&gt;
syft &lt;image&gt; -o syft-json=syft.json
grype sbom:syft.json -o json --file grype.json</pre>
        <div class="inv-toolbar"><select id="vuln-import-kind"><option value="trivy">Trivy</option><option value="syft">Syft SBOM</option><option value="grype">Grype</option></select>
        <input type="file" id="vuln-import-file" accept="application/json,.json">
        <button class="btn btn-sm btn-primary" id="vuln-import-go">Import</button></div></details>`;
}

function findingsBlock(image, rows, vexRows) {
    if (!image) return '';
    const byFinding = Object.fromEntries((vexRows || []).map(v => [v.finding_id, v]));
    const tr = rows.slice(0, 200).map(f => {
        const a = byFinding[f.finding_id] || f.assessment;
        const sev = Object.entries(f.severity_by_source || {}).map(([k, v]) => `${k}: ${v}`).join(', ');
        const fix = Object.values(f.observations || {}).map(o => o.fixed_version).find(Boolean);
        const st = a ? `<span class="status ${VEX_CLASS[a.candidate_status] || ''}">${esc(a.candidate_status.replace('_', ' '))}</span>${a.review_state === 'reviewed' ? ' <span class="muted small">reviewed</span>' : ' <span class="muted small">candidate</span>'}` : '<span class="muted small">not assessed</span>';
        const notes = a ? esc([...(a.conflicts || []), ...(a.gaps || [])].slice(0, 2).join('; ')) : '';
        return `<tr><td><code>${esc(f.vuln_id)}</code></td><td>${esc(f.component.name)} <span class="muted small">${esc(f.component.version)}</span></td>
            <td class="small">${esc(sev)}</td><td class="small">${esc(fix || '—')}</td><td class="small">${esc((f.scanner_agreement || []).join(' + '))}</td>
            <td>${st}<div class="muted small">${notes}</div></td></tr>`;
    }).join('');
    return `<h3 class="sub-title">Findings for image <code>${short(image)}</code></h3>
        <div class="inv-toolbar">
            <button class="btn btn-primary" id="vuln-investigate">Investigate top findings</button>
            <button class="btn btn-outline" id="vuln-export">Export OpenVEX (candidates)</button>
            <span class="muted small">Agents read evidence and propose a VEX status. They cannot scan, change or publish anything.</span>
        </div>
        <div id="vuln-case"></div>
        <table class="data-table"><thead><tr><th>Vulnerability</th><th>Component</th><th>Severity by source</th><th>Fixed in</th><th>Reported by</th><th>VEX</th></tr></thead>
        <tbody>${tr || '<tr><td colspan="6" class="muted">No findings stored for this image. A completed scan with zero findings shows here as zero rows; an image that was never scanned has no scan runs.</td></tr>'}</tbody></table>`;
}

function caseBlock(c) {
    const steps = (c.trace || []).filter(e => ['route', 'tool_call', 'tool_denied', 'assessment', 'incident'].includes(e.kind)).slice(0, 60).map(e =>
        `<li><div class="tl-head"><span class="role-tag">${esc(e.actor)}</span> <code>${esc(e.kind === 'route' ? `→ ${e.chose}` : e.tool || e.status || e.kind)}</code>
            ${e.planner ? `<span class="muted small">${esc(e.planner)}</span>` : ''}${e.finding ? ` <span class="muted small">${esc(e.finding)}</span>` : ''}</div>
            ${e.rationale ? `<div class="small">${esc(e.rationale)}</div>` : ''}</li>`).join('');
    const v = c.vex_candidates || {};
    return `<div class="inv-summary">
            <div><div class="muted small">Case</div><code>${esc(c.case_id)}</code></div>
            <div><div class="muted small">Stopped because</div>${esc((c.stop_reason || '').replace(/_/g, ' '))}</div>
            <div><div class="muted small">Planner</div>${esc((c.planner_used || []).join(', ') || '—')}</div>
            <div><div class="muted small">Assessed</div>${c.findings_assessed}/${c.findings_selected}</div>
            <div><div class="muted small">VEX candidates</div>${v.affected || 0} affected · ${v.under_investigation || 0} under investigation</div>
            <div><div class="muted small">Trace</div>${c.trace_integrity ? (c.trace_integrity.intact ? 'hash chain intact' : 'BROKEN') : `${(c.trace || []).length} events`}</div>
        </div>
        ${c.denials?.length ? `<div class="notice notice-warn">${c.denials.length} tool call(s) denied by policy.</div>` : ''}
        <details><summary>Decision trace</summary><ol class="timeline">${steps}</ol></details>`;
}

async function render() {
    const el = body();
    if (!el) return;
    if (!cs().currentUser()) {
        el.innerHTML = `<div class="empty-state"><p>Container vulnerabilities need a signed-in analyst or admin.</p><button class="btn btn-primary" id="vuln-signin">Sign in</button></div>`;
        el.querySelector('#vuln-signin').onclick = () => cs().promptSignIn('Sign in to see container vulnerabilities.', () => render());
        return;
    }
    el.innerHTML = '<div class="loading-state">Loading…</div>';
    try {
        const [st, assets] = await Promise.all([api('/api/vuln/status'), api('/api/vuln/assets')]);
        window.CS_VULN_SUMMARY = { assets: st.data.counts.assets, findings: st.data.counts.open_findings, docker: st.data.docker.state };
        window.updateStatusBar && window.updateStatusBar();
        let findingsHtml = '';
        if (selectedImage) {
            const [f, v] = await Promise.all([api(`/api/vuln/findings?image_id=${encodeURIComponent(selectedImage)}`),
                api(`/api/vuln/vex?image_id=${encodeURIComponent(selectedImage)}`)]);
            findingsHtml = findingsBlock(selectedImage, f.data, v.data);
        }
        const images = [...new Set(assets.data.map(a => a.image_id))];
        el.innerHTML = `${statusBlock(st.data)}
            <div class="inv-toolbar"><button class="btn btn-outline" id="vuln-refresh">Refresh discovery</button>
                <span class="muted small">Read-only: lists containers and inspects them. Nothing is started, stopped or pulled.</span></div>
            <h3 class="sub-title">Discovered containers</h3>${assetsTable(assets.data, assets.docker)}
            <div id="vuln-jobs"></div>
            ${importBlock()}
            ${findingsHtml}`;
        bind(el);
    } catch (e) {
        el.innerHTML = `<div class="notice notice-error"><strong>Could not load.</strong> ${esc(e.message)}</div>`;
    }
}

function bind(el) {
    el.querySelector('#vuln-refresh')?.addEventListener('click', async () => {
        const b = el.querySelector('#vuln-refresh'); b.disabled = true; b.textContent = 'Discovering…';
        try { await api('/api/vuln/assets?refresh=1'); } catch (e) { alertBox(e.message); }
        render();
    });
    el.querySelectorAll('[data-approve]').forEach(b => b.addEventListener('click', async () => {
        try { await api(`/api/vuln/assets/${encodeURIComponent(b.dataset.approve)}/approve`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ approved: b.dataset.on === '1' }) }); }
        catch (e) { alertBox(e.message); }
        render();
    }));
    el.querySelectorAll('[data-scan]').forEach(b => b.addEventListener('click', async () => {
        b.disabled = true; b.textContent = 'Queued…';
        try { await api('/api/vuln/scans', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ asset_id: b.dataset.scan }) }); pollJobs(); }
        catch (e) { alertBox(e.message); b.disabled = false; b.textContent = 'Scan'; }
    }));
    el.querySelectorAll('[data-image]').forEach(b => b.addEventListener('click', () => { selectedImage = b.dataset.image; render(); }));
    el.querySelector('#vuln-import-go')?.addEventListener('click', async () => {
        const file = el.querySelector('#vuln-import-file').files[0];
        if (!file) return alertBox('Choose a JSON report first.');
        let report;
        try { report = JSON.parse(await file.text()); } catch (_) { return alertBox('That file is not valid JSON.'); }
        try {
            const r = await api('/api/vuln/import', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind: el.querySelector('#vuln-import-kind').value, report }) });
            selectedImage = r.data.image_id;
            alertBox(r.data.status === 'completed' ? `Imported: ${r.data.finding_count ?? r.data.package_count ?? 0} ${r.data.scanner === 'syft' ? 'packages' : 'findings'} for image ${short(r.data.image_id)}.` : r.data.message, r.data.status === 'completed' ? '' : 'notice-warn');
        } catch (e) { return alertBox(e.message); }
        render();
    });
    el.querySelector('#vuln-investigate')?.addEventListener('click', async () => {
        const box = el.querySelector('#vuln-case');
        box.innerHTML = '<div class="loading-state">Investigating… (public advisory lookups by CVE id only)</div>';
        try {
            const r = await api('/api/vuln/investigations', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ image_id: selectedImage, max_findings: 10 }) });
            const full = await api(`/api/vuln/investigations/${encodeURIComponent(r.data.case_id)}`);
            await render();
            const again = body().querySelector('#vuln-case');
            if (again) again.innerHTML = caseBlock(full.data);
        } catch (e) { box.innerHTML = `<div class="notice notice-error">${esc(e.message)}</div>`; }
    });
    el.querySelector('#vuln-export')?.addEventListener('click', async () => {
        try {
            const r = await api(`/api/vuln/vex/export?image_id=${encodeURIComponent(selectedImage)}`);
            if (!r.validation.valid) return alertBox('Export failed validation: ' + r.validation.errors.join('; '));
            const blob = new Blob([JSON.stringify(r.data, null, 2)], { type: 'application/json' });
            const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
            a.download = `openvex-candidates-${short(selectedImage)}.json`; a.click(); URL.revokeObjectURL(a.href);
        } catch (e) { alertBox(e.message); }
    });
}

function alertBox(msg, cls = 'notice-error') {
    const el = document.getElementById('vuln-jobs');
    if (el) el.innerHTML = `<div class="notice ${cls}">${esc(msg)}</div>`;
}

function pollJobs() {
    clearTimeout(pollTimer);
    const tick = async () => {
        try {
            const r = await api('/api/vuln/scans');
            const jobs = (r.jobs || []).slice(-5).reverse();
            const el = document.getElementById('vuln-jobs');
            if (el) el.innerHTML = jobs.length ? `<h3 class="sub-title">Scan jobs</h3><ul class="integrations">${jobs.map(j =>
                `<li><span class="dot ${j.status === 'completed' ? 'dot-on' : ''}"></span><code>${short(j.image_id)}</code> ${esc(j.status)}
                <span class="muted small">${(j.runs || []).map(x => `${esc(x.scanner)}: ${esc(x.status)}${x.finding_count != null ? ` (${x.finding_count})` : ''}`).join(' · ')}</span></li>`).join('')}</ul>` : '';
            if (jobs.some(j => ['queued', 'running'].includes(j.status))) pollTimer = setTimeout(tick, 3000);
            else render();
        } catch (_) { /* keep the last view */ }
    };
    tick();
}

export function openVulnerabilities() {
    document.querySelectorAll('.section').forEach(s => s.classList.add('hidden'));
    document.getElementById('vuln-panel')?.classList.remove('hidden');
    render();
}

export function initVulnUI(apiBase) {
    API = apiBase;
    const start = () => document.getElementById('btn-vuln-panel')?.addEventListener('click', openVulnerabilities);
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
}
