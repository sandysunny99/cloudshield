/* Cloud posture: policy check of a pasted or live-collected cloud
   configuration, and a public-access check for a storage bucket you own. */

import { API_BASE, esc, cs, signedIn, sevChip, sevBar, emptyState, errorNotice, toast } from './ui.js';

const el = () => document.getElementById('cloud-body');

export function renderCloudPage() {
    const root = el();
    if (!root) return;
    root.innerHTML = `
        <p class="lead">Read-only checks. CloudShield never writes to your cloud account.</p>
        <div class="grid-main">
            <section class="panel">
                <div class="panel-head"><h2>Configuration policy check</h2></div>
                <p class="muted small">Paste a configuration export (sections such as <code>s3_buckets</code>, <code>security_groups</code>, <code>iam_roles</code>, <code>rds_instances</code>), or collect it read-only from the AWS account configured on the API.</p>
                <label class="sr-only" for="cfg-input">Cloud configuration JSON</label>
                <textarea id="cfg-input" class="code-input" rows="9" spellcheck="false" placeholder='{"s3_buckets": [ ... ], "security_groups": [ ... ]}'></textarea>
                <div class="toolbar">
                    <button class="btn btn-primary" id="cfg-run">Check pasted config</button>
                    <button class="btn btn-outline" id="cfg-live">Collect live AWS</button>
                    <span class="muted small" id="cfg-hint">${signedIn() ? '' : 'Live collection needs an analyst sign-in.'}</span>
                </div>
                <div id="cfg-result" aria-live="polite"></div>
            </section>
            <section class="panel">
                <div class="panel-head"><h2>Storage public-access check</h2></div>
                <p class="muted small">Check a bucket you own. Only the bucket name is sent.</p>
                <div class="form-row">
                    <label>Provider<select id="st-provider"><option value="aws">AWS S3</option><option value="gcp">Google Cloud Storage</option><option value="azure">Azure Blob</option></select></label>
                    <label class="grow">Bucket name<input id="st-name" autocomplete="off" placeholder="my-bucket" pattern="[a-z0-9.\\-_]{3,63}"></label>
                </div>
                <div class="toolbar"><button class="btn btn-primary" id="st-run">Check bucket</button></div>
                <div id="st-result" aria-live="polite"></div>
            </section>
        </div>`;
    root.querySelector('#cfg-run').onclick = () => {
        const text = root.querySelector('#cfg-input').value.trim();
        if (!text) return show('#cfg-result', '<div class="notice notice-warn">Paste a configuration first, or use Collect live AWS.</div>');
        let cfg;
        try { cfg = JSON.parse(text); } catch (e) { return show('#cfg-result', errorNotice('That is not valid JSON.', e)); }
        if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) return show('#cfg-result', '<div class="notice notice-warn">The configuration must be a JSON object.</div>');
        runConfig(cfg);
    };
    root.querySelector('#cfg-live').onclick = () => {
        if (!signedIn()) return cs().promptSignIn('Live AWS collection needs an analyst.', () => runConfig(null));
        runConfig(null);
    };
    root.querySelector('#st-run').onclick = runStorage;
}

const show = (sel, html) => { const b = document.querySelector(sel); if (b) b.innerHTML = html; };

async function runConfig(cfg) {
    show('#cfg-result', `<div class="loading-state"><span class="spinner"></span> ${cfg ? 'Checking the configuration…' : 'Collecting from AWS (read-only)…'}</div>`);
    try {
        const res = await cs().authFetch(`${API_BASE}/api/scan/cloud`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: cfg ? JSON.stringify(cfg) : '',
        });
        const json = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(json.message || `Server returned ${res.status}`);
        const v = json.violations || [];
        const counts = {};
        v.forEach(x => { counts[x.severity] = (counts[x.severity] || 0) + 1; });
        const unknown = (json.coverage && json.coverage.unknown) || [];
        show('#cfg-result', `
            <div class="result-head"><strong>${v.length} violation${v.length === 1 ? '' : 's'}</strong> <span class="muted small">engine ${esc(json.engine || '—')}</span></div>
            ${v.length ? sevBar(counts, { legend: true }) : ''}
            ${v.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Severity</th><th>Rule</th><th>Resource</th></tr></thead><tbody>${
                v.map(x => `<tr><td>${sevChip(x.severity)}</td><td>${esc(x.title)}<div class="muted small">${esc(x.message || '')}</div></td><td class="small"><code>${esc(x.resource || '—')}</code></td></tr>`).join('')}</tbody></table></div>`
                : emptyState('No violations in the checked sections', unknown.length ? '' : 'Sections that were not present were not checked.')}
            ${unknown.length ? `<details class="disclosure"><summary>${unknown.length} check(s) could not be decided</summary><ul class="plain-list small">${
                unknown.slice(0, 30).map(u => `<li>${esc(u.check)} · <code>${esc(u.resource)}</code></li>`).join('')}</ul></details>` : ''}`);
    } catch (e) {
        show('#cfg-result', errorNotice('Check failed.', e));
    }
}

async function runStorage() {
    const name = document.getElementById('st-name').value.trim().toLowerCase();
    const provider = document.getElementById('st-provider').value;
    if (!/^[a-z0-9.\-_]{3,63}$/.test(name)) {
        return show('#st-result', '<div class="notice notice-warn">Use 3 to 63 characters: lowercase letters, digits, dots, hyphens or underscores.</div>');
    }
    show('#st-result', '<div class="loading-state"><span class="spinner"></span> Checking…</div>');
    try {
        const res = await fetch(`${API_BASE}/api/storage/check`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ provider, bucket: name }),
        });
        const j = await res.json().catch(() => ({}));
        if (j.error) throw new Error(j.error);
        if (!res.ok) throw new Error(`Server returned ${res.status}`);
        const pub = j.public === true;
        show('#st-result', `<div class="verdict ${pub ? 'verdict-bad' : 'verdict-ok'}">
            <span class="status ${pub ? 'vex-affected' : 'vex-fixed'}">${pub ? 'Public' : 'Not public'}</span>
            <code>${esc(j.bucket || name)}</code> <span class="muted small">${esc((j.provider || provider).toUpperCase())}</span>
            <p class="small">${esc(j.status || '')}</p>${j.demo ? '<p class="small muted">The API returned demo data for this check; treat it as untested.</p>' : ''}</div>`);
        if (pub) toast(`${name} is publicly accessible.`, 'error');
    } catch (e) {
        show('#st-result', errorNotice('Check failed.', e));
    }
}
