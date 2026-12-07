// CloudShield: sign-in, authenticated fetch and the remediation approvals panel.
// Tokens live in sessionStorage only (cleared when the tab closes).

const TOKEN_KEY = 'cs_token';
const USER_KEY = 'cs_user';
let API = '';

const esc = (v) => {
    const d = document.createElement('div');
    d.textContent = v == null ? '' : String(v);
    return d.innerHTML;
};

function currentUser() {
    try { return JSON.parse(sessionStorage.getItem(USER_KEY) || 'null'); } catch { return null; }
}

async function authFetch(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    const tok = sessionStorage.getItem(TOKEN_KEY);
    if (tok) headers['Authorization'] = 'Bearer ' + tok;
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    if (res.status === 401 && tok) signOut();
    return res;
}

function signOut() {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(USER_KEY);
    renderSessionChip();
}

function renderSessionChip() {
    const chip = document.getElementById('cs-session');
    if (!chip) return;
    const u = currentUser();
    chip.innerHTML = u
        ? `<span class="muted">Signed in as</span> ${esc(u.name)} <span class="role-tag">${esc(u.role)}</span> <button class="link-btn" id="cs-signout">Sign out</button>`
        : `<button class="link-btn" id="cs-signin">Sign in</button>`;
    const out = document.getElementById('cs-signout');
    if (out) out.onclick = signOut;
    const inn = document.getElementById('cs-signin');
    if (inn) inn.onclick = () => promptSignIn('Sign in to approve remediation or reveal agent keys.');
}

function promptSignIn(reason, onSuccess) {
    let dlg = document.getElementById('cs-signin-dialog');
    if (!dlg) {
        dlg = document.createElement('dialog');
        dlg.id = 'cs-signin-dialog';
        dlg.className = 'cs-dialog';
        dlg.innerHTML = `
            <form method="dialog" id="cs-signin-form">
                <h2>Sign in</h2>
                <p class="muted" id="cs-signin-reason"></p>
                <label>Username<input name="username" autocomplete="username" required></label>
                <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
                <p class="form-error" id="cs-signin-error" role="alert"></p>
                <div class="dialog-actions">
                    <button type="button" class="btn btn-outline" id="cs-signin-cancel">Cancel</button>
                    <button type="submit" class="btn btn-primary">Sign in</button>
                </div>
            </form>`;
        document.body.appendChild(dlg);
        dlg.querySelector('#cs-signin-cancel').onclick = () => dlg.close();
    }
    dlg.querySelector('#cs-signin-reason').textContent = reason || '';
    dlg.querySelector('#cs-signin-error').textContent = '';
    const form = dlg.querySelector('#cs-signin-form');
    form.onsubmit = async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        try {
            const res = await fetch(`${API}/api/auth/login`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: fd.get('username'), password: fd.get('password') }),
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.message || 'Sign-in failed');
            sessionStorage.setItem(TOKEN_KEY, data.token);
            sessionStorage.setItem(USER_KEY, JSON.stringify(Object.assign({ username: fd.get('username') }, data.user)));
            form.reset();
            dlg.close();
            renderSessionChip();
            if (onSuccess) onSuccess();
            if (!document.getElementById('remediation-panel')?.classList.contains('hidden')) loadRemediation();
            if (!document.getElementById('investigations-panel')?.classList.contains('hidden')) loadInvestigations();
        } catch (err) {
            dlg.querySelector('#cs-signin-error').textContent = err.message;
        }
    };
    if (!dlg.open) dlg.showModal();
}

// ── Remediation approvals panel ─────────────────────────────────────────────

const ACTIONS = {
    s3_bucket: [['s3_block_public_access', 'Block public access'], ['s3_enable_encryption', 'Enable encryption']],
    security_group: [['sg_revoke_world_ingress', 'Remove internet-wide ingress']],
};

const STATUS_LABEL = {
    pending_approval: 'Pending approval', approved: 'Approved', executed: 'Executed',
    verification_failed: 'Verification failed', rolled_back: 'Rolled back', stale: 'Stale', expired: 'Expired',
};

function panelBody() { return document.getElementById('remediation-body'); }

function stateLine(state) {
    if (!state) return '';
    const parts = [];
    if ('public' in state) parts.push(`public: ${state.public}`);
    if (state.encryption) parts.push(`encryption: ${state.encryption.enabled}`);
    if (state.ingress_rules) parts.push(`ingress: ${state.ingress_rules.map(r => `${r.port}/${r.cidr}`).join(', ') || 'none'}`);
    return esc(parts.join(' · '));
}

async function loadRemediation() {
    const body = panelBody();
    if (!body) return;
    if (!currentUser()) {
        body.innerHTML = `<div class="empty-state"><p>Remediation plans need a signed-in analyst or admin.</p>
            <button class="btn btn-primary" id="rem-signin">Sign in</button></div>`;
        body.querySelector('#rem-signin').onclick = () => promptSignIn('Sign in to view remediation plans.');
        return;
    }
    body.innerHTML = '<div class="loading-state">Loading plans…</div>';
    try {
        const [invRes, planRes] = await Promise.all([
            authFetch(`${API}/api/remediation/inventory`),
            authFetch(`${API}/api/remediation/plans`),
        ]);
        if (!invRes.ok || !planRes.ok) throw new Error(`Server returned ${invRes.status}/${planRes.status}`);
        const invJson = await invRes.json();
        const inv = invJson.data || {};
        const plans = (await planRes.json()).data || [];
        renderRemediation(inv, plans, invJson);
    } catch (err) {
        body.innerHTML = `<div class="notice notice-error"><strong>Could not load plans.</strong> ${esc(err.message)}</div>`;
    }
}

function renderRemediation(inv, plans, meta = {}) {
    const user = currentUser();
    const isAdmin = user && user.role === 'admin';
    const rows = Object.entries(inv).map(([key, state]) => {
        const [kind, ...rest] = key.split(':');
        const rid = rest.join(':');
        const opts = (ACTIONS[kind] || []).map(([a, label]) =>
            `<button class="btn btn-sm btn-outline" data-plan="${esc(a)}" data-rid="${esc(rid)}">${esc(label)}</button>`).join(' ');
        return `<tr><td>${esc(kind.replace('_', ' '))}</td><td><code>${esc(rid)}</code></td>
            <td class="mono muted">${stateLine(state)}</td><td class="actions">${opts}</td></tr>`;
    }).join('');

    const planRows = plans.map(p => {
        const btns = [];
        if (isAdmin && p.status === 'pending_approval' && p.created_by !== user.username)
            btns.push(`<button class="btn btn-sm btn-outline" data-act="approve" data-id="${esc(p.id)}">Approve</button>`);
        if (isAdmin && ['pending_approval', 'approved'].includes(p.status))
            btns.push(`<button class="btn btn-sm btn-outline" data-act="dry" data-id="${esc(p.id)}">Dry run</button>`);
        if (isAdmin && p.status === 'approved')
            btns.push(`<button class="btn btn-sm btn-primary" data-act="exec" data-id="${esc(p.id)}">Execute on mock</button>`);
        if (isAdmin && p.status === 'executed')
            btns.push(`<button class="btn btn-sm btn-outline" data-act="rollback" data-id="${esc(p.id)}">Roll back</button>`);
        return `<tr>
            <td><code>${esc(p.id)}</code></td>
            <td>${esc(p.title)}<div class="muted small">${esc(p.target.resource_id)}</div></td>
            <td><span class="status status-${esc(p.status)}">${esc(STATUS_LABEL[p.status] || p.status)}</span></td>
            <td class="small">${esc(p.created_by)}${p.approved_by ? ` → ${esc(p.approved_by)}` : ''}</td>
            <td class="actions">${btns.join(' ') || '<span class="muted small">No action</span>'}</td></tr>`;
    }).join('');

    panelBody().innerHTML = `
        <div class="notice">Changes apply only to an in-memory copy of the last live AWS collection. CloudShield has no cloud write access.
            A plan needs approval from an admin other than its author, and real execution re-checks that the resource has not changed.</div>
        <h3 class="sub-title">Rehearsal copy of live inventory</h3>
        <p class="muted small">${meta.source === 'not_connected'
            ? 'AWS not connected: no live collection yet. Run a live AWS scan (Cloud Security) to load resources.'
            : `Collected read-only at ${esc(meta.collected_at || '')}`}</p>
        <table class="data-table"><thead><tr><th>Type</th><th>Resource</th><th>Current state</th><th></th></tr></thead>
            <tbody>${rows || '<tr><td colspan="4" class="muted">No resources collected.</td></tr>'}</tbody></table>
        <h3 class="sub-title">Plans</h3>
        <table class="data-table"><thead><tr><th>Plan</th><th>Change</th><th>Status</th><th>Author → approver</th><th></th></tr></thead>
            <tbody>${planRows || '<tr><td colspan="5" class="muted">No plans yet. Pick a change above to draft one.</td></tr>'}</tbody></table>
        <pre class="result-box" id="rem-result" hidden></pre>`;

    panelBody().querySelectorAll('[data-plan]').forEach(b => b.onclick = () =>
        remCall(`${API}/api/remediation/plans`, { action: b.dataset.plan, resource_id: b.dataset.rid }));
    panelBody().querySelectorAll('[data-act]').forEach(b => b.onclick = () => {
        const id = b.dataset.id;
        const map = {
            approve: [`${API}/api/remediation/plans/${id}/approve`, {}],
            dry: [`${API}/api/remediation/plans/${id}/execute`, { dry_run: true }],
            exec: [`${API}/api/remediation/plans/${id}/execute`, { dry_run: false }],
            rollback: [`${API}/api/remediation/plans/${id}/rollback`, {}],
        };
        if (b.dataset.act === 'exec' && !confirmExec()) return;
        remCall(...map[b.dataset.act]);
    });
}

function confirmExec() {
    return window.confirm('Apply this approved plan to the mock inventory?');
}

async function remCall(url, payload) {
    const res = await authFetch(url, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    await loadRemediation();
    const box = document.getElementById('rem-result');
    if (box) {
        box.hidden = false;
        box.textContent = res.ok ? JSON.stringify(data.data, null, 2) : `Error ${res.status}: ${data.message || ''}`;
        box.classList.toggle('is-error', !res.ok);
    }
}

// ── Investigations (agent) panel ────────────────────────────────────────────

const PRIO_CLASS = { P1: 'status-stale', P2: 'status-approved', P3: '' };

async function loadInvestigations(runSample = false) {
    const body = document.getElementById('investigations-body');
    if (!body) return;
    if (!currentUser()) {
        body.innerHTML = `<div class="empty-state"><p>Investigations need a signed-in analyst or admin.</p>
            <button class="btn btn-primary" id="inv-signin">Sign in</button></div>`;
        body.querySelector('#inv-signin').onclick = () => promptSignIn('Sign in to run investigations.', () => loadInvestigations());
        return;
    }
    body.innerHTML = `<div class="loading-state">${runSample ? 'Investigating…' : 'Loading…'}</div>`;
    try {
        let latest;
        if (runSample) {
            const r = await authFetch(`${API}/api/investigations`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ objective: 'Assess the last live AWS collection' }),
            });
            if (r.status === 409) {
                const j = await r.json().catch(() => ({}));
                body.innerHTML = `<div class="notice">${esc(j.message || 'No live data to investigate yet.')}</div>`;
                return;
            }
            if (!r.ok) throw new Error(`Server returned ${r.status}`);
            latest = (await r.json()).data;
        } else {
            const r = await authFetch(`${API}/api/investigations`);
            if (!r.ok) throw new Error(`Server returned ${r.status}`);
            latest = ((await r.json()).data || [])[0];
        }
        const integ = await authFetch(`${API}/api/integrations/status`).then(r => r.ok ? r.json() : null).catch(() => null);
        renderInvestigation(latest, integ && integ.data);
    } catch (err) {
        body.innerHTML = `<div class="notice notice-error"><strong>Could not load investigations.</strong> ${esc(err.message)}</div>`;
    }
}

function renderIntegrations(st) {
    if (!st) return '';
    const row = (name, ok, extra) => `<li><span class="dot ${ok ? 'dot-on' : ''}"></span>${esc(name)}
        <span class="muted small">${ok ? 'configured' : 'not configured'}${extra ? ' · ' + esc(extra) : ''}</span></li>`;
    return `<ul class="integrations">
        ${row('LLM narrative', st.llm.configured, st.llm.provider ? `${st.llm.provider} ${st.llm.model}` : '')}
        ${row('MetaDefender', st.metadefender.configured)}
        ${row('VirusTotal', st.virustotal.configured)}
        ${row('Cloudflare', st.cloudflare.configured, `mode ${st.cloudflare.mode}`)}
        ${row('Wazuh Cloud', st.wazuh_cloud.configured, 'console API, no alerts')}
    </ul>`;
}

function renderInvestigation(c, integ) {
    const body = document.getElementById('investigations-body');
    const head = `<div class="inv-toolbar">
            <button class="btn btn-primary" id="inv-run">Investigate last live AWS collection</button>
            <span class="muted small">Read-only tools. The agent can draft fixes but cannot approve or apply them.</span>
        </div>${renderIntegrations(integ)}`;
    if (!c) {
        body.innerHTML = head + '<div class="empty-state"><p>No investigations yet.</p></div>';
    } else {
        const steps = c.timeline.map(t => `<li>
            <div class="tl-head"><span class="role-tag">${esc(t.agent)}</span> <code>${esc(t.decision)}</code>
                ${t.tool_call ? `<span class="muted small">#${t.tool_call.seq} · ${t.tool_call.effect} · ${t.tool_call.ms} ms</span>` : ''}</div>
            <div class="small">${esc(t.rationale)}</div>
            ${t.observation ? `<div class="mono muted">${esc(JSON.stringify(t.observation))}</div>` : ''}
        </li>`).join('');
        const findings = c.findings.slice(0, 15).map(f => `<tr>
            <td><span class="status ${PRIO_CLASS[f.priority] || ''}">${esc(f.priority)}</span></td>
            <td>${esc(f.title)}<div class="muted small">${esc(f.resource)}</div></td>
            <td>${esc(f.severity)}</td>
            <td class="small">${esc((f.priority_reasons || []).join(', '))}</td>
            <td class="small">${esc(f.exposure || '—')}</td></tr>`).join('');
        const plans = c.plans.map(p => `<li><code>${esc(p.id)}</code> ${esc(p.title)} · ${esc(p.resource_id)} · <span class="status">${esc(p.status)}</span></li>`).join('');
        const s = c.summary;
        body.innerHTML = head + `
            <div class="inv-summary">
                <div><div class="muted small">Case</div><code>${esc(c.id)}</code></div>
                <div><div class="muted small">Stopped because</div>${esc(c.stop_reason.replace('_', ' '))}</div>
                <div><div class="muted small">Findings</div>${s.findings} <span class="muted small">(${s.p1} P1, ${s.p2} P2)</span></div>
                <div><div class="muted small">Tool calls</div>${c.tool_calls}</div>
                <div><div class="muted small">Coverage</div>${s.coverage_complete ? 'complete' : 'has gaps'}</div>
            </div>
            <div class="inv-grid">
                <div><h3 class="sub-title">Timeline</h3><ol class="timeline">${steps}</ol></div>
                <div>
                    <h3 class="sub-title">Prioritised findings</h3>
                    <table class="data-table"><thead><tr><th>Priority</th><th>Finding</th><th>Severity</th><th>Reasons</th><th>State</th></tr></thead>
                        <tbody>${findings || '<tr><td colspan="5" class="muted">No findings.</td></tr>'}</tbody></table>
                    <h3 class="sub-title">Drafted fixes (need approval)</h3>
                    ${plans ? `<ul class="plain-list">${plans}</ul><button class="btn btn-sm btn-outline" id="inv-open-rem">Review in Remediation</button>`
                            : '<p class="muted small">None drafted.</p>'}
                </div>
            </div>
            <p class="muted small">Evidence hash ${esc(c.evidence_hash)} · planner: ${esc(c.planner)}${c.intel && c.intel.fixture ? ' · KEV data is a synthetic fixture' : ''}</p>`;
        body.querySelector('#inv-open-rem')?.addEventListener('click', openRemediation);
    }
    body.querySelector('#inv-run').onclick = () => loadInvestigations(true);
}

function openInvestigations() {
    document.querySelectorAll('.section').forEach(s => s.classList.add('hidden'));
    document.getElementById('investigations-panel')?.classList.remove('hidden');
    loadInvestigations();
}

function openRemediation() {
    document.querySelectorAll('.section').forEach(s => s.classList.add('hidden'));
    document.getElementById('remediation-panel')?.classList.remove('hidden');
    loadRemediation();
}

let backendDownShown = false;
function reportBackendDown(err) {
    // One clear notice instead of an error toast every 5 seconds.
    const el = document.getElementById('sb-system-status');
    if (el) el.textContent = 'Backend unreachable';
    if (backendDownShown) return;
    backendDownShown = true;
    const bar = document.createElement('div');
    bar.className = 'notice notice-error';
    bar.innerHTML = `<strong>Can't reach the CloudShield API at ${esc(API)}.</strong>
        It may be waking up (Render's free tier takes about a minute), not deployed, or not allowing this site's address (CORS).
        Live data appears once it responds.`;
    document.getElementById('dashboard-main')?.prepend(bar);
    console.warn('CloudShield API unreachable', err);
}

export function initSecureUI(apiBase) {
    API = apiBase;
    window.CS = { authFetch, promptSignIn, signOut, currentUser, openRemediation, openInvestigations, reportBackendDown };
    const start = () => {
        renderSessionChip();
        document.getElementById('btn-remediation-panel')?.addEventListener('click', openRemediation);
        document.getElementById('btn-investigations-panel')?.addEventListener('click', openInvestigations);
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
}
