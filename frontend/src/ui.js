/* Shared helpers: API base, authenticated JSON calls, escaping, small render pieces. */

export const API_BASE = import.meta.env.VITE_API_URL ||
    (/localhost|127\.0\.0\.1/.test(window.location.origin) ? 'http://localhost:5000' : 'https://cloudshield-tya3.onrender.com');

export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const shortId = (id) => esc(String(id || '').replace('sha256:', '').slice(0, 12));
export const cs = () => window.CS;
export const signedIn = () => !!(window.CS && window.CS.currentUser());
export const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

export async function api(path, opts = {}) {
    const res = await cs().authFetch(`${API_BASE}${path}`, opts);
    const json = await res.json().catch(() => ({}));
    if (!res.ok) {
        const e = new Error(json.message || `Server returned ${res.status}`);
        e.status = res.status; e.body = json;
        throw e;
    }
    return json;
}

export const postJson = (path, payload) => api(path, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload ?? {}),
});

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'CONFLICT', 'UNKNOWN'];
const SEV_LABEL = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', CONFLICT: 'Conflict', UNKNOWN: 'Unknown', NEGLIGIBLE: 'Negligible' };
export const sevLabel = (s) => SEV_LABEL[String(s || 'UNKNOWN').toUpperCase()] || s;
export const sevChip = (s) => {
    const k = String(s || 'UNKNOWN').toUpperCase();
    return `<span class="sev sev-${esc(k.toLowerCase())}">${esc(sevLabel(k))}</span>`;
};

/* Stacked severity bar. counts: {CRITICAL: n, ...}. */
export function sevBar(counts, { legend = false } = {}) {
    const total = Object.values(counts || {}).reduce((a, b) => a + b, 0);
    if (!total) return `<div class="sevbar sevbar-empty" aria-label="No open findings"></div>`;
    const parts = SEVERITIES.filter(k => counts[k]).map(k =>
        `<span class="sevbar-part sev-bg-${k.toLowerCase()}" style="--w:${(counts[k] / total * 100).toFixed(2)}%" title="${sevLabel(k)}: ${counts[k]}"></span>`).join('');
    const leg = legend ? `<ul class="legend">${SEVERITIES.filter(k => counts[k]).map(k =>
        `<li><span class="swatch sev-bg-${k.toLowerCase()}"></span>${sevLabel(k)} <strong>${counts[k]}</strong></li>`).join('')}</ul>` : '';
    return `<div class="sevbar" role="img" aria-label="${SEVERITIES.filter(k => counts[k]).map(k => `${sevLabel(k)} ${counts[k]}`).join(', ')}">${parts}</div>${leg}`;
}

export function timeAgo(iso) {
    if (!iso) return '—';
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return esc(iso);
    const s = Math.round((Date.now() - t) / 1000);
    if (s < 60) return 'just now';
    const m = Math.round(s / 60); if (m < 60) return `${m} min ago`;
    const h = Math.round(m / 60); if (h < 48) return `${h} h ago`;
    return new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
}
export const fullTime = (iso) => iso ? esc(new Date(iso).toLocaleString()) : '';

export const skeleton = (rows = 3) => `<div class="skeleton" aria-busy="true" aria-label="Loading">${'<div class="sk-line"></div>'.repeat(rows)}</div>`;

export const emptyState = (title, text = '', action = '') =>
    `<div class="empty-state"><p class="empty-title">${esc(title)}</p>${text ? `<p class="muted">${text}</p>` : ''}${action}</div>`;

export const errorNotice = (title, err) =>
    `<div class="notice notice-error" role="alert"><strong>${esc(title)}</strong> ${esc(err && err.message ? err.message : err || '')}</div>`;

export function signInPrompt(el, what, after) {
    el.innerHTML = emptyState(`Sign in to see ${what}`,
        'Scan results and the agent need an analyst or admin account. Your token stays in this tab only.',
        '<button class="btn btn-primary" data-signin>Sign in</button>');
    el.querySelector('[data-signin]').onclick = () => cs().promptSignIn(`Sign in to see ${what}.`, after);
}

/* Count a number up from 0. Respects reduced motion. */
export function countUp(root = document) {
    root.querySelectorAll('[data-count]').forEach(el => {
        const target = Number(el.dataset.count);
        if (!Number.isFinite(target) || reducedMotion() || target === 0) { el.textContent = String(el.dataset.count); return; }
        const start = performance.now(), dur = 600;
        const step = (now) => {
            const p = Math.min(1, (now - start) / dur);
            el.textContent = String(Math.round(target * (1 - Math.pow(1 - p, 3))));
            if (p < 1) requestAnimationFrame(step);
        };
        requestAnimationFrame(step);
    });
}

export function toast(message, type = 'info') {
    const box = document.getElementById('toast-container');
    if (!box) return;
    const t = document.createElement('div');
    t.className = `toast toast-${type}`;
    t.setAttribute('role', type === 'error' ? 'alert' : 'status');
    t.textContent = message;
    box.appendChild(t);
    setTimeout(() => { t.classList.add('toast-out'); setTimeout(() => t.remove(), 250); }, 4000);
}

export function download(name, data) {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/* Images list is used by several pages; cache it briefly. */
let imagesCache = { at: 0, data: null };
export async function getImages(force = false) {
    if (!force && imagesCache.data && Date.now() - imagesCache.at < 15000) return imagesCache.data;
    const r = await api('/api/vuln/images');
    imagesCache = { at: Date.now(), data: r.data || [] };
    return imagesCache.data;
}
export const clearImagesCache = () => { imagesCache = { at: 0, data: null }; };
