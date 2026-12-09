/* CloudShield app shell: routing, theme, API status. */

import '@fontsource/ibm-plex-sans/latin-400.css';
import '@fontsource/ibm-plex-sans/latin-500.css';
import '@fontsource/ibm-plex-sans/latin-600.css';
import '@fontsource/ibm-plex-mono/latin-400.css';
import '@fontsource/ibm-plex-mono/latin-500.css';

import { initSecureUI } from './secure.js';
import { API_BASE, clearImagesCache } from './ui.js';
import { renderOverview } from './overview.js';
import { renderVulnPage } from './vuln.js';
import { renderAgentPage, stopPlayer } from './agent.js';
import { renderCloudPage } from './cloud.js';
import { renderAtlas, stopAtlas } from './atlas.js';
import { renderObservatory } from './observatory.js';

initSecureUI(API_BASE);

const ROUTES = {
    overview: { title: 'Overview', render: renderOverview },
    atlas: { title: 'Vulnerability atlas', render: renderAtlas },
    observatory: { title: 'CVE observatory', render: renderObservatory },
    vulnerabilities: { title: 'Vulnerabilities', render: renderVulnPage },
    agent: { title: 'Agent investigations', render: renderAgentPage },
    cloud: { title: 'Cloud posture', render: renderCloudPage },
    'cloud-investigation': { title: 'Cloud investigation', render: () => window.CS.loadInvestigations() },
    remediation: { title: 'Remediation', render: () => window.CS.loadRemediation() },
};

function route() {
    const [name, ...params] = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
    const key = ROUTES[name] ? name : 'overview';
    if (key !== 'agent') stopPlayer();
    if (key !== 'atlas') stopAtlas();
    document.querySelectorAll('.page').forEach(p => { p.hidden = p.dataset.page !== key; });
    document.querySelectorAll('[data-route]').forEach(a => {
        if (a.dataset.route === key) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    });
    document.getElementById('page-title').textContent = ROUTES[key].title;
    document.title = `${ROUTES[key].title} · Agentic CloudShield`;
    closeNav();
    const page = document.querySelector(`.page[data-page="${key}"]`);
    page.classList.remove('page-enter');
    void page.offsetWidth; // restart the entrance transition
    page.classList.add('page-enter');
    ROUTES[key].render(params);
}

/* Theme: light, dark, or follow the system. Stored per browser. */
const THEME_KEY = 'cs_theme';
function applyTheme(t) {
    const sys = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    document.documentElement.dataset.theme = t === 'system' || !t ? sys : t;
    const btn = document.getElementById('theme-btn');
    if (btn) {
        const cur = document.documentElement.dataset.theme;
        btn.setAttribute('aria-label', cur === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
        btn.title = btn.getAttribute('aria-label');
    }
}
function toggleTheme() {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem(THEME_KEY, next); } catch (_) { /* private mode */ }
    document.documentElement.classList.add('theme-switching');
    applyTheme(next);
    setTimeout(() => document.documentElement.classList.remove('theme-switching'), 300);
}

/* API status pill. Render's free plan sleeps, so "waking" is a normal state. */
let firstCheck = true;
async function checkApi() {
    const pill = document.getElementById('api-status');
    const ctl = new AbortController();
    const slow = setTimeout(() => { if (pill.dataset.state !== 'up') { pill.textContent = 'API waking up'; pill.dataset.state = 'waking'; } }, 4000);
    const stop = setTimeout(() => ctl.abort(), 75000);
    try {
        // A public /api/* route (it carries CORS headers; / does not). Any HTTP answer below 500 means the API is up.
        const r = await fetch(`${API_BASE}/api/intel/kev/status`, { signal: ctl.signal, cache: 'no-store' });
        if (r.status >= 500) throw new Error(String(r.status));
        pill.textContent = 'API online'; pill.dataset.state = 'up';
        if (!firstCheck && pill.dataset.was === 'down') route();
        pill.dataset.was = 'up';
    } catch (e) {
        pill.textContent = 'API unreachable'; pill.dataset.state = 'down'; pill.dataset.was = 'down';
    } finally { clearTimeout(slow); clearTimeout(stop); firstCheck = false; }
}

/* Mobile navigation drawer. */
function openNav() { document.body.classList.add('nav-open'); document.getElementById('menu-btn').setAttribute('aria-expanded', 'true'); }
function closeNav() { document.body.classList.remove('nav-open'); document.getElementById('menu-btn')?.setAttribute('aria-expanded', 'false'); }

function start() {
    let saved = null;
    try { saved = localStorage.getItem(THEME_KEY); } catch (_) { /* ignore */ }
    applyTheme(saved);
    matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
        let s = null; try { s = localStorage.getItem(THEME_KEY); } catch (_) { /* ignore */ }
        if (!s) applyTheme(null);
    });
    document.getElementById('theme-btn').onclick = toggleTheme;
    document.getElementById('menu-btn').onclick = () => (document.body.classList.contains('nav-open') ? closeNav() : openNav());
    document.getElementById('scrim').onclick = closeNav;
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeNav(); });
    document.getElementById('api-url').textContent = API_BASE.replace(/^https?:\/\//, '');
    window.addEventListener('hashchange', route);
    window.addEventListener('cs:auth', () => { clearImagesCache(); route(); });
    route();
    checkApi();
    setInterval(() => { if (!document.hidden) checkApi(); }, 60000);
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
