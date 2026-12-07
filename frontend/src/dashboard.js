/* CloudShield Dashboard v3 — SaaS Production */

const API_BASE = import.meta.env.VITE_API_URL ||
    (window.location.origin.includes('localhost') ? 'http://localhost:5000' : 'https://cloudshield-tya3.onrender.com');
import { initSecureUI } from './secure.js';
initSecureUI(API_BASE);
import { initVulnUI } from './vuln.js';
initVulnUI(API_BASE);

// ── Severity / Source colours ──
const SEVERITY_COLORS = { CRITICAL:'#ef4444', HIGH:'#f97316', MEDIUM:'#eab308', LOW:'#22c55e' };
const SOURCE_COLORS   = { trivy:'#3b82f6', opa:'#8b5cf6', correlation:'#06b6d4' };

// ── Chart instances ──
let severityBarChart = null, sourceDoughnutChart = null,
    streamBarChart  = null, trendChart          = null,
    attackRateChart = null, riskTrendChart      = null;

// ── Live data buffers (for mini-charts, status bar) ──
const ATTACK_RATE_HISTORY = [];   // {time, rate}
const RISK_TREND_HISTORY  = [];   // {time, score}
let lastMetricsData = null;
let currentFleetSort = 'risk';

// ── SOC Event Timeline ──
const SOC_EVENTS = [];
function addSocEvent(level, message) {
    const now = new Date();
    SOC_EVENTS.unshift({ level, message, time: now.toISOString(), display: now.toLocaleTimeString() });
    if (SOC_EVENTS.length > 50) SOC_EVENTS.pop();
    renderSocTimeline();
}
function renderSocTimeline() {
    const el = document.getElementById('soc-timeline-list');
    if (!el) return;
    if (!SOC_EVENTS.length) {
        el.innerHTML = '<div class="soc-empty">No events recorded yet.</div>';
        return;
    }
    const colors = { CRITICAL:'var(--color-critical)', WARNING:'var(--color-medium)', INFO:'var(--color-low)' };
    el.innerHTML = SOC_EVENTS.slice(0, 30).map(ev =>
        `<div class="soc-event">
            <span class="soc-time">${ev.display}</span>
            <span class="soc-level" style="color:${colors[ev.level]||'var(--text-secondary)'}">[${ev.level}]</span>
            <span class="soc-msg">${escapeHtml(ev.message)}</span>
         </div>`
    ).join('');
}

// ── Toast Notifications ──
function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;
    const icons = { info:'ℹ️', success:'✅', error:'🚨', warning:'⚠️' };
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.innerHTML = `<span class="toast-icon">${icons[type]||'ℹ️'}</span>
                       <span class="toast-msg">${escapeHtml(message)}</span>
                       <button class="toast-close" onclick="this.parentElement.remove()">×</button>`;
    container.appendChild(toast);
    requestAnimationFrame(() => toast.classList.add('toast-visible'));
    setTimeout(() => { toast.classList.remove('toast-visible'); setTimeout(() => toast.remove(), 400); }, 4500);
}

// ── Status Bar ──
function updateStatusBar() {
    const v = window.CS_VULN_SUMMARY || null;
    const sbStatus = document.getElementById('sb-system-status');
    const sbAssets = document.getElementById('sb-agent-count');
    const sbThreats = document.getElementById('sb-threat-count');
    const sbUpdated = document.getElementById('sb-last-updated');
    if (sbAssets)  sbAssets.textContent  = v ? String(v.assets) : '—';
    if (sbThreats) sbThreats.textContent = v ? String(v.findings) : '—';
    if (sbUpdated) sbUpdated.textContent = new Date().toLocaleTimeString();
    if (sbStatus) {
        if (!v) { sbStatus.textContent = 'Not scanned yet'; sbStatus.style.color = 'var(--text-muted)'; }
        else if (v.docker !== 'connected') { sbStatus.textContent = 'Docker not connected'; sbStatus.style.color = 'var(--color-medium)'; }
        else { sbStatus.textContent = `Docker connected`; sbStatus.style.color = 'var(--text-secondary)'; }
    }
}
window.updateStatusBar = updateStatusBar;

// ── Mini Chart: Attack Rate (lazy init + update-not-destroy) ──
function updateAttackRateChart(rate) {
    const now = new Date().toLocaleTimeString('en-US', { hour12:false, hour:'2-digit', minute:'2-digit', second:'2-digit' });
    ATTACK_RATE_HISTORY.push({ time: now, rate });
    if (ATTACK_RATE_HISTORY.length > 20) ATTACK_RATE_HISTORY.shift();

    const canvas = document.getElementById('attack-rate-chart');
    if (!canvas) return;

    if (!attackRateChart) {
        attackRateChart = new Chart(canvas.getContext('2d'), {
            type: 'line',
            data: {
                labels: ATTACK_RATE_HISTORY.map(d => d.time),
                datasets: [{ label: 'req/min', data: ATTACK_RATE_HISTORY.map(d => d.rate),
                    borderColor: '#ef4444', backgroundColor: 'rgba(239,68,68,0.08)',
                    borderWidth: 2, pointRadius: 2, tension: 0.4, fill: true }]
            },
            options: {
                responsive: true, animation: { duration: 300 },
                plugins: { legend: { display: false } },
                scales: {
                    x: { ticks: { color:'#64748b', maxTicksLimit:5, font:{size:9} }, grid:{ display:false } },
                    y: { beginAtZero:true, ticks:{ color:'#64748b', stepSize:1, font:{size:9} }, grid:{ color:'rgba(255,255,255,0.04)' } }
                }
            }
        });
    } else {
        attackRateChart.data.labels = ATTACK_RATE_HISTORY.map(d => d.time);
        attackRateChart.data.datasets[0].data = ATTACK_RATE_HISTORY.map(d => d.rate);
        attackRateChart.update('none');
    }
}

// ── Mini Chart: Risk Score Trend ──
function updateRiskTrendChart(score) {
    const now = new Date().toLocaleTimeString('en-US', { hour12:false, hour:'2-digit', minute:'2-digit' });
    RISK_TREND_HISTORY.push({ time: now, score });
    if (RISK_TREND_HISTORY.length > 20) RISK_TREND_HISTORY.shift();

    const canvas = document.getElementById('risk-trend-chart');
    if (!canvas) return;

    if (!riskTrendChart) {
        riskTrendChart = new Chart(canvas.getContext('2d'), {
            type: 'line',
            data: {
                labels: RISK_TREND_HISTORY.map(d => d.time),
                datasets: [{ label: 'Risk', data: RISK_TREND_HISTORY.map(d => d.score),
                    borderColor: '#8b5cf6', backgroundColor: 'rgba(139,92,246,0.08)',
                    borderWidth: 2, pointRadius: 2, tension: 0.4, fill: true }]
            },
            options: {
                responsive: true, animation: { duration: 300 },
                plugins: { legend: { display: false } },
                scales: {
                    x: { ticks: { color:'#64748b', maxTicksLimit:5, font:{size:9} }, grid:{ display:false } },
                    y: { beginAtZero:true, max:100, ticks:{ color:'#64748b', font:{size:9} }, grid:{ color:'rgba(255,255,255,0.04)' } }
                }
            }
        });
    } else {
        riskTrendChart.data.labels = RISK_TREND_HISTORY.map(d => d.time);
        riskTrendChart.data.datasets[0].data = RISK_TREND_HISTORY.map(d => d.score);
        riskTrendChart.update('none');
    }
}

// ── Scan History (localStorage) ──
function getScanHistory() {
    try { 
        const h = JSON.parse(localStorage.getItem('cloudshield_scan_history') || '[]');
        return Array.isArray(h) ? h : [];
    }
    catch { 
        localStorage.removeItem('cloudshield_scan_history');
        return []; 
    }
}
function saveScanToHistory(data) {
    if (!data) return;
    let history = getScanHistory();
    history.unshift({
        timestamp:     new Date().toISOString(),
        risk:          data.risk || {},
        findingsCount: (data.findings || []).length,
        data
    });
    if (history.length > 10) history = history.slice(0, 10);
    localStorage.setItem('cloudshield_scan_history', JSON.stringify(history));
    renderScanHistory();
    const el = document.getElementById('sb-last-scan');
    if (el) el.textContent = new Date().toLocaleTimeString();
}
function renderScanHistory() {
    const container = document.getElementById('scan-history-list');
    if (!container) return;
    const history = getScanHistory();
    if (!history.length) {
        container.innerHTML = '<div class="scan-history-empty">No scan history yet. Run a scan or demo to begin.</div>';
        return;
    }
    container.innerHTML = history.map((item, idx) => {
        const cat   = item.risk?.category || 'LOW';
        const score = item.risk?.final_score ?? '—';
        const ts    = new Date(item.timestamp).toLocaleString();
        const cls   = { CRITICAL:'badge-critical', HIGH:'badge-high', MEDIUM:'badge-medium' }[cat] || 'badge-low';
        return `<div class="scan-history-item" role="button" tabindex="0"
                     onclick="reloadScan(${idx})" onkeydown="if(event.key==='Enter')reloadScan(${idx})">
            <div class="shi-left">
                <span class="badge ${cls}">${cat}</span>
                <div>
                    <div style="font-weight:600;font-size:0.9rem;">${item.findingsCount} findings</div>
                    <div style="font-size:0.72rem;color:var(--text-secondary);">${ts}</div>
                </div>
            </div>
            <div class="shi-right">
                <div style="text-align:right;">
                    <div style="font-size:1.3rem;font-weight:800;color:var(--text-primary);">${score}</div>
                    <div style="font-size:0.7rem;color:var(--text-secondary);">Risk Score</div>
                </div>
                <button class="btn btn-xs" aria-label="Reload scan ${idx+1}">↩ Load</button>
            </div>
        </div>`;
    }).join('');
}
function reloadScan(idx) {
    const history = getScanHistory();
    if (!history[idx]) return;
    renderResults(history[idx].data);
    showToast(`Loaded scan from ${new Date(history[idx].timestamp).toLocaleString()}`, 'info');
    addSocEvent('INFO', `Loaded historical scan #${idx+1} (${history[idx].findingsCount} findings).`);
}
window.clearScanHistory = function() {
    localStorage.removeItem('cloudshield_scan_history');
    renderScanHistory();
    showToast('Scan history cleared.', 'info');
};

// ── Export Report ──
window.exportReport = async function() {
    const btn = document.getElementById('btn-export-report');
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span> Generating...'; }
    try {
        const authed = (url) => (window.CS && window.CS.authFetch ? window.CS.authFetch(url) : fetch(url)).then(r => r.json());
        const [rr, sr, vf, vx] = await Promise.allSettled([
            fetch(`${API_BASE}/api/results`).then(r => r.json()),
            fetch(`${API_BASE}/api/soc-timeline?limit=50`).then(r => r.json()),
            authed(`${API_BASE}/api/vuln/findings`),
            authed(`${API_BASE}/api/vuln/vex`),
        ]);
        const val = (x, k) => (x.status === 'fulfilled' && x.value ? x.value[k] : null);
        const safeData = {
            generated_at: new Date().toISOString(),
            note: 'Only data the backend actually collected. Empty sections mean nothing was collected or you are not signed in.',
            last_pipeline_result: val(rr, 'data'),
            container_findings: val(vf, 'data'),
            vex_candidates: val(vx, 'data'),
            events: val(sr, 'events') || [],
            history: getScanHistory().map(h => ({ timestamp:h.timestamp, risk:h.risk, findings_count:h.findingsCount })),
        };

        const blob = new Blob([JSON.stringify(safeData, null, 2)], { type: 'application/json' });
        const url  = URL.createObjectURL(blob);
        const a    = document.createElement('a');
        a.href     = url;
        a.download = `cloudshield-report-${new Date().toISOString().slice(0,19).replace(/:/g,'-')}.json`;
        a.click();
        URL.revokeObjectURL(url);
        showToast('Security report downloaded ✅', 'success');
        addSocEvent('INFO', 'Full security report exported to JSON.');
    } catch (e) {
        showToast('Export failed: ' + e.message, 'error');
    } finally {
        if (btn) { btn.disabled = false; btn.innerHTML = '<span class="btn-icon">📥</span> Export Report'; }
    }
};

// ── Initialize ──
document.addEventListener('DOMContentLoaded', () => {
    loadCachedResults();
    renderScanHistory();
    renderSocTimeline();
    addSocEvent('INFO', 'CloudShield Dashboard v3 initialized.');

    const pastePanel = document.getElementById('config-panel');
    const s3Panel    = document.getElementById('s3-check-panel');

    // Keyboard shortcuts
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape') {
            [pastePanel, s3Panel].forEach(p => p?.classList.add('hidden'));
        }
    });

    });

// ── Run Scan ──
async function runScan() {
    setButtonsDisabled(true);
    showPipelineRunning();
    clearLog();
    addLog('Starting live agent scan...', 'info');
    try {
        const res = await fetch(`${API_BASE}/api/scan`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({})
        });
        
        let json;
        try { json = await res.json(); } catch(e) {}
        
        if (!res.ok) {
            throw new Error(json && json.message ? json.message : `HTTP ${res.status}`);
        }
        if (json && json.status === 'error') {
            throw new Error(json.message || 'Scan failed');
        }
        if (json && json.data) {
            renderResults(json.data);
            showPipelineDone();
            showToast('Scan completed successfully with Live Agent data', 'success');
            addSocEvent('INFO', 'Full pipeline scan completed using live data.');
        } else {
            showToast('Scan returned no data — backend may be warming up', 'warning');
        }
    } catch (e) {
        addLog('Scan failed: ' + e.message, 'error');
        showPipelineError();
        showToast('Scan failed: ' + e.message, 'error');
        addSocEvent('WARNING', `Pipeline scan error: ${e.message}`);
    } finally {
        setButtonsDisabled(false);
    }
}

// runDemo removed — system operates on real data only.
// The Run Demo button now triggers a real scan instead.
async function runDemo() {
    showToast('Demo mode disabled — running live scan instead.', 'info');
    addSocEvent('INFO', 'Demo disabled. Redirecting to live scan.');
    runScan();
}


async function loadCachedResults() {
    try {
        const res = await fetch(`${API_BASE}/api/results`);
        if (!res.ok) return;
        const json = await res.json();
        if (json.status === 'cached' && json.data) {
            renderResults(json.data);
            addLog('Loaded cached results', 'info');
        }
    } catch { /* no cache yet */ }
}

// ── Paste & Scan ──
function toggleConfigPanel() {
    document.getElementById('config-panel')?.classList.toggle('hidden');
}
function clearConfigEditor() {
    document.getElementById('config-editor').value = '';
    document.getElementById('config-status').textContent = '';
}
async function scanRawConfig() {
    const configText = document.getElementById('config-editor').value.trim();
    const configType = document.querySelector('input[name="config-type"]:checked').value;
    const statusEl   = document.getElementById('config-status');
    if (!configText) {
        statusEl.textContent = '❌ Please paste a configuration first';
        statusEl.className = 'config-status error';
        showToast('Paste a configuration before analyzing', 'warning');
        return;
    }
    statusEl.textContent = '⏳ Analyzing...';
    statusEl.className = 'config-status loading';
    setButtonsDisabled(true);
    showPipelineRunning();
    clearLog();
    addLog(`Scanning ${configType.toUpperCase()} configuration...`, 'info');
    try {
        const res = await fetch(`${API_BASE}/api/scan/cloud`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: configText
        });
        const json = await res.json();
        
        console.log("Cloud scan response:", json);

        const violations = json?.violations || [];

        if (violations.length > 0) {
            statusEl.textContent = `✅ Analysis complete — ${violations.length} issues found`;
            statusEl.className = 'config-status warning';

            renderAlerts(violations.map(v => ({
                title: v.title,
                severity: v.severity,
                description: v.description || v.message
            })));

            console.log("Findings sent to AI:", violations);
            runAIAnalysis(violations);

            showPipelineDone();
            showToast(`Config analyzed: ${violations.length} issues`, 'warning');
            addSocEvent('WARNING', `Config scan: ${violations.length} issues found.`);
        } else {
            statusEl.textContent = '✅ Analysis complete — 0 issues found';
            statusEl.className = 'config-status success';
            renderAlerts([]);
            showPipelineDone();
            showToast('No misconfigurations found', 'success');
            addSocEvent('INFO', 'Config scan clean: 0 issues found');
        }
    } catch (e) {
        statusEl.textContent = `❌ Connection failed: ${e.message}`;
        statusEl.className = 'config-status error';
        addLog('Config scan failed: ' + e.message, 'error');
        showPipelineError();
        showToast('Backend unavailable: ' + e.message, 'error');
        addSocEvent('CRITICAL', `Backend unreachable during config scan: ${e.message}`);
    } finally {
        setButtonsDisabled(false);
    }
}

// ── Storage Scan History ──
function getScanHistoryS3() {
    try { return JSON.parse(localStorage.getItem('cloudshield_s3_history') || '[]'); }
    catch { return []; }
}
function saveToHistory(scanData) {
    let h = getScanHistoryS3();
    h.unshift(scanData);
    if (h.length > 10) h = h.slice(0, 10);
    localStorage.setItem('cloudshield_s3_history', JSON.stringify(h));
    renderHistory();
}
function renderHistory() {
    const list = document.getElementById('storage-history-list');
    if (!list) return;
    const history = getScanHistoryS3();
    const exportBtn = document.getElementById('btn-export-storage');
    if (!history.length) {
        list.innerHTML = '<div style="color:var(--text-secondary)">No scan history.</div>';
        if (exportBtn) exportBtn.style.display = 'none';
        return;
    }
    if (exportBtn) exportBtn.style.display = 'inline-flex';
    list.innerHTML = history.map(item => {
        const safe = item.status === 'PASS';
        return `<div style="display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid rgba(255,255,255,0.05);padding-bottom:0.5rem;">
            <div><span style="margin-right:0.5rem">${safe?'✅':'🚨'}</span>
            <strong style="color:${safe?'var(--color-low)':'var(--color-critical)'}">${escapeHtml(item.resource)}</strong>
            <span style="color:var(--text-secondary);margin-left:0.5rem;font-size:0.75rem;">(${item.provider.toUpperCase()})</span></div>
            <div style="color:var(--text-secondary);font-size:0.75rem;">${new Date(item.scannedAt).toLocaleString()} | ${item.scanDurationMs}ms</div>
        </div>`;
    }).join('');
}
function toggleHistory() {
    const d = document.getElementById('storage-history-drawer');
    if (!d) return;
    if (d.style.display === 'none') { renderHistory(); d.style.display = 'block'; }
    else d.style.display = 'none';
}
function exportStorageReport() {
    const h = getScanHistoryS3();
    if (!h.length) return;
    const blob = new Blob([JSON.stringify(h, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = `storage-scans-${new Date().toISOString().slice(0,10)}.json`; a.click();
    URL.revokeObjectURL(url);
}

function updateGlobalRiskUI(risk) {
    const rEl = document.getElementById('sb-global-risk');
    if (!rEl) return;
    if (!risk) { rEl.textContent = 'not evaluated'; rEl.style.color = 'var(--text-muted)'; return; }
    const score = risk.final_score || 0;
    const category = risk.category || 'LOW';
    rEl.textContent = `${score}/100`;
    const riskColor = { CRITICAL:'var(--color-critical)', HIGH:'var(--color-high)', MEDIUM:'var(--color-medium)', LOW:'var(--color-low)' }[category] || 'var(--color-low)';
    rEl.style.color = riskColor;
    updateRiskTrendChart(score);
}

function updateAlertsUI(alerts) {
    const countEl = document.getElementById('sb-alert-count');
    if (countEl) countEl.textContent = alerts?.length || 0;
    
    const container = document.getElementById('alerts-list-container');
    if (!container) return;
    if (!alerts?.length) {
        container.innerHTML = '<p style="color:var(--text-muted); font-size:0.85rem;">No recent alerts.</p>';
    } else {
        container.innerHTML = alerts.map(a => {
            const color = a.level === 'CRITICAL' ? 'var(--color-critical)' : 'var(--color-high)';
            return `
            <div style="border-left: 3px solid ${color}; padding: 0.75rem; background: var(--bg-primary); margin-bottom: 0.5rem; border-radius: 4px;">
                <div style="font-size: 0.75rem; color: var(--text-muted); margin-bottom: 0.2rem;">${a.timestamp} | ${a.source || 'agent'}</div>
                <div style="font-weight: 600; font-size: 0.85rem;">[${a.level}] ${a.message}</div>
            </div>`;
        }).join('');
    }
}

// ── Storage Check ──
async function checkS3Bucket() {
    const input  = document.getElementById('s3-bucket-name');
    const name   = input.value.trim().toLowerCase();
    const provider = document.querySelector('input[name="cloud-provider"]:checked')?.value || 'aws';
    const resultDiv = document.getElementById('s3-check-result');
    const btn    = document.getElementById('btn-check-s3');

    if (!name) {
        resultDiv.style.display = 'block';
        resultDiv.innerHTML = '<span style="color:var(--color-critical)">❌ Enter a resource name</span>';
        showToast('Enter a resource name to check', 'warning');
        return;
    }
    if (!/^[a-z0-9.\-_]{3,63}$/.test(name)) {
        resultDiv.style.display = 'block';
        resultDiv.innerHTML = '<span style="color:var(--color-critical)">❌ Invalid name — only a-z, 0-9, hyphens, dots (3–63 chars)</span>';
        showToast('Invalid resource name format', 'error');
        input.style.borderColor = 'var(--color-critical)';
        setTimeout(() => { input.style.borderColor = ''; }, 3000);
        return;
    }

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Analyzing...';
    resultDiv.style.display = 'block';
    resultDiv.innerHTML = `<span style="color:var(--color-info)">⏳ Checking ${provider.toUpperCase()}…</span>`;

    try {
        const res = await fetch(`${API_BASE}/api/storage/check`, {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({ provider, bucket: name })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = await res.json();
                console.log('Storage API response:', json);
                const providerLabel = (json.provider || provider).toUpperCase();
                const bucketLabel   = escapeHtml(json.bucket || name);
                const demoTag = json.demo ? '<span style="font-size:0.75rem;padding:2px 8px;border-radius:20px;background:rgba(255,200,0,0.15);color:#FFD700;">⚡ Demo</span>' : '';
                if (json.public === true) {
            resultDiv.innerHTML = `<div style="display:flex;align-items:center;gap:0.6rem;margin-bottom:0.5rem;"><span style="background:rgba(255,60,60,0.15);color:var(--color-critical);padding:3px 10px;border-radius:20px;font-size:0.8rem;font-weight:600;">${providerLabel}</span><code style="color:var(--text-primary);">${bucketLabel}</code>${demoTag}</div><div style="font-size:1.15rem;font-weight:700;color:var(--color-critical);">🔴 PUBLIC</div><div style="color:var(--text-secondary);font-size:0.85rem;margin-top:0.25rem;">${escapeHtml(json.status||'Publicly accessible')}</div>`;
            showToast('🚨 Bucket is PUBLIC', 'error');
            addSocEvent('CRITICAL', `Storage: ${name} (${providerLabel}) — EXPOSED`);
            runAIAnalysis([{ title: `Public Storage Bucket: ${name}`, severity: 'HIGH', description: `${providerLabel} bucket "${name}" is publicly accessible.`, type: 'CloudMisconfiguration', id: 'CS-STORAGE-PUBLIC' }]);
        } else if (json.error) {
            resultDiv.innerHTML = `<span style="color:var(--color-critical)">❌ Error: ${escapeHtml(json.error)}</span>`;
            showToast(json.error, 'error');
        } else {
            resultDiv.innerHTML = `<div style="display:flex;align-items:center;gap:0.6rem;margin-bottom:0.5rem;"><span style="background:rgba(40,220,120,0.15);color:var(--color-low);padding:3px 10px;border-radius:20px;font-size:0.8rem;font-weight:600;">${providerLabel}</span><code style="color:var(--text-primary);">${bucketLabel}</code>${demoTag}</div><div style="font-size:1.15rem;font-weight:700;color:var(--color-low);">🟢 PRIVATE</div><div style="color:var(--text-secondary);font-size:0.85rem;margin-top:0.25rem;">${escapeHtml(json.status||'Not publicly accessible')}</div>`;
            showToast('✅ Bucket is NOT public', 'success');
            addSocEvent('INFO', `Storage: ${name} (${providerLabel}) — SECURE`);
        }
        
    } catch (e) {
        resultDiv.innerHTML = `<span style="color:var(--color-critical)">❌ Connection failed: ${e.message}</span>`;
        showToast('Storage check failed: ' + e.message, 'error');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<span class="btn-icon">☁️</span> Check Storage';
    }
}

// ── Alerts ──
function renderAlerts(alerts, summary) {
    const section = document.getElementById('alerts-section');
    section?.classList.remove('hidden');
    const summaryEl = document.getElementById('alert-summary');
    if (summaryEl) summaryEl.innerHTML = ['critical','high','medium','low','total'].map(k =>
        `<div class="alert-stat ${k}"><span class="alert-count">${summary?.[k]||0}</span> ${k.charAt(0).toUpperCase()+k.slice(1)}</div>`
    ).join('');
    const container = document.getElementById('alerts-container');
    if (!container) return;
    if (!alerts?.length) {
        container.innerHTML = '<div style="text-align:center;color:var(--text-secondary);padding:2rem;">✅ No alerts detected.</div>';
        return;
    }
    container.innerHTML = '';
    alerts.forEach(alert => {
        const card = document.createElement('div');
        card.className = `alert-card alert-${(alert.severity||'low').toLowerCase()}`;
        card.innerHTML = `<div class="alert-header"><span class="alert-level">${alert.alert_level||'ℹ️ INFO'}</span><span class="badge badge-${(alert.severity||'low').toLowerCase()}">${alert.severity}</span></div>
            <div class="alert-title">${escapeHtml(alert.title||'Unknown')}</div>
            <div class="alert-message">${escapeHtml(alert.message||'')}</div>
            <div class="alert-meta"><span>ID: <code>${alert.id||'N/A'}</code></span><span>Type: ${alert.type||'N/A'}</span></div>`;
        container.appendChild(card);
    });
}

// ── Remediations ──
function renderRemediations(remediations) {
    const section = document.getElementById('remediation-section');
    section?.classList.remove('hidden');
    const container = document.getElementById('remediation-container');
    if (!container) return;
    if (!remediations?.length) {
        container.innerHTML = '<div style="text-align:center;color:var(--text-secondary);padding:2rem;">✅ No remediation actions required.</div>';
        return;
    }
    container.innerHTML = '';
    remediations.forEach(rem => {
        const card = document.createElement('div');
        card.className = `remediation-card confidence-${rem.confidence||'low'}`;
        card.innerHTML = `<div class="rem-header"><span class="rem-title">🔧 ${escapeHtml(rem.title||'Unknown Fix')}</span><span class="badge badge-confidence-${rem.confidence||'low'}">${(rem.confidence||'low').toUpperCase()} confidence</span></div>
            <div class="rem-description">${escapeHtml(rem.description||'')}</div>
            <div class="rem-command"><div class="rem-command-header"><span>Fix Command:</span><button class="btn btn-xs" onclick="copyCommand(this)">📋 Copy</button></div><pre><code>${escapeHtml(rem.command||'# No command available')}</code></pre></div>
            <div class="rem-meta"><span>Finding: <code>${rem.finding_id||'N/A'}</code></span><span>Strategy: ${rem.strategy||'N/A'}</span></div>`;
        container.appendChild(card);
    });
}

function copyCommand(btn) {
    const code = btn.closest('.rem-command')?.querySelector('code') || btn.closest('div')?.querySelector('code');
    if (!code) return;
    navigator.clipboard.writeText(code.textContent).then(() => {
        const orig = btn.textContent; btn.textContent = '✅ Copied!';
        setTimeout(() => { btn.textContent = orig; }, 2000);
    });
}

// ── Render Results ──
function renderResults(data) {
    if (!data) return;
    const findings = data.findings || [];
    const risk = data.risk || {};
    animateCounter('total-vulns',     findings.filter(f => f.source==='trivy').length);
    animateCounter('total-misconfig', findings.filter(f => f.source==='opa').length);
    animateCounter('total-correlated',findings.filter(f => f.source==='correlation').length);
    const riskScore = risk.final_score || 0;
    document.getElementById('risk-score').textContent = riskScore;
    const cat = risk.category || 'LOW';
    const catBadge = document.getElementById('risk-category');
    if (catBadge) { catBadge.textContent = cat; catBadge.className = 'card-badge badge-'+cat.toLowerCase(); }

    const logs = data.execution_log || [];
    clearLog();
    (logs.length ? logs : ['No execution log returned.']).forEach(l => addLog(l, l.includes('✓')?'success':'info'));

    renderSeverityChart(findings);
    renderSourceChart(findings);
    renderStreamChart(risk);
    renderTopIssues(findings, data.remediations||[]);
    renderFindingsTable(findings, data.remediations||[]);

    // Update risk trend mini-chart
    updateRiskTrendChart(riskScore);

    // Save to history
    saveScanToHistory(data);
}

// ── Charts ──
function renderSeverityChart(findings) {
    const parent = document.getElementById('severity-bar-chart')?.parentElement;
    if (!findings || findings.length === 0) {
        if (parent && !parent.innerText.includes('No data available')) {
            parent.innerHTML = '<h3>Severity Distribution</h3><div style="color:var(--text-secondary);text-align:center;padding:2rem;">No data available</div>';
        }
        return;
    }
    const counts = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0 };
    findings.forEach(f => { if (f.severity in counts) counts[f.severity]++; });
    const ctx = document.getElementById('severity-bar-chart')?.getContext('2d');
    if (!ctx) return;
    if (severityBarChart) severityBarChart.destroy();
    severityBarChart = new Chart(ctx, {
        type:'bar', data:{ labels:Object.keys(counts), datasets:[{ label:'Findings', data:Object.values(counts), backgroundColor:Object.keys(counts).map(k=>SEVERITY_COLORS[k]), borderRadius:6, borderSkipped:false }] },
        options:{ responsive:true, plugins:{legend:{display:false}}, scales:{ y:{beginAtZero:true,ticks:{color:'#94a3b8',stepSize:1},grid:{color:'rgba(255,255,255,0.05)'}}, x:{ticks:{color:'#94a3b8'},grid:{display:false}} } }
    });
}
function renderSourceChart(findings) {
    const parent = document.getElementById('source-doughnut-chart')?.parentElement;
    if (!findings || findings.length === 0) {
        if (parent && !parent.innerText.includes('No data available')) {
            parent.innerHTML = '<h3>Finding Sources</h3><div style="color:var(--text-secondary);text-align:center;padding:2rem;">No data available</div>';
        }
        return;
    }
    const counts = { trivy:0, opa:0, correlation:0 };
    findings.forEach(f => { if (f.source in counts) counts[f.source]++; });
    const ctx = document.getElementById('source-doughnut-chart')?.getContext('2d');
    if (!ctx) return;
    if (sourceDoughnutChart) sourceDoughnutChart.destroy();
    sourceDoughnutChart = new Chart(ctx, {
        type:'doughnut', data:{ labels:['CVE (Trivy)','Policy (OPA)','Correlated'], datasets:[{ data:Object.values(counts), backgroundColor:Object.values(SOURCE_COLORS), borderWidth:0, hoverOffset:8 }] },
        options:{ responsive:true, cutout:'65%', plugins:{ legend:{ position:'bottom', labels:{color:'#94a3b8',padding:12,usePointStyle:true,pointStyleWidth:10} } } }
    });
}
function renderStreamChart(risk) {
    const ctx = document.getElementById('stream-bar-chart').getContext('2d');
    if (streamBarChart) streamBarChart.destroy();
    streamBarChart = new Chart(ctx, {
        type:'bar', data:{ labels:['CVE Stream','Policy Stream','Corr. Stream'], datasets:[{ label:'Score', data:[risk.cve_score||0,risk.policy_score||0,risk.correlated_score||0], backgroundColor:[SOURCE_COLORS.trivy,SOURCE_COLORS.opa,SOURCE_COLORS.correlation], borderRadius:6, borderSkipped:false }] },
        options:{ indexAxis:'y', responsive:true, plugins:{legend:{display:false}}, scales:{ x:{beginAtZero:true,max:4.5,ticks:{color:'#94a3b8'},grid:{color:'rgba(255,255,255,0.05)'}}, y:{ticks:{color:'#94a3b8'},grid:{display:false}} } }
    });
}

// ── Comparison ──
function renderComparison(before, after) {
    document.getElementById('comparison-section')?.classList.remove('hidden');
    const bf=before.findings||[], af=after.findings||[], br=before.risk||{}, ar=after.risk||{};
    const set = (id,v) => { const el=document.getElementById(id); if(el) el.textContent=v; };
    set('comp-before-issues', bf.length); set('comp-after-issues', af.length);
    set('comp-before-crit', bf.filter(f=>f.severity==='CRITICAL').length);
    set('comp-after-crit',  af.filter(f=>f.severity==='CRITICAL').length);
    set('comp-before-score', br.final_score||0); set('comp-after-score', ar.final_score||0);
    set('comp-before-cat', br.category||'N/A');  set('comp-after-cat', ar.category||'N/A');
    const reduction = br.final_score>0 ? Math.round(((br.final_score-(ar.final_score||0))/br.final_score)*100) : 0;
    set('reduction-badge', `↓ ${reduction}% Risk Reduction`);
    const ctx = document.getElementById('trend-chart').getContext('2d');
    if (trendChart) trendChart.destroy();
    trendChart = new Chart(ctx, {
        type:'bar', data:{ labels:['CVE','Policy','Corr.','Final'],
            datasets:[{ label:'BEFORE', data:[br.cve_score||0,br.policy_score||0,br.correlated_score||0,br.final_score||0], backgroundColor:'rgba(239,68,68,0.7)', borderRadius:4 },
                       { label:'AFTER',  data:[ar.cve_score||0,ar.policy_score||0,ar.correlated_score||0,ar.final_score||0], backgroundColor:'rgba(34,197,94,0.7)',  borderRadius:4 }] },
        options:{ responsive:true, plugins:{legend:{labels:{color:'#94a3b8'}}}, scales:{ y:{beginAtZero:true,max:4.5,ticks:{color:'#94a3b8'},grid:{color:'rgba(255,255,255,0.05)'}}, x:{ticks:{color:'#94a3b8'},grid:{display:false}} } }
    });
}

// ── Top 5 Issues ──
function renderTopIssues(findings, remediations) {
    const remMap = {};
    remediations.forEach(r => { remMap[r.finding_id] = r; });
    const top5 = [...findings].sort((a,b) => ({CRITICAL:4,HIGH:3,MEDIUM:2,LOW:1}[b.severity]||0)-({CRITICAL:4,HIGH:3,MEDIUM:2,LOW:1}[a.severity]||0)).slice(0,5);
    const tbody = document.getElementById('top-issues-body');
    if (!tbody) return;
    if (!top5.length) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--color-low);padding:1.5rem;">✅ No critical issues detected.</td></tr>';
        return;
    }
    tbody.innerHTML = '';
    top5.forEach((f,i) => {
        const rem = remMap[f.id]||{};
        const tr = document.createElement('tr');
        tr.innerHTML = `<td>${i+1}</td><td><code>${f.id||'N/A'}</code></td><td>${f.source||'N/A'}</td>
            <td><span class="badge badge-${(f.severity||'low').toLowerCase()}">${f.severity||'N/A'}</span></td>
            <td>${{CRITICAL:4,HIGH:3,MEDIUM:2,LOW:1}[f.severity]||0}</td>
            <td title="${escapeHtml(rem.command||'')}">${escapeHtml((rem.title||'N/A').substring(0,50))}</td>`;
        tbody.appendChild(tr);
    });
}

// ── Full Findings Table ──
function renderFindingsTable(findings, remediations) {
    const remMap = {};
    remediations.forEach(r => { remMap[r.finding_id] = r; });
    const tbody = document.getElementById('findings-body');
    if (!tbody) return;
    if (!findings?.length) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--color-low);padding:1.5rem;">✅ No findings. System may be clean.</td></tr>';
        return;
    }
    tbody.innerHTML = '';
    findings.forEach(f => {
        const rem = remMap[f.id]||{};
        const comp = f.compliance||{};
        const fw = [comp.nist?.length&&'NIST', comp.iso27001?.length&&'ISO', comp.hipaa?.length&&'HIPAA'].filter(Boolean);
        const tr = document.createElement('tr');
        tr.innerHTML = `<td><code>${(f.id||'N/A').substring(0,20)}</code></td><td>${f.type||'N/A'}</td>
            <td><span class="badge badge-${(f.severity||'low').toLowerCase()}">${f.severity||'N/A'}</span></td>
            <td>${escapeHtml((f.title||f.message||'N/A').substring(0,60))}</td>
            <td>${escapeHtml((rem.title||'N/A').substring(0,40))}</td>
            <td>${fw.join(', ')||'—'}</td>`;
        tbody.appendChild(tr);
    });
}

// ── UI Helpers ──
function animateCounter(id, target) {
    const el = document.getElementById(id);
    if (!el) return;
    let cur = 0; const step = Math.max(1, Math.ceil(target/20));
    const iv = setInterval(() => { cur = Math.min(cur+step, target); el.textContent = cur; if (cur >= target) clearInterval(iv); }, 40);
}
function escapeHtml(str) { const d=document.createElement('div'); d.textContent=str||''; return d.innerHTML; }
function setButtonsDisabled(disabled) {
    ['btn-scan','btn-demo','btn-analyze'].forEach(id => { const el=document.getElementById(id); if(el) el.disabled=disabled; });
    const scan = document.getElementById('btn-scan');
    if (scan) scan.innerHTML = disabled ? '<span class="spinner"></span> Scanning...' : '<span class="btn-icon">⚡</span> Run Scan';
    const demo = document.getElementById('btn-demo');
    if (demo && !disabled) demo.innerHTML = '<span class="pulse-dot"></span> Live Scan';
}
function showPipelineRunning() {
    document.querySelectorAll('.pipeline-step').forEach(el => { el.classList.remove('done','error'); el.classList.add('active'); el.querySelector('.step-status').innerHTML='<span class="spinner"></span>'; });
}
function showPipelineDone() {
    document.querySelectorAll('.pipeline-step').forEach(el => { el.classList.remove('active','error'); el.classList.add('done'); el.querySelector('.step-status').textContent='✓ Done'; });
}
function showPipelineError() {
    document.querySelectorAll('.pipeline-step').forEach(el => { el.classList.remove('active','done'); el.classList.add('error'); el.querySelector('.step-status').textContent='✗ Error'; });
}
function clearLog() { document.getElementById('execution-log').innerHTML=''; }
function addLog(message, type) {
    const log = document.getElementById('execution-log');
    log.querySelector('.log-placeholder')?.remove();
    const div = document.createElement('div');
    div.className = 'log-entry '+(type||'info');
    div.textContent = message;
    log.appendChild(div); log.scrollTop = log.scrollHeight;
}


// ── SaaS Stability Controller ──
let _hubInterval = null;
let _backoffActive = false;

async function fetchDashboardHub(isSilent = false) {
    if (document.hidden || _backoffActive) return;
    try {
        const response = await fetch(`${API_BASE}/api/dashboard-summary`);
        if (response.status === 429) {
            _backoffActive = true;
            if (!isSilent) showToast("⚠️ Server rate limit hit. Pausing updates for 60s.", "warning");
            setTimeout(() => { _backoffActive = false; }, 60000);
            return;
        }
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const json = await response.json();
        
        // DevSecOps Guard: Mandatory safe render check
        if (!json || json.status !== 'success') {
            showToast("Error loading data", "error");
            return;
        }

        const data = json.data;
        
        // Risk is null until a real scan has stored findings.
        updateGlobalRiskUI(data.risk);

        // 4. Update Alerts & Keys
        if (data.alerts) updateAlertsUI(data.alerts);
        updateStatusBar();
    } catch (e) {
        console.error("Hub fetch error:", e);
    }
}

function startSaaSPerformanceHub() {
    if (_hubInterval) clearInterval(_hubInterval);

    // Always run initial hub fetch + 3s polling as reliable baseline
    fetchDashboardHub(true);
    _hubInterval = setInterval(() => fetchDashboardHub(true), 30000);
}

// ── Global Exports ──
window.runScan           = runScan;
window.runDemo           = runDemo; // stub: runs live scan instead
window.toggleConfigPanel = toggleConfigPanel;
window.clearConfigEditor = clearConfigEditor;
window.scanRawConfig     = scanRawConfig;
window.copyCommand       = copyCommand;
window.checkS3Bucket     = checkS3Bucket;
window.toggleHistory     = toggleHistory;
window.exportStorageReport = exportStorageReport;
window.reloadScan        = reloadScan;
    startSaaSPerformanceHub();

// ══════════════════════════════════════════════════════════════════
//  EXTENDED MODULES — Container Scan, AI Analysis, Compliance
// ══════════════════════════════════════════════════════════════════

// ── Container Image Scanner ──────────────────────────────────────
window.runContainerScan = async function() {
    const input = document.getElementById('container-image-input');
    const resultEl = document.getElementById('container-scan-result');
    const btn = document.getElementById('btn-container-scan');
    if (!input || !resultEl) return;

    const image = input.value.trim();
    if (!image) { showToast('Enter a container image name first', 'warning'); return; }

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Scanning...';
    resultEl.innerHTML = '<div class="container-scanning"><span class="spinner"></span> Running Trivy scan on <strong>' + escapeHtml(image) + '</strong>... this may take 30-60s for first pull.</div>';

    try {
        const res = await fetch(`${API_BASE}/api/scan/container`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ image })
        });
        const json = await res.json();
        console.log("API RESPONSE:", json);

        const vulnerabilities = json?.data?.vulnerabilities || [];

        let demoBanner = '';
        if (json?.data?._demo_mode) {
            demoBanner = `<div style="background:rgba(234,179,8,0.15);border:1px solid var(--color-medium);border-radius:8px;padding:0.6rem 1rem;font-size:0.82rem;margin-bottom:1rem;">⚠️ <strong>Demo Mode:</strong> Simulated vulnerabilities</div>`;
        }

        if (vulnerabilities.length > 0) {
            renderContainerScanResult(json.data || {}, resultEl, demoBanner);
            showToast(`Container scan complete: ${vulnerabilities.length} vulnerabilities`, 'warning');
            
            const findingsList = vulnerabilities.map(v => ({
                id: v.id, severity: v.severity, source: 'trivy',
                title: v.title, description: v.description || ''
            }));
            
            console.log("Findings sent to AI:", findingsList);
            runAIAnalysis(findingsList);
        } else if (json?.data?.status === 'scanner_unavailable') {
            resultEl.innerHTML = `<div class="notice notice-warn"><strong>Image not scanned.</strong> Trivy is not available on this server, so nothing is known about this image yet. This is not a clean result.</div>`;
        } else if (json?.status !== 'completed') {
            resultEl.innerHTML = `<div class="notice notice-error"><strong>Scan failed.</strong> ${escapeHtml(json?.data?.message || json?.message || 'Unknown error')}</div>`;
        } else {
            resultEl.innerHTML = `<div class="notice">No vulnerabilities found in ${escapeHtml(image)}.</div>`;
        }

    } catch(e) {
        resultEl.innerHTML = `<div class="container-scan-error">❌ Connection failed: ${e.message}</div>`;
        showToast('Container scan failed', 'error');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<span class="btn-icon">🔍</span> Scan Image';
    }
};

function renderContainerScanResult(data, container, extraHtml = '') {
    const s = data.summary || {};
    const vulns = data.vulnerabilities || [];

    const sevBadge = (sev, count) => {
        if (!count) return '';
        const cls = { CRITICAL: 'badge-critical', HIGH: 'badge-high', MEDIUM: 'badge-medium', LOW: 'badge-low' }[sev] || 'badge-low';
        return `<span class="badge ${cls}">${count} ${sev}</span>`;
    };

    const topVulns = vulns.slice(0, 20).map(v => `
        <tr>
            <td><code style="font-size:0.75rem;">${escapeHtml(v.id)}</code></td>
            <td>${escapeHtml(v.pkg)}</td>
            <td><span class="badge badge-${escapeHtml((v.severity||'low').toLowerCase())}">${escapeHtml(v.severity)}</span></td>
            <td style="max-width:250px;font-size:0.8rem;">${escapeHtml((v.title||'').slice(0,80))}</td>
            <td style="font-size:0.78rem;color:${v.fixed_version === 'Not fixed' ? 'var(--color-critical)' : 'var(--color-low)'};">${v.fixed_version}</td>
        </tr>`).join('');

    container.innerHTML = `
        ${extraHtml}
        <div class="container-scan-summary">
            <div class="cs-meta">
                <strong>${escapeHtml(data.artifact_name || data.scan_target)}</strong>
                <span style="color:var(--text-muted);font-size:0.78rem;">Scanned at ${data.scanned_at || ''}</span>
            </div>
            <div class="cs-badges">
                ${sevBadge('CRITICAL', s.critical)}
                ${sevBadge('HIGH', s.high)}
                ${sevBadge('MEDIUM', s.medium)}
                ${sevBadge('LOW', s.low)}
                ${s.total === 0 ? '<span class="badge badge-low">✅ Clean</span>' : ''}
            </div>
        </div>
        ${vulns.length > 0 ? `
        <div class="table-container" style="margin-top:1rem;">
            <table>
                <thead><tr><th>CVE ID</th><th>Package</th><th>Severity</th><th>Title</th><th>Fix Version</th></tr></thead>
                <tbody>${topVulns}</tbody>
            </table>
            ${vulns.length > 20 ? `<p style="padding:0.5rem 1rem;font-size:0.78rem;color:var(--text-muted);">Showing 20 of ${vulns.length} vulnerabilities. Export report for full list.</p>` : ''}
        </div>` : '<p style="padding:1rem;color:var(--color-low);">✅ No vulnerabilities found in this image.</p>'}`;
}

// ── AI Risk Panel Renderer ────────────────────────────────────────
function renderAiAnalysis(analysis) {
    const container = document.getElementById('ai-analysis-container');
    if (!container || !analysis) return;

    const riskColor = {
        CRITICAL: 'var(--color-critical)',
        HIGH:     'var(--color-high)',
        MEDIUM:   'var(--color-medium)',
        LOW:      'var(--color-low)'
    }[analysis.overall_risk] || 'var(--text-secondary)';

    const actions = (analysis.priority_actions || []).map((a, i) => `
        <div class="ai-action">
            <div class="ai-action-rank">${a.rank || i+1}</div>
            <div class="ai-action-body">
                <div class="ai-action-title">${a.action}</div>
                ${a.command ? `<code class="ai-action-cmd">${a.command}</code>` : ''}
                <span class="ai-urgency ai-urgency-${a.urgency || 'low'}">${a.urgency || 'low'}</span>
            </div>
        </div>`).join('');

    const vectors = (analysis.attack_vectors || []).map(v =>
        `<li class="ai-vector-item">⚠️ ${v}</li>`).join('');

    const source = analysis._source === 'openai'
        ? `<span class="engine-badge engine-ai">🤖 OpenAI ${analysis._model || ''}</span>`
        : `<span class="engine-badge engine-det">⚙️ Deterministic Engine</span>`;

    container.innerHTML = `
        <div class="ai-card">
            <div class="ai-header">
                <div>
                    <div class="ai-risk-level" style="color:${riskColor};">${analysis.overall_risk || 'N/A'}</div>
                    <div class="ai-risk-label">Overall Risk Level</div>
                </div>
                ${source}
            </div>
            <div class="ai-summary">${analysis.executive_summary || ''}</div>
            ${vectors ? `<div class="ai-section"><div class="ai-section-title">⚡ Attack Vectors</div><ul class="ai-vectors">${vectors}</ul></div>` : ''}
            ${actions ? `<div class="ai-section"><div class="ai-section-title">🔧 Priority Actions</div><div class="ai-actions">${actions}</div></div>` : ''}
            ${analysis.compliance_risk ? `<div class="ai-section"><div class="ai-section-title">📋 Compliance Risk</div><p class="ai-summary">${analysis.compliance_risk}</p></div>` : ''}
            ${analysis.estimated_blast_radius ? `<div class="ai-section"><div class="ai-section-title">💥 Blast Radius</div><p class="ai-summary">${analysis.estimated_blast_radius}</p></div>` : ''}
        </div>`;
}

// ── Compliance Panel Renderer ──────────────────────────────────────
function renderCompliancePanel(compliance) {
    const container = document.getElementById('compliance-container');
    if (!container || !compliance) return;

    const fw = compliance.framework_summary || {};
    const statusIcon = s => s === 'COMPLIANT' ? '✅' : s === 'FAILING' ? '❌' : '⚠️';
    const statusColor = s => s === 'COMPLIANT' ? 'var(--color-low)' : s === 'FAILING' ? 'var(--color-critical)' : 'var(--color-high)';

    const frameworkCards = Object.values(fw).map(f => `
        <div class="compliance-fw-card">
            <div class="fw-header">
                <span class="fw-name">${f.name}</span>
                <span style="color:${statusColor(f.status)};font-weight:700;">${statusIcon(f.status)} ${f.status}</span>
            </div>
            <div class="fw-violations">${f.violations} control${f.violations !== 1 ? 's' : ''} violated</div>
        </div>`).join('');

    const sev = compliance.severity_breakdown || {};
    const overallColor = statusColor(compliance.overall_status);

    container.innerHTML = `
        <div class="compliance-card">
            <div class="compliance-header">
                <div>
                    <div class="compliance-status" style="color:${overallColor};">${statusIcon(compliance.overall_status)} ${compliance.overall_status}</div>
                    <div class="compliance-subtitle">${compliance.findings_mapped} findings mapped across ${compliance.frameworks_impacted} frameworks</div>
                </div>
                <div class="compliance-sev-row">
                    ${sev.CRITICAL ? `<span class="badge badge-critical">${sev.CRITICAL} Critical</span>` : ''}
                    ${sev.HIGH     ? `<span class="badge badge-high">${sev.HIGH} High</span>`         : ''}
                </div>
            </div>
            <div class="compliance-frameworks">${frameworkCards}</div>
            ${compliance.nist_controls?.length ? `
            <div class="compliance-controls-section">
                <div class="compliance-controls-title">NIST 800-53 Controls Triggered</div>
                <div class="compliance-controls-list">${compliance.nist_controls.slice(0,8).map(c => `<span class="ctrl-badge">${c}</span>`).join('')}</div>
            </div>` : ''}
        </div>`;
}

// ── AI Analysis Trigger ───────────────────────────────────────────
// Phase 6: Call /api/analyze/risk with dynamic findings list
window.runAIAnalysis = async function(findingsOverride) {
    const container = document.getElementById('ai-analysis-container');
    if (container) {
        container.innerHTML = '<div style="padding:1.5rem;text-align:center;"><span class="spinner"></span> Generating AI risk analysis...</div>';
    }
    try {
        const res = await fetch(`${API_BASE}/api/analyze/risk`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                findings: findingsOverride || [],
                risk_score: { final_score: 0, category: 'LOW', finding_count: (findingsOverride || []).length }
            })
        });
        const json = await res.json();
        const analysis = json.data || json;
        if (analysis && analysis.overall_risk) {
            renderAiAnalysis(analysis);
            addSocEvent('INFO', `AI risk analysis complete: ${analysis.overall_risk} risk.`);
        }
    } catch(e) {
        if (container) container.innerHTML = '<div style="padding:1rem;color:var(--color-medium);">AI analysis unavailable — backend unreachable.</div>';
    }
};

// ── Hook renderers into existing renderResults ────────────────────
const _origRenderResults = window.renderResults || function(){};
window.renderResults = function(data) {
    _origRenderResults(data);   // preserve existing rendering

    // Trigger AI analysis from scan result
    if (data?.findings && data?.risk) {
        fetch(`${API_BASE}/api/analyze/risk`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ findings: data.findings, risk_score: data.risk })
        }).then(r => r.json()).then(json => {
            if (json.status === 'success') renderAiAnalysis(json.data);
        }).catch(() => {});
    }

    // Render compliance data if present
    if (data?.compliance) {
        renderCompliancePanel(data.compliance);
    }
};

// ══════════════════════════════════════════════════════════════════
//  EXTENDED MODULES
// ══════════════════════════════════════════════════════════════════

window.toggleAlertsPanel = function() {
    document.getElementById('alerts-modal')?.classList.toggle('hidden');
    fetchDashboardHub(); // force refresh on open
};

window.closeAlertsModalOutside = function(e) {
    if (e.target.id === 'alerts-modal') {
        document.getElementById('alerts-modal').classList.add('hidden');
    }
};

// Consolidated Polling - Hub handles everything every 30s
startSaaSPerformanceHub();



// --- RESTORED CSPM & CONTAINER FUNCTIONS ---
let severityChart, sourceChart, streamChart;
window.runScan = async function() {
    setButtonsDisabled(true);
    showPipelineRunning();
    clearLog();
    addLog('Starting live agent scan...', 'info');
    try {
        const res = await fetch(`${API_BASE}/api/scan`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({})
        });
        
        let json;
        try { json = await res.json(); } catch(e) {}
        
        if (!res.ok) {
            throw new Error(json && json.message ? json.message : `HTTP ${res.status}`);
        }
        if (json && json.status === 'error') {
            throw new Error(json.message || 'Scan failed');
        }
        if (json && json.data) {
            renderResults(json.data);
            showPipelineDone();
            showToast('Scan completed successfully with Live Agent data', 'success');
            addSocEvent('INFO', 'Full pipeline scan completed using live data.');
        } else {
            showToast('Scan returned no data — backend may be warming up', 'warning');
        }
    } catch (e) {
        addLog('Scan failed: ' + e.message, 'error');
        showPipelineError();
        showToast('Scan failed: ' + e.message, 'error');
        addSocEvent('WARNING', `Pipeline scan error: ${e.message}`);
    } finally {
        setButtonsDisabled(false);
    }
};

window.runDemo = async function() {
    setButtonsDisabled(true);
    showPipelineRunning();
    clearLog();
    addLog('Running demo — BEFORE + AFTER scans...', 'info');
    try {
        const res = await fetch(`${API_BASE}/api/demo`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = await res.json();
        if (json.status === 'error') throw new Error(json.message || 'Demo failed');
        if (json.data) {
            renderResults(json.data.before);
            renderComparison(json.data.before, json.data.after);
            showPipelineDone();
            showToast('Demo complete — Before/After loaded', 'success');
            addSocEvent('INFO', 'Demo pipeline complete. Before/After comparison rendered.');
        }
    } catch (e) {
        addLog('Demo failed: ' + e.message, 'error');
        showPipelineError();
        showToast('Demo failed: ' + e.message, 'error');
        addSocEvent('WARNING', `Demo error: ${e.message}`);
    } finally {
        setButtonsDisabled(false);
    }
};

window.checkS3Bucket = async function() {
    const input  = document.getElementById('s3-bucket-name');
    const name   = input.value.trim().toLowerCase();
    const provider = document.querySelector('input[name="cloud-provider"]:checked')?.value || 'aws';
    const resultDiv = document.getElementById('s3-check-result');
    const btn    = document.getElementById('btn-check-s3');

    if (!name) {
        resultDiv.style.display = 'block';
        resultDiv.innerHTML = '<span style="color:var(--color-critical)">❌ Enter a resource name</span>';
        showToast('Enter a resource name to check', 'warning');
        return;
    }
    if (!/^[a-z0-9.\-_]{3,63}$/.test(name)) {
        resultDiv.style.display = 'block';
        resultDiv.innerHTML = '<span style="color:var(--color-critical)">❌ Invalid name — only a-z, 0-9, hyphens, dots (3–63 chars)</span>';
        showToast('Invalid resource name format', 'error');
        input.style.borderColor = 'var(--color-critical)';
        setTimeout(() => { input.style.borderColor = ''; }, 3000);
        return;
    }

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Analyzing...';
    resultDiv.style.display = 'block';
    resultDiv.innerHTML = `<span style="color:var(--color-info)">⏳ Checking ${provider.toUpperCase()}…</span>`;

    try {
        const res = await fetch(`${API_BASE}/api/check-storage`, {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({ provider, resource: name })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = await res.json();
        if (json.status === 'error') {
            resultDiv.innerHTML = `<span style="color:var(--color-critical)">❌ ${escapeHtml(json.message)}</span>`;
            showToast(json.message, 'error');
        } else {
            const isPublic = json.isPublic;
            const statusColor = isPublic ? 'var(--color-critical)' : 'var(--color-low)';
            let extra = '';
            if (isPublic && json.remediation && json.remediation !== 'No action required.') {
                extra = `<div style="margin-top:0.75rem;padding-top:0.75rem;border-top:1px solid var(--border-glass);">
                    <div style="color:var(--text-secondary);font-size:0.83rem;margin-bottom:0.25rem;">Exposure</div>
                    <div style="margin-bottom:0.5rem;"><strong>${escapeHtml(json.exposureType)}</strong></div>
                    <div style="color:var(--text-secondary);font-size:0.83rem;margin-bottom:0.25rem;">Details</div>
                    <div style="margin-bottom:0.5rem;">${escapeHtml(json.details)}</div>
                    <div style="display:flex;justify-content:space-between;align-items:center;background:rgba(0,0,0,0.3);padding:0.45rem;border-radius:4px;font-family:monospace;font-size:0.82rem;">
                        <code>${escapeHtml(json.remediation)}</code>
                        <button class="btn btn-xs" onclick="copyCommand(this)">Copy</button>
                    </div>
                </div>`;
            }
            resultDiv.innerHTML = `
                <div style="display:flex;justify-content:space-between;align-items:center;">
                    <div><span class="badge badge-medium" style="margin-right:0.4rem;">${json.provider.toUpperCase()}</span><strong>Resource:</strong> <code>${escapeHtml(json.resource)}</code></div>
                    <span class="badge ${json.risk==='Critical'?'badge-critical':json.risk==='Medium'?'badge-medium':'badge-low'}">Risk: ${json.risk} (${json.confidence}%)</span>
                </div>
                <div style="margin-top:0.4rem;font-size:1rem;color:${statusColor};font-weight:bold;">${isPublic?'🚨 PUBLICLY ACCESSIBLE':'✅ SECURE (Private)'}</div>
                ${extra}`;
            saveToHistory(json);
            showToast(isPublic ? `⚠️ ${name} is PUBLICLY exposed` : `✅ ${name} is secure`, isPublic ? 'error' : 'success');
            addSocEvent(isPublic ? 'CRITICAL' : 'INFO', `Storage: ${name} (${provider.toUpperCase()}) — ${isPublic ? 'EXPOSED' : 'Secure'}`);
        }
    } catch (e) {
        resultDiv.innerHTML = `<span style="color:var(--color-critical)">❌ Connection failed: ${e.message}</span>`;
        showToast('Storage check failed: ' + e.message, 'error');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<span class="btn-icon">☁️</span> Check Storage';
    }
};

window.renderAlerts = function(alerts, summary) {
    const section = document.getElementById('alerts-section');
    section?.classList.remove('hidden');
    const summaryEl = document.getElementById('alert-summary');
    if (summaryEl) summaryEl.innerHTML = ['critical','high','medium','low','total'].map(k =>
        `<div class="alert-stat ${k}"><span class="alert-count">${summary?.[k]||0}</span> ${k.charAt(0).toUpperCase()+k.slice(1)}</div>`
    ).join('');
    const container = document.getElementById('alerts-container');
    if (!container) return;
    if (!alerts?.length) {
        container.innerHTML = '<div style="text-align:center;color:var(--text-secondary);padding:2rem;">✅ No alerts detected.</div>';
        return;
    }
    container.innerHTML = '';
    alerts.forEach(alert => {
        const card = document.createElement('div');
        card.className = `alert-card alert-${(alert.severity||'low').toLowerCase()}`;
        card.innerHTML = `<div class="alert-header"><span class="alert-level">${alert.alert_level||'ℹ️ INFO'}</span><span class="badge badge-${(alert.severity||'low').toLowerCase()}">${alert.severity}</span></div>
            <div class="alert-title">${escapeHtml(alert.title||'Unknown')}</div>
            <div class="alert-message">${escapeHtml(alert.message||'')}</div>
            <div class="alert-meta"><span>ID: <code>${alert.id||'N/A'}</code></span><span>Type: ${alert.type||'N/A'}</span></div>`;
        container.appendChild(card);
    });
};

window.renderRemediations = function(remediations) {
    const section = document.getElementById('remediation-section');
    section?.classList.remove('hidden');
    const container = document.getElementById('remediation-container');
    if (!container) return;
    if (!remediations?.length) {
        container.innerHTML = '<div style="text-align:center;color:var(--text-secondary);padding:2rem;">✅ No remediation actions required.</div>';
        return;
    }
    container.innerHTML = '';
    remediations.forEach(rem => {
        const card = document.createElement('div');
        card.className = `remediation-card confidence-${rem.confidence||'low'}`;
        card.innerHTML = `<div class="rem-header"><span class="rem-title">🔧 ${escapeHtml(rem.title||'Unknown Fix')}</span><span class="badge badge-confidence-${rem.confidence||'low'}">${(rem.confidence||'low').toUpperCase()} confidence</span></div>
            <div class="rem-description">${escapeHtml(rem.description||'')}</div>
            <div class="rem-command"><div class="rem-command-header"><span>Fix Command:</span><button class="btn btn-xs" onclick="copyCommand(this)">📋 Copy</button></div><pre><code>${escapeHtml(rem.command||'# No command available')}</code></pre></div>
            <div class="rem-meta"><span>Finding: <code>${rem.finding_id||'N/A'}</code></span><span>Strategy: ${rem.strategy||'N/A'}</span></div>`;
        container.appendChild(card);
    });
};

window.renderResults = function(data) {
    if (!data) return;
    const findings = data.findings || [];
    const risk = data.risk || {};
    animateCounter('total-vulns',     findings.filter(f => f.source==='trivy').length);
    animateCounter('total-misconfig', findings.filter(f => f.source==='opa').length);
    animateCounter('total-correlated',findings.filter(f => f.source==='correlation').length);
    const riskScore = risk.final_score || 0;
    document.getElementById('risk-score').textContent = riskScore;
    const cat = risk.category || 'LOW';
    const catBadge = document.getElementById('risk-category');
    if (catBadge) { catBadge.textContent = cat; catBadge.className = 'card-badge badge-'+cat.toLowerCase(); }

    const logs = data.execution_log || [];
    clearLog();
    (logs.length ? logs : ['No execution log returned.']).forEach(l => addLog(l, l.includes('✓')?'success':'info'));

    renderSeverityChart(findings);
    renderSourceChart(findings);
    renderStreamChart(risk);
    renderTopIssues(findings, data.remediations||[]);
    renderFindingsTable(findings, data.remediations||[]);

    // Update risk trend mini-chart
    updateRiskTrendChart(riskScore);

    // Save to history
    saveScanToHistory(data);
};

window.renderSeverityChart = function(findings) {
    const parent = document.getElementById('severity-bar-chart')?.parentElement;
    if (!findings || findings.length === 0) {
        if (parent && !parent.innerText.includes('No data available')) {
            parent.innerHTML = '<h3>Severity Distribution</h3><div style="color:var(--text-secondary);text-align:center;padding:2rem;">No data available</div>';
        }
        return;
    }
    const counts = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0 };
    findings.forEach(f => { if (f.severity in counts) counts[f.severity]++; });
    const ctx = document.getElementById('severity-bar-chart')?.getContext('2d');
    if (!ctx) return;
    if (severityBarChart) severityBarChart.destroy();
    severityBarChart = new Chart(ctx, {
        type:'bar', data:{ labels:Object.keys(counts), datasets:[{ label:'Findings', data:Object.values(counts), backgroundColor:Object.keys(counts).map(k=>SEVERITY_COLORS[k]), borderRadius:6, borderSkipped:false }] },
        options:{ responsive:true, plugins:{legend:{display:false}}, scales:{ y:{beginAtZero:true,ticks:{color:'#94a3b8',stepSize:1},grid:{color:'rgba(255,255,255,0.05)'}}, x:{ticks:{color:'#94a3b8'},grid:{display:false}} } }
    });
};

window.renderSourceChart = function(findings) {
    const parent = document.getElementById('source-doughnut-chart')?.parentElement;
    if (!findings || findings.length === 0) {
        if (parent && !parent.innerText.includes('No data available')) {
            parent.innerHTML = '<h3>Finding Sources</h3><div style="color:var(--text-secondary);text-align:center;padding:2rem;">No data available</div>';
        }
        return;
    }
    const counts = { trivy:0, opa:0, correlation:0 };
    findings.forEach(f => { if (f.source in counts) counts[f.source]++; });
    const ctx = document.getElementById('source-doughnut-chart')?.getContext('2d');
    if (!ctx) return;
    if (sourceDoughnutChart) sourceDoughnutChart.destroy();
    sourceDoughnutChart = new Chart(ctx, {
        type:'doughnut', data:{ labels:['CVE (Trivy)','Policy (OPA)','Correlated'], datasets:[{ data:Object.values(counts), backgroundColor:Object.values(SOURCE_COLORS), borderWidth:0, hoverOffset:8 }] },
        options:{ responsive:true, cutout:'65%', plugins:{ legend:{ position:'bottom', labels:{color:'#94a3b8',padding:12,usePointStyle:true,pointStyleWidth:10} } } }
    });
};

window.renderStreamChart = function(risk) {
    const ctx = document.getElementById('stream-bar-chart').getContext('2d');
    if (streamBarChart) streamBarChart.destroy();
    streamBarChart = new Chart(ctx, {
        type:'bar', data:{ labels:['CVE Stream','Policy Stream','Corr. Stream'], datasets:[{ label:'Score', data:[risk.cve_score||0,risk.policy_score||0,risk.correlated_score||0], backgroundColor:[SOURCE_COLORS.trivy,SOURCE_COLORS.opa,SOURCE_COLORS.correlation], borderRadius:6, borderSkipped:false }] },
        options:{ indexAxis:'y', responsive:true, plugins:{legend:{display:false}}, scales:{ x:{beginAtZero:true,max:4.5,ticks:{color:'#94a3b8'},grid:{color:'rgba(255,255,255,0.05)'}}, y:{ticks:{color:'#94a3b8'},grid:{display:false}} } }
    });
};

window.renderComparison = function(before, after) {
    document.getElementById('comparison-section')?.classList.remove('hidden');
    const bf=before.findings||[], af=after.findings||[], br=before.risk||{}, ar=after.risk||{};
    const set = (id,v) => { const el=document.getElementById(id); if(el) el.textContent=v; };
    set('comp-before-issues', bf.length); set('comp-after-issues', af.length);
    set('comp-before-crit', bf.filter(f=>f.severity==='CRITICAL').length);
    set('comp-after-crit',  af.filter(f=>f.severity==='CRITICAL').length);
    set('comp-before-score', br.final_score||0); set('comp-after-score', ar.final_score||0);
    set('comp-before-cat', br.category||'N/A');  set('comp-after-cat', ar.category||'N/A');
    const reduction = br.final_score>0 ? Math.round(((br.final_score-(ar.final_score||0))/br.final_score)*100) : 0;
    set('reduction-badge', `↓ ${reduction}% Risk Reduction`);
    const ctx = document.getElementById('trend-chart').getContext('2d');
    if (trendChart) trendChart.destroy();
    trendChart = new Chart(ctx, {
        type:'bar', data:{ labels:['CVE','Policy','Corr.','Final'],
            datasets:[{ label:'BEFORE', data:[br.cve_score||0,br.policy_score||0,br.correlated_score||0,br.final_score||0], backgroundColor:'rgba(239,68,68,0.7)', borderRadius:4 },
                       { label:'AFTER',  data:[ar.cve_score||0,ar.policy_score||0,ar.correlated_score||0,ar.final_score||0], backgroundColor:'rgba(34,197,94,0.7)',  borderRadius:4 }] },
        options:{ responsive:true, plugins:{legend:{labels:{color:'#94a3b8'}}}, scales:{ y:{beginAtZero:true,max:4.5,ticks:{color:'#94a3b8'},grid:{color:'rgba(255,255,255,0.05)'}}, x:{ticks:{color:'#94a3b8'},grid:{display:false}} } }
    });
};

window.renderTopIssues = function(findings, remediations) {
    const remMap = {};
    remediations.forEach(r => { remMap[r.finding_id] = r; });
    const top5 = [...findings].sort((a,b) => ({CRITICAL:4,HIGH:3,MEDIUM:2,LOW:1}[b.severity]||0)-({CRITICAL:4,HIGH:3,MEDIUM:2,LOW:1}[a.severity]||0)).slice(0,5);
    const tbody = document.getElementById('top-issues-body');
    if (!tbody) return;
    if (!top5.length) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--color-low);padding:1.5rem;">✅ No critical issues detected.</td></tr>';
        return;
    }
    tbody.innerHTML = '';
    top5.forEach((f,i) => {
        const rem = remMap[f.id]||{};
        const tr = document.createElement('tr');
        tr.innerHTML = `<td>${i+1}</td><td><code>${f.id||'N/A'}</code></td><td>${f.source||'N/A'}</td>
            <td><span class="badge badge-${(f.severity||'low').toLowerCase()}">${f.severity||'N/A'}</span></td>
            <td>${{CRITICAL:4,HIGH:3,MEDIUM:2,LOW:1}[f.severity]||0}</td>
            <td title="${escapeHtml(rem.command||'')}">${escapeHtml((rem.title||'N/A').substring(0,50))}</td>`;
        tbody.appendChild(tr);
    });
};

window.renderFindingsTable = function(findings, remediations) {
    const remMap = {};
    remediations.forEach(r => { remMap[r.finding_id] = r; });
    const tbody = document.getElementById('findings-body');
    if (!tbody) return;
    if (!findings?.length) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--color-low);padding:1.5rem;">✅ No findings. System may be clean.</td></tr>';
        return;
    }
    tbody.innerHTML = '';
    findings.forEach(f => {
        const rem = remMap[f.id]||{};
        const comp = f.compliance||{};
        const fw = [comp.nist?.length&&'NIST', comp.iso27001?.length&&'ISO', comp.hipaa?.length&&'HIPAA'].filter(Boolean);
        const tr = document.createElement('tr');
        tr.innerHTML = `<td><code>${(f.id||'N/A').substring(0,20)}</code></td><td>${f.type||'N/A'}</td>
            <td><span class="badge badge-${(f.severity||'low').toLowerCase()}">${f.severity||'N/A'}</span></td>
            <td>${escapeHtml((f.title||f.message||'N/A').substring(0,60))}</td>
            <td>${escapeHtml((rem.title||'N/A').substring(0,40))}</td>
            <td>${fw.join(', ')||'—'}</td>`;
        tbody.appendChild(tr);
    });
};

window.renderContainerScanResult = function(data, container) {
    const s = data.summary || {};
    const vulns = data.vulnerabilities || [];

    const sevBadge = (sev, count) => {
        if (!count) return '';
        const cls = { CRITICAL: 'badge-critical', HIGH: 'badge-high', MEDIUM: 'badge-medium', LOW: 'badge-low' }[sev] || 'badge-low';
        return `<span class="badge ${cls}">${count} ${sev}</span>`;
    };

    const topVulns = vulns.slice(0, 20).map(v => `
        <tr>
            <td><code style="font-size:0.75rem;">${escapeHtml(v.id)}</code></td>
            <td>${escapeHtml(v.pkg)}</td>
            <td><span class="badge badge-${escapeHtml((v.severity||'low').toLowerCase())}">${escapeHtml(v.severity)}</span></td>
            <td style="max-width:250px;font-size:0.8rem;">${escapeHtml((v.title||'').slice(0,80))}</td>
            <td style="font-size:0.78rem;color:${v.fixed_version === 'Not fixed' ? 'var(--color-critical)' : 'var(--color-low)'};">${v.fixed_version}</td>
        </tr>`).join('');

    container.innerHTML = `
        <div class="container-scan-summary">
            <div class="cs-meta">
                <strong>${escapeHtml(data.artifact_name || data.scan_target)}</strong>
                <span style="color:var(--text-muted);font-size:0.78rem;">Scanned at ${data.scanned_at || ''}</span>
            </div>
            <div class="cs-badges">
                ${sevBadge('CRITICAL', s.critical)}
                ${sevBadge('HIGH', s.high)}
                ${sevBadge('MEDIUM', s.medium)}
                ${sevBadge('LOW', s.low)}
                ${s.total === 0 ? '<span class="badge badge-low">✅ Clean</span>' : ''}
            </div>
        </div>
        ${vulns.length > 0 ? `
        <div class="table-container" style="margin-top:1rem;">
            <table>
                <thead><tr><th>CVE ID</th><th>Package</th><th>Severity</th><th>Title</th><th>Fix Version</th></tr></thead>
                <tbody>${topVulns}</tbody>
            </table>
            ${vulns.length > 20 ? `<p style="padding:0.5rem 1rem;font-size:0.78rem;color:var(--text-muted);">Showing 20 of ${vulns.length} vulnerabilities. Export report for full list.</p>` : ''}
        </div>` : '<p style="padding:1rem;color:var(--color-low);">✅ No vulnerabilities found in this image.</p>'}`;
};

window.renderAiAnalysis = function(analysis) {
    const container = document.getElementById('ai-analysis-container');
    if (!container || !analysis) return;

    const riskColor = {
        CRITICAL: 'var(--color-critical)',
        HIGH:     'var(--color-high)',
        MEDIUM:   'var(--color-medium)',
        LOW:      'var(--color-low)'
    }[analysis.overall_risk] || 'var(--text-secondary)';

    const actions = (analysis.priority_actions || []).map((a, i) => `
        <div class="ai-action">
            <div class="ai-action-rank">${a.rank || i+1}</div>
            <div class="ai-action-body">
                <div class="ai-action-title">${a.action}</div>
                ${a.command ? `<code class="ai-action-cmd">${a.command}</code>` : ''}
                <span class="ai-urgency ai-urgency-${a.urgency || 'low'}">${a.urgency || 'low'}</span>
            </div>
        </div>`).join('');

    const vectors = (analysis.attack_vectors || []).map(v =>
        `<li class="ai-vector-item">⚠️ ${v}</li>`).join('');

    const source = analysis._source === 'openai'
        ? `<span class="engine-badge engine-ai">🤖 OpenAI ${analysis._model || ''}</span>`
        : `<span class="engine-badge engine-det">⚙️ Deterministic Engine</span>`;

    container.innerHTML = `
        <div class="ai-card">
            <div class="ai-header">
                <div>
                    <div class="ai-risk-level" style="color:${riskColor};">${analysis.overall_risk || 'N/A'}</div>
                    <div class="ai-risk-label">Overall Risk Level</div>
                </div>
                ${source}
            </div>
            <div class="ai-summary">${analysis.executive_summary || ''}</div>
            ${vectors ? `<div class="ai-section"><div class="ai-section-title">⚡ Attack Vectors</div><ul class="ai-vectors">${vectors}</ul></div>` : ''}
            ${actions ? `<div class="ai-section"><div class="ai-section-title">🔧 Priority Actions</div><div class="ai-actions">${actions}</div></div>` : ''}
            ${analysis.compliance_risk ? `<div class="ai-section"><div class="ai-section-title">📋 Compliance Risk</div><p class="ai-summary">${analysis.compliance_risk}</p></div>` : ''}
            ${analysis.estimated_blast_radius ? `<div class="ai-section"><div class="ai-section-title">💥 Blast Radius</div><p class="ai-summary">${analysis.estimated_blast_radius}</p></div>` : ''}
        </div>`;
};

window.renderCompliancePanel = function(compliance) {
    const container = document.getElementById('compliance-container');
    if (!container || !compliance) return;

    const fw = compliance.framework_summary || {};
    const statusIcon = s => s === 'COMPLIANT' ? '✅' : s === 'FAILING' ? '❌' : '⚠️';
    const statusColor = s => s === 'COMPLIANT' ? 'var(--color-low)' : s === 'FAILING' ? 'var(--color-critical)' : 'var(--color-high)';

    const frameworkCards = Object.values(fw).map(f => `
        <div class="compliance-fw-card">
            <div class="fw-header">
                <span class="fw-name">${f.name}</span>
                <span style="color:${statusColor(f.status)};font-weight:700;">${statusIcon(f.status)} ${f.status}</span>
            </div>
            <div class="fw-violations">${f.violations} control${f.violations !== 1 ? 's' : ''} violated</div>
        </div>`).join('');

    const sev = compliance.severity_breakdown || {};
    const overallColor = statusColor(compliance.overall_status);

    container.innerHTML = `
        <div class="compliance-card">
            <div class="compliance-header">
                <div>
                    <div class="compliance-status" style="color:${overallColor};">${statusIcon(compliance.overall_status)} ${compliance.overall_status}</div>
                    <div class="compliance-subtitle">${compliance.findings_mapped} findings mapped across ${compliance.frameworks_impacted} frameworks</div>
                </div>
                <div class="compliance-sev-row">
                    ${sev.CRITICAL ? `<span class="badge badge-critical">${sev.CRITICAL} Critical</span>` : ''}
                    ${sev.HIGH     ? `<span class="badge badge-high">${sev.HIGH} High</span>`         : ''}
                </div>
            </div>
            <div class="compliance-frameworks">${frameworkCards}</div>
            ${compliance.nist_controls?.length ? `
            <div class="compliance-controls-section">
                <div class="compliance-controls-title">NIST 800-53 Controls Triggered</div>
                <div class="compliance-controls-list">${compliance.nist_controls.slice(0,8).map(c => `<span class="ctrl-badge">${c}</span>`).join('')}</div>
            </div>` : ''}
        </div>`;
};



// ═══ Cloud Security Panel (Unified) ═══
(function initCloudSecurityPanel() {
    const cloudPanel = document.getElementById('cloud-security-panel');
    const btnClose = document.getElementById('btn-close-cloud-panel');
    const tabs = document.querySelectorAll('.cloud-tab');
    const tabContents = document.querySelectorAll('.cloud-tab-content');

    // Dropdown toggle
    const dropdown = document.getElementById('cloud-security-dropdown');
    const btnCloudSec = document.getElementById('btn-cloud-security');
    if (btnCloudSec) {
        btnCloudSec.addEventListener('click', (e) => {
            e.stopPropagation();
            dropdown.classList.toggle('open');
        });
    }
    document.addEventListener('click', () => { if(dropdown) dropdown.classList.remove('open'); });

    // Sub-item clicks open panel with correct tab
    const tabMap = { 'btn-cspm-panel':'cspm-tab', 'btn-container-panel':'container-tab', 'btn-bucket-panel':'bucket-tab' };
    Object.entries(tabMap).forEach(([btnId, tabId]) => {
        const btn = document.getElementById(btnId);
        if (btn) btn.addEventListener('click', () => {
            closeAllPanels();
            if (cloudPanel) cloudPanel.classList.add('active');
            activateCloudTab(tabId);
            if (dropdown) dropdown.classList.remove('open');
        });
    });

    // Tab switching
    tabs.forEach(tab => {
        tab.addEventListener('click', () => activateCloudTab(tab.dataset.tab));
    });

    function activateCloudTab(tabId) {
        tabs.forEach(t => t.classList.toggle('active', t.dataset.tab === tabId));
        tabContents.forEach(tc => tc.classList.toggle('active', tc.id === tabId));
    }

    // Close
    if (btnClose) btnClose.addEventListener('click', () => { if(cloudPanel) cloudPanel.classList.remove('active'); });
})();
