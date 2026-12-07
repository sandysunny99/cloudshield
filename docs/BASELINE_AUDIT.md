# Baseline audit (7 December 2026)

Repository: `github.com/sandysunny99/cloudshield`. Original audit commit `8a3d894`; PR #2 (merged) and PR #3 (`claude/dashboard-remediation-ui`, head `c43e1bf`) came first. This audit covers branch `claude/agentic-vuln-pipeline`, which starts from `c43e1bf`.

Labels: **confirmed** means read in the code and, where possible, shown by a test. **Fixed** means changed on this branch with a test. **Open** means still true.

## Scope change: EDR removed

The owner asked to focus on vulnerabilities and cloud security and remove EDR for now. Removed on this branch (all of it stays in git history):

| Removed | Where it was |
|---|---|
| Endpoint agent, build scripts, PyInstaller output and three committed `cloudshield-agent.exe` builds | `agent/`, `build/`, `dist/`, `backend/dist/`, `backend/static/`, `build_agent.ps1`, `cloudshield-agent.spec`, `install_service.ps1`, `update_agent.py`, `add_agent_polling.py`, `run_demo_stack.ps1` |
| Agent telemetry, HMAC and nonce routes | `/api/agent-scan`, `/api/agent/report`, `/api/agent/events`, `/api/agent-status`, `/api/agent-keys`, `/api/download-agent` |
| Threat hunting over agent events, SSE stream | `/api/hunt`, `/api/stream`, `HuntEvent`, `services/opensearch_service.py`, `services/correlation_engine.py` |
| Malware sandbox detonation | `/api/sandbox/analyze`, `services/sandbox_service.py` |
| UI: Malware sandbox, Network (Suricata), EDR (Wazuh), Threat hunting, Deploy Agent | `frontend/index.html`, `frontend/src/dashboard.js` |

File-hash reputation (MetaDefender, VirusTotal) stays available at `GET /api/intel/hash/<hash>`.

## Fake or sample data in operational paths

| # | Finding | Status |
|---|---|---|
| F-1 | `/api/security-metrics` returned three invented blocked IPs, invented attack counts, `+12` "baseline" attack IPs, a rate of 14 and a peak of 125 when nothing was recorded | **Fixed**: real counters only (test `test_no_fabricated_metrics_or_timeline`) |
| F-2 | `/api/soc-timeline` returned six invented events (EDR lsass injection, S3, Trivy, WAF) when empty | **Fixed**: empty means empty |
| F-3 | Image scan without Trivy queried OSV by a package name guessed from the image name | **Fixed**: `scanner_unavailable`, totals unknown, no network call (`test_no_scanner_means_not_scanned`) |
| F-4 | Remediation inventory seeded from `sample_data/bad_aws_config.json` plus an invented `sg-demo-web` | **Fixed**: starts empty; loaded only from a live read-only AWS collection |
| F-5 | Investigations offered `use_sample` and the UI button "Investigate sample AWS config" | **Fixed**: uses the last live collection or an explicit config; otherwise `409 no_evidence` |
| F-6 | KEV lookups fell back to a synthetic fixture (`CVE-2099-*`) when no cache existed | **Fixed**: fixture only with `KEV_ALLOW_FIXTURE=1` (tests); otherwise unavailable |
| F-7 | Global risk showed a green `0/100 LOW` before any scan | **Fixed**: "not evaluated" until findings exist |
| F-8 | Status bar said "System Healthy" when no agent or scan existed | **Fixed**: "Not scanned yet" / "Docker not connected" |
| F-9 | Front end `_demo_mode` banner and a hidden "Before/After (Demo Mode)" section remain | **Open**, unreachable from the current backend |

## Defects found while auditing

| # | Finding | Status |
|---|---|---|
| D-1 | `app.py` used `requests` for Cloudflare block and unblock but never imported it, so those calls raised `NameError` | **Fixed** |
| D-2 | `handle_failed_auth` (which feeds Cloudflare blocking) is defined but never called, so automatic edge blocking has no trigger | **Open**; documented, not wired |
| D-3 | The OPA helper functions in `app.py` were used only by the removed agent route | Removed with it |
| D-4 | Committed SQLite database files and many one-off scripts at the repository root (`fix_*.py`, `old_*.js`, ...) | **Open**: reported, not deleted |

## Tests

Before this branch: 85 passed. After: `cd backend && python -m pytest tests/` gives **114 passed** (EDR tests removed, 33 pipeline tests added). `npx vite build` succeeds.
