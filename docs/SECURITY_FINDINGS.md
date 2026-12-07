# CloudShield security findings register

Audit of `sandysunny99/cloudshield` at commit `8a3d894` (1 May 2026), done on 7 December 2026.
Fixes are on branch `claude/harden-p0-remediation-ui` (PR #2).

Every "Confirmed" item was read in the source before it was changed, and the
tests in `backend/tests/test_hardening.py` cover it. "Proposed" items are not
implemented.

| ID | Status | Where (at 8a3d894) | What was wrong | Fix | Test |
|----|--------|-----------------|----------------|-----|------|
| C-01a | Confirmed, fixed | `backend/app.py` `/api/agent-keys`; `/api/dashboard-summary` | Agent HMAC signing key returned to unauthenticated callers | Admin token required; summary returns only "configured" | `test_agent_key_needs_admin`, `test_dashboard_summary_does_not_leak_key` |
| C-01b | Confirmed, fixed | `render.yaml` | `AGENT_KEYS=default-agent-key-123` committed | `sync: false`. **Rotate the key**, because the old value stays in git history | n/a |
| C-01c | Confirmed, fixed | `backend/services/auth_service.py` | Hard-coded `admin`/`analyst` with `password123`; default JWT secret `super-secret-dev-key`; tokens valid for 24 h | Env-provided hashed passwords, no default secret, 8 h tokens, `require_role` | `test_old_default_password_rejected`, `test_forged_token_rejected` |
| C-01d | Confirmed, fixed | `backend/services/aws_service.py` | Ambient credentials of any privilege; no write guard; errors read as "not public"/"private"; no pagination; single region | Read-only client hook, optional 15-minute assumed role, pagination, regions, `coverage_gaps` | `TestReadOnlyCollector` |
| C-01e | Confirmed, fixed | `backend/app.py` `/api/agent/events`, `/api/agent/report` | Unauthenticated telemetry ingest (data poisoning) | HMAC and nonce on both; agent signs requests | `test_unsigned_agent_events_rejected`, `test_signed_agent_events_accepted_once` |
| C-01f | Confirmed, fixed | `backend/app.py` `get_cf_ip` | Client-controlled `CF-Connecting-IP` used for rate limiting and blocking | Trusted only with `TRUST_CF_CONNECTING_IP=true` | `test_spoofed_cf_header_not_trusted_by_default` |
| C-02a | Confirmed, fixed | `backend/services/opa_service.py` `_evaluate_builtin` | IAM wildcard check read `role.policy`, and encryption check was `not bucket["encryption"]`. The collector produces `policies[]` and `{"enabled": false}`, so neither was ever flagged for live AWS | Shape-aware checks, unknown kept as unknown | `TestPolicyCompleteness`; 2 existing tests that were failing now pass |
| C-02b | Confirmed, fixed | `opa_service._normalize_input` | Dropped containers, RDS and VPCs; missing S3 encryption defaulted to `True` | Pass-through and `None` for unknown | `test_containers_are_not_dropped_by_normalizer` |
| C-03 | Confirmed, fixed | `backend/services/trivy_service.py` `_scan_via_osv_fallback` | Queried OSV by package name with no version and listed every advisory as an image vulnerability | Returned as `unverified_advisories`; zero findings; UI explains | `test_name_only_advisories_are_not_findings` |
| C-04 | Confirmed, fixed | `backend/app.py` `/api/agent/events` | `process_event` used without import, so every event raised `NameError` after storage | Imported; Redis outage degrades cleanly | `test_signed_agent_events_accepted_once` |
| C-05a | Confirmed, fixed | `backend/app.py` `block_ip_in_cloudflare` | Automatic edge block with no dry run (the caller is currently unused) | `AUTO_BLOCK_MODE=dry_run` by default | n/a |
| C-05b | Added | `backend/services/remediation_workflow.py` | No approval-gated remediation existed. `remediation.py` produces text only | Plan, four-eyes approval, dry run, stale check, execute once, verify, rollback, kill switch. **Mock executor only** | `TestRemediationWorkflow`, `test_remediation_api_flow` |
| C-06 | Partly confirmed, partly fixed | `backend/app.py` `/api/hunt`, `services/sandbox_service.py` | Hunt added a fabricated `MOCK-ENDPOINT` row; simulated sandbox IOCs raised HIGH alerts; `_is_private_ip` misclassified 172.2x–172.3x | Removed, labelled `simulated`, `ipaddress` | `test_hunt_returns_no_fabricated_rows`, `TestSandboxSafety` |
| S-01 | Confirmed, fixed | `services/sandbox_service.py` | Target put into `sh -c` after stripping only quotes and `;` | Passed via env, quoted, `--cap-drop ALL`, input length and control-character checks | `test_target_not_interpolated_into_shell` |
| S-02 | Confirmed, fixed | `frontend/src/dashboard.js` container table | Scanner and feed text written to `innerHTML` unescaped | `escapeHtml` | manual |
| S-03 | Confirmed, not fixed | repo root | `instance/cloudshield.db`, `backend/instance/cloudshield.db`, `build/`, three `.exe` files committed | Proposed: remove from git and ship the agent as a release artifact | n/a |
| C-07 | Not applicable yet | n/a | No runtime sensor in the code. Suricata/Wazuh appear only in `docker-compose.yml` and `filebeat.yml` | Proposed only | n/a |
| C-08 | Not applicable yet | n/a | Single-tenant app with no tenant IDs. Remediation plans are in process memory | Proposed: tenant scoping and a durable plan store | n/a |

## Test run
`cd backend && python -m pytest tests/ -q` gives **63 passed**. That is 30 existing tests (2 were failing before this branch) and 33 new ones. No network, cloud credentials, Docker, Redis or Trivy were used.

## Deploy checklist
1. Set `JWT_SECRET` (32+ chars), `CLOUDSHIELD_ADMIN_PASSWORD_HASH`, `CLOUDSHIELD_ANALYST_PASSWORD_HASH` (werkzeug hashes) and a **new** `AGENT_KEYS`.
2. Give agents the new key through `CLOUDSHIELD_AGENT_KEY`.
3. For live AWS, create a role with `docs/aws-readonly-policy.json`, then set `CLOUDSHIELD_AWS_ROLE_ARN` (and optionally `CLOUDSHIELD_AWS_EXTERNAL_ID`, `CLOUDSHIELD_AWS_REGIONS`).
4. Leave `AUTO_BLOCK_MODE=dry_run` and `REMEDIATION_KILL_SWITCH` as they are unless you mean to change them.
