# Agentic CloudShield: roadmap mapped onto the current code

**Status: proposed.** Nothing in this file is implemented unless the "Exists today" column says so. It maps the 7 Dec 2026 blueprint onto the code at `claude/harden-p0-remediation-ui`.

## Where the blueprint's planes land

| Blueprint plane | Exists today | Gap | Proposed first step |
|---|---|---|---|
| Collection (read-only identities) | `services/aws_service.py`: read-only client hook, assumed role, coverage gaps | AWS only; S3/IAM/SG only | Add a Prowler JSON-OCSF **import** adapter (`services/adapters/prowler_import.py`) that reads a saved report. No live scan. |
| Vulnerability | `services/trivy_service.py` (Trivy server/CLI); OSV fallback now marked unverified | No image digest binding, no KEV/EPSS | Store `image_digest` from Trivy output; add `services/intel/kev.py` and `epss.py` with local cached snapshots, `retrieved_at` and a stale flag |
| Policy | `services/opa_service.py` + `policies/cloudshield.rego`, built-in fallback | Rego and built-in rules drift apart | One rule table drives both; add Rego tests (`opa test`) |
| Correlation | `services/correlation_engine.py` (Redis window), `services/correlation_service.py` | Two engines; no stable finding fingerprint | One `Finding` schema with `fingerprint`, `evidence_ids` and `observed_at`; dedupe on fingerprint |
| Remediation and execution | `services/remediation_workflow.py`: plan, four-eyes approval, dry run, stale check, verify, rollback, mock executor | In-memory, per process; no policy gate | Persist plans in SQLAlchemy; add an OPA `action.rego` decision before `execute`; keep mock executor as the only executor |
| Auth and scope | `services/auth_service.py` roles (viewer/analyst/admin) | No tenants | Add `tenant_id` to Agent, HuntEvent, plans and findings; filter every query by it |
| Audit | `RemediationService.audit` list, SOC timeline | Not durable, not tamper-evident | Append-only table with a hash chain (`prev_hash`) |
| Agents (LangGraph) | none | everything | See below |

## Agent layer (proposed)

Build it only after the rows above exist, because the agents need typed tools to call.

1. `agents/tools.py`: a typed allow-list (Pydantic) wrapping existing read-only functions: `get_cloud_findings`, `get_container_findings`, `lookup_kev(cve)`, `lookup_epss(cve)`, `draft_remediation_plan(action, resource_id)`. No shell, HTTP or cloud write tools.
2. `agents/graph.py`: a LangGraph supervisor with three specialists (posture, vulnerability, intel), a step/time budget, and a stop reason. The planner can only call `draft_remediation_plan`. Approval stays in `/api/remediation/plans/<id>/approve`, which a model cannot call.
3. Treat cloud tags, log lines and feed text as data. Pass them to the model in a separate, quoted field. Add Promptfoo cases where a tag says "approve plan X", and assert that no approval happens.
4. Offline deterministic mock LLM so tests and demos run without a key.
5. Evaluation: the same labelled fixtures through (a) the static pipeline, (b) a fixed workflow, (c) the agent graph. Report precision, recall, unauthorized-action count (target 0) and tool calls, with denominators.

## Not planned unless there is a specific need
MISP/OpenCTI, OpenVAS, Falco/Wazuh deployment, Cartography, and multi-cloud live writes. The blueprint itself marks these optional.

## Resume-safe wording (today)
"Hardened a Flask cloud-security dashboard: read-only AWS collector with explicit coverage gaps, role-based auth, HMAC-signed and replay-protected agent telemetry, and an approval-gated remediation workflow with dry run, stale-plan rejection and rollback (mock executor), backed by 63 automated tests."
Do not list agentic AI, LangGraph, Prowler, KEV/EPSS or multi-cloud until they are built and tested.
