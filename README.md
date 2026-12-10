# CloudShield

**Evidence-first container and cloud vulnerability intelligence.** CloudShield scans the images your Docker engine runs, traces every finding back to the raw scanner report, and uses a bounded AI investigation to propose a VEX status. A person still makes every decision that matters.

| Status | Active prototype · E3 (integration-tested on synthetic fixtures) |
|---|---|
| Verified | 149 backend tests pass; CI on every push |
| Not verified yet | Scans of real containers ([docs/REAL_CONTAINER_VERIFICATION.md](docs/REAL_CONTAINER_VERIFICATION.md)) |
| License | MIT |

## The problem

Container scanners list hundreds of CVEs per image, and teams triage them by severity alone. That buries the few findings that matter, and asking an LLM makes it worse unless every claim can be traced to evidence. CloudShield keeps the scanners as the source of truth. The agent may only look up missing evidence, and it can never mark a finding safe on its own.

It shows only what it collected. When something is missing, it says so: "Docker not connected", "scanner not installed", "not evaluated". See [docs/REAL_DATA_CONTRACT.md](docs/REAL_DATA_CONTRACT.md).

> Endpoint detection (the EDR agent, threat hunting and the malware sandbox) was removed in December 2026 so the project can focus on vulnerabilities and cloud security. It remains in git history.

## How it works

```mermaid
flowchart LR
    subgraph host["Host (read-only)"]
        D[Docker engine]
    end
    subgraph scan["Scanning"]
        T[Trivy: CVEs]
        S[Syft: SBOM]
        G[Grype: cross-check]
    end
    subgraph intel["Public advisories"]
        O[OSV]
        K[CISA KEV]
        E[FIRST EPSS]
    end
    D -- "docker ps / inspect, allow-listed" --> C[Collector]
    C --> T & S
    S --> G
    T & G --> R[(Raw reports, stored by SHA-256)]
    R --> F[Findings]
    F --> I[LangGraph investigation]
    O & K & E -- "exact CVE / GHSA id only" --> I
    I --> V[VEX candidate]
    V --> H{Admin review}
    H --> X[OpenVEX export]
```

The investigation is a LangGraph supervisor with four roles: researcher, container analyzer, threat intel and verifier. The LLM (NVIDIA or OpenAI) only chooses which missing piece of evidence to fetch next. Every tool call passes a deny-by-default policy (OPA when `OPA_URL` is set), and each step is written to a hash-chained trace. A run is capped at 80 steps and 60 tool calls, and stops after 3 policy denials (`backend/vulnpipe/graph.py`).

### VEX decisions

```mermaid
stateDiagram-v2
    [*] --> under_investigation: evidence missing or conflicting
    [*] --> affected: version in an affected range
    under_investigation --> affected: evidence resolves
    affected --> fixed: fresh scan of a different image shows the fix
    under_investigation --> not_affected: admin review only
    affected --> not_affected: admin review only
```

`not_affected` is never set automatically, and `fixed` needs a verified new image (`backend/vulnpipe/vex.py`).

## Trust boundaries

| Boundary | Control |
|---|---|
| Host to CloudShield | Read-only Docker calls through an allow-list; environment variables, labels and host paths are not collected |
| CloudShield to public sources | Only public CVE or GHSA ids leave the server; image names and package lists never do |
| LLM to tools | Deny-by-default tool policy, step and call budgets, hash-chained trace |
| Analyst to decisions | JWT roles: analysts investigate, admins approve assets and review VEX |
| CloudShield to AWS | Read-only collector; remediation runs on an in-memory rehearsal copy and never writes to AWS |

## What works today

| Area | What it does | Code |
|---|---|---|
| Container discovery | Read-only `docker ps` and `docker inspect` through an allow-list. | `backend/vulnpipe/docker_collector.py` |
| Scanning | Trivy (CVEs), Syft (SBOM), Grype (cross-check on the SBOM). Each scan is bound to the image id, and its raw output is stored under its SHA-256. Reports made elsewhere can be imported and are labelled as imported. | `backend/vulnpipe/scanners.py` |
| Investigation | Supervisor and four roles, policy-gated tools, hash-chained trace. | `backend/vulnpipe/graph.py`, `policy.py`, `trace.py` |
| VEX | Conservative candidates and validated OpenVEX export. | `backend/vulnpipe/vex.py` |
| Advisories | OSV, CISA KEV and FIRST EPSS, queried by exact CVE or GHSA id only. | `backend/vulnpipe/advisories.py` |
| CVE observatory | Public intelligence for the CVEs open in your scanned images only; no global statistics. | [docs/CVE_OBSERVATORY.md](docs/CVE_OBSERVATORY.md) |
| Cloud posture | Read-only AWS collector (S3, IAM, security groups) with coverage gaps, plus OPA and built-in policies. | `backend/services/aws_service.py`, `opa_service.py` |
| Remediation | Plan, four-eyes approval, dry run, execute on an in-memory copy, verify, roll back. | `backend/services/remediation_workflow.py` |
| Access | JWT roles (viewer, analyst, admin). | `backend/services/auth_service.py` |

## Limitations

Not done yet: reachability analysis, Kubernetes, Prowler import, StorageShield malware scanning, and evaluation on real images. No scan of a real container has been recorded yet. A found CVE means a vulnerable package is installed, not that it can be exploited. See [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) and [docs/AGENTIC_ROADMAP.md](docs/AGENTIC_ROADMAP.md).

## Run it locally (with Docker)

```bash
cd backend
pip install -r requirements.txt
export JWT_SECRET=$(python -c "import secrets;print(secrets.token_urlsafe(48))")
export CLOUDSHIELD_ADMIN_PASSWORD='...' CLOUDSHIELD_ANALYST_PASSWORD='...'
python app.py                    # http://localhost:5000

cd ../frontend
npm install
VITE_API_URL=http://localhost:5000 npm run dev   # http://localhost:5173
```

Install Trivy, Syft and Grype on the same host to scan. Without them, scans report `scanner_unavailable`.

## Hosting

* Frontend: Vercel (`cloudshield-vtah.vercel.app`).
* API: Render (`cloudshield-tya3.onrender.com`, see `render.yaml`). Render has no Docker engine, so use **Import a scanner report** there.

Set these keys in Render's Environment tab only:

* `JWT_SECRET` and the user passwords.
* Optional: `NVIDIA_API_KEY`, `METADEFENDER_API_KEY`, `VIRUSTOTAL_API_KEY`, `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`, `OPA_URL`.

## Main API routes

| Method | Path | Role |
|---|---|---|
| GET | `/api/vuln/status` | analyst |
| GET | `/api/vuln/assets?refresh=1` | analyst |
| POST | `/api/vuln/assets/<id>/approve` | admin |
| POST, GET | `/api/vuln/scans` | analyst |
| POST | `/api/vuln/import` | analyst |
| GET | `/api/vuln/findings` | analyst |
| POST, GET | `/api/vuln/investigations` | analyst |
| GET | `/api/vuln/vex`, `/api/vuln/vex/export` | analyst |
| POST | `/api/vuln/vex/<finding>/review` | admin |
| POST | `/api/vuln/fix-check` | analyst |
| POST | `/api/scan/cloud`, `/api/scan/aws` | public with a posted config / analyst for live AWS |
| * | `/api/remediation/*` | analyst drafts, admin approves and executes |

## Tests

```bash
cd backend && python -m pytest tests/
```

Last run on a fresh clone (9 December 2026, commit `318ecf8`): **149 passed, 8 skipped**. CI runs the same suite plus the SQL store and policy-parity tests ([.github/workflows/ci.yml](.github/workflows/ci.yml)).

The tests use synthetic fixtures only. They check parsing, policy and decision rules, not real-world accuracy.

## Repository layout

| Path | What is there |
|---|---|
| `backend/vulnpipe/` | Container discovery, scanners, advisories, LangGraph investigation, VEX, trace |
| `backend/services/` | AWS posture, OPA client, remediation workflow, auth |
| `backend/tests/` | pytest suite |
| `frontend/src/` | Vite dashboard (vulnerabilities, CVE observatory, cloud posture, agent trace) |
| `policies/`, `opa/` | Rego policies for agent tools and cloud checks |
| `docs/` | Architecture, data contract, limitations, security findings, API reference |

## License

MIT. See [LICENSE](./LICENSE). Third-party tools are listed in [docs/THIRD_PARTY_REUSE.md](docs/THIRD_PARTY_REUSE.md).
