# CloudShield

CloudShield is a vulnerability and cloud security dashboard. It finds the containers a Docker engine is running, scans their images with Trivy, Syft and Grype, and links every finding to the raw report it came from. A bounded LangGraph investigation then checks advisories, the SBOM and threat intelligence, and proposes an OpenVEX status for each finding. It also checks AWS configuration read-only and runs an approval-gated remediation workflow on a rehearsal copy.

It shows only what it collected. When something is missing, it says so: "Docker not connected", "scanner not installed", "not evaluated". See [docs/REAL_DATA_CONTRACT.md](docs/REAL_DATA_CONTRACT.md).

> Endpoint detection (the EDR agent, threat hunting and the malware sandbox) was removed in December 2026 so the project can focus on vulnerabilities and cloud security. It remains in git history.

## What works today

| Area | What it does | Code |
|---|---|---|
| Container discovery | Read-only `docker ps` and `docker inspect` through an allow-list. Environment variables, labels and host paths are not collected. | `backend/vulnpipe/docker_collector.py` |
| Scanning | Trivy (CVEs), Syft (SBOM), Grype (cross-check on the SBOM). Each scan is bound to the image id, and its raw output is stored under its SHA-256. Reports made elsewhere can be imported and are labelled as imported. | `backend/vulnpipe/scanners.py` |
| Investigation | LangGraph supervisor with researcher, container-analyzer, threat-intel and verifier roles. The LLM (NVIDIA or OpenAI) chooses only among the steps whose evidence is missing. Tool calls pass a deny-by-default policy (OPA if `OPA_URL` is set). Every step goes into a hash-chained trace. | `backend/vulnpipe/graph.py`, `policy.py`, `trace.py` |
| VEX | Conservative candidates: conflicts and gaps give `under_investigation`. `not_affected` is set only by admin review, and `fixed` only after a verified new image. OpenVEX export includes validation. | `backend/vulnpipe/vex.py` |
| Advisories | OSV, CISA KEV and FIRST EPSS, queried by exact CVE or GHSA id only. | `backend/vulnpipe/advisories.py` |
| Cloud posture | Read-only AWS collector (S3, IAM, security groups) with coverage gaps, plus OPA and built-in policies. | `backend/services/aws_service.py`, `opa_service.py` |
| Remediation | Plan, four-eyes approval, dry run, execute on an in-memory copy, verify, roll back. Nothing is written to AWS. | `backend/services/remediation_workflow.py` |
| Access | JWT roles (viewer, analyst, admin). Admins approve assets and review VEX. | `backend/services/auth_service.py` |

Not done yet: reachability analysis, Kubernetes, Prowler import, StorageShield malware scanning, and evaluation on real images. See [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) and [docs/ARCHITECTURE_AGENTIC.md](docs/ARCHITECTURE_AGENTIC.md). No scan of a real container has been recorded yet: [docs/REAL_CONTAINER_VERIFICATION.md](docs/REAL_CONTAINER_VERIFICATION.md).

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

The tests use synthetic fixtures only. They check parsing, policy and decision rules, not real-world accuracy.

## License

MIT. See [LICENSE](./LICENSE). Third-party tools are listed in [docs/THIRD_PARTY_REUSE.md](docs/THIRD_PARTY_REUSE.md).
