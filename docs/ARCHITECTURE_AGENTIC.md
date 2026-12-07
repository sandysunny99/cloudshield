# Agentic vulnerability investigation: what exists and what is proposed

## Built and tested (branch `claude/agentic-vuln-pipeline`)

```mermaid
flowchart TD
  D[Docker engine chosen by the operator] -->|docker ps / inspect, allow-listed| C[docker_collector]
  C --> A[(assets + images)]
  A -->|admin approves| S[scanners: Trivy, Syft, then Grype on the SBOM]
  I[Imported Trivy/Syft/Grype JSON] --> S
  S --> E[(raw evidence by SHA-256)]
  S --> F[(normalised findings)]
  F --> G[LangGraph supervisor]
  G --> R[researcher: OSV by CVE/GHSA]
  G --> K[container analyzer: SBOM]
  G --> T[threat intel: KEV, EPSS]
  G --> V[verifier: assessment]
  R & K & T -->|policy check, then broker| G
  V --> X[OpenVEX candidates]
  X -->|admin review| Y[reviewed statements, export + validation]
  G --> L[(hash-chained trace)]
```

* **Supervisor routing.** For each finding the supervisor lists only the steps whose evidence is missing. With an LLM configured (`NVIDIA_API_KEY` or `OPENAI_API_KEY`), the model picks one of those options. A reply outside the list is refused and the rules pick. `CLOUDSHIELD_AGENT_PLANNER=rules` turns the model off.
* **Tools.** `osv_lookup`, `epss_lookup`, `kev_lookup` and `sbom_lookup`, all read-only and typed in `agents/broker.py`. The policy (`vulnpipe/policy.py`, mirrored in `policies/agent_tools.rego`) denies by default and allows only case-scoped public identifiers and this case's image. If `OPA_URL` is set, OPA decides; when OPA cannot be reached, the call is denied.
* **Defence monitor.** It halts the case after 3 denials or a repeated identical call. A halt is recorded as an incident.
* **Trace.** Each route, tool call, denial and assessment is an event chained by hash (`vulnpipe/trace.py`). `GET /api/vuln/investigations/<id>` re-verifies the chain.
* **Limits.** Agents cannot scan, approve, execute, publish or change anything. Scans are started by an analyst, assets are approved by an admin, and VEX statements are reviewed by an admin.

## Decision record: LangGraph in the backend, not the NVIDIA blueprint service

* **Context.** The NVIDIA Vulnerability Analysis blueprint uses four agents: CVE research, container analysis, exploitability and VEX categorisation. It takes CVE ids and an image as input, and uses NeMo Agent Toolkit, NIM inference and its own services.
* **Decision.** Keep CloudShield's Flask backend and implement the same roles as a LangGraph graph: researcher, container analyzer, threat intel and verifier. Inference is optional and configurable, so no GPU or particular model is required.
* **Why.**
  * Render runs Python 3.11 with no GPU.
  * The blueprint's stack and keys were not available here.
  * Private image data must stay local; only public CVE ids leave the server.
* **Not done.**
  * The blueprint was not run, and none of its code was copied. It is an architectural reference only.
  * Its exploitability step (code reachability) has no equivalent here yet. Reachability is always `unknown`.

## Proposed next steps (not built)

1. Reachability evidence: entrypoint and import analysis for language packages, read-only.
2. Prowler JSON import for cloud posture. Kubernetes read-only collector (namespace-scoped RBAC). Trivy Operator report import.
3. StorageShield: object-version-bound ClamAV / YARA-X scans of approved objects only.
4. OpenTelemetry export of trace events. Promptfoo cases for injection via advisory text.
5. An evaluation on analyst-labelled findings from real images. No accuracy numbers will be published before that exists.
