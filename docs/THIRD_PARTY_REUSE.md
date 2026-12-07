# Third-party tools and code: what is used, adapted or only proposed

No third-party source code is copied into this repository. External tools are called as separate programs, or as Python libraries listed in `backend/requirements.txt`.

| Component | How CloudShield uses it | Status |
|---|---|---|
| LangGraph (MIT) | Python library: `vulnpipe/graph.py` state graph | **Used** (`langgraph>=1.0,<2`, tested with 1.2.25) |
| Trivy (Apache-2.0) | CLI called by `vulnpipe/scanners.py`: `trivy image --image-src docker --scanners vuln --format json` | **Adapter built**; not run in the build sandbox (not installed there) |
| Syft (Apache-2.0) | CLI: `syft docker:<image-id> -o syft-json` | **Adapter built**; not run here |
| Grype (Apache-2.0) | CLI on the Syft SBOM: `grype sbom:<file> -o json` | **Adapter built**; not run here |
| OSV.dev API | Advisory content by exact id | **Adapter built**; unreachable from the build sandbox, tests mocked |
| CISA KEV feed | Download to a local cache; exact CVE match | **Built** (from PR #3); test fixture only with `KEV_ALLOW_FIXTURE=1` |
| FIRST EPSS API | Score by CVE id | **Adapter built**; tests mocked |
| OpenVEX v0.2.0 | Output format and validator | **Built** from the spec text; not checked against the published JSON schema file |
| Open Policy Agent | Optional decision service (`OPA_URL`), policy in `policies/agent_tools.rego` | **Policy written**; OPA not installed here, so the Rego file is untested. The Python copy is tested |
| NVIDIA vulnerability-analysis blueprint | Agent-role design reference only | **Not run, no code copied** |
| Prowler, DockerDNA, Trivy Operator, ClamAV, YARA-X, Semgrep, Promptfoo, OpenTelemetry | — | **Proposed** |

## Sunil Gentyala repositories

For each of these, the source, license and dependencies have **not** been reviewed and nothing has been imported. Each needs that review before adapting any code.

| Repository | Intended use | Status |
|---|---|---|
| cyberfuse-ci | Advisory normalisation and correlation | Candidate, not reviewed |
| DockerDNA | Layer, config and secret analysis on the same approved image | Candidate, not reviewed |
| gsh-framework | Detection playbooks for agent behaviour (CloudShield's own monitor is GSH-*inspired* only) | Candidate, not reviewed |
| AegisSwarm-Core | Agent identity and approval concepts | Candidate, not reviewed |
| contextguard | MCP tool integrity, only if MCP is adopted | Candidate, not reviewed |
| marksentry | Secure document handling for StorageShield | Candidate, not reviewed |
| genai-llm-pentest-harness, argus | Isolated agent security tests | Candidate, not reviewed |
| VigilAgent | CI review of AI-written code | Candidate, not reviewed |
