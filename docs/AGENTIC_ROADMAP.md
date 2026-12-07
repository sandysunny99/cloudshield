# Agentic CloudShield: roadmap mapped onto the current code

**Status: partly built.** See the status update below; anything not listed there is proposed.

## Status update (branch `claude/agentic-vuln-pipeline`)

EDR is out of scope for now and was removed. Built and tested since this roadmap was written:

* Container discovery: read-only Docker discovery.
* Scanning: Trivy, Syft and Grype adapters with image-id binding and hashed evidence.
* Threat intel: OSV, KEV and EPSS by exact id.
* Investigation: a LangGraph supervisor with policy-gated, read-only tools, a defence monitor and a hash-chained trace.
* VEX: OpenVEX candidates with admin review.

See `ARCHITECTURE_AGENTIC.md`. The rest of the blueprint is still proposed; the earlier plane-by-plane table is in git history and its open items are listed under "Proposed next steps" in `ARCHITECTURE_AGENTIC.md`.

## Resume-safe wording (today)
"Built a vulnerability investigation pipeline:
* read-only Docker discovery;
* Trivy, Syft and Grype scans bound to image ids with hashed raw evidence;
* a LangGraph supervisor whose LLM planner can only choose among evidence-gathering steps, behind a deny-by-default tool policy with a hash-chained audit trail;
* conservative OpenVEX output (unknown means under investigation; not_affected only by human review).
Hardened the Flask API with role-based auth, a read-only AWS collector and an approval-gated remediation workflow, backed by 114 automated tests."

Do not claim real-world accuracy, scanned production containers, Prowler, Kubernetes or StorageShield until they are built and measured.
