# Real-data contract

CloudShield shows only what it collected, with where and when it came from. When something is missing it says so.

## States the API and dashboard use

| Situation | What CloudShield shows |
|---|---|
| Docker CLI missing on the backend host | `cli_missing` ("Docker not connected") |
| Docker engine unreachable | `not_connected` |
| No containers | empty list with the reason, never sample rows |
| Container discovered but not approved | listed; scanning refused with `not_approved` until an admin approves it |
| Scanner not installed | scan run `scanner_unavailable`; totals unknown, not zero |
| Scanner failed or output unusable | scan run `failed` with a redacted message |
| Report describes another image | `identity_mismatch`; no findings recorded |
| Completed scan, nothing found | zero findings for that image within the recorded scan scope |
| Advisory source unreachable | `unavailable`; the verdict records it as a gap |
| KEV feed not downloaded | `unavailable` (never the test fixture) |
| Evidence incomplete or conflicting | VEX `under_investigation` |
| LLM not configured or wrong | the rule planner decides; the case records `planner: rules` |
| AWS not connected | remediation inventory `not_connected`; investigations return `no_evidence` |
| No scan yet | global risk "not evaluated" |

## What every finding carries

* `image_id`: the local immutable image id (`sha256:...`). Registry digests are kept when Docker reports them and never invented for local builds.
* `observations.<scanner>`: run id, evidence id (SHA-256 of the raw report), provenance (`live` or `imported`), tool version, severity and its source, fixed version, time observed.
* `component`: name, installed version, purl.
* `assessment` (after an investigation): applicability, `reachability: unknown`, candidate VEX status, reasons, conflicts, gaps, evidence ids, review state.

Raw reports are stored byte-for-byte under `VULNPIPE_DIR/evidence/<sha256>.json` (git-ignored). A file whose hash no longer matches is refused.

## Rules

1. No fixture, seed, random value or example output flows into an operational view. Synthetic data lives only in `backend/tests/` and `sample_data/` and is loaded by tests explicitly.
2. A finding that disappears is not fixed. `fixed` needs a new image, completed scans by the same scanners, and an SBOM showing the component changed.
3. `not_affected` is never automatic. An admin sets it with an OpenVEX justification or an impact statement.
4. Missing KEV entry, low EPSS or no known exploit never lowers a status.
5. Only public identifiers (CVE, GHSA) are sent to advisory services. Image names, paths and code are not.
6. Imported reports are labelled `imported` with their own creation time; they are not presented as live.
