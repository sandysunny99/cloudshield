# Known limitations

* **One image verified so far.** `python:3.11-slim` passed every REAL check on GitHub Actions and on an InstaBox VM (2026-12-07), and its reports were imported into the Render API on 2026-12-08. See `REAL_CONTAINER_VERIFICATION.md`. Nothing here measures accuracy.
* **Reachability is never analysed.** Every assessment says `reachability: unknown`.
* **Version comparisons.** These are done only for PyPI (PEP 440) and plain semver ecosystems. Distro packages (deb, rpm, apk) rely on the scanner's distro data. For them, the advisory check stays "unknown".
* **"Affected" is the conservative default.** A scanner match with no contradicting evidence is marked affected. The candidate still needs an admin review before it is published.
* **Image scope only.** Image scans do not cover mounted volumes, the writable layer, runtime-installed packages or the host kernel.
* **Storage.** Set `VULNPIPE_DATABASE_URL` to a Postgres URL and assets, findings, cases and raw evidence are kept in two tables (`vulnpipe_items`, `vulnpipe_evidence`), so they survive restarts. Without it they live in a JSON file, locked across gunicorn workers on one host. On Render that file is lost on every restart, redeploy or free-plan sleep. Scan jobs run in a background thread.
* **Trace integrity.** The hash chain detects edits, deletions and reordering. It cannot detect truncation of the newest events, because there is no external signed checkpoint.
* **OPA policy.** CI runs the Rego file under OPA 1.23 against the Python copy of the same rules (34 cases) and `opa check --strict`. A live OPA server (`OPA_URL`) has not been tried.
* **OpenVEX validation.** The validator implements the v0.2.0 rules as written. It has not been run against the published schema file.
* **No tenants.** Every signed-in user sees all assets.
* **Cloudflare edge blocking has no trigger.** The failed-auth handler is never called, and in any case it stays dry-run unless `AUTO_BLOCK_MODE=enforce` is set.
* **Wazuh Cloud key.** It is shown only as configured. The console API cannot read alerts.
* **Not real-time.** Scans run when an analyst asks, or every 6 hours from the `Scheduled scan` GitHub workflow, which only sees public images it starts itself. The older 6-hour job in `services/scheduler_service.py` uses the previous Trivy code and does nothing on Render, which has no scanners and no Docker.
* **Docker 29 image ids.** With the containerd image store, the engine's image id is the index digest and Syft and Grype report the config digest. Reports are bound to the image through its repo or manifest digests (`identity_via: repo_digest`).
* **Imports through Render.** Cloudflare in front of Render rejected a full 1.3 MB Grype report (HTTP 403). `push_to_render.py --slim` sends only the fields the importer reads; the full report stays with the scanning host.
* **AI planner not verified.** The verified runs used the rule-based planner. The LLM planner (OpenAI, NVIDIA or a self-hosted Ollama) is wired but has not been run against real findings. With Ollama on a CPU-only box, each case makes at most 8 model calls by default and switches to the rules after the first failed call, so a sleeping or slow box cannot stall an investigation.
* **CVE observatory covers detected CVEs only.** Public records, KEV and EPSS are fetched for CVEs found in your images, at most 120 records per fetch. The global catalogue, NVD, OSV and GHSA scores and the CWE hierarchy are not ingested. EPSS could not be reached from the development container, so the EPSS path is tested with mocks only until it runs on Render. See `CVE_OBSERVATORY.md`.
