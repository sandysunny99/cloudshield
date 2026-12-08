# Real container verification

**Status: not run yet.**

The build sandbox has the Docker CLI but no Docker engine. It also has no Trivy, Syft or Grype, and its proxy blocks osv.dev and api.first.org. For those reasons, no real container or image has been inspected or scanned, and this file contains no scan results.

The pipeline tests in `backend/tests/test_vulnpipe.py` use synthetic reports (image `sha256:aaaa...`, ids `CVE-2099-*`). They check parsing and the decision rules. They are not evidence about any real image.

## How to run the acceptance checks on your machine

The steps below assume Docker Desktop, or a Docker engine on Linux. They change nothing on your containers.

1. Install the scanners and update their databases. Use the official install guides for Trivy, Syft and Grype, then run `trivy image --download-db-only` and `grype db update`.
2. Run the backend locally, on the same machine as Docker:
   ```bash
   cd backend
   pip install -r requirements.txt
   export JWT_SECRET=$(python -c "import secrets;print(secrets.token_urlsafe(48))")
   export CLOUDSHIELD_ADMIN_PASSWORD='choose-one' CLOUDSHIELD_ANALYST_PASSWORD='choose-another'
   python app.py
   ```
3. Run the frontend with `cd frontend && npm install && VITE_API_URL=http://localhost:5000 npm run dev`.
4. Open **Vulnerabilities**, sign in and press **Refresh discovery**. Compare the list with `docker ps --no-trunc`. This is check REAL-01.
5. Sign in as admin and approve one container. Sign in as analyst and press **Scan**. Trivy, Syft and Grype run against that container's image id. These are checks REAL-02 to REAL-04.
6. Press **Findings**, then **Investigate top findings**, then **Export OpenVEX**. These are checks REAL-05 to REAL-07.

## In CI (GitHub Actions)

The `real-scan` job in `.github/workflows/ci.yml` runs the same checks without a person at the dashboard:

1. It installs pinned Trivy, Syft and Grype releases and checks each download against its release checksum file.
2. It starts one public image (`python:3.11-slim` by default) with no network and a read-only root filesystem.
3. It runs `backend/scripts/real_verify.py`, which calls the dashboard's API routes through Flask's test client and checks REAL-01 to REAL-07.
4. It uploads `summary.json`, `summary.md`, `openvex.json` and the raw scanner output as a build artifact, kept for 30 days.

To run it on another image, use **Run workflow** on the Actions tab and enter the image, ideally pinned by digest. To run it on a different runner, such as InstaBox's `instabox-medium`, set the repository variable `SCAN_RUNNER`. The job never runs for pull requests.

## On a disposable Linux VM

Any VM with Docker works, for example an InstaBox machine. Install the tools with `.github/scripts/install-tools.sh scanners`, then:

```bash
pip install -r backend/requirements.txt
export PATH="$PWD/.tools/bin:$PATH"
trivy image --download-db-only && grype db update
docker run -d --name cs-verify --network none --read-only python:3.11-slim sleep 2400
python backend/scripts/real_verify.py --container cs-verify --out verification
```

Do not put AWS keys or API keys on a VM you do not control.

## If the backend stays on Render

Render has no Docker engine, so the Vulnerabilities panel there reports "Docker not connected". Run the scanners on your machine and upload the JSON files through **Import a scanner report**:

```bash
trivy image --format json -o trivy.json <image>
syft <image> -o syft-json=syft.json
grype sbom:syft.json -o json --file grype.json
```

Imported findings are labelled `imported`.

## Every 6 hours (GitHub Actions)

`.github/workflows/scheduled-scan.yml` runs the same checks every 6 hours and on demand (Actions, Scheduled scan, Run workflow). Set in the repository settings:

- variable `SCAN_IMAGES`: comma-separated public images, default `python:3.11-slim`. Each must have a `sleep` binary.
- variable `CLOUDSHIELD_API_URL`: for example `https://cloudshield-tya3.onrender.com`
- secret `CLOUDSHIELD_PUSH_PASSWORD`: the analyst password on that API

Without the last two, results are kept only as a 14-day artifact. To keep imported data across Render restarts, give the API a Postgres database through `VULNPIPE_DATABASE_URL`.

## Results

Record each run here: date (UTC), container and image id (redacted if needed), tool versions, database dates, evidence SHA-256 values, finding counts and limitations.

### 2026-12-07: `python:3.11-slim` on two Docker 29 engines

Both runs scanned the public image `python:3.11-slim`. Docker gave it the id `sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34`, which is its index digest under the containerd image store. Each run started the container `cs-verify` with `--network none --read-only` and ran `sleep`. The scanners were Trivy 0.73.0, Syft 1.57.2 and Grype 0.121.0, installed by `.github/scripts/install-tools.sh` with checksums verified.

**First run, before the fix (GitHub Actions, run 47840507262, Docker 29.4.2).** REAL-01, 01c, 02, 05, 06 and 07 passed. REAL-03 and REAL-04 failed: Syft was marked `identity_mismatch` and Grype was skipped. Syft and Grype report the image's config digest (`sha256:9d7e0f964ba1…`), not the engine's id. The fix (PR #6) also accepts a report whose manifest digest or repo digests contain the engine's id, and records `identity_via`.

**GitHub Actions, run 47842756078 (Docker 29.4.2), after the fix.** All checks passed.

**InstaBox VM (4 vCPU, 8 GiB, Docker 29.8.2), 2026-12-07 14:34:48Z to 14:35:00Z, after the fix.** All checks passed.

| Check | GitHub Actions | InstaBox |
| --- | --- | --- |
| REAL-01 discovery matches `docker ps` | pass (1 of 1) | pass (1 of 1) |
| REAL-01c no env or labels collected | pass | pass |
| REAL-02 scan refused before approval | pass (HTTP 403, then 200) | pass (HTTP 403, then 200) |
| REAL-03 Trivy, Syft, Grype completed | pass (Syft and Grype via repo digest) | pass (Syft and Grype via repo digest) |
| REAL-04 evidence hash-verified | pass (3 files) | pass (3 files) |
| REAL-05 findings bound to image and evidence | pass (263, 0 unlinked) | pass (263, 0 unlinked) |
| REAL-06 investigation, trace intact | pass (43 events, 5 affected, 0 not_affected) | pass (43 events, 5 affected, 0 not_affected) |
| REAL-07 OpenVEX valid | pass (5 statements) | pass (5 statements) |

Findings by severity, the same in both runs: CONFLICT 107, HIGH 54, MEDIUM 71, LOW 19, NEGLIGIBLE 2, UNKNOWN 10. CONFLICT means Trivy and Grype gave the same finding different severities. Both are kept.

InstaBox databases: Grype built 2026-12-07T06:29:24Z; Trivy updated 2026-12-07T13:03:22Z, downloaded 14:30:53Z. Evidence SHA-256 ids on InstaBox (copied from a terminal screenshot):

- trivy `878f0308610e1b5f73042f0aa3cc369472c9ef0fc553486cde1e1bcc6dfceffc`
- syft `8ac314c352a683417b4a84dd03988194dc51affbcf3172d3b40f1552e5f1b5a3`
- grype `2b2c7e16efcc18a964d0b74d6fd48472f831befb534bf64dac3d9cc87d869534`

The GitHub run's evidence and database dates are in its `real-verification-47842756078` artifact (kept 30 days).

Limitations: one public image, scanned in place. Reachability was not analysed. The counts describe this image on this date only and say nothing about scanner accuracy. The 5 `affected` statements cover only the findings the investigation was given (`--max-findings 5`), not all 263.
