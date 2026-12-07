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

## Results

None yet. Record each run here: date (UTC), container and image id (redacted if needed), tool versions, database dates, evidence SHA-256 values, finding counts and limitations.
