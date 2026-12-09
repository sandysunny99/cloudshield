"""Ask GitHub Actions to scan public images, because the API host has no Docker.

The API never pulls or runs an image itself. It starts the repository's
"Scheduled scan" workflow with workflow_dispatch; the runner scans each image
with Trivy, Syft and Grype and pushes the real reports back through
/api/vuln/import. Nothing is stored here until those reports arrive.

Settings (environment of the API host):
  GITHUB_DISPATCH_TOKEN  fine-grained token with "Actions: read and write" on the repository
  GITHUB_SCAN_REPO       owner/name (default sandysunny99/cloudshield)
  GITHUB_SCAN_WORKFLOW   workflow file (default scheduled-scan.yml)
  GITHUB_SCAN_REF        branch (default main)

The repository is public, so image names appear in its public Actions log.
Only public images can be scanned: the runner has no registry credentials.
"""

import os
import re

import requests

API = "https://api.github.com"
TIMEOUT = 15
MAX_IMAGES = 3

# registry[:port]/path:tag or @sha256:digest, as Docker accepts them. No spaces, quotes or shell characters.
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_HOST = r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*(?::[0-9]+)?/)?"
IMAGE_RE = re.compile(rf"^{_HOST}{_COMPONENT}(?:/{_COMPONENT})*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{{0,127}})?(?:@sha256:[a-f0-9]{{64}})?$")


class NotConfigured(Exception):
    pass


class DispatchError(Exception):
    def __init__(self, message, status=502):
        super().__init__(message)
        self.status = status


def settings():
    return {
        "token": os.environ.get("GITHUB_DISPATCH_TOKEN", "").strip(),
        "repo": os.environ.get("GITHUB_SCAN_REPO", "sandysunny99/cloudshield").strip(),
        "workflow": os.environ.get("GITHUB_SCAN_WORKFLOW", "scheduled-scan.yml").strip(),
        "ref": os.environ.get("GITHUB_SCAN_REF", "main").strip(),
    }


def status():
    s = settings()
    return {"configured": bool(s["token"]), "repo": s["repo"], "workflow": s["workflow"],
            "runs_url": f"https://github.com/{s['repo']}/actions/workflows/{s['workflow']}"}


def parse_images(raw):
    """Return a clean list of image references, or raise ValueError with a reason."""
    if isinstance(raw, str):
        raw = raw.split(",")
    if not isinstance(raw, list):
        raise ValueError("Send images as a list or a comma-separated string.")
    out = []
    for item in raw:
        ref = str(item).strip()
        if not ref:
            continue
        if len(ref) > 255 or not IMAGE_RE.match(ref):
            raise ValueError(f"Not a valid image reference: {ref[:80]}")
        if ref not in out:
            out.append(ref)
    if not out:
        raise ValueError("Give at least one image, for example nginx:1.25.")
    if len(out) > MAX_IMAGES:
        raise ValueError(f"At most {MAX_IMAGES} images per request.")
    return out


def _headers(token):
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
         "User-Agent": "cloudshield-api"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def dispatch(images):
    s = settings()
    if not s["token"]:
        raise NotConfigured("Scanning from the dashboard is not set up: add GITHUB_DISPATCH_TOKEN on the API host.")
    url = f"{API}/repos/{s['repo']}/actions/workflows/{s['workflow']}/dispatches"
    try:
        r = requests.post(url, headers=_headers(s["token"]), timeout=TIMEOUT,
                          json={"ref": s["ref"], "inputs": {"images": ",".join(images)}})
    except requests.RequestException as e:
        raise DispatchError(f"Could not reach GitHub: {type(e).__name__}")
    if r.status_code in (200, 204):
        return {"images": images, "repo": s["repo"], "workflow": s["workflow"], "ref": s["ref"],
                "runs_url": status()["runs_url"]}
    if r.status_code in (401, 403):
        raise DispatchError("GitHub refused the token. It needs Actions: read and write on the repository.", 502)
    if r.status_code == 404:
        raise DispatchError("GitHub could not find the repository or workflow, or the token cannot see it.", 502)
    raise DispatchError(f"GitHub returned HTTP {r.status_code}.", 502)


def recent_runs(limit=8):
    """Latest runs of the scan workflow, as GitHub reports them. Empty when GitHub can't be reached."""
    s = settings()
    url = f"{API}/repos/{s['repo']}/actions/workflows/{s['workflow']}/runs"
    try:
        r = requests.get(url, headers=_headers(s["token"]), params={"per_page": limit}, timeout=TIMEOUT)
    except requests.RequestException:
        return None
    if r.status_code != 200:
        return None
    runs = []
    for w in (r.json().get("workflow_runs") or [])[:limit]:
        runs.append({"id": w.get("id"), "number": w.get("run_number"), "event": w.get("event"),
                     "status": w.get("status"), "conclusion": w.get("conclusion"),
                     "created_at": w.get("created_at"), "updated_at": w.get("updated_at"),
                     "url": w.get("html_url")})
    return runs
