"""
Send a verification run's scanner reports to a CloudShield API (for example on Render).

Run this on the machine that ran real_verify.py (an InstaBox VM, a laptop, a CI
runner). It reads <from>/summary.json, takes each completed Trivy, Syft and Grype
run, and posts its raw report to POST /api/vuln/import, in that order.

    python backend/scripts/push_to_render.py --api https://cloudshield-tya3.onrender.com \
        --user analyst --from verification

The password comes from CLOUDSHIELD_PUSH_PASSWORD, or is asked for. It is never
printed or written anywhere. Use an analyst account: import needs no more.

With --slim, a Grype report is cut down to the fields CloudShield reads (ids,
severities, fixes, packages, image digests) before it is sent. Use it when a
proxy in front of the API, such as Cloudflare on Render, rejects the full
report. The full report stays in <from>/evidence with its SHA-256 id.

Render stores imported findings labelled "imported". Its free plan has no
persistent disk, so imported data is lost when the service restarts.
"""

import argparse
import getpass
import json
import os
import sys
import time

import requests

ORDER = ("trivy", "syft", "grype")


def post(session, url, timeout, **kw):
    # A free Render service may be asleep; the first request can take about a minute.
    for attempt in range(3):
        try:
            return session.post(url, timeout=timeout, **kw)
        except requests.RequestException as e:
            if attempt == 2:
                raise SystemExit(f"Could not reach {url}: {type(e).__name__}")
            time.sleep(10)


def slim_grype(report):
    """Keep only what vulnpipe.scanners.parse_grype reads."""
    target = (report.get("source") or {}).get("target")
    target = target if isinstance(target, dict) else {}
    desc = report.get("descriptor") or {}
    matches = []
    for m in report.get("matches") or []:
        v, a = m.get("vulnerability") or {}, m.get("artifact") or {}
        fix = v.get("fix") or {}
        matches.append({
            "vulnerability": {"id": v.get("id"), "severity": v.get("severity"), "namespace": v.get("namespace"),
                              "dataSource": v.get("dataSource"),
                              "fix": {"versions": fix.get("versions") or [], "state": fix.get("state")}},
            "relatedVulnerabilities": [{"id": r.get("id")} for r in m.get("relatedVulnerabilities") or [] if r.get("id")],
            "artifact": {"name": a.get("name"), "version": a.get("version"), "purl": a.get("purl"),
                         "type": a.get("type"),
                         "locations": [{"path": l.get("path")} for l in (a.get("locations") or [])[:1]]},
        })
    return {"descriptor": {"name": desc.get("name"), "version": desc.get("version"), "db": desc.get("db")},
            "source": {"type": (report.get("source") or {}).get("type"),
                       "target": {k: target.get(k) for k in ("imageID", "manifestDigest", "repoDigests") if target.get(k)}},
            "matches": matches}


def enrich(s, api, timeout):
    """Ask the API to refresh CVE records and EPSS for the CVEs it has detected. Only CVE ids leave the API."""
    r = post(s, f"{api}/api/intel/cves/refresh", max(timeout, 180), json={},
             headers={"Content-Type": "application/json"})
    body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    d = body.get("data") or {}
    if r.status_code == 200:
        print(f"intel: {d.get('detected', 0)} detected CVEs, fetched {d.get('fetched', 0)} records "
              f"{d.get('outcomes', {})}, {d.get('remaining', 0)} left for the next run, "
              f"EPSS stored {(d.get('epss') or {}).get('stored', 0)}")
        return 0
    if r.status_code in (409, 429):
        print(f"intel: skipped, {body.get('message', '')}")
        return 0
    print(f"intel: HTTP {r.status_code} {body.get('message', '')}")
    return 1


def main():
    ap = argparse.ArgumentParser(description="Push verification reports to a CloudShield API.")
    ap.add_argument("--api", required=True, help="API base URL, https only (http allowed for localhost)")
    ap.add_argument("--user", default="analyst")
    ap.add_argument("--from", dest="src", default="verification", help="folder written by real_verify.py")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--slim", action="store_true", help="send only the Grype fields CloudShield reads")
    ap.add_argument("--investigate", type=int, default=0, metavar="N",
                    help="after a clean import, ask the API's agent to assess the top N findings (1-50)")
    ap.add_argument("--enrich-only", action="store_true",
                    help="import nothing; ask the API to fetch public CVE records and EPSS for detected CVEs")
    a = ap.parse_args()

    api = a.api.rstrip("/")
    if not (api.startswith("https://") or api.startswith(("http://localhost", "http://127.0.0.1"))):
        raise SystemExit("--api must be https (http only for localhost)")
    if not a.enrich_only:
        with open(os.path.join(a.src, "summary.json")) as fh:
            summary = json.load(fh)
        image_id = (summary.get("image") or {}).get("image_id")
        runs = {r["scanner"]: r for r in summary.get("runs") or []
                if r.get("status") == "completed" and r.get("evidence_id")}
        if not image_id or not runs:
            raise SystemExit("No completed scanner runs in summary.json; run real_verify.py first.")

    password = os.environ.get("CLOUDSHIELD_PUSH_PASSWORD") or getpass.getpass(f"Password for {a.user}: ")
    s = requests.Session()
    r = post(s, f"{api}/api/auth/login", a.timeout, json={"username": a.user, "password": password})
    del password
    if r.status_code != 200:
        raise SystemExit(f"Login failed: HTTP {r.status_code}")
    s.headers["Authorization"] = "Bearer " + r.json()["token"]
    if a.enrich_only:
        return enrich(s, api, a.timeout)

    failed = 0
    for kind in ORDER:
        run = runs.get(kind)
        if not run:
            print(f"{kind}: no completed run, skipped")
            continue
        path = os.path.join(a.src, "evidence", run["evidence_id"] + ".json")
        with open(path, "rb") as fh:
            report = json.load(fh)
        if a.slim and kind == "grype":
            report = slim_grype(report)
        payload = json.dumps({"kind": kind, "report": report, "image_id": image_id}).encode("utf-8")
        r = post(s, f"{api}/api/vuln/import", a.timeout, data=payload,
                 headers={"Content-Type": "application/json"})
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        data = body.get("data") or {}
        if r.status_code == 201 and data.get("status") == "completed":
            print(f"{kind}: imported, {data.get('finding_count', data.get('package_count', 0))} items, "
                  f"stored as evidence {data.get('evidence_id', '')[:16]}")
        else:
            failed += 1
            detail = data.get("message") or data.get("status") or body.get("message", "")
            if not body:
                # Not from CloudShield: say who answered so a proxy or firewall block is visible.
                via = "cloudflare" if r.headers.get("cf-ray") else (r.headers.get("server") or "unknown server")
                snippet = " ".join(r.text[:160].split())
                detail = f"non-JSON reply from {via}, {len(payload)} bytes sent: {snippet}"
                if kind == "grype" and not a.slim and r.status_code == 403:
                    detail += " (try again with --slim)"
            print(f"{kind}: HTTP {r.status_code} {detail}")
    if a.investigate and not failed:
        n = max(1, min(a.investigate, 50))
        r = post(s, f"{api}/api/vuln/investigations", max(a.timeout, 300), json={"image_id": image_id, "max_findings": n},
                 headers={"Content-Type": "application/json"})
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        case = body.get("data") or {}
        if r.status_code == 201:
            print(f"agent: case {case.get('case_id', '')} {case.get('stop_reason', '')}, "
                  f"{case.get('findings_assessed', 0)} findings assessed, candidates {case.get('vex_candidates', {})}")
        else:
            failed += 1
            print(f"agent: HTTP {r.status_code} {body.get('message', '')}")
    print(f"Done. In the dashboard, open Vulnerabilities > Findings for image {image_id[:19]}.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
