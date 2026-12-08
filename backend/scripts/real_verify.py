"""
Real container verification: checks REAL-01 to REAL-07 against a real Docker engine.

This drives the same HTTP routes the dashboard uses (through Flask's test client),
with real `docker`, `trivy`, `syft` and `grype` binaries. Nothing is mocked.

It is meant for a disposable machine (a CI runner or a sandbox VM) where the
operator has started one container to look at, for example:

    docker run -d --name cs-verify --network none --read-only python:3.11-slim sleep 1800
    python backend/scripts/real_verify.py --container cs-verify --out verification

What it does not do: it never starts, stops or execs into containers itself, and
it writes only to its own temporary store and to --out. Raw scanner output is
written to --out/evidence so the run can be audited; do not commit that folder.

Exit code 0 when every check passed, 1 otherwise. A summary is always written.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def docker_ps_ids():
    res = subprocess.run(["docker", "ps", "--no-trunc", "-q"], capture_output=True, text=True, timeout=30,
                         check=False)
    return {line.strip() for line in res.stdout.splitlines() if line.strip()}


class Checks:
    def __init__(self):
        self.items = []

    def add(self, check_id, title, passed, detail):
        self.items.append({"id": check_id, "title": title, "passed": bool(passed), "detail": detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {check_id} {title}: {detail}", flush=True)
        return passed

    @property
    def ok(self):
        return bool(self.items) and all(c["passed"] for c in self.items)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    ap.add_argument("--container", required=True, help="name of the running container to verify")
    ap.add_argument("--out", default="verification", help="folder for summary.json, summary.md and evidence/")
    ap.add_argument("--scan-timeout", type=int, default=1800, help="seconds to wait for the scan job")
    ap.add_argument("--max-findings", type=int, default=5, help="findings the investigation looks at")
    a = ap.parse_args()

    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    store_dir = tempfile.mkdtemp(prefix="cs-verify-store-")

    # Isolated store, rules-only planner (no LLM keys on a verification box), real KEV feed.
    os.environ["VULNPIPE_DIR"] = store_dir
    os.environ.pop("VULNPIPE_DATABASE_URL", None)  # never write a verification run into a shared database
    if os.environ.get("DATABASE_URL", "").startswith(("postgres://", "postgresql")):
        os.environ.pop("DATABASE_URL")
    os.environ["CLOUDSHIELD_AGENT_PLANNER"] = "rules"
    os.environ.pop("KEV_ALLOW_FIXTURE", None)
    os.environ.setdefault("JWT_SECRET", os.urandom(32).hex())
    sys.path.insert(0, BACKEND)

    with mock.patch("services.scheduler_service.start_scheduler"):
        import app as app_module
        app = app_module.create_app()
    app.config["TESTING"] = True
    app.config["RATELIMIT_ENABLED"] = False
    from services import auth_service
    from vulnpipe import store

    def hdr(role):
        return {"Authorization": "Bearer " + auth_service.generate_token(f"verify-{role}", role)}

    analyst, admin = hdr("analyst"), hdr("admin")
    c = app.test_client()
    checks = Checks()
    summary = {"started_at": utcnow(), "container": a.container, "checks": checks.items}

    st = c.get("/api/vuln/status", headers=analyst).get_json()["data"]
    summary["tools"] = st["scanners"]
    summary["docker"] = st["docker"]
    summary["kev"] = st.get("kev")

    # REAL-01: discovery matches `docker ps`.
    r = c.get("/api/vuln/assets?refresh=1", headers=analyst).get_json()
    found = {x["container_id"] for x in r["data"] if x.get("present", True)}
    expected = docker_ps_ids()
    summary["discovery_errors"] = r.get("errors") or []
    checks.add("REAL-01", "Discovery matches docker ps",
               r["docker"]["state"] == "connected" and found == expected and bool(expected),
               f"docker={r['docker']['state']}, discovered={len(found)}, docker ps={len(expected)}, "
               f"missing={len(expected - found)}, extra={len(found - expected)}, errors={len(r.get('errors') or [])}, "
               f"engine={r['docker'].get('server_version')}")
    target = next((x for x in r["data"] if x.get("name") == a.container), None)
    if not target:
        checks.add("REAL-01b", "Target container discovered", False, f"no running container named {a.container}")
        return finish(out, store_dir, summary, checks)
    image_id = target["image_id"]
    summary["image"] = {"image_id": image_id, "image_ref": target.get("image_ref"),
                        "repo_digests": (target.get("image") or {}).get("repo_digests")}
    leaked = [k for k in ("Env", "env", "Labels", "labels") if k in json.dumps(target)]
    checks.add("REAL-01c", "No environment or labels collected", not leaked, f"keys found: {leaked or 'none'}")

    # REAL-02: scanning needs admin approval first.
    r = c.post("/api/vuln/scans", headers=analyst, json={"asset_id": target["asset_id"]})
    gate = r.status_code == 403 and (r.get_json() or {}).get("state") == "not_approved"
    r2 = c.post(f"/api/vuln/assets/{target['asset_id']}/approve", headers=admin, json={})
    checks.add("REAL-02", "Scan refused until an admin approves", gate and r2.status_code == 200,
               f"before approval: HTTP {r.status_code}; approve: HTTP {r2.status_code}")

    # REAL-03: the three scanners run on that image id.
    r = c.post("/api/vuln/scans", headers=analyst, json={"asset_id": target["asset_id"]})
    job_id = (r.get_json() or {}).get("data", {}).get("job_id")
    job, deadline = None, time.time() + a.scan_timeout
    while job_id and time.time() < deadline:
        jobs = c.get("/api/vuln/scans", headers=analyst).get_json()["jobs"]
        job = next((j for j in jobs if j["job_id"] == job_id), None)
        if job and job["status"] not in ("queued", "running"):
            break
        time.sleep(5)
    runs = (job or {}).get("runs") or []
    summary["scan_job"] = {k: (job or {}).get(k) for k in ("job_id", "status", "queued_at", "finished_at", "error")}
    summary["runs"] = [{k: run.get(k) for k in ("scanner", "status", "image_id", "tool_version", "evidence_id",
                                                "finding_count", "package_count", "distro", "db", "coverage",
                                                "ms", "message", "identity_via", "reported_image_id")} for run in runs]
    by = {run["scanner"]: run for run in runs}
    checks.add("REAL-03", "Trivy, Syft and Grype completed on the approved image",
               all(by.get(s, {}).get("status") == "completed" for s in ("trivy", "syft", "grype"))
               and all(by[s]["image_id"] == image_id for s in by),
               ", ".join(f"{s}={by.get(s, {}).get('status', 'missing')}"
                         + (f" (reported {by[s]['reported_image_id'][:19]}, via {by[s].get('identity_via') or 'none'})"
                            if by.get(s, {}).get("reported_image_id") else "")
                         for s in ("trivy", "syft", "grype")) + f"; expected {image_id[:19]}")

    # REAL-04: every run's raw output is stored under its SHA-256 and still matches it.
    ev_ok, ev = True, []
    for run in runs:
        if not run.get("evidence_id"):
            continue
        raw = store.read_evidence(run["evidence_id"])  # None when missing or the hash no longer matches
        if raw is None:
            ev_ok = False
        ev.append({"scanner": run["scanner"], "evidence_id": run["evidence_id"],
                   "bytes": len(raw) if raw is not None else None, "hash_verified": raw is not None})
    summary["evidence"] = ev
    checks.add("REAL-04", "Raw evidence stored and hash-verified", ev_ok and len(ev) == len(by) and bool(ev),
               f"{len(ev)} evidence files")

    # REAL-05: findings for this image, with severity and scanner agreement.
    r = c.get(f"/api/vuln/findings?image_id={image_id}", headers=analyst).get_json()
    rows = r["data"]
    sev = {}
    agree = {}
    for f in rows:
        sev[f.get("severity") or "UNKNOWN"] = sev.get(f.get("severity") or "UNKNOWN", 0) + 1
        key = "+".join(f.get("scanner_agreement") or []) or "none"
        agree[key] = agree.get(key, 0) + 1
    summary["findings"] = {"total": r["total"], "by_severity": sev, "by_scanners": agree}
    ev_ids = {e["evidence_id"] for e in ev}
    unlinked = [f["finding_id"] for f in rows if f["image_id"] != image_id
                or any(o.get("evidence_id") not in ev_ids for o in (f.get("observations") or {}).values())]
    checks.add("REAL-05", "Every finding is bound to this image and links to stored evidence", not unlinked,
               f"{r['total']} findings; by severity {sev}; unlinked {len(unlinked)}")

    # REAL-06: investigation runs, trace chain verifies, nothing is marked not_affected without review.
    if rows:
        r = c.post("/api/vuln/investigations", headers=analyst,
                   json={"image_id": image_id, "max_findings": a.max_findings})
        case = (r.get_json() or {}).get("data") or {}
        full = c.get(f"/api/vuln/investigations/{case.get('case_id')}", headers=analyst).get_json().get("data") or {}
        integrity = full.get("trace_integrity") or {}
        summary["investigation"] = {k: case.get(k) for k in (
            "case_id", "stop_reason", "planner_used", "findings_selected", "findings_assessed", "not_evaluated",
            "vex_candidates", "tool_calls", "denials", "incidents", "policy_version")}
        summary["investigation"]["trace_integrity"] = integrity
        checks.add("REAL-06", "Investigation completed with an intact trace",
                   r.status_code == 201 and integrity.get("intact") is True
                   and (case.get("vex_candidates") or {}).get("not_affected", 0) == 0,
                   f"HTTP {r.status_code}, stop={case.get('stop_reason')}, "
                   f"candidates={case.get('vex_candidates')}, trace={integrity}")
    else:
        checks.add("REAL-06", "Investigation completed with an intact trace", True,
                   "no findings on this image, so there was nothing to investigate")

    # REAL-07: OpenVEX export validates.
    r = c.get(f"/api/vuln/vex/export?image_id={image_id}", headers=analyst).get_json()
    doc = r.get("data") or {}
    with open(os.path.join(out, "openvex.json"), "w") as fh:
        json.dump(doc, fh, indent=2)
    statuses = {}
    for s in doc.get("statements") or []:
        statuses[s.get("status")] = statuses.get(s.get("status"), 0) + 1
    summary["openvex"] = {"statements": len(doc.get("statements") or []), "by_status": statuses,
                          "validation": r.get("validation")}
    checks.add("REAL-07", "OpenVEX export is valid", (r.get("validation") or {}).get("valid") is True,
               f"{len(doc.get('statements') or [])} statements {statuses}")

    return finish(out, store_dir, summary, checks)


def finish(out, store_dir, summary, checks):
    summary["finished_at"] = utcnow()
    summary["passed"] = checks.ok
    ev_src = os.path.join(store_dir, "evidence")
    if os.path.isdir(ev_src):
        shutil.copytree(ev_src, os.path.join(out, "evidence"), dirs_exist_ok=True)
    with open(os.path.join(out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2, default=str)
    with open(os.path.join(out, "summary.md"), "w") as fh:
        fh.write(markdown(summary))
    shutil.rmtree(store_dir, ignore_errors=True)
    return 0 if checks.ok else 1


def markdown(s):
    lines = ["## CloudShield real container verification", "",
             f"Run {s['started_at']} to {s.get('finished_at')} (UTC). Container `{s['container']}`.", ""]
    img = s.get("image") or {}
    if img:
        lines += [f"Image `{img.get('image_ref')}`, id `{img.get('image_id')}`, "
                  f"digests {', '.join(img.get('repo_digests') or []) or 'none'}.", ""]
    lines += ["| Check | Result | Detail |", "| --- | --- | --- |"]
    for c in s["checks"]:
        lines.append(f"| {c['id']} {c['title']} | {'pass' if c['passed'] else 'FAIL'} | "
                     f"{str(c['detail']).replace('|', '/')} |")
    tools = s.get("tools") or {}
    if tools:
        lines += ["", "| Tool | Version | Database |", "| --- | --- | --- |"]
        for name, t in tools.items():
            lines.append(f"| {name} | {t.get('version') or 'not installed'} | "
                         f"{json.dumps(t.get('db')) if t.get('db') else '-'} |")
    if s.get("evidence"):
        lines += ["", "Evidence (SHA-256 ids): " + ", ".join(f"{e['scanner']} `{e['evidence_id']}`"
                                                          for e in s["evidence"])]
    lines += ["", "Scope: one image, scanned in place. Reachability was not analysed. "
              "Counts describe this image only and say nothing about accuracy."]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
