"""HTTP API for the vulnerability pipeline. Analyst to read and run, admin to approve and review."""

import json
import threading
import time
import uuid

from flask import Blueprint, g, jsonify, request

from services.auth_service import require_role
from vulnpipe import docker_collector, remote_scan, scanners, store, trace, vex
from vulnpipe.graph import Investigation

bp = Blueprint("vulnpipe", __name__)
JOBS = {}
MAX_IMPORT = 32 * 1024 * 1024


def _err(msg, code=400, **extra):
    return jsonify(dict({"status": "error", "message": msg}, **extra)), code


@bp.route("/api/vuln/status", methods=["GET", "OPTIONS"])
@require_role("analyst")
def status():
    from agents import intel
    findings = store.all_findings()
    return jsonify({"status": "success", "data": {
        "docker": docker_collector.status(),
        "scanners": scanners.tool_status(),
        "kev": intel.kev_status(),
        "counts": {"assets": len(store.all_items("assets")), "images": len(store.all_items("images")),
                   "scan_runs": len(store.all_items("scan_runs")), "findings": len(findings),
                   "open_findings": sum(1 for f in findings if f.get("lifecycle") == "open")},
    }})


def _image_label(img):
    for tag in img.get("repo_tags") or []:
        if tag and tag != "<none>:<none>":
            return tag
    for d in img.get("repo_digests") or []:
        if "@" in d:
            return d.split("@", 1)[0]
    return img["image_id"].replace("sha256:", "")[:12]


@bp.route("/api/vuln/images", methods=["GET", "OPTIONS"])
@require_role("analyst")
def images():
    """Every image with stored evidence, from live scans or imported reports, newest scan first."""
    findings = store.all_findings()
    runs = store.all_items("scan_runs")
    rows = []
    for img in store.all_items("images"):
        iid = img["image_id"]
        mine = [f for f in findings if f["image_id"] == iid]
        open_ = [f for f in mine if f.get("lifecycle") == "open"]
        sev = {}
        for f in open_:
            sev[f.get("severity") or "UNKNOWN"] = sev.get(f.get("severity") or "UNKNOWN", 0) + 1
        img_runs = [r for r in runs if r.get("image_id") == iid]
        done = [r for r in img_runs if r.get("status") == "completed"]
        rows.append({
            "image_id": iid, "label": _image_label(img),
            "repo_tags": img.get("repo_tags") or [], "repo_digests": img.get("repo_digests") or [],
            "findings": len(mine), "open_findings": len(open_), "severity": sev,
            "assessed": sum(1 for f in mine if f.get("assessment")),
            "scanners": sorted({r["scanner"] for r in done}),
            "provenance": sorted({r.get("provenance") for r in done if r.get("provenance")}),
            "has_sbom": bool(img.get("sbom_evidence_id")),
            "last_scan_at": max((r.get("completed_at") or "" for r in done), default="") or None,
            "scan_runs": len(img_runs),
        })
    rows.sort(key=lambda r: r["last_scan_at"] or "", reverse=True)
    return jsonify({"status": "success", "data": rows})


SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "NEGLIGIBLE": 1, "UNKNOWN": 0}
_ID_YEAR = __import__("re").compile(r"^(?:CVE|GHSA)-(\d{4})-", __import__("re").I)


def _worst(sevs):
    sevs = [s for s in sevs if s in SEV_RANK]
    return max(sevs, key=SEV_RANK.get) if sevs else "UNKNOWN"


@bp.route("/api/vuln/atlas", methods=["GET", "OPTIONS"])
@require_role("analyst")
def atlas():
    """Open findings folded into unique vulnerabilities and packages, for the atlas view.

    Counts come only from stored findings. "year" is the year in the identifier
    (CVE-YYYY-n), which is when the id was assigned, not when it was published.
    KEV marks use the stored catalogue only; nothing is downloaded here.
    """
    from agents import intel
    image_id = scanners.norm_image_id(request.args.get("image_id")) if request.args.get("image_id") else None
    rows = [f for f in store.all_findings()
            if f.get("lifecycle") == "open" and (not image_id or f["image_id"] == image_id)]
    imgs = {i["image_id"]: i for i in store.all_items("images")}
    vulns, pkgs = {}, {}
    for f in rows:
        srcs = list((f.get("severity_by_source") or {}).values()) or [f.get("severity")]
        sev = _worst(srcs)
        comp = f.get("component") or {}
        obs = list((f.get("observations") or {}).values())
        fixed = next((o.get("fixed_version") for o in obs if o.get("fixed_version")), None)
        title = next((o.get("title") for o in obs if o.get("title")), "")
        url = next((o.get("primary_url") for o in obs if o.get("primary_url")), None)
        a = f.get("assessment") or {}
        v = vulns.setdefault(f["vuln_id"], {
            "id": f["vuln_id"], "year": None, "severity": "UNKNOWN", "conflict": False, "title": "", "url": None,
            "findings": [], "images": set(), "packages": set(), "fix": False, "vex": None})
        m = _ID_YEAR.match(f["vuln_id"] or "")
        v["year"] = int(m.group(1)) if m else None
        if SEV_RANK[sev] > SEV_RANK[v["severity"]]:
            v["severity"] = sev
        v["conflict"] = v["conflict"] or f.get("severity") == "CONFLICT"
        v["title"] = v["title"] or title
        v["url"] = v["url"] or url
        v["fix"] = v["fix"] or bool(fixed)
        v["images"].add(f["image_id"])
        v["packages"].add(comp.get("name") or "?")
        if a.get("candidate_status"):
            v["vex"] = a["candidate_status"] if v["vex"] in (None, a["candidate_status"]) else "mixed"
        v["findings"].append({"finding_id": f["finding_id"], "image_id": f["image_id"],
                              "package": comp.get("name"), "version": comp.get("version"), "type": comp.get("type"),
                              "fixed_version": fixed, "severity_by_source": f.get("severity_by_source") or {},
                              "vex": a.get("candidate_status"), "case_id": a.get("case_id")})
        p = pkgs.setdefault(comp.get("name") or "?", {"name": comp.get("name") or "?", "type": comp.get("type"),
                                                      "findings": 0, "cves": set()})
        p["findings"] += 1
        p["cves"].add(f["vuln_id"])
    kev = intel.lookup_kev(list(vulns)) if vulns else {"matches": {}, "feed": intel.kev_status()}
    from vulnpipe import cve_intel
    recs, eps = cve_intel.stored_maps()
    out = []
    for v in vulns.values():
        v.update(images=sorted(v["images"]), packages=sorted(v["packages"]), kev=v["id"].upper() in kev["matches"],
                 count=len(v["findings"]))
        # Stored public intelligence only (CVE List V5, CISA ADP, EPSS); nothing is fetched here.
        rec, ep = recs.get(v["id"].upper()), eps.get(v["id"].upper())
        rec_ok = bool(rec and rec.get("status") == "ok")
        ssvc = (rec or {}).get("ssvc") or {}
        pct = ep.get("percentile") if ep and ep.get("scored") else None
        v["intel"] = {
            "record": (rec or {}).get("status") or "pending",
            "published": (rec or {}).get("published") if rec_ok else None,
            "cwes": sorted({c["id"] for c in (rec or {}).get("cwes") or []}),
            "epss_percentile": pct, "ssvc_exploitation": ssvc.get("exploitation"),
            "kev_adp": bool((rec or {}).get("kev_adp")),
            "tier": cve_intel.priority(rec, ep, kev["matches"].get(v["id"].upper()), v["severity"],
                                       {"findings": v["count"], "images": len(v["images"])})["tier"]
            if v["id"].upper().startswith("CVE-") else None,
        }
        out.append(v)
    out.sort(key=lambda v: (-(v["year"] or 0), -SEV_RANK[v["severity"]], v["id"]))
    plist = sorted(({**p, "cves": sorted(p["cves"])} for p in pkgs.values()), key=lambda p: (-p["findings"], p["name"]))
    return jsonify({"status": "success", "data": {
        "vulns": out, "packages": plist,
        "images": [{"image_id": i, "label": _image_label(imgs[i]) if i in imgs else i[:19]}
                   for i in sorted({f["image_id"] for f in rows})],
        "kev": kev["feed"],
        "totals": {"unique_vulns": len(out), "findings": len(rows), "images": len({f["image_id"] for f in rows}),
                   "packages": len(plist), "kev_listed": sum(1 for v in out if v["kev"]),
                   "with_fix": sum(1 for v in out if v["fix"]), "assessed": sum(1 for v in out if v["vex"]),
                   "by_severity": {s: sum(1 for v in out if v["severity"] == s) for s in SEV_RANK}},
    }})


@bp.route("/api/vuln/assets", methods=["GET", "OPTIONS"])
@require_role("analyst")
def assets():
    disc = None
    if request.args.get("refresh") == "1":
        disc = docker_collector.discover(include_stopped=request.args.get("include_stopped") == "1")
        for c in disc["containers"]:
            prev = store.get("assets", c["container_id"]) or {}
            c["asset_id"] = c["container_id"]
            c["source"] = "docker"
            c["approved"] = prev.get("approved", False)
            c["approved_by"] = prev.get("approved_by")
            c["first_seen"] = prev.get("first_seen") or c["observed_at"]
            store.put("assets", c["container_id"], c)
        for iid, img in disc["images"].items():
            prev = store.get("images", iid) or {}
            store.put("images", iid, dict(prev, **img, observed_at=store.now()))
        seen = {c["container_id"] for c in disc["containers"]}
        if disc["status"]["state"] == "connected":
            for a in store.all_items("assets"):
                if a["asset_id"] not in seen and a.get("present", True):
                    a["present"] = False  # kept as history, shown as not currently observed
                    store.put("assets", a["asset_id"], a)
            for c in disc["containers"]:
                a = store.get("assets", c["container_id"])
                a["present"] = True
                store.put("assets", a["asset_id"], a)
    rows = store.all_items("assets")
    for a in rows:
        img = store.get("images", a.get("image_id")) or {}
        a["image"] = {k: img.get(k) for k in ("repo_digests", "repo_tags", "os", "arch")}
        a["open_findings"] = sum(1 for f in store.all_findings()
                                 if f["image_id"] == scanners.norm_image_id(a.get("image_id")) and f.get("lifecycle") == "open")
    return jsonify({"status": "success", "docker": disc["status"] if disc else docker_collector.status(),
                    "errors": disc["errors"] if disc else [], "data": rows})


@bp.route("/api/vuln/assets/<asset_id>/approve", methods=["POST", "OPTIONS"])
@require_role("admin")
def approve_asset(asset_id):
    a = store.get("assets", asset_id)
    if not a:
        return _err("Unknown asset. Refresh discovery first.", 404)
    body = request.get_json(silent=True) or {}
    a["approved"] = body.get("approved", True) is not False
    a["approved_by"] = g.identity["sub"] if a["approved"] else None
    a["approved_at"] = store.now() if a["approved"] else None
    store.put("assets", asset_id, a)
    return jsonify({"status": "success", "data": a})


def _scan_job(job_id, image_id, names):
    JOBS[job_id]["status"] = "running"
    try:
        runs = scanners.run_live(image_id, names)
        JOBS[job_id].update(status="completed" if all(r["status"] == "completed" for r in runs) else "partial",
                            runs=runs, finished_at=store.now())
    except Exception as e:  # never leave a job "running" forever
        JOBS[job_id].update(status="failed", error=type(e).__name__, finished_at=store.now())


@bp.route("/api/vuln/scans", methods=["GET", "POST", "OPTIONS"])
@require_role("analyst")
def scans():
    if request.method == "GET":
        runs = sorted(store.all_items("scan_runs"), key=lambda r: r.get("completed_at") or r.get("started_at") or "",
                      reverse=True)
        return jsonify({"status": "success", "data": runs[:100], "jobs": list(JOBS.values())[-20:]})
    body = request.get_json(silent=True) or {}
    a = store.get("assets", str(body.get("asset_id", "")))
    if not a:
        return _err("Unknown asset. Only discovered containers can be scanned.", 404)
    if not a.get("approved"):
        return _err("This asset is not approved for scanning. An admin must approve it first.", 403,
                    state="not_approved")
    names = [n for n in (body.get("scanners") or ["trivy", "syft", "grype"]) if n in ("trivy", "syft", "grype")]
    job_id = "job-" + uuid.uuid4().hex[:10]
    JOBS[job_id] = {"job_id": job_id, "asset_id": a["asset_id"], "image_id": a["image_id"], "scanners": names,
                    "status": "queued", "requested_by": g.identity["sub"], "queued_at": store.now()}
    threading.Thread(target=_scan_job, args=(job_id, a["image_id"], names), daemon=True).start()
    return jsonify({"status": "success", "data": JOBS[job_id]}), 202


REMOTE_LIMIT = 6            # scan requests per user per hour
_remote_log = {}


def _remote_allowed(user):
    now = time.time()
    recent = [t for t in _remote_log.get(user, []) if now - t < 3600]
    _remote_log[user] = recent
    return len(recent) < REMOTE_LIMIT


@bp.route("/api/vuln/remote-scans", methods=["GET", "POST", "OPTIONS"])
@require_role("analyst")
def remote_scans():
    """Start, or list, scans of public images on GitHub Actions. Results arrive later via /api/vuln/import."""
    if request.method == "GET":
        return jsonify({"status": "success", "data": {**remote_scan.status(), "runs": remote_scan.recent_runs()}})
    body = request.get_json(silent=True) or {}
    try:
        images = remote_scan.parse_images(body.get("images"))
    except ValueError as e:
        return _err(str(e), 400)
    user = g.identity["sub"]
    if not _remote_allowed(user):
        return _err(f"At most {REMOTE_LIMIT} scan requests per hour. Try again later.", 429)
    try:
        out = remote_scan.dispatch(images)
    except remote_scan.NotConfigured as e:
        return _err(str(e), 503, state="not_configured")
    except remote_scan.DispatchError as e:
        return _err(str(e), e.status, state="dispatch_failed")
    _remote_log[user].append(time.time())
    return jsonify({"status": "success", "data": {**out, "requested_by": user, "requested_at": store.now()}}), 202


@bp.route("/api/vuln/import", methods=["POST", "OPTIONS"])
@require_role("analyst")
def import_report():
    """Import a Trivy, Syft or Grype JSON report produced by the operator on another host."""
    if request.content_length and request.content_length > MAX_IMPORT:
        return _err("Report too large", 413)
    body = request.get_json(silent=True) or {}
    kind = body.get("kind")
    if kind not in ("trivy", "syft", "grype") or not isinstance(body.get("report"), dict):
        return _err("Send {kind: trivy|syft|grype, report: {...}}")
    raw = json.dumps(body["report"], sort_keys=True).encode("utf-8")
    try:
        run = scanners.ingest(kind, raw, "imported", expected_image_id=body.get("image_id"))
    except scanners.ReportRejected as e:
        return _err(str(e), 422)
    run["imported_by"] = g.identity["sub"]
    store.put("scan_runs", run["run_id"], run)
    return jsonify({"status": "success", "data": run}), 201


@bp.route("/api/vuln/findings", methods=["GET", "OPTIONS"])
@require_role("analyst")
def findings():
    image_id = scanners.norm_image_id(request.args.get("image_id")) if request.args.get("image_id") else None
    rows = [f for f in store.all_findings() if not image_id or f["image_id"] == image_id]
    rows.sort(key=lambda f: ({"CRITICAL": 0, "CONFLICT": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}.get(f.get("severity"), 5),
                             f["vuln_id"]))
    return jsonify({"status": "success", "data": rows[:1000], "total": len(rows)})


@bp.route("/api/vuln/investigations", methods=["GET", "POST", "OPTIONS"])
@require_role("analyst")
def investigations():
    if request.method == "GET":
        cases = sorted(store.all_items("cases"), key=lambda c: c["created_at"], reverse=True)[:20]
        return jsonify({"status": "success", "data": [{k: v for k, v in c.items() if k != "trace"} for c in cases]})
    body = request.get_json(silent=True) or {}
    image_id = scanners.norm_image_id(str(body.get("image_id") or ""))
    if not image_id or not store.get("images", image_id):
        return _err("Unknown image. Scan or import a report for it first.", 404, state="no_evidence")
    try:
        n = max(1, min(int(body.get("max_findings", 10)), 50))
    except (TypeError, ValueError):
        n = 10
    vuln_id = str(body.get("vuln_id") or "").strip().upper() or None
    if vuln_id and not __import__("re").match(r"^CVE-\d{4}-\d{4,7}$", vuln_id):
        return _err("vuln_id must be a CVE id")
    case = Investigation(image_id, actor=g.identity["sub"], max_findings=n, vuln_id=vuln_id).run()
    return jsonify({"status": "success", "data": case}), 201


@bp.route("/api/vuln/investigations/<case_id>", methods=["GET", "OPTIONS"])
@require_role("analyst")
def investigation(case_id):
    c = store.get("cases", case_id)
    if not c:
        return _err("Unknown case", 404)
    c["trace_integrity"] = trace.verify(c.get("trace") or [])
    return jsonify({"status": "success", "data": c})


def _vex_rows(image_id=None):
    rows = []
    for f in store.all_findings():
        if f.get("assessment") and (not image_id or f["image_id"] == image_id):
            rows.append({"finding_id": f["finding_id"], "image_id": f["image_id"], "vuln_id": f["vuln_id"],
                         "component": f["component"], **f["assessment"]})
    return rows


@bp.route("/api/vuln/vex", methods=["GET", "OPTIONS"])
@require_role("analyst")
def vex_candidates():
    image_id = scanners.norm_image_id(request.args.get("image_id")) if request.args.get("image_id") else None
    return jsonify({"status": "success", "data": _vex_rows(image_id)})


@bp.route("/api/vuln/vex/export", methods=["GET", "OPTIONS"])
@require_role("analyst")
def vex_export():
    image_id = scanners.norm_image_id(request.args.get("image_id") or "")
    img = store.get("images", image_id) if image_id else None
    if not img:
        return _err("image_id of a scanned image is required", 400)
    ts = store.now()
    reviewed_only = request.args.get("reviewed_only") == "1"
    stmts = []
    for f in store.all_findings():
        a = f.get("assessment")
        if f["image_id"] != image_id or not a or (reviewed_only and a.get("review_state") != "reviewed"):
            continue
        stmts.append(vex.statement(f, a, img, a.get("reviewed_at") or a.get("assessed_at") or ts))
    author = "CloudShield (reviewed statements)" if reviewed_only else "CloudShield (candidate statements, not reviewed)"
    doc = vex.document(stmts, author, ts)
    return jsonify({"status": "success", "data": doc, "validation": vex.validate(doc)})


@bp.route("/api/vuln/vex/<finding_id>/review", methods=["POST", "OPTIONS"])
@require_role("admin")
def vex_review(finding_id):
    f = store.get("findings", finding_id)
    if not f or not f.get("assessment"):
        return _err("No assessment for this finding", 404)
    body = request.get_json(silent=True) or {}
    status = body.get("status")
    a = f["assessment"]
    if status not in ("affected", "not_affected", "under_investigation"):
        return _err("status must be affected, not_affected or under_investigation (fixed comes from fix-check)")
    if status == "not_affected":
        just, impact = body.get("justification"), str(body.get("impact_statement") or "").strip()
        if just not in vex.JUSTIFICATIONS and not impact:
            return _err("not_affected needs a spec justification or an impact statement")
        a["justification"] = just if just in vex.JUSTIFICATIONS else None
        a["impact_statement"] = impact[:1000] or None
    if status == "affected" and not a.get("action_statement"):
        a["action_statement"] = str(body.get("action_statement") or "Remediate per vendor guidance.")[:500]
    a.update(candidate_status=status, review_state="reviewed", reviewer=g.identity["sub"], reviewed_at=store.now(),
             review_note=str(body.get("note") or "")[:500])
    f["assessment"] = a
    store.put("findings", finding_id, f)
    return jsonify({"status": "success", "data": a})


@bp.route("/api/vuln/fix-check", methods=["POST", "OPTIONS"])
@require_role("analyst")
def fix_check():
    body = request.get_json(silent=True) or {}
    f = store.get("findings", str(body.get("finding_id", "")))
    new_id = scanners.norm_image_id(str(body.get("new_image_id") or ""))
    if not f or not new_id:
        return _err("finding_id and new_image_id are required")
    runs = [r for r in store.all_items("scan_runs") if r.get("image_id") == new_id]
    res = vex.fix_check(f, new_id, runs, store.all_findings(), scanners.sbom_packages(new_id))
    if res["fixed"] and f.get("assessment"):
        f["assessment"].update(candidate_status="fixed", fixed_in_image=new_id, review_state="candidate",
                               action_statement=None, fix_verified_at=store.now())
        f["lifecycle"] = "fixed_in_newer_image"
        store.put("findings", f["finding_id"], f)
    return jsonify({"status": "success", "data": res})


# ── CVE observatory: public intelligence for the CVEs found in your images ──

_intel_refresh = {"at": 0.0}
INTEL_REFRESH_EVERY = 300


def _fixed(f):
    return next((o.get("fixed_version") for o in (f.get("observations") or {}).values() if o.get("fixed_version")), None)


def _exposure(rows):
    return {"findings": len(rows), "images": len({f["image_id"] for f in rows}),
            "packages": sorted({(f.get("component") or {}).get("name") or "?" for f in rows}),
            "with_fix": sum(1 for f in rows if _fixed(f))}


def _scanner_sev(rows):
    return _worst([s for f in rows for s in ((f.get("severity_by_source") or {}).values() or [f.get("severity")])])


def _cve_row(cid, rows, rec, ep, kev):
    from vulnpipe import cve_intel
    exp = _exposure(rows)
    sev = _scanner_sev(rows)
    rec_ok = bool(rec and rec.get("status") == "ok")
    pub = (rec or {}).get("published") if rec_ok else None
    cvss = (rec or {}).get("cvss") or []
    top = max(cvss, key=lambda m: m["score"]) if cvss else None
    return {
        "id": cid, "record_status": (rec or {}).get("status") or "pending", "state": (rec or {}).get("state"),
        "published": pub, "year": int(pub[:4]) if pub else None, "month": int(pub[5:7]) if pub else None,
        "title": ((rec or {}).get("title") or (rec or {}).get("description") or "")[:160],
        "cwes": sorted({c["id"] for c in (rec or {}).get("cwes") or []}),
        "cwe_names": {c["id"]: c.get("name") for c in (rec or {}).get("cwes") or []},
        "cvss": cvss, "top_cvss": top, "scanner_severity": sev,
        "epss": ({k: ep.get(k) for k in ("epss", "percentile", "date")} if ep and ep.get("scored")
                 else ({"scored": False} if ep else None)),
        "kev": kev or None, "kev_adp": (rec or {}).get("kev_adp"), "ssvc": (rec or {}).get("ssvc"),
        "exposure": exp, "fix": exp["with_fix"] > 0,
        "priority": cve_intel.priority(rec, ep, kev, sev, exp),
    }


@bp.route("/api/intel/sources", methods=["GET", "OPTIONS"])
@require_role("analyst")
def intel_sources():
    from vulnpipe import cve_intel
    return jsonify({"status": "success", "data": {"sources": cve_intel.sources(),
                                                  "tiers": cve_intel.TIER_RULES}})


@bp.route("/api/intel/cves", methods=["GET", "OPTIONS"])
@require_role("analyst")
def intel_cves():
    """Every CVE open in your images, with the public intelligence stored for it.

    Nothing is fetched here. "scope" says this is the detected set, not the global catalogue.
    """
    from agents import intel
    from vulnpipe import cve_intel
    det = cve_intel.detected()
    recs, eps = cve_intel.stored_maps()
    kev = intel.lookup_kev(list(det)) if det else {"matches": {}, "feed": intel.kev_status()}
    rows = [_cve_row(c, det[c], recs.get(c), eps.get(c), kev["matches"].get(c)) for c in det]
    order = {t: i for i, t in enumerate(cve_intel.TIER_ORDER)}
    rows.sort(key=lambda r: (order[r["priority"]["tier"]], -((r["epss"] or {}).get("percentile") or 0),
                             -((r["top_cvss"] or {}).get("score") or 0), r["id"]))
    tiers = {t: sum(1 for r in rows if r["priority"]["tier"] == t) for t in cve_intel.TIER_ORDER}
    cwe_count = {}
    for r in rows:
        for c in r["cwes"]:
            cwe_count[c] = cwe_count.get(c, 0) + 1
    return jsonify({"status": "success", "data": {
        "scope": "detected_only",
        "scope_note": "CVEs open in your scanned images. The global CVE catalogue is not ingested.",
        "cves": rows, "kev": kev["feed"],
        "totals": {"detected": len(rows), "with_record": sum(1 for r in rows if r["record_status"] == "ok"),
                   "not_found": sum(1 for r in rows if r["record_status"] == "not_found"),
                   "pending": sum(1 for r in rows if r["record_status"] == "pending"),
                   "with_epss": sum(1 for r in rows if (r["epss"] or {}).get("percentile") is not None),
                   "kev": sum(1 for r in rows if r["kev"] or r["kev_adp"]),
                   "ssvc_active": sum(1 for r in rows if (r["ssvc"] or {}).get("exploitation") == "active"),
                   "epss_top5": sum(1 for r in rows if ((r["epss"] or {}).get("percentile") or 0) >= 0.95),
                   "by_tier": tiers,
                   "top_cwes": sorted(cwe_count.items(), key=lambda kv: (-kv[1], kv[0]))[:12]},
        "last_refresh": store.get("intel_sources", "last_refresh"),
    }})


@bp.route("/api/intel/cves/refresh", methods=["POST", "OPTIONS"])
@require_role("analyst")
def intel_refresh():
    """Fetch CVE records and EPSS for detected CVEs. Sends only public CVE ids out."""
    from vulnpipe import cve_intel
    if time.time() - _intel_refresh["at"] < INTEL_REFRESH_EVERY:
        wait = int(INTEL_REFRESH_EVERY - (time.time() - _intel_refresh["at"]))
        return _err(f"Refreshed recently. Try again in {wait} seconds.", 429)
    _intel_refresh["at"] = time.time()
    res = cve_intel.refresh()
    if res.get("state") == "busy":
        return _err("A refresh is already running.", 409)
    res.update(finished_at=store.now(), requested_by=g.identity["sub"])
    store.put("intel_sources", "last_refresh", {"id": "last_refresh", **res})
    return jsonify({"status": "success", "data": res})


@bp.route("/api/intel/cves/<cve_id>", methods=["GET", "OPTIONS"])
@require_role("analyst")
def intel_cve(cve_id):
    """CVE workspace: the stored record, exploitation signals and where it is open in your images."""
    from agents import intel
    from vulnpipe import cve_intel
    cid = (cve_id or "").strip().upper()
    if not cve_intel.CVE_RE.match(cid):
        return _err("Not a CVE id", 400)
    rows = cve_intel.detected().get(cid, [])
    rec = store.get("cve_records", cid)
    ep = store.get("epss", cid)
    kev = intel.lookup_kev([cid])
    row = _cve_row(cid, rows, rec, ep, kev["matches"].get(cid))
    imgs = {i["image_id"]: i for i in store.all_items("images")}
    findings = []
    for f in rows:
        comp = f.get("component") or {}
        a = f.get("assessment") or {}
        findings.append({"finding_id": f["finding_id"], "image_id": f["image_id"],
                         "image": _image_label(imgs[f["image_id"]]) if f["image_id"] in imgs else f["image_id"][:19],
                         "package": comp.get("name"), "version": comp.get("version"), "type": comp.get("type"),
                         "purl": comp.get("purl"), "fixed_version": _fixed(f),
                         "severity_by_source": f.get("severity_by_source") or {}, "scanners": f.get("scanners") or [],
                         "vex": a.get("candidate_status"), "review_state": a.get("review_state"),
                         "case_id": a.get("case_id")})
    case_ids = sorted({x["case_id"] for x in findings if x["case_id"]})
    cases = [c for c in (store.get("cases", i) for i in case_ids) if c]
    actions = []
    for x in findings:
        if x["fixed_version"]:
            actions.append(f"Upgrade {x['package']} {x['version']} to {x['fixed_version']} or later in {x['image']}.")
    if findings and not any(x["fixed_version"] for x in findings):
        actions.append("No scanner reports a fixed version yet. Track the advisory references and apply vendor mitigations.")
    k = kev["matches"].get(cid)
    if k and k.get("required_action"):
        actions.append(f"CISA KEV required action: {k['required_action']}")
    return jsonify({"status": "success", "data": {
        **row, "record": rec, "epss_record": ep, "kev_entry": k, "kev_feed": kev["feed"],
        "findings": findings,
        "cases": [{"case_id": c["case_id"], "image_id": c.get("image_id"), "created_at": c.get("created_at"),
                   "vuln_id": c.get("vuln_id"), "findings_assessed": c.get("findings_assessed"),
                   "vex_candidates": c.get("vex_candidates")} for c in cases],
        "conflicts": cve_intel.score_conflicts(rec, rows),
        "actions": list(dict.fromkeys(actions))[:12],
        "in_your_images": bool(findings),
    }})
