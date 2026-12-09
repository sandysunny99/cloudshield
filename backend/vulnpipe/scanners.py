"""
Scanner adapters: Trivy (primary CVE scanner), Syft (SBOM) and Grype
(independent cross-check on the Syft SBOM).

Every scan is bound to an immutable local image id. The report's own image id
must match the requested one, otherwise the run is marked identity_mismatch
and contributes no findings. Raw output is stored as evidence before parsing,
and each normalised finding points back to it.
"""

import hashlib
import json
import os
import re
from datetime import datetime, timezone

from vulnpipe import runner, store

DB_STALE_AFTER_DAYS = 3
SCAN_TIMEOUT = int(os.environ.get("VULNPIPE_SCAN_TIMEOUT", "600"))


def norm_image_id(image_id):
    if not image_id:
        return None
    image_id = image_id.strip().lower()
    return image_id if image_id.startswith("sha256:") else "sha256:" + image_id


def _digest_aliases(*values):
    """Other names a report gives the same image: a manifest digest and the
    digests in repo digests such as "python@sha256:...". Docker 29 with the
    containerd image store gives an image the id of its index or manifest, while
    Syft and Grype report the config digest; the repo digests tie the two."""
    out = set()
    for v in values:
        for item in v if isinstance(v, (list, tuple)) else [v]:
            if isinstance(item, str) and "sha256:" in item:
                d = norm_image_id(item[item.index("sha256:"):])
                if re.fullmatch(r"sha256:[0-9a-f]{64}", d):
                    out.add(d)
    return out


def _age_days(ts):
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(ts.replace("Z", "+00:00"))).total_seconds() / 86400
    except (AttributeError, ValueError):
        return None


# ── tool versions and database freshness ──────────────────────────────────

def tool_status():
    out = {}
    for name in ("trivy", "syft", "grype"):
        if not runner.available(name):
            out[name] = {"installed": False}
            continue
        res = runner.run(f"{name}_version", timeout=20)
        info = {"installed": True, "version": None}
        try:
            data = json.loads(res["stdout"]) if res["ok"] else {}
        except ValueError:
            data = {}
        if name == "trivy":
            info["version"] = data.get("Version")
            db = data.get("VulnerabilityDB") or {}
            info["db"] = {"updated_at": db.get("UpdatedAt"), "downloaded_at": db.get("DownloadedAt")}
            age = _age_days(db.get("UpdatedAt"))
            info["db"]["stale"] = age is None or age > DB_STALE_AFTER_DAYS
        else:
            info["version"] = data.get("version") or data.get("Version")
        if name == "grype":
            st = runner.run("grype_db_status", timeout=20)
            try:
                db = json.loads(st["stdout"]) if st["ok"] else {}
            except ValueError:
                db = {}
            age = _age_days(db.get("built"))
            info["db"] = {"built": db.get("built"), "valid": db.get("valid"),
                          "stale": age is None or age > DB_STALE_AFTER_DAYS}
        out[name] = info
    return out


# ── parsing ───────────────────────────────────────────────────────────────

class ReportRejected(ValueError):
    pass


def _purl_base(purl):
    return re.split(r"[?#]", purl or "", maxsplit=1)[0] or None


def _canonical_id(vuln_id, aliases):
    ids = [vuln_id] + list(aliases or [])
    cves = sorted(i for i in ids if i and i.upper().startswith("CVE-"))
    return (cves[0] if cves else vuln_id or "").upper()


def _match_key(image_id, canonical_id, pkg_name, version):
    raw = f"{image_id}|{canonical_id}|{(pkg_name or '').lower()}|{version or ''}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def parse_trivy(report):
    if not isinstance(report, dict) or "SchemaVersion" not in report:
        raise ReportRejected("Not a Trivy JSON report (SchemaVersion missing)")
    if report.get("ArtifactType") not in (None, "container_image"):
        raise ReportRejected("Only container image reports are accepted here")
    meta = report.get("Metadata") or {}
    image_id = norm_image_id(meta.get("ImageID"))
    if not image_id:
        raise ReportRejected("Report has no Metadata.ImageID; it cannot be bound to an image")
    items = []
    for res in report.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            cvss = [s.get("V3Score") for s in (v.get("CVSS") or {}).values() if isinstance(s, dict) and s.get("V3Score")]
            items.append({
                "vuln_id": v.get("VulnerabilityID"), "aliases": [],
                "pkg_name": v.get("PkgName"), "installed_version": v.get("InstalledVersion"),
                "purl": (v.get("PkgIdentifier") or {}).get("PURL"),
                "fixed_version": v.get("FixedVersion") or None, "fix_state": v.get("Status"),
                "severity": (v.get("Severity") or "UNKNOWN").upper(), "severity_source": v.get("SeveritySource"),
                "cvss_v3_max": max(cvss) if cvss else None,
                "path": v.get("PkgPath"), "target": res.get("Target"), "class": res.get("Class"),
                "pkg_type": res.get("Type"), "data_source": (v.get("DataSource") or {}).get("ID"),
                "title": (v.get("Title") or "")[:300], "primary_url": v.get("PrimaryURL"),
            })
    os_info = meta.get("OS") or {}
    return {
        "image_id": image_id, "tool": "trivy",
        "tool_version": (report.get("Trivy") or {}).get("Version"),
        "created_at": report.get("CreatedAt"),
        "repo_digests": meta.get("RepoDigests") or [], "repo_tags": meta.get("RepoTags") or [],
        "aliases": _digest_aliases(meta.get("RepoDigests") or []),
        "coverage": {"os": f"{os_info.get('Family', '')} {os_info.get('Name', '')}".strip() or None,
                     "os_eosl": bool(os_info.get("EOSL")),
                     "result_classes": sorted({r.get("Class") for r in report.get("Results") or [] if r.get("Class")}),
                     "scope": "image layers only (no volumes, writable layer or host kernel)"},
        "items": items,
    }


def parse_syft(sbom):
    if not isinstance(sbom, dict) or "artifacts" not in sbom or "source" not in sbom:
        raise ReportRejected("Not a Syft JSON SBOM")
    src_meta = (sbom.get("source") or {}).get("metadata") or {}
    image_id = norm_image_id(src_meta.get("imageID"))
    if not image_id:
        raise ReportRejected("SBOM has no source.metadata.imageID; it cannot be bound to an image")
    pkgs = [{"name": a.get("name"), "version": a.get("version"), "type": a.get("type"),
             "purl": a.get("purl"), "paths": [l.get("path") for l in a.get("locations") or [] if l.get("path")][:5]}
            for a in sbom.get("artifacts") or []]
    return {"image_id": image_id, "tool": "syft",
            "aliases": _digest_aliases(src_meta.get("manifestDigest"), src_meta.get("repoDigests") or []),
            "tool_version": (sbom.get("descriptor") or {}).get("version"),
            "distro": sbom.get("distro") or {}, "packages": pkgs}


def parse_grype(report, expected_image_id=None):
    if not isinstance(report, dict) or "matches" not in report:
        raise ReportRejected("Not a Grype JSON report")
    target = (report.get("source") or {}).get("target") or {}
    if not isinstance(target, dict):
        target = {}
    image_id = norm_image_id(target.get("imageID")) or norm_image_id(expected_image_id)
    if not image_id:
        raise ReportRejected("Grype report cannot be bound to an image id")
    items = []
    for m in report.get("matches") or []:
        v = m.get("vulnerability") or {}
        a = m.get("artifact") or {}
        fix = v.get("fix") or {}
        items.append({
            "vuln_id": v.get("id"), "aliases": [r.get("id") for r in m.get("relatedVulnerabilities") or [] if r.get("id")],
            "pkg_name": a.get("name"), "installed_version": a.get("version"), "purl": a.get("purl"),
            "fixed_version": ", ".join(fix.get("versions") or []) or None, "fix_state": fix.get("state"),
            "severity": (v.get("severity") or "UNKNOWN").upper(), "severity_source": v.get("namespace"),
            "path": ((a.get("locations") or [{}])[0] or {}).get("path"), "pkg_type": a.get("type"),
            "data_source": v.get("dataSource"), "title": "", "primary_url": v.get("dataSource"),
        })
    desc = report.get("descriptor") or {}
    return {"image_id": image_id, "tool": "grype", "tool_version": desc.get("version"),
            "aliases": _digest_aliases(target.get("manifestDigest"), target.get("repoDigests") or []),
            "db": desc.get("db"), "items": items}


# ── normalisation and merge ───────────────────────────────────────────────

def record_findings(parsed, evidence, run_id):
    """Merge a scanner's items into the finding store. Returns finding ids."""
    ids = []
    seen = set()
    for it in parsed["items"]:
        cid = _canonical_id(it["vuln_id"], it["aliases"])
        key = _match_key(parsed["image_id"], cid, it["pkg_name"], it["installed_version"])
        if key in seen:
            continue
        seen.add(key)
        f = store.get("findings", key) or {
            "finding_id": key, "image_id": parsed["image_id"], "vuln_id": cid,
            "aliases": [], "component": {"name": it["pkg_name"], "version": it["installed_version"],
                                         "purl": it["purl"], "purl_base": _purl_base(it["purl"]),
                                         "type": it.get("pkg_type")},
            "paths": [], "observations": {}, "first_seen": store.now(), "lifecycle": "open",
            "assessment": None,
        }
        f["aliases"] = sorted(set(f["aliases"]) | {a for a in [it["vuln_id"]] + it["aliases"] if a and a.upper() != cid})
        if it.get("path") and it["path"] not in f["paths"]:
            f["paths"].append(it["path"])
        if not f["component"].get("purl") and it.get("purl"):
            f["component"]["purl"] = it["purl"]
            f["component"]["purl_base"] = _purl_base(it["purl"])
        f["observations"][parsed["tool"]] = {
            "run_id": run_id, "evidence_id": evidence["evidence_id"], "provenance": evidence["provenance"],
            "tool_version": parsed.get("tool_version"), "severity": it["severity"],
            "severity_source": it.get("severity_source"), "fixed_version": it.get("fixed_version"),
            "fix_state": it.get("fix_state"), "data_source": it.get("data_source"),
            "title": it.get("title"), "primary_url": it.get("primary_url"),
            "cvss_v3_max": it.get("cvss_v3_max"), "observed_at": evidence["collected_at"],
        }
        sev = [o["severity"] for o in f["observations"].values()]
        f["severity"] = sev[0] if len(set(sev)) == 1 else "CONFLICT"
        f["severity_by_source"] = {k: o["severity"] for k, o in f["observations"].items()}
        f["scanner_agreement"] = sorted(f["observations"])
        f["last_seen"] = store.now()
        store.put("findings", key, f)
        ids.append(key)
    # Earlier findings from this scanner that the newer run did not report stay
    # open, labelled; disappearance alone never marks anything fixed.
    for f in store.all_findings():
        if f["image_id"] == parsed["image_id"] and parsed["tool"] in f["observations"] and f["finding_id"] not in seen:
            f["observations"][parsed["tool"]]["not_in_latest_run"] = run_id
            store.put("findings", f["finding_id"], f)
    return ids


def ingest(kind, raw_bytes, provenance, expected_image_id=None, run_id=None, collected_at=None):
    """Parse, bind to an image, store evidence and findings. Returns a scan-run record."""
    run_id = run_id or "run-" + hashlib.sha256(raw_bytes + store.now().encode()).hexdigest()[:12]
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ReportRejected("Report is not valid JSON")
    if kind == "trivy":
        parsed = parse_trivy(doc)
    elif kind == "syft":
        parsed = parse_syft(doc)
    elif kind == "grype":
        parsed = parse_grype(doc, expected_image_id)
    else:
        raise ReportRejected("kind must be trivy, syft or grype")
    expected = norm_image_id(expected_image_id)
    identity_via = "image_id"
    reported = parsed["image_id"]
    if expected and reported != expected:
        if expected not in parsed.get("aliases", ()):
            return {"run_id": run_id, "scanner": kind, "status": "identity_mismatch",
                    "image_id": expected, "reported_image_id": reported,
                    "message": "Report describes a different image; no findings recorded."}
        # Same image under the containerd store: the report names its config
        # digest and lists the expected id among its manifest or repo digests.
        parsed["image_id"] = expected
        identity_via = "repo_digest"
    with store.batch():
        evidence = store.save_evidence(raw_bytes, "sbom" if kind == "syft" else "vuln_report", kind,
                                       parsed.get("tool_version"), parsed["image_id"], provenance,
                                       collected_at=collected_at or parsed.get("created_at"))
        run = {"run_id": run_id, "scanner": kind, "image_id": parsed["image_id"], "status": "completed",
               "provenance": provenance, "tool_version": parsed.get("tool_version"),
               "evidence_id": evidence["evidence_id"], "completed_at": store.now(),
               "identity_via": identity_via}
        if reported != parsed["image_id"]:
            run["reported_image_id"] = reported
        if kind == "syft":
            run["package_count"] = len(parsed["packages"])
            run["distro"] = {k: parsed["distro"].get(k) for k in ("id", "versionID", "prettyName") if parsed["distro"].get(k)}
        else:
            run["finding_ids"] = record_findings(parsed, evidence, run_id)
            run["finding_count"] = len(run["finding_ids"])
            run["coverage"] = parsed.get("coverage")
            if kind == "grype":
                run["db"] = parsed.get("db")
        img = store.get("images", parsed["image_id"]) or {"image_id": parsed["image_id"]}
        if parsed.get("repo_digests"):
            img.setdefault("repo_digests", parsed["repo_digests"])
        if parsed.get("repo_tags") and not img.get("repo_tags"):
            img["repo_tags"] = parsed["repo_tags"]
        if kind == "syft":
            img["sbom_evidence_id"] = evidence["evidence_id"]
        store.put("images", parsed["image_id"], img)
        store.put("scan_runs", run_id, run)
        return run


def sbom_packages(image_id):
    img = store.get("images", norm_image_id(image_id)) or {}
    raw = store.read_evidence(img.get("sbom_evidence_id"))
    if not raw:
        return None
    try:
        return parse_syft(json.loads(raw))["packages"]
    except (ValueError, ReportRejected):
        return None


# ── live scans ────────────────────────────────────────────────────────────

def run_live(image_id, scanners=("trivy", "syft", "grype")):
    """Scan one approved local image with each installed scanner, in order."""
    image_id = norm_image_id(image_id)
    runs = []
    for name in scanners:
        started = store.now()
        rid = "run-" + hashlib.sha256(f"{image_id}{name}{started}".encode()).hexdigest()[:12]
        if name == "grype":
            img = store.get("images", image_id) or {}
            if not img.get("sbom_evidence_id"):
                runs.append({"run_id": rid, "scanner": name, "image_id": image_id, "status": "skipped",
                             "message": "Grype scans the Syft SBOM; run Syft first."})
                continue
            path = store.evidence_path(img["sbom_evidence_id"])
            if not path:
                runs.append({"run_id": rid, "scanner": name, "image_id": image_id, "status": "failed",
                             "message": "The stored SBOM is missing or fails its hash check."})
                continue
            res = runner.run("grype_sbom", timeout=SCAN_TIMEOUT, sbom_path=path)
        else:
            res = runner.run(f"{name}_image", timeout=SCAN_TIMEOUT, image_id=image_id)
        if res.get("missing"):
            run = {"run_id": rid, "scanner": name, "image_id": image_id, "status": "scanner_unavailable",
                   "message": f"{name} is not installed on the backend host."}
        elif not res["ok"] and not res["stdout"].strip():
            run = {"run_id": rid, "scanner": name, "image_id": image_id, "status": "failed",
                   "message": res["stderr"][:400] or "scanner failed", "rc": res.get("rc")}
        else:
            try:
                run = ingest(name, res["stdout"].encode("utf-8"), "live", expected_image_id=image_id,
                             run_id=rid, collected_at=started)
            except ReportRejected as e:
                run = {"run_id": rid, "scanner": name, "image_id": image_id, "status": "failed",
                       "message": f"Unusable output: {e}"}
        run.update(started_at=started, ms=res.get("ms"))
        store.put("scan_runs", rid, run)
        runs.append(run)
    return runs
