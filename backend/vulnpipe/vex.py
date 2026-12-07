"""
Evidence-based assessment and OpenVEX (v0.2.0) candidates.

Rules, from most to least important:
* Missing or conflicting evidence is under_investigation. Never not_affected.
* not_affected is never produced automatically. Only a reviewer can set it,
  with a spec justification or an impact statement.
* fixed needs a fresh, completed scan of a *different* immutable image that no
  longer reports the vulnerability for that component, and an SBOM showing the
  component changed or removed. A scan that failed, or a finding that simply
  disappeared, is not a fix.
* Lack of an exploit, of a KEV entry or of a high EPSS never lowers status.

The validator below checks the fields and rules of the OpenVEX v0.2.0 spec as
written; it has not been run against the published JSON schema file.
"""

import hashlib

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
JUSTIFICATIONS = ("component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist")


def assess(finding, facts):
    """facts: {sbom: present|absent|unknown, advisory: version_check dict, advisory_status,
    scanners_run: [..], intel: {...}}. Returns the assessment record."""
    reasons, gaps, conflicts = [], [], []
    obs = finding.get("observations", {})
    reported_by = sorted(obs)
    reasons.append(f"reported by {', '.join(reported_by)} for {finding['component']['name']} "
                   f"{finding['component']['version']}")

    sbom = facts.get("sbom", "unknown")
    if sbom == "present":
        reasons.append("component and version confirmed in the image SBOM")
    elif sbom == "absent":
        conflicts.append("scanner reports a component the SBOM does not list")
    else:
        gaps.append("no SBOM for this image")

    ran = set(facts.get("scanners_run") or [])
    silent = sorted((ran & {"trivy", "grype"}) - set(reported_by))
    if silent:
        conflicts.append(f"{', '.join(silent)} scanned the same image and did not report it")

    vc = facts.get("advisory") or {"result": "unknown", "reason": "not researched"}
    if vc["result"] in ("affected_listed", "in_affected_range"):
        reasons.append(f"advisory: {vc['reason']}")
    elif vc["result"] == "outside_affected_ranges":
        conflicts.append(f"advisory: {vc['reason']}")
    else:
        gaps.append(f"advisory version check: {vc['reason']}")

    gaps.append("reachability not analysed (no static or runtime analysis in this version)")

    if conflicts:
        applicability, status = "unresolved", "under_investigation"
    else:
        # A scanner match on the installed version from vendor data, with nothing
        # contradicting it, is treated as affected (conservative default).
        applicability, status = "applicable", "affected"

    fixed = finding.get("fixed_hint") or next((o.get("fixed_version") for o in obs.values() if o.get("fixed_version")), None)
    action = (f"Rebuild the image with {finding['component']['name']} {fixed} or later, rescan, then deploy."
              if fixed else "No fixed version is published; reduce exposure and track the advisory.")
    evidence_ids = sorted({o["evidence_id"] for o in obs.values() if o.get("evidence_id")} |
                          set(facts.get("evidence_ids") or []))
    return {
        "finding_id": finding["finding_id"], "applicability": applicability, "reachability": "unknown",
        "candidate_status": status, "action_statement": action if status == "affected" else None,
        "reasons": reasons, "conflicts": conflicts, "gaps": gaps, "evidence_ids": evidence_ids,
        "intel": facts.get("intel"), "review_state": "candidate", "published": False,
    }


def product_id(image):
    """pkg:oci purl when a registry digest is known; otherwise a local-image URN (labelled)."""
    digests = image.get("repo_digests") or []
    if digests:
        repo, _, dig = digests[0].partition("@")
        name = repo.rsplit("/", 1)[-1]
        return f"pkg:oci/{name}@{dig.replace(':', '%3A')}?repository_url={repo}"
    return f"urn:cloudshield:local-image:{image['image_id']}"


def statement(finding, assessment, image, ts):
    st = {
        "vulnerability": {"name": finding["vuln_id"], "aliases": finding.get("aliases") or []},
        "products": [{"@id": product_id(image),
                      "subcomponents": [{"@id": finding["component"].get("purl") or
                                         f"urn:cloudshield:component:{finding['component']['name']}@{finding['component']['version']}"}]}],
        "status": assessment["candidate_status"], "timestamp": ts,
    }
    if st["status"] == "affected":
        st["action_statement"] = assessment["action_statement"]
    if st["status"] == "not_affected":
        if assessment.get("justification"):
            st["justification"] = assessment["justification"]
        if assessment.get("impact_statement"):
            st["impact_statement"] = assessment["impact_statement"]
    if st["status"] == "under_investigation":
        st["status_notes"] = "; ".join(assessment["conflicts"] + assessment["gaps"])[:1000]
    return st


def document(statements, author, ts):
    body = {"statements": statements}
    doc_id = hashlib.sha256(repr(body).encode()).hexdigest()[:16]
    return {"@context": OPENVEX_CONTEXT, "@id": f"https://cloudshield.local/vex/{doc_id}",
            "author": author, "timestamp": ts, "version": 1, "statements": statements}


def validate(doc):
    errs = []
    for f in ("@context", "@id", "author", "timestamp", "version", "statements"):
        if f not in doc:
            errs.append(f"missing {f}")
    if doc.get("@context") != OPENVEX_CONTEXT:
        errs.append("unexpected @context")
    for i, st in enumerate(doc.get("statements") or []):
        p = f"statements[{i}]"
        if not (st.get("vulnerability") or {}).get("name"):
            errs.append(f"{p}: vulnerability.name required")
        if not st.get("products"):
            errs.append(f"{p}: products required")
        s = st.get("status")
        if s not in STATUSES:
            errs.append(f"{p}: invalid status {s!r}")
        if s == "affected" and not st.get("action_statement"):
            errs.append(f"{p}: affected needs action_statement")
        if s == "not_affected":
            if not st.get("justification") and not st.get("impact_statement"):
                errs.append(f"{p}: not_affected needs justification or impact_statement")
            if st.get("justification") and st["justification"] not in JUSTIFICATIONS:
                errs.append(f"{p}: invalid justification")
    return {"valid": not errs, "errors": errs}


def fix_check(finding, new_image_id, new_runs, new_findings, new_sbom_packages):
    """Return a 'fixed' candidate only with fresh, complete evidence; else the reason it is not."""
    if new_image_id == finding["image_id"]:
        return {"fixed": False, "reason": "same image: a fix needs a new image"}
    done = {r["scanner"] for r in new_runs if r.get("status") == "completed" and r.get("image_id") == new_image_id}
    needed = set(finding.get("observations", {})) & {"trivy", "grype"}
    if not needed or not needed <= done:
        return {"fixed": False, "reason": "the scanner(s) that reported it have not completed a scan of the new image"}
    name, ver = finding["component"]["name"], finding["component"]["version"]
    if any(f["image_id"] == new_image_id and f["vuln_id"] == finding["vuln_id"]
           and (f["component"]["name"] or "").lower() == (name or "").lower() and f.get("lifecycle") == "open"
           for f in new_findings):
        return {"fixed": False, "reason": "still reported on the new image"}
    if new_sbom_packages is None:
        return {"fixed": False, "reason": "no SBOM for the new image"}
    same = [p for p in new_sbom_packages if p.get("name") == name and p.get("version") == ver]
    if same:
        return {"fixed": False, "reason": "same component version still present; scanner silence is not a fix"}
    return {"fixed": True, "reason": "new image scanned clean for this finding and the component changed"}
