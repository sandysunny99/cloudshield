"""
CVE intelligence for the CVEs actually found in scanned images.

Scope: only CVE ids that appear in stored findings are fetched. The global CVE
catalogue (300k+ records) is not ingested, so nothing here is a global
statistic. Every stored value keeps the source that said it and when it was
fetched; a failed source is reported as unavailable and never read as "no
data" or "not exploited".

Only public CVE ids leave the server. Image names, package lists and code never do.

Sources (see SOURCES for licence and refresh policy):
  * CVE List V5 (CVE Program): record, CNA data, ADP containers. The CISA ADP
    container is CISA Vulnrichment (SSVC, KEV flag, CWE and CVSS where CISA added them).
  * FIRST EPSS: exploitation probability for the next 30 days (a likelihood
    signal, not proof of exploitability in your images).
  * CISA KEV: known exploitation, via agents.intel.
  * MITRE CWE: weakness ids and names as they appear in the CVE record's problem types.
"""

import hashlib
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

from vulnpipe import store

CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
CVELIST_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{id}.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
RECORD_TTL = 24 * 3600
EPSS_TTL = 24 * 3600
MAX_REFRESH = 120
_REFRESH_LOCK = threading.Lock()

SOURCES = [
    {"id": "cvelist_v5", "provider": "CVE Program (MITRE)", "name": "CVE List V5",
     "url": "https://github.com/CVEProject/cvelistV5", "licence": "CVE Terms of Use",
     "licence_url": "https://www.cve.org/Legal/TermsOfUse",
     "notice": "CVE records are copyright The MITRE Corporation, used under the CVE Terms of Use.",
     "auth": "none", "usage": "Reproduce and redistribute with MITRE's copyright notice and the licence.",
     "refresh": "Per detected CVE, at most once a day; conditional requests (ETag).",
     "coverage": "Only CVEs found in your images. The global catalogue is not ingested."},
    {"id": "cisa_vulnrichment", "provider": "CISA", "name": "Vulnrichment (CISA ADP container)",
     "url": "https://github.com/cisagov/vulnrichment", "licence": "CC0 1.0",
     "licence_url": "https://github.com/cisagov/vulnrichment/blob/develop/LICENSE",
     "notice": "", "auth": "none", "usage": "Public domain dedication.",
     "refresh": "Read from the CVE List V5 record (same fetch).",
     "coverage": "Only CVEs CISA has enriched; many records have no CISA ADP container."},
    {"id": "cisa_kev", "provider": "CISA", "name": "Known Exploited Vulnerabilities catalogue",
     "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "licence": "CC0 1.0",
     "licence_url": "https://github.com/cisagov/kev-data/blob/main/LICENSE",
     "notice": "Use does not imply endorsement by CISA or DHS.", "auth": "none",
     "usage": "Any lawful use.", "refresh": "Whole catalogue, refreshed when older than 3 days.",
     "coverage": "Exploitation CISA has confirmed. Absence does not mean not exploited."},
    {"id": "first_epss", "provider": "FIRST", "name": "Exploit Prediction Scoring System",
     "url": "https://www.first.org/epss", "licence": "FIRST EPSS usage agreement",
     "licence_url": "https://www.first.org/epss/user-guide",
     "notice": "See EPSS at https://www.first.org/epss", "auth": "none",
     "usage": "Free to use; FIRST asks for attribution.", "refresh": "Per detected CVE, once a day.",
     "coverage": "Probability of exploitation activity in the next 30 days. Not a severity score."},
    {"id": "mitre_cwe", "provider": "MITRE", "name": "Common Weakness Enumeration",
     "url": "https://cwe.mitre.org", "licence": "CWE Terms of Use",
     "licence_url": "https://cwe.mitre.org/about/termsofuse.html",
     "notice": "CWE is a trademark of The MITRE Corporation.", "auth": "none",
     "usage": "Free for research, development and commercial use with MITRE's copyright notice.",
     "refresh": "Ids and names as given in each CVE record.",
     "coverage": "The full CWE hierarchy is not ingested yet (proposed)."},
]


# ── source bookkeeping ─────────────────────────────────────────────────────

def _mark(source_id, ok, count=None, error=None):
    rec = store.get("intel_sources", source_id) or {"id": source_id, "failures": 0}
    if ok:
        rec.update(last_success=store.now(), last_error=None)
        if count is not None:
            rec["last_count"] = count
    else:
        rec.update(last_failure=store.now(), last_error=error, failures=rec.get("failures", 0) + 1)
    store.put("intel_sources", source_id, rec)


def sources():
    from agents import intel
    state = {s["id"]: s for s in store.all_items("intel_sources")}
    recs = store.all_items("cve_records")
    counts = {"cvelist_v5": sum(1 for r in recs if r.get("status") == "ok"),
              "cisa_vulnrichment": sum(1 for r in recs if r.get("ssvc") or any(
                  m["source"] == "CISA-ADP" for m in r.get("cvss") or [])),
              "first_epss": sum(1 for e in store.all_items("epss") if e.get("scored")),
              "mitre_cwe": len({c["id"] for r in recs for c in r.get("cwes") or []})}
    out = []
    for s in SOURCES:
        st = state.get(s["id"], {})
        row = dict(s, last_success=st.get("last_success"), last_failure=st.get("last_failure"),
                   last_error=st.get("last_error"), records=counts.get(s["id"]))
        if s["id"] == "cisa_kev":
            k = intel.kev_status()
            row.update(last_success=k.get("retrieved_at"), records=k.get("count"),
                       available=k.get("available"), stale=k.get("stale"))
        elif s["id"] in ("cisa_vulnrichment", "mitre_cwe"):
            row["last_success"] = state.get("cvelist_v5", {}).get("last_success")
        out.append(row)
    return out


# ── CVE List V5 ────────────────────────────────────────────────────────────

def record_url(cve_id):
    m = CVE_RE.match(cve_id)
    if not m:
        raise ValueError("Not a CVE id")
    return CVELIST_RAW.format(year=m.group(1), bucket=int(m.group(2)) // 1000, id=cve_id)


def _en(items, key="value"):
    for d in items or []:
        if (d.get("lang") or "").lower().startswith("en"):
            return d.get(key) or ""
    return (items or [{}])[0].get(key) or "" if items else ""


def _metrics(container, source):
    out = []
    for m in container.get("metrics") or []:
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            c = m.get(k)
            if isinstance(c, dict) and c.get("baseScore") is not None:
                out.append({"source": source, "version": c.get("version") or k[5:].replace("_", "."),
                            "score": float(c["baseScore"]),
                            "severity": (c.get("baseSeverity") or "").upper() or None,
                            "vector": c.get("vectorString")})
    return out


def _cwes(container, source):
    out = []
    for pt in container.get("problemTypes") or []:
        for d in pt.get("descriptions") or []:
            cid = d.get("cweId") or (re.match(r"^(CWE-\d+)", d.get("description") or "") or [None, None])[1]
            if cid:
                name = re.sub(r"^CWE-\d+[:\s]*", "", d.get("description") or "").strip()
                out.append({"id": cid, "name": name or None, "source": source})
    return out


def normalize(raw, url, etag=None, fetched_at=None):
    """CVE JSON 5 record -> stored summary. Conflicting values stay side by side with their source."""
    meta = raw.get("cveMetadata") or {}
    cont = raw.get("containers") or {}
    cna = cont.get("cna") or {}
    cna_name = (cna.get("providerMetadata") or {}).get("shortName") or meta.get("assignerShortName") or "CNA"
    cvss = _metrics(cna, cna_name)
    cwes = _cwes(cna, cna_name)
    ssvc, kev_adp, refs = None, None, []
    adps = []
    for adp in cont.get("adp") or []:
        name = (adp.get("providerMetadata") or {}).get("shortName") or "ADP"
        adps.append({"source": name, "title": adp.get("title"),
                     "updated": (adp.get("providerMetadata") or {}).get("dateUpdated")})
        cvss += _metrics(adp, name)
        cwes += _cwes(adp, name)
        for m in adp.get("metrics") or []:
            other = m.get("other") or {}
            content = other.get("content") or {}
            if other.get("type") == "ssvc":
                opts = {k.lower().replace(" ", "_"): v for o in content.get("options") or [] for k, v in o.items()}
                ssvc = {"source": name, "exploitation": opts.get("exploitation"),
                        "automatable": opts.get("automatable"), "technical_impact": opts.get("technical_impact"),
                        "version": content.get("version"), "timestamp": content.get("timestamp")}
            elif other.get("type") == "kev":
                kev_adp = {"source": name, "date_added": content.get("dateAdded"), "reference": content.get("reference")}
        refs += [{"url": r.get("url"), "tags": r.get("tags") or [], "source": name}
                 for r in adp.get("references") or [] if r.get("url")]
    refs = [{"url": r.get("url"), "tags": r.get("tags") or [], "source": cna_name}
            for r in cna.get("references") or [] if r.get("url")] + refs
    seen, uniq = set(), []
    for r in refs:
        if r["url"] not in seen:
            seen.add(r["url"])
            uniq.append(r)
    affected = []
    for a in (cna.get("affected") or [])[:30]:
        vers = a.get("versions") or []
        affected.append({"vendor": a.get("vendor"), "product": a.get("product"), "package": a.get("packageName"),
                         "collection": a.get("collectionURL"), "default_status": a.get("defaultStatus"),
                         "versions": [{k: v.get(k) for k in ("version", "lessThan", "lessThanOrEqual", "status",
                                                             "versionType") if v.get(k)} for v in vers[:12]],
                         "more_versions": max(0, len(vers) - 12)})
    state = meta.get("state") or "UNKNOWN"
    desc = _en(cna.get("descriptions"))
    if state == "REJECTED":
        desc = _en(cna.get("rejectedReasons")) or desc
    seen_cwe, cwe_out = set(), []
    for c in cwes:
        k = (c["id"], c["source"])
        if k not in seen_cwe:
            seen_cwe.add(k)
            cwe_out.append(c)
    return {
        "id": meta.get("cveId"), "status": "ok", "state": state,
        "published": meta.get("datePublished"), "updated": meta.get("dateUpdated"),
        "reserved": meta.get("dateReserved"), "rejected": meta.get("dateRejected"),
        "assigner": meta.get("assignerShortName"), "title": cna.get("title"),
        "description": (desc or "")[:2000], "affected": affected, "cvss": cvss, "cwes": cwe_out,
        "ssvc": ssvc, "kev_adp": kev_adp, "adp": adps, "references": uniq[:40],
        "source": {"id": "cvelist_v5", "url": url, "etag": etag, "fetched_at": fetched_at or store.now(),
                   "data_version": raw.get("dataVersion")},
    }


def fetch_record(cve_id, timeout=15):
    """Fetch one record. Keeps the stored copy when the source fails; never writes a guess."""
    url = record_url(cve_id)
    old = store.get("cve_records", cve_id)
    headers = {}
    if old and old.get("status") == "ok" and (old.get("source") or {}).get("etag"):
        headers["If-None-Match"] = old["source"]["etag"]
    try:
        r = requests.get(url, headers=headers, timeout=timeout)
    except requests.RequestException as e:
        return {"id": cve_id, "outcome": "unavailable", "error": type(e).__name__}
    if r.status_code == 304 and old:
        old["source"]["fetched_at"] = store.now()
        store.put("cve_records", cve_id, old)
        return {"id": cve_id, "outcome": "unchanged"}
    if r.status_code == 404:
        store.put("cve_records", cve_id, {"id": cve_id, "status": "not_found",
                                          "source": {"id": "cvelist_v5", "url": url, "fetched_at": store.now()}})
        return {"id": cve_id, "outcome": "not_found"}
    if r.status_code != 200:
        return {"id": cve_id, "outcome": "unavailable", "error": f"HTTP {r.status_code}"}
    try:
        raw = r.json()
    except ValueError:
        return {"id": cve_id, "outcome": "quarantined", "error": "not JSON"}
    if (raw.get("cveMetadata") or {}).get("cveId", "").upper() != cve_id or raw.get("dataType") != "CVE_RECORD":
        return {"id": cve_id, "outcome": "quarantined", "error": "schema or id mismatch"}
    digest = hashlib.sha256(r.content).hexdigest()
    if old and (old.get("source") or {}).get("sha256") == digest:
        old["source"]["fetched_at"] = store.now()
        store.put("cve_records", cve_id, old)
        return {"id": cve_id, "outcome": "unchanged"}
    rec = normalize(raw, url, etag=r.headers.get("ETag"))
    rec["source"]["sha256"] = digest
    store.put("cve_records", cve_id, rec)
    return {"id": cve_id, "outcome": "updated"}


# ── EPSS ───────────────────────────────────────────────────────────────────

def fetch_epss(cve_ids, timeout=20):
    """Batch EPSS lookup (50 ids per request). Unscored ids are stored as scored: false."""
    done, failed = 0, None
    for i in range(0, len(cve_ids), 50):
        chunk = cve_ids[i:i + 50]
        try:
            r = requests.get(EPSS_URL, params={"cve": ",".join(chunk)}, timeout=timeout)
            r.raise_for_status()
            rows = {d["cve"].upper(): d for d in r.json().get("data") or [] if d.get("cve")}
        except (requests.RequestException, ValueError, KeyError) as e:
            failed = type(e).__name__ if not isinstance(e, requests.HTTPError) else f"HTTP {e.response.status_code}"
            continue
        with store.batch():
            for cid in chunk:
                d = rows.get(cid)
                rec = {"id": cid, "fetched_at": store.now(), "source": EPSS_URL, "scored": bool(d)}
                if d:
                    rec.update(epss=float(d["epss"]), percentile=float(d["percentile"]), date=d.get("date"))
                store.put("epss", cid, rec)
                done += 1
    return done, failed


# ── detected CVEs and refresh ──────────────────────────────────────────────

def detected():
    """CVE id -> open findings that name it (as the finding's id or an alias)."""
    out = {}
    for f in store.all_findings():
        if f.get("lifecycle") != "open":
            continue
        ids = {f.get("vuln_id") or ""} | set(f.get("aliases") or [])
        for i in ids:
            i = i.upper()
            if CVE_RE.match(i):
                out.setdefault(i, []).append(f)
    return out


def _age(ts):
    if not ts:
        return float("inf")
    try:
        from datetime import datetime
        return time.time() - datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return float("inf")


def refresh(limit=MAX_REFRESH, ids=None):
    """Fetch records and EPSS for detected CVEs that are missing or older than a day. Bounded and idempotent."""
    if not _REFRESH_LOCK.acquire(blocking=False):
        return {"state": "busy"}
    try:
        from agents import intel
        wanted = sorted(ids or detected())
        recs = {r["id"]: r for r in store.all_items("cve_records")}
        due = [c for c in wanted if _age((recs.get(c) or {}).get("source", {}).get("fetched_at")) > RECORD_TTL]
        due.sort(key=lambda c: (c in recs, (recs.get(c) or {}).get("source", {}).get("fetched_at") or ""))
        batch = due[:limit]
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(fetch_record, batch))
        outcomes = {}
        for r in results:
            outcomes[r["outcome"]] = outcomes.get(r["outcome"], 0) + 1
        errors = [r for r in results if r["outcome"] in ("unavailable", "quarantined")]
        if batch:
            if len(errors) == len(batch):
                _mark("cvelist_v5", False, error=errors[0].get("error"))
            else:
                _mark("cvelist_v5", True, count=len(batch) - len(errors))
        ep = {e["id"]: e for e in store.all_items("epss")}
        ep_due = [c for c in wanted if _age((ep.get(c) or {}).get("fetched_at")) > EPSS_TTL]
        epss_done, epss_err = fetch_epss(ep_due) if ep_due else (0, None)
        if ep_due:
            _mark("first_epss", epss_done > 0, count=epss_done, error=epss_err)
        kev = intel.ensure_fresh()
        return {"state": "done", "detected": len(wanted), "due": len(due), "fetched": len(batch),
                "remaining": max(0, len(due) - len(batch)), "outcomes": outcomes,
                "errors": [{"id": e["id"], "error": e.get("error")} for e in errors[:10]],
                "epss": {"requested": len(ep_due), "stored": epss_done, "error": epss_err},
                "kev": {"available": kev.get("available"), "stale": kev.get("stale"),
                        "error": kev.get("refresh_error")}}
    finally:
        _REFRESH_LOCK.release()


# ── prioritisation (rule-based, every reason shown) ────────────────────────

SEV_RANK = {"UNKNOWN": 0, "NEGLIGIBLE": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
TIER_ORDER = ["act_now", "high", "medium", "low", "insufficient_evidence"]
TIER_RULES = [
    {"tier": "act_now", "rule": "Exploitation is confirmed (CISA KEV, or CISA SSVC exploitation = active) "
                                "and the CVE is open in at least one of your images."},
    {"tier": "high", "rule": "SSVC exploitation = poc, or EPSS percentile at least 0.95, or a CVSS base score "
                             "of 9.0 or more from any source."},
    {"tier": "medium", "rule": "A CVSS base score of 7.0 or more from any source, or a scanner rated it high or critical."},
    {"tier": "low", "rule": "Evidence exists and none of the rules above match."},
    {"tier": "insufficient_evidence", "rule": "No CVE record, no EPSS score and no scanner severity yet."},
]


def priority(rec, epss, kev, scanner_sev, exposure):
    reasons, missing = [], []
    rec_ok = bool(rec and rec.get("status") == "ok")
    ssvc = (rec or {}).get("ssvc") or {}
    kev_hit = bool(kev) or bool((rec or {}).get("kev_adp"))
    expl = (ssvc.get("exploitation") or "").lower()
    scores = [m for m in (rec or {}).get("cvss") or []]
    top = max(scores, key=lambda m: m["score"]) if scores else None
    pct = (epss or {}).get("percentile") if (epss or {}).get("scored") else None
    if kev:
        reasons.append(f"Listed in CISA KEV (added {kev.get('date_added') or 'date unknown'}).")
    elif (rec or {}).get("kev_adp"):
        reasons.append(f"CISA ADP marks it as KEV (added {rec['kev_adp'].get('date_added') or 'date unknown'}).")
    if expl:
        reasons.append(f"CISA SSVC exploitation: {expl}.")
    if pct is not None:
        reasons.append(f"EPSS {epss['epss']:.4f}, percentile {pct:.2f} on {epss.get('date')}.")
    if top:
        reasons.append(f"Highest CVSS {top['score']} (v{top['version']}, {top['source']}).")
    if scanner_sev and scanner_sev != "UNKNOWN":
        reasons.append(f"Scanners rate it {scanner_sev.lower()}.")
    if exposure:
        reasons.append(f"Open in {exposure['images']} image(s), {exposure['findings']} finding(s).")
    if not rec_ok:
        missing.append("CVE record not fetched yet" if not rec else f"CVE record {rec.get('status')}")
    if not epss:
        missing.append("EPSS not fetched yet")
    if rec_ok and not scores:
        missing.append("No CVSS in the CVE record (CNA or ADP)")
    if (kev_hit or expl == "active") and exposure and exposure.get("findings"):
        tier = "act_now"
    elif expl == "poc" or (pct is not None and pct >= 0.95) or (top and top["score"] >= 9.0):
        tier = "high"
    elif (top and top["score"] >= 7.0) or SEV_RANK.get(scanner_sev or "UNKNOWN", 0) >= 4:
        tier = "medium"
    elif rec_ok or pct is not None or (scanner_sev and scanner_sev != "UNKNOWN"):
        tier = "low"
    else:
        tier = "insufficient_evidence"
    return {"tier": tier, "reasons": reasons, "missing": missing}


def score_conflicts(rec, findings):
    """Distinct severities per source, when they disagree."""
    vals = {}
    for m in (rec or {}).get("cvss") or []:
        if m.get("severity"):
            vals[f"{m['source']} CVSS {m['version']}"] = m["severity"]
    for f in findings:
        for src, sev in (f.get("severity_by_source") or {}).items():
            vals.setdefault(f"scanner {src}", sev)
    distinct = {v for v in vals.values() if v and v != "UNKNOWN"}
    return {"values": vals, "disagree": len(distinct) > 1}


def stored_maps():
    return ({r["id"]: r for r in store.all_items("cve_records") if r.get("id")},
            {e["id"]: e for e in store.all_items("epss") if e.get("id")})
