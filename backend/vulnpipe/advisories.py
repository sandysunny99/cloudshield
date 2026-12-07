"""
Public advisory research by exact identifier.

Only public identifiers leave the server: a CVE/GHSA id, or nothing. Image
names, registry names, file paths and code never do. Every result records its
source URL, the advisory's own modified time and when CloudShield fetched it.
A failed or unreachable source is reported as unavailable; it is never treated
as "no advisory" or "not exploited".

Sources: OSV (advisory content, affected ranges, aliases), CISA KEV (known
exploitation, via agents.intel), FIRST EPSS (exploitation probability; a
likelihood signal, not proof of local exploitability).
"""

import re
import time

import requests

from vulnpipe import store

OSV_URL = "https://api.osv.dev/v1/vulns/{id}"
EPSS_URL = "https://api.first.org/data/v1/epss"
ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$", re.I)
TTL = 6 * 3600

# purl type -> OSV ecosystem (only where the package name maps one-to-one)
ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "golang": "Go", "maven": "Maven", "cargo": "crates.io",
              "gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist"}


class BadIdentifier(ValueError):
    pass


def _check_id(vid):
    if not isinstance(vid, str) or not ID_RE.match(vid.strip()):
        raise BadIdentifier("Only CVE or GHSA identifiers are looked up")
    return vid.strip().upper() if vid.upper().startswith("CVE") else vid.strip()


def _cached(key, fn):
    hit = store.get("advisories", key)
    if hit and time.time() - hit.get("_cached", 0) < TTL:
        return hit
    val = fn()
    if val.get("status") == "ok":
        val["_cached"] = time.time()
        store.put("advisories", key, val)
    return val


def osv(vuln_id):
    vid = _check_id(vuln_id)

    def call():
        url = OSV_URL.format(id=vid)
        try:
            r = requests.get(url, timeout=15)
        except requests.RequestException as e:
            return {"status": "unavailable", "source": url, "error": type(e).__name__, "fetched_at": store.now()}
        if r.status_code == 404:
            return {"status": "not_found", "source": url, "fetched_at": store.now()}
        if r.status_code != 200:
            return {"status": "unavailable", "source": url, "error": f"HTTP {r.status_code}", "fetched_at": store.now()}
        d = r.json()
        return {"status": "ok", "source": url, "fetched_at": store.now(), "id": d.get("id"),
                "aliases": d.get("aliases") or [], "modified": d.get("modified"), "published": d.get("published"),
                "summary": (d.get("summary") or d.get("details") or "")[:400],
                "affected": [{"ecosystem": (a.get("package") or {}).get("ecosystem"),
                              "name": (a.get("package") or {}).get("name"),
                              "ranges": a.get("ranges") or [], "versions": (a.get("versions") or [])[:500]}
                             for a in d.get("affected") or []][:50],
                "references": [x.get("url") for x in d.get("references") or [] if x.get("url")][:10]}
    return _cached("osv:" + vid, call)


def epss(cve_id):
    cid = _check_id(cve_id)
    if not cid.startswith("CVE"):
        return {"status": "not_applicable", "reason": "EPSS covers CVE ids only"}

    def call():
        try:
            r = requests.get(EPSS_URL, params={"cve": cid}, timeout=15)
        except requests.RequestException as e:
            return {"status": "unavailable", "source": EPSS_URL, "error": type(e).__name__, "fetched_at": store.now()}
        if r.status_code != 200:
            return {"status": "unavailable", "source": EPSS_URL, "error": f"HTTP {r.status_code}", "fetched_at": store.now()}
        rows = r.json().get("data") or []
        if not rows:
            return {"status": "ok", "source": EPSS_URL, "fetched_at": store.now(), "scored": False}
        row = rows[0]
        return {"status": "ok", "source": EPSS_URL, "fetched_at": store.now(), "scored": True,
                "epss": float(row.get("epss")), "percentile": float(row.get("percentile")), "date": row.get("date")}
    return _cached("epss:" + cid, call)


def kev(cve_ids):
    from agents import intel
    feed = intel.ensure_fresh()
    if not feed.get("available"):
        return {"status": "unavailable", "feed": feed, "matches": {}}
    res = intel.lookup_kev(cve_ids)
    res["status"] = "stale" if feed.get("stale") else "ok"
    return res


# ── version applicability (only where a comparator is reliable) ────────────

def _cmp_key(ecosystem):
    if ecosystem == "PyPI":
        from packaging.version import Version, InvalidVersion

        def key(v):
            try:
                return Version(v)
            except InvalidVersion:
                return None
        return key
    if ecosystem in ("npm", "Go", "crates.io", "Packagist", "NuGet", "RubyGems"):
        def key(v):
            m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$", v or "")
            return tuple(int(x) for x in m.groups()) if m else None
        return key
    return None  # distro and other ecosystems: leave to the scanner's distro data


def version_check(advisory, purl_type, pkg_name, installed):
    """affected_listed | in_affected_range | outside_affected_ranges | unknown, with reason."""
    eco = ECOSYSTEMS.get((purl_type or "").lower())
    if advisory.get("status") != "ok":
        return {"result": "unknown", "reason": "advisory_unavailable"}
    if not eco:
        return {"result": "unknown", "reason": f"no reliable comparator for '{purl_type}' packages"}
    entries = [a for a in advisory.get("affected", []) if a.get("ecosystem") == eco
               and (a.get("name") or "").lower() == (pkg_name or "").lower()]
    if not entries:
        return {"result": "unknown", "reason": "advisory lists no entry for this package"}
    if any(installed in (a.get("versions") or []) for a in entries):
        return {"result": "affected_listed", "reason": "installed version is listed by the advisory"}
    key = _cmp_key(eco)
    iv = key(installed) if key else None
    if iv is None:
        return {"result": "unknown", "reason": "installed version could not be parsed"}
    evaluated = False
    for a in entries:
        for rng in a.get("ranges") or []:
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            intro = None
            for ev in rng.get("events") or []:
                if "introduced" in ev:
                    intro = "0" if ev["introduced"] == "0" else key(ev["introduced"])
                    if intro is None:
                        break  # unparseable bound: cannot evaluate this range
                    continue
                bound_key = "fixed" if "fixed" in ev else ("last_affected" if "last_affected" in ev else None)
                if not bound_key or intro is None:
                    continue
                bound = key(ev[bound_key])
                if bound is None:
                    intro = None
                    break
                evaluated = True
                above = intro == "0" or iv >= intro
                below = iv < bound if bound_key == "fixed" else iv <= bound
                if above and below:
                    return {"result": "in_affected_range", "reason": "installed version is inside an affected range"}
                intro = None
            else:
                if intro is not None:  # introduced with no end: open range
                    evaluated = True
                    if intro == "0" or iv >= intro:
                        return {"result": "in_affected_range", "reason": "affected range has no fixed version"}
    if evaluated:
        return {"result": "outside_affected_ranges",
                "reason": "installed version is outside every affected range the advisory lists"}
    return {"result": "unknown", "reason": "advisory ranges could not be evaluated"}
