"""
External integrations configured through environment variables.

Keys are read from the environment only (set them in Render's Environment
tab). They are never returned by the API, logged, or sent to the browser;
`integration_status()` reports only whether each one is configured.

  CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID  edge IP blocking (dry-run unless
                                                AUTO_BLOCK_MODE=enforce)
  NVIDIA_API_KEY                                LLM risk narrative (services/ai_service.py)
  METADEFENDER_API_KEY                          file-hash reputation (MetaDefender Cloud v4)
  VIRUSTOTAL_API_KEY                            file-hash and IP reputation (VirusTotal v3)
  Wazuh_Cloud_API_KEY                           Wazuh Cloud console API. That API manages
                                                cloud environments; it does not return alerts.
                                                Reading alerts needs the environment's own
                                                Wazuh server or indexer API (not wired yet).
"""

import os
import re
import time

import requests

HASH_RE = re.compile(r"^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")
_cache = {}
CACHE_TTL = 900


def env(*names):
    """First non-empty value among several accepted variable names."""
    for n in names:
        v = os.environ.get(n, "").strip()
        if v:
            return v
    return ""


def cloudflare_credentials():
    return {
        "token": env("CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"),
        "account_id": env("CLOUDFLARE_ACCOUNT_ID", "CF_ACCOUNT_ID"),
        "zone_id": env("CLOUDFLARE_ZONE_ID", "CF_ZONE_ID"),
    }


def cloudflare_access_rules_url():
    """Zone-level rules if a zone id is set, otherwise account-level rules."""
    cf = cloudflare_credentials()
    if cf["zone_id"]:
        return f"https://api.cloudflare.com/client/v4/zones/{cf['zone_id']}/firewall/access_rules/rules"
    if cf["account_id"]:
        return f"https://api.cloudflare.com/client/v4/accounts/{cf['account_id']}/firewall/access_rules/rules"
    return None


def integration_status():
    from services import ai_service
    prov = ai_service.llm_provider()
    cf = cloudflare_credentials()
    return {
        "llm": {"configured": bool(prov), "provider": prov[0] if prov else None,
                "model": prov[3] if prov else None},
        "cloudflare": {"configured": bool(cf["token"] and (cf["account_id"] or cf["zone_id"])),
                       "scope": "zone" if cf["zone_id"] else ("account" if cf["account_id"] else None),
                       "mode": os.environ.get("AUTO_BLOCK_MODE", "dry_run")},
        "metadefender": {"configured": bool(env("METADEFENDER_API_KEY"))},
        "virustotal": {"configured": bool(env("VIRUSTOTAL_API_KEY"))},
        "wazuh_cloud": {"configured": bool(env("Wazuh_Cloud_API_KEY", "WAZUH_CLOUD_API_KEY")),
                        "note": "Console API key: manages environments, does not read alerts."},
    }


def _cached(key, fn):
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < CACHE_TTL:
        return hit[1]
    val = fn()
    if not val.get("error"):
        _cache[key] = (time.time(), val)
    return val


def metadefender_hash(file_hash):
    key = env("METADEFENDER_API_KEY")
    if not key:
        return {"source": "metadefender", "configured": False}

    def call():
        try:
            r = requests.get(f"https://api.metadefender.com/v4/hash/{file_hash}",
                             headers={"apikey": key}, timeout=10)
        except requests.RequestException as e:
            return {"source": "metadefender", "configured": True, "error": type(e).__name__}
        if r.status_code == 404:
            return {"source": "metadefender", "configured": True, "found": False}
        if r.status_code != 200:
            return {"source": "metadefender", "configured": True, "error": f"HTTP {r.status_code}"}
        data = r.json()
        sr = data.get("scan_results") or {}
        return {"source": "metadefender", "configured": True, "found": True,
                "detected": sr.get("total_detected_avs"), "engines": sr.get("total_avs"),
                "verdict": sr.get("scan_all_result_a"), "infected_flag": sr.get("scan_all_result_i"),
                "file_type": (data.get("file_info") or {}).get("file_type_description")}
    return _cached(f"md:{file_hash}", call)


def virustotal_hash(file_hash):
    key = env("VIRUSTOTAL_API_KEY")
    if not key:
        return {"source": "virustotal", "configured": False}

    def call():
        try:
            r = requests.get(f"https://www.virustotal.com/api/v3/files/{file_hash}",
                             headers={"x-apikey": key}, timeout=10)
        except requests.RequestException as e:
            return {"source": "virustotal", "configured": True, "error": type(e).__name__}
        if r.status_code == 404:
            return {"source": "virustotal", "configured": True, "found": False}
        if r.status_code != 200:
            return {"source": "virustotal", "configured": True, "error": f"HTTP {r.status_code}"}
        attrs = (r.json().get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        return {"source": "virustotal", "configured": True, "found": True,
                "detected": stats.get("malicious", 0) + stats.get("suspicious", 0),
                "engines": sum(v for v in stats.values() if isinstance(v, int)) or None,
                "label": (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label"),
                "file_type": attrs.get("type_description")}
    return _cached(f"vt:{file_hash}", call)


def hash_reputation(file_hash):
    """Combined, evidence-only verdict. One engine hit is 'suspicious', not 'malicious'."""
    if not HASH_RE.match(file_hash or ""):
        return {"status": "error", "message": "Expected an MD5, SHA-1 or SHA-256 hash"}
    results = [metadefender_hash(file_hash.lower()), virustotal_hash(file_hash.lower())]
    answered = [r for r in results if r.get("found")]
    detections = sum(r.get("detected") or 0 for r in answered)
    sources_flagging = sum(1 for r in answered if (r.get("detected") or 0) > 0)
    if not any(r.get("configured") for r in results):
        verdict = "not_configured"
    elif not answered:
        verdict = "unknown"
    elif sources_flagging >= 2 or detections >= 5:
        verdict = "malicious"
    elif detections > 0:
        verdict = "suspicious"
    else:
        verdict = "no_detections"
    return {"status": "completed", "hash": file_hash.lower(), "verdict": verdict,
            "detections": detections, "sources": results}
