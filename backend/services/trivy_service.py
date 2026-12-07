"""
CloudShield Trivy Service
Multi-strategy container vulnerability scanning:
  1. Trivy Server API (async, non-blocking) — if TRIVY_SERVER_URL is set
  2. Trivy CLI binary (subprocess)          — if trivy is installed locally
  3. OSV.dev API fallback (free, no key)    — always available

No mock data — returns real vulnerability output only.
"""

import json
import subprocess
import shutil
import time
import re
import os
import logging
import requests
from datetime import datetime

logger = logging.getLogger("cloudshield.trivy")

TRIVY_TIMEOUT = 180  # 3 minutes max per scan
TRIVY_SERVER  = os.environ.get("TRIVY_SERVER_URL", "")


def _trivy_available() -> bool:
    """Check if Trivy CLI is installed."""
    return shutil.which("trivy") is not None


def scan_container_image(image_name: str) -> dict:
    """
    Scan a container image for vulnerabilities.
    Tries strategies in order: Trivy Server → Trivy CLI → OSV.dev API fallback.
    """
    if not image_name or not isinstance(image_name, str):
        return {"status": "error", "message": "Invalid image name", "vulnerabilities": [], "summary": {}}

    # Sanitize
    image_name = image_name.strip()
    if not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9_.\-/:@]{0,254}$', image_name):
        return {"status": "error", "message": "Invalid image name format", "vulnerabilities": [], "summary": {}}

    started_at = datetime.utcnow().isoformat() + "Z"

    # Strategy 1: Trivy Server API (non-blocking HTTP)
    if TRIVY_SERVER:
        result = _scan_via_trivy_server(image_name, started_at)
        if result.get("status") == "completed":
            return result
        logger.warning("Trivy Server failed, trying CLI fallback: %s", result.get("message"))

    # Strategy 2: Local Trivy CLI
    if _trivy_available():
        result = _scan_via_trivy_cli(image_name, started_at)
        if result.get("status") == "completed":
            return result
        logger.warning("Trivy CLI failed, trying OSV fallback: %s", result.get("message"))

    # No scanner: report it, never guess.
    return _scan_via_osv_fallback(image_name, started_at)


def _scan_via_trivy_server(image_name: str, started_at: str) -> dict:
    """Hit Trivy server REST API."""
    try:
        r = requests.post(
            f"{TRIVY_SERVER}/v1/scan",
            json={"image": image_name},
            timeout=TRIVY_TIMEOUT
        )
        if r.status_code == 200:
            data = r.json()
            return _parse_trivy_image_output(data, image_name, started_at)
        return {"status": "error", "message": f"Trivy server returned {r.status_code}"}
    except Exception as e:
        return {"status": "error", "message": f"Trivy server error: {e}"}


def _scan_via_trivy_cli(image_name: str, started_at: str) -> dict:
    """Execute local trivy binary."""
    try:
        result = subprocess.run(
            [
                "trivy", "image", image_name,
                "--format", "json", "--quiet",
                "--severity", "CRITICAL,HIGH,MEDIUM,LOW",
                "--scanners", "vuln"
            ],
            capture_output=True, text=True, timeout=TRIVY_TIMEOUT
        )
        if result.returncode not in (0, 1):
            return {"status": "error", "message": f"Trivy exit code {result.returncode}"}
        if not result.stdout.strip():
            return {
                "status": "completed", "scan_target": image_name,
                "scanned_at": started_at, "vulnerabilities": [],
                "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
                "message": "Scan complete. No vulnerabilities found."
            }
        data = json.loads(result.stdout)
        return _parse_trivy_image_output(data, image_name, started_at)
    except Exception as e:
        return {"status": "error", "message": f"Trivy CLI error: {e}"}


def _scan_via_osv_fallback(image_name: str, started_at: str) -> dict:
    """No scanner available: say so. Guessing packages from an image name
    (the old OSV fallback) produced advisories that were never matched to the
    image, so it was removed under the real-data contract."""
    return {
        "status": "scanner_unavailable",
        "scan_target": image_name,
        "scanned_at": started_at,
        "engine": "none",
        "artifact_name": image_name,
        "artifact_type": "container_image",
        "vulnerabilities": [],
        "coverage": {"version_matched": False, "reason": "Trivy is not installed or reachable on this server."},
        "summary": {"total": None, "critical": None, "high": None, "medium": None, "low": None},
        "message": "Image not scanned: Trivy is not available on this server. Zero findings are not implied.",
    }


def scan_filesystem(path: str = None) -> dict:
    """
    Run: trivy fs <path> --format json --quiet
    Used by the EDR agent to scan the local filesystem.
    """
    scan_path = path or os.path.expanduser("~")

    if not _trivy_available():
        return {
            "status": "error",
            "message": "Trivy not installed.",
            "path": scan_path,
            "vulnerabilities": [],
            "summary": {}
        }

    started_at = datetime.utcnow().isoformat() + "Z"

    try:
        result = subprocess.run(
            [
                "trivy", "fs", scan_path,
                "--format", "json", "--quiet",
                "--severity", "CRITICAL,HIGH",
                "--scanners", "vuln"
            ],
            capture_output=True, text=True, timeout=120
        )

        if not result.stdout.strip():
            return {
                "status": "completed", "path": scan_path,
                "scanned_at": started_at, "vulnerabilities": [],
                "summary": {"total": 0, "critical": 0, "high": 0}
            }

        data = json.loads(result.stdout)
        return _parse_trivy_image_output(data, scan_path, started_at)

    except Exception as e:
        return {"status": "error", "message": str(e), "vulnerabilities": [], "summary": {}}


def _parse_trivy_image_output(data: dict, target: str, scanned_at: str) -> dict:
    """Parse raw Trivy JSON into CloudShield finding format."""
    vulns = []
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}

    for result_block in data.get("Results", []):
        target_name  = result_block.get("Target", target)
        result_class = result_block.get("Class", "unknown")
        result_type  = result_block.get("Type", "unknown")

        for v in result_block.get("Vulnerabilities", []):
            sev = v.get("Severity", "UNKNOWN").upper()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

            vuln = {
                "id":               v.get("VulnerabilityID", "N/A"),
                "pkg":              v.get("PkgName", "N/A"),
                "installed_version": v.get("InstalledVersion", "N/A"),
                "fixed_version":    v.get("FixedVersion", "Not fixed"),
                "severity":         sev,
                "title":            v.get("Title", "Vulnerability"),
                "description":      v.get("Description", "")[:500],
                "references":       v.get("References", [])[:3],
                "cvss":             _extract_cvss(v),
                "target":           target_name,
                "class":            result_class,
                "type":             result_type,
                "source":           "trivy",
                "scan_target":      target
            }
            vulns.append(vuln)

    sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
    vulns.sort(key=lambda v: sev_order.get(v["severity"], 0), reverse=True)

    return {
        "status":          "completed",
        "scan_target":     target,
        "scanned_at":      scanned_at,
        "schema_version":  data.get("SchemaVersion"),
        "artifact_name":   data.get("ArtifactName", target),
        "artifact_type":   data.get("ArtifactType", "unknown"),
        "vulnerabilities": vulns[:200],
        "summary": {
            "total":    sum(sev_counts.values()),
            "critical": sev_counts.get("CRITICAL", 0),
            "high":     sev_counts.get("HIGH", 0),
            "medium":   sev_counts.get("MEDIUM", 0),
            "low":      sev_counts.get("LOW", 0),
            "unknown":  sev_counts.get("UNKNOWN", 0),
        },
        "message": f"Scan complete. {sum(sev_counts.values())} vulnerabilities found."
    }


def _extract_cvss(vuln: dict) -> dict:
    """Extract CVSS base score from Trivy vuln object."""
    try:
        cvss_data = vuln.get("CVSS", {})
        for source in ("nvd", "ghsa", "redhat"):
            if source in cvss_data:
                entry = cvss_data[source]
                return {
                    "source": source,
                    "v3_score": entry.get("V3Score"),
                    "v3_vector": entry.get("V3Vector"),
                    "v2_score": entry.get("V2Score"),
                }
    except Exception:
        pass
    return {}
