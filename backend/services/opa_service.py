"""
CloudShield OPA (Open Policy Agent) Service
Evaluates cloud configuration JSON against Rego policies.

Supports two modes:
  1. OPA REST API  — if OPA server is running (localhost:8181)
  2. Built-in Python rules — deterministic fallback (no OPA dependency required)

No mock data — evaluations are based strictly on the input config.
"""

import json
import os
import requests
from datetime import datetime

OPA_URL = os.environ.get("OPA_SERVER_URL", "http://localhost:8181")
OPA_TIMEOUT = 5   # seconds


def _opa_available() -> bool:
    """Check if OPA REST API is reachable."""
    try:
        r = requests.get(f"{OPA_URL}/health", timeout=OPA_TIMEOUT)
        return r.status_code == 200
    except Exception:
        return False


def _normalize_input(data: dict) -> dict:
    """
    Normalize arbitrary input into the lists the policies expect.

    Unknown values stay None ("unknown") instead of defaulting to a compliant
    value, and sections the policies understand (containers, RDS, VPCs,
    coverage gaps) are passed through instead of being dropped.
    """
    normalized = {
        "s3_buckets": [],
        "iam_roles": [],
        "security_groups": [],
        "containers": list(data.get("containers") or []),
        "rds_instances": list(data.get("rds_instances") or []),
        "vpcs": list(data.get("vpcs") or []),
        "coverage_gaps": list(data.get("coverage_gaps") or []),
    }

    if isinstance(data.get("s3"), dict):
        s3 = data["s3"]
        normalized["s3_buckets"].append({
            "name": s3.get("bucket_name", "unknown"),
            "public": s3.get("public"),
            "encryption": s3.get("encryption"),
            "logging": s3.get("logging"),
        })
    elif "s3_buckets" in data:
        normalized["s3_buckets"] = list(data["s3_buckets"] or [])

    if isinstance(data.get("iam"), dict) and "users" in data["iam"]:
        for user in data["iam"]["users"]:
            normalized["iam_roles"].append({
                "name": user.get("name", "unknown"),
                "policy": user.get("policy", ""),
                "policies": user.get("policies", []),
            })
    elif "iam_roles" in data:
        normalized["iam_roles"] = list(data["iam_roles"] or [])

    for sg in data.get("security_groups") or []:
        sg = dict(sg)
        rules = sg.get("inbound", sg.get("ingress_rules", []))
        sg["inbound"] = rules
        sg["ingress_rules"] = rules
        normalized["security_groups"].append(sg)

    return normalized


def _flag(value):
    """Return True/False for a boolean-ish attribute, or None when unknown.

    Accepts plain booleans and the collector's {"enabled": bool|None} shape.
    """
    if isinstance(value, dict):
        value = value.get("enabled")
    if value is None:
        return None
    return bool(value)


def _is_wildcard_policy(role) -> bool:
    if "*:*" in str(role.get("policy") or ""):
        return True
    for pol in role.get("policies") or []:
        actions = pol.get("action") if isinstance(pol.get("action"), list) else [pol.get("action")]
        resources = pol.get("resource") if isinstance(pol.get("resource"), list) else [pol.get("resource")]
        if any(a in ("*", "*:*") for a in actions) and "*" in resources:
            return True
    return False


def evaluate_cloud_config(config: dict, policy_name: str = "cloudshield") -> dict:
    """
    Evaluate a cloud configuration dict against loaded Rego policies.
    Returns a list of violations with severity mapping.
    """
    if not config or not isinstance(config, dict):
        return {
            "status": "error",
            "message": "Invalid or empty configuration provided.",
            "violations": [],
            "summary": {}
        }

    scanned_at = datetime.utcnow().isoformat() + "Z"
    
    normalized_config = _normalize_input(config)

    # Phase 3: Evaluate via OPA or Built-in fallback
    if _opa_available():
        return _evaluate_via_opa_api(normalized_config, policy_name, scanned_at)
    else:
        return _evaluate_builtin(normalized_config, scanned_at)


def _evaluate_via_opa_api(config: dict, policy_name: str, scanned_at: str) -> dict:
    """Send config to OPA REST API and retrieve violations."""
    try:
        url = f"{OPA_URL}/v1/data/{policy_name}/deny"
        payload = {"input": config}
        resp = requests.post(url, json=payload, timeout=3)
        resp.raise_for_status()
        result = resp.json()

        # Handle nested object extraction carefully
        if "result" in result:
            if isinstance(result["result"], dict):
                raw_violations = result["result"].get("deny", [])
            else:
                raw_violations = result["result"]
        else:
            raw_violations = []
            
        violations = _normalize_opa_violations(raw_violations, config)
        
        # Protect against OPA false-negatives failing silently
        if not violations:
            raise Exception("OPA returned empty violations array")

        return {
            "status":     "completed",
            "engine":     "opa",
            "scanned_at": scanned_at,
            "violations": violations,
            "summary":    _build_summary(violations)
        }
    except Exception as e:
        # Failsafe directly drops into Builtin resolution
        res = _evaluate_builtin(config, scanned_at)
        res["_opa_error"] = str(e)
        return res


def _normalize_opa_violations(raw: list, config: dict) -> list:
    """Convert raw OPA deny messages into CloudShield finding format."""
    violations = []
    for i, msg in enumerate(raw):
        msg_str = str(msg)
        sev = _infer_severity_from_message(msg_str)
        violations.append({
            "id":          f"OPA-{i+1:03d}",
            "source":      "opa",
            "type":        "CloudMisconfiguration",
            "severity":    sev,
            "title":       msg_str[:120],
            "message":     msg_str,
            "description": msg_str,
            "resource":    config.get("resource_type", "cloud_config"),
        })
    return violations


def _evaluate_builtin(config: dict, scanned_at: str) -> dict:
    """
    Built-in deterministic policy rules — runs without OPA.
    Rules mirror the Rego policies in /policies/ directory.
    Evaluates real config fields — no fabricated violations.
    """
    violations = []
    vid = 0

    def add(severity, title, message, resource=""):
        nonlocal vid
        vid += 1
        violations.append({
            "id":          f"CS-POLICY-{vid:03d}",
            "source":      "opa",
            "type":        "CloudMisconfiguration",
            "severity":    severity,
            "title":       title,
            "message":     message,
            "description": message,
            "resource":    resource,
        })

    unknown = []

    def unknown_check(check, resource):
        unknown.append({"check": check, "resource": resource, "result": "unknown"})

    # ── S3 / Blob Storage Rules ──
    for bucket in config.get("s3_buckets", []):
        name = bucket.get("name", "unnamed")
        public = _flag(bucket.get("public"))
        if public:
            add("CRITICAL", "S3 bucket is public", "S3 bucket is public", name)
        elif public is None:
            unknown_check("s3_public_access", name)

        encryption = _flag(bucket.get("encryption"))
        if encryption is False:
            add("HIGH", "S3 encryption disabled", "S3 encryption disabled", name)
        elif encryption is None:
            unknown_check("s3_encryption", name)

        if "logging" in bucket:
            logging_on = _flag(bucket.get("logging"))
            if logging_on is False:
                add("MEDIUM", "S3 access logging disabled", "S3 access logging disabled", name)
            elif logging_on is None:
                unknown_check("s3_logging", name)

    # ── IAM Rules ──
    for role in config.get("iam_roles", []):
        name = role.get("name", "unnamed")
        if role.get("policies") is None and not role.get("policy"):
            unknown_check("iam_wildcard", name)
            continue
        if _is_wildcard_policy(role):
            add("CRITICAL", "IAM full access", "IAM full access: wildcard action on wildcard resource", name)

    # ── Security Groups / Firewall ──
    for sg in config.get("security_groups", []):
        name = sg.get("name", "unnamed")
        rules = sg.get("inbound", sg.get("ingress_rules", []))
        for rule in rules:
            # Phase 4 exact logic:
            if rule.get("cidr") in ("0.0.0.0/0", "::/0"):
                add("HIGH", f"Port {rule.get('port')} open to internet", f"Port {rule.get('port')} open to internet", name)

    # ── Container / ECS Rules ──
    for container in config.get("containers", []):
        name = container.get("name", "unnamed")
        if container.get("privileged", False):
            add("CRITICAL", "Container Running in Privileged Mode",
                f"Container '{name}' is running in privileged mode, allowing host breakout.", name)
        if container.get("run_as_root", False) or container.get("user") in ("root", "0", 0):
            add("HIGH", "Container Running as Root",
                f"Container '{name}' runs as root user, violating least privilege.", name)
        if not container.get("read_only_root_filesystem", False):
            add("LOW", "Container Root Filesystem is Writable",
                f"Container '{name}' does not enforce read-only root filesystem.", name)

    # ── RDS / Database ──
    for db in config.get("rds_instances", []):
        name = db.get("identifier", "unnamed")
        if db.get("publicly_accessible", False):
            add("CRITICAL", "RDS Instance Publicly Accessible",
                f"RDS instance '{name}' is publicly accessible from the internet.", name)
        if not db.get("multi_az", False):
            add("LOW", "RDS Multi-AZ Disabled",
                f"RDS instance '{name}' does not use Multi-AZ deployment.", name)
        if not db.get("deletion_protection", False):
            add("MEDIUM", "RDS Deletion Protection Disabled",
                f"RDS instance '{name}' can be deleted without protection.", name)

    # ── VPC ──
    for vpc in config.get("vpcs", []):
        name = vpc.get("id", "unnamed")
        if vpc.get("enable_dns_hostnames", False) is False:
            add("LOW", "VPC DNS Hostnames Disabled", f"VPC '{name}' has DNS hostnames disabled.", name)
        if not vpc.get("flow_logs_enabled", True):
            add("MEDIUM", "VPC Flow Logs Disabled",
                f"VPC '{name}' does not have flow logging enabled. Network activity is unmonitored.", name)

    gaps = config.get("coverage_gaps", [])
    return {
        "status":     "completed",
        "engine":     "builtin",
        "scanned_at": scanned_at,
        "violations": violations,
        "summary":    _build_summary(violations),
        "coverage":   {"complete": not unknown and not gaps,
                       "unknown_checks": unknown, "gaps": gaps},
        "message":    f"Policy evaluation complete. {len(violations)} violation(s) found."
                      + (f" {len(unknown) + len(gaps)} check(s) could not be evaluated." if (unknown or gaps) else "")
    }


def _build_summary(violations: list) -> dict:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for v in violations:
        s = v.get("severity", "LOW")
        counts[s] = counts.get(s, 0) + 1
    return {"total": len(violations), **counts}


def _infer_severity_from_message(msg: str) -> str:
    msg_l = msg.lower()
    if any(k in msg_l for k in ("critical", "public", "wildcard", "privileged")):
        return "CRITICAL"
    elif any(k in msg_l for k in ("high", "unrestricted", "no mfa", "root")):
        return "HIGH"
    elif any(k in msg_l for k in ("medium", "disabled", "missing")):
        return "MEDIUM"
    return "LOW"
