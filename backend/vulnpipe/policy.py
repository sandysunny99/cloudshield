"""
Deny-by-default policy for agent tool calls.

Mirrors policies/agent_tools.rego. When OPA_URL is set, OPA is asked for the
decision and an OPA error denies the call (fail closed). Without OPA_URL the
same rules run here in Python, and decisions say engine="builtin".
"""

import os
import re

import requests

POLICY_VERSION = "agent-tools/1"

# agent -> tools it may call. No tool here writes, executes or approves.
AGENT_TOOLS = {
    "researcher": {"osv_lookup"},
    "container_analyzer": {"sbom_lookup"},
    "threat_intel": {"kev_lookup", "epss_lookup"},
}

PUBLIC_ID = re.compile(r"^(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$", re.I)


def _builtin(inp):
    agent, tool, args, scope = inp["agent"], inp["tool"], inp.get("args") or {}, inp.get("scope") or {}
    if tool not in AGENT_TOOLS.get(agent, set()):
        return False, "tool_not_allowed_for_agent"
    if scope.get("calls", 0) >= scope.get("max_calls", 0):
        return False, "budget_exhausted"
    if tool in ("osv_lookup", "epss_lookup"):
        vid = args.get("vuln_id") or args.get("cve_id") or ""
        if not PUBLIC_ID.match(vid):
            return False, "only_public_identifiers_leave_the_server"
        if vid.upper() not in {v.upper() for v in scope.get("vuln_ids", [])}:
            return False, "identifier_outside_case_scope"
    if tool == "kev_lookup":
        ids = args.get("cve_ids") or []
        allowed = {v.upper() for v in scope.get("vuln_ids", [])}
        if not ids or any(not PUBLIC_ID.match(i) or i.upper() not in allowed for i in ids):
            return False, "identifier_outside_case_scope"
    if tool == "sbom_lookup" and args.get("image_id") != scope.get("image_id"):
        return False, "image_outside_case_scope"
    return True, "allowed"


def decide(agent, tool, args, scope):
    inp = {"agent": agent, "tool": tool, "args": args, "scope": scope}
    url = os.environ.get("OPA_URL", "").rstrip("/")
    if url:
        try:
            r = requests.post(f"{url}/v1/data/cloudshield/agent_tools/decision", json={"input": inp}, timeout=3)
            res = (r.json() or {}).get("result") or {}
            return {"allow": bool(res.get("allow")), "reason": res.get("reason", "opa"),
                    "engine": "opa", "policy_version": POLICY_VERSION}
        except (requests.RequestException, ValueError):
            return {"allow": False, "reason": "policy_engine_unreachable", "engine": "opa",
                    "policy_version": POLICY_VERSION}
    allow, reason = _builtin(inp)
    return {"allow": allow, "reason": reason, "engine": "builtin", "policy_version": POLICY_VERSION}
