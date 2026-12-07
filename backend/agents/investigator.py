"""
Bounded investigation agent for CloudShield.

A supervisor looks at the evidence gathered so far and picks the next
specialist and tool. Different inputs take different tool paths (posture
only, vulnerability + intel, exposure checks, plan drafting), and the case
stops with an explicit reason: complete, budget exhausted, or insufficient
evidence.

What it can and cannot do
  * Tools come only from the ToolBroker allow-list: read tools and one
    "draft" tool that creates a remediation plan in `pending_approval`.
    There is no tool that approves, executes or writes to a cloud.
  * Routing decisions use structured fields produced by CloudShield's own
    engines (severity, policy title, CVE id). Free text from the scanned
    environment (bucket names, tags, descriptions) is carried as data and
    never changes the goal, the tool list or the budget.
  * Priority is deterministic, with reason codes. Missing evidence is kept
    as "unknown", not treated as low risk.
  * The default planner is rule-based so it runs offline and is testable.
    An LLM planner is a proposed extension; if added, it must choose from
    the same broker and cannot widen it.
"""

import copy
import time
import uuid

from agents.broker import ToolBroker, ToolDenied, digest
from agents import intel

PLAN_ACTIONS = {
    "S3 bucket is public": ("s3_block_public_access", "s3_bucket"),
    "S3 encryption disabled": ("s3_enable_encryption", "s3_bucket"),
}
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _action_for(finding):
    title = finding.get("title", "")
    if title in PLAN_ACTIONS:
        return PLAN_ACTIONS[title]
    if title.startswith("Port ") and title.endswith("open to internet"):
        return ("sg_revoke_world_ingress", "security_group")
    return None


class Investigation:
    def __init__(self, objective, inputs, actor):
        self.case = {
            "id": "case-" + uuid.uuid4().hex[:10],
            "objective": objective,
            "requested_by": actor,
            "started_at": time.time(),
            "inputs": {k: ("provided" if v else "absent") for k, v in inputs.items()},
            "timeline": [],
            "findings": [],
            "coverage": {"gaps": [], "unknown_checks": []},
            "intel": None,
            "plans": [],
            "stop_reason": None,
            "planner": "rule-based",
        }
        self.state = {"posture_done": False, "vuln_done": False, "intel_done": False,
                      "exposure_checked": set(), "planned": set()}

    def log(self, agent, decision, rationale, record=None, observation=None):
        entry = {"seq": len(self.case["timeline"]) + 1, "agent": agent, "decision": decision,
                 "rationale": rationale, "at": round(time.time() - self.case["started_at"], 3)}
        if record:
            entry["tool_call"] = record
        if observation is not None:
            entry["observation"] = observation
        self.case["timeline"].append(entry)


def build_broker(services):
    """Register CloudShield's read tools plus the plan-drafting tool."""
    b = ToolBroker(max_calls=services.get("max_calls", 20))
    b.register("evaluate_cloud_config", services["evaluate_cloud_config"], {"config": dict},
               description="Policy evaluation of a cloud configuration")
    b.register("scan_container_image", services["scan_container_image"], {"image": str},
               description="Trivy scan of an image (read-only)")
    b.register("lookup_kev", lambda cve_ids: intel.lookup_kev(cve_ids), {"cve_ids": list},
               description="Exact CVE lookup in the cached CISA KEV snapshot")
    b.register("read_inventory_resource", services["read_inventory_resource"],
               {"kind": str, "name": str}, description="Read current state of one resource")
    b.register("draft_remediation_plan", services["draft_remediation_plan"],
               {"action": str, "resource_id": str, "finding_id": str}, effect="draft",
               description="Create a plan in pending_approval (cannot approve or execute)")
    return b


def _next_step(inv, inputs):
    """Supervisor: pick the next action from what is known so far."""
    st, case = inv.state, inv.case
    if inputs.get("cloud_config") and not st["posture_done"]:
        return ("posture", "evaluate_cloud_config", {"config": inputs["cloud_config"]},
                "Cloud configuration supplied and not yet evaluated.")
    if inputs.get("image") and not inputs.get("container_findings") and not st["vuln_done"]:
        return ("vulnerability", "scan_container_image", {"image": inputs["image"]},
                "Image supplied without findings; scan it.")
    cves = sorted({f["id"] for f in case["findings"] if str(f.get("id", "")).upper().startswith("CVE-")})
    if cves and not st["intel_done"]:
        return ("intel", "lookup_kev", {"cve_ids": cves},
                f"{len(cves)} CVE finding(s) need exploitation evidence.")
    for f in case["findings"]:
        act = _action_for(f)
        if not act or f.get("severity") not in ("CRITICAL", "HIGH"):
            continue
        key = (act[1], f.get("resource", ""))
        if key not in st["exposure_checked"]:
            return ("exposure", "read_inventory_resource", {"kind": act[1], "name": f.get("resource", "")},
                    f"{f.get('severity')} finding on {act[1]}: confirm the resource's current state before planning.")
    for f in case["findings"]:
        act = _action_for(f)
        if not act or f.get("exposure") != "confirmed":
            continue
        key = (act[0], f["inventory_id"])
        if key not in st["planned"]:
            return ("planner", "draft_remediation_plan",
                    {"action": act[0], "resource_id": f["inventory_id"], "finding_id": str(f.get("id", ""))},
                    "Finding confirmed against current state; draft a fix for human approval.")
    return None


def _prioritise(case):
    for f in case["findings"]:
        reasons = []
        sev = f.get("severity", "LOW")
        if f.get("kev"):
            reasons.append("known_exploited")
        if f.get("exposure") == "confirmed" and sev == "CRITICAL":
            reasons.append("critical_and_confirmed")
        if sev in ("CRITICAL", "HIGH"):
            reasons.append(f"severity_{sev.lower()}")
        if f.get("exposure") == "unknown":
            reasons.append("state_unknown")
        if "known_exploited" in reasons or "critical_and_confirmed" in reasons:
            prio = "P1"
        elif sev in ("CRITICAL", "HIGH"):
            prio = "P2"
        else:
            prio = "P3"
        f["priority"], f["priority_reasons"] = prio, reasons
    case["findings"].sort(key=lambda f: (f["priority"], -SEV_RANK.get(f.get("severity"), 0)))


def investigate(services, objective="Assess and prioritise risk", cloud_config=None, image=None,
                container_findings=None, actor="analyst"):
    inputs = {"cloud_config": cloud_config, "image": image, "container_findings": container_findings}
    inv = Investigation(objective, inputs, actor)
    case = inv.case
    broker = build_broker(services)

    if container_findings:
        for v in container_findings:
            case["findings"].append({"id": v.get("id"), "source": "container", "severity": v.get("severity"),
                                     "title": v.get("title") or v.get("id"), "resource": v.get("pkg", ""),
                                     "evidence": digest(v)})
        inv.state["vuln_done"] = True
        inv.log("supervisor", "ingest", f"{len(container_findings)} container finding(s) supplied by caller.")

    if not any(inputs.values()):
        case["stop_reason"] = "insufficient_evidence"
        inv.log("supervisor", "stop", "No configuration, image or findings were supplied.")
        return _finish(case, broker)

    while True:
        step = _next_step(inv, inputs)
        if step is None:
            case["stop_reason"] = "complete"
            inv.log("supervisor", "stop", "No further evidence would change the outcome.")
            break
        agent, tool, args, why = step
        try:
            result, rec = broker.call(agent, tool, **args)
        except ToolDenied as e:
            case["stop_reason"] = "budget_exhausted" if "budget" in str(e) else "tool_denied"
            inv.log("supervisor", "stop", str(e))
            break
        _observe(inv, agent, tool, args, result, rec, why)

    return _finish(case, broker)


def _observe(inv, agent, tool, args, result, rec, why):
    case, st = inv.case, inv.state
    if tool == "evaluate_cloud_config":
        st["posture_done"] = True
        for v in result.get("violations", []):
            case["findings"].append({"id": v.get("id"), "source": "posture", "severity": v.get("severity"),
                                     "title": v.get("title"), "resource": v.get("resource", ""),
                                     "evidence": digest(v)})
        cov = result.get("coverage", {})
        case["coverage"]["gaps"] += cov.get("gaps", [])
        case["coverage"]["unknown_checks"] += cov.get("unknown_checks", [])
        inv.log(agent, tool, why, rec, {"violations": len(result.get("violations", [])),
                                        "unknown_checks": len(cov.get("unknown_checks", []))})
    elif tool == "scan_container_image":
        st["vuln_done"] = True
        vulns = result.get("vulnerabilities", [])
        for v in vulns:
            case["findings"].append({"id": v.get("id"), "source": "container", "severity": v.get("severity"),
                                     "title": v.get("title") or v.get("id"), "resource": v.get("pkg", ""),
                                     "evidence": digest(v)})
        if result.get("engine") == "osv-name-only":
            case["coverage"]["gaps"].append({"service": "container", "resource": args["image"],
                                             "error": "versions_not_read"})
        inv.log(agent, tool, why, rec, {"vulnerabilities": len(vulns), "engine": result.get("engine")})
    elif tool == "lookup_kev":
        st["intel_done"] = True
        case["intel"] = result["feed"]
        for f in case["findings"]:
            if str(f.get("id", "")).upper() in result["matches"]:
                f["kev"] = result["matches"][str(f["id"]).upper()]
        inv.log(agent, tool, why, rec, {"kev_matches": sorted(result["matches"]),
                                        "feed_stale": result["feed"].get("stale"),
                                        "feed_fixture": result["feed"].get("fixture")})
    elif tool == "read_inventory_resource":
        key = (args["kind"], args["name"])
        st["exposure_checked"].add(key)
        found = result.get("found")
        for f in case["findings"]:
            act = _action_for(f)
            if act and (act[1], f.get("resource", "")) == key:
                f["exposure"] = "confirmed" if found and result.get("still_failing") else (
                    "resolved" if found else "unknown")
                if found:
                    f["inventory_id"] = result["resource_id"]
        inv.log(agent, tool, why, rec, {"found": bool(found), "still_failing": result.get("still_failing")})
    elif tool == "draft_remediation_plan":
        st["planned"].add((args["action"], args["resource_id"]))
        if result.get("plan"):
            case["plans"].append({"id": result["plan"]["id"], "title": result["plan"]["title"],
                                  "resource_id": args["resource_id"], "status": result["plan"]["status"]})
        inv.log(agent, tool, why, rec, {"plan": result.get("plan", {}).get("id"), "error": result.get("error")})


def _finish(case, broker):
    _prioritise(case)
    case["tools_used"] = [c["tool"] for c in broker.calls]
    case["tool_calls"] = len(broker.calls)
    case["duration_s"] = round(time.time() - case["started_at"], 3)
    case["summary"] = {
        "findings": len(case["findings"]),
        "p1": sum(1 for f in case["findings"] if f["priority"] == "P1"),
        "p2": sum(1 for f in case["findings"] if f["priority"] == "P2"),
        "plans_drafted": len(case["plans"]),
        "coverage_complete": not case["coverage"]["gaps"] and not case["coverage"]["unknown_checks"],
    }
    case["evidence_hash"] = digest({k: case[k] for k in ("findings", "timeline", "plans")})
    return copy.deepcopy(case)
