"""
Vulnerability investigation as a LangGraph state machine.

    load -> supervisor -> {researcher | container_analyzer | threat_intel | verifier} -> supervisor ... -> finish

The supervisor works one finding at a time. It lists only the steps whose
evidence is still missing, then picks one:
  * planner "llm": the configured model (OpenAI, NVIDIA or a self-hosted Ollama)
    chooses among those options; a choice outside the list is refused and the
    rules decide instead. Each case makes at most a set number of model calls,
    and after one failed call the rest of the case uses the rules;
  * planner "rules": a fixed preference order.
Specialists reach data only through the tool broker, and every call is first
checked by the policy (deny by default). Agents can read and assess; they
cannot scan, change, approve or publish anything.

A defence monitor watches the calls: repeated denials or a repeated identical
call halt the case. Every step is written to a hash-chained trace.
"""

import json
import os
import uuid
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from agents.broker import ToolBroker, ToolDenied
from vulnpipe import advisories, policy, scanners, store, vex
from vulnpipe.trace import TraceLog, digest

SEV_ORDER = {"CRITICAL": 0, "CONFLICT": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "UNKNOWN": 5}
MAX_DENIALS = 3


class CaseState(TypedDict, total=False):
    case_id: str
    image_id: str
    queue: list
    current: str
    facts: dict
    next: str
    steps: int
    max_steps: int
    stop_reason: str
    planner: str


def _llm_choose(options, summary):
    """Ask the configured model to pick one option. Returns (choice, rationale) or (None, reason)."""
    if os.environ.get("CLOUDSHIELD_AGENT_PLANNER", "llm") != "llm":
        return None, "llm planner disabled"
    from services import ai_service
    prov = ai_service.llm_provider()
    if not prov:
        return None, "no LLM configured"
    name, url, key, model = prov
    prompt = ("You route a vulnerability investigation. Pick the single next step that gathers the most "
              "useful missing evidence. Reply only with JSON {\"step\": <one of the options>, \"why\": <short>}.\n"
              f"Options: {json.dumps(options)}\nCase: {json.dumps(summary)}")
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0, "max_tokens": 120}
    try:
        r = ai_service.requests.post(url, headers={"Authorization": f"Bearer {key}"}, json=body,
                                     timeout=ai_service.llm_timeout(name))
        r.raise_for_status()
        reply = ai_service._parse_json_reply(r.json()["choices"][0]["message"]["content"])
        return str(reply.get("step")), str(reply.get("why", ""))[:200]
    except Exception as e:  # network, auth, format: fall back to rules
        return None, f"llm error: {type(e).__name__}"


class Investigation:
    def __init__(self, image_id, actor, max_findings=10, max_steps=80, max_calls=60, vuln_id=None):
        self.image_id = scanners.norm_image_id(image_id)
        self.vuln_id = vuln_id.upper() if vuln_id else None
        self.case_id = "vcase-" + uuid.uuid4().hex[:10]
        self.actor = actor
        self.max_findings = max_findings
        self.max_steps = max_steps
        self.trace = TraceLog(self.case_id)
        self.broker = ToolBroker(max_calls=max_calls, max_seconds=240)
        self.denials = []
        self.incidents = []
        self.decisions = []
        self._last_calls = []
        self.findings = {}
        from services import ai_service
        prov = ai_service.llm_provider()
        self.llm_budget = ai_service.llm_call_budget(prov[0] if prov else None)
        self.llm_calls = 0
        self.llm_down = None   # first model error in this case; later steps use the rules
        self.sbom = None
        self.scope = {}
        self._register_tools()

    # ── tools (read-only) ──
    def _register_tools(self):
        self.broker.register("osv_lookup", lambda vuln_id: advisories.osv(vuln_id), {"vuln_id": str}, "read",
                             "Public advisory by exact CVE/GHSA id")
        self.broker.register("epss_lookup", lambda cve_id: advisories.epss(cve_id), {"cve_id": str}, "read",
                             "FIRST EPSS score by CVE id")
        self.broker.register("kev_lookup", lambda cve_ids: advisories.kev(cve_ids), {"cve_ids": list}, "read",
                             "CISA KEV membership by exact CVE id")
        self.broker.register("sbom_lookup", lambda image_id: scanners.sbom_packages(image_id), {"image_id": str},
                             "read", "Packages from the stored Syft SBOM of this image")

    def _call(self, agent, tool, **args):
        scope = dict(self.scope, calls=len(self.broker.calls), max_calls=self.broker.max_calls)
        dec = policy.decide(agent, tool, args, scope)
        if not dec["allow"]:
            self.denials.append({"agent": agent, "tool": tool, "reason": dec["reason"]})
            self.trace.add(agent, "tool_denied", tool=tool, args_hash=digest(args), policy=dec)
            if len(self.denials) >= MAX_DENIALS:
                self.incidents.append({"kind": "repeated_denials", "count": len(self.denials)})
            return None, dec
        sig = (agent, tool, digest(args))
        if self._last_calls.count(sig) >= 2:
            self.incidents.append({"kind": "repeated_identical_call", "agent": agent, "tool": tool})
            self.trace.add("defence_monitor", "incident", tool=tool, detail="repeated identical call")
            return None, {"allow": False, "reason": "loop_detected"}
        self._last_calls.append(sig)
        try:
            result, rec = self.broker.call(agent, tool, **args)
        except ToolDenied as e:
            self.denials.append({"agent": agent, "tool": tool, "reason": str(e)})
            self.trace.add(agent, "tool_denied", tool=tool, args_hash=digest(args), detail=str(e))
            return None, {"allow": False, "reason": str(e)}
        self.trace.add(agent, "tool_call", tool=tool, args_hash=rec["args_hash"], output_hash=rec["result_hash"],
                       ms=rec["ms"], policy=dec)
        return result, dec

    # ── nodes ──
    def n_load(self, state):
        rows = [f for f in store.all_findings() if f["image_id"] == self.image_id and f.get("lifecycle") == "open"]
        if self.vuln_id:  # a case about one CVE: only findings that name it
            rows = [f for f in rows if self.vuln_id in {x.upper() for x in [f["vuln_id"], *(f.get("aliases") or [])]}]
        rows.sort(key=lambda f: (SEV_ORDER.get(f.get("severity"), 9), f["vuln_id"]))
        picked = rows[: self.max_findings]
        self.findings = {f["finding_id"]: f for f in picked}
        ids = set()
        for f in picked:
            ids.add(f["vuln_id"])
            ids.update(a for a in f.get("aliases", []) if advisories.ID_RE.match(a))
        self.scope = {"image_id": self.image_id, "vuln_ids": sorted(ids)}
        runs = [r for r in store.all_items("scan_runs") if r.get("image_id") == self.image_id
                and r.get("status") == "completed"]
        self.scanners_run = sorted({r["scanner"] for r in runs})
        self.trace.add("supervisor", "case_opened", actor_user=self.actor, image_id=self.image_id, vuln_id=self.vuln_id,
                       findings_total=len(rows), findings_selected=len(picked), scanners_run=self.scanners_run)
        return {"queue": [f["finding_id"] for f in picked], "facts": {k: {} for k in self.findings},
                "steps": 0, "max_steps": self.max_steps, "current": None}

    def _options(self, facts):
        opts = []
        f = self.findings[facts["_id"]]
        if "advisory" not in facts:
            opts.append("researcher")
        if "sbom" not in facts:
            opts.append("container_analyzer")
        if "intel" not in facts and f["vuln_id"].startswith("CVE-"):
            opts.append("threat_intel")
        opts.append("verifier")  # always possible: unknowns become gaps
        return opts

    def n_supervisor(self, state):
        steps = state.get("steps", 0) + 1
        if self.incidents:
            return {"next": "finish", "stop_reason": "halted_by_monitor", "steps": steps}
        if steps > state["max_steps"] or not self.broker.budget_left():
            return {"next": "finish", "stop_reason": "budget_exhausted", "steps": steps}
        queue, current = list(state["queue"]), state.get("current")
        facts = state["facts"]
        if current is None or facts[current].get("done"):
            if not queue:
                return {"next": "finish", "stop_reason": "complete" if self.findings else "no_findings",
                        "steps": steps, "current": None}
            current = queue.pop(0)
        cf = dict(facts[current], _id=current)
        opts = self._options(cf)
        rule_choice = opts[0]
        planner, why = "rules", "first missing evidence in fixed order"
        f = self.findings[current]
        if len(opts) < 2:
            choice, llm_why = None, ""
        elif self.llm_down:
            choice, llm_why = None, f"model skipped after earlier failure: {self.llm_down}"
        elif self.llm_calls >= self.llm_budget:
            choice, llm_why = None, f"model call budget of {self.llm_budget} used"
        else:
            self.llm_calls += 1
            choice, llm_why = _llm_choose(opts, {"vuln": f["vuln_id"], "component": f["component"]["name"],
                                                 "severity": f.get("severity"),
                                                 "have": sorted(k for k in cf if k != "_id"),
                                                 "scanners": sorted(f.get("observations", {}))})
            if choice is None and llm_why.startswith("llm error"):
                self.llm_down = llm_why
        if choice in opts:
            planner, why = "llm", llm_why
        else:
            choice = rule_choice
            if llm_why:
                why = f"{why} ({llm_why})"
        self.decisions.append({"finding": f["vuln_id"], "options": opts, "chose": choice, "planner": planner})
        self.trace.add("supervisor", "route", finding=f["vuln_id"], options=opts, chose=choice,
                       planner=planner, rationale=why)
        return {"next": choice, "current": current, "queue": queue, "steps": steps, "planner": planner}

    def _set(self, state, key, value):
        facts = dict(state["facts"])
        facts[state["current"]] = dict(facts[state["current"]], **{key: value})
        return {"facts": facts}

    def n_researcher(self, state):
        f = self.findings[state["current"]]
        ids = [f["vuln_id"]] + [a for a in f.get("aliases", []) if a.upper().startswith("GHSA")]
        adv = {"status": "not_researched"}
        for vid in ids:
            res, dec = self._call("researcher", "osv_lookup", vuln_id=vid)
            if res is None:
                adv = {"status": "denied", "reason": dec["reason"]}
                continue
            adv = res
            if res.get("status") == "ok":
                break
        purl = f["component"].get("purl") or ""
        ptype = purl[4:].split("/", 1)[0] if purl.startswith("pkg:") else f["component"].get("type")
        vc = advisories.version_check(adv, ptype, f["component"]["name"], f["component"]["version"])
        return self._set(state, "advisory", {"source": adv.get("source"), "status": adv.get("status"),
                                             "modified": adv.get("modified"), "fetched_at": adv.get("fetched_at"),
                                             "check": vc})

    def n_container_analyzer(self, state):
        if self.sbom is None:
            res, _ = self._call("container_analyzer", "sbom_lookup", image_id=self.image_id)
            self.sbom = res if res is not None else False
        f = self.findings[state["current"]]
        if not self.sbom:
            val = "unknown"
        else:
            name, ver = (f["component"]["name"] or "").lower(), f["component"]["version"]
            val = "present" if any((p.get("name") or "").lower() == name and p.get("version") == ver
                                   for p in self.sbom) else "absent"
        return self._set(state, "sbom", val)

    def n_threat_intel(self, state):
        f = self.findings[state["current"]]
        k, _ = self._call("threat_intel", "kev_lookup", cve_ids=[f["vuln_id"]])
        e, _ = self._call("threat_intel", "epss_lookup", cve_id=f["vuln_id"])
        intel = {"kev": None, "epss": None}
        if k:
            intel["kev"] = {"status": k.get("status"), "listed": f["vuln_id"] in (k.get("matches") or {}),
                            "feed_retrieved_at": (k.get("feed") or {}).get("retrieved_at")}
        if e:
            intel["epss"] = {kk: e.get(kk) for kk in ("status", "scored", "epss", "percentile", "date")}
        return self._set(state, "intel", intel)

    def n_verifier(self, state):
        fid = state["current"]
        f = self.findings[fid]
        facts = state["facts"][fid]
        adv = facts.get("advisory") or {}
        a = vex.assess(f, {"sbom": facts.get("sbom", "unknown"), "advisory": adv.get("check"),
                           "scanners_run": self.scanners_run, "intel": facts.get("intel")})
        a.update(case_id=self.case_id, assessed_at=store.now(), advisory_source=adv.get("source"))
        f["assessment"] = a
        store.put("findings", fid, f)
        self.trace.add("verifier", "assessment", finding=f["vuln_id"], status=a["candidate_status"],
                       conflicts=len(a["conflicts"]), gaps=len(a["gaps"]), evidence=a["evidence_ids"])
        out = self._set(state, "done", True)
        return out

    def n_finish(self, state):
        self.trace.add("supervisor", "case_closed", stop_reason=state.get("stop_reason"))
        return {}

    def build(self):
        g = StateGraph(CaseState)
        for name in ("load", "supervisor", "researcher", "container_analyzer", "threat_intel", "verifier", "finish"):
            g.add_node(name, getattr(self, "n_" + name))
        g.add_edge(START, "load")
        g.add_edge("load", "supervisor")
        g.add_conditional_edges("supervisor", lambda s: s["next"],
                                {k: k for k in ("researcher", "container_analyzer", "threat_intel", "verifier", "finish")})
        for k in ("researcher", "container_analyzer", "threat_intel", "verifier"):
            g.add_edge(k, "supervisor")
        g.add_edge("finish", END)
        return g.compile()

    def run(self):
        final = self.build().invoke({"case_id": self.case_id, "image_id": self.image_id},
                                    {"recursion_limit": self.max_steps * 2 + 10})
        assessed = [self.findings[k]["assessment"] for k in self.findings
                    if (final["facts"].get(k) or {}).get("done")]
        counts = {s: sum(1 for a in assessed if a["candidate_status"] == s) for s in vex.STATUSES}
        case = {
            "case_id": self.case_id, "image_id": self.image_id, "actor": self.actor, "created_at": store.now(),
            "vuln_id": self.vuln_id,
            "stop_reason": final.get("stop_reason"), "planner_used": sorted({d["planner"] for d in self.decisions}),
            "llm_calls": self.llm_calls, "llm_error": self.llm_down,
            "findings_selected": len(self.findings), "findings_assessed": len(assessed),
            "not_evaluated": len(self.findings) - len(assessed), "vex_candidates": counts,
            "tool_calls": self.broker.calls, "denials": self.denials, "incidents": self.incidents,
            "decisions": self.decisions, "trace": self.trace.events, "policy_version": policy.POLICY_VERSION,
        }
        store.put("cases", self.case_id, case)
        return case
