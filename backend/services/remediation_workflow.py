"""
CloudShield remediation workflow (C-05).

Remediation is plan -> approve -> execute -> verify -> (optional) rollback.

Safety properties
  * Dry-run is the default. `execute(..., dry_run=True)` only returns the diff.
  * A plan is versioned and records the target's observed state (a SHA-256 of
    the resource). Before acting, the executor re-reads the resource; if it
    changed since planning the plan is rejected as stale.
  * A plan needs approval from an admin who did not create it (four eyes).
  * A plan applies at most once. A second execute is refused.
  * After the change the executor re-reads the resource and checks it matches
    the expected state; a mismatch is reported as `verification_failed`.
  * Rollback restores the saved prior state only if the resource still equals
    the post-change state (nobody else changed it in between).
  * Kill switch: REMEDIATION_KILL_SWITCH=on refuses every non-dry-run execute.
  * Only the in-memory MockExecutor is registered. No executor in this module
    calls a cloud API. A live executor would need its own, separate,
    write-scoped identity and is deliberately NOT provided (proposed only).

Plans live in process memory: they vanish on restart and are not shared
between gunicorn workers. A durable store is a proposed follow-up.
"""

import copy
import hashlib
import json
import os
import threading
import time
import uuid

PLAN_TTL_SECONDS = int(os.environ.get("REMEDIATION_PLAN_TTL", "3600"))


class RemediationError(Exception):
    def __init__(self, message, code=400):
        super().__init__(message)
        self.code = code


def state_hash(state) -> str:
    return hashlib.sha256(json.dumps(state, sort_keys=True, default=str).encode()).hexdigest()


# ── Actions: pure functions from current resource state to desired state ──

def _block_public(state):
    new = copy.deepcopy(state)
    new["public"] = False
    new["acl"] = "private"
    return new


def _enable_encryption(state):
    new = copy.deepcopy(state)
    new["encryption"] = {"enabled": True, "algorithm": "AES256"}
    return new


def _revoke_world_ingress(state):
    new = copy.deepcopy(state)
    new["ingress_rules"] = [r for r in state.get("ingress_rules", [])
                            if r.get("cidr") not in ("0.0.0.0/0", "::/0")]
    return new


ACTIONS = {
    "s3_block_public_access": {"kind": "s3_bucket", "apply": _block_public,
                               "title": "Block public access on S3 bucket"},
    "s3_enable_encryption": {"kind": "s3_bucket", "apply": _enable_encryption,
                             "title": "Enable default encryption on S3 bucket"},
    "sg_revoke_world_ingress": {"kind": "security_group", "apply": _revoke_world_ingress,
                                "title": "Remove internet-wide ingress rules"},
}


class MockExecutor:
    """Applies changes to an in-memory fixture inventory. Never calls a cloud API."""

    name = "mock"
    live = False

    def __init__(self, inventory=None):
        self.inventory = copy.deepcopy(inventory or {})
        self.write_count = 0

    def read(self, kind, resource_id):
        state = self.inventory.get(f"{kind}:{resource_id}")
        return copy.deepcopy(state) if state is not None else None

    def write(self, kind, resource_id, state):
        self.write_count += 1
        self.inventory[f"{kind}:{resource_id}"] = copy.deepcopy(state)


def inventory_from_config(config: dict) -> dict:
    """Build a mock inventory from a cloud config fixture."""
    inv = {}
    for b in config.get("s3_buckets", []):
        inv[f"s3_bucket:{b.get('name')}"] = {
            "name": b.get("name"),
            "public": b.get("public", b.get("acl") == "public-read"),
            "acl": b.get("acl", "private"),
            "encryption": b.get("encryption", {"enabled": False}),
        }
    for sg in config.get("security_groups", []):
        rid = sg.get("id") or sg.get("name")
        inv[f"security_group:{rid}"] = {"name": sg.get("name"),
                                        "ingress_rules": sg.get("ingress_rules", sg.get("inbound", []))}
    return inv


class RemediationService:
    def __init__(self, executor=None):
        self.executor = executor or MockExecutor()
        self.plans = {}
        self.audit = []
        self._lock = threading.Lock()

    # -- helpers --
    def _kill_switch_on(self):
        return os.environ.get("REMEDIATION_KILL_SWITCH", "off").lower() in ("on", "1", "true")

    def _log(self, plan_id, event, actor, **extra):
        self.audit.append({"plan_id": plan_id, "event": event, "actor": actor,
                           "at": time.time(), **extra})

    def _get(self, plan_id):
        plan = self.plans.get(plan_id)
        if not plan:
            raise RemediationError("Plan not found", 404)
        return plan

    # -- API --
    def create_plan(self, action, resource_id, actor, finding_id=None):
        spec = ACTIONS.get(action)
        if not spec:
            raise RemediationError(f"Unknown action '{action}'. Allowed: {sorted(ACTIONS)}")
        current = self.executor.read(spec["kind"], resource_id)
        if current is None:
            raise RemediationError(f"{spec['kind']} '{resource_id}' not found in inventory", 404)
        desired = spec["apply"](current)
        if state_hash(desired) == state_hash(current):
            raise RemediationError("Resource already compliant; nothing to change", 409)
        now = time.time()
        plan = {
            "id": "rp-" + uuid.uuid4().hex[:12],
            "version": 1,
            "action": action,
            "title": spec["title"],
            "finding_id": finding_id,
            "target": {"kind": spec["kind"], "resource_id": resource_id},
            "executor": self.executor.name,
            "live": self.executor.live,
            "precondition_hash": state_hash(current),
            "before": current,
            "after": desired,
            "rollback": {"restore": current},
            "status": "pending_approval",
            "created_by": actor,
            "approved_by": None,
            "created_at": now,
            "expires_at": now + PLAN_TTL_SECONDS,
        }
        with self._lock:
            self.plans[plan["id"]] = plan
        self._log(plan["id"], "created", actor)
        return copy.deepcopy(plan)

    def approve(self, plan_id, actor):
        with self._lock:
            plan = self._get(plan_id)
            if plan["status"] != "pending_approval":
                raise RemediationError(f"Plan is {plan['status']}", 409)
            if actor == plan["created_by"]:
                raise RemediationError("The plan's author cannot approve it", 403)
            plan["status"] = "approved"
            plan["approved_by"] = actor
        self._log(plan_id, "approved", actor)
        return copy.deepcopy(plan)

    def execute(self, plan_id, actor, dry_run=True):
        with self._lock:
            plan = self._get(plan_id)
            kind, rid = plan["target"]["kind"], plan["target"]["resource_id"]
            current = self.executor.read(kind, rid)
            stale = current is None or state_hash(current) != plan["precondition_hash"]

            if dry_run:
                self._log(plan_id, "dry_run", actor)
                return {"dry_run": True, "plan_id": plan_id, "stale": stale,
                        "before": plan["before"], "after": plan["after"], "executed": False}

            if self._kill_switch_on():
                raise RemediationError("Remediation kill switch is on", 423)
            if plan["status"] == "executed":
                raise RemediationError("Plan already executed", 409)
            if plan["status"] != "approved":
                raise RemediationError("Plan must be approved before execution", 403)
            if time.time() > plan["expires_at"]:
                plan["status"] = "expired"
                raise RemediationError("Plan expired; create a new plan", 409)
            if stale:
                plan["status"] = "stale"
                self._log(plan_id, "rejected_stale", actor)
                raise RemediationError("Resource changed since the plan was made; re-plan", 409)

            self.executor.write(kind, rid, plan["after"])
            observed = self.executor.read(kind, rid)
            verified = state_hash(observed) == state_hash(plan["after"])
            plan["status"] = "executed" if verified else "verification_failed"
            plan["executed_by"] = actor
            plan["executed_at"] = time.time()
        self._log(plan_id, plan["status"], actor)
        return {"dry_run": False, "plan_id": plan_id, "executed": True, "verified": verified,
                "status": plan["status"], "observed": observed}

    def rollback(self, plan_id, actor):
        with self._lock:
            plan = self._get(plan_id)
            if plan["status"] not in ("executed", "verification_failed"):
                raise RemediationError("Only executed plans can be rolled back", 409)
            kind, rid = plan["target"]["kind"], plan["target"]["resource_id"]
            current = self.executor.read(kind, rid)
            if state_hash(current) != state_hash(plan["after"]):
                raise RemediationError("Resource changed after execution; manual review needed", 409)
            self.executor.write(kind, rid, plan["rollback"]["restore"])
            plan["status"] = "rolled_back"
        self._log(plan_id, "rolled_back", actor)
        return copy.deepcopy(plan)

    def list_plans(self):
        return [copy.deepcopy(p) for p in sorted(self.plans.values(), key=lambda p: -p["created_at"])]
