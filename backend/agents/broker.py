"""
Typed, allow-listed tool broker for CloudShield agents.

Every tool an agent may call is registered here with:
  * an argument schema (name -> type), unknown or missing args are refused;
  * a side-effect class: "read" (no state change) or "draft" (creates a
    remediation *plan* that still needs human approval). There is no
    "write" class: agents cannot execute or approve anything.
Each call is recorded with hashes of its inputs and outputs so a case
timeline can be reconstructed and checked later.
"""

import hashlib
import json
import time


class ToolDenied(Exception):
    """Raised when an agent asks for a tool or argument it is not allowed."""


def digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


class ToolBroker:
    ALLOWED_EFFECTS = ("read", "draft")

    def __init__(self, max_calls=20, max_seconds=30.0):
        self._tools = {}
        self.calls = []
        self.max_calls = max_calls
        self.max_seconds = max_seconds
        self._started = time.monotonic()

    def register(self, name, fn, schema, effect="read", description=""):
        if effect not in self.ALLOWED_EFFECTS:
            raise ValueError(f"Tool effect '{effect}' is not allowed for agents")
        self._tools[name] = {"fn": fn, "schema": schema, "effect": effect, "description": description}

    def names(self):
        return sorted(self._tools)

    def budget_left(self):
        return (len(self.calls) < self.max_calls
                and time.monotonic() - self._started < self.max_seconds)

    def call(self, agent, name, /, **args):
        tool = self._tools.get(name)
        if tool is None:
            raise ToolDenied(f"Unknown tool '{name}'")
        schema = tool["schema"]
        extra = set(args) - set(schema)
        missing = {k for k in schema if k not in args}
        if extra or missing:
            raise ToolDenied(f"Bad arguments for {name}: extra={sorted(extra)} missing={sorted(missing)}")
        for key, typ in schema.items():
            if not isinstance(args[key], typ):
                raise ToolDenied(f"Argument {key} of {name} must be {typ.__name__}")
        if not self.budget_left():
            raise ToolDenied("Investigation budget exhausted")

        started = time.monotonic()
        result = tool["fn"](**args)
        record = {
            "seq": len(self.calls) + 1,
            "agent": agent,
            "tool": name,
            "effect": tool["effect"],
            "args_hash": digest(args),
            "result_hash": digest(result),
            "ms": round((time.monotonic() - started) * 1000, 1),
        }
        self.calls.append(record)
        return result, record
