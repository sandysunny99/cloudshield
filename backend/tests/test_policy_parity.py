"""The Rego policy and the Python policy must give the same decision for the same input.

The Python copy (vulnpipe.policy._builtin) is what runs when OPA_URL is not set.
policies/agent_tools.rego is what runs under OPA. This test evaluates every case
with both and fails on any difference in `allow` or `reason`.

It needs the `opa` binary. Locally the OPA half is skipped when opa is missing.
CI sets REQUIRE_OPA=1, which turns a missing binary into a failure.
"""

import json
import os
import shutil
import subprocess
import unittest

from vulnpipe import policy

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REGO = os.path.join(ROOT, "policies", "agent_tools.rego")
IMG = "sha256:" + "a" * 64
OTHER_IMG = "sha256:" + "b" * 64
CVE = "CVE-2099-1001"
GHSA = "GHSA-2222-3333-4444"


def scope(**over):
    base = {"image_id": IMG, "vuln_ids": [CVE, GHSA.lower()], "calls": 0, "max_calls": 10}
    base.update(over)
    return base


CASES = [
    # (name, agent, tool, args, scope)
    ("osv allowed", "researcher", "osv_lookup", {"vuln_id": CVE}, scope()),
    ("osv ghsa any case", "researcher", "osv_lookup", {"vuln_id": GHSA}, scope()),
    ("osv lower-case cve", "researcher", "osv_lookup", {"vuln_id": CVE.lower()}, scope()),
    ("osv via cve_id key", "researcher", "osv_lookup", {"cve_id": CVE}, scope()),
    ("osv empty vuln_id falls back", "researcher", "osv_lookup", {"vuln_id": "", "cve_id": CVE}, scope()),
    ("osv out of scope", "researcher", "osv_lookup", {"vuln_id": "CVE-2099-9999"}, scope()),
    ("osv private name", "researcher", "osv_lookup", {"vuln_id": "acme-internal-lib"}, scope()),
    ("osv trailing newline", "researcher", "osv_lookup", {"vuln_id": CVE + "\n"}, scope()),
    ("osv prefix smuggling", "researcher", "osv_lookup", {"vuln_id": CVE + "/../x"}, scope()),
    ("osv number", "researcher", "osv_lookup", {"vuln_id": 5}, scope()),
    ("osv missing arg", "researcher", "osv_lookup", {}, scope()),
    ("osv wrong agent", "threat_intel", "osv_lookup", {"vuln_id": CVE}, scope()),
    ("epss allowed", "threat_intel", "epss_lookup", {"cve_id": CVE}, scope()),
    ("epss out of scope", "threat_intel", "epss_lookup", {"cve_id": "CVE-2099-7777"}, scope()),
    ("kev allowed", "threat_intel", "kev_lookup", {"cve_ids": [CVE]}, scope()),
    ("kev two ids", "threat_intel", "kev_lookup", {"cve_ids": [CVE, GHSA]}, scope()),
    ("kev empty", "threat_intel", "kev_lookup", {"cve_ids": []}, scope()),
    ("kev missing", "threat_intel", "kev_lookup", {}, scope()),
    ("kev one bad", "threat_intel", "kev_lookup", {"cve_ids": [CVE, "CVE-2099-9999"]}, scope()),
    ("kev private name", "threat_intel", "kev_lookup", {"cve_ids": ["internal"]}, scope()),
    ("kev string not list", "threat_intel", "kev_lookup", {"cve_ids": CVE}, scope()),
    ("sbom allowed", "container_analyzer", "sbom_lookup", {"image_id": IMG}, scope()),
    ("sbom other image", "container_analyzer", "sbom_lookup", {"image_id": OTHER_IMG}, scope()),
    ("sbom missing image", "container_analyzer", "sbom_lookup", {}, scope()),
    ("sbom wrong agent", "researcher", "sbom_lookup", {"image_id": IMG}, scope()),
    ("budget exhausted", "researcher", "osv_lookup", {"vuln_id": CVE}, scope(calls=10)),
    ("budget over", "researcher", "osv_lookup", {"vuln_id": CVE}, scope(calls=11)),
    ("budget checked before args", "researcher", "osv_lookup", {"vuln_id": "bad"}, scope(calls=10)),
    ("no budget keys", "researcher", "osv_lookup", {"vuln_id": CVE}, {"image_id": IMG, "vuln_ids": [CVE]}),
    ("no scope", "researcher", "osv_lookup", {"vuln_id": CVE}, None),
    ("unknown agent", "verifier", "osv_lookup", {"vuln_id": CVE}, scope()),
    ("unknown tool", "researcher", "shell", {"cmd": "id"}, scope()),
    ("write-like tool", "threat_intel", "approve_remediation", {}, scope()),
    ("empty vuln_ids", "researcher", "osv_lookup", {"vuln_id": CVE}, scope(vuln_ids=[])),
]


def _opa_bin():
    return os.environ.get("OPA_BIN") or shutil.which("opa")


def _opa_decide(opa, inp):
    res = subprocess.run(
        [opa, "eval", "--format", "json", "--stdin-input", "-d", REGO, "data.cloudshield.agent_tools.decision"],
        input=json.dumps(inp), capture_output=True, text=True, timeout=30, check=False)
    if res.returncode != 0:
        raise AssertionError(f"opa eval failed: {res.stderr.strip()[:500]}")
    out = json.loads(res.stdout)
    results = out.get("result") or []
    if not results:
        return None  # undefined decision: a policy bug, reported by the caller
    return results[0]["expressions"][0]["value"]


class TestPythonPolicy(unittest.TestCase):
    """Runs everywhere, no OPA needed."""

    def test_trailing_newline_is_not_a_public_id(self):
        allow, reason = policy._builtin({"agent": "researcher", "tool": "osv_lookup",
                                         "args": {"vuln_id": CVE + "\n"}, "scope": scope()})
        self.assertFalse(allow)
        self.assertEqual(reason, "only_public_identifiers_leave_the_server")

    def test_every_case_has_a_decision(self):
        for name, agent, tool, args, sc in CASES:
            allow, reason = policy._builtin({"agent": agent, "tool": tool, "args": args, "scope": sc})
            self.assertIsInstance(allow, bool, name)
            self.assertTrue(reason, name)


class TestRegoMatchesPython(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.opa = _opa_bin()
        if not cls.opa:
            if os.environ.get("REQUIRE_OPA") == "1":
                raise AssertionError("REQUIRE_OPA=1 but the opa binary was not found")
            raise unittest.SkipTest("opa binary not installed; CI runs this with REQUIRE_OPA=1")

    def test_same_decision_for_every_case(self):
        mismatches = []
        for name, agent, tool, args, sc in CASES:
            inp = {"agent": agent, "tool": tool, "args": args}
            if sc is not None:
                inp["scope"] = sc
            allow, reason = policy._builtin(dict(inp, scope=sc))
            got = _opa_decide(self.opa, inp)
            if got != {"allow": allow, "reason": reason}:
                mismatches.append(f"{name}: python=({allow}, {reason}) opa={got}")
        self.assertEqual(mismatches, [], "\n".join(mismatches))

    def test_policy_passes_strict_check(self):
        res = subprocess.run([self.opa, "check", "--strict", REGO], capture_output=True, text=True, timeout=30,
                             check=False)
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
