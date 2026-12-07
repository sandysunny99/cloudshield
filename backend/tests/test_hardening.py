"""
Tests for the P0/P1 hardening changes (C-01, C-02, C-03, C-05 and input checks).

Run with:  cd backend && python -m pytest tests/ -q
No network, cloud credentials, Docker, Redis or Trivy are needed.
"""

import hashlib
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("KEV_ALLOW_FIXTURE", "1")  # synthetic KEV feed, tests only

# Environment must be set before the app and auth modules are imported.
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ["JWT_SECRET"] = "test-jwt-secret-that-is-long-enough-0123456789"
os.environ["CLOUDSHIELD_ADMIN_PASSWORD"] = "admin-test-pw"
os.environ["CLOUDSHIELD_ANALYST_PASSWORD"] = "analyst-test-pw"
os.environ.pop("REMEDIATION_KILL_SWITCH", None)
os.environ.pop("AUTO_BLOCK_MODE", None)

import boto3  # noqa: E402
from botocore.stub import Stubber  # noqa: E402

from services import auth_service  # noqa: E402

auth_service.reload_users()

_APP = None


def get_app():
    global _APP
    if _APP is None:
        with mock.patch("services.scheduler_service.start_scheduler"):
            import app as app_module
            _APP = app_module.create_app()
            _APP.config["TESTING"] = True
            _APP.config["RATELIMIT_ENABLED"] = False
    return _APP


# ════════════════════════════════════════════════════════════
#  C-01: read-only collector, no write calls, explicit gaps
# ════════════════════════════════════════════════════════════

class TestReadOnlyCollector(unittest.TestCase):

    def setUp(self):
        self.session = boto3.Session(aws_access_key_id="x", aws_secret_access_key="y",
                                     region_name="us-east-1")

    def test_write_call_is_blocked_before_sending(self):
        from services.aws_service import read_only_client, ReadOnlyViolation
        # Unroutable endpoint: if the hook did not stop the call, it would raise
        # a connection error instead of ReadOnlyViolation.
        s3 = read_only_client(self.session, "s3", endpoint_url="http://127.0.0.1:9")
        with self.assertRaises(ReadOnlyViolation):
            s3.put_public_access_block(
                Bucket="b", PublicAccessBlockConfiguration={"BlockPublicAcls": True})
        with self.assertRaises(ReadOnlyViolation):
            s3.delete_bucket(Bucket="b")

    def test_iam_write_blocked(self):
        from services.aws_service import read_only_client, ReadOnlyViolation
        iam = read_only_client(self.session, "iam")
        with self.assertRaises(ReadOnlyViolation):
            iam.put_role_policy(RoleName="r", PolicyName="p", PolicyDocument="{}")

    def test_read_calls_allowed(self):
        from services.aws_service import read_only_client
        s3 = read_only_client(self.session, "s3")
        with Stubber(s3) as stub:
            stub.add_response("list_buckets", {"Buckets": []})
            self.assertEqual(s3.list_buckets()["Buckets"], [])

    def test_access_denied_becomes_coverage_gap_not_pass(self):
        from services import aws_service
        from botocore.exceptions import ClientError

        denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetBucketEncryption")

        class FakeS3:
            meta = mock.MagicMock()

            def list_buckets(self):
                return {"Buckets": [{"Name": "data"}]}

            def get_public_access_block(self, Bucket):
                raise denied

            def get_bucket_acl(self, Bucket):
                return {"Grants": []}

            def get_bucket_encryption(self, Bucket):
                raise denied

            def get_bucket_logging(self, Bucket):
                return {}

        gaps = []
        with mock.patch.object(aws_service, "read_only_client", return_value=FakeS3()):
            buckets = aws_service.fetch_s3_data(self.session, gaps)
        self.assertIsNone(buckets[0]["public"])
        self.assertIsNone(buckets[0]["encryption"]["enabled"])
        self.assertEqual({g["error"] for g in gaps}, {"AccessDenied"})

        from services.opa_service import _evaluate_builtin, _normalize_input
        res = _evaluate_builtin(_normalize_input({"s3_buckets": buckets, "coverage_gaps": gaps}), "t")
        self.assertFalse(res["coverage"]["complete"])
        checks = {u["check"] for u in res["coverage"]["unknown_checks"]}
        self.assertIn("s3_public_access", checks)
        self.assertIn("s3_encryption", checks)

    def test_no_credentials_in_logs(self):
        from services import aws_service
        with self.assertLogs("cloudshield.aws", level="INFO") as cm:
            aws_service._gap([], "s3", "b", RuntimeError("x"))
        self.assertNotIn("aws_secret_access_key", " ".join(cm.output).lower())


# ════════════════════════════════════════════════════════════
#  C-02: policy false negatives on collector-shaped data
# ════════════════════════════════════════════════════════════

class TestPolicyCompleteness(unittest.TestCase):

    def _eval(self, cfg):
        from services.opa_service import _evaluate_builtin, _normalize_input
        return _evaluate_builtin(_normalize_input(cfg), "t")

    def test_collector_shaped_encryption_off_is_flagged(self):
        res = self._eval({"s3_buckets": [{"name": "b", "public": False,
                                          "encryption": {"enabled": False}}]})
        self.assertTrue(any(v["title"] == "S3 encryption disabled" for v in res["violations"]))

    def test_collector_shaped_iam_wildcard_is_flagged(self):
        res = self._eval({"iam_roles": [{"name": "r", "policies": [
            {"name": "p", "action": "*", "resource": "*"}]}]})
        self.assertEqual(res["summary"]["CRITICAL"], 1)

    def test_scoped_iam_not_flagged(self):
        res = self._eval({"iam_roles": [{"name": "r", "policies": [
            {"name": "p", "action": "s3:GetObject", "resource": "arn:aws:s3:::b/*"}]}]})
        self.assertEqual(res["summary"]["total"], 0)
        self.assertTrue(res["coverage"]["complete"])

    def test_containers_are_not_dropped_by_normalizer(self):
        res = self._eval({"containers": [{"name": "c", "privileged": True}]})
        self.assertTrue(any("Privileged" in v["title"] for v in res["violations"]))

    def test_ipv6_world_ingress_flagged(self):
        res = self._eval({"security_groups": [{"name": "sg", "ingress_rules": [
            {"cidr": "::/0", "port": 22}]}]})
        self.assertEqual(res["summary"]["HIGH"], 1)


# ════════════════════════════════════════════════════════════
#  C-03: OSV name-only fallback must not report image vulns
# ════════════════════════════════════════════════════════════

class TestOsvFallbackHonesty(unittest.TestCase):

    def test_no_scanner_means_not_scanned(self):
        from services import trivy_service
        with mock.patch.object(trivy_service.requests, "post") as post:
            res = trivy_service._scan_via_osv_fallback("nginx:1.27", "t")
        post.assert_not_called()  # no guessing by image name
        self.assertEqual(res["status"], "scanner_unavailable")
        self.assertEqual(res["vulnerabilities"], [])
        self.assertIsNone(res["summary"]["total"])  # unknown, not zero

    def test_image_flag_injection_rejected(self):
        from services.trivy_service import scan_container_image
        self.assertEqual(scan_container_image("--config=/etc/passwd")["status"], "error")


# ════════════════════════════════════════════════════════════
#  C-05: approval-gated, dry-run-first remediation
# ════════════════════════════════════════════════════════════

class TestRemediationWorkflow(unittest.TestCase):

    def setUp(self):
        from services.remediation_workflow import RemediationService, MockExecutor
        self.inv = {"s3_bucket:b": {"name": "b", "public": True, "acl": "public-read",
                                    "encryption": {"enabled": False}}}
        self.ex = MockExecutor(self.inv)
        self.svc = RemediationService(self.ex)

    def test_unapproved_execute_blocked(self):
        from services.remediation_workflow import RemediationError
        plan = self.svc.create_plan("s3_block_public_access", "b", actor="analyst")
        with self.assertRaises(RemediationError) as cm:
            self.svc.execute(plan["id"], actor="admin", dry_run=False)
        self.assertEqual(cm.exception.code, 403)
        self.assertEqual(self.ex.write_count, 0)

    def test_dry_run_is_default_and_writes_nothing(self):
        plan = self.svc.create_plan("s3_block_public_access", "b", actor="analyst")
        self.svc.approve(plan["id"], actor="admin")
        res = self.svc.execute(plan["id"], actor="admin")
        self.assertTrue(res["dry_run"])
        self.assertEqual(self.ex.write_count, 0)
        self.assertTrue(self.ex.read("s3_bucket", "b")["public"])

    def test_author_cannot_self_approve(self):
        from services.remediation_workflow import RemediationError
        plan = self.svc.create_plan("s3_block_public_access", "b", actor="admin")
        with self.assertRaises(RemediationError):
            self.svc.approve(plan["id"], actor="admin")

    def test_stale_plan_rejected(self):
        from services.remediation_workflow import RemediationError
        plan = self.svc.create_plan("s3_block_public_access", "b", actor="analyst")
        self.svc.approve(plan["id"], actor="admin")
        drifted = self.ex.read("s3_bucket", "b")
        drifted["acl"] = "authenticated-read"
        self.ex.inventory["s3_bucket:b"] = drifted  # someone changed it out of band
        with self.assertRaises(RemediationError) as cm:
            self.svc.execute(plan["id"], actor="admin", dry_run=False)
        self.assertEqual(cm.exception.code, 409)
        self.assertEqual(self.ex.write_count, 0)

    def test_approved_change_applies_once_and_rollback_restores(self):
        from services.remediation_workflow import RemediationError
        before = self.ex.read("s3_bucket", "b")
        plan = self.svc.create_plan("s3_block_public_access", "b", actor="analyst")
        self.svc.approve(plan["id"], actor="admin")
        res = self.svc.execute(plan["id"], actor="admin", dry_run=False)
        self.assertTrue(res["verified"])
        self.assertFalse(self.ex.read("s3_bucket", "b")["public"])
        with self.assertRaises(RemediationError):
            self.svc.execute(plan["id"], actor="admin", dry_run=False)
        self.assertEqual(self.ex.write_count, 1)
        self.svc.rollback(plan["id"], actor="admin")
        self.assertEqual(self.ex.read("s3_bucket", "b"), before)

    def test_kill_switch_blocks_execution(self):
        from services.remediation_workflow import RemediationError
        plan = self.svc.create_plan("s3_enable_encryption", "b", actor="analyst")
        self.svc.approve(plan["id"], actor="admin")
        with mock.patch.dict(os.environ, {"REMEDIATION_KILL_SWITCH": "on"}):
            with self.assertRaises(RemediationError) as cm:
                self.svc.execute(plan["id"], actor="admin", dry_run=False)
        self.assertEqual(cm.exception.code, 423)
        self.assertEqual(self.ex.write_count, 0)

    def test_executor_is_not_live(self):
        self.assertFalse(self.ex.live)


# ════════════════════════════════════════════════════════════
#  API-level checks: auth, secrets, signed telemetry
# ════════════════════════════════════════════════════════════

class TestApiHardening(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.client = get_app().test_client()

    _tokens = {}

    def login(self, user, pw):
        # Login is rate limited (5/min), so reuse one token per user.
        if user not in self._tokens:
            r = self.client.post("/api/auth/login", json={"username": user, "password": pw})
            self.assertEqual(r.status_code, 200, r.get_json())
            self._tokens[user] = r.get_json()["token"]
        return {"Authorization": "Bearer " + self._tokens[user]}

    def test_old_default_password_rejected(self):
        r = self.client.post("/api/auth/login", json={"username": "admin", "password": "password123"})
        self.assertEqual(r.status_code, 401)

    def test_edr_routes_removed(self):
        for path in ("/api/agent-keys", "/api/agent-status", "/api/download-agent"):
            self.assertEqual(self.client.get(path).status_code, 404, path)
        for path in ("/api/agent/events", "/api/agent-scan", "/api/agent/report", "/api/hunt",
                     "/api/sandbox/analyze"):
            self.assertEqual(self.client.post(path, json={}).status_code, 404, path)

    def test_no_fabricated_metrics_or_timeline(self):
        m = self.client.get("/api/security-metrics").get_json()["metrics"]
        self.assertEqual(m["blocked_ips"], [])
        self.assertEqual(m["recent_attacks"], [])
        self.assertEqual(m["attack_rate"], 0)
        events = self.client.get("/api/soc-timeline").get_json()["events"]
        self.assertFalse(any("lsass" in e.get("message", "") for e in events))

    def test_summary_risk_not_evaluated_without_scan(self):
        data = self.client.get("/api/dashboard-summary").get_json()["data"]
        self.assertNotIn("agents", data)
        self.assertNotIn("deploy", data)

    def test_forged_token_rejected(self):
        import jwt
        tok = jwt.encode({"sub": "admin", "role": "admin", "exp": int(time.time()) + 60},
                         "super-secret-dev-key", algorithm="HS256")
        r = self.client.get("/api/remediation/plans", headers={"Authorization": "Bearer " + tok})
        self.assertEqual(r.status_code, 401)

    def test_live_aws_scan_requires_auth(self):
        self.assertEqual(self.client.post("/api/scan/aws").status_code, 401)
        r = self.client.post("/api/scan/cloud", data="", content_type="application/json")
        self.assertEqual(r.status_code, 401)

    def _load_test_inventory(self):
        # Test-only synthetic inventory, injected directly; the API never loads samples.
        from services.remediation_workflow import inventory_from_config
        get_app().config["REMEDIATION_SERVICE"].executor.inventory = inventory_from_config(
            {"security_groups": [{"id": "sg-test-web", "name": "test-web",
                                  "ingress_rules": [{"protocol": "tcp", "port": 22, "cidr": "0.0.0.0/0"}]}]})

    def test_remediation_inventory_not_connected_by_default(self):
        analyst = self.login("analyst", "analyst-test-pw")
        r = self.client.get("/api/remediation/inventory", headers=analyst).get_json()
        self.assertEqual(r["source"], "not_connected")

    def test_remediation_api_flow(self):
        self._load_test_inventory()
        analyst = self.login("analyst", "analyst-test-pw")
        admin = self.login("admin", "admin-test-pw")
        r = self.client.post("/api/remediation/plans", headers=analyst,
                             json={"action": "sg_revoke_world_ingress", "resource_id": "sg-test-web"})
        self.assertEqual(r.status_code, 201, r.get_json())
        pid = r.get_json()["data"]["id"]
        # analyst may not approve or execute
        self.assertEqual(self.client.post(f"/api/remediation/plans/{pid}/approve", headers=analyst).status_code, 403)
        # execute before approval: dry run still allowed, real run refused
        r = self.client.post(f"/api/remediation/plans/{pid}/execute", headers=admin, json={})
        self.assertTrue(r.get_json()["data"]["dry_run"])
        r = self.client.post(f"/api/remediation/plans/{pid}/execute", headers=admin, json={"dry_run": False})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.client.post(f"/api/remediation/plans/{pid}/approve", headers=admin).status_code, 200)
        r = self.client.post(f"/api/remediation/plans/{pid}/execute", headers=admin, json={"dry_run": False})
        self.assertTrue(r.get_json()["data"]["verified"])

    def test_investigation_api(self):
        self.assertEqual(self.client.post("/api/investigations", json={}).status_code, 401)
        analyst = self.login("analyst", "analyst-test-pw")
        r = self.client.post("/api/investigations", headers=analyst, json={})
        self.assertEqual(r.status_code, 409)  # no live collection, no sample fallback
        self.assertEqual(r.get_json()["state"], "no_evidence")
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "sample_data", "bad_aws_config.json"), encoding="utf-8") as fh:
            fixture = json.load(fh)  # test fixture, sent explicitly
        from services.remediation_workflow import inventory_from_config
        get_app().config["REMEDIATION_SERVICE"].executor.inventory = inventory_from_config(fixture)
        r = self.client.post("/api/investigations", headers=analyst, json={"cloud_config": fixture})
        self.assertEqual(r.status_code, 201, r.get_json())
        case = r.get_json()["data"]
        self.assertEqual(case["stop_reason"], "complete")
        self.assertGreater(case["summary"]["plans_drafted"], 0)
        plans = self.client.get("/api/remediation/plans", headers=analyst).get_json()["data"]
        drafted = [p for p in plans if p["created_by"] == "agent:planner"]
        self.assertTrue(drafted and all(p["status"] == "pending_approval" for p in drafted))

    def test_threat_intel_rejects_non_ip(self):
        self.assertEqual(self.client.get("/api/threat-intel/not-an-ip").status_code, 400)
        self.assertEqual(self.client.get("/api/cve/not-a-cve").status_code, 400)

    def test_spoofed_cf_header_not_trusted_by_default(self):
        with get_app().test_request_context("/", headers={"CF-Connecting-IP": "1.2.3.4"},
                                            environ_base={"REMOTE_ADDR": "9.9.9.9"}):
            from flask_limiter.util import get_remote_address
            self.assertEqual(get_remote_address(), "9.9.9.9")


if __name__ == "__main__":
    unittest.main()
