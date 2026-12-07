"""Tests for env-configured integrations. All HTTP is mocked."""

import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import integrations  # noqa: E402

H = "44d88612fea8a8f36de82e1278abb02f"


def resp(code, payload=None):
    r = mock.MagicMock(status_code=code)
    r.json.return_value = payload or {}
    return r


class TestIntegrations(unittest.TestCase):
    def setUp(self):
        integrations._cache.clear()

    def test_status_reports_presence_not_values(self):
        env = {"METADEFENDER_API_KEY": "md-secret-value", "VIRUSTOTAL_API_KEY": "vt-secret-value",
               "Wazuh_Cloud_API_KEY": "wz-secret-value", "NVIDIA_API_KEY": "nvapi-secret",
               "CLOUDFLARE_API_TOKEN": "cf-secret", "CLOUDFLARE_ACCOUNT_ID": "acc123"}
        with mock.patch.dict(os.environ, env), \
                mock.patch("services.ai_service.OPENAI_API_KEY", ""), \
                mock.patch("services.ai_service.NVIDIA_API_KEY", "nvapi-secret"):
            st = integrations.integration_status()
        dumped = json.dumps(st)
        for v in env.values():
            if v != "acc123":
                self.assertNotIn(v, dumped)
        self.assertTrue(st["metadefender"]["configured"])
        self.assertEqual(st["llm"]["provider"], "nvidia")
        self.assertEqual(st["cloudflare"]["scope"], "account")

    def test_cloudflare_url_prefers_zone(self):
        with mock.patch.dict(os.environ, {"CLOUDFLARE_ACCOUNT_ID": "a1", "CF_ZONE_ID": "z1"}):
            self.assertIn("/zones/z1/", integrations.cloudflare_access_rules_url())
        with mock.patch.dict(os.environ, {"CLOUDFLARE_ACCOUNT_ID": "a1"}, clear=True):
            self.assertIn("/accounts/a1/", integrations.cloudflare_access_rules_url())

    def test_bad_hash_rejected(self):
        self.assertEqual(integrations.hash_reputation("not-a-hash")["status"], "error")

    def test_no_keys_is_not_configured_not_clean(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(integrations.hash_reputation(H)["verdict"], "not_configured")

    def test_single_low_hit_is_suspicious_not_malicious(self):
        md = resp(200, {"scan_results": {"total_detected_avs": 1, "total_avs": 30}})
        vt = resp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "undetected": 60}}}})
        with mock.patch.dict(os.environ, {"METADEFENDER_API_KEY": "k", "VIRUSTOTAL_API_KEY": "k"}), \
                mock.patch.object(integrations.requests, "get", side_effect=[md, vt]) as g:
            res = integrations.hash_reputation(H)
        self.assertEqual(res["verdict"], "suspicious")
        self.assertEqual(g.call_args_list[0].kwargs["headers"], {"apikey": "k"})
        self.assertEqual(g.call_args_list[1].kwargs["headers"], {"x-apikey": "k"})

    def test_two_sources_flagging_is_malicious(self):
        md = resp(200, {"scan_results": {"total_detected_avs": 3, "total_avs": 30}})
        vt = resp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}})
        with mock.patch.dict(os.environ, {"METADEFENDER_API_KEY": "k", "VIRUSTOTAL_API_KEY": "k"}), \
                mock.patch.object(integrations.requests, "get", side_effect=[md, vt]):
            self.assertEqual(integrations.hash_reputation(H)["verdict"], "malicious")

    def test_errors_are_unknown_not_clean(self):
        with mock.patch.dict(os.environ, {"METADEFENDER_API_KEY": "k", "VIRUSTOTAL_API_KEY": "k"}), \
                mock.patch.object(integrations.requests, "get", side_effect=[resp(500), resp(429)]):
            self.assertEqual(integrations.hash_reputation(H)["verdict"], "unknown")


class TestNvidiaProvider(unittest.TestCase):
    def test_nvidia_used_when_only_nvidia_key(self):
        from services import ai_service
        reply = {"choices": [{"message": {"content": 'Here you go: {"overall_risk": "HIGH"} done'}}]}
        with mock.patch.object(ai_service, "OPENAI_API_KEY", ""), \
                mock.patch.object(ai_service, "NVIDIA_API_KEY", "nvapi-x"), \
                mock.patch.object(ai_service.requests, "post", return_value=resp(200, reply)) as p:
            ai_service._ai_cache.clear()
            out = ai_service.analyze_risk([{"id": "X-1", "severity": "HIGH"}], {"final_score": 70})
        self.assertEqual(out["_source"], "nvidia")
        self.assertEqual(out["overall_risk"], "HIGH")
        self.assertIn("integrate.api.nvidia.com", p.call_args.args[0])
        self.assertNotIn("response_format", p.call_args.kwargs["json"])


if __name__ == "__main__":
    unittest.main()
