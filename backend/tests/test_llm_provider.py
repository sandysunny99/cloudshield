"""LLM provider selection (OpenAI, NVIDIA, self-hosted Ollama) and the planner's per-case model budget.

No network: the HTTP call is mocked. Findings are the synthetic fixtures from test_vulnpipe.
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import ai_service  # noqa: E402
from tests.test_vulnpipe import Base, trivy_report  # noqa: E402
from tests import test_vulnpipe as tv  # noqa: E402


class TestProvider(unittest.TestCase):
    def setUp(self):
        p = mock.patch.multiple(ai_service, OPENAI_API_KEY="", NVIDIA_API_KEY="")
        p.start()
        self.addCleanup(p.stop)

    def test_none_without_config(self):
        with mock.patch.dict(os.environ, {"OLLAMA_BASE_URL": "", "CLOUDSHIELD_LLM_PROVIDER": ""}):
            self.assertIsNone(ai_service.llm_provider())

    def test_ollama_from_base_url(self):
        with mock.patch.dict(os.environ, {"OLLAMA_BASE_URL": "https://box.example/", "OLLAMA_MODEL": "",
                                          "OLLAMA_API_KEY": "", "CLOUDSHIELD_LLM_PROVIDER": ""}):
            os.environ.pop("OLLAMA_MODEL")
            name, url, key, model = ai_service.llm_provider()
        self.assertEqual((name, url, model), ("ollama", "https://box.example/v1/chat/completions", "qwen2.5:3b"))
        self.assertEqual(key, "ollama")

    def test_explicit_choice_beats_order(self):
        env = {"OLLAMA_BASE_URL": "https://box.example", "CLOUDSHIELD_LLM_PROVIDER": "ollama"}
        with mock.patch.object(ai_service, "NVIDIA_API_KEY", "k"), mock.patch.dict(os.environ, env):
            self.assertEqual(ai_service.llm_provider()[0], "ollama")
        with mock.patch.object(ai_service, "NVIDIA_API_KEY", "k"), \
                mock.patch.dict(os.environ, {"OLLAMA_BASE_URL": "https://box.example", "CLOUDSHIELD_LLM_PROVIDER": ""}):
            self.assertEqual(ai_service.llm_provider()[0], "nvidia")
        with mock.patch.dict(os.environ, {"OLLAMA_BASE_URL": "", "CLOUDSHIELD_LLM_PROVIDER": "ollama"}):
            self.assertIsNone(ai_service.llm_provider())  # chosen but not configured: no silent fallback

    def test_timeout_and_budget(self):
        with mock.patch.dict(os.environ, {"OLLAMA_TIMEOUT": "500", "CLOUDSHIELD_LLM_MAX_CALLS": ""}):
            os.environ.pop("CLOUDSHIELD_LLM_MAX_CALLS")
            self.assertEqual(ai_service.llm_timeout("ollama"), 110)
            self.assertEqual(ai_service.llm_call_budget("ollama"), 8)
        self.assertEqual(ai_service.llm_timeout("nvidia"), 20)


class TestPlannerBudget(Base):
    run_case = tv.TestInvestigation.run_case

    def setUp(self):
        super().setUp()
        p = mock.patch.dict(os.environ, {"CLOUDSHIELD_AGENT_PLANNER": "llm", "OLLAMA_BASE_URL": "https://box.example",
                                         "CLOUDSHIELD_LLM_PROVIDER": "ollama", "CLOUDSHIELD_LLM_MAX_CALLS": "2"})
        p.start()
        self.addCleanup(p.stop)

    def test_budget_caps_model_calls(self):
        self.ingest("trivy", trivy_report())
        with mock.patch("vulnpipe.graph._llm_choose", side_effect=lambda opts, s: (opts[0], "ok")) as llm:
            case = self.run_case()
        self.assertEqual(llm.call_count, 2)
        self.assertEqual(case["llm_calls"], 2)
        self.assertIn("rules", case["planner_used"])
        self.assertIn("llm", case["planner_used"])

    def test_first_error_switches_case_to_rules(self):
        self.ingest("trivy", trivy_report())
        with mock.patch.object(ai_service.requests, "post", side_effect=ai_service.requests.Timeout) as post:
            case = self.run_case()
        self.assertEqual(post.call_count, 1)  # no second wait on a dead or waking box
        self.assertEqual(post.call_args.args[0], "https://box.example/v1/chat/completions")
        self.assertEqual(post.call_args.kwargs["timeout"], 45)
        self.assertEqual(case["llm_error"], "llm error: Timeout")
        self.assertEqual(case["planner_used"], ["rules"])
        self.assertEqual(case["stop_reason"], "complete")


if __name__ == "__main__":
    unittest.main()
