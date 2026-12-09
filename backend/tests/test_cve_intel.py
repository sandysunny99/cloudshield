"""
Tests for the CVE observatory (vulnpipe.cve_intel and /api/intel/*).

The CVE record, EPSS rows and findings below are synthetic test fixtures
(CVE-2099-* ids) built in this file. They only exercise parsing and rules and
never reach the operational store: every test uses a temp folder and no
network call leaves the process (requests is mocked).
"""

import json
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import test_vulnpipe as tv  # noqa: E402
from tests.test_vulnpipe import CVE_OS, CVE_PY, IMG, IMG2, Base, trivy_report  # noqa: E402
from vulnpipe import cve_intel, store  # noqa: E402


def cve_record(cve=CVE_OS, state="PUBLISHED"):
    return {
        "dataType": "CVE_RECORD", "dataVersion": "5.1",
        "cveMetadata": {"cveId": cve, "state": state, "assignerShortName": "testcna",
                        "datePublished": "2099-03-04T00:00:00.000Z", "dateUpdated": "2099-03-05T00:00:00.000Z"},
        "containers": {
            "cna": {"providerMetadata": {"shortName": "testcna"}, "title": "Synthetic overflow in libtest",
                    "descriptions": [{"lang": "en", "value": "Synthetic description for tests."}],
                    "affected": [{"vendor": "test", "product": "libtest",
                                  "versions": [{"version": "0", "lessThan": "3.0.12", "status": "affected",
                                                "versionType": "semver"}]}],
                    "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH",
                                              "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}],
                    "problemTypes": [{"descriptions": [{"lang": "en", "type": "CWE", "cweId": "CWE-787",
                                                        "description": "CWE-787 Out-of-bounds Write"}]}],
                    "references": [{"url": "https://example.invalid/advisory"}]},
            "adp": [{"providerMetadata": {"shortName": "CISA-ADP"}, "title": "CISA ADP Vulnrichment",
                     "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"}},
                                 {"other": {"type": "ssvc", "content": {"options": [
                                     {"Exploitation": "active"}, {"Automatable": "yes"},
                                     {"Technical Impact": "total"}], "version": "2.0.3"}}},
                                 {"other": {"type": "kev", "content": {"dateAdded": "2099-03-06"}}}],
                     "problemTypes": [{"descriptions": [{"lang": "en", "type": "CWE", "cweId": "CWE-787",
                                                         "description": "CWE-787 Out-of-bounds Write"}]}]}],
        },
    }


def resp(status=200, body=None, etag=None):
    raw = json.dumps(body).encode() if body is not None else b""
    r = mock.Mock(status_code=status, content=raw, headers={"ETag": etag} if etag else {})
    r.json.side_effect = (lambda: json.loads(raw)) if body is not None else ValueError
    if status >= 400:
        import requests
        r.raise_for_status.side_effect = requests.HTTPError(response=r)
    return r


class TestNormalize(Base):
    def test_record_url_buckets(self):
        self.assertTrue(cve_intel.record_url("CVE-2023-44487").endswith("/cves/2023/44xxx/CVE-2023-44487.json"))
        self.assertTrue(cve_intel.record_url("CVE-2024-0727").endswith("/cves/2024/0xxx/CVE-2024-0727.json"))
        with self.assertRaises(ValueError):
            cve_intel.record_url("../etc/passwd")

    def test_keeps_each_source_score(self):
        rec = cve_intel.normalize(cve_record(), "u")
        self.assertEqual({(m["source"], m["score"]) for m in rec["cvss"]}, {("testcna", 7.5), ("CISA-ADP", 9.8)})
        self.assertEqual(rec["ssvc"]["exploitation"], "active")
        self.assertEqual(rec["ssvc"]["technical_impact"], "total")
        self.assertEqual(rec["kev_adp"]["date_added"], "2099-03-06")
        self.assertEqual({(c["id"], c["source"]) for c in rec["cwes"]},
                         {("CWE-787", "testcna"), ("CWE-787", "CISA-ADP")})
        self.assertEqual(rec["cwes"][0]["name"], "Out-of-bounds Write")

    def test_rejected_record_kept_as_rejected(self):
        raw = cve_record(state="REJECTED")
        raw["containers"]["cna"]["rejectedReasons"] = [{"lang": "en", "value": "Duplicate of another id."}]
        rec = cve_intel.normalize(raw, "u")
        self.assertEqual((rec["state"], rec["description"]), ("REJECTED", "Duplicate of another id."))


class TestFetch(Base):
    def test_fetch_stores_then_uses_etag(self):
        with mock.patch.object(cve_intel.requests, "get", return_value=resp(200, cve_record(), etag='"e1"')) as g:
            self.assertEqual(cve_intel.fetch_record(CVE_OS)["outcome"], "updated")
        self.assertEqual(store.get("cve_records", CVE_OS)["source"]["etag"], '"e1"')
        with mock.patch.object(cve_intel.requests, "get", return_value=resp(304)) as g:
            self.assertEqual(cve_intel.fetch_record(CVE_OS)["outcome"], "unchanged")
        self.assertEqual(g.call_args.kwargs["headers"], {"If-None-Match": '"e1"'})

    def test_failure_keeps_old_record(self):
        with mock.patch.object(cve_intel.requests, "get", return_value=resp(200, cve_record())):
            cve_intel.fetch_record(CVE_OS)
        with mock.patch.object(cve_intel.requests, "get", side_effect=cve_intel.requests.ConnectionError):
            self.assertEqual(cve_intel.fetch_record(CVE_OS)["outcome"], "unavailable")
        self.assertEqual(store.get("cve_records", CVE_OS)["status"], "ok")

    def test_wrong_id_is_quarantined(self):
        with mock.patch.object(cve_intel.requests, "get", return_value=resp(200, cve_record(cve=CVE_PY))):
            self.assertEqual(cve_intel.fetch_record(CVE_OS)["outcome"], "quarantined")
        self.assertIsNone(store.get("cve_records", CVE_OS))

    def test_epss_batch_marks_unscored(self):
        body = {"data": [{"cve": CVE_OS, "epss": "0.91", "percentile": "0.99", "date": "2099-03-07"}]}
        with mock.patch.object(cve_intel.requests, "get", return_value=resp(200, body)) as g:
            done, err = cve_intel.fetch_epss([CVE_OS, CVE_PY])
        self.assertEqual((done, err), (2, None))
        self.assertEqual(g.call_args.kwargs["params"], {"cve": f"{CVE_OS},{CVE_PY}"})
        self.assertEqual(store.get("epss", CVE_OS)["percentile"], 0.99)
        self.assertFalse(store.get("epss", CVE_PY)["scored"])

    def test_epss_failure_stores_nothing(self):
        with mock.patch.object(cve_intel.requests, "get", return_value=resp(503)):
            done, err = cve_intel.fetch_epss([CVE_OS])
        self.assertEqual((done, err), (0, "HTTP 503"))
        self.assertIsNone(store.get("epss", CVE_OS))


class TestPriority(Base):
    def test_tiers(self):
        rec = cve_intel.normalize(cve_record(), "u")
        exp = {"findings": 1, "images": 1}
        self.assertEqual(cve_intel.priority(rec, None, None, "HIGH", exp)["tier"], "act_now")
        self.assertEqual(cve_intel.priority(rec, None, None, "HIGH", {"findings": 0, "images": 0})["tier"], "high")
        plain = cve_intel.normalize(cve_record(), "u")
        plain.update(ssvc=None, kev_adp=None, cvss=[m for m in plain["cvss"] if m["source"] == "testcna"])
        self.assertEqual(cve_intel.priority(plain, None, None, "LOW", exp)["tier"], "medium")
        p = cve_intel.priority(None, None, None, "UNKNOWN", exp)
        self.assertEqual(p["tier"], "insufficient_evidence")
        self.assertIn("CVE record not fetched yet", p["missing"])
        self.assertEqual(cve_intel.priority(None, {"scored": True, "epss": 0.5, "percentile": 0.97, "date": "d"},
                                            None, "LOW", exp)["tier"], "high")


class TestObservatoryApi(Base):
    setUpClass = classmethod(tv.TestApi.setUpClass.__func__)
    headers = tv.TestApi.headers

    def test_list_detail_and_refresh(self):
        h = self.headers("analyst")
        self.assertEqual(self.client.get("/api/intel/cves").status_code, 401)
        self.client.post("/api/vuln/import", headers=h, json={"kind": "trivy", "report": trivy_report()})
        self.client.post("/api/vuln/import", headers=h, json={"kind": "trivy", "report": trivy_report(image=IMG2)})
        d = self.client.get("/api/intel/cves", headers=h).get_json()["data"]
        self.assertEqual(d["scope"], "detected_only")
        self.assertEqual((d["totals"]["detected"], d["totals"]["pending"]), (2, 2))

        def fake_get(url, **kw):
            if "cvelistV5" in url:
                return resp(200, cve_record()) if CVE_OS in url else resp(404)
            return resp(200, {"data": [{"cve": CVE_OS, "epss": "0.4", "percentile": "0.9", "date": "2099-03-07"}]})
        from vulnpipe import api as vapi
        vapi._intel_refresh["at"] = 0
        from agents import intel
        with mock.patch.object(cve_intel.requests, "get", side_effect=fake_get) as g, \
                mock.patch.object(intel, "ensure_fresh", return_value={"available": False}):
            r = self.client.post("/api/intel/cves/refresh", headers=h)
        self.assertEqual(r.status_code, 200, r.get_json())
        res = r.get_json()["data"]
        self.assertEqual(res["outcomes"], {"updated": 1, "not_found": 1})
        sent = [c.args[0] for c in g.call_args_list] + [str(c.kwargs.get("params")) for c in g.call_args_list]
        self.assertFalse(any(IMG[7:20] in s or "jinja2" in s or "libssl3" in s for s in sent))  # only CVE ids leave
        self.assertEqual(self.client.post("/api/intel/cves/refresh", headers=h).status_code, 429)

        d = self.client.get("/api/intel/cves", headers=h).get_json()["data"]
        rows = {r["id"]: r for r in d["cves"]}
        self.assertEqual(rows[CVE_OS]["priority"]["tier"], "act_now")
        self.assertEqual(rows[CVE_OS]["cwes"], ["CWE-787"])
        self.assertEqual(rows[CVE_OS]["exposure"]["images"], 2)
        self.assertEqual(rows[CVE_PY]["record_status"], "not_found")
        self.assertEqual(d["cves"][0]["id"], CVE_OS)

        w = self.client.get(f"/api/intel/cves/{CVE_OS.lower()}", headers=h).get_json()["data"]
        self.assertEqual(len(w["findings"]), 2)
        self.assertTrue(w["conflicts"]["disagree"])  # CNA HIGH vs CISA-ADP CRITICAL
        self.assertTrue(w["in_your_images"])
        self.assertEqual(self.client.get("/api/intel/cves/not-a-cve", headers=h).status_code, 400)
        src = {s["id"]: s for s in self.client.get("/api/intel/sources", headers=h).get_json()["data"]["sources"]}
        self.assertEqual(src["cvelist_v5"]["records"], 1)
        self.assertIsNotNone(src["first_epss"]["last_success"])

    def test_case_for_one_cve(self):
        from vulnpipe import advisories
        h = self.headers("analyst")
        self.client.post("/api/vuln/import", headers=h, json={"kind": "trivy", "report": trivy_report()})
        self.assertEqual(self.client.post("/api/vuln/investigations", headers=h,
                                          json={"image_id": IMG, "vuln_id": "x"}).status_code, 400)
        with mock.patch.object(advisories, "osv", return_value={"status": "unavailable"}), \
                mock.patch.object(advisories, "epss", return_value={"status": "unavailable"}):
            r = self.client.post("/api/vuln/investigations", headers=h, json={"image_id": IMG, "vuln_id": CVE_OS})
        c = r.get_json()["data"]
        self.assertEqual((c["vuln_id"], c["findings_selected"]), (CVE_OS, 1))


class TestKevMirror(Base):
    def test_falls_back_to_cisa_github_copy(self):
        from agents import intel
        body = {"catalogVersion": "2099.01.01", "vulnerabilities": [{"cveID": CVE_OS, "dateAdded": "2099-01-01"}]}
        calls = []

        def fake(url, timeout=None):
            calls.append(url)
            if url == intel.KEV_URL:
                raise intel.requests.ConnectionError("blocked")
            return resp(200, body)
        with mock.patch.object(intel, "CACHE_PATH", os.path.join(self.tmp.name, "kev.json")), \
                mock.patch.object(intel.requests, "get", side_effect=fake):
            st = intel.refresh_kev_snapshot()
            self.assertEqual(st["source"], intel.KEV_MIRROR_URL)
            self.assertEqual(st["count"], 1)
        self.assertEqual(calls, [intel.KEV_URL, intel.KEV_MIRROR_URL])
