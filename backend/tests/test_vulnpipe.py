"""
Tests for the real-data vulnerability pipeline.

Every report, image id and advisory below is a synthetic test fixture built in
this file. They exercise parsing and decision rules only; they are not scan
results and never reach the operational store (each test uses a temp folder).
"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("KEV_ALLOW_FIXTURE", "1")
os.environ["CLOUDSHIELD_AGENT_PLANNER"] = "rules"

from vulnpipe import advisories, docker_collector, policy, runner, scanners, store, trace, vex  # noqa: E402
from vulnpipe.graph import Investigation  # noqa: E402

IMG = "sha256:" + "a" * 64
IMG2 = "sha256:" + "b" * 64
CVE_PY = "CVE-2099-1001"   # synthetic ids, test only
CVE_OS = "CVE-2099-1002"


def trivy_report(image=IMG, vulns=None):
    vulns = vulns if vulns is not None else [
        {"VulnerabilityID": CVE_PY, "PkgName": "jinja2", "InstalledVersion": "3.1.2", "FixedVersion": "3.1.3",
         "PkgIdentifier": {"PURL": "pkg:pypi/jinja2@3.1.2"}, "Severity": "HIGH", "PkgPath": "app/venv/jinja2"},
        {"VulnerabilityID": CVE_OS, "PkgName": "libssl3", "InstalledVersion": "3.0.11-1", "FixedVersion": "",
         "PkgIdentifier": {"PURL": "pkg:deb/debian/libssl3@3.0.11-1"}, "Severity": "CRITICAL"},
    ]
    return {"SchemaVersion": 2, "ArtifactType": "container_image", "Trivy": {"Version": "0.0.0-test"},
            "Metadata": {"ImageID": image, "OS": {"Family": "debian", "Name": "12"}},
            "Results": [{"Target": "test", "Class": "lang-pkgs", "Type": "python-pkg", "Vulnerabilities": vulns}]}


def syft_sbom(image=IMG, pkgs=(("jinja2", "3.1.2", "pkg:pypi/jinja2@3.1.2"), ("libssl3", "3.0.11-1", None))):
    return {"descriptor": {"name": "syft", "version": "0.0.0-test"},
            "source": {"type": "image", "metadata": {"imageID": image}},
            "artifacts": [{"name": n, "version": v, "purl": p, "type": "python"} for n, v, p in pkgs]}


def grype_report(matches):
    return {"descriptor": {"name": "grype", "version": "0.0.0-test"}, "source": {"type": "sbom", "target": {}},
            "matches": matches}


def gmatch(cve, name, ver, purl=None):
    return {"vulnerability": {"id": cve, "severity": "High", "fix": {"versions": [], "state": "unknown"}},
            "artifact": {"name": name, "version": ver, "purl": purl, "type": "python"}}


def osv_ok(vid, eco="PyPI", name="jinja2", fixed="3.1.3"):
    return {"status": "ok", "source": f"https://api.osv.dev/v1/vulns/{vid}", "fetched_at": "t",
            "affected": [{"ecosystem": eco, "name": name, "versions": [],
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        store.reset(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def ingest(self, kind, doc, image=IMG):
        return scanners.ingest(kind, json.dumps(doc).encode(), "imported", expected_image_id=image)


class TestRunner(unittest.TestCase):
    def test_unknown_command_refused(self):
        with self.assertRaises(runner.CommandRefused):
            runner.build_argv("docker_rm", container_id="a" * 12)

    def test_slot_injection_refused(self):
        for bad in ("abc; rm -rf /", "--config=/etc/passwd", "a" * 11, "../" + "a" * 20):
            with self.assertRaises(runner.CommandRefused):
                runner.build_argv("docker_inspect", container_id=bad)

    def test_argv_is_a_list_without_shell(self):
        argv = runner.build_argv("trivy_image", image_id=IMG)
        self.assertEqual(argv[:2], ["trivy", "image"])
        self.assertEqual(argv[-1], IMG)

    def test_go_templates_reach_docker_unchanged(self):
        # Found by the first real run: str.format turned "{{json .}}" into "{json .}",
        # so docker printed that literal text and discovery saw no containers.
        for name in ("docker_version", "docker_ps", "docker_ps_all"):
            self.assertIn("{{json .}}", runner.build_argv(name), name)
        self.assertEqual(runner.build_argv("syft_image", image_id=IMG)[1], "docker:" + IMG)


class TestDocker(unittest.TestCase):
    def test_cli_missing_is_reported_not_faked(self):
        with mock.patch.object(runner, "available", return_value=False):
            d = docker_collector.discover()
        self.assertEqual(d["status"]["state"], "cli_missing")
        self.assertEqual(d["containers"], [])

    def test_inspect_is_sanitised(self):
        raw = {"Id": "c" * 64, "Name": "/web", "Image": IMG, "State": {"Status": "running"},
               "Config": {"Image": "web:1", "Env": ["DB_PASSWORD=hunter2"], "Labels": {"secret": "x"}, "User": ""},
               "HostConfig": {"Privileged": True, "PortBindings": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}},
               "Mounts": [{"Type": "bind", "Source": "/home/alice/secrets", "Destination": "/data", "RW": True}]}
        c = docker_collector.sanitize_container(raw)
        dumped = json.dumps(c)
        self.assertNotIn("hunter2", dumped)
        self.assertNotIn("/home/alice", dumped)
        self.assertTrue(c["runtime"]["privileged"])
        self.assertEqual(c["runtime"]["published_ports"][0]["host_port"], "8080")


class TestIngest(Base):
    def test_trivy_binds_to_image_and_keeps_evidence(self):
        run = self.ingest("trivy", trivy_report())
        self.assertEqual(run["status"], "completed")
        self.assertEqual(run["finding_count"], 2)
        f = store.get("findings", run["finding_ids"][0])
        ev = f["observations"]["trivy"]["evidence_id"]
        self.assertIsNotNone(store.read_evidence(ev))
        self.assertEqual(f["observations"]["trivy"]["provenance"], "imported")

    def test_identity_mismatch_records_nothing(self):
        run = self.ingest("trivy", trivy_report(image=IMG2), image=IMG)
        self.assertEqual(run["status"], "identity_mismatch")
        self.assertEqual(store.all_findings(), [])

    def test_containerd_store_id_matched_through_repo_digest(self):
        # Docker 29's containerd store names the image by its index digest (IMG);
        # Syft reports the config digest (IMG2) and lists IMG among repo digests.
        sbom = syft_sbom(image=IMG2)
        sbom["source"]["metadata"]["repoDigests"] = ["example/app@" + IMG]
        run = self.ingest("syft", sbom, image=IMG)
        self.assertEqual(run["status"], "completed")
        self.assertEqual(run["image_id"], IMG)
        self.assertEqual(run["reported_image_id"], IMG2)
        self.assertEqual(run["identity_via"], "repo_digest")
        self.assertEqual(len(scanners.sbom_packages(IMG)), 2)
        g = grype_report([gmatch(CVE_PY, "jinja2", "3.1.2")])
        g["source"]["target"] = {"imageID": IMG2, "manifestDigest": IMG}
        self.assertEqual(self.ingest("grype", g, image=IMG)["status"], "completed")
        self.assertEqual(store.all_findings()[0]["image_id"], IMG)

    def test_unrelated_repo_digest_is_still_a_mismatch(self):
        sbom = syft_sbom(image=IMG2)
        sbom["source"]["metadata"]["repoDigests"] = ["example/app@sha256:" + "c" * 64, "not-a-digest"]
        run = self.ingest("syft", sbom, image=IMG)
        self.assertEqual(run["status"], "identity_mismatch")
        self.assertIsNone(store.get("images", IMG))

    def test_direct_match_records_identity_via_image_id(self):
        run = self.ingest("trivy", trivy_report())
        self.assertEqual(run["identity_via"], "image_id")
        self.assertNotIn("reported_image_id", run)

    def test_report_without_image_id_rejected(self):
        bad = trivy_report()
        bad["Metadata"].pop("ImageID")
        with self.assertRaises(scanners.ReportRejected):
            self.ingest("trivy", bad)

    def test_trivy_and_grype_merge_into_one_finding(self):
        self.ingest("trivy", trivy_report())
        self.ingest("grype", grype_report([gmatch(CVE_PY, "jinja2", "3.1.2", "pkg:pypi/jinja2@3.1.2")]))
        rows = [f for f in store.all_findings() if f["vuln_id"] == CVE_PY]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["scanner_agreement"], ["grype", "trivy"])
        self.assertEqual(rows[0]["severity"], "HIGH")

    def test_tampered_evidence_not_returned(self):
        run = self.ingest("trivy", trivy_report())
        ev = store.get("findings", run["finding_ids"][0])["observations"]["trivy"]["evidence_id"]
        with open(os.path.join(store.base_dir(), "evidence", ev + ".json"), "ab") as fh:
            fh.write(b" ")
        self.assertIsNone(store.read_evidence(ev))


class TestPolicy(unittest.TestCase):
    scope = {"image_id": IMG, "vuln_ids": [CVE_PY], "calls": 0, "max_calls": 5}

    def test_deny_by_default(self):
        self.assertFalse(policy.decide("researcher", "sbom_lookup", {"image_id": IMG}, self.scope)["allow"])
        self.assertFalse(policy.decide("supervisor", "osv_lookup", {"vuln_id": CVE_PY}, self.scope)["allow"])

    def test_only_case_scoped_public_ids(self):
        self.assertTrue(policy.decide("researcher", "osv_lookup", {"vuln_id": CVE_PY}, self.scope)["allow"])
        self.assertFalse(policy.decide("researcher", "osv_lookup", {"vuln_id": "CVE-2099-9999"}, self.scope)["allow"])
        self.assertFalse(policy.decide("researcher", "osv_lookup", {"vuln_id": "nginx:1.25 internal"}, self.scope)["allow"])
        self.assertFalse(policy.decide("container_analyzer", "sbom_lookup", {"image_id": IMG2}, self.scope)["allow"])

    def test_opa_error_fails_closed(self):
        with mock.patch.dict(os.environ, {"OPA_URL": "http://127.0.0.1:9"}):
            d = policy.decide("researcher", "osv_lookup", {"vuln_id": CVE_PY}, self.scope)
        self.assertFalse(d["allow"])
        self.assertEqual(d["engine"], "opa")


class TestInvestigation(Base):
    def run_case(self, osv=None, epss=None):
        osv = osv or (lambda vid: osv_ok(vid) if vid == CVE_PY else {"status": "not_found", "source": "x"})
        epss = epss or (lambda cid: {"status": "ok", "scored": True, "epss": 0.01, "percentile": 0.5, "date": "d"})
        with mock.patch.object(advisories, "osv", side_effect=osv), \
                mock.patch.object(advisories, "epss", side_effect=epss):
            return Investigation(IMG, actor="tester").run()

    def status_of(self, cve):
        f = next(f for f in store.all_findings() if f["vuln_id"] == cve)
        return f["assessment"]["candidate_status"], f["assessment"]

    def test_confirmed_finding_is_affected(self):
        self.ingest("trivy", trivy_report())
        self.ingest("syft", syft_sbom())
        case = self.run_case()
        self.assertEqual(case["stop_reason"], "complete")
        st, a = self.status_of(CVE_PY)
        self.assertEqual(st, "affected")
        self.assertIn("3.1.3", a["action_statement"])
        self.assertEqual(a["reachability"], "unknown")

    def test_unknown_comparator_never_not_affected(self):
        self.ingest("trivy", trivy_report())
        self.ingest("syft", syft_sbom())
        self.run_case()
        st, a = self.status_of(CVE_OS)  # deb package: no reliable comparator
        self.assertNotEqual(st, "not_affected")
        self.assertTrue(any("comparator" in g or "advisory" in g for g in a["gaps"]))

    def test_conflicting_advisory_is_under_investigation(self):
        self.ingest("trivy", trivy_report())
        self.ingest("syft", syft_sbom())
        self.run_case(osv=lambda vid: osv_ok(vid, fixed="3.0.0"))  # advisory says 3.1.2 is not affected
        st, _ = self.status_of(CVE_PY)
        self.assertEqual(st, "under_investigation")

    def test_silent_second_scanner_is_under_investigation(self):
        self.ingest("trivy", trivy_report())
        self.ingest("syft", syft_sbom())
        self.ingest("grype", grype_report([]))  # grype ran on the same image and reported nothing
        self.run_case()
        st, a = self.status_of(CVE_PY)
        self.assertEqual(st, "under_investigation")
        self.assertTrue(any("grype" in c for c in a["conflicts"]))

    def test_component_missing_from_sbom_is_conflict(self):
        self.ingest("trivy", trivy_report())
        self.ingest("syft", syft_sbom(pkgs=(("other", "1.0.0", None),)))
        self.run_case()
        st, _ = self.status_of(CVE_PY)
        self.assertEqual(st, "under_investigation")

    def test_trace_is_hash_chained_and_tamper_evident(self):
        self.ingest("trivy", trivy_report())
        case = self.run_case()
        self.assertTrue(trace.verify(case["trace"])["intact"])
        bad = json.loads(json.dumps(case["trace"]))
        bad[1]["chose"] = "verifier-edited"
        self.assertFalse(trace.verify(bad)["intact"])
        self.assertFalse(trace.verify(case["trace"][:1] + case["trace"][2:])["intact"])

    def test_llm_choice_outside_options_is_refused(self):
        self.ingest("trivy", trivy_report())
        with mock.patch("vulnpipe.graph._llm_choose", return_value=("execute_fix", "go")):
            case = self.run_case()
        self.assertEqual(case["planner_used"], ["rules"])
        self.assertNotIn("execute_fix", {d["chose"] for d in case["decisions"]})

    def test_llm_choice_inside_options_is_used(self):
        self.ingest("trivy", trivy_report())
        with mock.patch("vulnpipe.graph._llm_choose", side_effect=lambda opts, s: (opts[-1], "verify now")):
            case = self.run_case()
        self.assertIn("llm", case["planner_used"])

    def test_no_findings_means_no_invented_work(self):
        self.ingest("trivy", trivy_report(vulns=[]))
        case = self.run_case()
        self.assertEqual(case["stop_reason"], "no_findings")
        self.assertEqual(case["tool_calls"], [])


class TestVex(Base):
    def test_validator_rules(self):
        ok = vex.document([{"vulnerability": {"name": CVE_PY}, "products": [{"@id": "urn:x"}],
                            "status": "affected", "action_statement": "update"}], "t", "ts")
        self.assertTrue(vex.validate(ok)["valid"])
        bad = vex.document([{"vulnerability": {"name": CVE_PY}, "products": [{"@id": "urn:x"}],
                             "status": "not_affected"}], "t", "ts")
        self.assertFalse(vex.validate(bad)["valid"])

    def test_local_image_product_id_is_labelled(self):
        self.assertTrue(vex.product_id({"image_id": IMG}).startswith("urn:cloudshield:local-image:"))

    def test_fix_needs_new_image_scans_and_component_change(self):
        self.ingest("trivy", trivy_report())
        f = next(x for x in store.all_findings() if x["vuln_id"] == CVE_PY)
        self.assertFalse(vex.fix_check(f, IMG, [], [], [])["fixed"])
        self.assertFalse(vex.fix_check(f, IMG2, [], [], [])["fixed"])  # no scan of the new image
        run = self.ingest("trivy", trivy_report(image=IMG2, vulns=[]), image=IMG2)
        same = [{"name": "jinja2", "version": "3.1.2"}]
        self.assertFalse(vex.fix_check(f, IMG2, [run], store.all_findings(), same)["fixed"])
        self.assertFalse(vex.fix_check(f, IMG2, [run], store.all_findings(), None)["fixed"])
        newer = [{"name": "jinja2", "version": "3.1.3"}]
        self.assertTrue(vex.fix_check(f, IMG2, [run], store.all_findings(), newer)["fixed"])


class TestAdvisories(unittest.TestCase):
    def test_private_strings_never_looked_up(self):
        with mock.patch.object(advisories.requests, "get") as get:
            with self.assertRaises(advisories.BadIdentifier):
                advisories.osv("internal-registry/app:latest")
        get.assert_not_called()

    def test_unreachable_source_is_unavailable_not_clean(self):
        tmp = tempfile.TemporaryDirectory()
        store.reset(tmp.name)
        with mock.patch.object(advisories.requests, "get", side_effect=advisories.requests.ConnectionError()):
            self.assertEqual(advisories.osv(CVE_PY)["status"], "unavailable")
            self.assertEqual(advisories.epss(CVE_PY)["status"], "unavailable")
        tmp.cleanup()

    def test_kev_without_cache_is_unavailable(self):
        from agents import intel
        with mock.patch.dict(os.environ, {"KEV_ALLOW_FIXTURE": "0"}), \
                mock.patch.object(intel, "CACHE_PATH", "/nonexistent/kev.json"), \
                mock.patch.object(intel, "refresh_kev_snapshot", side_effect=OSError("offline")):
            intel._loaded.update(path=None, mtime=None, data=None)
            intel._last_refresh["at"] = 0.0
            self.assertEqual(advisories.kev([CVE_PY])["status"], "unavailable")
        intel._loaded.update(path=None, mtime=None, data=None)


class TestApi(Base):
    @classmethod
    def setUpClass(cls):
        from tests.test_hardening import get_app
        cls.client = get_app().test_client()

    def headers(self, user):
        from services import auth_service
        return {"Authorization": "Bearer " + auth_service.generate_token(user, "admin" if user == "admin" else "analyst")}

    def test_requires_sign_in(self):
        self.assertEqual(self.client.get("/api/vuln/findings").status_code, 401)

    def test_unapproved_asset_not_scanned(self):
        store.put("assets", "c" * 64, {"asset_id": "c" * 64, "image_id": IMG, "approved": False})
        r = self.client.post("/api/vuln/scans", headers=self.headers("analyst"), json={"asset_id": "c" * 64})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.get_json()["state"], "not_approved")

    def test_docker_missing_shown_as_such(self):
        with mock.patch.object(runner, "available", return_value=False):
            r = self.client.get("/api/vuln/assets?refresh=1", headers=self.headers("analyst"))
        self.assertEqual(r.get_json()["docker"]["state"], "cli_missing")
        self.assertEqual(r.get_json()["data"], [])

    def test_import_then_export_valid_vex(self):
        h = self.headers("analyst")
        r = self.client.post("/api/vuln/import", headers=h, json={"kind": "trivy", "report": trivy_report()})
        self.assertEqual(r.status_code, 201, r.get_json())
        with mock.patch.object(advisories, "osv", side_effect=lambda v: osv_ok(v)), \
                mock.patch.object(advisories, "epss", return_value={"status": "unavailable"}):
            r = self.client.post("/api/vuln/investigations", headers=h, json={"image_id": IMG})
        self.assertEqual(r.status_code, 201, r.get_json())
        r = self.client.get(f"/api/vuln/vex/export?image_id={IMG}", headers=h).get_json()
        self.assertTrue(r["validation"]["valid"], r["validation"])
        self.assertIn("not reviewed", r["data"]["author"])

    def test_imported_image_is_listed_without_docker(self):
        # Render has no Docker: an image known only from imported reports must still be
        # listed, or the dashboard has no way to open its findings or the agent.
        h = self.headers("analyst")
        self.assertEqual(self.client.get("/api/vuln/images", headers=h).get_json()["data"], [])
        doc = trivy_report()
        doc["Metadata"]["RepoTags"] = ["example/app:1.0"]
        self.client.post("/api/vuln/import", headers=h, json={"kind": "trivy", "report": doc})
        rows = self.client.get("/api/vuln/images", headers=h).get_json()["data"]
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual((r["image_id"], r["label"], r["scanners"], r["provenance"]),
                         (IMG, "example/app:1.0", ["trivy"], ["imported"]))
        self.assertEqual((r["open_findings"], r["severity"]), (2, {"HIGH": 1, "CRITICAL": 1}))
        self.assertIsNotNone(r["last_scan_at"])
        self.assertEqual(self.client.get("/api/vuln/images").status_code, 401)

    def test_image_label_falls_back_to_repo_digest_then_id(self):
        from vulnpipe.api import _image_label
        self.assertEqual(_image_label({"image_id": IMG, "repo_digests": ["python@sha256:" + "c" * 64]}), "python")
        self.assertEqual(_image_label({"image_id": IMG, "repo_tags": ["<none>:<none>"]}), "a" * 12)

    def test_atlas_folds_findings_into_unique_vulns(self):
        h = self.headers("analyst")
        self.assertEqual(self.client.get("/api/vuln/atlas").status_code, 401)
        self.client.post("/api/vuln/import", headers=h, json={"kind": "trivy", "report": trivy_report()})
        self.client.post("/api/vuln/import", headers=h, json={"kind": "trivy", "report": trivy_report(image=IMG2)})
        d = self.client.get("/api/vuln/atlas", headers=h).get_json()["data"]
        t = d["totals"]
        # 2 images x 2 CVEs = 4 findings, but only 2 unique vulnerabilities
        self.assertEqual((t["findings"], t["unique_vulns"], t["images"]), (4, 2, 2))
        v = {x["id"]: x for x in d["vulns"]}
        self.assertEqual((v[CVE_OS]["severity"], v[CVE_OS]["year"], v[CVE_OS]["count"]), ("CRITICAL", 2099, 2))
        self.assertTrue(v[CVE_PY]["fix"])
        self.assertFalse(v[CVE_OS]["fix"])
        self.assertEqual(v[CVE_PY]["images"], sorted([IMG, IMG2]))
        self.assertFalse(v[CVE_PY]["kev"])
        one = self.client.get(f"/api/vuln/atlas?image_id={IMG}", headers=h).get_json()["data"]["totals"]
        self.assertEqual((one["findings"], one["unique_vulns"]), (2, 2))

    def test_remote_scan_validates_image_refs(self):
        from vulnpipe import remote_scan
        self.assertEqual(remote_scan.parse_images("nginx:1.25, python:3.11-slim"), ["nginx:1.25", "python:3.11-slim"])
        self.assertEqual(remote_scan.parse_images(["ghcr.io/org/app@sha256:" + "a" * 64]), ["ghcr.io/org/app@sha256:" + "a" * 64])
        for bad in ["nginx; rm -rf /", "$(id)", "a b", "NGINX:1", "", "x,y,z,w"]:
            with self.assertRaises(ValueError, msg=bad):
                remote_scan.parse_images(bad)

    def test_remote_scan_not_configured_without_token(self):
        h = self.headers("analyst")
        with mock.patch.dict(os.environ, {"GITHUB_DISPATCH_TOKEN": ""}):
            r = self.client.post("/api/vuln/remote-scans", headers=h, json={"images": "nginx:1.25"})
        self.assertEqual(r.status_code, 503)
        self.assertEqual(r.get_json()["state"], "not_configured")
        self.assertEqual(self.client.post("/api/vuln/remote-scans", json={"images": "nginx:1.25"}).status_code, 401)

    def test_remote_scan_dispatches_workflow(self):
        from vulnpipe import api as vapi, remote_scan
        vapi._remote_log.clear()
        ok = mock.Mock(status_code=204)
        with mock.patch.dict(os.environ, {"GITHUB_DISPATCH_TOKEN": "t", "GITHUB_SCAN_REPO": "o/r"}), \
                mock.patch.object(remote_scan.requests, "post", return_value=ok) as post:
            r = self.client.post("/api/vuln/remote-scans", headers=self.headers("analyst"), json={"images": "nginx:1.25"})
        self.assertEqual(r.status_code, 202, r.get_json())
        url = post.call_args.args[0]
        self.assertEqual(url, "https://api.github.com/repos/o/r/actions/workflows/scheduled-scan.yml/dispatches")
        self.assertEqual(post.call_args.kwargs["json"], {"ref": "main", "inputs": {"images": "nginx:1.25"}})
        self.assertEqual(r.get_json()["data"]["images"], ["nginx:1.25"])

    def test_not_affected_review_needs_justification(self):
        h = self.headers("analyst")
        self.client.post("/api/vuln/import", headers=h, json={"kind": "trivy", "report": trivy_report()})
        with mock.patch.object(advisories, "osv", side_effect=lambda v: osv_ok(v)), \
                mock.patch.object(advisories, "epss", return_value={"status": "unavailable"}):
            self.client.post("/api/vuln/investigations", headers=h, json={"image_id": IMG})
        fid = next(f["finding_id"] for f in store.all_findings() if f["vuln_id"] == CVE_PY)
        r = self.client.post(f"/api/vuln/vex/{fid}/review", headers=h, json={"status": "not_affected"})
        self.assertEqual(r.status_code, 403)  # analysts cannot review
        a = self.headers("admin")
        r = self.client.post(f"/api/vuln/vex/{fid}/review", headers=a, json={"status": "not_affected"})
        self.assertEqual(r.status_code, 400)
        r = self.client.post(f"/api/vuln/vex/{fid}/review", headers=a,
                             json={"status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"})
        self.assertEqual(r.get_json()["data"]["reviewer"], "admin")


if __name__ == "__main__":
    unittest.main()
