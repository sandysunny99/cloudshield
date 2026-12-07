"""push_to_render --slim must not change what CloudShield records from a Grype report.

The report below is a synthetic fixture built for this test, not scan output.
"""

import importlib.util
import os
import unittest

from vulnpipe import scanners

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("push_to_render", os.path.join(HERE, "..", "scripts", "push_to_render.py"))
push = importlib.util.module_from_spec(spec)
spec.loader.exec_module(push)

IMG = "sha256:" + "a" * 64
CFG = "sha256:" + "b" * 64


def full_report():
    return {
        "descriptor": {"name": "grype", "version": "0.0.0-test", "db": {"built": "2099-01-01T00:00:00Z"},
                       "configuration": {"long": "x" * 1000}},
        "source": {"type": "image", "target": {"imageID": CFG, "manifestDigest": IMG, "repoDigests": ["x@" + IMG],
                                               "layers": [{"digest": "sha256:" + "c" * 64}]}},
        "matches": [{
            "vulnerability": {"id": "CVE-2099-1001", "severity": "High", "namespace": "debian:distro:debian:12",
                              "dataSource": "https://example.invalid/CVE-2099-1001",
                              "description": "long advisory text " * 50, "cvss": [{"metrics": {}}],
                              "fix": {"versions": ["1.2"], "state": "fixed"}},
            "relatedVulnerabilities": [{"id": "GHSA-2222-3333-4444", "description": "more text"}],
            "matchDetails": [{"searchedBy": {"cpes": ["cpe:2.3:a:x:x:1.1"]}}],
            "artifact": {"name": "libx", "version": "1.1", "purl": "pkg:deb/debian/libx@1.1", "type": "deb",
                         "locations": [{"path": "/var/lib/dpkg/status", "layerID": "sha256:" + "c" * 64}],
                         "cpes": ["cpe:2.3:a:x:x:1.1"]},
        }],
    }


class TestSlimGrype(unittest.TestCase):
    def test_parse_result_unchanged(self):
        full = full_report()
        a, b = scanners.parse_grype(full, IMG), scanners.parse_grype(push.slim_grype(full), IMG)
        self.assertEqual(a, b)
        self.assertIn(IMG, b["aliases"])

    def test_slim_is_smaller_and_drops_text(self):
        full = full_report()
        slim = push.slim_grype(full)
        self.assertNotIn("description", str(slim))
        self.assertLess(len(str(slim)), len(str(full)) / 3)


if __name__ == "__main__":
    unittest.main()
