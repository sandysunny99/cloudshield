"""The SQL backend of the vulnerability store, run against a temporary SQLite file.

Synthetic keys and bytes only. On Render the same code runs against Postgres.
"""

import hashlib
import os
import shutil
import tempfile
import unittest
from unittest import mock

from vulnpipe import store


class TestSqlStore(unittest.TestCase):
    URL = "sqlite:///{dir}/vp.db"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"VULNPIPE_DATABASE_URL": self.URL})
        self.env.start()
        store.reset(self.tmp)
        self._drop()
        store.reset(self.tmp)

    def _drop(self):
        engine, items, ev = store._sql()
        items.metadata.drop_all(engine)

    def tearDown(self):
        self._drop()
        store.reset(self.tmp)
        self.env.stop()
        store.reset(tempfile.mkdtemp())
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_backend_is_sql(self):
        self.assertEqual(store.backend(), "sql")

    def test_put_get_all(self):
        store.put("cases", "b", {"n": 2})
        store.put("cases", "a", {"n": 1})
        store.put("cases", "a", {"n": 3})
        self.assertEqual(store.get("cases", "a"), {"n": 3})
        self.assertEqual(store.all_items("cases"), [{"n": 3}, {"n": 2}])
        self.assertIsNone(store.get("cases", "missing"))

    def test_survives_restart(self):
        store.put("findings", "f1", {"vuln_id": "CVE-2099-1"})
        store.reset(self.tmp)  # drops the engine, as a new process would start
        self.assertEqual(store.get("findings", "f1"), {"vuln_id": "CVE-2099-1"})

    def test_batch_is_one_transaction(self):
        with self.assertRaises(RuntimeError):
            with store.batch():
                store.put("cases", "x", {})
                raise RuntimeError("stop")
        self.assertIsNone(store.get("cases", "x"))
        with store.batch():
            store.put("cases", "y", {})
            self.assertEqual(store.get("cases", "y"), {})
        self.assertEqual(store.get("cases", "y"), {})

    def test_evidence_read_back_from_database(self):
        raw = b'{"synthetic": true}'
        rec = store.save_evidence(raw, "vuln_report", "trivy", "0", "sha256:" + "a" * 64, "imported")
        os.remove(os.path.join(self.tmp, "evidence", rec["evidence_id"] + ".json"))  # a fresh disk
        self.assertEqual(store.read_evidence(rec["evidence_id"]), raw)
        path = store.evidence_path(rec["evidence_id"])
        with open(path, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), rec["evidence_id"])

    def test_postgres_urls_get_the_psycopg_driver(self):
        with mock.patch.dict(os.environ, {"VULNPIPE_DATABASE_URL": "postgres://u:p@h/db"}):
            self.assertEqual(store.database_url(), "postgresql+psycopg://u:p@h/db")
        with mock.patch.dict(os.environ, {"VULNPIPE_DATABASE_URL": "", "DATABASE_URL": "sqlite:///:memory:"}):
            self.assertEqual(store.database_url(), "")


@unittest.skipUnless(os.environ.get("VULNPIPE_TEST_PG_URL"), "set VULNPIPE_TEST_PG_URL to run against Postgres")
class TestPostgresStore(TestSqlStore):
    """The same tests on a real Postgres (CI starts one). The tables are dropped around each test."""
    URL = os.environ.get("VULNPIPE_TEST_PG_URL", "")


if __name__ == "__main__":
    unittest.main()
