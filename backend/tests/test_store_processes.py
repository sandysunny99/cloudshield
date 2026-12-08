"""The JSON store is shared by several gunicorn worker processes.

Each test uses a temporary folder and synthetic keys only.
"""

import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

from vulnpipe import store

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

WRITER = textwrap.dedent("""
    import sys
    sys.path.insert(0, {backend!r})
    from vulnpipe import store
    store.reset({folder!r})
    for i in range({n}):
        store.put("cases", "{prefix}-%d" % i, {{"i": i}})
""")


def run_writer(folder, prefix, n):
    code = WRITER.format(backend=BACKEND, folder=folder, prefix=prefix, n=n)
    return subprocess.Popen([sys.executable, "-c", code])


class TestStoreAcrossProcesses(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        store.reset(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_sees_writes_from_another_process(self):
        store.put("cases", "mine", {"v": 1})
        self.assertEqual(run_writer(self.tmp.name, "other", 3).wait(timeout=60), 0)
        self.assertEqual(store.get("cases", "other-2"), {"i": 2})
        self.assertEqual(store.get("cases", "mine"), {"v": 1})

    @unittest.skipIf(store.fcntl is None, "needs fcntl file locks")
    def test_concurrent_writers_lose_nothing(self):
        procs = [run_writer(self.tmp.name, p, 40) for p in ("a", "b", "c")]
        for p in procs:
            self.assertEqual(p.wait(timeout=120), 0)
        keys = {f"{p}-{i}" for p in "abc" for i in range(40)}
        got = {k for k in keys if store.get("cases", k) is not None}
        self.assertEqual(got, keys)

    @unittest.skipIf(store.backend() == "sql", "counts JSON-file saves")
    def test_batch_saves_once(self):
        calls = []
        real = store._save
        store._save = lambda: (calls.append(1), real())
        try:
            with store.batch():
                for i in range(20):
                    store.put("cases", f"k{i}", {"i": i})
            store.put("cases", "single", {})
        finally:
            store._save = real
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(store.all_items("cases")), 21)


if __name__ == "__main__":
    unittest.main()
