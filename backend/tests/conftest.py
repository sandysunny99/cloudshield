"""Keep tests off the network and off the real KEV cache.

The KEV cache path points at an empty temp folder, and the KEV module's HTTP
client refuses every call unless a test patches it itself.
"""

import os
import tempfile

import pytest

os.environ["KEV_CACHE_PATH"] = os.path.join(tempfile.mkdtemp(prefix="kev-test-"), "kev_cache.json")


@pytest.fixture(autouse=True)
def _no_kev_network(monkeypatch):
    from agents import intel

    def refuse(*a, **k):
        raise intel.requests.ConnectionError("network disabled in tests")
    monkeypatch.setattr(intel.requests, "get", refuse)
    intel._last_refresh.update(at=0.0, error=None)
    yield
