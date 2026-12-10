"""
Shared fixtures for the moviri_ti_manager_addon unit tests.

The modules in package/bin derive the lookups/ directory from their own location, so the whole
bin/ folder is copied to a temporary directory: tests never touch the real package/lookups.
Splunk-only libraries are replaced by the stubs in _stubs/.
"""
import atexit
import json
import os
import shutil
import sys
import tempfile
import types
import urllib.parse

import pytest

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
_BIN_DIR = os.path.abspath(os.path.join(_TESTS_DIR, "..", "package", "bin"))

_SANDBOX = tempfile.mkdtemp(prefix="ti_manager_tests_")
SANDBOX_BIN = os.path.join(_SANDBOX, "bin")
SANDBOX_LOOKUPS = os.path.join(_SANDBOX, "lookups")
shutil.copytree(_BIN_DIR, SANDBOX_BIN, ignore=shutil.ignore_patterns("__pycache__"))
atexit.register(shutil.rmtree, _SANDBOX, ignore_errors=True)

sys.path.insert(0, SANDBOX_BIN)
sys.path.insert(0, os.path.join(_TESTS_DIR, "_stubs"))


@pytest.fixture(autouse=True)
def clean_lookups():
    """Every test starts with an empty lookups/ directory."""
    shutil.rmtree(SANDBOX_LOOKUPS, ignore_errors=True)
    yield SANDBOX_LOOKUPS


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    """Retry backoff must not slow the suite down; records the requested delays instead."""
    import time

    delays = []
    monkeypatch.setattr(time, "sleep", delays.append)
    return delays


class EventWriterStub:
    def __init__(self, fail=False):
        self.events = []
        self.fail = fail

    def write_event(self, event):
        if self.fail:
            raise OSError("broken pipe")
        self.events.append(event.data)


@pytest.fixture
def event_writer():
    return EventWriterStub()


class FakeKVStore:
    """
    In-memory replacement for SplunkKVStoreClient._request. Implements the subset of the
    KV Store REST API the add-on uses: paged GET (limit/skip/sort/fields), batch_save,
    DELETE with a $in query on _key, and oneshot search jobs.
    """

    def __init__(self, collections=None):
        self.data = {name: [dict(r) for r in rows] for name, rows in (collections or {}).items()}
        self.calls = []
        self.searches = []

    @staticmethod
    def _collection(url):
        return url.split("/storage/collections/data/")[-1].split("?")[0].split("/")[0]

    def request(self, client, method, url, operation, allow_404=False, **kwargs):
        self.calls.append((method, url, kwargs.get("params")))
        response = types.SimpleNamespace(status_code=200, json=lambda: {})

        if "/search/jobs" in url:
            self.searches.append(kwargs["data"]["search"])
            response.json = lambda: {"messages": []}
            return response

        rows = self.data.setdefault(self._collection(url), [])
        if method == "GET":
            params = kwargs["params"]
            ordered = sorted(rows, key=lambda r: r["_key"]) if params.get("sort") == "_key" else rows
            page = ordered[params["skip"]: params["skip"] + params["limit"]]
            fields = params["fields"].split(",")
            response.json = lambda: [{f: r[f] for f in fields if f in r} for r in page]
        elif method == "POST" and url.endswith("/batch_save"):
            for record in kwargs["json"]:
                rows[:] = [r for r in rows if r["_key"] != record["_key"]] + [dict(record)]
        elif method == "DELETE":
            query = json.loads(urllib.parse.unquote(url.split("query=", 1)[1]))
            keys = set(query["_key"]["$in"])
            rows[:] = [r for r in rows if r["_key"] not in keys]
        return response

    def ips(self, collection):
        return {r["ip"] for r in self.data.get(collection, [])}

    def writes(self):
        return [c for c in self.calls if c[0] == "DELETE" or c[1].endswith("/batch_save")]


@pytest.fixture
def fake_kv(monkeypatch):
    import ti_sync_core

    store = FakeKVStore()
    monkeypatch.setattr(
        ti_sync_core.SplunkKVStoreClient,
        "_request",
        lambda client, *args, **kwargs: store.request(client, *args, **kwargs),
    )
    return store
