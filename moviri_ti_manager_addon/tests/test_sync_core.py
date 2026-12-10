import json
import logging
import os
import types
from datetime import datetime, timedelta, timezone

import pytest
import requests

import merge_ti_f5_helper
import merge_ti_paloalto_helper
import ti_sync_core as core

F5 = merge_ti_f5_helper.F5_TARGET_PROFILE
PALOALTO = merge_ti_paloalto_helper.PALOALTO_TARGET_PROFILE
LOGGER = logging.getLogger("test")


def _iso(delta):
    return (datetime.now(timezone.utc) + delta).strftime("%Y-%m-%dT%H:%M:%S.000Z")


PAST, FUTURE = _iso(-timedelta(days=1)), _iso(timedelta(days=365))


def _config(name="sh1", kind="merge_ti_f5"):
    return core.InputConfig.from_stanza(
        f"{kind}://{name}", {"account": "acc", "search_head": "sh", "search_head_port": "8089"}
    )


def _sync(profile, config, writer):
    core._synchronize_target(LOGGER, config, profile, "user", "password", writer)


@pytest.fixture
def seeded(fake_kv, monkeypatch):
    monkeypatch.setattr(core, "KVSTORE_READ_PAGE_SIZE", 2)  # exercise parallel pagination
    fake_kv.data.update({
        "manual_denylist": [
            {"_key": "a", "ip": "8.8.8.8/32", "target": "F5", "expirydate": ""},
            {"_key": "b", "ip": "9.9.9.9/32", "target": "Both (F5+PaloAlto)", "expirydate": PAST},
            {"_key": "c", "ip": "1.1.1.0/24", "expirydate": FUTURE},  # no target -> Both
            {"_key": "d", "ip": "5.5.5.5/32", "target": "Somewhere else"},
        ],
        "manual_allowlist": [{"_key": "e", "ip": "1.1.1.128/25", "expirydate": FUTURE}],
        "denylist_f5": [{"_key": "random-key", "ip": "4.4.4.4/32"}],  # stale, foreign _key
        "allowlist": [{"_key": "zz", "ip": "200.0.0.1/32"}],
    })
    return fake_kv


def test_f5_cycle_applies_expiry_targets_whitelist_and_audit(seeded, event_writer, clean_lookups):
    _sync(F5, _config(), event_writer)

    # 9.9.9.9 expired, 5.5.5.5 unknown target, upper half of 1.1.1.0/24 allowlisted
    assert seeded.ips("denylist_f5") == {"8.8.8.8/32", "1.1.1.0/25"}
    # the stale record is deleted through its real _key
    assert "random-key" not in {r["_key"] for r in seeded.data["denylist_f5"]}
    # allowlist is synced by diff (manual + private ranges), the stale entry is removed
    allow = seeded.ips("allowlist")
    assert "1.1.1.128/25" in allow and "10.0.0.0/8" in allow and "200.0.0.1/32" not in allow
    # one audit event per change
    assert sorted(e.split(" ", 1)[1] for e in event_writer.events) == sorted([
        'action="added", ip="8.8.8.8/32", list_name="denylist_f5"',
        'action="added", ip="1.1.1.0/25", list_name="denylist_f5"',
        'action="removed", ip="4.4.4.4/32", list_name="denylist_f5"',
    ])
    # managed lookup export runs every cycle
    assert seeded.searches and "outputlookup denylist_f5_managedlookup.csv" in seeded.searches[0]
    # every paged read is sorted by _key
    assert all(c[2]["sort"] == "_key" for c in seeded.calls if c[0] == "GET")
    # manual lists split per target on disk
    blacklists = os.path.join(clean_lookups, "blacklists")
    assert open(os.path.join(blacklists, "manual_denylist_f5.csv")).read() == "ip\n8.8.8.8/32\n"
    assert open(os.path.join(blacklists, "manual_denylist_f5_paloalto.csv")).read() == "ip\n1.1.1.0/24\n"


def test_second_cycle_is_skipped_by_tier1(seeded, event_writer):
    _sync(F5, _config(), event_writer)
    before = len(seeded.calls)

    second_writer = type(event_writer)()
    _sync(F5, _config(), second_writer)

    assert second_writer.events == []
    assert not [c for c in seeded.calls[before:] if c[0] == "DELETE" or c[1].endswith("/batch_save")]


def test_state_is_saved_per_input(seeded, event_writer, clean_lookups):
    _sync(F5, _config("sh1"), event_writer)
    _sync(F5, _config("sh2"), event_writer)

    master = sorted(os.listdir(os.path.join(clean_lookups, "master")))
    assert master == ["state_f5_sh1.json", "state_f5_sh2.json"]
    state = json.load(open(os.path.join(clean_lookups, "master", "state_f5_sh1.json")))
    assert set(state) == {"files_meta", "effective_bl_hash", "effective_wl_hash", "last_reconcile_ts"}


def test_failed_push_does_not_save_state(seeded, event_writer, clean_lookups, monkeypatch):
    def broken_apply(self, collection, diff):
        raise requests.ConnectionError("down")

    monkeypatch.setattr(core.SplunkKVStoreClient, "apply_diff", broken_apply)
    with pytest.raises(requests.ConnectionError):
        _sync(F5, _config(), event_writer)

    assert not os.path.exists(os.path.join(clean_lookups, "master", "state_f5_sh1.json"))
    assert event_writer.events == []


def test_paloalto_only_receives_both_target_and_es_detections(seeded, event_writer):
    seeded.data["es_automatic_detection"] = [
        {"_key": "x", "ip": "7.7.7.7/32", "expirydate": 4102444800},  # 2100-01-01
        {"_key": "y", "ip": "6.6.6.6/32", "expirydate": 1000},         # expired epoch
    ]
    _sync(PALOALTO, _config(kind="merge_ti_paloalto"), event_writer)

    assert seeded.ips("denylist_paloalto") == {"1.1.1.0/25", "7.7.7.7/32"}
    assert seeded.searches == []  # no managed lookup export for Palo Alto
    assert "allowlist" in seeded.data and seeded.ips("allowlist") == {"200.0.0.1/32"}  # untouched


def test_audit_write_failures_are_counted_not_raised(seeded, caplog):
    from conftest import EventWriterStub

    with caplog.at_level(logging.ERROR):
        _sync(F5, _config(), EventWriterStub(fail=True))

    # One detailed line per batch (added, removed) instead of one per event, plus a summary each
    assert caplog.text.count("Failed writing event") == 2
    assert "failed=2 written=0" in caplog.text and "failed=1 written=0" in caplog.text


class _Session:
    """requests.Session stand-in returning queued responses / raising queued exceptions."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    def request(self, method, url, **kwargs):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        response = requests.Response()
        response.status_code = outcome
        response._content = b"{}"
        return response


def _client(outcomes):
    client = core.SplunkKVStoreClient(LOGGER, "sh", 8089, "app", "user", "password")
    client.session = _Session(outcomes)
    return client


def test_request_does_not_retry_authentication_errors(no_sleep):
    client = _client([401])
    with pytest.raises(requests.HTTPError):
        client._request("GET", "https://sh/x", operation="test")
    assert client.session.calls == 1 and no_sleep == []


def test_request_retries_transient_errors_with_backoff(no_sleep):
    client = _client([503, requests.ConnectionError(), 200])
    assert client._request("GET", "https://sh/x", operation="test").status_code == 200
    assert client.session.calls == 3 and no_sleep == [2, 4]


def test_request_gives_up_after_max_retries(no_sleep):
    client = _client([500] * core.REQUEST_RETRIES)
    with pytest.raises(requests.HTTPError):
        client._request("GET", "https://sh/x", operation="test")
    assert client.session.calls == core.REQUEST_RETRIES


def test_request_allows_404_when_requested():
    assert _client([404])._request("DELETE", "https://sh/x", operation="t", allow_404=True).status_code == 404


def test_execute_modular_input_isolates_bad_stanzas(monkeypatch, event_writer):
    seen = []
    monkeypatch.setattr(core, "get_account_settings", lambda *a: ("user", "password"))
    monkeypatch.setattr(core, "_synchronize_target", lambda logger, config, *a: seen.append(config.normalized_name))
    inputs = types.SimpleNamespace(
        metadata={"session_key": "key"},
        inputs={
            "merge_ti_f5://bad_port": {"account": "a", "search_head": "sh", "search_head_port": "x"},
            "merge_ti_f5://no_account": {"search_head": "sh"},
            "merge_ti_f5://good": {"account": "a", "search_head": "sh", "search_head_port": "8089"},
        },
    )
    merge_ti_f5_helper.stream_events(inputs, event_writer)
    assert seen == ["good"]


def test_missing_credentials_skip_the_stanza(monkeypatch, event_writer):
    monkeypatch.setattr(core, "get_account_settings", lambda *a: (None, None))
    monkeypatch.setattr(core, "_synchronize_target", lambda *a: pytest.fail("must not sync"))
    inputs = types.SimpleNamespace(
        metadata={"session_key": "key"},
        inputs={"merge_ti_f5://x": {"account": "a", "search_head": "sh"}},
    )
    merge_ti_f5_helper.stream_events(inputs, event_writer)
