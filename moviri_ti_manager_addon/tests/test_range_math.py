from datetime import datetime, timezone

import pytest

import ti_sync_core as core


def _r(cidr):
    _, start, end = core.parse_network_to_range(cidr)
    return start, end


def test_parse_network_to_range_handles_ipv4_ipv6_and_invalid():
    assert core.parse_network_to_range("10.0.0.1") == (4, 167772161, 167772161)
    assert core.parse_network_to_range("10.0.0.0/30") == (4, 167772160, 167772163)
    assert core.parse_network_to_range("10.0.0.5/30") == (4, 167772164, 167772167)  # host bits masked
    assert core.parse_network_to_range("2001:db8::/127")[0] == 6
    assert core.parse_network_to_range("not-an-ip") is None


def test_merge_ranges_fuses_overlapping_and_adjacent():
    assert core._merge_ranges([(10, 20), (1, 5), (6, 8), (15, 30), (40, 41)]) == [(1, 8), (10, 30), (40, 41)]
    assert core._merge_ranges([]) == []


def test_subtract_ranges_splits_blacklist_around_whitelist():
    assert core._subtract_ranges([(0, 100)], [(10, 20), (50, 60)]) == [(0, 9), (21, 49), (61, 100)]
    assert core._subtract_ranges([(0, 10), (20, 30)], [(5, 25)]) == [(0, 4), (26, 30)]
    assert core._subtract_ranges([(0, 10)], [(0, 10)]) == []
    assert core._subtract_ranges([(0, 10)], []) == [(0, 10)]


def test_whitelisted_host_is_carved_out_of_a_blocked_subnet():
    # Example from the README: allow 198.51.100.10 inside a blocked /24
    filtered = core._subtract_ranges([_r("198.51.100.0/24")], [_r("198.51.100.10/32")])
    assert core._ranges_to_cidr_set(filtered, []) == {
        "198.51.100.0/29", "198.51.100.8/31", "198.51.100.11/32", "198.51.100.12/30",
        "198.51.100.16/28", "198.51.100.32/27", "198.51.100.64/26", "198.51.100.128/25",
    }


def test_compute_effective_networks_reads_csvs_and_always_allows_private_ranges(tmp_path, caplog):
    bl = tmp_path / "bl.csv"
    bl.write_text("﻿ip\n8.8.8.8\n10.1.2.3/32\nnot-an-ip\n2001:db8::1\n1.1.1.0/24,extra\n", encoding="utf-8")
    wl = tmp_path / "wl.csv"
    wl.write_text("ip_address\n1.1.1.128/25\n", encoding="utf-8")

    blacklist, whitelist = core.compute_effective_networks(
        core.logging.getLogger("test"), [str(bl)], [str(wl)]
    )

    assert blacklist == {"8.8.8.8/32", "2001:db8::1/128", "1.1.1.0/25"}  # 10.x is private
    assert {"1.1.1.128/25", "10.0.0.0/8", "192.168.0.0/16"} <= whitelist


@pytest.mark.parametrize(
    "raw, expected",
    [
        (None, None),
        ("", None),
        (0, None),
        ("0", None),
        (1700000000, 1700000000.0),
        ("1700000000.5", 1700000000.5),
        ("2026-01-01T00:00:00.000Z", datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()),
        ("2026-01-01T00:00:00", datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()),
        ("2026-01-01T02:00:00+02:00", datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()),
    ],
)
def test_parse_expiry_epoch(raw, expected):
    assert core._parse_expiry_epoch(raw) == expected


def test_parse_expiry_epoch_rejects_garbage():
    with pytest.raises(core.UnparseableExpiry):
        core._parse_expiry_epoch("next tuesday")


def test_audit_event_timestamps_advance_per_bucket(monkeypatch):
    monkeypatch.setattr(core, "EVENTS_PER_SECOND_BUCKET", 2)
    events = list(core._generate_audit_events(["a", "b", "c"], "added", "denylist_f5"))
    assert events[0].endswith('action="added", ip="a", list_name="denylist_f5"')
    stamps = [e.split(" ")[0] for e in events]
    assert stamps[0] == stamps[1] != stamps[2]
