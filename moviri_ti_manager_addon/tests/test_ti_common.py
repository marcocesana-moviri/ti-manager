import logging
import os
import types

import pytest
import requests

import ti_common


def _http_error(status, headers=None, body=b"x"):
    response = requests.Response()
    response.status_code = status
    response.headers.update(headers or {})
    response._content = body
    return requests.HTTPError(response=response)


@pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504])
def test_transient_http_errors_are_retryable(status):
    assert ti_common.is_retryable(_http_error(status))


@pytest.mark.parametrize("status", [400, 401, 403, 404, 409])
def test_client_errors_are_not_retried(status):
    assert not ti_common.is_retryable(_http_error(status))


def test_network_errors_are_retryable_but_url_errors_are_not():
    assert ti_common.is_retryable(requests.ConnectionError())
    assert ti_common.is_retryable(requests.ReadTimeout())
    assert not ti_common.is_retryable(requests.exceptions.InvalidURL())


def test_retry_after_is_capped_and_ignored_when_not_numeric():
    assert ti_common.retry_after_seconds(_http_error(429, {"Retry-After": "7"})) == 7
    assert ti_common.retry_after_seconds(_http_error(429, {"Retry-After": "9999"})) == 60
    assert ti_common.retry_after_seconds(_http_error(503, {"Retry-After": "Wed, 21 Oct"})) is None
    assert ti_common.retry_after_seconds(requests.ConnectionError()) is None


def test_describe_http_error_truncates_long_bodies():
    detail = ti_common.describe_http_error(_http_error(500, body=b"y" * 5000))
    assert "status=500" in detail and detail.endswith("...[truncated]'")
    assert ti_common.describe_http_error(requests.ConnectionError()) == ""


def test_render_ip_csv():
    assert ti_common.render_ip_csv([]) == "ip\n"
    assert ti_common.render_ip_csv(["1.2.3.4/32", "10.0.0.0/8"]) == "ip\n1.2.3.4/32\n10.0.0.0/8\n"


def test_atomic_write_if_changed_preserves_mtime_when_identical(tmp_path):
    target = str(tmp_path / "list.csv")
    assert ti_common.atomic_write_if_changed(target, "ip\n1.2.3.4/32\n")
    os.utime(target, ns=(1, 1))

    assert not ti_common.atomic_write_if_changed(target, "ip\n1.2.3.4/32\n")
    assert os.stat(target).st_mtime_ns == 1

    assert ti_common.atomic_write_if_changed(target, "ip\n")
    assert open(target).read() == "ip\n"
    assert [p.name for p in tmp_path.iterdir()] == ["list.csv"]  # no temp files left behind


def test_normalize_input_name():
    assert ti_common.normalize_input_name("merge_ti_f5://sh1") == "sh1"
    assert ti_common.normalize_input_name("plain") == "plain"


def test_run_stanzas_isolates_failures(caplog):
    inputs = types.SimpleNamespace(
        metadata={"session_key": "key"},
        inputs={"kind://bad": {"value": "boom"}, "kind://good": {"value": "ok"}},
    )
    processed = []

    def parse(raw_name, stanza):
        if stanza["value"] == "boom":
            raise ValueError("invalid stanza")
        return raw_name

    with caplog.at_level(logging.ERROR):
        ti_common.run_stanzas(inputs, "TEST", parse, lambda logger, cfg, key: processed.append((cfg, key)))

    assert processed == [("kind://good", "key")]
    assert "Unhandled exception input=bad" in caplog.text
