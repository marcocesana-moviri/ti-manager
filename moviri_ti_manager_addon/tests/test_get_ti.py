import json
import logging
import os
import re
import types

import pytest
import requests

import get_ti_helper as feed

LOGGER = logging.getLogger("test")
IP_REGEX = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?")


class _Response:
    def __init__(self, lines=(), status=200, headers=None):
        self.lines = [l.encode() if isinstance(l, str) else l for l in lines]
        self.status_code = status
        self.headers = headers or {}
        self.text = "error body"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)

    def iter_lines(self):
        return iter(self.lines)


@pytest.fixture
def http(monkeypatch):
    """Queue of responses/exceptions served to requests.get, plus the captured request headers."""
    state = types.SimpleNamespace(queue=[], headers=[])

    def fake_get(url, headers=None, **kwargs):
        state.headers.append(headers)
        outcome = state.queue.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(feed.requests, "get", fake_get)
    return state


def _download(cache=None):
    return feed._download_and_parse_feed(LOGGER, "https://feed", IP_REGEX, cache or {})


def test_parses_normalizes_and_deduplicates(http):
    http.queue.append(_Response(["# header", "", "1.2.3.4", "5.6.7.0/24 ; SBL1", "1.2.3.4", "999.1.1.1", "junk"]))
    result = _download()
    assert result.status == feed.STATUS_UPDATED
    assert result.ips == ["1.2.3.4/32", "5.6.7.0/24"]


def test_non_empty_feed_without_valid_ips_is_rejected(http):
    http.queue.append(_Response(["<html>", "Service unavailable"]))
    assert _download().status == feed.STATUS_FAILED


def test_truly_empty_feed_is_accepted(http):
    http.queue.append(_Response(["# nothing today"]))
    result = _download()
    assert result.status == feed.STATUS_UPDATED and result.ips == []


def test_conditional_request_and_304(http):
    http.queue.append(_Response(status=304))
    assert _download({"etag": '"abc"', "last_modified": "Mon"}).status == feed.STATUS_NOT_MODIFIED
    assert http.headers[0]["If-None-Match"] == '"abc"'
    assert http.headers[0]["If-Modified-Since"] == "Mon"


def test_client_error_is_not_retried(http, no_sleep):
    http.queue.append(_Response(status=404))
    assert _download().status == feed.STATUS_FAILED
    assert no_sleep == []


def test_transient_error_is_retried(http, no_sleep):
    http.queue.extend([requests.ConnectionError(), _Response(["1.2.3.4"])])
    assert _download().ips == ["1.2.3.4/32"]
    assert no_sleep == [feed.RETRY_BACKOFF_SECONDS]


@pytest.mark.parametrize(
    "pattern, line, expected",
    [
        (r"\d+\.\d+\.\d+\.\d+", "ip=1.2.3.4 seen", "1.2.3.4"),                    # no groups
        (r"(\d+\.\d+\.\d+\.\d+)", "x 1.2.3.4", "1.2.3.4"),                         # IP group
        (r"(\d+\.\d+\.\d+\.\d+)/(\d+)", "1.2.3.0/24", "1.2.3.0/24"),               # IP + prefix
        (r"(\d+\.\d+\.\d+\.\d+)(?:/(\d+))?", "1.2.3.4", "1.2.3.4"),                # optional prefix
    ],
)
def test_regex_group_semantics(pattern, line, expected):
    assert feed._extract_candidate_from_match(re.search(pattern, line)) == expected


def test_process_writes_csv_and_cache_metadata(http, clean_lookups):
    config = feed.FeedInputConfig.from_stanza(
        "get_ti://feed1", {"ti_url": "https://feed", "ti_matching_regex": IP_REGEX.pattern, "list_type": "whitelist"}
    )
    http.queue.append(_Response(["10.0.0.1", "8.8.8.8"], headers={"ETag": '"v1"'}))
    feed._run_feed_input(LOGGER, config, "key")

    folder = os.path.join(clean_lookups, "whitelists")
    assert open(os.path.join(folder, "feed1.csv")).read() == "ip\n10.0.0.1/32\n8.8.8.8/32\n"
    assert json.load(open(os.path.join(folder, ".feed1.meta.json")))["etag"] == '"v1"'


def test_rejected_feed_keeps_previous_csv(http, clean_lookups):
    config = feed.FeedInputConfig.from_stanza("get_ti://feed1", {"ti_url": "https://feed", "ti_matching_regex": IP_REGEX.pattern})
    http.queue.extend([_Response(["1.2.3.4"]), _Response(["<html>error</html>"])])
    feed._run_feed_input(LOGGER, config, "key")
    feed._run_feed_input(LOGGER, config, "key")
    assert open(os.path.join(clean_lookups, "blacklists", "feed1.csv")).read() == "ip\n1.2.3.4/32\n"


def test_invalid_regex_is_logged_not_raised(caplog):
    config = feed.FeedInputConfig.from_stanza("get_ti://feed1", {"ti_url": "https://feed", "ti_matching_regex": "("})
    with caplog.at_level(logging.ERROR):
        feed._run_feed_input(LOGGER, config, "key")
    assert "Invalid regex pattern" in caplog.text


def _definition(name, regex):
    return types.SimpleNamespace(metadata={"name": name}, parameters={"ti_matching_regex": regex})


def test_validate_input_accepts_valid_configuration():
    feed.validate_input(_definition("my_feed", r"(\d+)"))


@pytest.mark.parametrize(
    "name, regex",
    [("manual_denylist_f5", r"(\d+)"), ("ES_AUTOMATIC_DETECTION", r"(\d+)"), ("my_feed", "(")],
)
def test_validate_input_rejects_reserved_names_and_bad_regex(name, regex):
    with pytest.raises(ValueError):
        feed.validate_input(_definition(name, regex))
