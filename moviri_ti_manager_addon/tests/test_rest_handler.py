import os
import types

import pytest

import ti_manager_custom_handler_rh as rh
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler


def _create(clean_lookups, sub_dir, *names):
    folder = os.path.join(clean_lookups, sub_dir)
    os.makedirs(folder, exist_ok=True)
    for name in names:
        open(os.path.join(folder, name), "w").close()
    return folder


def _remove(input_id):
    handler = rh.TiManagerCustomHandler()
    handler.callerArgs = types.SimpleNamespace(id=input_id)
    handler.handleRemove(None)


def test_remove_deletes_feed_csv_and_cache_metadata(clean_lookups):
    folder = _create(clean_lookups, "blacklists", "feed1.csv", ".feed1.meta.json", "other.csv")
    _remove("feed1")
    assert sorted(os.listdir(folder)) == ["other.csv"]


def test_files_are_kept_when_stanza_removal_fails(clean_lookups, monkeypatch):
    folder = _create(clean_lookups, "whitelists", "feed1.csv")
    monkeypatch.setattr(AdminExternalHandler, "fail_remove", True)
    with pytest.raises(RuntimeError):
        _remove("feed1")
    assert os.listdir(folder) == ["feed1.csv"]


def test_path_traversal_is_neutralized(clean_lookups):
    outside = os.path.join(os.path.dirname(clean_lookups), "secret.csv")
    open(outside, "w").close()
    _remove("../secret")
    assert os.path.exists(outside)
    os.remove(outside)
