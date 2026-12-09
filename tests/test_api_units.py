"""API logic that needs no database."""

from datetime import datetime, timezone

import pytest

from secpipe.api import repository as repo
from secpipe.api.auth import ApiKeyStore
from secpipe.api.workflow import InvalidTransition, check_transition


@pytest.mark.parametrize("current,target", [
    ("open", "acknowledged"), ("open", "resolved"), ("open", "false_positive"),
    ("acknowledged", "resolved"), ("acknowledged", "open"), ("resolved", "open"), ("false_positive", "open"),
])
def test_allowed_transitions(current, target):
    check_transition(current, target)


@pytest.mark.parametrize("current,target", [
    ("resolved", "acknowledged"), ("false_positive", "resolved"), ("open", "open"),
])
def test_rejected_transitions(current, target):
    with pytest.raises(InvalidTransition):
        check_transition(current, target)


def test_cursor_round_trip():
    ts = datetime(2026, 12, 3, 7, 15, 2, 123456, tzinfo=timezone.utc)
    assert repo.decode_cursor(repo.encode_cursor(ts, 42)) == (ts, 42)


@pytest.mark.parametrize("bad", ["", "!!!", "bm90LWEtY3Vyc29y"])  # last one is base64 of "not-a-cursor"
def test_bad_cursor(bad):
    with pytest.raises(ValueError):
        repo.decode_cursor(bad)


def test_api_keys():
    store = ApiKeyStore("alice:0123456789abcdef0123, ci-bot:fedcba9876543210fedc")
    assert store.identify("0123456789abcdef0123") == "alice"
    assert store.identify("fedcba9876543210fedc") == "ci-bot"
    assert store.identify("wrong") is None
    assert store.identify(None) is None


@pytest.mark.parametrize("spec", ["alice", "alice:short", ":0123456789abcdef0123"])
def test_api_keys_reject_weak_config(spec):
    with pytest.raises(RuntimeError):
        ApiKeyStore(spec)
