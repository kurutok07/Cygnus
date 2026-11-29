"""The action allow-list is the boundary between an LLM suggestion and root."""
from __future__ import annotations

import pytest

from app.actions.registry import DESTRUCTIVE, REGISTRY, validate


def test_unknown_action_rejected():
    with pytest.raises(ValueError):
        validate("rm_rf_slash", {})


def test_no_action_accepts_a_command_string():
    """If any action grew a 'command' or 'shell' parameter, that is the hole."""
    for action in REGISTRY.values():
        names = {p.name for p in action.params}
        assert not (names & {"command", "cmd", "shell", "script", "exec"}), action.id


def test_path_traversal_rejected():
    with pytest.raises(ValueError):
        validate("hash_file", {"path": "/var/www/../../etc/shadow"})


def test_shell_metacharacters_rejected():
    for bad in ["/tmp/a;rm -rf /", "/tmp/a|nc", "/tmp/a`id`", "/tmp/a$(id)", "/tmp/a\nb"]:
        with pytest.raises(ValueError):
            validate("hash_file", {"path": bad})


def test_relative_path_rejected():
    with pytest.raises(ValueError):
        validate("hash_file", {"path": "etc/passwd"})


def test_missing_and_extra_params_rejected():
    with pytest.raises(ValueError):
        validate("kill_process", {})
    with pytest.raises(ValueError):
        validate("kill_process", {"pid": 1, "signal": 9})


def test_pid_must_be_positive_int():
    for bad in [0, -1, "1", True, 1.5]:
        with pytest.raises(ValueError):
            validate("kill_process", {"pid": bad})


def test_destructive_set_is_small_and_known():
    assert set(DESTRUCTIVE) == {"kill_process", "quarantine_file", "disable_cron_entry"}
