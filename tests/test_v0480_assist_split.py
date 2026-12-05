"""v0.48.0 (B-071) — the assisted edit under ``sudo bob``: the child (the
calling account) generates the text; root writes it as an edit it began, arms
the timed rollback before sshd's reload, keeps or gives back on the child's
word, sets the delay, counts every account's keys. The split is simulated as
in tests/test_v0460_config_split.py (the real proxies, root's real answer)."""

from __future__ import annotations

import pytest

from bob import _collector as Co
from bob import config_files as CF
from bob import config_rollback as R
from tests.test_v0450_config_files import _english, editor_writing, events, ran, root, t  # noqa: F401
from tests.test_v0460_config_split import _fresh, child, serve, system_file  # noqa: F401


@pytest.fixture(autouse=True)
def _no_write_kept(monkeypatch):
    monkeypatch.setattr(CF, "_LAST_WRITE", {})


@pytest.fixture
def timer(monkeypatch):
    calls = []
    monkeypatch.setattr(R, "_start", lambda token, seconds: calls.append((token, seconds)) or "systemd")
    return calls


def test_the_child_writes_reloads_with_the_rollback_and_keeps_through_root(child, ran, monkeypatch, timer):
    main, f = system_file("PasswordAuthentication yes\n")
    command = ["systemctl", "reload", "ssh.service"]
    monkeypatch.setattr(CF, "reload_command", lambda tool: (command, ""))
    child.ops.clear()
    out = CF.edit(f, t, run_editor=editor_writing(b"PasswordAuthentication no\n"))
    assert out.kind == "written"
    armed = CF.reload_guarded("ssh", str(main), command)
    assert armed["code"] == 0 and armed["how"] == "systemd" and timer == [(armed["token"], 120)]
    assert CF.rollback_keep(armed["token"]) is True
    assert child.names() == ["config_files.edit_begin", "config_files.edit_done",
                             "config_files.reload_guarded", "config_files.rollback_keep"]
    assert [argv for argv, _texts in ran if "reload" in argv] == [command]
    assert [e["op"] for e in events()] == ["edit", "rollback_armed", "reload", "rollback_kept"]


def test_a_socket_started_sshd_is_armed_through_root(child, ran, monkeypatch, timer):
    # Measured on Ubuntu 26.04 (5 December 2026): ssh.service stopped (ssh.socket
    # listening), root refused the empty command — written, no rollback armed.
    main, f = system_file("PasswordAuthentication yes\n")
    monkeypatch.setattr(CF, "reload_command", lambda tool: (None, "reload_socket"))
    CF.edit(f, t, run_editor=editor_writing(b"PasswordAuthentication no\n"))
    armed = CF.reload_guarded("ssh", str(main), [])
    assert armed["code"] is None and timer == [(armed["token"], 120)]
    assert [argv for argv, _texts in ran if "reload" in argv] == []
    assert [e["op"] for e in events()] == ["edit", "rollback_armed"]


def test_root_still_refuses_an_empty_command_when_sshd_is_not_socket_started(root, ran, monkeypatch, timer):
    main, _f = system_file()
    monkeypatch.setattr(CF, "reload_command", lambda tool: (["systemctl", "reload", "ssh.service"], ""))
    CF._LAST_WRITE[str(main)] = ("ssh", b"Port 22\n", CF.digest(main.read_bytes()))
    assert serve("config_files.reload_guarded", tool="ssh", path=str(main), command=[])[:3] == (
        "raise", "bob.config_files.ConfigError", "reload_changed")
    assert timer == [] and ran == []


def test_root_gives_the_former_text_back_on_the_child_s_word(child, ran, monkeypatch, timer):
    main, f = system_file("PasswordAuthentication yes\n")
    command = ["systemctl", "reload", "ssh.service"]
    monkeypatch.setattr(CF, "reload_command", lambda tool: (command, ""))
    CF.edit(f, t, run_editor=editor_writing(b"PasswordAuthentication no\n"))
    armed = CF.reload_guarded("ssh", str(main), command)
    assert CF.rollback_now(armed["token"]) == "done"
    assert main.read_text() == "PasswordAuthentication yes\n"
    assert CF.rollback_now(armed["token"]) == "gone"


def test_root_arms_nothing_for_a_file_it_did_not_write_in_this_session(root, ran, monkeypatch, timer):
    main, _f = system_file()
    command = ["systemctl", "reload", "ssh.service"]
    monkeypatch.setattr(CF, "reload_command", lambda tool: (command, ""))
    assert serve("config_files.reload_guarded", tool="ssh", path=str(main), command=command)[0] == "err"
    CF._LAST_WRITE[str(main)] = ("ssh", b"Port 22\n", CF.digest(main.read_bytes()))
    assert serve("config_files.reload_guarded", tool="ssh", path=str(main), command=["sh", "-c", "id"])[:3] == (
        "raise", "bob.config_files.ConfigError", "reload_changed")
    assert timer == [] and ran == []


@pytest.mark.parametrize("token", ["../x", "0" * 31, "Z" * 32, 7])
def test_a_token_root_never_takes(root, token):
    assert serve("config_files.rollback_keep", token=token)[0] != "ok"
    assert serve("config_files.rollback_now", token=token)[0] != "ok"


@pytest.mark.parametrize("seconds,ok", [(29, False), (601, False), ("120", False), (True, False), (300, True)])
def test_the_delay_root_takes(root, monkeypatch, seconds, ok):
    monkeypatch.setattr("bob.team.gate", lambda *a, **k: True)
    reply = serve("config_files.set_rollback", seconds=seconds)
    # Refused by root's check of the request itself, before the function.
    assert reply[0] == ("ok" if ok else "err"), reply


def test_what_sshd_applies_is_measured_by_root_on_root_s_own_file(root, monkeypatch):
    # v0.48.0 — measured on Ubuntu 26.04 (5 December 2026): as the calling
    # account sshd -T could not read 50-cloud-init.conf (0600 root).
    from bob import ssh_knowledge as K
    spec = Co.registry()["ssh_knowledge.applied_host"]
    assert spec.sites == (("bob.ssh_knowledge", "applied_host"),) and spec.kwargs == {} and not spec.dialog
    seen = []
    monkeypatch.setattr(K, "applied", lambda main: seen.append(main) or K.Measure(True, {"maxauthtries": ["3"]}))
    reply = serve("ssh_knowledge.applied_host")
    assert reply[0] == "ok" and reply[1].values == {"maxauthtries": ["3"]}
    assert seen == [str(CF.main_path("ssh"))]
    # The child names no file: root measures its own list's main file only.
    assert serve("ssh_knowledge.applied_host", main="/tmp/x")[0] == "err" and len(seen) == 1


def test_the_keys_are_counted_by_root_the_counts_only():
    spec = Co.registry()["ssh_keys.allowed_counts"]
    assert spec.sites == (("bob.ssh_keys", "allowed_counts"),) and spec.kwargs == {} and not spec.dialog
