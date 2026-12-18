"""v0.55.0 — B-107: root writes a system file from the screens only for a full-sudo account.

Measured on a real Mint (18 December 2026, ~/.cache/bob-fieldtest/b107/): an
account whose only sudo rule was ``bob``, no team declared, drove
``--manage-config`` to have root write ``/etc/bash.bashrc`` with text it chose
— root runs it at its next interactive shell. SECURITY.md said granting
``sudo bob`` alone no longer grants a way to run commands as root.

The two served writes of a system file's content — ``edit_begin`` (an edit)
and ``restore_asked`` (a kept copy put back) — now refuse unless the account
root measures may run everything as root (``team.full_sudo`` is True), as a
native sysctl fix already did (``fixes.apply_native_for_caller``). Unreadable
rules (None) refuse too: a write is not made on a guess. These ops are reached
only from the split's child, so an invoker always exists; a true root login
writes through ``edit`` direct, which is not gated here.

Nothing reads the host: the invoker and the sudo verdict are seams.
"""

from __future__ import annotations

import os
import stat

import pytest

from bob import config_files as CF
from bob import i18n
from tests.test_v0450_config_files import (  # noqa: F401 — fixtures
    _english, editor_writing, ran, root, ssh_main, t,
)


@pytest.fixture(autouse=True)
def _invoker(monkeypatch):
    """A limited account behind sudo by default; each test says the verdict."""
    monkeypatch.setattr("bob.sysinfo.invoking_user_name", lambda: "lea")
    monkeypatch.setattr("bob.team.full_sudo", lambda account, **k: False)


def _full(monkeypatch, verdict=True):
    monkeypatch.setattr("bob.team.full_sudo", lambda account, **k: verdict)


# --- edit_begin -------------------------------------------------------------------------------------

def test_a_limited_account_is_refused_before_the_edit_begins(root, monkeypatch):
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.edit_begin("ssh", str(main), t)
    assert exc.value.key == "needs_full_sudo"
    assert exc.value.vars["account"] == "lea"
    assert CF._PENDING == {}          # no edit opened


def test_unreadable_rules_refuse_too(root, monkeypatch):
    _full(monkeypatch, None)          # sudo -l could not be read
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.edit_begin("ssh", str(main), t)
    # v0.55.0 (B-111) — refused, but as "try again", not "you may not": None is
    # a transient read failure, not a verdict that the account is limited.
    assert exc.value.key == "sudo_rules_unreadable"
    assert exc.value.vars["account"] == "lea"


def test_an_invoker_root_cannot_name_is_refused(root, monkeypatch):
    monkeypatch.setattr("bob.sysinfo.invoking_user_name", lambda: "")
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.edit_begin("ssh", str(main), t)
    assert exc.value.key == "needs_full_sudo" and exc.value.vars["account"] == "?"


def test_a_full_sudo_account_begins_the_edit(root, monkeypatch):
    _full(monkeypatch)
    main = ssh_main(root, "Port 22\n")
    begun = CF.edit_begin("ssh", str(main), t)
    assert begun is not None and "token" in begun and begun["token"] in CF._PENDING


def test_the_privilege_is_checked_after_the_path(root, monkeypatch):
    """safe_path refuses first — the gate does not change that order."""
    monkeypatch.setattr(CF, "safe_path", lambda p: False)
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.edit_begin("ssh", str(main), t)
    assert exc.value.key == "unsafe_path"


# --- restore_asked ----------------------------------------------------------------------------------

def test_a_limited_account_cannot_restore_a_copy(root, monkeypatch):
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.restore_asked("ssh", str(main), "whatever", t)
    assert exc.value.key == "needs_full_sudo"


# --- the message ------------------------------------------------------------------------------------

@pytest.mark.parametrize("lang", ["en", "fr"])
def test_the_refusal_has_a_text_in_both_locales(lang):
    i18n.init(lang)
    msg = i18n.t("config_files.err.needs_full_sudo", account="lea", tool="sudo")
    assert not msg.startswith("[") and "lea" in msg


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_the_unreadable_message_differs_and_has_a_text(lang):
    """v0.55.0 (B-111) — the two refusals read differently, so a full-sudo
    administrator is not told it lacks a right it has."""
    i18n.init(lang)
    limited = i18n.t("config_files.err.needs_full_sudo", account="lea", tool="sudo")
    unread = i18n.t("config_files.err.sudo_rules_unreadable", account="lea", tool="sudo")
    assert not unread.startswith("[") and "lea" in unread
    assert unread != limited


# --- a true root administrator (no split) is not gated ----------------------------------------------

def test_a_direct_root_edit_is_not_gated(root, ran, monkeypatch):
    """A real root login edits through ``edit`` — no invoker, the editor runs
    here; the gate lives in the served path only, so this still writes."""
    monkeypatch.setattr("bob.sysinfo.invoking_user_name", lambda: "")
    monkeypatch.setattr("bob.team.full_sudo", lambda account, **k: False)
    monkeypatch.setattr(CF, "_in_child", lambda: False)
    main = ssh_main(root, "Port 22\n")
    f = next(fl for fl in CF.files("ssh") if fl.path == main)
    out = CF.edit(f, t, run_editor=editor_writing(b"Port 2222\n"))
    assert out.kind == "written" and main.read_text() == "Port 2222\n"
