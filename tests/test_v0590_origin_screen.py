"""v0.59.0 (B-125, lot 3) — the origin panel in --manage-config.

``o`` on a system file opens how it compares to what its package shipped, with
``r`` to restore that original. The engine is tested in
test_v0590_origin_restore.py; here we drive the screen with fake keys and seam
``origin_view``/``restore_origin`` to hold what the panel shows and that ``r``
only appears, and only writes, when a restorable drift was found.
"""

from __future__ import annotations

import sys

import pytest

from bob import config_files as C
from bob import i18n
from bob.tui import config as screen
from tests.test_v0450_config_screen import _english, editor, ran, run, sshd, t  # noqa: F401
from tests.test_v0450_masters_screen import ENTER, ESC


def _view(**kw):
    base = dict(state="pristine", manager="dpkg", package="openssh-server",
                source="", detail="", diff=[], available=False)
    base.update(kw)
    return C.OriginView(**base)


def test_o_shows_the_drift_against_the_package_and_restores(ran, monkeypatch):
    monkeypatch.setattr(C, "origin_view", lambda f: _view(
        state="drifted", source="deb-cache",
        detail="/var/cache/apt/archives/openssh-server_1_amd64.deb",
        diff=["--- the .deb apt has cached", "+++ /etc/ssh/sshd_config",
              "-Port 22", "+Port 2222"], available=True))
    calls = []
    monkeypatch.setattr(C, "restore_origin",
                        lambda tool, path, tt, **kw: calls.append((tool, path)) or C.Outcome("written"))
    scr = run("1", "1", ENTER, "o", "r", "y", ESC, ESC, ESC, ESC, "q")
    panel = next(f for f in scr.frames if "Differs from what the package shipped" in f)
    assert "openssh-server" in panel
    assert "the .deb apt has cached" in panel          # the source line (translated code)
    assert "-Port 22" in panel and "+Port 2222" in panel
    assert "r restore copy" in panel                   # restore offered
    assert calls and calls[0][0] == "ssh"              # r + y went through to the write


def test_o_on_a_pristine_file_offers_no_restore(ran, monkeypatch):
    monkeypatch.setattr(C, "origin_view", lambda f: _view(state="pristine"))
    scr = run("1", "1", ENTER, "o", ESC, ESC, ESC, ESC, "q")
    panel = next(f for f in scr.frames if "Matches what the package shipped" in f)
    assert "restore copy" not in panel                 # nothing to restore


def test_o_on_an_unowned_file_says_so(ran, monkeypatch):
    monkeypatch.setattr(C, "origin_view", lambda f: _view(state="unowned"))
    scr = run("1", "1", ENTER, "o", ESC, ESC, ESC, ESC, "q")
    assert any("No package owns this file." in f for f in scr.frames)


def test_a_drift_with_no_offline_original_is_not_restorable(ran, monkeypatch):
    monkeypatch.setattr(C, "origin_view", lambda f: _view(state="drifted", available=False))
    scr = run("1", "1", ENTER, "o", ESC, ESC, ESC, ESC, "q")
    panel = next(f for f in scr.frames if "nothing to restore to" in f)
    assert "restore copy" not in panel


def test_the_file_view_offers_the_package_original_key(ran):
    scr = run("1", "1", ENTER, ESC, ESC, ESC, "q")
    assert any("o package original" in f for f in scr.frames)
