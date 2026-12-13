"""0.52.0 — --manage-services says what it is reading instead of a black screen.

Asked by the user (13 December 2026): the list opened on about five seconds of
a black screen. Measured the same day on the user's machine (343 units):
systemctl list-unit-files and list-units 1.2 s, systemctl show of each unit's
file 1.5 s, dpkg-query 2.3 s. Each step is now drawn before it runs, named by
its command.

The fake screen keeps a frame only when a key is read, and the loading screen
reads none: what it shows is taken from the screen at the moment each command
runs — the proof that it was drawn before the wait, not after.
"""

from __future__ import annotations

import pytest

from bob import i18n
from bob import service_control as S
from bob.tui import services as screen
from tests.test_v0450_masters_screen import ENTER, ESC, _Screen, keys
from tests.test_v0510_services import _english, host  # noqa: F401 — fixtures


def _seen_while(host, scr):
    """The screen as it stood when each command ran, keyed by the command's
    first words."""
    seen: "dict[str, str]" = {}
    inner = host.run

    def run(argv, timeout=30):
        key = " ".join(argv[:2]) + (" -p files" if "Id,FragmentPath,SourcePath,LoadState" in argv else "")
        seen.setdefault(key, "\n".join(scr.rows[k] for k in sorted(scr.rows)))
        return inner(argv, timeout)
    return run, seen


def _open(host, monkeypatch):
    scr = _Screen(keys(ENTER, ESC, "q"))   # F8's menu: systemd, back, quit
    run, seen = _seen_while(host, scr)
    monkeypatch.setattr(S, "_run", run)
    assert screen.run(scr, None, i18n.t) == 0
    return scr, seen


def test_each_step_is_drawn_before_it_runs(host, monkeypatch):
    scr, seen = _open(host, monkeypatch)
    first = seen["systemctl list-unit-files"]
    assert "Reading this machine's services…" in first
    assert "▸ systemctl list-unit-files, list-units — the services systemd knows" in first
    assert "  systemctl show — the file of each service" in first
    assert "▸ systemctl show" not in first and "✔" not in first

    files = seen["systemctl show -p files"]
    assert "✔ systemctl list-unit-files, list-units" in files
    assert "▸ systemctl show — the file of each service" in files
    assert "  dpkg-query — the package that installed each file" in files

    owners = seen["dpkg-query -S"]
    assert "✔ systemctl show — the file of each service" in owners
    assert "▸ dpkg-query — the package that installed each file" in owners

    # Then the list itself, once everything is read.
    assert "Reading this machine's services" not in scr.frames[1]
    assert "ssh.service" in scr.frames[1]


def test_the_loading_screen_announces_no_key(host, monkeypatch):
    """It reads none: announcing one would be a promise it does not keep."""
    _scr, seen = _open(host, monkeypatch)
    first = seen["systemctl list-unit-files"]
    assert "q quit" not in first and "Esc" not in first and "? help" not in first


def test_without_a_package_tool_the_files_are_not_read_for_nothing(host, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda n, *a, **k: "/usr/bin/systemctl" if n == "systemctl" else None)
    scr, seen = _open(host, monkeypatch)
    assert set(seen) == {"systemctl list-unit-files", "systemctl list-units", "systemctl show"}
    assert "systemctl show — the file" not in seen["systemctl list-unit-files"]
    assert "ssh.service" in scr.frames[1]


def test_an_unread_list_stops_at_its_step(host, monkeypatch):
    inner = host.run

    def refused(argv, timeout=30):
        if argv[:2] == ["systemctl", "list-unit-files"]:
            return 1, "Failed to connect to bus: No such file or directory"
        return inner(argv, timeout)
    monkeypatch.setattr(S, "_run", refused)
    scr = _Screen(keys(ENTER, ESC, "q"))   # F8's menu: systemd, back, quit
    assert screen.run(scr, None, i18n.t) == 0
    assert "could not be listed: Failed to connect to bus" in scr.frames[1]
    assert host.calls == [] or all(c[:2] != ["dpkg-query", "-S"] for c in host.calls)


@pytest.mark.parametrize("present, expected", [
    ({"dpkg-query", "rpm", "pacman"}, "dpkg-query"),
    ({"rpm", "pacman"}, "rpm"),
    ({"pacman"}, "pacman"),
    (set(), ""),
])
def test_the_package_tool_named_is_the_one_asked(present, expected):
    assert S.package_tool(lambda n: "/usr/bin/" + n if n in present else None) == expected


def test_the_steps_in_french():
    i18n.init("fr")
    try:
        steps = screen.loading_steps(i18n.t, "rpm")
    finally:
        i18n.init("en")
    assert steps == ["systemctl list-unit-files, list-units — les services que systemd connaît, et leur état",
                     "systemctl show — le fichier de chaque service",
                     "rpm — le paquet qui a installé chaque fichier"]
