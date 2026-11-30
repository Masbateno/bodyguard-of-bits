"""v0.45.1 (B-062) — the account and group commands BOB shows exist on the host.

Measured on Alpine 3.24 and 3.22 (containers, no ``shadow`` package): none of
``groupadd``, ``usermod``, ``gpasswd`` and ``useradd`` is there; busybox's
``adduser -D A``, ``addgroup G``, ``addgroup A G`` and ``delgroup A G`` each
did it. The tools are a seam here: no test reads the host's.
"""

from __future__ import annotations

import os

import pytest

from bob import _privilege as P, i18n, team
from bob.fixes import _can_apply_unattended

SHADOW = ("groupadd", "usermod", "gpasswd", "useradd")
APPLETS = ("addgroup", "delgroup", "adduser")


@pytest.fixture
def host(monkeypatch, tmp_path):
    """A host with *tools*, and busybox's applets (or Debian's own scripts of
    the same names); *where*: the folder they are in."""
    real_cache = P.busybox_only

    def build(tools, applets=APPLETS, busybox=True, prefix="sudo"):
        folder = tmp_path / "bin"
        folder.mkdir()
        target = folder / ("busybox" if busybox else "perl-script")
        target.write_text("")
        target.chmod(0o755)
        for name in applets:
            (folder / name).symlink_to(target)
        asked = []

        def which(name, path=None):
            asked.append(path)
            if name in tools:
                return f"/usr/sbin/{name}"
            return str(folder / name) if name in applets else None
        monkeypatch.setattr(P.shutil, "which", which)
        monkeypatch.setattr(P, "privilege_prefix", lambda: prefix)
        real_cache.cache_clear()
        return asked
    yield build
    real_cache.cache_clear()


@pytest.mark.parametrize("shadow, busybox", [
    ("sudo groupadd bob", "doas addgroup bob"),
    ("sudo usermod -aG bob alice", "doas addgroup alice bob"),
    ("sudo gpasswd -d alice bob", "doas delgroup alice bob"),
    ("sudo useradd -m alice", "doas adduser -D alice"),
    ("sudo gpasswd -d alice docker && sudo gpasswd -d 'a b' docker", "doas delgroup alice docker && doas delgroup 'a b' docker"),
    ("Remove it:\n   sudo gpasswd -d <user> docker\n", "Remove it:\n   doas delgroup <user> docker\n"),
])
def test_alpine_gets_busyboxs_commands(host, shadow, busybox):
    host((), prefix="doas")
    assert P.with_privilege(shadow) == busybox


def test_with_sudo_on_a_busybox_host_too(host):
    host(())
    assert P.with_privilege("sudo groupadd bob") == "sudo addgroup bob"


@pytest.mark.parametrize("cmd", [
    "sudo groupadd -r bob",                     # an option: no form known to do the same
    "sudo usermod -g users alice",
    "sudo useradd -r -U -M -s /bin/false dockremap",
    "sudo -u x groupadd bob",
    "groupadd said in a sentence about sudo rules",
])
def test_another_form_is_left_as_written(host, cmd):
    host(())
    assert P.with_privilege(cmd) == cmd


def test_where_shadow_is_there_nothing_changes(host):
    host(SHADOW)
    for cmd in ("sudo groupadd bob", "sudo usermod -aG bob a", "sudo gpasswd -d a bob", "sudo useradd -m a"):
        assert P.with_privilege(cmd) == cmd


def test_each_tool_is_looked_for_on_its_own(host):
    host(("groupadd",))
    assert P.with_privilege("sudo groupadd bob") == "sudo groupadd bob"
    assert P.with_privilege("sudo gpasswd -d a bob") == "sudo delgroup a bob"


def test_debians_own_addgroup_is_not_busyboxs(host):
    host((), busybox=False)
    assert P.with_privilege("sudo groupadd bob") == "sudo groupadd bob"


def test_neither_tool_keeps_the_usual_command(host):
    host((), applets=())
    assert P.with_privilege("sudo useradd -m a") == "sudo useradd -m a"


def test_the_system_folders_are_searched_whatever_the_path(host, monkeypatch):
    """An ordinary account's PATH on Debian has no /usr/sbin."""
    monkeypatch.setenv("PATH", "/usr/bin")
    asked = host(SHADOW)
    P.busybox_only()
    assert asked and all({"/usr/sbin", "/sbin"} <= set((p or "").split(os.pathsep)) for p in asked)


@pytest.mark.parametrize("cmd", ["doas delgroup alice docker", "sudo deluser alice docker"])
def test_busyboxs_removal_is_never_run_unattended_either(cmd):
    """As ``gpasswd -d`` since 0.34.0: it can cut the operator's own access."""
    assert not _can_apply_unattended(cmd)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_the_account_to_create_is_shown_as_the_host_creates_it(host, lang):
    host((), prefix="doas")
    before = i18n.current_lang()
    i18n.init(lang)
    try:
        said = i18n.t("team.err.no_account", account="dave", cmd=team.create_account("dave"))
        listed = P.with_privilege(i18n.t("team_tui.no_candidates", low=1000, high=60000))
    finally:
        i18n.init(before)
    assert "doas adduser -D dave" in said and "{" not in said
    assert "doas adduser -D " in listed and "useradd" not in listed
