"""v0.59.0 (B-125, lot 3) — the origin panel view and the restore to it.

``config_files.origin_view(f)`` turns the drift probe and the offline original
into what the panel shows (state, diff, whether a restore is possible);
``config_files.restore_origin(tool, path, t)`` writes the original back through
the same safe path as a copy restore. Both seamed — no host read, no package
manager, no real write: ``package_origin``, ``pristine_copy``, the file read
and (for the write) ``_apply`` and the perimeter are all fakes here.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from bob import config_files as C

_PATH = "/etc/ssh/sshd_config"


def _file():
    return C.File("ssh", Path(_PATH), "system", "ssh")


def _seam_view(monkeypatch, *, state, data=None, source="", detail="", current=b""):
    monkeypatch.setattr(C, "package_origin", lambda f: C.PackageOrigin("dpkg", "openssh-server", state))
    monkeypatch.setattr(C, "pristine_copy", lambda f, o: C.PristineCopy(data, source, detail))
    monkeypatch.setattr(C, "_read", lambda p: current)


def test_a_pristine_file_offers_no_restore(monkeypatch):
    _seam_view(monkeypatch, state="pristine")
    v = C.origin_view(_file())
    assert (v.state, v.available, v.diff) == ("pristine", False, [])


def test_an_unowned_file_offers_no_restore(monkeypatch):
    _seam_view(monkeypatch, state="unowned")
    assert C.origin_view(_file()).available is False


def test_a_drifted_file_with_an_original_shows_the_diff(monkeypatch):
    _seam_view(monkeypatch, state="drifted", data=b"PermitRootLogin prohibit-password\n",
               source="deb-cache", detail="/var/cache/apt/archives/openssh-server_1_amd64.deb",
               current=b"PermitRootLogin yes\n")
    v = C.origin_view(_file())
    assert v.available is True
    assert v.source == "deb-cache"
    body = "\n".join(v.diff)
    assert "-PermitRootLogin prohibit-password" in body and "+PermitRootLogin yes" in body


def test_a_drift_with_no_offline_original_says_why(monkeypatch):
    _seam_view(monkeypatch, state="drifted", data=None, detail="no offline source")
    v = C.origin_view(_file())
    assert v.available is False and v.diff == [] and v.detail == "no offline source"


def test_a_drift_whose_file_cannot_be_read_is_not_offered(monkeypatch):
    monkeypatch.setattr(C, "package_origin", lambda f: C.PackageOrigin("dpkg", "p", "drifted"))
    monkeypatch.setattr(C, "pristine_copy", lambda f, o: C.PristineCopy(b"x\n", "factory", "/usr/share/factory/etc/ssh/sshd_config"))
    def boom(p):
        raise OSError(13, "Permission denied")
    monkeypatch.setattr(C, "_read", boom)
    assert C.origin_view(_file()).available is False


def test_the_diff_runs_from_the_original_to_the_file():
    out = "\n".join(C._origin_diff(b"a\nb\n", b"a\nB\n", "orig", "/etc/x"))
    assert "--- orig" in out and "+++ /etc/x" in out
    assert "-b" in out and "+B" in out


# --- the restore write ------------------------------------------------------

def _seam_write(monkeypatch, *, state, data=b"orig\n"):
    monkeypatch.setattr(C, "_listed", lambda tool, path: _file())
    monkeypatch.setattr(C, "_root", lambda: True)
    monkeypatch.setattr(C, "_require_caller_full_sudo", lambda: None)
    monkeypatch.setattr(C, "safe_path", lambda p: True)
    monkeypatch.setattr(C, "package_origin", lambda f: C.PackageOrigin("dpkg", "openssh-server", state))
    monkeypatch.setattr(C, "pristine_copy", lambda f, o: C.PristineCopy(data, "deb-cache", "x.deb"))
    import bob.team
    monkeypatch.setattr(bob.team, "gate", lambda *a, **k: True)


def test_restore_writes_the_original_through_the_safe_path(monkeypatch):
    _seam_write(monkeypatch, state="drifted", data=b"PermitRootLogin prohibit-password\n")
    monkeypatch.setattr(C.os, "stat", lambda p: "STAT")
    monkeypatch.setattr(C, "_read", lambda p: b"PermitRootLogin yes\n")
    seen = {}

    def apply(f, original, before_stat, new, op, t, say, copy_name=""):
        seen.update(new=new, op=op, before_stat=before_stat, copy_name=copy_name)
        return C.Outcome("written")

    monkeypatch.setattr(C, "_apply", apply)
    out = C.restore_origin("ssh", _PATH, lambda *a, **k: "", say=None)
    assert out.kind == "written"
    assert seen["new"] == b"PermitRootLogin prohibit-password\n"   # the package original, not the current text
    assert seen["op"] == "restore" and seen["before_stat"] == "STAT" and seen["copy_name"] == "deb-cache"


def test_restore_refuses_a_file_that_is_not_drifted(monkeypatch):
    _seam_write(monkeypatch, state="pristine")
    with pytest.raises(C.ConfigError) as exc:
        C.restore_origin("ssh", _PATH, lambda *a, **k: "")
    assert exc.value.key == "not_drifted"


def test_restore_refuses_when_no_offline_original_was_found(monkeypatch):
    _seam_write(monkeypatch, state="drifted", data=None)
    with pytest.raises(C.ConfigError) as exc:
        C.restore_origin("ssh", _PATH, lambda *a, **k: "")
    assert exc.value.key == "no_origin"
