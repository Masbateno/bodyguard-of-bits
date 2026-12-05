"""v0.48.0 (B-071) — the timed rollback of an sshd file (bob/config_rollback.py),
sshd's reload with it armed first (config_files.reload_guarded), its delay in
the settings, and the count of keys per account read before "keys only"
(ssh_keys.allowed_counts). No timer is ever started: ``_start`` is faked."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from bob import config_files as C
from bob import config_rollback as R
from bob import journals as J
from bob import ssh_keys


@pytest.fixture
def started(monkeypatch):
    calls = []
    monkeypatch.setattr(R, "_start", lambda token, seconds: calls.append((token, seconds)) or "systemd")
    return calls


@pytest.fixture
def target(tmp_path, monkeypatch):
    p = tmp_path / "sshd_config"
    p.write_text("PasswordAuthentication no\n")
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "reload", "ssh.service"], ""))
    monkeypatch.setattr(C, "_root", lambda: True)
    ran = []
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: ran.append(list(argv)) or (0, ""))
    return p, ran


def _events():
    return [e.data for e in J.load("admin").events if e.kind == "config_file"]


def test_arm_writes_root_s_state_then_starts_the_timer(started, target):
    p, _ran = target
    token, how = R.arm("ssh", str(p), b"PasswordAuthentication yes\n", C.digest(p.read_bytes()), 120)
    assert how == "systemd" and started == [(token, 120)]
    state = R.STATE_DIR / f"{token}.json"
    assert oct(state.stat().st_mode & 0o777) == "0o600" and oct(R.STATE_DIR.stat().st_mode & 0o777) == "0o700"
    assert json.loads(state.read_text())["path"] == str(p)


def test_a_timer_that_cannot_start_leaves_no_state(monkeypatch, target):
    p, _ran = target

    def refuse(token, seconds):
        raise OSError("systemd-run: refused")
    monkeypatch.setattr(R, "_start", refuse)
    with pytest.raises(OSError):
        R.arm("ssh", str(p), b"x\n", "d", 120)
    assert not list(R.STATE_DIR.glob("*.json"))


@pytest.mark.parametrize("seconds", [29, 601])
def test_the_delay_is_bounded(started, target, seconds):
    with pytest.raises(ValueError):
        R.arm("ssh", str(target[0]), b"x\n", "d", seconds)


def test_fire_gives_the_former_text_back_and_reloads(started, target):
    p, ran = target
    p.chmod(0o640)
    token, _how = R.arm("ssh", str(p), b"PasswordAuthentication yes\n", C.digest(p.read_bytes()), 120)
    assert R.fire(token) == 0
    assert p.read_text() == "PasswordAuthentication yes\n"
    assert oct(p.stat().st_mode & 0o777) == "0o640"            # the file's mode kept
    assert ran == [["systemctl", "reload", "ssh.service"]]
    assert R.fire(token) == 0 and ran == [["systemctl", "reload", "ssh.service"]]   # once
    ev = [e for e in _events() if e["op"] == "rollback"]
    assert len(ev) == 1 and ev[0]["path"] == str(p) and ev[0]["outcome"] == "0"
    assert "PasswordAuthentication" not in J.path("admin").read_text()      # never the text


def test_every_rollback_event_reads_in_the_journal():
    from bob import i18n
    i18n.init("fr")
    for op in ("rollback_delay", "rollback_armed", "rollback_kept", "rollback", "rollback_skipped",
               "rollback_stale", "rollback_failed"):
        ev = J.Event(number=1, kind="config_file", at="2026-12-05T10:00:00+01:00", who={},
                     data={"op": op, "path": "/etc/ssh/sshd_config", "value": "120", "outcome": "0", "tool": "ssh"})
        text = J.event_text(ev, i18n.t)
        assert "config_file" not in text and ("/etc/ssh/sshd_config" in text or "120" in text), op
    i18n.init("en")


def test_kept_the_timer_finds_nothing(started, target):
    p, ran = target
    token, _how = R.arm("ssh", str(p), b"old\n", C.digest(p.read_bytes()), 120)
    assert R.keep(token) is True
    assert R.fire(token) == 0 and p.read_text() == "PasswordAuthentication no\n" and ran == []
    assert R.keep(token) is False                               # too late, or already kept


def test_a_file_changed_since_bob_wrote_it_is_never_undone(started, target):
    p, ran = target
    token, _how = R.arm("ssh", str(p), b"old\n", C.digest(p.read_bytes()), 120)
    p.write_text("Port 2222\n")
    assert R.now(token) == "skipped"
    assert p.read_text() == "Port 2222\n" and ran == []
    assert [e["op"] for e in _events()] == ["rollback_skipped"]


def test_now_and_gone(started, target):
    p, _ran = target
    token, _how = R.arm("ssh", str(p), b"old\n", C.digest(p.read_bytes()), 120)
    assert R.now(token) == "done" and p.read_text() == "old\n"
    assert R.now(token) == "gone"


def test_a_state_left_too_long_is_not_acted_on(started, target, monkeypatch):
    p, _ran = target
    token, _how = R.arm("ssh", str(p), b"old\n", C.digest(p.read_bytes()), 120)
    real = R.time.time
    monkeypatch.setattr(R.time, "time", lambda: real() + R._STALE + 1)
    assert R.fire(token) == 3 and p.read_text() == "PasswordAuthentication no\n"


@pytest.mark.parametrize("token", ["../../etc/x", "A" * 32, "a" * 31, ""])
def test_a_token_is_32_hex_digits(token):
    with pytest.raises(ValueError):
        R._state_path(token)


def test_the_launcher_is_this_interpreter_isolated_and_runs_fire():
    argv = R._launcher("a" * 32, 0)
    assert argv[:3] == [sys.executable, "-I", "-c"]
    assert "from bob.config_rollback import fire" in argv[3] and repr("a" * 32) in argv[3]
    compile(argv[3], "<launcher>", "exec")
    # It finds BOB from any folder, without the caller's path.
    probe = argv[3].replace("sys.exit(fire(", "print((").replace("from bob.config_rollback import fire",
                                                                  "fire = lambda t, d: t")
    out = subprocess.run([sys.executable, "-I", "-c", probe], cwd="/", capture_output=True, text=True, check=True)
    assert out.stdout.strip().startswith("('aaaa")


# -- the timer's deadline: a fixed point on systemd's clock ------------------------
# Measured on Ubuntu 26.04 (systemd 259, 5 December 2026): a daemon-reload
# starts an OnActiveSec= timer over (a 30 s rollback came back after 70 s);
# OnStartupSec= keeps its deadline.

def test_the_deadline_is_fixed_on_systemd_s_clock(monkeypatch):
    monkeypatch.setattr(R, "_manager_started", lambda: 9.137499)
    monkeypatch.setattr(R.time, "clock_gettime", lambda clock: 737.97)
    # 737.97 - 9.137499 + 20 = 748.83 -> never early.
    assert R._when(20) == "--on-startup=749s"


def test_an_unread_systemd_clock_falls_back_to_on_active(monkeypatch):
    monkeypatch.setattr(R, "_manager_started", lambda: None)
    assert R._when(30) == "--on-active=30s"


@pytest.mark.parametrize("rc, out, expected", [
    (0, "9137499\n", 9.137499),
    (0, "0\n", None),           # never set: no origin to count from
    (0, "\n", None),
    (0, "n/a\n", None),
    (1, "9137499\n", None),
])
def test_systemd_s_start_is_read_from_systemctl(monkeypatch, rc, out, expected):
    seen = []

    def fake(argv, **kw):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, rc, out, "")
    monkeypatch.setattr(R.subprocess, "run", fake)
    assert R._manager_started() == expected
    assert seen == [["systemctl", "show", "--property=UserspaceTimestampMonotonic", "--value"]]


# The real _start, taken at import: tests/conftest.py fakes it for every test
# (a real timer is never armed); this one fakes subprocess.run instead.
_REAL_START = R._start


def test_the_systemd_timer_uses_the_fixed_deadline(monkeypatch):
    monkeypatch.setattr(R, "_systemd", lambda: True)
    monkeypatch.setattr(R, "_when", lambda seconds: f"--on-startup={1000 + seconds}s")
    seen = []

    def fake(argv, **kw):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")
    monkeypatch.setattr(R.subprocess, "run", fake)
    assert _REAL_START("b" * 32, 30) == "systemd"
    argv = seen[0]
    assert argv[:2] == ["systemd-run", "--quiet"] and f"--unit=bob-rollback-{'b' * 32}" in argv
    assert "--on-startup=1030s" in argv
    assert not any(a.startswith("--on-active") for a in argv)


# -- config_files: the reload with the rollback armed first ------------------------

def _written(p, before=b"PasswordAuthentication yes\n"):
    C._LAST_WRITE[str(p)] = ("ssh", before, C.digest(p.read_bytes()))


def test_reload_guarded_arms_before_it_reloads(monkeypatch, target, started):
    p, ran = target
    order = []
    monkeypatch.setattr(R, "_start", lambda token, seconds: order.append("armed") or "systemd")
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: order.append("reload") or (0, ""))
    _written(p)
    got = C.reload_guarded("ssh", str(p), ["systemctl", "reload", "ssh.service"])
    assert order == ["armed", "reload"]
    assert got["code"] == 0 and got["seconds"] == 120 and got["how"] == "systemd" and len(got["token"]) == 32
    assert str(p) not in C._LAST_WRITE


def test_reload_guarded_refuses_a_command_root_would_not_run(target, started):
    p, ran = target
    _written(p)
    with pytest.raises(C.ConfigError) as err:
        C.reload_guarded("ssh", str(p), ["sh", "-c", "id"])
    assert err.value.key == "reload_changed" and ran == [] and started == []


def test_reload_guarded_refuses_a_path_not_written_in_this_session(target, started):
    p, _ran = target
    C._LAST_WRITE.pop(str(p), None)
    with pytest.raises(ValueError):
        C.reload_guarded("ssh", str(p), ["systemctl", "reload", "ssh.service"])
    assert started == []


def test_reload_guarded_needs_root(monkeypatch, target, started):
    p, _ran = target
    _written(p)
    monkeypatch.setattr(C, "_root", lambda: False)
    with pytest.raises(C.ConfigError):
        C.reload_guarded("ssh", str(p), ["systemctl", "reload", "ssh.service"])


def test_a_socket_started_sshd_is_armed_without_a_reload(monkeypatch, target, started):
    p, ran = target
    monkeypatch.setattr(C, "reload_command", lambda tool: (None, "reload_socket"))
    _written(p)
    got = C.reload_guarded("ssh", str(p), [])
    assert got["code"] is None and ran == [] and len(started) == 1


def test_a_written_file_is_remembered_for_the_rollback(tmp_path, monkeypatch):
    p = tmp_path / "sshd_config"
    p.write_text("Port 22\n")
    monkeypatch.setattr(C, "validate", lambda f, new: (True, []))
    monkeypatch.setattr(C, "_root", lambda: True)
    f = C.File("ssh", p, "main", "sshd", "readable")
    out = C._apply(f, b"Port 22\n", os.stat(p), b"Port 2222\n", "edit", lambda k, **kw: k, None)
    assert out.kind == "written"
    assert C._LAST_WRITE[str(p)] == ("ssh", b"Port 22\n", C.digest(b"Port 2222\n"))


# -- the delay, in the settings ------------------------------------------------------

def test_the_delay_is_a_setting_bounded_and_written_only_when_not_the_default():
    s = C.parse_settings("rollback: 300\n")
    assert s.rollback == 300 and "rollback: 300" in C.render_settings(s)
    assert "rollback" not in C.render_settings(C.Settings())
    for bad in ("rollback: 10\n", "rollback: 900\n", "rollback: soon\n"):
        s = C.parse_settings(bad)
        assert s.rollback == 120 and s.unread == [bad.strip()]


def test_set_rollback_checks_writes_and_journals(monkeypatch):
    monkeypatch.setattr(C, "_root", lambda: True)
    monkeypatch.setattr("bob.team.gate", lambda *a, **k: True)
    from bob import i18n
    i18n.init("en")
    assert C.set_rollback(300, i18n.t) == "Timed rollback of sshd's files: 300 s."
    assert C.load_settings().rollback == 300
    with pytest.raises(C.ConfigError):
        C.set_rollback(5, i18n.t)


# -- the keys of every account that may log in ---------------------------------------

def test_allowed_counts_counts_keys_and_says_unread(monkeypatch, tmp_path):
    ann, bob_, cy = (tmp_path / n for n in ("ann", "bob", "cy"))
    for h in (ann, bob_, cy):
        (h / ".ssh").mkdir(parents=True)
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGrJ6Pz0X0pSXDGGq0B0hJZ6nE9mJ8mJq0qkH4f3e0hD ann@x\n"
    (ann / ".ssh" / "authorized_keys").write_text("# mine\n" + key + "not a key\n")
    (bob_ / ".ssh" / "authorized_keys2").write_text(key + key)
    (cy / ".ssh" / "authorized_keys").mkdir()                     # not a regular file: not read
    monkeypatch.setattr(ssh_keys, "_login_accounts",
                        lambda: [("ann", str(ann), 1000), ("bob", str(bob_), 1001), ("cy", str(cy), 1002),
                                 ("dee", str(tmp_path / "dee"), 1003)])
    monkeypatch.setattr(ssh_keys, "_authorized_files", lambda: [".ssh/authorized_keys", ".ssh/authorized_keys2"])
    assert ssh_keys.allowed_counts() == {"ann": 1, "bob": 2, "cy": None, "dee": 0}


def test_allowed_counts_expands_sshd_s_tokens(monkeypatch, tmp_path):
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "ann.1000").write_text(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGrJ6Pz0X0pSXDGGq0B0hJZ6nE9mJ8mJq0qkH4f3e0hD\n")
    monkeypatch.setattr(ssh_keys, "_login_accounts", lambda: [("ann", str(tmp_path / "home"), 1000)])
    monkeypatch.setattr(ssh_keys, "_authorized_files", lambda: [str(tmp_path / "keys" / "%u.%U"), "none"])
    assert ssh_keys.allowed_counts() == {"ann": 1}


# -- v0.48.0, external review: the file given back is the one BOB wrote ------------

def test_a_file_reached_through_a_link_is_given_back_with_its_own_mode(started, target):
    # Measured before the fix: the link's own mode (0777) went onto the file
    # given back — an sshd_config every account could rewrite.
    p, ran = target
    real = p.with_name("sshd_config.real")
    p.rename(real)
    real.chmod(0o644)
    p.symlink_to(real.name)
    token, _how = R.arm("ssh", str(p), b"PasswordAuthentication yes\n", C.digest(real.read_bytes()), 120)
    assert R.fire(token) == 0
    assert real.read_text() == "PasswordAuthentication yes\n" and p.is_symlink()
    assert oct(real.stat().st_mode & 0o777) == "0o644"


def test_a_file_replaced_since_is_never_given_back_even_with_the_same_text(started, target):
    p, ran = target
    token, _how = R.arm("ssh", str(p), b"PasswordAuthentication yes\n", C.digest(p.read_bytes()), 120)
    text = p.read_bytes()
    other = p.with_name("sshd_config.new")
    other.write_bytes(text)
    os.replace(other, p)                    # another file at the path (as an editor saves), BOB's text in it
    assert R.fire(token) == 3                # skipped
    assert p.read_bytes() == text and ran == []
    assert [e["op"] for e in _events()][-1] == "rollback_skipped"


# -- v0.48.0, external review (decided with the user, 5 December 2026): no sshd
# file left without its rollback ----------------------------------------------------

def _refused(monkeypatch):
    def refuse(token, seconds):
        raise OSError("systemd-run: refused")
    monkeypatch.setattr(R, "_start", refuse)


def test_a_rollback_that_cannot_be_armed_gives_the_former_text_back_at_once(monkeypatch, target):
    p, ran = target
    _refused(monkeypatch)
    p.chmod(0o640)
    _written(p)
    with pytest.raises(C.ConfigError) as err:
        C.reload_guarded("ssh", str(p), ["systemctl", "reload", "ssh.service"])
    assert err.value.key == "rollback_unarmed_done"
    assert p.read_text() == "PasswordAuthentication yes\n" and oct(p.stat().st_mode & 0o777) == "0o640"
    assert ran == []                                              # sshd never reloaded
    assert [e["op"] for e in _events()][-2:] == ["rollback_unarmed", "rollback_given"]


def test_a_file_changed_before_the_give_back_is_left_and_said(monkeypatch, target):
    p, ran = target
    _refused(monkeypatch)
    _written(p)
    p.write_text("Port 2222\n")             # changed by someone else meanwhile
    with pytest.raises(C.ConfigError) as err:
        C.reload_guarded("ssh", str(p), ["systemctl", "reload", "ssh.service"])
    assert err.value.key == "rollback_unarmed_skipped" and p.read_text() == "Port 2222\n" and ran == []


def test_a_give_back_that_fails_is_said(monkeypatch, target):
    p, ran = target
    _refused(monkeypatch)
    _written(p)

    def cannot(path, text, before):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(C, "_install", cannot)
    with pytest.raises(C.ConfigError) as err:
        C.reload_guarded("ssh", str(p), ["systemctl", "reload", "ssh.service"])
    assert err.value.key == "rollback_unarmed_failed" and "refused" in err.value.vars["reason"]
    assert [e["op"] for e in _events()][-2:] == ["rollback_unarmed", "rollback_failed"]


@pytest.mark.parametrize("key", ["rollback_unarmed_done", "rollback_unarmed_skipped", "rollback_unarmed_failed"])
def test_each_outcome_of_an_unarmed_rollback_has_its_words(key):
    from bob import i18n
    for lang in ("en", "fr"):
        i18n.init(lang)
        said = i18n.t(f"config_files.err.{key}", reason="R")
        assert "R" in said and not said.startswith("config_files.")
    i18n.init("en")
    assert ("next reload or restart, without a rollback" in i18n.t(f"config_files.err.{key}", reason="R")) == (
        key != "rollback_unarmed_done")
