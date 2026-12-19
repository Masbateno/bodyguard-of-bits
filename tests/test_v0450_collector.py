"""v0.45.0 — B-055 step 2: root collects, the calling account does the rest.

Designed with the user (28 November 2026). ``sudo bob`` splits: the parent
stays root and only runs, by name, one collection from a closed list; the
child becomes the account behind sudo or doas and does everything else. The
parent never receives anything but a name and checked plain arguments.

Measured before the code (28 November 2026): the 67 ``from_system``
collections produce picklable snapshots; a traced root audit on the real
Fedora 44 made 57 distinct reads outside them — the system ones are in the
closed list (``_FUNCTIONS``).
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from bob import _collector as C

ROOT = Path(__file__).resolve().parents[1]


# --- the closed list ----------------------------------------------------------------------

def test_every_collection_and_the_measured_functions_are_listed():
    ops = C.registry()
    assert sum(op.endswith(".from_system") for op in ops) >= 67
    for name in ("sysinfo.collect_system_info", "sysinfo.detect_network_context",
                 "sysinfo.detect_default_profile", "ufw.read_outward_interfaces",
                 "ufw.read_app_profiles", "firewalld.strict_forward_ports",
                 "services.collect", "services.collect_all"):
        assert name in ops


def test_an_unknown_operation_runs_nothing():
    assert C.answer("os.system", {}) == ("err", "Refused", "not a collection: 'os.system'")


def test_an_argument_an_operation_does_not_accept_is_refused():
    """The parent never opens a path the child chose."""
    kind = C.answer("bob.checks.logs.LogsSnapshot.from_system", {"log_path": "/etc/shadow"})
    assert kind[:2] == ("err", "Refused")


@pytest.mark.parametrize("value", [True, "7", -1, 10 ** 6, None, [7]])
def test_a_value_that_fails_its_check_is_refused(value):
    assert C.answer("bob.checks.logs.LogsSnapshot.from_system", {"log_days": value})[:2] == ("err", "Refused")


def test_a_list_of_strings_is_the_suid_whitelist_and_nothing_else():
    op = "bob.checks.suid_audit.SuidSnapshot.from_system"
    assert C.answer(op, {"user_whitelist": [1, 2]})[:2] == ("err", "Refused")
    assert C.answer(op, {"user_whitelist": "/usr/bin/x"})[:2] == ("err", "Refused")


def test_a_collection_that_fails_is_carried_as_its_kind(monkeypatch):
    monkeypatch.setitem(C.registry(), "t.fails", C.Op("json", "loads"))     # needs an argument
    kind, name, _msg = C.answer("t.fails", {})
    assert (kind, name) == ("err", "TypeError")


# --- the wire -----------------------------------------------------------------------------

def _pair(monkeypatch, ops):
    for name, op in ops.items():
        monkeypatch.setitem(C.registry(), name, op)
    up_r, up_w = os.pipe()
    down_r, down_w = os.pipe()
    server = threading.Thread(target=C.serve, args=(os.fdopen(up_r, "rb"), os.fdopen(down_w, "wb")), daemon=True)
    server.start()
    client = C._Client(os.fdopen(down_r, "rb"), os.fdopen(up_w, "wb"))
    return client, server


def test_a_request_comes_back_as_the_collections_value(monkeypatch):
    client, server = _pair(monkeypatch, {"t.cwd": C.Op("os", "getcwd")})
    assert client.call("t.cwd", {}) == os.getcwd()
    client.wfile.close()
    server.join(5)
    assert not server.is_alive()                    # the child's end closed: the parent stops


def test_a_failure_in_the_parent_is_raised_in_the_child(monkeypatch):
    client, _server = _pair(monkeypatch, {"t.fails": C.Op("os", "listdir")})
    with pytest.raises(C.CollectionFailed) as err:
        client.call("t.fails", {"x": 1})
    assert err.value.kind == "Refused"


def test_a_request_too_long_or_not_a_request_ends_the_service():
    import io
    assert C._read_request(io.BytesIO(b"")) is None
    with pytest.raises(ValueError):
        C._read_request(io.BytesIO(b'{"op": 1}\n'))
    with pytest.raises(ValueError):
        C._read_request(io.BytesIO(b"x" * (C._MAX_REQUEST + 10) + b"\n"))


def test_an_oversize_reply_prefix_ends_the_service_without_reading_the_body():
    # v0.56.0 (S-05): the reply direction is root -> child and trusted, but a
    # corrupt length prefix must not drive a giant read. A valid small reply
    # round-trips; an oversize prefix is refused before the body is touched.
    import io
    import struct

    buf = io.BytesIO()
    C._send_reply(buf, ("ok", 42))
    buf.seek(0)
    assert C._read_reply(buf) == ("ok", 42)

    head = struct.pack("<Q", C._MAX_REPLY + 1)  # body deliberately absent
    with pytest.raises(C.CollectionFailed):
        C._read_reply(io.BytesIO(head))


# --- the child's proxies ------------------------------------------------------------------

class _FakeClient:
    def __init__(self):
        self.calls = []

    def call(self, op, kwargs):
        self.calls.append((op, kwargs))
        return f"from root: {op}"


def test_install_replaces_each_site_and_sends_named_arguments(monkeypatch):
    from bob import __main__ as M
    from bob import sysinfo
    from bob.checks.logs import LogsSnapshot
    # Every site install() replaces is put back after the test — found by the
    # full suite: three restored, the other proxies leaked into later tests.
    import importlib
    for spec in C.registry().values():
        for module, path in spec.sites:
            owner_path, _, attr = path.rpartition(".")
            owner = C._resolve(module, owner_path) if owner_path else importlib.import_module(module)
            if attr in getattr(owner, "__dict__", {}):
                monkeypatch.setattr(owner, attr, owner.__dict__[attr])
            elif hasattr(owner, attr):
                monkeypatch.setattr(owner, attr, getattr(owner, attr))
    assert sysinfo and LogsSnapshot
    fake = _FakeClient()
    assert C.install(fake) >= 75
    assert M.collect_system_info("0.45.0", "fr") == "from root: sysinfo.collect_system_info"
    assert fake.calls[-1] == ("sysinfo.collect_system_info", {"version": "0.45.0", "lang": "fr"})
    LogsSnapshot.from_system(log_days=3)
    assert fake.calls[-1] == ("bob.checks.logs.LogsSnapshot.from_system", {"log_days": 3})


def test_the_services_registry_is_not_sent_and_the_sets_go_as_lists():
    sent = C._services_args(("registry-object",), {"ufw_rules": "r", "loopback_ports": {"53", "22"}})
    # v0.54.0 (B-103): the registry's plugins go as data — none in this one.
    assert sent == {"ufw_rules": "r", "loopback_ports": ["22", "53"], "plugins": []}


# --- the split, in a process of its own -------------------------------------------------

def test_the_split_serves_the_child_and_returns_its_exit_code(tmp_path):
    """A real fork, isolated in a subprocess (a fork inside pytest would run
    the rest of the suite twice). Identity = this account: nothing to drop."""
    script = tmp_path / "split.py"
    script.write_text(textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {str(ROOT)!r})
        from bob import _collector as C
        from bob.checks.logs import LogsSnapshot
        C.registry()["t.pid"] = C.Op("os", "getpid", sites=(("os", "getpid"),))
        parent = os.getpid()
        code = C.split((os.getuid(), os.getgid(), os.getgroups()))
        if code is not None:
            print("parent got", code, flush=True)
            sys.exit(0)
        # the child: os.getpid is now a request to the parent
        print("child asked", os.getpid() == parent, flush=True)
        try:
            LogsSnapshot.from_system(log_days=-5)
        except C.CollectionFailed as exc:
            print("refused", exc.kind, flush=True)
        sys.stdout.flush()
        os._exit(7)
    """))
    out = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=60)
    assert "child asked True" in out.stdout
    assert "refused Refused" in out.stdout
    assert "parent got 7" in out.stdout and out.returncode == 0


def test_root_reads_no_terminal_while_the_child_keeps_it(tmp_path):
    """Measured under a real sudo (Fedora 44, 29 November 2026): root's
    collections inherited sudo's terminal as their input, the terminal the
    child — the calling account — holds too. Now the parent's input, and so
    its collections', is /dev/null; the child still reads its own input (a
    pipe here, standing in for the terminal)."""
    (tmp_path / "probe.py").write_text(textwrap.dedent("""
        import os, subprocess
        def parent_input():
            return os.readlink("/proc/self/fd/0")
        def collection_input():
            return subprocess.run(["readlink", "/proc/self/fd/0"], capture_output=True,
                                  text=True).stdout.strip()
    """))
    script = tmp_path / "split.py"
    script.write_text(textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {str(ROOT)!r}); sys.path.insert(0, {str(tmp_path)!r})
        import probe
        from bob import _collector as C
        C.registry()["t.parent_input"] = C.Op("probe", "parent_input", sites=(("probe", "parent_input"),))
        C.registry()["t.collection_input"] = C.Op("probe", "collection_input",
                                                  sites=(("probe", "collection_input"),))
        mine = os.readlink("/proc/self/fd/0")
        code = C.split((os.getuid(), os.getgid(), os.getgroups()))
        if code is not None:
            print("parent restored", os.readlink("/proc/self/fd/0") == mine, flush=True)
            sys.exit(0)
        print("child input", os.readlink("/proc/self/fd/0") == mine, flush=True)
        print("child reads", sys.stdin.readline().strip(), flush=True)
        print("parent input", probe.parent_input(), flush=True)
        print("collection input", probe.collection_input(), flush=True)
        sys.stdout.flush()
        os._exit(0)
    """))
    out = subprocess.run([sys.executable, str(script)], input="typed\n", capture_output=True,
                         text=True, timeout=60)
    assert "child input True" in out.stdout, out
    assert "child reads typed" in out.stdout
    assert "parent input /dev/null" in out.stdout
    assert "collection input /dev/null" in out.stdout
    assert "parent restored True" in out.stdout


def test_without_an_account_behind_root_nothing_splits(monkeypatch):
    from types import SimpleNamespace
    from bob import _sandbox
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.delenv("DOAS_USER", raising=False)
    assert _sandbox._invoker_identity(_os=SimpleNamespace(geteuid=lambda: 0)) is None


# --- the drop, and where the audit splits ------------------------------------------------

def test_the_child_takes_groups_then_group_then_user(monkeypatch):
    calls = []
    state = {"uid": (0, 0, 0), "gid": (0, 0, 0)}

    def setresuid(*ids):
        calls.append(("uid", ids))
        state["uid"] = ids

    def setresgid(*ids):
        calls.append(("gid", ids))
        state["gid"] = ids
    monkeypatch.setattr(C.os, "setgroups", lambda g: calls.append(("groups", tuple(g))))
    monkeypatch.setattr(C.os, "setresgid", setresgid)
    monkeypatch.setattr(C.os, "setresuid", setresuid)
    monkeypatch.setattr(C.os, "getresuid", lambda: state["uid"])
    monkeypatch.setattr(C.os, "getresgid", lambda: state["gid"])
    monkeypatch.setattr(C, "_undumpable", lambda: None)     # v0.55.0 — the test process stays as it is
    monkeypatch.setattr(C, "_dumpable", lambda: 0)
    C._drop((1003, 1003, [1003, 10]))
    # v0.55.0 (B-105) — the user id in two steps, the saved one kept 0 until the flag is cleared
    assert calls == [("groups", (1003, 10)), ("gid", (1003, 1003, 1003)), ("uid", (1003, 1003, 0)),
                     ("uid", (1003, 1003, 1003))]


def test_a_drop_that_did_not_take_is_refused(monkeypatch):
    for name in ("setgroups", "setresgid", "setresuid"):
        monkeypatch.setattr(C.os, name, lambda *a: None)
    monkeypatch.setattr(C.os, "getresuid", lambda: (0, 0, 0))
    monkeypatch.setattr(C.os, "getresgid", lambda: (0, 0, 0))
    monkeypatch.setattr(C, "_undumpable", lambda: None)     # v0.55.0 — the test process stays as it is
    monkeypatch.setattr(C, "_dumpable", lambda: 0)
    with pytest.raises(OSError):
        C._drop((1003, 1003, [1003]))


class _Stopped(Exception):
    pass


@pytest.fixture
def as_root(monkeypatch, tmp_path):
    from bob import __main__ as M
    import bob.cron
    import bob.manage_logs
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("bob.__main__.os.geteuid", lambda: 0)
    reached = {"audit": 0, "split": []}

    def audit(*_a, **_k):
        reached["audit"] += 1
        raise _Stopped("stopped by the test")
    monkeypatch.setattr(M, "run_checks", audit)
    monkeypatch.setattr(C, "split", lambda identity, served=None: reached["split"].append(identity) or 5)
    for mod, name in ((bob.cron, "run_install_cron"), (bob.cron, "run_manage_cron"),
                      (bob.manage_logs, "run_manage_logs")):
        monkeypatch.setattr(mod, name, lambda *a, **k: (_ for _ in ()).throw(_Stopped("stopped")))
    return M, reached


def test_with_an_account_behind_root_the_audit_splits(as_root, monkeypatch):
    M, reached = as_root
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: (1003, 1003, [1003]))
    assert M.main(["--offline", "--lang=en"]) == 5             # the child's exit code
    assert reached == {"audit": 0, "split": [(1003, 1003, [1003])]}


def test_without_an_account_behind_root_the_audit_stays_root(as_root, monkeypatch):
    M, reached = as_root
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: None)
    M.main(["--offline", "--lang=en"])
    assert reached["split"] == [] and reached["audit"] == 1


def test_fix_apply_splits_too(as_root, monkeypatch):
    """Step 3: its commands go through the person's own sudo (bob/fixes.py)."""
    M, reached = as_root
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: (1003, 1003, [1003]))
    M.main(["--fix", "--apply", "--yes", "--offline", "--lang=en"])
    assert reached["split"] == [(1003, 1003, [1003])]
