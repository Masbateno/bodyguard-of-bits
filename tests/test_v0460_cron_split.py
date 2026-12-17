"""v0.46.0 (B-055 step 4, bloc B) — the scheduled audits split as the audit does.

Designed with the user (3 December 2026): ``sudo bob --install-cron`` and
``--manage-cron`` ask the team's perimeter as root, then split; the screens run
as the account behind sudo or doas. Root serves the jobs it reads (cron.d files
0640, root's crontab 0600) and writes from an intention: a new job's name,
schedule, addresses and audit options; an installed job by its key. The paths,
the log folder and the script are root's own. Operations run here through the
real ``answer`` (JSON up, pickle down).
"""

from __future__ import annotations

import json
import pickle
import stat

import pytest

from bob import _collector as C, journals as J
from bob.cron import _io, _parse


@pytest.fixture(autouse=True)
def _cron_split(monkeypatch):
    """Root serving --manage-cron's split: the jobs' scope open."""
    monkeypatch.setattr(C, "_SCOPES", {"cron"})


def wire(op, **kwargs):
    up = json.loads(json.dumps({"op": op, "kwargs": kwargs}))
    return pickle.loads(pickle.dumps(C.answer(up["op"], up["kwargs"])))


class _Config:
    """The caller's configuration as root reads it, and root's own."""

    def __init__(self, log_dir):
        self.store = {"log_dir": log_dir}
        self.root: dict = {}

    def load(self, path=None):
        cfg = self
        if path is None:
            return type("C", (), {"get": lambda s, k, d=None: cfg.store.get(k, d)})()
        return type("R", (), {"get": lambda s, k, d=None: cfg.root.get(k, d),
                              "set": lambda s, k, v: cfg.root.__setitem__(k, v)})()


@pytest.fixture
def host(tmp_path, monkeypatch):
    """/etc/cron.d and /usr/local/bin, the test's own; the caller's log folder."""
    from bob import config
    cron_d, bin_d = tmp_path / "cron.d", tmp_path / "bin"
    cron_d.mkdir()
    bin_d.mkdir()
    monkeypatch.setattr(_parse, "CRON_DIR", cron_d)
    monkeypatch.setattr(_parse, "LEGACY_CRON_PATH", cron_d / "bob")
    monkeypatch.setattr(_parse, "SCRIPT_DIR", bin_d)
    monkeypatch.setattr(_io, "use_crontab", lambda: False)
    monkeypatch.setattr(_io, "_needs_pythonpath", lambda: False)
    cfg = _Config(str(tmp_path / "logs"))
    monkeypatch.setattr(config.UserConfig, "load", cfg.load)
    return cron_d, bin_d, cfg


def _new(**over):
    job = {"raw_name": "nightly", "notify_email": "ops@example.org", "schedule_expr": "0 3 * * *",
           "audit_options": "--profile server --english"}
    return {**job, **over}


# --- a new job --------------------------------------------------------------------------------

def test_a_new_job_is_written_by_root_with_its_own_paths(host):
    cron_d, bin_d, cfg = host
    reply = wire("cron.install_job", **_new())
    assert reply[0] == "ok", reply
    done = reply[1]
    # v0.53.0 — and whether it is a timer (not here: no systemd), and kept in cron for no reason.
    assert done == {"script": str(bin_d / "bob-nightly"), "cron": str(cron_d / "bob-nightly"),
                    "timer": False, "kept": ""}
    script = (bin_d / "bob-nightly").read_text()
    assert f"LOG_DIR={cfg.store['log_dir']}" in script and "--profile server --english" in script
    assert stat.S_IMODE((bin_d / "bob-nightly").stat().st_mode) == 0o755
    assert stat.S_IMODE((cron_d / "bob-nightly").stat().st_mode) == 0o640
    assert "0 3 * * *  root  " + str(bin_d / "bob-nightly") in (cron_d / "bob-nightly").read_text()
    assert cfg.root == {"log_dir": cfg.store["log_dir"]}                 # root's own, as in 0.45.1


@pytest.mark.parametrize("over", [
    {"notify_email": "ops@example.org\n* * * * * root sh -c id"},
    {"notify_email": "not an address"},
    {"schedule_expr": "0 3 * * * root /bin/sh"},
    {"schedule_expr": "61 3 * * *"},
    {"audit_options": "--profile server; id"},
    {"raw_name": "\n\t"},
])
def test_a_value_root_would_not_write_writes_nothing(host, over):
    cron_d, bin_d, _ = host
    reply = wire("cron.install_job", **_new(**over))
    assert reply[0] == "err", reply
    assert list(cron_d.iterdir()) == [] and list(bin_d.iterdir()) == []


def test_the_log_folder_and_the_paths_are_never_taken_from_the_child(host):
    for extra in ({"log_dir": "/etc"}, {"script_path": "/etc/profile"}, {"slug": "x"}):
        assert wire("cron.install_job", **_new(), **extra)[:2] == ("err", "Refused")
    assert list(host[0].iterdir()) == []


def test_without_a_log_folder_nothing_is_written(host):
    cron_d, bin_d, cfg = host
    cfg.store.clear()
    assert wire("cron.install_job", **_new()) == ("ok", {"failed": "", "error": "no_log_dir"})
    assert list(cron_d.iterdir()) == [] and list(bin_d.iterdir()) == []


def test_a_cron_line_that_cannot_be_written_leaves_no_script(host, monkeypatch):
    cron_d, bin_d, _ = host

    def refused(*a, **k):
        raise OSError("read-only file system")
    monkeypatch.setattr(_io, "write_cron_job", refused)
    done = wire("cron.install_job", **_new())[1]
    assert done["failed"] == str(cron_d / "bob-nightly") and "read-only" in done["error"]
    assert list(bin_d.iterdir()) == []


# --- an installed job, by its key ----------------------------------------------------------------

@pytest.fixture
def job(host):
    wire("cron.install_job", **_new())
    (entry,) = _parse.list_installed_crons()
    return entry


def test_the_jobs_are_read_by_root(job):
    reply = wire("cron.list_installed")
    assert reply[0] == "ok" and [e.key for e in reply[1]] == [job.key]


def test_a_schedule_and_addresses_change_the_job_root_finds(job):
    assert wire("cron.set_schedule", key=job.key, schedule_expr="30 4 * * 1") == ("ok", "")
    assert wire("cron.set_email", key=job.key, new_email="a@example.org,b@example.org") == ("ok", ("", 1))
    (after,) = _parse.list_installed_crons()
    assert after.schedule_expr == "30 4 * * 1" and after.email == "a@example.org,b@example.org"
    assert "NOTIFY_EMAILS=a@example.org,b@example.org" in after.script_path.read_text()


def test_a_key_root_does_not_find_touches_nothing(job, tmp_path):
    other = tmp_path / "victim"
    other.write_text("0 1 * * *  root  /bin/true\n")
    before = other.read_text()
    for op, kwargs in (("cron.set_schedule", {"schedule_expr": "* * * * *"}),
                       ("cron.set_email", {"new_email": "x@example.org"}),
                       ("cron.remove_job", {})):
        reply = wire(op, key=str(other), **kwargs)
        assert reply[0] == "ok" and "no BOB job" in str(reply[1])
    assert other.read_text() == before and other.exists()


def test_a_malformed_schedule_or_address_changes_nothing(job):
    before = job.cron_path.read_text()
    assert wire("cron.set_schedule", key=job.key, schedule_expr="0 3 * * * root id")[0] == "err"
    assert wire("cron.set_email", key=job.key, new_email="a@example.org\nPATH=/tmp")[0] == "err"
    assert job.cron_path.read_text() == before


def test_a_removal_takes_the_job_and_its_script(job):
    assert wire("cron.remove_job", key=job.key) == ("ok", "")
    assert not job.cron_path.exists() and not job.script_path.exists()


def test_what_a_job_did_is_written_to_the_cron_journal_by_root(job):
    wire("cron.remove_job", key=job.key)
    kinds = [e.kind for e in J.load("cron").events]
    assert "cron_created" in kinds and kinds[-1] == "cron_removed"


# --- what the child does as itself, traced by root ------------------------------------------------

def test_an_address_book_change_is_traced_through_roots_operation(monkeypatch, tmp_path):
    from bob.config import EmailStore
    seen = []
    monkeypatch.setattr(J, "record_address", lambda event, address: seen.append((event, address)))
    store = EmailStore.load(path=tmp_path / "emails")
    store.add("ops@example.org")
    store.remove("ops@example.org")
    assert seen == [("address_added", "ops@example.org"), ("address_removed", "ops@example.org")]


@pytest.mark.parametrize("event, address", [
    ("address_added", "not an address"), ("address_added", "a@example.org\nforged"),
    ("journals", "a@example.org"), ("address_removed", ""),
])
def test_an_address_book_trace_is_checked_by_root(event, address):
    before = len(J.load("cron").events)
    assert wire("journals.record_address", event=event, address=address)[0] == "err"
    assert len(J.load("cron").events) == before


def test_an_address_book_trace_is_written(monkeypatch):
    assert wire("journals.record_address", event="address_added", address="ops@example.org") == ("ok", None)
    last = J.load("cron").events[-1]
    assert last.kind == "address_added" and last.data["address"] == "ops@example.org"


@pytest.mark.parametrize("purpose, value", [
    ("masters", "alice@example.org"),          # a master's address never enters the admin journal
    ("cron", "alice"),
    ("cron", "a@example.org\nforged"),
    ("masters", "alice\nforged"),
    ("other", "a@example.org"),
])
def test_a_test_mails_trace_is_checked_by_root(purpose, value):
    before = len(J.load("admin").events)
    assert wire("mail_probe.trace", purpose=purpose, value=value)[0] == "err"
    assert len(J.load("admin").events) == before


def test_a_test_mail_sent_by_the_child_is_traced_through_roots_operation(monkeypatch):
    from bob import i18n, mail_probe
    seen = []
    monkeypatch.setattr(mail_probe, "trace", lambda purpose, value: seen.append((purpose, value)))
    monkeypatch.setattr(mail_probe, "_send", lambda *a: True)
    monkeypatch.setattr(mail_probe.shutil, "which", lambda name: "/usr/sbin/sendmail")
    mail_probe.send_test("ops@example.org", i18n.t, "cron")
    mail_probe.send_test("alice@example.org", i18n.t, "masters", account="alice")
    assert seen == [("cron", "ops@example.org"), ("masters", "alice")]


# --- the entry points ---------------------------------------------------------------------------

@pytest.mark.parametrize("flag, action", [("--install-cron", "install_cron"), ("--manage-cron", "manage_cron")])
def test_the_perimeter_is_asked_by_root_before_the_split(monkeypatch, flag, action):
    from bob import __main__ as M
    order = []
    monkeypatch.setattr(M, "require_root", lambda: None)
    monkeypatch.setattr(M, "_team_gate", lambda attribute, act: order.append(("gate", attribute, act)) or True)
    monkeypatch.setattr(M, "_screen_split", lambda scope=None: order.append(("split", scope)) or 7)
    assert M.main([flag, "--lang=en"]) == 7
    assert order == [("gate", "config", action), ("split", "cron")]


def test_a_perimeter_said_no_does_not_split(monkeypatch):
    from bob import __main__ as M
    monkeypatch.setattr(M, "require_root", lambda: None)
    monkeypatch.setattr(M, "_team_gate", lambda attribute, act: False)
    monkeypatch.setattr(M, "_screen_split", lambda scope=None: pytest.fail("split after a no"))
    assert M.main(["--manage-cron", "--lang=en"]) == 0


@pytest.mark.parametrize("slug", ["../../etc/shadow", "/etc/cron.d/x", "Nightly", ""])
def test_a_job_location_takes_only_a_slug(slug):
    assert wire("cron.job_location", slug=slug)[:2] == ("err", "Refused")


@pytest.mark.parametrize("scope", [set(), {"logs"}, {"team"}])
@pytest.mark.parametrize("op, kwargs", [
    ("cron.install_job", _new()), ("cron.list_installed", {}), ("cron.remove_job", {"key": "/etc/cron.d/bob-x"}),
    ("cron.set_schedule", {"key": "/etc/cron.d/bob-x", "schedule_expr": "* * * * *"}),
])
def test_the_jobs_are_served_to_the_cron_split_only(host, monkeypatch, scope, op, kwargs):
    """Found writing bloc C (3 December 2026): served to every split, a job
    could be asked by the child of an audit, past the perimeter --install-cron asks."""
    monkeypatch.setattr(C, "_SCOPES", scope)
    assert wire(op, **kwargs)[:2] == ("err", "Refused")
    assert list(host[0].iterdir()) == [] and list(host[1].iterdir()) == []


def test_the_cron_entry_points_open_the_jobs_before_the_split(monkeypatch):
    from bob import __main__ as M
    seen = []
    monkeypatch.setattr(C, "_SCOPES", set())
    monkeypatch.setattr(C, "split", lambda identity, served=None: seen.append(set(C._SCOPES)) or 0)
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: (1003, 1003, [1003]))
    monkeypatch.setattr(M.os, "geteuid", lambda: 0)
    assert M._screen_split() == 0 and M._screen_split("cron") == 0
    assert seen == [set(), {"cron"}]


def test_a_screen_opens_the_jobs_once_root_asked_the_perimeter(monkeypatch):
    """The switcher (F2-F6) opened the jobs without the config perimeter since 0.44.0."""
    from bob import team
    monkeypatch.setattr(C, "_SCOPES", set())
    asked = []
    monkeypatch.setattr(team, "gate", lambda attribute, action, t, ask=None, say=None:
                        asked.append((attribute, action)) or False)
    assert wire("collector.open_scope", scope="cron", answers=[], lang="en", terminal=True)[1]["value"] is False
    assert C._SCOPES == set() and wire("cron.list_installed")[:2] == ("err", "Refused")
    monkeypatch.setattr(team, "gate", lambda attribute, action, t, ask=None, say=None:
                        asked.append((attribute, action)) or True)
    assert wire("collector.open_scope", scope="cron", answers=[], lang="en", terminal=True)[1]["value"] is True
    assert wire("collector.open_scope", scope="cron", answers=[], lang="en", terminal=True)[1]["value"] is True
    assert asked == [("config", "manage_cron")] * 2 and C._SCOPES == {"cron"}


def test_the_switcher_asks_root_before_the_cron_screens(monkeypatch):
    from bob.tui import switch
    seen = []
    monkeypatch.setattr(C, "open_scope", lambda scope, t, ask=None, say=None: seen.append(scope) or False)
    monkeypatch.setattr("bob.tui.cron._curses_status_flash", lambda scr, t, text: None)
    monkeypatch.setattr("bob.tui.cron._run_manage_cron_curses", lambda *a, **k: pytest.fail("opened unasked"))
    for target in ("cron", "install"):
        assert switch._launch(target, object(), None, None, lambda k, **v: k) == 0
    assert seen == ["cron", "cron"]


# --- which bob a job runs: root's answer ----------------------------------------------------------

def test_which_bob_a_job_runs_is_roots_answer_and_takes_no_argument(monkeypatch):
    """Measured on a real Mint (4 December 2026): /usr/local/bin/bob links into
    an account's ~/.local/bin the caller cannot reach; the child's own
    Path.exists() raised on Python 3.12 and --manage-cron fell back to its plain
    menu. Root answers from its own argv and PATH, the script's, any screen."""
    import shutil
    import sys
    monkeypatch.setattr(C, "_SCOPES", set())
    monkeypatch.setattr(sys, "argv", ["/opt/bob/bob/__main__.py"])
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/local/bin/bob" if name == "bob" else None)
    assert wire("cron.resolve_audit_binary") == ("ok", ("/usr/local/bin/bob", True))
    assert wire("cron.resolve_audit_binary", path="/root/x")[0] == "err"


class _AskingClient:
    def __init__(self):
        self.calls = []

    def call(self, op, kwargs):
        self.calls.append((op, kwargs))
        return ("/usr/local/bin/bob", True)


def test_the_child_asks_root_which_bob_a_job_runs(monkeypatch):
    import importlib
    for spec in C.registry().values():           # every site put back after the test
        for module, path in spec.sites:
            owner_path, _, attr = path.rpartition(".")
            owner = C._resolve(module, owner_path) if owner_path else importlib.import_module(module)
            if attr in getattr(owner, "__dict__", {}):
                monkeypatch.setattr(owner, attr, owner.__dict__[attr])
            elif hasattr(owner, attr):
                monkeypatch.setattr(owner, attr, getattr(owner, attr))
    from bob.cron import _install
    from bob.tui import cron as tui_cron
    fake = _AskingClient()
    C.install(fake)
    # bob.cron._io's: the one team_mail._binary imports when it runs (conftest replaces _binary itself).
    for asked in (tui_cron.resolve_audit_binary, _install.resolve_audit_binary, _io.resolve_audit_binary):
        before = len(fake.calls)
        assert asked() == ("/usr/local/bin/bob", True)
        assert fake.calls[before:] == [("cron.resolve_audit_binary", {})], asked.__module__
