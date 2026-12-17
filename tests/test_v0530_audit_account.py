"""v0.53.0 (B-055 step 5, block A) — the account the scheduled audits run as.

Decided with the user (13 December 2026): a scheduled audit (the script
--install-cron writes, the team's daily summary) with no account behind root
splits, its child the system account ``bob-audit`` — its own group, never the
team's, no login, home /var/lib/bob/audit 0700 its own, where its reports,
settings, history and baseline live; nothing of root's is read. An audit
started by hand from a root login stays root. Without a usable account the
scheduled audit stays root and says why.

The creation commands were measured on 13 December 2026 in containers of
Debian 12 and 13, Ubuntu 26.04, Fedora 44, openSUSE Leap 16.0 and Alpine
3.24: the account made without a home, then ``install -d -m 700 -o bob-audit
-g bob-audit /var/lib/bob/audit`` — on all of them an empty 0700 folder of
the account (``useradd --create-home`` made it 0700, 0750 or 0755 with the
skeleton files; busybox ``adduser -S`` made none at all, and returned 0).
"""

from __future__ import annotations

import importlib
import inspect
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from bob import audit_account as A

UID, GID, TEAM_GID = 990, 990, 1500


class _Pwd:
    def __init__(self, **over):
        self.entry = SimpleNamespace(pw_name=A.NAME, pw_uid=UID, pw_gid=GID, pw_dir=str(A.HOME),
                                     pw_shell="/usr/sbin/nologin")
        for k, v in over.items():
            setattr(self.entry, k, v)
        self.absent = over.pop("absent", False)

    def getpwnam(self, name):
        if self.absent or name != A.NAME:
            raise KeyError(name)
        return self.entry


class _Grp:
    def __init__(self, primary=A.NAME):
        self.primary = primary

    def getgrgid(self, gid):
        if gid == GID:
            return SimpleNamespace(gr_name=self.primary)
        raise KeyError(gid)

    def getgrnam(self, name):
        if name == "bob":
            return SimpleNamespace(gr_gid=TEAM_GID)
        raise KeyError(name)


class _Os:
    def __init__(self, groups=(GID,), home_uid=UID, home_mode=stat.S_IFDIR | 0o700, home=True):
        self.groups, self.home_uid, self.home_mode, self.home = list(groups), home_uid, home_mode, home

    def getgrouplist(self, name, gid):
        return self.groups

    def lstat(self, path):
        if not self.home or path != str(A.HOME):
            raise FileNotFoundError(path)
        return SimpleNamespace(st_mode=self.home_mode, st_uid=self.home_uid)


def _state(pwd=None, grp=None, os_=None):
    return A.state("bob", _pwd=pwd or _Pwd(), _grp=grp or _Grp(), _os=os_ or _Os())


def test_a_fitting_account_gives_its_identity():
    got = _state()
    assert got.why == "ok" and got.identity == (UID, GID, [GID])


@pytest.mark.parametrize("why, kwargs", [
    ("absent", {"pwd": _Pwd(absent=True)}),
    ("root", {"pwd": _Pwd(pw_uid=0)}),
    ("own_group", {"grp": _Grp(primary="users")}),
    ("team_group", {"os_": _Os(groups=(GID, TEAM_GID))}),
    ("shell", {"pwd": _Pwd(pw_shell="/bin/bash")}),
    ("home", {"pwd": _Pwd(pw_dir="/home/bob-audit")}),
    ("home_state", {"os_": _Os(home=False)}),
    ("home_state", {"os_": _Os(home_uid=0)}),
    ("home_state", {"os_": _Os(home_mode=stat.S_IFDIR | 0o750)}),
    ("home_state", {"os_": _Os(home_mode=stat.S_IFLNK | 0o777)}),
    # A link reads 0777 and falls to the mode; a file 0700 of its own only to this.
    ("home_state", {"os_": _Os(home_mode=stat.S_IFREG | 0o700)}),
])
def test_an_account_that_does_not_fit_is_not_used_and_says_why(why, kwargs):
    got = _state(**kwargs)
    assert got.why == why and got.identity is None


def test_only_a_scheduled_run_as_root_with_no_account_behind_it_becomes_the_account():
    ok = A.State("ok", (UID, GID, [GID]))
    sched = {A.SCHEDULED_ENV: "1"}
    assert A.for_this_run(None, sched, _euid=0, _state=lambda: ok) is ok
    # a root login, by hand: not scheduled
    assert A.for_this_run(None, {}, _euid=0, _state=lambda: ok) is None
    assert A.for_this_run(None, {A.SCHEDULED_ENV: "yes"}, _euid=0, _state=lambda: ok) is None
    # sudo or doas: the caller's split
    assert A.for_this_run((1000, 1000, [1000]), sched, _euid=0, _state=lambda: ok) is None
    # not root: nothing to give up
    assert A.for_this_run(None, sched, _euid=1000, _state=lambda: ok) is None


def test_the_account_is_made_without_a_home_then_its_home_0700():
    steps = [s.argv for s in A.plan("useradd", "/usr/sbin/nologin")]
    assert steps == [
        ("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/var/lib/bob/audit",
         "--shell", "/usr/sbin/nologin", "bob-audit"),
        ("install", "-d", "-m", "700", "-o", "bob-audit", "-g", "bob-audit", "/var/lib/bob/audit"),
    ]
    steps = [s.argv for s in A.plan("adduser", "/sbin/nologin")]
    assert steps == [
        ("addgroup", "-S", "bob-audit"),
        ("adduser", "-S", "-D", "-H", "-h", "/var/lib/bob/audit", "-s", "/sbin/nologin", "-G", "bob-audit",
         "bob-audit"),
        ("install", "-d", "-m", "700", "-o", "bob-audit", "-g", "bob-audit", "/var/lib/bob/audit"),
    ]


def test_no_tool_or_no_shell_plans_nothing(monkeypatch):
    with pytest.raises(ValueError):
        A.plan("", "/usr/sbin/nologin")
    monkeypatch.setattr(A, "no_login_shell", lambda: None)
    with pytest.raises(ValueError):
        A.plan("useradd")


def test_a_login_shell_is_never_planned():
    assert "/bin/sh" not in A.NO_LOGIN and "/bin/bash" not in A.NO_LOGIN


def test_roots_settings_are_copied_only_when_present_and_as_the_accounts():
    root = Path("/root/.config/bob")
    steps = [s.argv for s in A.copy_plan(root, ("ignore.yml",))]
    assert steps == [
        ("install", "-d", "-m", "700", "-o", "bob-audit", "-g", "bob-audit", "/var/lib/bob/audit/.config",
         "/var/lib/bob/audit/.config/bob"),
        ("install", "-m", "600", "-o", "bob-audit", "-g", "bob-audit", "/root/.config/bob/ignore.yml",
         "/var/lib/bob/audit/.config/bob/ignore.yml"),
    ]
    assert A.copy_plan(root, ()) == []
    assert A.copy_plan(root, ("history.jsonl",)) == []


#: Paths naming root's own folder by design, never the home's: --install-cron
#: reads root's webhook there (bob/cron/_parse.py), not the audit.
_ROOTS_BY_NAME = {("bob.cron._parse", "ROOT_CONFIG_PATH")}


def _config_paths():
    """Every module-level Path of the bob package naming a ~/.config/bob, as
    {(module, name): path} — whatever home it was computed from: a module
    first imported in a test whose HOME was moved holds another base."""
    found = {}
    for name, module in list(sys.modules.items()):
        if not (name == "bob" or name.startswith("bob.")) or module is None or name == "bob.audit_account":
            continue
        for attr, value in vars(module).items():
            if isinstance(value, Path) and "/.config/bob" in str(value) + "/":
                found[(name, attr)] = value
    return {k: v for k, v in found.items() if k not in _ROOTS_BY_NAME}


def test_rehome_leaves_no_path_computed_from_roots_home(tmp_path, monkeypatch):
    """Every path a module computed from the home when it was imported (by
    root, before the split) is pointed at the account's home again."""
    from bob import sysinfo
    for module in ("bob.config", "bob.history", "bob.recurrence", "bob.compare", "bob.plugin_checks",
                   "bob.profiles", "bob.registry", "bob.service_control", "bob.ignore"):
        importlib.import_module(module)
    before = _config_paths()
    assert before, "the guard sees no path computed from the home: it would pass for ever"
    for module, attr in before:
        monkeypatch.setattr(sys.modules[module], attr, getattr(sys.modules[module], attr))
    monkeypatch.setattr(sysinfo, "get_user_home", lambda: tmp_path)
    A.rehome()
    left = {k: v for k, v in _config_paths().items()
            if not str(v).startswith(str(tmp_path / ".config" / "bob"))}
    assert left == {}


def test_the_child_takes_its_own_home_before_reading_any_setting():
    from bob import __main__ as main
    src = inspect.getsource(main._run)
    split = src.index("_code = _collector.split(_identity")
    rehome = src.index("audit_account.rehome()", split)
    assert rehome < src.index("user_config = UserConfig.load()", rehome)
    assert rehome < src.index("registry = ServiceRegistry.load()", rehome)
    assert rehome < src.index("config.output_dir = str(audit_account.LOGS)", rehome)


def _t(key, **kw):
    return key + "(" + ",".join(f"{k}={v}" for k, v in sorted(kw.items())) + ")"


def test_a_scheduled_audit_that_stayed_root_says_why_and_where_to_create_the_account():
    said = A.said_as_root("absent", _t)
    assert "audit_account.ran_as_root(account=bob-audit,why=audit_account.why.absent())" in said
    assert said.endswith("audit_account.create_hint()")
    # An account that exists but does not fit: creating it is not the answer.
    said = A.said_as_root("shell", _t)
    assert "why=audit_account.why.shell()" in said and "create_hint" not in said


def test_the_audit_becomes_the_account_says_why_not_and_mails_its_own_report():
    """The audit path's wiring (measured end to end in a Debian 13 container,
    13 December 2026): the account's identity taken for the split, its name
    in the report's header, the reason a scheduled audit stayed root written
    in its report, and the mail sent once the exit code is known."""
    from bob import __main__ as main
    src = inspect.getsource(main._run)
    assert "_identity, _as_audit_account = _account.identity, True" in src
    assert "sys_info.user = audit_account.NAME" in src
    assert "report.write_raw(audit_account.said_as_root(_scheduled_as_root, t))" in src
    assert src.index("_exit = EXIT_OK") < src.index("_cron_mail.after_audit(report.path, _exit, t)")


#: Measured in a Debian 13 container (14 December 2026): every operation a
#: scheduled audit as bob-audit asked root for — by default, -p desktop
#: --french, --exhaustive, --json (~/.cache/bob-fieldtest/b055a/ops/).
_MEASURED = ("sysinfo.collect_system_info", "sysinfo.detect_default_profile", "sysinfo.detect_network_context",
             "services.collect", "ufw.read_outward_interfaces",
             "bob.checks.ssh._snapshot.SSHSnapshot.from_system",
             "bob.checks.iptables_nftables.IptablesNftSnapshot.from_system",
             "bob.checks.package_integrity.PackageIntegritySnapshot.from_system",
             "bob.checks.world_writable.WorldWritableSnapshot.from_system",
             "bob.checks.user_accounts.UserAccountsSnapshot.from_system")


def test_the_scheduled_audit_is_served_its_collections_and_nothing_else():
    from bob import _collector as C
    served = C.collections()
    assert set(_MEASURED) <= served
    assert not served & set(C._WRITES) and not served & set(C._SCREENS)
    assert all(C.registry()[op].scope is None for op in served)
    # what a person's screens ask root to write is not among them
    for op in ("config_files.edit_done", "journals.delete_archives", "team.command", "team_journal.append",
               "fixes.apply_native", "audit_account.root_settings"):
        assert op in C.registry() and op not in served, op


def test_root_refuses_this_split_what_it_does_not_serve(monkeypatch):
    from bob import _collector as C
    monkeypatch.setattr(C, "_SERVED", C.collections())
    refused = C.answer("config_files.edit_done", {})
    assert refused[0] == "err" and "not served to this split" in refused[2]
    assert C.answer("journals.delete_archives", {})[2].endswith("not served to this split")
    monkeypatch.setattr(C, "_resolve", lambda module, path: (lambda **kw: "read"))
    assert C.answer("sysinfo.detect_default_profile", {}) == ("ok", "read")
    monkeypatch.setattr(C, "_SERVED", None)
    assert "not served" not in str(C.answer("config_files.edit_done", {}))


def test_the_audit_as_bob_audit_splits_with_collections_only():
    from bob import __main__ as main
    src = inspect.getsource(main._run)
    assert "_collector.split(_identity, _collector.collections() if _as_audit_account else None)" in src


def test_split_serves_its_child_only_what_it_was_given_then_forgets_it(monkeypatch):
    from bob import _collector as C
    seen = []
    monkeypatch.setattr(C.os, "fork", lambda: 4242)                  # the parent's side only
    monkeypatch.setattr(C, "serve", lambda rfile, wfile: seen.append(C._SERVED))
    monkeypatch.setattr(C.os, "waitpid", lambda pid, flags: (pid, 0))
    monkeypatch.setattr(C, "_stdin_to_null", lambda: None)
    monkeypatch.setattr(C, "_restore_stdin", lambda saved: None)
    assert C.split((990, 990, [990]), frozenset({"sysinfo.collect_system_info"})) == 0
    assert seen == [frozenset({"sysinfo.collect_system_info"})] and C._SERVED is None
