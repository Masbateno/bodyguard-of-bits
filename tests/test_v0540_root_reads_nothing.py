"""v0.54.0 (B-103) — root reads nothing of the account behind sudo, and its child cannot be traced.

Measured on a real Linux Mint 22.3 (18 December 2026), with an account allowed
only ``sudo bob`` (``(root) /usr/local/bin/bob``):

1. Root loaded that account's ``config.conf`` before the split, following a
   link: pointed at a root-only ``key=value`` file, its lines reached the
   child, which wrote them into the account's own config.conf on ``-p``.
2. Root loaded the account's ``services.d`` to serve ``services.collect`` and
   read the config files a plugin named: the port of a root-only file showed in
   the account's audit; an absent file showed nothing (an existence oracle).
3. With ``fs.suid_dumpable=1`` the child stayed dumpable after its setresuid:
   the account read its memory and attached to it.

Decided with the user the same day: fixed in 0.54.0; root keeps the plugins,
without their files. Nothing here reads the host.
"""

from __future__ import annotations

import ctypes
import inspect
import json
import os

import pytest

from bob import _collector as C
from bob import registry as R
from bob.registry import ServiceRegistry

PLUGIN = {"id": "b103probe", "label": "B103 probe", "packages": ["openssh-server"], "services": ["ssh"],
          "ports": ["9/tcp"], "risk": "low",
          "detection": {"binary": ["probe", "/root/bin/probe", "../x"], "snap": ["probe"],
                        "config_files": ["/root/b103secret.conf"]}}


@pytest.fixture
def plugins_dir(monkeypatch, tmp_path):
    d = tmp_path / "services.d"
    d.mkdir()
    monkeypatch.setattr(R, "_PLUGIN_DIR", d)
    return d


# --- 1. the account's files, read after the split, as the account -------------------------------

def test_root_loads_neither_settings_nor_services_with_an_account_behind_it():
    from bob import __main__ as main
    src = inspect.getsource(main._run)
    split = src.index("_code = _collector.split(_identity")
    before = src[:split]
    assert "registry    = None if _account_behind else ServiceRegistry.load()" in before
    assert "user_config = None if _account_behind else UserConfig.load()" in before
    assert "_account_behind = _behind_root() is not None" in before
    # the registry is loaded nowhere else before the split; the settings are
    # (--log-max-size, --reconfigure, --test-webhook): read as below.
    assert before.count("ServiceRegistry.load()") == 1


def test_the_child_reads_them_as_the_account():
    from bob import __main__ as main
    src = inspect.getsource(main._run)
    split = src.index("_code = _collector.split(_identity")
    after = src[split:src.index("if user_config.exists():", split)]
    mine = after.index("# v0.54.0 (B-103) — the account's own files, read as it.")
    assert after.index("else:", after.index("config.output_dir = str(audit_account.LOGS)")) < mine
    assert after.index("user_config = UserConfig.load()", mine) and after.index("registry = ServiceRegistry.load()", mine)


# --- 1b. root reading the account's settings for it: only that account's own file -----------

@pytest.fixture
def as_root_for_me(monkeypatch, tmp_path):
    """Root, run through sudo by the account running the tests: its home the test's own."""
    import pwd
    me = pwd.getpwuid(os.getuid()).pw_name
    home = tmp_path / "home"
    (home / ".config" / "bob").mkdir(parents=True)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr("bob.sysinfo.invoking_user_name", lambda: me)
    monkeypatch.setattr("bob.sysinfo.get_user_home", lambda: home)
    monkeypatch.setattr("bob.sysinfo.chown_to_sudo_user", lambda path: None)
    return home / ".config" / "bob" / "config.conf"


def _loaded(path):
    from bob.config import UserConfig
    return UserConfig.load(path=path)


def test_the_account_s_own_file_is_read(as_root_for_me):
    as_root_for_me.write_text("audit_profile=server\n")
    assert _loaded(as_root_for_me).get_profile() == "server"


def test_a_link_to_a_file_of_root_is_neither_read_nor_written_over(as_root_for_me, tmp_path):
    secret = tmp_path / "secret.conf"
    secret.write_text("psk=B103-TOPSECRET\n")
    as_root_for_me.symlink_to(secret)
    from bob.config import NotTheAccountsOwn
    loaded = _loaded(as_root_for_me)
    assert loaded.get("psk") is None
    with pytest.raises(NotTheAccountsOwn):
        loaded.set_profile("desktop")
    assert as_root_for_me.is_symlink() and secret.read_text() == "psk=B103-TOPSECRET\n"


def test_a_hard_link_is_refused(as_root_for_me, tmp_path):
    other = tmp_path / "other.conf"
    other.write_text("psk=B103-TOPSECRET\n")
    os.link(other, as_root_for_me)
    assert _loaded(as_root_for_me).get("psk") is None


def test_a_linked_parent_is_refused(as_root_for_me, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "config.conf").write_text("psk=B103-TOPSECRET\n")
    bob_dir = as_root_for_me.parent
    bob_dir.rmdir()
    bob_dir.symlink_to(outside)
    assert _loaded(as_root_for_me).get("psk") is None


def test_a_fifo_is_refused_without_waiting(as_root_for_me):
    os.mkfifo(as_root_for_me)
    assert _loaded(as_root_for_me).get("psk") is None


def test_a_file_the_account_does_not_own_is_refused(as_root_for_me, monkeypatch):
    as_root_for_me.write_text("psk=B103-TOPSECRET\n")
    monkeypatch.setattr("bob.sysinfo.invoking_user_name", lambda: "root")   # the file is not root's
    assert _loaded(as_root_for_me).get("psk") is None


def test_run_as_the_account_itself_its_own_link_is_followed(as_root_for_me, tmp_path, monkeypatch):
    mine = tmp_path / "dotfiles.conf"
    mine.write_text("audit_profile=workstation\n")
    as_root_for_me.symlink_to(mine)
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() or 1000)
    assert _loaded(as_root_for_me).get_profile() == "workstation"


def test_ignore_copies_nothing_of_a_file_it_was_linked_to(as_root_for_me, tmp_path):
    from bob.ignore import add_ignore_key, load_ignore_keys
    secret = tmp_path / "secret"
    secret.write_text("ignore:\n  - key: ssh.x11_forwarding\nB103-TOPSECRET\n")
    ignore = as_root_for_me.parent / "ignore.yml"
    ignore.symlink_to(secret)
    assert load_ignore_keys(ignore) == frozenset()
    assert add_ignore_key("ssh.root_login", ignore) is False
    assert ignore.is_symlink() and "B103" in secret.read_text()


def test_the_guard_covers_bob_s_folders_and_only_them(as_root_for_me, tmp_path):
    from bob._atomic import read_text_capped
    from bob.sysinfo import NotTheAccountsOwn
    home = as_root_for_me.parents[2]
    secret = tmp_path / "secret"
    secret.write_text("B103-TOPSECRET\n")
    for folder in (".config/bob", ".local/share/bob", ".cache/bob"):
        (home / folder).mkdir(parents=True, exist_ok=True)
        (home / folder / "state").symlink_to(secret)
        with pytest.raises(NotTheAccountsOwn):
            read_text_capped(home / folder / "state")
    (home / ".ssh").mkdir()
    (home / ".ssh" / "authorized_keys").symlink_to(secret)      # the audit's own reading, unchanged
    assert read_text_capped(home / ".ssh" / "authorized_keys") == "B103-TOPSECRET\n"


@pytest.mark.parametrize("make, reason", [
    (lambda path, tmp: os.mkfifo(path), "not_regular"),
    (lambda path, tmp: path.symlink_to(tmp / "elsewhere"), "link"),
    (lambda path, tmp: (path.write_text("x"), os.link(path, tmp / "twin")), "links"),
])
def test_why_a_file_is_not_the_account_s_own(as_root_for_me, tmp_path, make, reason):
    from bob.sysinfo import not_the_accounts_own
    (tmp_path / "elsewhere").write_text("x")
    make(as_root_for_me, tmp_path)
    assert not_the_accounts_own(as_root_for_me).reason == reason


def test_an_absent_or_own_file_is_no_refusal(as_root_for_me):
    from bob.sysinfo import not_the_accounts_own
    assert not_the_accounts_own(as_root_for_me) is None
    as_root_for_me.write_text("x")
    assert not_the_accounts_own(as_root_for_me) is None


@pytest.fixture
def cli_for_me(as_root_for_me, monkeypatch, tmp_path):
    """The command line, as root for the account: its BOB folder, the test's own."""
    from bob import i18n
    home = as_root_for_me.parents[2]
    monkeypatch.setattr("bob.config._DEFAULT_CONFIG_DIR", as_root_for_me.parent)
    monkeypatch.setattr("bob.ignore.get_user_home", lambda: home)
    monkeypatch.setattr("bob.team.gate", lambda *a, **k: True)
    secret = tmp_path / "secret.conf"
    secret.write_text("psk=B103-TOPSECRET\n")
    before = i18n.current_lang()
    yield as_root_for_me, secret
    i18n.init(before)


@pytest.mark.parametrize("argv, name", [
    (["--ignore=ssh.root_login"], "ignore.yml"),
    (["--unignore=ssh.root_login"], "ignore.yml"),
    (["--log-max-size=10M"], "config.conf"),
    (["--reconfigure"], "config.conf"),
    (["--test-webhook"], "config.conf"),
])
def test_the_command_line_says_a_file_that_is_not_the_account_s_and_changes_nothing(cli_for_me, capsys, argv, name):
    from bob import __main__ as main
    conf, secret = cli_for_me
    linked = conf.parent / name
    linked.symlink_to(secret)
    assert main._run(argv + ["--english"]) == main.EXIT_ERROR
    err = capsys.readouterr().err
    assert f"{linked} is not your own file (a link): BOB, run as root for you, neither reads nor writes it." in err
    assert "B103-TOPSECRET" not in err
    assert linked.is_symlink() and secret.read_text() == "psk=B103-TOPSECRET\n"


# --- 2. the plugins: read by the child, taken back by root without their files ------------------

def test_without_plugins_the_registry_does_not_read_services_d(plugins_dir):
    (plugins_dir / "p.json").write_text(json.dumps([PLUGIN]))
    assert ServiceRegistry.load(plugins=False).get("b103probe") is None
    loaded = ServiceRegistry.load()
    assert [s.id for s in loaded.plugins()] == ["b103probe"]
    assert all(s.id != "b103probe" for s in ServiceRegistry.load(plugins=False).all())


def test_a_plugin_travels_whole_from_the_child(plugins_dir):
    (plugins_dir / "p.json").write_text(json.dumps([PLUGIN]))
    registry = ServiceRegistry.load()
    sent = C._services_args((registry,), {"ufw_rules": None})
    assert sent["plugins"] == [PLUGIN]
    assert R.Service.from_dict(sent["plugins"][0]) == registry.get("b103probe")
    json.dumps(sent)                                  # what the pipe carries


def test_root_takes_a_plugin_without_a_file_of_its_own():
    [taken] = R.taken_from_the_child([PLUGIN], set())
    assert taken.detection.config_files == ()
    assert taken.detection.binary == ("probe",)       # a name on PATH stays; a path does not
    assert taken.detection.snap == ("probe",)
    assert (taken.ports, taken.packages, taken.services) == (("9/tcp",), ("openssh-server",), ("ssh",))


def test_root_leaves_out_an_invalid_entry_a_duplicate_and_one_too_many():
    bad = dict(PLUGIN, risk="extreme")
    own_id = dict(PLUGIN, id="ssh")
    many = [dict(PLUGIN, id=f"p{i}") for i in range(R.MAX_SENT_PLUGINS + 5)]
    assert R.taken_from_the_child([bad, own_id, "not an object"], {"ssh"}) == []
    assert [s.id for s in R.taken_from_the_child([PLUGIN, PLUGIN], set())] == ["b103probe"]
    assert len(R.taken_from_the_child(many, set())) == R.MAX_SENT_PLUGINS


def test_root_serves_the_services_with_its_own_registry_and_the_plugins_sent(monkeypatch, plugins_dir):
    # A plugin on the account's disk that root would have read: never loaded by root.
    (plugins_dir / "disk.json").write_text(json.dumps([dict(PLUGIN, id="ondisk")]))
    seen = {}

    def real(registry, **kw):
        seen["registry"], seen["kw"] = registry, kw
        return []
    monkeypatch.setattr(C, "_resolve", lambda module, path: real)
    monkeypatch.setattr(C, "_SERVED", None)
    assert C.answer("services.collect", {"ufw_rules": None, "plugins": [PLUGIN]}) == ("ok", [])
    registry = seen["registry"]
    assert registry.get("ondisk") is None
    assert [s.id for s in registry.plugins()] == ["b103probe"]
    assert registry.get("b103probe").detection.config_files == ()
    assert registry.get("ssh") is not None and "plugins" not in seen["kw"]


@pytest.mark.parametrize("plugins", ["x", [1], [PLUGIN] * (R.MAX_SENT_PLUGINS + 1), {"id": "x"}])
def test_root_refuses_plugins_that_are_not_a_bounded_list_of_objects(monkeypatch, plugins):
    monkeypatch.setattr(C, "_resolve", lambda module, path: pytest.fail("ran"))
    monkeypatch.setattr(C, "_SERVED", None)
    said = C.answer("services.collect", {"plugins": plugins})
    assert said[0] == "err" and "argument 'plugins' refused" in said[2]


def test_the_audit_says_which_plugin_lost_its_files(plugins_dir):
    from bob.runner import plugin_files_unread
    plain = dict(PLUGIN, id="plain", detection={"binary": ["plain"], "snap": [], "config_files": []})
    (plugins_dir / "p.json").write_text(json.dumps([PLUGIN, plain]))
    result = plugin_files_unread(ServiceRegistry.load(), lambda key, **kw: f"{key}:{kw['id']}")
    assert [(f.key, f.message) for f in result.findings] == [
        ("services.plugin_files_unread", "services.plugin_files_unread:b103probe")]
    assert R.reads_files(R.Service.from_dict(dict(PLUGIN, detection={"binary": ["/x/y"]})))


def test_the_runner_says_it_in_a_split_child_only():
    from bob import runner
    src = inspect.getsource(runner.run_checks)
    assert "    if _split._IN_CHILD:\n        _unread = plugin_files_unread(registry, t)" in src


# --- 3. the child, not dumpable ----------------------------------------------------------------

def _in_a_child(fn) -> str:
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            said = fn()
        except BaseException as exc:  # noqa: BLE001 — reported to the parent
            said = f"raised {type(exc).__name__}: {exc}"
        os.write(w, str(said).encode())
        os._exit(0)
    os.close(w)
    out = os.read(r, 4096).decode()
    os.waitpid(pid, 0)
    return out


def _dumpable() -> int:
    return ctypes.CDLL(None, use_errno=True).prctl(3, 0, 0, 0, 0)       # PR_GET_DUMPABLE


def test_the_child_is_made_undumpable():
    assert _in_a_child(lambda: (_dumpable(), C._undumpable(), _dumpable())) == "(1, None, 0)"


def test_a_refused_prctl_is_an_error_not_a_silence(monkeypatch):
    monkeypatch.setattr(C, "_PR_SET_DUMPABLE", 9999)        # an option the kernel refuses
    assert _in_a_child(C._undumpable).startswith("raised OSError")


def test_split_makes_the_child_undumpable_right_after_giving_up_root():
    """v0.55.0 (B-105): the flag is cleared inside the drop, before the saved
    uid is given up (tests/test_v0550_drop_untraceable.py); the split's child
    drops before anything else, an error stopping it."""
    src = inspect.getsource(C.split)
    assert "        _drop(identity)" in src and "    except OSError as exc:" in src
    assert "    become(uid, gid, groups)\n" in inspect.getsource(C._drop)
