"""v0.54.0 (B-103) — the commands still run as root no longer act through the account's files.

Found assembling 0.54.0 and measured on a real Linux Mint 22.3 (18 December
2026), with an account allowed only ``sudo /usr/local/bin/bob``:

1. ``--install-completion``: root replaced /usr/local/bin/bob with a link to the
   account's ~/.local/bin/bob; the account's script there ran as root at the
   next ``sudo bob`` (uid 0). Decided with the user the same day: the link is
   made by the account itself, through its own sudo or doas, once confirmed;
   a /usr/local/bin/bob that is not a link is never replaced.
2. ``--test-email``: the address book linked to a root-only file printed that
   file's first line as the address it could not use.
3. ``--reset-baseline``: ~/.config/bob linked to a root folder, root deleted
   that folder's last_baseline.json.

Nothing here reads the host: the account's home and the system paths are the
test's own folders.
"""

from __future__ import annotations

import inspect
import io
import os
import types
from contextlib import redirect_stderr, redirect_stdout

import pytest

import bob.completion as completion
from bob import i18n

# --- 1. --install-completion ------------------------------------------------------------------


@pytest.fixture
def comp(tmp_path, monkeypatch):
    """The completion's paths in tmp; the account's home, its ~/.local/bin/bob."""
    i18n.init(lang="en")
    home = tmp_path / "home"
    (home / ".local" / "bin").mkdir(parents=True)
    (tmp_path / "bash_completion.d").mkdir()
    monkeypatch.setattr(completion, "_DST_COMP", tmp_path / "bash_completion.d" / "bob")
    monkeypatch.setattr(completion, "_DST_BIN", tmp_path / "usr-local-bin-bob")
    import pwd
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: types.SimpleNamespace(pw_dir=str(home)))
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: object())
    monkeypatch.setattr("bob.team.run_prefix", lambda: ["sudo"])
    user_bin = home / ".local" / "bin" / "bob"
    user_bin.write_text("#!/bin/sh\nid\n")
    return types.SimpleNamespace(user_bin=user_bin, dst=tmp_path / "usr-local-bin-bob")


def _install(**kw):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = completion.install_completion(**kw)
    return rc, out.getvalue() + err.getvalue()


def _never(*_a):
    raise AssertionError("no command may run here")


def test_root_makes_no_link_it_hands_over_to_the_account(comp):
    """The parent (root) returns the child's code at once: it neither reads the
    account's ~/.local/bin/bob nor touches /usr/local/bin/bob."""
    rc, text = _install(_split=lambda: 7, ask=_never, runner=_never)
    assert rc == 7
    assert not os.path.lexists(comp.dst)
    assert "Symlink created" not in text
    assert (comp.dst.parent / "bash_completion.d" / "bob").is_file()   # the completion file: root's work


def test_the_account_s_child_is_served_no_operation(monkeypatch):
    seen = {}
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: "the-account")
    monkeypatch.setattr("bob._collector.split", lambda identity, served=None: seen.update(identity=identity, served=served) or 0)
    assert completion._split_to_the_account() == 0
    assert seen == {"identity": "the-account", "served": frozenset()}


def test_no_account_behind_root_no_link_and_no_split(comp, monkeypatch):
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: None)
    rc, text = _install(_split=_never, ask=_never, runner=_never)
    assert rc == 0
    assert "Symlink skipped — run via sudo or doas" in text
    assert not os.path.lexists(comp.dst)


def test_the_link_goes_through_the_account_s_own_sudo_and_is_read_again(comp):
    ran = []
    rc, text = _install(_split=lambda: None, ask=lambda _p: "y", runner=lambda argv: ran.append(argv) or 0)
    assert ran == [["sudo", "ln", "-sfn", "--", str(comp.user_bin), str(comp.dst)]]
    # code 0, and still no link: said, an error — a code 0 proves nothing.
    assert rc == 3
    assert f"No link: {comp.dst} does not lead to {comp.user_bin} after the command (code 0)." in text


def test_a_link_made_is_said(comp):
    def runner(argv):
        comp.dst.symlink_to(argv[-2])
        return 0
    rc, text = _install(_split=lambda: None, ask=lambda _p: "y", runner=runner)
    assert rc == 0
    assert f"Symlink created: {comp.dst} → {comp.user_bin}" in text


def test_the_command_is_shown_and_asked_first_declined_nothing_runs(comp):
    asked = []
    rc, text = _install(_split=lambda: None, ask=lambda p: asked.append(p) or "", runner=_never)
    assert rc == 0
    assert asked and "Run it now? [y/N]" in asked[0]
    assert f"sudo ln -sfn -- {comp.user_bin} {comp.dst}" in text
    assert "Not run. To make the link later:" in text
    assert not os.path.lexists(comp.dst)


def test_a_program_in_place_is_never_replaced(comp):
    comp.dst.write_text("#!/bin/sh\necho the system's bob\n")
    rc, text = _install(_split=lambda: None, ask=_never, runner=_never)
    assert rc == 0
    assert "is a program, not a link: BOB never replaces it" in text
    assert comp.dst.read_text() == "#!/bin/sh\necho the system's bob\n"


def test_neither_sudo_nor_doas_the_command_is_said_not_run(comp, monkeypatch):
    monkeypatch.setattr("bob.team.run_prefix", lambda: None)
    rc, text = _install(_split=lambda: None, ask=_never, runner=_never)
    assert rc == 0
    assert f"Neither sudo nor doas to make the link through. The command, to run as root: ln -sfn -- {comp.user_bin}" in text


def test_the_link_step_refuses_to_run_as_root(comp, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(PermissionError):
        completion._link_as_the_account(_never, _never)


def test_only_root_writes_the_admin_journal_line():
    from bob import __main__ as main
    src = inspect.getsource(main._run)
    assert '        if _rc == 0 and os.geteuid() == 0:\n            _trace_config("install_completion", "")' in src


# --- 2. and 3. --test-email, --reset-baseline -------------------------------------------------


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
    monkeypatch.setattr("bob.config._DEFAULT_CONFIG_DIR", home / ".config" / "bob")
    monkeypatch.setattr("bob.team.gate", lambda *a, **k: True)
    secret = tmp_path / "secret.conf"
    secret.write_text("[wifi-security]\npsk=B103-TOPSECRET\n")
    before = i18n.current_lang()
    yield home / ".config" / "bob", secret
    i18n.init(before)


def test_the_address_book_linked_to_a_root_file_is_not_read(as_root_for_me):
    from bob.config import EmailStore, NotTheAccountsOwn
    folder, secret = as_root_for_me
    (folder / "emails").symlink_to(secret)
    store = EmailStore.load()
    assert store.all() == []
    assert store.refused is not None and store.refused.reason == "link"
    with pytest.raises(NotTheAccountsOwn):
        store.add("admin@example.com")
    assert secret.read_text() == "[wifi-security]\npsk=B103-TOPSECRET\n"


def test_the_account_s_own_address_book_is_read(as_root_for_me):
    from bob.config import EmailStore
    folder, _secret = as_root_for_me
    (folder / "emails").write_text("admin@example.com\n")
    store = EmailStore.load()
    assert store.all() == ["admin@example.com"] and store.refused is None


def test_test_email_says_the_link_and_prints_no_line_of_the_root_file(as_root_for_me, capsys):
    from bob import __main__ as main
    folder, secret = as_root_for_me
    (folder / "emails").symlink_to(secret)
    assert main._run(["--test-email", "--english"]) == main.EXIT_ERROR
    err = capsys.readouterr().err
    assert f"{folder / 'emails'} is not your own file (a link)" in err
    assert "wifi-security" not in err and "B103-TOPSECRET" not in err


def test_reset_baseline_through_a_linked_folder_deletes_nothing(as_root_for_me, monkeypatch, tmp_path, capsys):
    from bob import __main__ as main
    folder, _secret = as_root_for_me
    victim = tmp_path / "root-folder"
    victim.mkdir()
    (victim / "last_baseline.json").write_text("{}")
    folder.rmdir()
    folder.symlink_to(victim)
    monkeypatch.setattr("bob.compare.BASELINE_PATH", folder / "last_baseline.json")
    assert main._run(["--reset-baseline", "--english"]) == main.EXIT_ERROR
    assert "is not your own file (a link)" in capsys.readouterr().err
    assert (victim / "last_baseline.json").read_text() == "{}"


def test_reset_baseline_through_a_linked_parent_deletes_nothing(as_root_for_me, monkeypatch, tmp_path, capsys):
    """~/.config a link: the folder itself is no link, its real path is out of the home."""
    from bob import __main__ as main
    folder, _secret = as_root_for_me
    home = folder.parents[1]
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "bob").mkdir(parents=True)
    (elsewhere / "bob" / "last_baseline.json").write_text("{}")
    folder.rmdir()
    (home / ".config").rmdir()
    (home / ".config").symlink_to(elsewhere)
    monkeypatch.setattr("bob.compare.BASELINE_PATH", folder / "last_baseline.json")
    assert main._run(["--reset-baseline", "--english"]) == main.EXIT_ERROR
    assert "(it leads outside your home)" in capsys.readouterr().err
    assert (elsewhere / "bob" / "last_baseline.json").read_text() == "{}"


def test_reset_baseline_deletes_the_account_s_own(as_root_for_me, monkeypatch, capsys):
    from bob import __main__ as main
    folder, _secret = as_root_for_me
    (folder / "last_baseline.json").write_text("{}")
    monkeypatch.setattr("bob.compare.BASELINE_PATH", folder / "last_baseline.json")
    monkeypatch.setattr(main, "_trace_config", lambda *a: None)
    assert main._run(["--reset-baseline", "--english"]) == main.EXIT_OK
    assert not (folder / "last_baseline.json").exists()


def test_reset_baseline_in_a_folder_of_another_owner_deletes_nothing(as_root_for_me, monkeypatch):
    from bob.sysinfo import NotTheAccountsOwn, unlink_the_accounts_own
    folder, _secret = as_root_for_me
    (folder / "last_baseline.json").write_text("{}")
    monkeypatch.setattr("bob.sysinfo.invoking_user_name", lambda: "nobody")
    real_fstat = os.fstat
    # Scope the fake fstat to just the call under test: left active for the whole
    # test it leaked into teardown, where an incidental os.fstat(...).st_size on a
    # fd >= 0 hit the SimpleNamespace (no st_size) and crashed under Python 3.14.
    with monkeypatch.context() as mp:
        mp.setattr(os, "fstat", lambda fd: types.SimpleNamespace(st_uid=4242) if fd >= 0 else real_fstat(fd))
        with pytest.raises(NotTheAccountsOwn) as caught:
            unlink_the_accounts_own(folder / "last_baseline.json")
    assert caught.value.reason == "owner"
    assert (folder / "last_baseline.json").exists()


# --- found measuring 1.3: a plugin's label --------------------------------------------------


def test_a_plugin_label_without_translation_shows_as_written():
    """BOB's own t() says a missing key "[key]": since 0.42.0 a plugin's label
    showed as "[services.labels.<id>]" (measured on a real Mint, 18 December 2026)."""
    from bob.registry import shown_label
    before = i18n.current_lang()
    try:
        for lang in ("en", "fr"):
            i18n.init(lang=lang)
            assert shown_label("B103 path", i18n.t) == "B103 path"
    finally:
        i18n.init(before)
