"""v0.53.0 (B-055 step 5, block A) — --install-cron and the account bob-audit.

Decided with the user (13 December 2026): once the job is written, the
wizard says under which account it runs. The account missing, it shows the
commands that create it — and, once, the copy of root's settings the
scheduled audit used until now (config.conf, ignore.yml) — runs them after a
confirmation through the person's own sudo or doas, the first that fails
stopping the rest, then reads the account again: a code 0 proves nothing. An
account that exists but does not fit is said, never changed.

Nothing here reads the host: the account's state, the plan, root's settings,
the privilege prefix and every command are seams.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from bob import audit_account as A
from bob import i18n
from bob.account_create import Step
from bob.cron import _account

ROOT_CONF = Path("/root/.config/bob")
CREATE = (Step(("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", str(A.HOME),
                "--shell", "/usr/sbin/nologin", A.NAME)),
          Step(("install", "-d", "-m", "700", "-o", A.NAME, "-g", A.NAME, str(A.HOME))))
COPY = tuple(A.copy_plan(ROOT_CONF, ("config.conf",)))
OK = A.State("ok", (990, 990, [990]))


class _Out(BaseException):
    """A scripted answer asked for when none is left (never a default)."""


@pytest.fixture(params=["en", "fr"])
def t(request):
    i18n.init(lang=request.param)
    return i18n.t


def _absent(create=CREATE, copy=COPY, copied=("config.conf",)):
    return A.Offer(A.State("absent"), create, copy, copied)


# ── what is said ───────────────────────────────────────────────────────────

def test_a_fitting_account_is_said_with_where_its_reports_and_settings_are(t):
    said = _account.lines(t, A.Offer(OK), ["sudo"])
    assert len(said) == 1
    assert A.NAME in said[0] and str(A.LOGS) in said[0] and str(A.CONFIG) in said[0]


@pytest.mark.parametrize("why", ["root", "own_group", "team_group", "shell", "home", "home_state"])
def test_an_unfit_account_is_said_with_why_and_nothing_is_offered(t, why):
    said = _account.lines(t, A.Offer(A.State(why)), ["sudo"])
    assert said == [t("install_cron.account.unfit", account=A.NAME, why=t("audit_account.why." + why))]
    assert "sudo" not in said[0].split()


def test_the_commands_are_shown_whole_through_the_persons_prefix(t):
    said = _account.lines(t, _absent(), ["doas"])
    shown = [s.strip() for s in said if s.startswith("    ")]
    assert shown == [s.said(["doas"]) for s in CREATE + COPY]
    assert all(s.startswith("doas ") for s in shown)
    assert any("config.conf" in s for s in said if not s.startswith("    "))


def test_as_root_the_commands_have_no_prefix(t):
    shown = [s.strip() for s in _account.lines(t, _absent(), []) if s.startswith("    ")]
    assert shown[0].startswith("useradd ")


def test_nothing_to_copy_says_no_copy(t):
    said = _account.lines(t, _absent(copy=(), copied=()), ["sudo"])
    assert not any("config.conf" in s for s in said)
    assert len([s for s in said if s.startswith("    ")]) == len(CREATE)


def test_no_tool_is_said(t):
    said = _account.lines(t, _absent(create=(), copy=(), copied=()), ["sudo"])
    assert said == [t("install_cron.account.absent", account=A.NAME), t("install_cron.account.no_tool")]


def test_without_sudo_or_doas_it_is_said(t):
    said = _account.lines(t, _absent(), None)
    assert said[-1] == t("account_new.no_privilege")


# ── what is run ────────────────────────────────────────────────────────────

def test_each_command_runs_through_the_prefix_and_the_first_failure_stops_the_rest():
    argvs = []
    codes = iter([0, 1])
    ran = _account.run(list(CREATE + COPY), ["sudo"], lambda argv: argvs.append(argv) or next(codes))
    assert argvs == [["sudo", *CREATE[0].argv], ["sudo", *CREATE[1].argv]]
    assert [c for _, c in ran] == [0, 1]


def test_a_command_that_cannot_start_stops_the_rest():
    def runner(argv):
        raise FileNotFoundError(argv[0])
    assert [c for _, c in _account.run(list(CREATE), ["sudo"], runner)] == [127]


def test_after_reads_the_account_again_a_code_0_proves_nothing(t):
    ran = [(s, 0) for s in CREATE]
    said = _account.after(t, ran, ["sudo"], A.State("absent"))
    assert said == [t("install_cron.account.not_made", account=A.NAME, why=t("audit_account.why.absent"))]
    assert _account.after(t, ran, ["sudo"], OK) == [t("install_cron.account.made", account=A.NAME, logs=str(A.LOGS))]


def test_after_names_the_command_that_failed(t):
    said = _account.after(t, [(CREATE[0], 9)], ["sudo"], A.State("absent"))
    assert said[0] == t("install_cron.account.step_failed", command=CREATE[0].said(["sudo"]), code=9)


# ── the text wizard ────────────────────────────────────────────────────────

def _plain(t, offer, answers, prefix=("sudo",), state=OK, codes=None):
    said, argvs = [], []
    answers = iter(answers)

    def ask(prompt):
        try:
            return next(answers)
        except StopIteration:
            raise _Out(prompt) from None

    def runner(argv):
        argvs.append(argv)
        return (codes or {}).get(argv[1], 0)

    _account.offer_plain(t, ask=ask, say=said.append, runner=runner, _offer=lambda: offer,
                         _state=lambda: state, _prefix=None if prefix is None else list(prefix))
    return said, argvs


def test_plain_yes_runs_creation_then_copy_and_reads_again(t):
    said, argvs = _plain(t, _absent(), ["y"])
    assert argvs == [["sudo", *s.argv] for s in CREATE + COPY]
    assert said[-1].strip() == t("install_cron.account.made", account=A.NAME, logs=str(A.LOGS))


@pytest.mark.parametrize("answer", ["", "n", "yes please", "Y "])
def test_plain_anything_but_y_runs_nothing(t, answer):
    said, argvs = _plain(t, _absent(), [answer])
    if answer.strip().lower() == "y":
        assert argvs
        return
    assert argvs == []
    assert said[-1].strip() == t("install_cron.account.declined", account=A.NAME)


@pytest.mark.parametrize("offer", [A.Offer(OK), A.Offer(A.State("shell")),
                                   A.Offer(A.State("absent"))], ids=["ok", "unfit", "no-tool"])
def test_plain_nothing_to_run_asks_nothing(t, offer):
    said, argvs = _plain(t, offer, [])
    assert argvs == [] and said


def test_plain_without_sudo_or_doas_asks_nothing(t):
    said, argvs = _plain(t, _absent(), [], prefix=None)
    assert argvs == [] and said[-1].strip() == t("account_new.no_privilege")


def test_plain_failure_is_said_and_the_account_read_again(t):
    said, argvs = _plain(t, _absent(), ["y"], state=A.State("absent"), codes={"useradd": 4})
    assert len(argvs) == 1
    assert said[-2].strip() == t("install_cron.account.step_failed", command=CREATE[0].said(["sudo"]), code=4)
    assert said[-1].strip().startswith(t("install_cron.account.not_made", account=A.NAME, why="")[:8])


def test_the_text_wizard_offers_the_account_after_saying_the_job_is_written():
    import ast
    import inspect
    from bob.cron import _install
    fn = next(n for n in ast.walk(ast.parse(inspect.getsource(_install)))
              if isinstance(n, ast.FunctionDef) and n.name == "_run_install_cron_plain")
    src = ast.unparse(fn)
    assert src.index("done_schedule") < src.index("offer_plain(t)") < src.rindex("return 0")


# ── the screens ────────────────────────────────────────────────────────────

class _Scr:
    def getmaxyx(self):
        return (40, 120)


@pytest.fixture
def screens(monkeypatch):
    """The screens' reads, confirmations and commands, scripted: each read
    takes the next action of ``keys``; none left raises (never a default)."""
    import curses
    from bob.tui import _chrome, _keys, switch
    from bob.tui import cron as C
    from bob.tui import fixlog as _fl
    rec = {"keys": [], "pages": [], "confirm": [], "argv": [], "flash": [], "codes": {}, "state": OK,
           "offer": _absent(), "prefix": ["sudo"]}

    def read(stdscr, curses_, t, title, body, keys, has_color, status="", topic=None):
        rec["pages"].append((topic, keys, [x for x, _ in body]))
        if not rec["keys"]:
            raise _Out("no key left")
        return rec["keys"].pop(0)

    def confirm(stdscr, curses_, t, question):
        if not rec["confirm"]:
            raise _Out("no answer left")
        return rec["confirm"].pop(0)

    def run_command(stdscr, argv, stdin=None):
        rec["argv"].append(argv)
        return rec["codes"].get(argv[1], 0), ""

    monkeypatch.setattr(curses, "has_colors", lambda: False)
    monkeypatch.setattr(_fl, "_read", read)
    monkeypatch.setattr(_chrome, "ask_confirm", confirm)
    monkeypatch.setattr(switch, "run_command", run_command)
    monkeypatch.setattr(A, "state", lambda *a, **k: rec["state"])
    monkeypatch.setattr(C, "_account_offer", lambda: rec["offer"])
    monkeypatch.setattr("bob.team.run_prefix", lambda: rec["prefix"])
    monkeypatch.setattr(C, "_curses_status_flash", lambda stdscr, t, msg: rec["flash"].append(msg))
    rec["RUN"], rec["BACK"] = _keys.RUN, _keys.BACK
    rec["C"] = C
    return rec


def test_screen_x_then_y_runs_everything_and_shows_the_account_read_again(t, screens):
    screens["keys"] = [screens["RUN"], screens["BACK"]]
    screens["confirm"] = [True]
    screens["C"]._done_and_account(_Scr(), t, "✔ done")
    assert screens["flash"] == ["✔ done"]
    assert screens["argv"] == [["sudo", *s.argv] for s in CREATE + COPY]
    (topic1, keys1, page1), (topic2, keys2, page2) = screens["pages"]
    assert topic1 == topic2 == "cron_account"
    assert keys1 == screens["C"]._ACCOUNT_KEYS and keys2 == screens["C"]._ACCOUNT_DONE_KEYS
    assert CREATE[0].said(["sudo"]) in " ".join(x.strip() for x in page1)   # wrapped, never cut
    assert any(t("install_cron.account.made", account=A.NAME, logs=str(A.LOGS))[:20] in x for x in page2)


def test_screen_esc_runs_nothing(t, screens):
    screens["keys"] = [screens["BACK"]]
    screens["C"]._done_and_account(_Scr(), t, "✔ done")
    assert screens["argv"] == [] and len(screens["pages"]) == 1


def test_screen_no_at_the_question_runs_nothing(t, screens):
    screens["keys"] = [screens["RUN"]]
    screens["confirm"] = [False]
    screens["C"]._done_and_account(_Scr(), t, "✔ done")
    assert screens["argv"] == [] and len(screens["pages"]) == 1


def test_screen_the_first_failure_stops_the_rest(t, screens):
    screens["keys"] = [screens["RUN"], screens["BACK"]]
    screens["confirm"] = [True]
    screens["codes"] = {"useradd": 1}
    screens["state"] = A.State("absent")
    screens["C"]._done_and_account(_Scr(), t, "✔ done")
    assert screens["argv"] == [["sudo", *CREATE[0].argv]]
    page = " ".join(screens["pages"][-1][2])
    assert t("audit_account.why.absent") in page


@pytest.mark.parametrize("offer,mark", [(A.Offer(OK), "✔ "), (A.Offer(A.State("team_group")), "⚠ "),
                                        (A.Offer(A.State("absent")), "⚠ ")], ids=["ok", "unfit", "no-tool"])
def test_screen_nothing_to_run_is_said_with_the_job_and_no_page_opens(t, screens, offer, mark):
    screens["offer"] = offer
    screens["C"]._done_and_account(_Scr(), t, "✔ done")
    assert screens["pages"] == [] and screens["argv"] == []
    (flash,) = screens["flash"]
    assert flash.startswith("✔ done\n\n" + mark)
    assert _account.lines(t, offer, ["sudo"])[0] in flash


def test_screen_without_sudo_or_doas_no_page_opens(t, screens):
    screens["prefix"] = None
    screens["C"]._done_and_account(_Scr(), t, "✔ done")
    assert screens["pages"] == [] and screens["argv"] == []
    assert t("account_new.no_privilege") in screens["flash"][0]


def test_the_curses_wizard_offers_the_account_once_the_job_is_written():
    import ast
    import inspect
    from bob.tui import cron as C
    fn = next(n for n in ast.walk(ast.parse(inspect.getsource(C)))
              if isinstance(n, ast.FunctionDef) and n.name == "_run_install_cron_curses")
    src = ast.unparse(fn)
    assert src.index("install_job(") < src.index("_done_and_account(stdscr, t, _done)")


# ── the offer, read ─────────────────────────────────────────────────────────

def test_the_offer_creates_and_copies_only_when_the_account_is_absent(monkeypatch):
    monkeypatch.setattr(A, "plan", lambda: list(CREATE))
    monkeypatch.setattr(A, "root_settings", lambda: ("ignore.yml",))
    monkeypatch.setattr(A, "root_config_dir", lambda: ROOT_CONF)
    monkeypatch.setattr(A, "state", lambda: A.State("absent"))
    o = A.offer()
    assert o.create == CREATE and o.copied == ("ignore.yml",)
    assert o.copy == tuple(A.copy_plan(ROOT_CONF, ("ignore.yml",)))
    for why in ("ok", "shell", "team_group"):
        monkeypatch.setattr(A, "state", lambda why=why: A.State(why))
        assert A.offer() == A.Offer(A.State(why))


def test_no_plan_offers_no_command(monkeypatch):
    def plan():
        raise ValueError("cannot plan")
    monkeypatch.setattr(A, "plan", plan)
    monkeypatch.setattr(A, "state", lambda: A.State("absent"))
    monkeypatch.setattr(A, "root_settings", lambda: ("config.conf",))
    assert A.offer() == A.Offer(A.State("absent"))


def test_roots_settings_are_names_of_regular_files_only(tmp_path, monkeypatch):
    (tmp_path / "config.conf").write_text("x")
    (tmp_path / "ignore.yml").symlink_to(tmp_path / "config.conf")
    (tmp_path / "other").write_text("x")
    monkeypatch.setattr(A, "root_config_dir", lambda: tmp_path)
    assert A.root_settings() == ("config.conf",)
    (tmp_path / "ignore.yml").unlink()
    (tmp_path / "ignore.yml").write_text("x")
    assert A.root_settings() == ("config.conf", "ignore.yml")


def test_roots_settings_are_asked_of_root_by_the_child():
    from bob import _collector
    op = _collector._SCREENS["audit_account.root_settings"]
    assert (op.module, op.target) == ("bob.audit_account", "root_settings")
    assert ("bob.audit_account", "root_settings") in op.sites


# ── --manage-cron: a script written before 0.53.0 ──────────────────────────

_NEW = ("#!/bin/sh\nNOTIFY_EMAILS=''\nLOG_DIR=/var/log/bob\n"
        "BOB_SCHEDULED=1 BOB_NOTIFY_EMAILS=\"$NOTIFY_EMAILS\" exec /usr/bin/bob --quiet --detailed\n")
_OLD = ("#!/bin/sh\nNOTIFY_EMAILS=''\nLOG_DIR=/var/log/bob\n"
        "/usr/bin/bob --quiet --detailed\nRC=$?\n")


def _script(tmp_path, text, name="bob-job"):
    p = tmp_path / name
    p.write_text(text)
    return p


def test_a_script_written_before_0530_is_said_to_run_as_root(tmp_path):
    from bob.cron import _parse
    assert _parse._runs_as_root(_script(tmp_path, _OLD)) is True
    assert _parse._runs_as_root(_script(tmp_path, _NEW)) is False


def test_the_marker_in_a_comment_is_not_the_marker(tmp_path):
    from bob.cron import _parse
    assert _parse._runs_as_root(_script(tmp_path, "# BOB_SCHEDULED=1 is set below\n" + _OLD)) is True


def test_the_script_this_version_writes_is_read_as_this_versions(tmp_path, monkeypatch):
    """The writer and the reader agree: a job written now is not tagged."""
    from bob.cron import _io, _parse
    monkeypatch.setattr(_io, "resolve_audit_binary", lambda: ("/usr/bin/bob", True))
    monkeypatch.setattr(_io, "_needs_pythonpath", lambda: False)
    text = _io.build_script_content("ops@example.invalid", "/var/log/bob")
    assert _parse._runs_as_root(_script(tmp_path, text)) is False


def test_unread_says_nothing_a_link_a_fifo_or_nothing_at_all(tmp_path):
    import os
    from bob.cron import _parse
    old = _script(tmp_path, _OLD)
    (tmp_path / "link").symlink_to(old)
    os.mkfifo(tmp_path / "fifo")           # never read: no writer, it would block
    for name in ("link", "fifo", "missing"):
        assert _parse._runs_as_root(tmp_path / name) is False, name


def test_the_tag_reads_through_the_seam(t, monkeypatch):
    from types import SimpleNamespace
    from bob.cron import _parse
    entry = SimpleNamespace(script_path=Path("/usr/local/bin/bob-job"))
    seen = []
    monkeypatch.setattr(_parse, "runs_as_root", lambda p: seen.append(p) or True)
    assert _account.as_root_tag(entry, t) == f"  [{t('manage_cron.as_root_tag')}]"
    assert seen == [entry.script_path]
    monkeypatch.setattr(_parse, "runs_as_root", lambda p: False)
    assert _account.as_root_tag(entry, t) == ""


@pytest.mark.parametrize("module", ["bob.tui.cron", "bob.cron._manage"])
def test_both_lists_of_jobs_say_it(module):
    import importlib
    import inspect
    src = inspect.getsource(importlib.import_module(module))
    assert "_account.as_root_tag(entry, t)" in src


def test_plain_asks_through_the_shared_reader_when_given_none(t, monkeypatch):
    """Found in a Debian 13 container (13 December 2026, night): the default
    reader was imported from a module that has none, and the wizard died
    after writing the job — the tests above all handed theirs."""
    import bob._tty
    asked = []
    monkeypatch.setattr(bob._tty, "safe_input", lambda prompt: asked.append(prompt) or "n")
    said = []
    _account.offer_plain(t, say=said.append, runner=lambda argv: 0, _offer=_absent, _state=lambda: OK,
                         _prefix=["sudo"])
    assert asked == [f"  {t('install_cron.account.ask')} "]
    assert said[-1].strip() == t("install_cron.account.declined", account=A.NAME)
