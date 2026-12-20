"""
Shared pytest fixtures for the BOB test suite.

Auto-applied fixtures here run for every test in tests/.
"""

from __future__ import annotations

import itertools
import os

import pytest

#: v0.43.0 — numbers the directories the autouse fixtures below hand each
#: test (see _host_dir).
_HOST_DIRS = itertools.count()


@pytest.fixture(scope="session")
def _host_dirs_root(tmp_path_factory):
    """One directory for the whole run, under pytest's own temporary root."""
    return tmp_path_factory.mktemp("host-dirs")


def _host_dir(root, name: str):
    """A fresh empty directory for one test, made with a single mkdir.

    Found by the CI (23 November 2026): three autouse fixtures each called
    ``tmp_path_factory.mktemp`` for every test. pytest numbers those
    directories by listing their parent on every call — measured 0.7 ms at
    500 entries, 8.9 ms at 10 000 — and some 25 000 tests left tens of
    thousands of entries there: the suite went from 9-16 minutes to 25, and
    three Python versions hit the job's 30-minute limit."""
    d = root / f"{name}-{next(_HOST_DIRS)}"
    d.mkdir()
    return d


@pytest.fixture(autouse=True)
def _force_posix_locale_for_tests(monkeypatch):
    """
    Force LC_ALL/LC_MESSAGES/LANG to "C" via env vars so locale-dependent
    CLI defaults (`bob.i18n.detect_system_lang`) resolve to English regardless
    of the developer's or CI runner's host locale.

    Scope:
      - This fixture only sets process environment variables. It does NOT
        call `setlocale()` and therefore does not affect libraries that read
        the locale via libc/ICU directly. BOB itself reads `os.environ`, so
        this is sufficient for our test surface.
      - All three vars are set even though POSIX precedence makes
        `LC_MESSAGES`/`LANG` redundant when `LC_ALL` is set. The explicit
        triple makes the intent obvious to readers and is robust against
        downstream code that probes any single var directly.

    Tests that need a different locale should override with monkeypatch.
    """
    monkeypatch.setenv("LC_ALL", "C")
    monkeypatch.setenv("LC_MESSAGES", "C")
    monkeypatch.setenv("LANG", "C")


@pytest.fixture(autouse=True)
def _ensure_i18n_initialised_for_tests(request):
    """I-2 pass 8 (v0.8.1 audit) — make sure ``bob.i18n`` is initialised
    before each test so direct calls into runtime modules that now use
    ``i18n.t()`` (post-T10, post-I-2 pass 8) don't see the ``[key]``
    fallback. Pre-fix tests for ``validate_check_filters`` and similar
    call sites worked because the strings were hardcoded; the v0.8.1
    i18n migration made them locale-driven.

    Production callers (``bob/__main__.py``) always call ``i18n.init``
    before reaching the runner — this fixture mirrors that production
    invariant in the test environment without each test having to know
    about it.

    **Opt-out**: tests in ``test_i18n.py`` deliberately exercise the
    pre-init ``[key]`` bracketed-fallback contract and have their own
    ``reset_i18n`` teardown that flips ``_initialized = False``. Skip
    the auto-init for that module so those tests keep their freedom.
    """
    from bob import i18n
    # The module name surfaces via ``request.module.__name__``; the
    # explicit test_i18n exemption documents the conflict instead of
    # silently shadowing it.
    if request.module.__name__.endswith("test_i18n"):
        yield
        return
    # v0.28.0 — and in English: a test that switched to French and did not
    # switch back (test_v0111's French cases) made a later test that reads
    # the English text fail when run after it, as `-k sudo` ordered them.
    if not i18n._initialized or i18n._lang != "en":
        i18n.init(lang="en")
    yield


@pytest.fixture(autouse=True)
def _output_state_restored():
    """v0.42.0 — ``bob.output`` keeps its mode in module globals (quiet,
    colours, level threshold, width), set by ``output.init`` on every
    CLI run. ``test_v0180``'s end-to-end ``--diff`` left ``_quiet`` True, and
    the port-scan screen tests of ``test_v0270`` captured nothing when run
    after it (measured: fails on 0.41.0 too, hidden by the suite's order until
    new test files moved it). Each test now starts and ends in the same state."""
    from bob import output
    names = ("_c", "_no_color", "_quiet", "_min_level_threshold", "_TERM_WIDTH")
    saved = {name: getattr(output, name) for name in names}
    yield
    for name, value in saved.items():
        setattr(output, name, value)


@pytest.fixture(autouse=True)
def _doas_rules_out_of_the_host(_host_dirs_root, monkeypatch):
    """v0.56.1 (B-118) — ``file_perms`` reads /etc/doas.conf AND every
    /etc/doas.d/*.conf. Point both at an empty, non-existent per-test path so no
    test (nor a ``FilePermsSnapshot.from_system`` sweep) reads the host's doas
    rules — the real Alpine dev box has a ``permit persist :wheel`` in
    /etc/doas.d. A test that needs doas rules overrides these with monkeypatch."""
    from bob.checks import file_perms
    here = _host_dir(_host_dirs_root, "doas")
    monkeypatch.setattr(file_perms, "_DOAS_CONF", here / "doas.conf")
    monkeypatch.setattr(file_perms, "_DOAS_D", here / "doas.d")


@pytest.fixture(autouse=True)
def _team_mail_out_of_the_host(_host_dirs_root, monkeypatch):
    """v0.45.0 (B-045) — no test mails anyone or schedules the team's summary
    on the host: a mail handed over fails the test (a BaseException, which
    team_mail's own ``except Exception`` cannot swallow); the timer's files go
    to a directory of the test's own, and systemd is never asked."""
    from bob import team_mail
    here = _host_dir(_host_dirs_root, "team-mail")
    monkeypatch.setattr(team_mail, "UNIT_DIR", here / "systemd")
    monkeypatch.setattr(team_mail, "CRON_FILE", here / "cron.d" / team_mail.CRON_FILE.name)
    monkeypatch.setattr(team_mail, "_systemd", lambda: False)
    monkeypatch.setattr(team_mail, "_systemctl", lambda *a: pytest.fail(f"systemctl {a} asked"))
    monkeypatch.setattr(team_mail, "_deliver", lambda to, subject, body: pytest.fail(f"mailed {to}"))
    # v0.45.0 — the test messages of the screens (bob/mail_probe.py) neither.
    from bob import mail_probe
    monkeypatch.setattr(mail_probe, "_send", lambda to, *a: pytest.fail(f"test-mailed {to}"))
    monkeypatch.setattr(team_mail, "_crontab_read", lambda: "")
    monkeypatch.setattr(team_mail, "_crontab_write", lambda text: pytest.fail("root's crontab written"))
    monkeypatch.setattr(team_mail, "_use_crontab", lambda: False)
    monkeypatch.setattr(team_mail, "OFFLINE", False)
    # The program the timer calls, fixed: the developer's ~/.local/bin/bob
    # and the CI runner's differ (a test that needs it missing sets that).
    monkeypatch.setattr(team_mail, "_binary", lambda: ("/usr/local/bin/bob", True))


class _SilentHost:
    """v0.52.0 — bob/host_summary.py's host in every test: nothing of the
    machine running the suite is read (every file refused, every tool absent,
    one fixed uname); a test of the summary gives its own host."""

    def read(self, path):
        raise PermissionError(13, "not read in tests", path)

    read_bytes = read

    def listdir(self, path):
        raise PermissionError(13, "not read in tests", path)

    def exists(self, path):
        return False

    def which(self, name):
        return None

    def run(self, argv, timeout=10):
        return 127, "not run in tests"

    def statvfs(self, path):
        raise PermissionError(13, "not read in tests", path)

    def uname(self):
        import collections
        return collections.namedtuple("uname", "sysname nodename release version machine")(
            "Linux", "testhost", "6.0.0-test", "#1", "x86_64")

    def baseline(self):
        return None

    def manager(self):
        return ""

    def package_tool(self):
        return ""


@pytest.fixture(autouse=True)
def _host_summary_out_of_the_host(monkeypatch):
    """v0.52.0 — --bob-tui's menu reads this host's summary once a session:
    in a test, through :class:`_SilentHost`, and read again by each test."""
    from bob import host_summary
    from bob.tui import switch
    monkeypatch.setattr(host_summary, "Host", _SilentHost)
    monkeypatch.setattr(switch, "_SUMMARY", None)


@pytest.fixture(autouse=True)
def _cron_scripts_out_of_the_host(monkeypatch):
    """v0.53.0 — --manage-cron reads each job's script to say whether it was
    written before 0.53.0 (bob/cron/_parse.py): a developer's own
    /usr/local/bin/bob-* must not decide a test. Unread by default; a test
    that needs the reading calls ``_parse._runs_as_root``."""
    monkeypatch.setattr("bob.cron._parse.runs_as_root", lambda script: False)


@pytest.fixture(autouse=True)
def _timers_out_of_the_host(_host_dirs_root, monkeypatch):
    """v0.53.0 (B-055 block B) — scheduled audits as systemd timers
    (bob/cron/_timer.py): the units go to a directory of the test's own, the
    host is not a systemd host unless a test says so, and systemctl is never
    asked. The developer's machine and the CI runner both run systemd; a test
    that wants timers sets ``_timer.available`` and ``_timer._systemctl``."""
    from bob.cron import _timer
    monkeypatch.setattr(_timer, "UNIT_DIR", _host_dir(_host_dirs_root, "timers"))
    monkeypatch.setattr(_timer, "available", lambda: False)
    monkeypatch.setattr(_timer, "_systemctl", lambda *a: pytest.fail(f"systemctl {a} asked"))


@pytest.fixture(autouse=True)
def _own_unit_out_of_the_host(monkeypatch):
    """v0.53.0 — the audit reads which service it runs in (/proc/self/cgroup)
    to leave it out of systemd_hardening; the CI runner's tests run inside a
    service of their own. None by default."""
    monkeypatch.setattr("bob.checks.systemd_hardening._own_unit", lambda: "")


@pytest.fixture(autouse=True)
def _no_live_ssh_session_for_fail2ban(monkeypatch):
    """v0.26.0 — ``Fail2banSnapshot.from_system`` reads the host's live SSH
    sessions and ``/var/log`` when there is no journal entry to compare a
    jail's file against. A developer's or a CI runner's own sessions must not
    decide a test: no session by default, a test that needs one sets it."""
    monkeypatch.setattr("bob.checks.fail2ban._newest_session_since_syslog", lambda: None)


@pytest.fixture(autouse=True)
def _team_declaration_out_of_the_host(_host_dirs_root, monkeypatch):
    """v0.43.0 (B-045) — no test reads the host's ``/etc/bob/team.conf``: a
    declaration on the machine running the suite would put a question before
    every audit a test runs. Each test sees none, unless it writes its own."""
    from bob import team
    monkeypatch.setattr(team, "CONF", _host_dir(_host_dirs_root, "team") / "team.conf")
    monkeypatch.setattr(team, "MAIL_CONF", _host_dir(_host_dirs_root, "team") / "team-mail.conf")
    # v0.50.0 (B-047) — nor the notepads and the secret notepad of
    # /var/lib/bob: found on the workstation, where both existed (11 December
    # 2026) and a test read the real store. A test wanting one makes its own.
    from bob import notepads, secret
    monkeypatch.setattr(notepads, "DIR", _host_dirs_root / "no-notepads")      # never made: absent
    monkeypatch.setattr(secret, "DIR", _host_dirs_root / "no-secret")          # never made: absent
    # v0.45.0 (B-048) — nor the settings and copies of bob --manage-config.
    from bob import config_files
    monkeypatch.setattr(config_files, "SETTINGS", _host_dir(_host_dirs_root, "team") / "config-files.conf")
    monkeypatch.setattr(config_files, "COPIES_DIR", _host_dir(_host_dirs_root, "team") / "config-copies")
    # v0.48.0 (B-071) — nor the timed rollback's state, nor a timer: a test
    # arming one says how it starts.
    from bob import config_rollback
    monkeypatch.setattr(config_rollback, "STATE_DIR", _host_dir(_host_dirs_root, "team") / "rollback")
    monkeypatch.setattr(config_rollback, "_start", lambda token, seconds: (_ for _ in ()).throw(
        AssertionError("a test armed a real rollback timer")))
    monkeypatch.setattr(config_rollback, "_systemd", lambda: False)
    monkeypatch.setattr(config_files, "_SETTINGS_UID", os.geteuid())
    monkeypatch.setattr(team, "_CONF_UID", os.geteuid())
    # v0.47.0 (B-069) — nor the account's own ~/.ssh, BOB's register of keys
    # or its SSH agent: each test that needs keys builds them.
    from bob import ssh_keys
    # Made at the first call: most tests never ask (an mkdir per test costs).
    made: "list" = []
    monkeypatch.setattr(ssh_keys, "_home",
                        lambda: made[0] if made else made.append(_host_dir(_host_dirs_root, "ssh-home")) or made[0])
    monkeypatch.setattr(ssh_keys, "agent_fingerprints", lambda: ("no_socket", set()))
    monkeypatch.setattr(ssh_keys, "agent_public_keys", lambda: ("no_socket", []))   # v0.50.0 — ssh-add -L
    monkeypatch.setattr(ssh_keys, "HOST_DIR", _host_dirs_root / "no-etc-ssh")       # never made: absent
    # v0.46.0 — nor whether the machine has sudo or doas: r relaunching a
    # wizard with root is offered only where a test asks for it.
    from bob.tui import switch
    monkeypatch.setattr(switch, "OFFER_ROOT", False)
    # v0.46.0 (B-060) — and x, which runs the team group's commands, likewise.
    from bob.tui import team as team_screen
    monkeypatch.setattr(team_screen, "OFFER_RUN", False)
    # v0.51.0 — and nothing run on BOB's screen without the terminal (sudo -n,
    # or a command as root): every command goes the way the tests drive it.
    from bob.tui import switch as switch_screen
    monkeypatch.setattr(switch_screen, "_quietly", lambda stdscr, command, stdin=None: None)
    # v0.49.0 (B-063) — and the audit screen's sudo or doas, likewise.
    from bob.tui import audit as audit_screen
    monkeypatch.setattr(audit_screen, "OFFER_RUN", False)
    # v0.51.0 (B-076) — the services screen: neither the host's sudo or doas,
    # nor its service manager, nor systemctl (a test gives its own).
    from bob import service_control
    from bob.tui import services as services_screen
    monkeypatch.setattr(services_screen, "OFFER_RUN", False)
    monkeypatch.setattr(service_control, "manager", lambda: "")
    monkeypatch.setattr(service_control, "_run", lambda argv, timeout=30: (127, "the suite reads no host"))
    # …nor the person's selection in ~/.config/bob: a file of its own each test,
    # under the run's directory (none made until a test writes it).
    monkeypatch.setattr(service_control, "SELECTION", _host_dirs_root / f"services-{next(_HOST_DIRS)}.conf")
    # The same for what is recorded (bob/journals.py): the host's settings
    # would switch journals off under the suite.
    from bob import journals
    monkeypatch.setattr(journals, "SETTINGS", _host_dir(_host_dirs_root, "journals") / "journals.conf")
    monkeypatch.setattr(journals, "_SETTINGS_UID", os.geteuid())


@pytest.fixture(autouse=True)
def _fix_journal_out_of_the_host(_host_dirs_root, monkeypatch):
    """v0.40.0 — every ``--fix --apply`` writes the journal of fixes and sends
    its witness to the system log. No test may write the host's
    ``/var/log/bob`` or send a line to its journald — not even a suite run as
    root: the journal goes to a directory of its own, owned as the account
    running the tests, and the system log socket is one that does not exist.
    A test about the journal itself sets its own."""
    from bob import fix_journal
    monkeypatch.setattr(fix_journal, "DIR", _host_dir(_host_dirs_root, "fix-journal") / "bob")
    monkeypatch.setattr(fix_journal, "_JOURNAL_UID", os.geteuid())
    monkeypatch.setattr(fix_journal, "_group_id", lambda: os.getegid())
    monkeypatch.setattr(fix_journal, "_SYSLOG_SOCKET", fix_journal.Path("/nonexistent/bob-test-log"))
