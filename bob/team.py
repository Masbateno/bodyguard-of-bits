"""v0.43.0 (B-045) — a team's declared perimeters: actions outside them said and written.

Decided with the user (22 November 2026). A team leader — the *master* — gives
each account attributes; an action of BOB outside the attributes of the
account behind it is **not prevented**: its author is told before, asked to
confirm (a question ``-y`` does not answer), and the action, confirmed or
abandoned, is written to the team journal (bob/team_journal.py). Without a
terminal the question cannot be asked: the action is carried out and written
as not confirmed. BOB has no access control of its own — one would be
bypassed by root, and the real authorisation stays Linux's (accounts, groups,
sudoers). The term is "outside the declared perimeter": BOB measures a gap to a
declaration, it does not judge a fault.

**Without a declaration, nothing changes**: no question, no journal, no line.

Who acts: the account the kernel's login uid names (bob/annotations.py), which
survives sudo and su. No login uid (cron, a service): the action is not
attributed — carried out, written as such, never attributed by default. A
direct root login is an account like any other (decided).

What BOB sees: only its own actions. An edit of sshd_config by hand, a ufw run
by hand, escape it — auditd's business.

The declaration, ``/etc/bob/team.conf``, is root's (0644: everyone reads their
perimeter) and written by BOB only (``bob --team``). Each write records the
file's digest in the team journal; a declaration whose digest is not the last
one BOB recorded is said changed outside BOB — and still applied.

v0.45.0 (B-045, decided with the user, 29 November 2026) — the masters'
addresses are not in it: ``/etc/bob/team-mail.conf``, root's alone (0600),
its digest recorded beside the declaration's, changed by hand said the same way.
"""

from __future__ import annotations

import hashlib
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from bob.domain_scores import DOMAINS

#: Where the declaration lives (a seam for the tests).
CONF = Path("/etc/bob/team.conf")
_CONF_MODE = 0o644
#: v0.45.0 (B-045, decided with the user, 29 November 2026) — the masters'
#: addresses, root's alone: team.conf is read by every account.
MAIL_CONF = Path("/etc/bob/team-mail.conf")
_MAIL_MODE = 0o600
_CONF_UID = 0
#: The attributes (decided with the user): ``fix:<domain>`` per score domain,
#: ``fix:*`` for all of them.
BASE_ATTRIBUTES = ("audit", "note", "note-autres", "purge", "config", "equipe", "archives")
FIX_ALL = "fix:*"
#: v0.45.0 (B-048, decided with the user, 23 November 2026) — editing and
#: restoring the configuration files of one tool in bob --manage-config.
EDIT_ATTRIBUTES = ("edit:ssh", "edit:bashrc", "edit:sources", "edit:samba")
ATTRIBUTES = BASE_ATTRIBUTES + EDIT_ATTRIBUTES + tuple(f"fix:{d}" for d in DOMAINS) + (FIX_ALL,)
_MAX_FILE = 64 << 10
#: v0.45.0 (B-049, decided with the user, 29 November 2026) — at most three
#: masters; only a master names or removes one; never the last.
MAX_MASTERS = 3
#: v0.45.0 (B-045, decided with the user, 22 November 2026) — when the masters
#: are mailed about an action outside a declared perimeter: each one, the
#: first of the day and a daily summary (the default), the summary only, never.
MAIL_WHEN = ("each", "first", "summary", "off")
MAIL_WHEN_DEFAULT = "first"
MAIL_AT_DEFAULT = "23:59"
#: Words of the declaration that are not accounts.
_RESERVED = ("master", "mail-when", "mail-at")
_HEADER = ("# BOB team declaration — written by `bob --team`; change it through\n"
           "# `sudo bob --team grant|revoke|remove`, not by hand (a change by hand is\n"
           "# seen and written to the team journal).\n")
_MAIL_HEADER = ("# BOB — the team masters' addresses, root's alone (0600). Written by\n"
                "# `bob --team mail`, not by hand (a change by hand is seen and written\n"
                "# to the team journal).\n")


class TeamError(Exception):
    """Why a team command did nothing: *key* names it, *vars* fill its message."""

    def __init__(self, key: str, **vars_: object) -> None:
        super().__init__(key)
        self.key = key
        self.vars = vars_


@dataclass
class Declaration:
    master: str = ""
    members: "dict[str, list[str]]" = field(default_factory=dict)
    #: v0.45.0 (B-049) — the other masters, after ``master`` (two at most).
    co_masters: "list[str]" = field(default_factory=list)
    #: v0.45.0 (B-045) — each master's address (``mail <account>: <address>``),
    #: read from MAIL_CONF.
    mail: "dict[str, str]" = field(default_factory=dict)
    #: Digest of MAIL_CONF as read ("" when absent); why it could not be read
    #: ("" when read: an ordinary account cannot); its owner when not root's
    #: (its addresses are then not used: they would redirect the masters' mail).
    mail_digest: str = ""
    mail_unreadable: str = ""
    mail_foreign_owner: str = ""
    #: v0.45.0 (B-045) — "" for the defaults (MAIL_WHEN_DEFAULT, MAIL_AT_DEFAULT).
    mail_when: str = ""
    mail_at: str = ""
    digest: str = ""
    #: Lines not understood (a declaration changed by hand), kept to be said.
    unread_lines: "list[str]" = field(default_factory=list)
    #: Owner of a declaration root does not own ("" when root's).
    foreign_owner: str = ""


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def parse(text: str, mail_text: str = "") -> Declaration:
    """The declaration from team.conf's *text*, the masters' addresses from
    *mail_text* (MAIL_CONF's)."""
    decl = Declaration(digest=digest(text))
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, rest = line.partition(":")
        name = name.strip()
        if not sep or not name or " " in name:
            decl.unread_lines.append(raw)
            continue
        values = [v.strip() for v in rest.split(",") if v.strip()]
        if name == "master":
            # v0.45.0 (B-049) — one line per master, three at most.
            if len(values) == 1 and not decl.master:
                decl.master = values[0]
            elif len(values) == 1 and values[0] not in masters(decl) \
                    and len(masters(decl)) < MAX_MASTERS:
                decl.co_masters.append(values[0])
            else:
                decl.unread_lines.append(raw)
            continue
        if name == "mail-when":
            if len(values) == 1 and values[0] in MAIL_WHEN and not decl.mail_when:
                decl.mail_when = values[0]
            else:
                decl.unread_lines.append(raw)
            continue
        if name == "mail-at":
            if not decl.mail_at and valid_time(rest.strip()):
                decl.mail_at = rest.strip()
            else:
                decl.unread_lines.append(raw)
            continue
        unknown = [v for v in values if v not in ATTRIBUTES]
        if unknown:
            decl.unread_lines.append(raw)
        decl.members[name] = [v for v in values if v in ATTRIBUTES]
    # v0.45.0 (B-045) — "mail <account>: <address>", one per master.
    for raw in mail_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, rest = line.partition(":")
        words = name.split()
        if sep and len(words) == 2 and words[0] == "mail" and valid_address(rest.strip()) \
                and words[1] not in decl.mail:
            decl.mail[words[1]] = rest.strip()
        else:
            decl.unread_lines.append(raw)
    # An address is a master's: one for an account that is not is not read.
    for account in [a for a in decl.mail if a not in masters(decl)]:
        decl.unread_lines.append(f"mail {account}: {decl.mail.pop(account)}")
    # A master declared a member too is a master (all attributes).
    for account in masters(decl):
        decl.members.pop(account, None)
    return decl


def masters(decl: Declaration) -> "list[str]":
    """Every master, the first first (v0.45.0, B-049)."""
    return [m for m in [decl.master, *decl.co_masters] if m]


def mail_when(decl: Declaration) -> str:
    return decl.mail_when or MAIL_WHEN_DEFAULT


def mail_at(decl: Declaration) -> str:
    return decl.mail_at or MAIL_AT_DEFAULT


def valid_address(text: str) -> bool:
    from bob.config import _EMAIL_RE
    return bool(_EMAIL_RE.match(text)) and not any(c in text for c in " ,\r\n\t")


def valid_time(text: str) -> bool:
    """HH:MM, 00:00 to 23:59."""
    hh, sep, mm = text.partition(":")
    return bool(sep) and len(hh) == 2 and len(mm) == 2 and hh.isdigit() and mm.isdigit() \
        and int(hh) < 24 and int(mm) < 60


def render(decl: Declaration) -> str:
    lines = [_HEADER] + [f"master: {m}\n" for m in masters(decl)]
    if decl.mail_when:
        lines.append(f"mail-when: {decl.mail_when}\n")
    if decl.mail_at:
        lines.append(f"mail-at: {decl.mail_at}\n")
    width = max([len(a) for a in decl.members] + [6])
    for account in sorted(decl.members):
        attrs = ", ".join(a for a in ATTRIBUTES if a in decl.members[account])
        lines.append(f"{account + ':':<{width + 1}} {attrs}\n".rstrip() + "\n")
    return "".join(lines)


def render_mail(decl: Declaration) -> str:
    """MAIL_CONF's text; "" when no master has an address (no file)."""
    lines = [f"mail {m}: {decl.mail[m]}\n" for m in masters(decl) if m in decl.mail]
    return _MAIL_HEADER + "".join(lines) if lines else ""


def load() -> "Declaration | None":
    """The declaration, or None when there is none (BOB works as before).

    A declaration that exists but cannot be read raises TeamError: a team
    that declared perimeters is not silently treated as having none."""
    from bob.annotations import _read_raw
    raw, why, uid = _read_raw(CONF, _MAX_FILE)
    if raw is None:
        raise TeamError("unreadable", path=str(CONF), reason=why)
    if raw == "" and uid is None:
        return None  # absent
    from bob.fix_journal import _owner_name
    mail_raw, mail_why, mail_uid = _read_raw(MAIL_CONF, _MAX_FILE)
    foreign = _owner_name(mail_uid) if mail_raw and mail_uid not in (None, _CONF_UID) else ""
    decl = parse(raw, "" if (mail_raw is None or foreign) else mail_raw)
    decl.mail_digest = digest(mail_raw) if mail_raw else ""
    decl.mail_unreadable = (mail_why or "") if mail_raw is None else ""
    decl.mail_foreign_owner = foreign
    if uid is not None and uid != _CONF_UID:
        decl.foreign_owner = _owner_name(uid)
    return decl


def write(decl: Declaration) -> str:
    """Write the declaration, root's, 0644, and the masters' addresses, 0600
    (removed when there is none); returns the declaration's digest, the
    addresses' in ``decl.mail_digest``."""
    if os.geteuid() != _CONF_UID:
        raise TeamError("needs_root")
    from bob._atomic import atomic_write
    text = render(decl)
    CONF.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(CONF, text, mode=_CONF_MODE)
    mail_text = render_mail(decl)
    if mail_text:
        atomic_write(MAIL_CONF, mail_text, mode=_MAIL_MODE)
    else:
        try:
            MAIL_CONF.unlink()
        except FileNotFoundError:
            pass
    decl.mail_digest = digest(mail_text) if mail_text else ""
    decl.mail_unreadable = decl.mail_foreign_owner = ""
    return digest(text)


def allows(decl: Declaration, account: str, attribute: str) -> bool:
    if account in masters(decl):
        return True
    attrs = decl.members.get(account, [])
    return attribute in attrs or (attribute.startswith("fix:") and FIX_ALL in attrs)


def perimeter(decl: Declaration, account: str) -> "list[str]":
    if account in masters(decl):
        return list(ATTRIBUTES)
    return [a for a in ATTRIBUTES if a in decl.members.get(account, [])]


#: Where the human accounts' UID range is read (a seam for the tests).
_LOGIN_DEFS = Path("/etc/login.defs")
_DEFAULT_UID_RANGE = (1000, 60000)
#: Shells that do not log in.
_NO_LOGIN_SHELLS = ("nologin", "false", "")


def uid_range() -> "tuple[int, int]":
    """UID_MIN and UID_MAX of /etc/login.defs; the usual 1000–60000 otherwise."""
    lo, hi = _DEFAULT_UID_RANGE
    try:
        text = _LOGIN_DEFS.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return lo, hi
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            if parts[0] == "UID_MIN":
                lo = int(parts[1])
            elif parts[0] == "UID_MAX":
                hi = int(parts[1])
    return lo, hi


def _accounts():
    """Every account of the host (a seam for the tests)."""
    import pwd
    return pwd.getpwall()


def candidate_accounts(decl: "Declaration | None") -> "list[str]":
    """The human accounts of the host that can still be declared: a UID in the
    login.defs range and a login shell; the master and the members left out.
    (v0.43.0 — asked by the user: list the accounts rather than type a name.)"""
    lo, hi = uid_range()
    taken = set(decl.members) | set(masters(decl)) if decl else set()
    names = set()
    for p in _accounts():
        if not lo <= p.pw_uid <= hi:
            continue
        if os.path.basename(p.pw_shell or "") in _NO_LOGIN_SHELLS:
            continue
        if p.pw_name not in taken:
            names.add(p.pw_name)
    return sorted(names)


def fix_attribute(finding_key: "str | None") -> str:
    """The attribute a ``--fix --apply`` command needs: its finding's score domain."""
    from bob.domain_scores import key_to_domain
    domain = key_to_domain(finding_key)
    return f"fix:{domain}" if domain else FIX_ALL


# ---------------------------------------------------------------------------
# Before an action
# ---------------------------------------------------------------------------

def _actor() -> "str | None":
    """The account behind this process (login uid), None outside a session."""
    from bob.annotations import operator
    return operator().get("login")


def _interactive() -> bool:
    """Whether a person can be asked (a seam for the tests)."""
    try:
        return sys.stdin.isatty()
    except (ValueError, OSError):
        return False


def _say(text: str) -> None:
    print(text, file=sys.stderr)


def _record(t, kind: str, say=None, **data) -> None:
    from bob import team_journal as TJ
    from bob.fix_journal import FixJournalError
    try:
        TJ.append(kind, **data)
    except (FixJournalError, OSError) as exc:
        reason = t(f"fix_journal.err.{exc.key}", **exc.vars) if isinstance(exc, FixJournalError) \
            else (exc.strerror or type(exc).__name__)
        (say or _say)("  " + t("team.not_recorded", path=str(TJ.path()), reason=reason))


def _check_declaration(decl: Declaration, t, say=_say) -> None:
    """Say — and write once — a declaration BOB did not write as it reads."""
    from bob import team_journal as TJ
    if decl.foreign_owner:
        say("  " + t("team.foreign_owner", path=str(CONF), owner=decl.foreign_owner))
    if decl.mail_foreign_owner:
        say("  " + t("team.mail_foreign_owner", path=str(MAIL_CONF), owner=decl.mail_foreign_owner))
    journal = TJ.load()
    if journal.unreadable:
        return  # root's journal, read by an ordinary account: not checked here
    if TJ.last_declaration_digest(journal) != decl.digest or decl.foreign_owner:
        say("  " + t("team.altered", path=str(CONF)))
        if not TJ.altered_already_recorded(journal, decl.digest):
            _record(t, "altered", say=say, digest=decl.digest)
    # v0.45.0 (B-045) — the masters' addresses, checked by whoever can read them.
    if not decl.mail_unreadable and TJ.last_mail_digest(journal) != decl.mail_digest:
        say("  " + t("team.mail_altered", path=str(MAIL_CONF)))
        if not TJ.altered_already_recorded(journal, decl.mail_digest, "mail_digest"):
            _record(t, "altered", say=say, path=str(MAIL_CONF), mail_digest=decl.mail_digest)


def full_sudo(account: str, _run=None, _read=None) -> "bool | None":
    """v0.45.0 (B-055 step 3) — whether *account* may run anything as root
    through sudo or doas: True, False (only some commands — ``sudo bob``),
    or None when it cannot be said (then nothing is refused on a guess).

    Measured on the real Fedora 44 (sudo 1.9.17p2, 28 November 2026), with
    ``LC_ALL=C``: an account limited to BOB lists ``(root) /usr/local/bin/bob``;
    one in ``wheel``, like root, ``(ALL) ALL``. A rule whose commands include
    ``ALL`` is full — a ``!`` exception beside it does not make it less so
    (it is bypassed by any other command)."""
    import subprocess
    from bob._privilege import privilege_prefix
    if os.geteuid() != 0:
        return None   # only root may list another account's rules: never spawned elsewhere
    tool = privilege_prefix()
    if tool == "doas":
        return _doas_full(account, _read)
    run = _run or (lambda args: subprocess.run(args, capture_output=True, text=True, timeout=15,
                                               env={"LC_ALL": "C", "LANG": "C", "PATH": os.environ.get("PATH", "")}))
    try:
        done = run(["sudo", "-n", "-l", "-U", account])
    except (OSError, subprocess.SubprocessError):
        return None
    out = done.stdout or ""
    if "is not allowed to run sudo" in out:
        return False
    if done.returncode != 0 or "may run the following commands" not in out:
        return None
    # One rule per "(runas) commands" line; a long command list wraps onto
    # indented lines that do not start with "(": joined to their rule, or an
    # ALL there would be missed and an administrator refused.
    rules: "list[str]" = []
    for line in out.split("may run the following commands", 1)[1].splitlines()[1:]:
        line = line.strip()
        if line.startswith("("):
            rules.append(line.split(")", 1)[1])
        elif line and rules:
            rules[-1] += " " + line
    for commands in rules:
        for tag in ("NOPASSWD:", "PASSWD:", "SETENV:", "NOSETENV:", "NOEXEC:", "EXEC:"):
            commands = commands.replace(tag, " ")
        if "ALL" in [c.strip() for c in commands.split(",")]:
            return True
    return False


def _read_doas_rules() -> str:
    """/etc/doas.conf, then each /etc/doas.d/*.conf — measured on the real
    Alpine 3.24.2: its ``permit persist :wheel`` is in /etc/doas.d/20-wheel.conf;
    reading doas.conf alone, a wheel administrator was not seen as one."""
    import glob
    parts = []
    for path in ["/etc/doas.conf", *sorted(glob.glob("/etc/doas.d/*.conf"))]:
        try:
            with open(path, encoding="utf-8") as fh:
                parts.append(fh.read())
        except FileNotFoundError:
            continue
    if not parts:
        raise FileNotFoundError("no doas rules")
    return "\n".join(parts)


def _doas_full(account: str, _read=None) -> "bool | None":
    """doas: a ``permit`` rule for the account (or one of its groups) as root
    with no ``cmd`` gives every command (doas.conf(5))."""
    import grp
    try:
        text = (_read or _read_doas_rules)()
    except OSError:
        return None
    try:
        groups = {g.gr_name for g in grp.getgrall() if account in g.gr_mem}
    except OSError:
        groups = set()
    for raw in text.splitlines():
        words = raw.split("#", 1)[0].split()
        if not words or words[0] != "permit":
            continue
        rest = [w for w in words[1:] if w not in ("nopass", "nolog", "persist", "keepenv")]
        if rest and rest[0] == "setenv":
            rest = rest[1:]
        if not rest:
            continue
        who = rest[0]
        if who != account and not (who.startswith(":") and who[1:] in groups):
            continue
        target = rest[rest.index("as") + 1] if "as" in rest[:-1] else "root"
        if target == "root" and "cmd" not in rest:
            return True
    return False


def gate(attribute: str, action: str, t, *, ask=None, say=None) -> bool:
    """Before *action*: True to carry it out, False when its author abandoned it.

    Without a declaration: True, silently. Within the author's perimeter:
    True, silently (nothing written). Outside: said, asked (``-y`` does not
    answer), written to the team journal whatever the answer.

    *ask* (question → bool) and *say* (one line) replace the terminal for a
    full-screen caller (--manage-logs): there a person is always there."""
    say = say or _say
    try:
        decl = load()
    except TeamError as exc:
        say("  " + t(f"team.err.{exc.key}", **exc.vars))
        return True  # BOB prevents nothing; the problem is said
    if decl is None:
        return True
    _check_declaration(decl, t, say)
    account = _actor()
    what = t(f"team.action.{action}")
    if account is None:
        say("  " + t("team.unattributed", action=what))
        _record(t, "attempt", say=say, action=action, attribute=attribute,
                outcome="unattributed", master=decl.master)
        return True
    if allows(decl, account, attribute):
        return True
    outside = t("team.outside", account=account, attribute=attribute, action=what,
                master=decl.master)
    # v0.45.0 (B-055 step 3, decided with the user, 28 November 2026) — a
    # member whose sudo or doas rules do not grant every command is refused:
    # the perimeter is applied (measured with an account limited to BOB, which
    # cannot get round it; BOB does not judge whether a listed command — a
    # shell, an editor — gives root anyway). One who may run anything is asked.
    if full_sudo(account) is False:
        say("")
        say("  ✖ " + outside)
        say("  " + t("team.refused", account=account))
        _record(t, "attempt", say=say, action=action, attribute=attribute,
                outcome="refused", account=account, master=decl.master)
        return False
    if ask is None and not _interactive():
        say("")
        say("  ⚠ " + outside)
        say("  " + t("team.no_terminal"))
        _record(t, "attempt", say=say, action=action, attribute=attribute,
                outcome="unconfirmed", account=account, master=decl.master)
        return True
    if ask is not None:
        confirmed = bool(ask(outside + " " + t("team.confirm")))
    else:
        from bob._tty import safe_input
        say("")
        say("  ⚠ " + outside)
        # The question on stderr, like the warning: stdout may be a --json file.
        print("  " + t("team.confirm") + " ", end="", file=sys.stderr, flush=True)
        confirmed = safe_input().strip().lower() in ("y", "yes", "o", "oui")
    _record(t, "attempt", say=say, action=action, attribute=attribute,
            outcome="confirmed" if confirmed else "abandoned",
            account=account, master=decl.master)
    if not confirmed:
        say("  " + t("team.abandoned"))
    return confirmed


# ---------------------------------------------------------------------------
# bob --team
# ---------------------------------------------------------------------------

def _account_exists(name: str) -> bool:
    import pwd
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def _split_attrs(values: "list[str]") -> "list[str]":
    attrs = [a.strip() for v in values for a in v.split(",") if a.strip()]
    unknown = [a for a in attrs if a not in ATTRIBUTES]
    if unknown:
        raise TeamError("unknown_attribute", attribute=", ".join(unknown),
                        known=", ".join(ATTRIBUTES))
    if not attrs:
        raise TeamError("no_attribute")
    return attrs


#: v0.45.0 (B-055 step 3, decided with the user, 28 November 2026) — the
#: team's one Linux group: it carries the shared reports and journals and the
#: proposed sudoers rule; the perimeters stay in this declaration.
GROUP = "bob"


def create_account(name: str) -> str:
    """The command that creates the account *name*, as this host has it."""
    from bob._privilege import with_privilege
    return with_privilege(f"sudo useradd -m {name}")


def find_group(_grp=None, _pwd=None):
    """``(group, owners)``: the Linux group named GROUP, or None, and the
    accounts whose primary group it is.

    v0.45.1 (B-061) — every use of the group asks here: an account's primary
    group is its own, never the team's, declared or not. Where accounts get a
    group of their own (useradd, adduser), an account named ``bob`` has one
    named ``bob``; renamed (``usermod -l``), it keeps it (measured on Debian
    13). Taken for the team's by its name alone, it gave that account the
    team's reports and journals (measured on Debian 13, Linux Mint 22.3 and
    Alpine 3.24), and BOB proposed adding the members to it."""
    import grp as _real_grp
    import pwd as _real_pwd
    _pwd = _pwd or _real_pwd
    try:
        group = (_grp or _real_grp).getgrnam(GROUP)
    except KeyError:
        return None, []
    owners = {pw.pw_name for pw in _pwd.getpwall() if pw.pw_gid == group.gr_gid}
    try:
        # asked by name too: a directory service may not list its accounts
        if _pwd.getpwnam(GROUP).pw_gid == group.gr_gid:
            owners.add(GROUP)
    except KeyError:
        pass
    return group, sorted(owners)


def team_group(_grp=None, _pwd=None):
    """The team's group, or None: absent, or an account's own."""
    group, owners = find_group(_grp, _pwd)
    return None if owners else group


def group_gap(decl: Declaration, _grp=None, _pwd=None) -> dict:
    """The declared accounts against the group's real members: ``exists``,
    ``missing`` (declared, not in it) and ``extra`` (in it, not declared).
    With ``personal`` — the accounts whose primary group it is — the group is
    theirs: ``added`` are the other declared accounts it holds."""
    declared = {*masters(decl), *decl.members} - {""}
    group, owners = find_group(_grp, _pwd)
    if group is None:
        return {"exists": False, "missing": sorted(declared), "extra": []}
    supplementary = set(group.gr_mem)
    if owners:
        return {"exists": True, "personal": owners, "missing": [], "extra": [],
                "added": sorted((supplementary & declared) - set(owners))}
    return {"exists": True, "missing": sorted(declared - supplementary),
            "extra": sorted(supplementary - declared)}


def group_lines(decl: Declaration, t, gap: "dict | None" = None) -> "list[str]":
    """What is said of the gap, each command on its own line — said, proposed,
    never run (decided with the user, 26 November 2026: accounts and groups
    are the administrator's)."""
    from bob._privilege import with_privilege
    gap = gap if gap is not None else group_gap(decl)
    lines: "list[str]" = []
    if gap.get("personal"):
        # v0.45.1 (B-061) — nothing is proposed that would open these accounts'
        # files; 0.45.0 proposed adding the members: the way back is said.
        lines.append(t("team.group.personal", group=GROUP, owners=", ".join(gap["personal"])))
        if gap["added"]:
            lines.append(t("team.group.personal_added", group=GROUP, accounts=", ".join(gap["added"])))
            lines += ["    " + with_privilege(f"sudo gpasswd -d {a} {GROUP}") for a in gap["added"]]
        return lines
    if not gap["exists"]:
        lines += [t("team.group.absent", group=GROUP), "    " + with_privilege(f"sudo groupadd {GROUP}")]
    if gap["missing"]:
        lines.append(t("team.group.missing", group=GROUP, accounts=", ".join(gap["missing"])))
        lines += ["    " + with_privilege(f"sudo usermod -aG {GROUP} {a}") for a in gap["missing"]]
    if gap["extra"]:
        lines.append(t("team.group.extra", group=GROUP, accounts=", ".join(gap["extra"])))
        lines += ["    " + with_privilege(f"sudo gpasswd -d {a} {GROUP}") for a in gap["extra"]]
    if not lines:
        lines.append(t("team.group.ok", group=GROUP))
    return lines


def show(t) -> "list[str]":
    """The declaration as it reads, and the reader's own perimeter."""
    decl = load()
    if decl is None:
        return [t("team.none", path=str(CONF))]
    # v0.43.0 — one column for the accounts, padded to the longest, so the
    # attributes start in one column too (CONVENTIONS.md: columns line up).
    master_label = t("team.master")
    width = max([len(master_label)] + [len(a) for a in decl.members])
    lines = [t("team.header", path=str(CONF)), ""]
    # v0.45.0 (B-049, B-045) — every master, with the address they are mailed at.
    for account in masters(decl):
        address = decl.mail.get(account)
        lines.append(f"  {master_label:<{width}} : {account}"
                     + ("  " + t("team.mail_of", address=address) if address else ""))
    for account in sorted(decl.members):
        attrs = ", ".join(perimeter(decl, account)) or t("team.no_attributes")
        lines.append(f"  {account:<{width}} : {attrs}")
    lines += mail_file_lines(decl, t)
    # v0.45.0 (B-055 step 3) — the declaration against the real group.
    lines += [""] + ["  " + ln for ln in group_lines(decl, t)]
    if decl.unread_lines:
        lines += ["", t("team.unread_lines", count=len(decl.unread_lines))]
        lines += [f"    {ln}" for ln in decl.unread_lines]
    account = _actor()
    lines.append("")
    if account is None:
        lines.append(t("team.you_unattributed"))
    else:
        mine = perimeter(decl, account)
        lines.append(t("team.you", account=account,
                       attributes=", ".join(mine) if mine else t("team.no_attributes")))
    lines += ["", t("team.mail_line", when=t(f"team.mail_when.{mail_when(decl)}"), at=mail_at(decl))]
    lines += ["", t("team.limits")]
    return lines


def mail_file_lines(decl: Declaration, t) -> "list[str]":
    """Why the masters' addresses are not shown, when they are not."""
    if decl.mail_foreign_owner:
        return ["", "  " + t("team.mail_foreign_owner", path=str(MAIL_CONF), owner=decl.mail_foreign_owner)]
    if decl.mail_unreadable == "denied":
        return ["", "  " + t("team.mail_root_only", path=str(MAIL_CONF))]
    if decl.mail_unreadable:
        why = decl.mail_unreadable
        reason = t(f"fixlog.unreadable.{why}") if why in ("link", "not_regular", "too_large") else why
        return ["", "  " + t("team.mail_unreadable", path=str(MAIL_CONF), reason=reason)]
    return []


def command(args: "list[str]", t, *, ask=None, say=None) -> "list[str]":
    """``bob --team <init|grant|revoke|remove> …``: change the declaration.
    Returns what to print; raises TeamError when nothing was done."""
    op, rest = (args[0], args[1:]) if args else ("", [])
    if op not in ("init", "grant", "revoke", "remove", "handover", "master",
                  "mail", "mail-when", "mail-at", "mail-summary"):
        raise TeamError("usage")
    if os.geteuid() != _CONF_UID:
        raise TeamError("needs_root")
    if op == "mail-summary":
        # v0.45.0 (B-045) — run by the daily timer (no login session): root's.
        if rest:
            raise TeamError("usage")
        from bob import team_mail
        return team_mail.summary(t)
    decl = load()
    if op == "init":
        if decl is not None:
            raise TeamError("exists", path=str(CONF))
        account = _actor()
        if account is None:
            raise TeamError("init_no_login")
        decl = Declaration(master=account)
        new_digest = write(decl)
        _record(t, "team", say=say, op="init", account=account, attributes=[], digest=new_digest,
                mail_digest=decl.mail_digest)
        return [t("team.done.init", account=account, path=str(CONF))]
    if decl is None:
        raise TeamError("no_declaration", path=str(CONF))
    if op in ("handover", "master"):
        return _masters_command(decl, op, rest, t, say=say)
    if op in ("mail", "mail-when", "mail-at"):
        return _mail_command(decl, op, rest, t, say=say)
    if not rest:
        raise TeamError("usage")
    account = rest[0]
    if account in masters(decl):
        raise TeamError("is_master", account=account)
    if account in _RESERVED:
        raise TeamError("reserved", account=account)
    if op == "remove":
        if len(rest) != 1:
            raise TeamError("usage")
        if account not in decl.members:
            raise TeamError("not_member", account=account)
        attrs: "list[str]" = []
    else:
        attrs = _split_attrs(rest[1:])
        if op == "grant" and not _account_exists(account):
            raise TeamError("no_account", account=account, cmd=create_account(account))
    if not gate("equipe", f"team_{op}", t, ask=ask, say=say):
        return []
    current = list(decl.members.get(account, []))
    if op == "grant":
        decl.members[account] = current + [a for a in attrs if a not in current]
    elif op == "revoke":
        if account not in decl.members:
            raise TeamError("not_member", account=account)
        decl.members[account] = [a for a in current if a not in attrs]
    else:
        del decl.members[account]
    new_digest = write(decl)
    _record(t, "team", say=say, op=op, account=account, attributes=attrs, digest=new_digest,
            mail_digest=decl.mail_digest)
    # v0.45.0 (B-052) — the team's notepad follows the team (decided with the
    # user): its ACL is brought back to the declared accounts.
    synced = _sync_notepad(decl, t, say)
    after = ", ".join(perimeter(decl, account)) if account in decl.members else ""
    return [t(f"team.done.{op}", account=account, attributes=after or t("team.no_attributes"))] \
        + ([synced] if synced else [])


def _as_master(decl: Declaration, action: str, t, say=None) -> str:
    """The master behind this command; a change of the masters or of their
    mail is a master's alone (B-049, decided with the user): anyone else is
    refused, and the refusal written to the team journal."""
    account = _actor()
    if account is None:
        raise TeamError("no_login")
    if account not in masters(decl):
        _record(t, "attempt", say=say, action=action, attribute="master",
                outcome="refused", account=account, master=decl.master)
        raise TeamError("not_master", account=account)
    return account


def _masters_command(decl: Declaration, op: str, rest: "list[str]", t, *, say=None) -> "list[str]":
    """``--team handover ACCOUNT`` and ``--team master add|remove ACCOUNT``
    (v0.45.0, B-049): at most three masters, never none; each change written
    to the team journal and mailed to the other masters."""
    from bob import team_mail
    if op == "handover":
        if len(rest) != 1:
            raise TeamError("usage")
        verb, account = "handover", rest[0]
    else:
        if len(rest) != 2 or rest[0] not in ("add", "remove"):
            raise TeamError("usage")
        verb, account = f"master_{rest[0]}", rest[1]
    actor = _as_master(decl, f"team_{verb}", t, say=say)
    before, before_mail = masters(decl), dict(decl.mail)
    if verb in ("handover", "master_add"):
        if account in before:
            raise TeamError("already_master", account=account)
        if account in _RESERVED:
            raise TeamError("reserved", account=account)
        if not _account_exists(account):
            raise TeamError("no_account", account=account, cmd=create_account(account))
    if verb == "master_add" and len(before) >= MAX_MASTERS:
        raise TeamError("masters_full", count=MAX_MASTERS)
    if verb == "master_remove":
        if account not in before:
            raise TeamError("not_a_master", account=account)
        if len(before) == 1:
            raise TeamError("last_master", account=account)
    after = list(before)
    if verb == "handover":
        after[after.index(actor)] = account
        decl.members[actor] = []          # stays in the team, with no attribute
        decl.mail.pop(actor, None)
    elif verb == "master_add":
        after.append(account)
    else:
        after.remove(account)
        decl.members[account] = []
        decl.mail.pop(account, None)
    if verb != "master_remove":
        decl.members.pop(account, None)   # a master has every attribute
    decl.master, decl.co_masters = after[0], after[1:]
    new_digest = write(decl)
    _record(t, "team", say=say, op=verb, account=account, attributes=[], digest=new_digest,
            mail_digest=decl.mail_digest)
    lines = [t(f"team.done.{verb}", account=account, actor=actor)]
    lines += team_mail.masters_changed(decl, verb, actor, account, before, t, before_mail)
    synced = _sync_notepad(decl, t, say)
    lines += [synced] if synced else []
    lines += team_mail.schedule(decl, t)
    return lines


def _mail_command(decl: Declaration, op: str, rest: "list[str]", t, *, say=None) -> "list[str]":
    """``--team mail ADDRESS|off``, ``--team mail-when each|first|summary|off``,
    ``--team mail-at HH:MM`` (v0.45.0, B-045): a master's; each change
    written to the team journal; the daily summary's timer follows."""
    from bob import team_mail
    if len(rest) != 1:
        raise TeamError("usage")
    value = rest[0].strip()
    if op == "mail":
        if value != "off" and not valid_address(value):
            raise TeamError("bad_address", address=value)
    elif op == "mail-when":
        if value not in MAIL_WHEN:
            raise TeamError("bad_when", value=value, known=", ".join(MAIL_WHEN))
    elif not valid_time(value):
        raise TeamError("bad_time", value=value)
    actor = _as_master(decl, "team_mail", t, say=say)
    if op == "mail":
        if value == "off":
            decl.mail.pop(actor, None)
        else:
            decl.mail[actor] = value
    elif op == "mail-when":
        decl.mail_when = "" if value == MAIL_WHEN_DEFAULT else value
    else:
        decl.mail_at = "" if value == MAIL_AT_DEFAULT else value
    new_digest = write(decl)
    verb = op.replace("-", "_")
    # The address itself is not written: the team journal is read by the
    # team (group bob), the addresses by root alone.
    _record(t, "team", say=say, op=verb, account=actor, attributes=[],
            value=("set" if value != "off" else "off") if op == "mail" else value,
            digest=new_digest, mail_digest=decl.mail_digest)
    done = {"mail": t("team.done.mail_off", account=actor) if value == "off"
            else t("team.done.mail", account=actor, address=value),
            "mail-when": t("team.done.mail_when", when=t(f"team.mail_when.{mail_when(decl)}")),
            "mail-at": t("team.done.mail_at", at=mail_at(decl))}[op]
    return [done] + team_mail.schedule(decl, t)


def _sync_notepad(decl: Declaration, t, say=None) -> "str | None":
    """The team's notepad opened to the team as it now is; what was done, or
    None. A failure is said, never raised: the declaration is written."""
    from bob import notepads
    try:
        return notepads.sync_team(decl, t, lambda kind, **data: _record(t, kind, say=say, **data))
    except (notepads.NotepadError, OSError) as exc:
        reason = t(f"notepads.err.{exc.key}", **exc.vars) if isinstance(exc, notepads.NotepadError) \
            else (exc.strerror or type(exc).__name__)
        (say or _say)("  " + t("notepads.sync_failed", reason=reason))
        return None


def run(args: "list[str]", t) -> int:
    """``bob --team [...]``: 0 done or shown, 3 nothing done (said why)."""
    try:
        lines = show(t) if not args else command(args, t)
    except TeamError as exc:
        print(t(f"team.err.{exc.key}", **exc.vars), file=sys.stderr)
        return 3
    from bob import _names
    for line in lines:
        print(_names.plain(line))
    return 0


def journal_lines(t) -> "tuple[list[str], int]":
    """``bob --team-journal``: the events, the chain's verdict first.
    Exit 0 intact, 2 broken, 4 could not be read (bob/journals.py)."""
    from bob import journals
    return journals.journal_lines("team", t)
