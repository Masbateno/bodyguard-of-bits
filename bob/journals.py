"""v0.43.0 (B-045) — the journals of what was done with BOB, one per domain.

Decided with the user (22 November 2026, evening): for follow-up, an action
leaves a trace whoever runs it, the team's master included — "outside the
declared perimeter" is marked on top, it does not replace the trace. One
journal per domain:

- ``team``  — the team declaration's changes, attempts outside a declared
  perimeter, actions with no login session (bob/team.py);
- ``cron``  — scheduled audits created, changed, removed; addresses added to or
  removed from the address book;
- ``admin`` — configuration (``--ignore``, ``--unignore``, ``--reconfigure``,
  ``--reset-baseline``, ``--test-email``, ``--test-webhook``,
  ``--install-completion``), reports deleted, and every change to what is
  recorded.

Kept even without a team, by default. What is recorded can be set per
category (``bob --journals``): ``cron``, ``carnet``, ``config``, ``rapports``.
Never switched off (decided): the team journal, and every change of these
settings — switching a journal off cannot be done silently.

Each journal is written like the journal of ``--fix --apply``
(bob/fix_journal.py, whose writer this uses): ``/var/log/bob/<name>.journal``,
root's, 0640 group adm, lines chained, append-only where the file system
allows it, each line also sent to the system log (``bob-<name>``). The same
limits: the digests are no signature; the witness makes a rewrite visible,
not impossible.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path

from bob import fix_journal as FJ

#: name → file name and system-log tag.
CHANNELS: "dict[str, tuple[str, str]]" = {
    "team":  ("team.journal", "bob-team"),
    "cron":  ("cron.journal", "bob-cron"),
    "admin": ("admin.journal", "bob-admin"),
}
#: The categories one can switch off, and the journal each one writes to.
CATEGORIES: "dict[str, str]" = {
    "cron": "cron", "carnet": "cron", "config": "admin", "rapports": "admin",
    # v0.45.0 (B-048) — the configuration files edited, restored, reloaded.
    "fichiers": "admin",
    # v0.51.0 (B-076) — the services started, stopped, restarted, reloaded,
    # enabled or disabled from bob --manage-services.
    "services": "admin",
    # v0.51.0 — the kernels removed from bob --manage-config.
    "noyaux": "admin",
}
#: Where the settings live (a seam for the tests).
SETTINGS = Path("/etc/bob/journals.conf")
_SETTINGS_UID = 0
_SETTINGS_MODE = 0o644
_HEADER = ("# BOB journals — what is recorded; written by `bob --journals`, not by hand\n"
           "# (a change by hand is seen and written to the admin journal).\n")


def _genesis(name: str) -> str:
    return FJ._digest(f"bob-{name}\0".encode())


def path(name: str) -> Path:
    return FJ.DIR / CHANNELS[name][0]


def witness_message(event: dict, digest: str) -> str:
    head = f"{event['kind']} id={event['id']} sha256={digest} body={FJ.body_digest(event)}"
    by = json.dumps(event.get("by", {}), sort_keys=True, separators=(",", ":"))
    rest = {k: v for k, v in event.items()
            if k not in ("kind", "id", "by", "v", "at", "host", "witness", "append_only", "prev")}
    return f"{head} by={by} " + json.dumps(rest, sort_keys=True, separators=(",", ":"),
                                          ensure_ascii=False)[:1500]


def append(channel: str, kind: str, **data) -> dict:
    """Write one event to journal *channel*; raises FixJournalError / OSError."""
    event = {"kind": kind, "id": secrets.token_hex(6), **data}
    return FJ._append(event, name=CHANNELS[channel][0], genesis=_genesis(channel),
                      tag=CHANNELS[channel][1], describe=witness_message)


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

@dataclass
class Event:
    number: int
    kind: str
    at: str
    who: dict
    data: dict


@dataclass
class Journal:
    name: str = ""
    events: "list[Event]" = field(default_factory=list)
    intact: bool = True
    broken_at: "int | None" = None
    unreadable: str = ""
    foreign_owner: str = ""
    #: v0.44.0 (B-050) — the files read, oldest first (archives, then the
    #: journal), with the number of each one's first line; archives unread.
    files: "list[tuple[str, int]]" = field(default_factory=list)
    skipped: int = 0
    #: v0.45.0 (B-050) — the deletion of the oldest archives, when recorded.
    deleted: "dict | None" = None


def parse(raw: str, name: str, start: "str | None" = None) -> Journal:
    journal = Journal(name=name)
    prev = start or _genesis(name)
    for number, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            event = None
        if not isinstance(event, dict) or event.get("prev") != prev:
            if journal.intact:
                journal.intact, journal.broken_at = False, number
            if not isinstance(event, dict):
                continue
        prev = FJ._digest(FJ._canonical(event))
        journal.events.append(Event(
            number=number, kind=str(event.get("kind", "")), at=str(event.get("at", "")),
            who=event.get("by") if isinstance(event.get("by"), dict) else {}, data=event))
    return journal


def load(name: str) -> Journal:
    """Journal *name* as it stands; absent is empty; unreadable says why (it
    is root's: an ordinary account cannot read it)."""
    chain = FJ.read_chain(CHANNELS[name][0], _genesis(name))
    if chain.raw is None:
        return Journal(name=name, intact=False, unreadable=chain.why or "")
    journal = parse(chain.raw, name, chain.start)
    journal.files, journal.skipped, journal.deleted = chain.files, chain.skipped, chain.deleted
    if chain.foreign:
        journal.intact = False
        journal.foreign_owner = chain.foreign
    return journal


def broken_where(journal, t) -> str:
    """Where a chain read over several files breaks: the line, and — when
    archives were read — the file and its line there."""
    return FJ.line_label(journal.files, journal.broken_at or 0, t)


# ---------------------------------------------------------------------------
# What is recorded
# ---------------------------------------------------------------------------

@dataclass
class Settings:
    off: "set[str]" = field(default_factory=set)
    #: v0.44.0 (B-050) — the journals' ceiling in bytes; 0: the default.
    max_size: int = 0
    digest: str = ""
    exists: bool = False
    unread_lines: "list[str]" = field(default_factory=list)
    foreign_owner: str = ""


def _digest_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def parse_settings(text: str) -> Settings:
    s = Settings(digest=_digest_text(text), exists=True)
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        cat, sep, value = (p.strip() for p in line.partition(":"))
        if sep and cat == "max-size":
            limit = _ceiling_value(value)
            if limit:
                s.max_size = limit
            else:
                s.unread_lines.append(raw)
            continue
        if not sep or cat not in CATEGORIES or value not in ("on", "off"):
            s.unread_lines.append(raw)
            continue
        if value == "off":
            s.off.add(cat)
    return s


def _ceiling_value(text: str) -> int:
    """A ceiling as written (``8M``, ``512K``, bytes) within its bounds, else 0."""
    from bob.manage_logs import parse_size
    try:
        limit = parse_size(text)
    except ValueError:
        return 0
    return limit if FJ.CEILING_MIN <= limit <= FJ.CEILING_MAX else 0


def render_settings(off: "set[str]", max_size: int = 0) -> str:
    text = _HEADER + "".join(f"{c}: {'off' if c in off else 'on'}\n" for c in CATEGORIES)
    return text + (f"max-size: {max_size}\n" if max_size else "")


def load_settings() -> Settings:
    """What is recorded. Absent: everything (the default). Unreadable: also
    everything — a setting not read never switches a journal off."""
    from bob.annotations import _read_raw
    raw, why, uid = _read_raw(SETTINGS, 64 << 10)
    if raw is None or (raw == "" and uid is None):
        return Settings(unread_lines=[f"({why})"] if raw is None else [])
    s = parse_settings(raw)
    if uid is not None and uid != _SETTINGS_UID:
        s.foreign_owner = FJ._owner_name(uid)
    return s


def write_settings(off: "set[str]", max_size: "int | None" = None) -> str:
    """*max_size* None keeps the ceiling as it is set."""
    if os.geteuid() != _SETTINGS_UID:
        from bob.team import TeamError
        raise TeamError("needs_root")
    from bob._atomic import atomic_write
    if max_size is None:
        max_size = load_settings().max_size
    text = render_settings(off, max_size)
    SETTINGS.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic_write(SETTINGS, text, mode=_SETTINGS_MODE)
    return _digest_text(text)


def _say(text: str) -> None:
    print(text, file=sys.stderr)


def _t():
    from bob import i18n
    return i18n.t


def _write(channel: str, kind: str, say, **data) -> None:
    try:
        append(channel, kind, **data)
    except (FJ.FixJournalError, OSError) as exc:
        t = _t()
        reason = (t(f"fix_journal.err.{exc.key}", **exc.vars) if isinstance(exc, FJ.FixJournalError)
                  else (exc.strerror or type(exc).__name__))
        (say or _say)("  " + t("journals.not_recorded", path=str(path(channel)), reason=reason))


def _settings_checked(say) -> Settings:
    """The settings, and — written once — a settings file BOB did not write."""
    s = load_settings()
    if not s.exists:
        return s
    journal = load("admin")
    if journal.unreadable:
        return s
    # v0.44.0 — the ceiling's changes rewrite the settings too.
    last = next((e.data.get("digest") for e in reversed(journal.events)
                 if e.kind in ("journals", "journals_ceiling")), None)
    if last == s.digest and not s.foreign_owner:
        return s
    (say or _say)("  " + _t()("journals.altered", path=str(SETTINGS)))
    if not any(e.kind == "journals_altered" and e.data.get("digest") == s.digest for e in journal.events):
        _write("admin", "journals_altered", say, digest=s.digest)
    return s


def record(category: str, kind: str, *, say=None, **data) -> None:
    """Write *kind* to the journal of *category* unless that category is
    switched off. Never raises: a trace that cannot be written is said."""
    if category in _settings_checked(say).off:
        return
    _write(CATEGORIES[category], kind, say, category=category, **data)


def record_address(event: str, address: str) -> None:
    """v0.46.0 (B-055 step 4) — the address book's trace (``carnet``): the
    book is the calling account's own file, written by it; the journal is
    root's. Root writes the intention, the address checked, who acts read by
    root (the login uid)."""
    from bob.config import _EMAIL_RE
    if event not in ("address_added", "address_removed") or not _EMAIL_RE.match(address or ""):
        raise ValueError(f"not an address book event: {event!r} {address!r}")
    record("carnet", event, address=address)


def record_report_deleted(path: str) -> None:
    """v0.46.0 (B-055 step 4) — a report deleted by the calling account (its
    own, or the team's, which its group writes), written by root: only a
    report's name, only once it is gone."""
    name = os.path.basename(path or "")
    if not os.path.isabs(path or "") or not name.startswith("bob_") or os.path.lexists(path):
        raise ValueError(f"not a deleted report: {path!r}")
    record("rapports", "report_deleted", path=path)


def set_categories(cats: "list[str]", on: bool, t, *, ask=None, say=None) -> "list[str]":
    """``sudo bob --journals on|off CAT[,CAT]``: always written (decided)."""
    from bob import team
    unknown = [c for c in cats if c not in CATEGORIES]
    if unknown or not cats:
        raise team.TeamError("journals_unknown", category=", ".join(unknown) or "—",
                             known=", ".join(CATEGORIES))
    if os.geteuid() != _SETTINGS_UID:
        raise team.TeamError("needs_root")
    if not team.gate("equipe", "journals", t, ask=ask, say=say):
        return []
    current = _settings_checked(say).off
    off = (current - set(cats)) if on else (current | set(cats))
    digest = write_settings(off)        # the ceiling kept as set
    _write("admin", "journals", say, categories=sorted(cats), state="on" if on else "off",
           off=sorted(off), digest=digest)
    return [t("journals.done", categories=", ".join(cats), state=t("journals.state_on") if on else t("journals.state_off"))]


def size_text(name: str, t) -> str:
    """How large journal *name* is (v0.43.0, asked by the user), against its
    ceiling, and its archives (v0.44.0, B-050). Absent and unreadable are
    said apart."""
    return file_size_text(path(name), t)


def any_present() -> bool:
    """v0.46.0 — whether the journal of fixes or one of BOB's journals is
    there: read by root under a split (/var/log/bob is 0750, group adm — the
    account behind sudo may not see into it; Python 3.12 and 3.13 raise there)."""
    try:
        return FJ.path().exists() or any(path(n).exists() for n in CHANNELS)
    except OSError:
        return False


def file_size_text(file: Path, t) -> str:
    """The same for any journal file — the journal of --fix --apply too."""
    from bob.manage_logs import _format_size
    file = Path(file)       # v0.46.0: its text, when root is asked for it
    try:
        archives = FJ.archive_names(file.name, file.parent)
    except OSError:
        archives = []
    archived = 0
    for name in archives:
        try:
            archived += (file.parent / name).stat().st_size
        except OSError:
            pass
    try:
        size = file.stat().st_size
    except FileNotFoundError:
        size = None
    except OSError:
        return t("journals.size_unknown")
    if size is None and not archives:
        return t("journals.size_absent")
    text = t("journals.size", size=_format_size(size or 0, t), ceiling=_format_size(FJ.ceiling(), t))
    if archives:
        text += t("journals.archives", count=len(archives), size=_format_size(archived, t))
    return text


def state_rows(t) -> "list[tuple[str, str]]":
    """One row per journal — its chain's state, then its size in one column
    (CONVENTIONS.md: columns line up) — with the row's kind for a screen."""
    states = []
    for name in CHANNELS:
        j = load(name)
        if j.unreadable:
            state, kind = t("journals.state_unreadable", name=name, reason=j.unreadable), "warn"
        elif j.intact and not j.foreign_owner:
            state, kind = t("journals.state_intact", name=name, count=len(j.events)), ("ok" if j.events else "body")
        else:
            state, kind = t("journals.state_broken", name=name, line=broken_where(j, t)), "alert"
        states.append((state.rstrip("."), kind, name))
    width = max(len(s) for s, _k, _n in states)
    return [(f"{s:<{width}} — {size_text(n, t)}", k) for s, k, n in states]


def show(t) -> "list[str]":
    """``bob --journals``: what is recorded, and each journal's state."""
    s = load_settings()
    lines = [t("journals.header", path=str(SETTINGS)), ""]
    # v0.43.0 — columns aligned on the longest of each (CONVENTIONS.md): the
    # French "NON enregistré" overran a fixed width of 12.
    states = {cat: t("journals.state_off") if cat in s.off else t("journals.state_on") for cat in CATEGORIES}
    cat_w = max(len(c) for c in CATEGORIES)
    state_w = max(len(x) for x in states.values())
    always = t("journals.always")
    lead_w = max(cat_w + 1 + state_w, len(always))
    for cat, name in CATEGORIES.items():
        lines.append(f"  {f'{cat:<{cat_w}} {states[cat]}':<{lead_w}} → {path(name)}")
    lines.append(f"  {always:<{lead_w}} → {path('team')}")
    if s.unread_lines:
        lines += ["", t("journals.unread_lines", count=len(s.unread_lines))]
    from bob.manage_logs import _format_size
    lines += ["", t("journals.ceiling_line", ceiling=_format_size(FJ.ceiling(), t),
                    default=_format_size(FJ.CEILING_DEFAULT, t), max=_format_size(FJ.CEILING_MAX, t))]
    lines.append("")
    lines += [text for text, _kind in state_rows(t)]
    return lines


#: v0.43.0 — the tone of each action (asked by the user, 23 November 2026):
#: green adds or turns on, red removes, turns off or alarms, yellow the rest.
_OP_TONE = {"init": "good", "grant": "good", "revoke": "bad", "remove": "bad",
            "unignore": "good", "ignore": "bad", "reset_baseline": "bad",
            "on": "good", "off": "bad",
            # v0.45.0 (B-049, decided with the user) — a change of the masters is always red.
            "handover": "bad", "master_add": "bad", "master_remove": "bad",
            # v0.46.0 (B-066) — who reads the shared reports and journals changes: red too.
            "group": "bad",
            # v0.46.0 (B-060) — a group command run from the screen: who reads changes too.
            "group_run": "bad",
            # v0.50.0 (B-064) — an account made from the screen: it adds.
            "account": "good"}
_KIND_TONE = {"cron_created": "good", "address_added": "good",
              "cron_removed": "bad", "address_removed": "bad", "report_deleted": "bad",
              "journals_altered": "bad", "altered": "bad",
              "cron_schedule": "neutral", "cron_email": "neutral", "cron_to_timer": "neutral"}
#: v0.43.0 (user, 23 November 2026) — the journal's columns line up: the team's
#: action word padded to the longest one (revoke, remove), the account to a
#: fixed width, the configuration's action word to the longest one. The
#: padding is outside the colour.
_TEAM_OP_WIDTH = max(len(op) for op in ("init", "grant", "revoke", "remove", "handover",
                                        "master_add", "mail_when"))
_ACCOUNT_WIDTH = 12
_CONFIG_OP_WIDTH = max(len(op) for op in ("ignore", "unignore", "reconfigure", "reset_baseline",
                                          "test_email", "test_webhook", "install_completion"))


def _padded(word: str, kind: str, width: int) -> str:
    from bob import _names
    return _names.tone(word, kind) + " " * max(0, width - len(word))


_OUTCOME_TONE = {"confirmed": "bad", "unconfirmed": "bad", "abandoned": "neutral",
                 "unattributed": "neutral", "refused": "good"}


def _lead(text: str, kind: str) -> str:
    """*text* with its action — the part before " — ", else all of it — in *kind*'s tone."""
    from bob import _names
    head, sep, rest = text.partition(" — ")
    return _names.tone(head, kind) + sep + rest


def event_text(event: Event, t) -> str:
    """One event, said in the reader's language, its action term in the
    colour of its effect (bob/_names.py)."""
    from bob import _names
    d = event.data
    k = event.kind
    if k == "attempt":
        outcome = d.get("outcome") if d.get("outcome") in ("confirmed", "abandoned", "unconfirmed",
                                                           "unattributed", "refused") else "unconfirmed"
        return _lead(t(_ATTEMPT_KEYS[outcome], action=t(f"team.action.{d.get('action', '')}"),
                       attribute=str(d.get("attribute", ""))), _OUTCOME_TONE[outcome])
    if k == "team":
        op = str(d.get("op", ""))
        return t("team.journal.team", op=_padded(op, _OP_TONE.get(op, "neutral"), _TEAM_OP_WIDTH),
                 account=_names.cell(str(d.get("account", "")), _ACCOUNT_WIDTH),
                 attributes=", ".join(d.get("attributes") or []) or _team_value(op, d.get("value"), t, d))
    if k == "mail":
        # v0.45.0 (B-045) — a mail to a master: sent (handed to sendmail), or not, and why.
        what = t(f"team_mail.what.{d.get('what', '')}")
        if d.get("day"):
            what += f" {d.get('day')}"
        if d.get("reported"):
            # v0.53.0 — handed to sendmail by that account, written by root as it reported.
            what += " " + t("team_mail.reported_by", account=str(d.get("reported")))
        if d.get("outcome") == "sent":
            return _lead(t("team.journal.mail_sent", what=what, to=str(d.get("account", ""))), "neutral")
        return _lead(t("team.journal.mail_not_sent", what=what, to=str(d.get("account", "")),
                       reason=t(f"team_mail.reason.{d.get('reason') or 'error'}")), "bad")
    if k == "mail_missed":
        return _lead(t("team.journal.mail_missed", day=str(d.get("day", "")),
                       reason=t(f"team_mail.missed.{d.get('reason') or 'unknown'}",
                                boot=str(d.get("detail", "")))), "bad")
    if k == "altered":
        return _lead(t("team.journal.altered"), "bad")
    if k == "archives_deleted":
        return _lead(t("journals.ev.archives_deleted", count=len(d.get("archives") or []),
                       archives=", ".join(d.get("archives") or [])), "bad")
    if k == "rotate":
        from bob.manage_logs import _format_size
        try:
            ceiling = _format_size(int(d.get("ceiling") or 0), t)
        except (TypeError, ValueError):
            ceiling = "?"
        return _lead(t("journals.ev.rotate", archive=str(d.get("archive", "")), ceiling=ceiling), "neutral")
    if k == "notepad":
        # v0.45.0 (B-052) — what was done to a notepad; never its text.
        op = str(d.get("op", ""))
        pad = str(d.get("notepad", ""))
        rights = ("rw" if d.get("read") and d.get("write") else "r" if d.get("read")
                  else "w" if d.get("write") else "none")
        fields = {"notepad": pad, "account": str(d.get("account", "")),
                  "accounts": ", ".join(d.get("accounts") or []) or "—",
                  "rights": t(f"notepads.rights.{rights}"),
                  "before": str(d.get("before", "?")), "after": str(d.get("after", "?"))}
        key = {"create": "team.journal.notepad_create", "team_sync": "team.journal.notepad_team_sync",
               "rights": "team.journal.notepad_rights", "edit": "team.journal.notepad_edit",
               "repair": "team.journal.notepad_repair"}.get(op)
        return _lead(t(key, **fields), "neutral") if key else k
    if k == "secret":
        # v0.50.0 (B-047) — what was run on the secret notepad: the action,
        # the entry's name, the code the screen reports; never a secret.
        action = str(d.get("action", ""))
        if action == "sync":
            return _lead(t("team.journal.secret_sync", accounts=", ".join(d.get("accounts") or []) or "—",
                           count=str(d.get("objects", "?"))), "neutral")
        known = action in ("show", "edit", "new", "delete", "reencrypt", "key")
        return _lead(t("team.journal.secret", action=t(f"team.journal.secret_action.{action if known else 'unknown'}"),
                       entry=str(d.get("entry", "")) or "—", code=str(d.get("rc", "—"))),
                     "bad" if action == "delete" else "neutral")
    if k == "config_file":
        # v0.45.0 (B-048) — a configuration file: which, what, the digests;
        # never its text.
        op = str(d.get("op", ""))
        fields = {"path": str(d.get("path", "")), "copy": str(d.get("copy", "")) or "—",
                  "before": str(d.get("before", ""))[:12], "after": str(d.get("after", ""))[:12],
                  "restored": str(d.get("restored", "")), "value": str(d.get("value", "")),
                  "outcome": str(d.get("outcome", "")),
                  "tool": t("config_files.tool." + str(d.get("tool", "ssh"))) if d.get("tool") else ""}
        key = {"edit": "journals.ev.file_edit", "restore": "journals.ev.file_restore",
               "copy_removed": "journals.ev.file_copy_removed", "reload": "journals.ev.file_reload",
               "copies": "journals.ev.file_copies", "path": "journals.ev.file_path",
               "add": "journals.ev.file_add", "remove": "journals.ev.file_remove",
               # v0.48.0 (B-071) — the timed rollback of an sshd file.
               "rollback_delay": "journals.ev.file_rollback_delay",
               "rollback_armed": "journals.ev.file_rollback_armed",
               "rollback_kept": "journals.ev.file_rollback_kept",
               "rollback": "journals.ev.file_rollback",
               "rollback_skipped": "journals.ev.file_rollback_skipped",
               "rollback_stale": "journals.ev.file_rollback_stale",
               "rollback_failed": "journals.ev.file_rollback_failed",
               # v0.48.0 (external review) — the rollback that could not be
               # armed, and the former text given back at once.
               "rollback_unarmed": "journals.ev.file_rollback_unarmed",
               "rollback_given": "journals.ev.file_rollback_given"}.get(op)
        tone = "bad" if op in ("restore", "copy_removed", "remove", "rollback", "rollback_skipped",
                               "rollback_stale", "rollback_failed", "rollback_unarmed",
                               "rollback_given") else "neutral"
        return _lead(t(key, **fields), tone) if key else k
    if k == "service":
        # v0.51.0 (B-076) — a service command run from bob --manage-services:
        # the command, its code, and the effect root read itself.
        op = str(d.get("op", ""))
        key = {"start": "journals.ev.service_start", "stop": "journals.ev.service_stop",
               "restart": "journals.ev.service_restart", "reload": "journals.ev.service_reload",
               "enable": "journals.ev.service_enable", "disable": "journals.ev.service_disable",
               "arm": "journals.ev.service_arm", "keep": "journals.ev.service_keep"}.get(op,
                                                                                         "journals.ev.service_other")
        effect = str(d.get("effect", ""))
        fields = {"unit": str(d.get("unit", "")) or "—", "command": str(d.get("value", "")) or "—",
                  "code": str(d.get("rc", "—")),
                  "effect": t("journals.ev.service_effect." + (effect if effect in ("done", "not_done", "unmeasured")
                                                                else "unmeasured"))}
        tone = "bad" if op in ("stop", "disable") else "good" if op in ("start", "enable") else "neutral"
        return _lead(t(key, **fields), tone)
    if k == "journals_ceiling":
        return _lead(t("journals.ev.journals_ceiling", value=str(d.get("value", ""))), "neutral")
    if k in ("config", "journals"):
        fields = {f: str(d.get(f, "")) for f in _EVENT_FIELDS}
        word = "op" if k == "config" else "state"
        width = _CONFIG_OP_WIDTH if k == "config" else 0
        fields[word] = _padded(fields[word], _OP_TONE.get(fields[word], "neutral"), width)
        return t(_EVENT_KEYS[k], **fields)
    if k in _EVENT_KEYS:
        return _lead(t(_EVENT_KEYS[k], **{f: str(d.get(f, "")) for f in _EVENT_FIELDS}),
                     _KIND_TONE.get(k, "neutral"))
    return k


_ATTEMPT_KEYS = {
    "confirmed": "team.journal.attempt_confirmed",
    "abandoned": "team.journal.attempt_abandoned",
    "unconfirmed": "team.journal.attempt_unconfirmed",
    "unattributed": "team.journal.attempt_unattributed",
    "refused": "team.journal.attempt_refused",
}
_EVENT_KEYS = {
    "cron_created": "journals.ev.cron_created",
    "cron_schedule": "journals.ev.cron_schedule",
    "cron_email": "journals.ev.cron_email",
    "cron_removed": "journals.ev.cron_removed",
    "cron_to_timer": "journals.ev.cron_to_timer",
    "address_added": "journals.ev.address_added",
    "address_removed": "journals.ev.address_removed",
    "config": "journals.ev.config",
    "report_deleted": "journals.ev.report_deleted",
    "journals": "journals.ev.journals",
    "journals_altered": "journals.ev.journals_altered",
}
def _team_value(op: str, value, t, data=None) -> str:
    """What a team event changed, when no attribute: the address of a master
    is not written (v0.45.0, B-045), only whether one was set."""
    if op == "group_run":
        # v0.46.0 (B-060) — a group command run from the screen: its words, its
        # code, and whether the group read as asked after it (root's measure).
        d = data or {}
        effect = d.get("effect") if d.get("effect") in ("done", "not_done") else "unknown"
        return t("team.journal.group_run", command=str(value or "—"), code=str(d.get("rc", "—")),
                 effect=t(f"team.journal.group_effect.{effect}"))
    if op == "key":
        # v0.50.0 (B-047) — a key declared for the secret notepad: its
        # fingerprint (public), or its withdrawal.
        return t("team.journal.key_none") if value in (None, "", "none") else t("team.journal.key",
                                                                               fingerprint=str(value))
    if op == "account":
        # v0.50.0 (B-064) — an account made from the screen: the access
        # chosen, the last command's code, whether root read it afterwards.
        d = data or {}
        access = value if value in ("password", "key", "none") else "unknown"
        effect = d.get("effect") if d.get("effect") in ("done", "not_done") else "unknown"
        return t("team.journal.account", access=t(f"team.journal.account_access.{access}"),
                 code=str(d.get("rc", "—")), effect=t(f"team.journal.account_effect.{effect}"))
    if op == "mail":
        return {"set": t("team.journal.mail_value_set"), "off": t("team.journal.mail_value_off")}.get(
            str(value), "—")
    return str(value or "—")


_EVENT_FIELDS = ("name", "schedule", "email", "address", "op", "value", "path",
                 "categories", "state")


def cron_origin(entry, t, journal: "Journal | None" = None) -> str:
    """When and by whom a scheduled audit was created (v0.43.0, asked by the
    user): from the cron journal when it holds the creation — the trace —
    else from the job's header ("created" line, then the "generated" date),
    said as the file's. The account is marked (bob/_names.py)."""
    from bob import _names
    from bob._python_support import display_date
    from bob.annotations import who_label
    from bob.fixlog import _lang, clock
    journal = journal if journal is not None else load("cron")
    found = None
    for ev in journal.events:
        if ev.kind == "cron_created" and ev.data.get("name") == entry.name:
            found = ev
    lang = _lang(t)
    if found is not None:
        return t("manage_cron.origin", date=display_date(found.at[:10], lang), time=clock(found.at)[:5],
                 who=_names.mark(who_label(found.who) if found.who else "?"))
    if entry.created_at:
        return t("manage_cron.origin_file", date=display_date(entry.created_at[:10], lang),
                 time=clock(entry.created_at)[:5], who=_names.mark(entry.created_by or "?"))
    if entry.generated:
        return t("manage_cron.origin_date_only", date=display_date(entry.generated[:10], lang))
    return t("manage_cron.origin_unknown")


def address_origin(address: str, t, journal: "Journal | None" = None) -> str:
    """When and by whom *address* was added to the address book (v0.43.0, asked
    by the user): the last addition the cron journal holds. The book's file
    keeps the addresses only; an address added before 0.43.0, or while the
    ``carnet`` category was off, says so. The account is marked."""
    from bob import _names
    from bob._python_support import display_date
    from bob.annotations import who_label
    from bob.fixlog import _lang, clock
    journal = journal if journal is not None else load("cron")
    found = None
    for ev in journal.events:
        if ev.kind == "address_added" and ev.data.get("address") == address:
            found = ev
    if found is None:
        return t("manage_cron.address_origin_unknown")
    return t("manage_cron.address_origin", date=display_date(found.at[:10], _lang(t)),
             time=clock(found.at)[:5], who=_names.mark(who_label(found.who) if found.who else "?"))


def journal_lines(name: str, t) -> "tuple[list[str], int]":
    """A journal in text, its chain's verdict first: 0 intact, 2 broken, 4 unreadable."""
    from bob import _names
    from bob.annotations import who_label
    journal = load(name)
    if journal.unreadable:
        return [t("journals.unreadable", path=str(path(name)), reason=journal.unreadable)], 4
    lines = []
    if journal.foreign_owner:
        lines.append(t("journals.foreign_owner", path=str(path(name)), owner=journal.foreign_owner))
    lines.append((t("journals.state_intact", name=name, count=len(journal.events)) if journal.intact
                  else t("journals.state_broken", name=name, line=broken_where(journal, t))).rstrip(".")
                 + " — " + size_text(name, t))
    if journal.skipped:
        from bob.manage_logs import _format_size
        lines.append(t("journals.skipped", count=journal.skipped, budget=_format_size(FJ.CHAIN_BUDGET, t)))
    if journal.deleted:
        lines.append(deleted_text(journal.deleted, t))
    lines.append("")
    # v0.43.0 (user, 23 November 2026) — the columns line up, as everywhere in
    # BOB (CONVENTIONS.md): the author padded to the longest author of this
    # journal, the action — the part before " — " — to its longest action, so
    # every detail starts in one column. Widths are measured on the visible
    # text, the marks left out.
    rows = [(who_label(ev.who) if ev.who else "?", event_text(ev, t), ev) for ev in journal.events]
    who_w = max((len(w) for w, _x, _e in rows), default=0)
    heads = [_names.plain(text).partition(" — ") for _w, text, _e in rows]
    head_w = max((len(h) for h, sep, _r in heads if sep), default=0)
    for (who, text, ev), (head, sep, _rest) in zip(rows, heads, strict=True):
        if sep:
            marked_head, _s, marked_rest = text.partition(" — ")
            text = marked_head + " " * (head_w - len(head)) + " — " + marked_rest
        lines.append(f"  {ev.number:>4}  {ev.at}  {_names.cell(who, who_w)}  {text}")
    return lines, (0 if journal.intact and not journal.foreign_owner else 2)


def set_max_size(text: str, t, *, ask=None, say=None) -> "tuple[str, list[str]]":
    """``sudo bob --journals max-size SIZE`` (v0.44.0, B-050): the journals'
    ceiling, 64 KiB to 16 MiB; ``default`` for 8 MiB. Said before it is set,
    as decided with the user: nothing is cut — past the ceiling a journal is
    archived and the next one chained to it; BOB deletes an archive only when asked (v0.45.0), so the
    space they take keeps growing. Always written to the admin journal.
    Returns (tone, lines): tone "done", or "info" when abandoned."""
    from bob import team
    from bob.manage_logs import _format_size
    raw = text.strip()
    limit = 0 if raw.lower() in ("default", "défaut", "defaut") else _ceiling_value(raw)
    if not limit and raw.lower() not in ("default", "défaut", "defaut"):
        raise team.TeamError("journals_max_size", value=raw, min=_format_size(FJ.CEILING_MIN, t),
                             max=_format_size(FJ.CEILING_MAX, t))
    if os.geteuid() != _SETTINGS_UID:
        raise team.TeamError("needs_root")
    if not team.gate("equipe", "journals_ceiling", t, ask=ask, say=say):
        return "info", [t("manage_logs.cancelled")]
    shown = _format_size(limit or FJ.CEILING_DEFAULT, t)
    question = t("journals.max_size_warning", ceiling=shown)
    if ask is not None:
        confirmed = bool(ask(question))
    else:
        from bob._tty import safe_input
        print("  " + question + " [y/N] ", end="", flush=True)
        confirmed = safe_input().strip().lower() in ("y", "yes", "o", "oui")
    if not confirmed:
        return "info", [t("manage_logs.cancelled")]
    current = _settings_checked(say)
    digest = write_settings(current.off, limit)
    _write("admin", "journals_ceiling", say, value=raw, max_size=limit, digest=digest)
    return "done", [t("journals.max_size_set", ceiling=shown)]


def deleted_text(event: dict, t) -> str:
    """The line said above a journal whose oldest archives were deleted."""
    who = (event.get("by") or {}).get("login") or (event.get("by") or {}).get("sudo") or "?"
    return t("journals.archives_deleted", count=len(event.get("archives") or []), who=who,
             at=str(event.get("at", ""))[:16].replace("T", " "))


#: The journals --journals delete-archives names: the three, and the journal of fixes.
_DELETABLE = tuple(CHANNELS) + ("fixes",)


def delete_archives(which: str, count_text: str, t, *, ask=None, say=None) -> "list[str]":
    """``sudo bob --journals delete-archives NAME N`` (v0.45.0, B-050 — the
    master's action, which they may delegate with the attribute ``archives``):
    the *N* oldest archives of journal *NAME* deleted, asked first, written in
    the journal itself. Without a team, root's, as every administration."""
    from bob import team
    if which not in _DELETABLE:
        raise team.TeamError("journals_usage")
    try:
        count = int(count_text)
    except ValueError:
        raise team.TeamError("journals_usage") from None
    if not team.gate("archives", "delete_archives", t, ask=ask, say=say):
        return [t("team_wizard.cancelled")]
    question = t("journals.delete_archives_confirm", count=count, name=which)
    if ask is not None:
        confirmed = bool(ask(question))
    else:
        from bob._tty import safe_input
        if not sys.stdin.isatty():
            raise team.TeamError("delete_archives_terminal")
        print("  " + question + " ", end="", file=sys.stderr, flush=True)
        confirmed = safe_input().strip().lower() in ("y", "yes", "o", "oui")
    if not confirmed:
        return [t("team_wizard.cancelled")]
    try:
        if which == "fixes":
            event = FJ.delete_archives(count)
        else:
            event = FJ.delete_archives(count, name=CHANNELS[which][0], genesis=_genesis(which),
                                       tag=CHANNELS[which][1], describe=witness_message)
    except FJ.FixJournalError as exc:
        raise team.TeamError("delete_archives_failed",
                             reason=t(f"fix_journal.err.{exc.key}", **exc.vars)) from None
    return [t("journals.archives_deleted_done", count=len(event.get("archives") or []), name=which)]


def run(args: "list[str]", t) -> int:
    """``bob --journals [on|off CAT[,CAT] | show NAME | max-size SIZE]``."""
    from bob import team
    try:
        if not args:
            lines, code = show(t), 0
        elif args[0] in ("on", "off") and len(args) >= 2:
            cats = [c.strip() for a in args[1:] for c in a.split(",") if c.strip()]
            lines, code = set_categories(cats, args[0] == "on", t), 0
        elif args[0] == "show" and len(args) == 2 and args[1] in CHANNELS:
            lines, code = journal_lines(args[1], t)
        elif args[0] == "max-size" and len(args) == 2:
            lines, code = set_max_size(args[1], t)[1], 0
        elif args[0].startswith("max-size=") and len(args) == 1:
            lines, code = set_max_size(args[0].split("=", 1)[1], t)[1], 0
        elif args[0] == "delete-archives" and len(args) == 3:
            lines, code = delete_archives(args[1], args[2], t), 0
        else:
            raise team.TeamError("journals_usage")
    except team.TeamError as exc:
        print(t(f"team.err.{exc.key}", **exc.vars), file=sys.stderr)
        return 3
    from bob import _names
    for line in lines:
        print(_names.plain(line))          # the screen's name marks, not printed
    return code
