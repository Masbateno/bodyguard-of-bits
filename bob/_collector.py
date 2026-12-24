"""v0.45.0 (B-055, step 2) — root collects; the calling account does the rest.

Asked by the user (24 November 2026): BOB ran as root from start to end, so
granting ``sudo bob`` granted root. Designed with the user (28 November 2026):
``sudo bob`` starts as root and splits in two —

- the **child** becomes the account behind sudo or doas and does everything
  else: analysis, score, screens, reports, history, network;
- the **parent** stays root and no longer runs the audit: it keeps the
  collection and a few checked operations (``_WRITES``). The child asks it for a
  snapshot *by name*; the parent runs that one collection from a closed list
  and sends the result back. It never receives anything but a name and a few
  checked arguments, and the child never sends it code or data to unpickle:
  the snapshots travel root → child only.

Measured before this was written (``~/.cache/bob-fieldtest/wip0450``): the 67
``from_system()`` collections all produce picklable snapshots; a traced root
audit on the real Fedora 44 made 57 distinct reads outside them — the system
ones are added here as named operations, the rest (history, baseline, the
team declaration) belong to the calling account.

Without an account behind root (a root login, cron), nothing splits: the
audit stays root, as before, and says so.
"""

from __future__ import annotations

import importlib
import json
import os
import pickle
import signal
import struct
import sys

#: Raised in the child when a collection failed in the parent: the runner's
#: fault isolation degrades that section, as when it failed in-process.
class CollectionFailed(OSError):
    """An OSError: every place a journal write may fail already catches one
    and says it (found on the real Fedora, 28 November 2026: a refusal raised
    as a plain Exception stopped --fix --apply with "Fatal error")."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(0, f"{kind}: {message}")
        self.kind = kind


class Op:
    """One collection the parent may run: *target* resolved in *module*;
    *kwargs* the names it accepts, each with the check its value must pass;
    *sites* the (module, name) places the child's proxy replaces it in;
    *adapt* turns the sent values into the call (the services registry is
    loaded by root itself, its sets sent as lists); *dialog* — v0.46.0 (B-055
    step 4) — an operation of a screen, see :func:`_dialog_call`; *scope* —
    v0.46.0 — the one split that serves it, for an operation whose perimeter
    root asked before that split (None: every split)."""

    def __init__(self, module, target, kwargs=None, sites=(), adapt=None, dialog=False, scope=None):
        self.module, self.target = module, target
        self.kwargs = kwargs or {}
        self.sites = tuple(sites)
        self.adapt = adapt
        self.dialog = dialog
        self.scope = scope


#: v0.46.0 (B-055 step 4) — the scopes root has opened: "cron" once the
#: perimeter of the scheduled audits (config) was asked by root — before the
#: split of --install-cron / --manage-cron, or when a screen opens the jobs
#: from the switcher (:func:`open_scope`). Kept by root across the fork.
_SCOPES: "set[str]" = set()

#: What each scope asks before it opens: the perimeter's attribute and action.
_SCOPE_GATES = {"cron": ("config", "manage_cron")}


def mark_open(scope: str) -> None:
    """Root asked this scope's perimeter itself (the entry point did)."""
    _SCOPES.add(scope)


def open_scope(scope: str, t, *, ask=None, say=None) -> bool:
    """A screen opens the operations of *scope*: root asks its perimeter once
    (v0.46.0 — found writing bloc C: the switcher, F2-F6, opened the jobs
    without the config perimeter --manage-cron asks; since 0.44.0)."""
    if scope in _SCOPES:
        return True
    from bob import team
    attribute, action = _SCOPE_GATES[scope]
    if not team.gate(attribute, action, t, ask=ask, say=say):
        return False
    _SCOPES.add(scope)
    return True


# ---------------------------------------------------------------------------
# v0.46.0 (B-055 step 4, designed with the user, 3 December 2026) — screens
# ---------------------------------------------------------------------------
# A screen's operation talks: it says lines and may ask a question. Neither a
# function nor a terminal crosses to root. The child sends its language, the
# answers already given, and whether a person can be asked; root runs the
# operation with its own ``t``, a ``say`` that collects, and an ``ask`` that
# replays those answers and stops at the first one it lacks (``_Question``).
# The child asks the person and sends the request again. An operation asks
# before it writes (tested): replayed, it writes once.

#: What root supplies itself — a value sent under one of these names is refused.
_ROOT_SUPPLIED = ("t", "ask", "say", "record", "decl")

#: The errors that travel back as themselves (key and values), so the screen
#: says what it said when it ran as root.
_KNOWN_ERRORS = {"bob.team.TeamError", "bob.notepads.NotepadError",
                 "bob.fix_journal.FixJournalError",
                 # v0.46.0 (B-055 step 4, blocs C and D)
                 "bob.annotations.NoteError", "bob.config_files.ConfigError",
                 "bob.sysinfo.RedirectedOutOfHome"}


class _Question(Exception):
    def __init__(self, text: str, said: "list[str]") -> None:
        super().__init__(text)
        self.text, self.said = text, said


def _answers(v) -> bool:
    return isinstance(v, list) and len(v) <= 8 and all(type(x) is bool for x in v)


def _lang(v) -> bool:
    from bob.i18n import SUPPORTED_LANGS
    return v in SUPPORTED_LANGS


def _dialog_call(real, kwargs: dict):
    """Root's side of a screen's operation: ``{"said": lines, "value": v}``,
    or ``_Question`` raised at the first question without an answer. Root
    supplies ``t`` (in the child's language), ``say``, ``ask``, ``record`` (to
    the team journal, the author read by root) and ``decl`` (the declaration
    root reads itself) — never the child."""
    import inspect
    from bob import i18n
    kwargs = dict(kwargs)
    answers = list(kwargs.pop("answers", []))
    lang = kwargs.pop("lang", i18n.DEFAULT_LANG)
    terminal = kwargs.pop("terminal", True)
    params = inspect.signature(real).parameters
    said: "list[str]" = []

    def say(text: str = "") -> None:
        said.append(str(text))

    def ask(question: str) -> bool:
        if answers:
            return answers.pop(0)
        raise _Question(str(question), list(said))

    before = i18n.current_lang()
    i18n.init(lang)
    try:
        supplied = {"t": i18n.t, "say": say, "ask": ask if terminal else None}
        if "record" in params:
            from bob import team
            supplied["record"] = lambda kind, **data: team._record(i18n.t, kind, say=say, **data)
        if "decl" in params:
            from bob import team
            supplied["decl"] = team.load()
        value = real(**{k: v for k, v in supplied.items() if k in params}, **kwargs)
    finally:
        i18n.init(before)
    return {"said": said, "value": value}


def _is_str_list(v) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v) and len(v) <= 4096


def _int(v) -> bool:
    return type(v) is int and 0 <= v <= 3650


def _bool(v) -> bool:
    return type(v) is bool


def _short_str(v) -> bool:
    return isinstance(v, str) and len(v) <= 64


def _str_or_none(v) -> bool:
    return v is None or (isinstance(v, str) and len(v) <= 1 << 20)


def _services(real):
    """``ServiceSnapshot.collect`` / ``collect_all``: the registry loaded by
    root (the child's object is not sent), the port sets sent as lists.

    v0.54.0 (B-103, measured on a real Mint, 18 December 2026) — root loaded
    the registry with the plugins of the account behind sudo, and read the
    config files they named: an account allowed only ``sudo bob`` got the
    port of a root-only file into its audit. Root loads BOB's own services
    now; the plugins come from the child, read as the account, and root
    takes them stripped of every file they name (bob/registry.py)."""
    def call(**kw):
        from bob.registry import ServiceRegistry, taken_from_the_child
        sent = kw.pop("plugins", None) or []
        for name in ("loopback_ports", "all_listening_ports"):
            if kw.get(name) is not None:
                kw[name] = set(kw[name])
        own = ServiceRegistry.load(plugins=False)
        plugins = taken_from_the_child(sent, {s.id for s in own.all()})
        return real(ServiceRegistry(own.all() + plugins, frozenset(s.id for s in plugins)), **kw)
    return call


def _account_in_event(real):
    """v0.53.1 (B-100) — ``team_journal.append``: the account an event names
    (and the masters' mail with it) is the one root measures itself, the
    login uid (``team._actor()``), never the one the child sends — as ``by``
    already was. Root measuring none: "?"."""
    def call(**kw):
        if "account" in kw:
            from bob import team
            kw["account"] = team._actor() or "?"
        return real(**kw)
    return call


def _account_whose_rules(real):
    """v0.53.1 (B-100) — ``team.full_sudo``: the rules read are those of the
    account root measures (the login uid), never of one the child names —
    which would tell any account another's sudo rules. Root measuring none:
    None (it cannot be said; nothing is refused on a guess)."""
    def call(**kw):
        from bob import team
        account = team._actor()
        return real(account) if account else None
    return call


def _services_args(args, kwargs):
    """The child's side: the registry's plugins sent as data (v0.54.0,
    B-103 — root reads none of the account's files), the sets as lists."""
    kw = dict(kwargs)
    registry = kw.pop("registry", None)
    if args:
        registry, args = args[0], args[1:]
    from bob.registry import MAX_SENT_PLUGINS, as_sent
    plugins = getattr(registry, "plugins", None)
    kw["plugins"] = [as_sent(s) for s in plugins()][:MAX_SENT_PLUGINS] if callable(plugins) else []
    for name, value in zip(("ufw_rules", "loopback_ports", "all_listening_ports"), args, strict=False):
        kw[name] = value
    for name in ("loopback_ports", "all_listening_ports"):
        if isinstance(kw.get(name), (set, frozenset)):
            kw[name] = sorted(kw[name])
    return kw


def _plugin_entries(v) -> bool:
    """v0.54.0 (B-103) — the plugins a child sends: a bounded list of
    objects; each is checked again, as a plugin file's entry, by root."""
    from bob.registry import MAX_SENT_PLUGINS
    return isinstance(v, list) and len(v) <= MAX_SENT_PLUGINS and all(isinstance(e, dict) for e in v)


_PORTS = {"ufw_rules": _str_or_none, "loopback_ports": lambda v: v is None or _is_str_list(v),
          "all_listening_ports": lambda v: v is None or _is_str_list(v), "plugins": _plugin_entries}

#: Measured outside ``from_system`` on the real Fedora 44 (28 November 2026).
_FUNCTIONS: "dict[str, Op]" = {
    "sysinfo.collect_system_info": Op("bob.sysinfo", "collect_system_info",
                                      {"version": _short_str, "lang": _short_str},
                                      sites=(("bob.sysinfo", "collect_system_info"),
                                             ("bob.__main__", "collect_system_info"))),
    "sysinfo.detect_network_context": Op("bob.sysinfo", "detect_network_context", {"offline": _bool},
                                         sites=(("bob.sysinfo", "detect_network_context"),
                                                ("bob.__main__", "detect_network_context"))),
    "sysinfo.detect_default_profile": Op("bob.sysinfo", "detect_default_profile",
                                         sites=(("bob.sysinfo", "detect_default_profile"),
                                                ("bob.__main__", "detect_default_profile"))),
    "ufw.read_outward_interfaces": Op("bob.checks._ufw", "read_outward_interfaces",
                                      sites=(("bob.checks._ufw", "read_outward_interfaces"),)),
    "ufw.read_app_profiles": Op("bob.checks._ufw", "read_app_profiles",
                                sites=(("bob.checks._ufw", "read_app_profiles"),)),
    "firewalld.strict_forward_ports": Op("bob.checks._firewalld", "strict_forward_ports",
                                         {"chain": lambda v: v is None or _short_str(v)},
                                         sites=(("bob.checks._firewalld", "strict_forward_ports"),)),
    "services.collect": Op("bob.checks.services", "ServiceSnapshot.collect", _PORTS,
                           sites=(("bob.checks.services", "ServiceSnapshot.collect"),), adapt=_services),
    "services.collect_all": Op("bob.checks.services", "ServiceSnapshot.collect_all", _PORTS,
                               sites=(("bob.checks.services", "ServiceSnapshot.collect_all"),),
                               adapt=_services),
}

def _text(limit):
    return lambda v: isinstance(v, str) and len(v) <= limit


def _one_of(*values):
    return lambda v: v in values


def _int_or_none(v) -> bool:
    return v is None or (type(v) is int and -(1 << 31) <= v < (1 << 31))


def _seconds(v) -> bool:
    return v is None or (type(v) in (int, float) and 0 <= v < 1e7)


def _int_ports_or_none(v) -> bool:
    """A list of TCP ports (the SSH ones a ufw enable keeps), or None (the
    listening set was not read). v0.59.0 (B-126 lot 3)."""
    return v is None or (isinstance(v, list) and len(v) <= 64
                         and all(type(p) is int and 0 < p < 65536 for p in v))


def _sysctl_action(v) -> bool:
    """A sysctl fix as BOB writes it: a kernel parameter's name, a file under
    /etc/sysctl.d — never another path, never a command."""
    import re
    if not isinstance(v, dict) or v.get("kind") != "sysctl":
        return False
    items = v.get("params") if "params" in v else [v]
    if not isinstance(items, list) or not items or len(items) > 64:
        return False
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("param", ""), str):
            return False
        if not re.fullmatch(r"[A-Za-z0-9_./-]{1,200}(\s*=\s*[A-Za-z0-9_. -]{0,100})?", item.get("param", "")):
            return False
        conf = item.get("conf")
        if conf is not None and not _sysctl_target(conf):
            return False
    return True


def _sysctl_target(conf) -> bool:
    """Where a sysctl fix may persist: a file of /etc/sysctl.d, or — read by
    root itself, not sent — the real path of a boot file under /etc that sets
    keys after BOB's (``durable_sysctl_conf``: measured on Linux Mint 22.3,
    /etc/sysctl.d/99-sysctl.conf is a link to /etc/sysctl.conf)."""
    import re
    if not isinstance(conf, str) or len(conf) > 256 or ".." in conf:
        return False
    if re.fullmatch(r"/etc/sysctl\.d/[A-Za-z0-9_.-]{1,96}\.conf", conf):
        return True
    from bob.checks._run import read_sysctl_boot_files
    allowed = {os.path.realpath(path) for _name, path, _s in read_sysctl_boot_files() if path.startswith("/etc/")}
    return conf in allowed


def _action_or_none(v) -> bool:
    """A command written as a command has no action: None, or an empty value
    (found on the real Fedora, 28 November 2026: ``dnf upgrade`` was refused
    and BOB stopped)."""
    return not v or _sysctl_action(v)


#: v0.45.0 (B-055 step 3) — the writes the child asks root for, each field
#: checked; who acts is never sent: root reads it itself (the login uid).
_WRITES: "dict[str, Op]" = {
    # v0.53.0 (B-055 step 5, block A — decided with the user, 14 December
    # 2026) — the team's daily summary, prepared by root, handed to sendmail
    # by the account bob-audit: what sendmail answered for mail *index* of
    # root's own plan (bob/team_mail.py); served to that split only.
    "team_mail.reported": Op("bob.team_mail", "reported", {
        "index": _int, "outcome": _one_of("sent", "not_sent"),
        "reason": _one_of("", "offline", "no_sendmail", "rejected", "error")},
        sites=(("bob.team_mail", "reported"),), scope="team_summary"),
    "team_journal.append": Op("bob.team_journal", "append", {
        "kind": _one_of("attempt", "altered"), "action": _text(64), "attribute": _text(64),
        "outcome": _one_of("confirmed", "abandoned", "unconfirmed", "unattributed", "refused"),
        "account": _text(64), "master": _text(64), "digest": _text(128)},
        sites=(("bob.team_journal", "append"),), adapt=_account_in_event),
    "team.full_sudo": Op("bob.team", "full_sudo", {"account": _text(64)}, sites=(("bob.team", "full_sudo"),),
                         adapt=_account_whose_rules),
    "fix_journal.check_writable": Op("bob.fix_journal", "check_writable", {"name": lambda v: v is None},
                                     sites=(("bob.fix_journal", "check_writable"),)),
    "fix_journal.start": Op("bob.fix_journal", "start", {
        "finding": _text(256), "message": _text(4000), "command": _text(4000),
        "how": _one_of("shell", "native"), "action": _action_or_none, "unasked": _bool},
        sites=(("bob.fix_journal", "start"),)),
    "fix_journal.finish": Op("bob.fix_journal", "finish", {
        "entry_id": _text(32), "status": _one_of("ok", "failed", "timeout", "unconfirmed"),
        "rc": _int_or_none, "error": _text(8000), "seconds": _seconds},
        sites=(("bob.fix_journal", "finish"),)),
    "fixes.apply_native": Op("bob.fixes", "apply_native_for_caller", {"action": _sysctl_action},
                             sites=(("bob.fixes", "_apply_native"),)),
}
_FUNCTIONS.update(_WRITES)


def _team_args(v) -> bool:
    """``bob --team`` words: a few, each short (an address is the longest) —
    or a list of attributes, as long as every attribute joined. v0.51.0 —
    measured by the user (12 December 2026): "all attributes" granted from
    the screen under sudo, 259 characters with 0.51.0's new attributes, was
    refused at a fixed 254 and the screen stopped."""
    return isinstance(v, list) and 1 <= len(v) <= 8 and all(_team_word(x) for x in v)


def _team_word(x) -> bool:
    if not isinstance(x, str) or not x:
        return False
    if len(x) <= 254:
        return True
    from bob import team
    return len(x) <= len(",".join(team.ATTRIBUTES)) and all(a in team.ATTRIBUTES for a in x.split(","))


def _journal_name(v) -> bool:
    return v in ("team", "cron", "admin")


def _journal_file(v) -> bool:
    """The journal of fixes or one of BOB's journals, by its path (the size said)."""
    from bob import fix_journal as FJ
    from bob import journals as J
    return isinstance(v, str) and v in {str(FJ.path()), *(str(J.path(n)) for n in J.CHANNELS)}


def _rights(v) -> bool:
    return type(v) is int and 0 <= v <= 6


def _rights_map(v) -> bool:
    """A notepad's new rights, account by account: as many as a team has."""
    return isinstance(v, dict) and 1 <= len(v) <= 64 \
        and all(isinstance(k, str) and 0 < len(k) <= 64 and _rights(r) for k, r in v.items())


def _group_argv(v) -> bool:
    """v0.46.0 (B-060) — a group command as BOB proposes it, plain names."""
    from bob.team import GroupCommand
    return GroupCommand.from_argv(v) is not None


def _exit_code(v) -> bool:
    return type(v) is int and -255 <= v <= 255


def _new_account(v) -> bool:
    """v0.50.0 (B-064) — a name as BOB makes accounts (Debian's rule)."""
    from bob.account_create import NAME_RE
    return type(v) is str and bool(NAME_RE.match(v))


def _secret_action(v) -> bool:
    from bob.secret import ACTIONS
    return v in ACTIONS


def _secret_entry(v) -> bool:
    from bob.secret import valid_entry
    return v == "" or valid_entry(v)


def _access(v) -> bool:
    from bob.account_create import ACCESS
    return v in ACCESS


def _kernel_release(v) -> bool:
    """v0.51.0 — a kernel release as uname -r writes it (never an option)."""
    import re
    return type(v) is str and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_~-]{0,200}", v))


def _kernel_argv(v) -> bool:
    """v0.51.0 — a kernel's removal as BOB proposes it."""
    from bob.kernels import is_proposed
    return isinstance(v, list) and all(type(x) is str for x in v) and is_proposed(v)


def _service_verb(v) -> bool:
    from bob.service_control import VERBS
    return v in VERBS


def _service_unit(v) -> bool:
    """v0.51.0 (B-076) — a service unit's name as BOB passes it (never an option, never a pattern);
    v0.52.0, or an OpenRC script's."""
    from bob.service_control import valid_name
    return valid_name(v)


def _service_argv(v) -> bool:
    """v0.51.0 (B-076) — a service command as BOB proposes it."""
    from bob.service_control import Command
    return Command.from_argv(v) is not None


#: v0.46.0 (B-055 step 4, bloc A — designed with the user, 3 December 2026) —
#: the team's screens. The child sends an intention (the words of ``--team``,
#: a notepad's name and an account's rights); root loads the declaration
#: itself, checks the perimeter and the author itself, and writes.
_SCREENS: "dict[str, Op]" = {
    # Writes, each a dialog: root may say lines and ask, the child asks the person.
    "team.command": Op("bob.team", "command", {"args": _team_args},
                       sites=(("bob.team", "command"),), dialog=True),
    # v0.46.0 (B-060) — a group command the screen ran through the person's
    # own sudo or doas: root writes it to the team journal, the effect read by
    # root itself. Root runs nothing here.
    "team.group_ran": Op("bob.team", "group_ran", {"command": _group_argv, "code": _exit_code},
                         sites=(("bob.team", "group_ran"),), dialog=True),
    # v0.50.0 (B-064) — an account the screen made through the person's own
    # sudo or doas: root writes it to the team journal, whether it exists
    # read by root itself. Root runs nothing here.
    "team.account_created": Op("bob.team", "account_created",
                               {"name": _new_account, "access": _access, "code": _exit_code},
                               sites=(("bob.team", "account_created"),), dialog=True),
    # v0.50.0 (B-047) — the secret notepad: root makes the store and opens it
    # to the holders of "secret" it reads itself from the declaration (no
    # argument), and writes what a screen ran through pass. Root runs no pass.
    "secret.sync": Op("bob.secret", "sync_served", {}, sites=(("bob.secret", "sync_served"),), dialog=True),
    # v0.51.0 (B-076) — a service command: the team's perimeter asked by root
    # before it, and once the screen ran it through the person's own sudo or
    # doas, written to the admin journal with the effect root reads itself.
    # Root runs no command here.
    "service_control.asked": Op("bob.service_control", "asked", {"verb": _service_verb, "unit": _service_unit},
                                sites=(("bob.service_control", "asked"),), dialog=True),
    "service_control.ran": Op("bob.service_control", "ran", {"command": _service_argv, "code": _exit_code},
                              sites=(("bob.service_control", "ran"),), dialog=True),
    # v0.51.0 — a kernel's removal: the perimeter asked by root before it, and
    # once the screen ran it through the person's own sudo or doas, written
    # to the admin journal with the effect root reads. Root runs no command.
    "kernels.asked": Op("bob.kernels", "asked", {"release": _kernel_release},
                        sites=(("bob.kernels", "asked"),), dialog=True),
    "kernels.ran": Op("bob.kernels", "ran", {"command": _kernel_argv, "release": _kernel_release,
                                             "code": _exit_code},
                      sites=(("bob.kernels", "ran"),), dialog=True),
    "secret.ran": Op("bob.secret", "ran", {"action": _secret_action, "entry": _secret_entry, "code": _exit_code},
                     sites=(("bob.secret", "ran"),), dialog=True),
    "journals.set_categories": Op("bob.journals", "set_categories",
                                  {"cats": lambda v: isinstance(v, list) and len(v) <= 16
                                   and all(isinstance(x, str) and len(x) <= 32 for x in v), "on": _bool},
                                  sites=(("bob.journals", "set_categories"),), dialog=True),
    "journals.set_max_size": Op("bob.journals", "set_max_size", {"text": _text(32)},
                                sites=(("bob.journals", "set_max_size"),), dialog=True),
    "journals.delete_archives": Op("bob.journals", "delete_archives",
                                   {"which": _text(32), "count_text": _text(16)},
                                   sites=(("bob.journals", "delete_archives"),), dialog=True),
    # A notepad's rights only behind the perimeter, checked here (never the
    # bare setup, set_rights or repair: the screen's own check is the child's).
    "notepads.setup_asked": Op("bob.notepads", "setup_asked", sites=(("bob.notepads", "setup_asked"),),
                               dialog=True),
    "notepads.set_rights_asked": Op("bob.notepads", "set_rights_asked",
                                    {"name": _text(64), "changes": _rights_map},
                                    sites=(("bob.notepads", "set_rights_asked"),), dialog=True),
    "notepads.repair_asked": Op("bob.notepads", "repair_asked", {"name": _text(64)},
                                sites=(("bob.notepads", "repair_asked"),), dialog=True),
    "notepads.edit_begin": Op("bob.notepads", "edit_begin", {"name": _text(64)},
                              sites=(("bob.notepads", "edit_begin"),)),
    "notepads.edit_done": Op("bob.notepads", "edit_done", {"name": _text(64)},
                             sites=(("bob.notepads", "edit_done"),), dialog=True),
    # Reads of root's files: the masters' addresses (0600), the journals (0640).
    "team.load": Op("bob.team", "load", sites=(("bob.team", "load"),)),
    "journals.load": Op("bob.journals", "load", {"name": _journal_name}, sites=(("bob.journals", "load"),)),
    "journals.state_rows": Op("bob.journals", "state_rows", sites=(("bob.journals", "state_rows"),), dialog=True),
    "journals.journal_lines": Op("bob.journals", "journal_lines", {"name": _journal_name},
                                 sites=(("bob.journals", "journal_lines"),), dialog=True),
    "fix_journal.archive_names": Op("bob.fix_journal", "archive_names",
                                    {"name": lambda v: v is None or isinstance(v, str) and len(v) <= 64},
                                    sites=(("bob.fix_journal", "archive_names"),)),
}


def _slug(v) -> bool:
    import re
    return isinstance(v, str) and re.fullmatch(r"[a-z0-9-]{1,128}", v) is not None


#: v0.46.0 (B-055 step 4, bloc B) — the scheduled audits. The child sends a
#: name, a schedule, addresses and the audit's options, or a job's key; root
#: reads the installed jobs and the log folder itself, builds the paths and
#: the script, and checks each value again (bob/cron/_io.py).
_CRON_SITES = ("bob.cron._io", "bob.cron", "bob.cron._install", "bob.cron._manage", "bob.tui.cron")


def _sites(name: str, *modules: str) -> "tuple[tuple[str, str], ...]":
    return tuple((m, name) for m in modules)


_SCREENS.update({
    "cron.list_installed": Op("bob.cron._parse", "list_installed_crons",
                              sites=_sites("list_installed_crons", "bob.cron._parse", *_CRON_SITES[1:])),
    "cron.job_location": Op("bob.cron._io", "cron_job_location", {"slug": _slug},
                            sites=_sites("cron_job_location", "bob.cron._io", "bob.cron", "bob.cron._install",
                                         "bob.tui.cron")),
    "cron.install_job": Op("bob.cron._io", "install_job",
                           {"raw_name": _text(128), "notify_email": _text(1024), "schedule_expr": _text(128),
                            "audit_options": _text(256)},
                           sites=_sites("install_job", "bob.cron._io", "bob.cron", "bob.cron._install",
                                        "bob.tui.cron")),
    "cron.set_schedule": Op("bob.cron._io", "set_schedule", {"key": _text(512), "schedule_expr": _text(128)},
                            sites=_sites("set_schedule", "bob.cron._io", "bob.cron", "bob.cron._manage",
                                         "bob.tui.cron")),
    "cron.set_email": Op("bob.cron._io", "set_email", {"key": _text(512), "new_email": _text(1024)},
                         sites=_sites("set_email", "bob.cron._io", "bob.cron", "bob.cron._manage", "bob.tui.cron")),
    "cron.remove_job": Op("bob.cron._io", "remove_job", {"key": _text(512)},
                          sites=_sites("remove_job", "bob.cron._io", "bob.cron", "bob.cron._manage", "bob.tui.cron")),
    # v0.53.0 (B-055 step 5, block B) — a cron job moved to a systemd timer,
    # on the person's request; root finds the job by its key and builds the units.
    "cron.to_timer": Op("bob.cron._io", "to_timer", {"key": _text(512)},
                        sites=_sites("to_timer", "bob.cron._io", "bob.cron", "bob.cron._manage", "bob.tui.cron")),
    # Which bob a job runs, and whether it exists: root's answer, as in 0.45.1 —
    # the PATH and argv of the script root writes. Measured on a real Mint
    # (4 December 2026): /usr/local/bin/bob, a link into an account's
    # ~/.local/bin, cannot be reached by the caller; Python 3.12 raised
    # PermissionError from Path.exists() and --manage-cron fell back to its
    # plain menu once the job was written (3.14 says False: a false warning).
    # No scope: the team's mail timer asks it too.
    "cron.resolve_audit_binary": Op("bob.cron._io", "resolve_audit_binary",
                                    sites=_sites("resolve_audit_binary", "bob.cron._io", "bob.cron",
                                                 "bob.cron._install", "bob.tui.cron")),
    "team_mail.scheduled": Op("bob.team_mail", "scheduled", sites=(("bob.team_mail", "scheduled"),)),
    # Traces of what the child does as itself (its address book, a test mail).
    "journals.record_address": Op("bob.journals", "record_address",
                                  {"event": _one_of("address_added", "address_removed"), "address": _text(254)},
                                  sites=(("bob.journals", "record_address"),)),
    "mail_probe.trace": Op("bob.mail_probe", "trace", {"purpose": _one_of("cron", "masters"), "value": _text(254)},
                           sites=(("bob.mail_probe", "trace"),)),
})
# The jobs are written without a perimeter of their own: root asked it
# (config) before the split of --install-cron / --manage-cron, and serves
# them to that split only.
for _op in ("cron.list_installed", "cron.job_location", "cron.install_job", "cron.set_schedule",
            "cron.set_email", "cron.remove_job", "cron.to_timer"):
    _SCREENS[_op].scope = "cron"
_SCREENS["collector.open_scope"] = Op("bob._collector", "open_scope", {"scope": _one_of(*_SCOPE_GATES)},
                                      sites=(("bob._collector", "open_scope"),), dialog=True)


def _note_number(v) -> bool:
    return type(v) is int and 0 < v < 1 << 20


def _note_numbers(v) -> bool:
    return isinstance(v, list) and 0 < len(v) <= 256 and all(_note_number(n) for n in v)


#: v0.46.0 (B-055 step 4, bloc C) — --manage-logs. What the child does as
#: itself (its reports, its configuration) needs no root; what root writes —
#: a report's notes, a note on the journal of fixes, the traces — is asked,
#: checked, and decided here.
_SCREENS.update({
    "annotations.add_asked": Op("bob.annotations", "add_asked", {"report": _text(4096), "text": _text(8000)},
                                sites=(("bob.annotations", "add_asked"),), dialog=True),
    "annotations.edit_asked": Op("bob.annotations", "edit_asked",
                                 {"report": _text(4096), "number": _note_number, "text": _text(8000)},
                                 sites=(("bob.annotations", "edit_asked"),), dialog=True),
    "annotations.withdraw_asked": Op("bob.annotations", "withdraw_asked",
                                     {"report": _text(4096), "numbers": _note_numbers},
                                     sites=(("bob.annotations", "withdraw_asked"),), dialog=True),
    "annotations.purge_asked": Op("bob.annotations", "purge_asked",
                                  {"report": _text(4096), "numbers": _note_numbers, "reason": _text(8000)},
                                  sites=(("bob.annotations", "purge_asked"),), dialog=True),
    "fix_witness.load_verified": Op("bob.fix_witness", "load_verified",
                                    sites=(("bob.fix_witness", "load_verified"),)),
    "fix_journal.add_note": Op("bob.fix_journal", "add_note", {"entry_id": _text(32), "text": _text(8000)},
                               sites=(("bob.fix_journal", "add_note"),)),
    "journals.record_report_deleted": Op("bob.journals", "record_report_deleted", {"path": _text(4096)},
                                         sites=(("bob.journals", "record_report_deleted"),)),
    "manage_logs.trace_ceiling": Op("bob.manage_logs", "trace_ceiling", {"text": _text(32)},
                                    sites=(("bob.manage_logs", "trace_ceiling"),)),
    # v0.46.0 (bloc D, found preparing it) — /var/log/bob is root's (0750,
    # group adm): whether a journal is there, and its size, read by root.
    "journals.any_present": Op("bob.journals", "any_present", sites=(("bob.journals", "any_present"),)),
    # v0.53.0 (B-055 step 5) — which of root's settings exist, names only:
    # --install-cron offers to copy them to bob-audit's folder.
    "audit_account.root_settings": Op("bob.audit_account", "root_settings",
                                      sites=(("bob.audit_account", "root_settings"),)),
    "journals.file_size_text": Op("bob.journals", "file_size_text", {"file": _journal_file},
                                  sites=(("bob.journals", "file_size_text"),), dialog=True),
})


def _tool(v) -> bool:
    from bob.config_files import TOOLS
    return v in TOOLS


def _copies_number(v) -> bool:
    return type(v) is int and 0 <= v <= 99


def _token(v) -> bool:
    return isinstance(v, str) and len(v) == 32 and all(c in "0123456789abcdef" for c in v)


def _edited_text(v) -> bool:
    """An edited file, base64: up to a little past what BOB reads (root says too big)."""
    return v is None or (isinstance(v, str) and len(v) <= 3 << 19)


def _reload_argv(v) -> bool:
    # Empty: sshd started by its socket, armed without a reload — root still
    # checks that its own measure says so (config_files.reload_guarded).
    # Measured on Ubuntu 26.04 (5 December 2026): refused, the write stood
    # without a rollback and the screen fell back to the text listing.
    return isinstance(v, list) and len(v) <= 8 and all(isinstance(x, str) and len(x) <= 64 for x in v)


def _rollback_seconds(v) -> bool:
    from bob.config_rollback import SECONDS_MAX, SECONDS_MIN
    return type(v) is int and SECONDS_MIN <= v <= SECONDS_MAX


def _cf(target, kwargs=None, dialog=False):
    return Op("bob.config_files", target, kwargs, sites=(("bob.config_files", target),), dialog=dialog)


# v0.46.0 (B-055 step 4, bloc D) — --manage-config: root reads the files of
# its own list and writes from an intention (bob/config_files.py, end).
_SCREENS.update({
    "config_files.files": _cf("files", {"tool": _tool}),
    "config_files.root_text": _cf("root_text", {"tool": _tool, "path": _text(4096)}),
    "config_files.root_copies": _cf("root_copies", {"tool": _tool, "path": _text(4096)}),
    "config_files.root_copy_text": _cf("root_copy_text", {"tool": _tool, "path": _text(4096), "name": _text(512)}),
    "config_files.root_compare": _cf("root_compare", {"tool": _tool, "path": _text(4096), "name": _text(512)}),
    "config_files.edit_begin": _cf("edit_begin", {"tool": _tool, "path": _text(4096)}, dialog=True),
    "config_files.edit_done": _cf("edit_done", {"token": _token, "text": _edited_text}, dialog=True),
    "config_files.restore_asked": _cf("restore_asked", {"tool": _tool, "path": _text(4096), "name": _text(512)},
                                      dialog=True),
    # v0.59.0 (B-125, user 23 December 2026) — the drift of a listed file against
    # its package (read, full-sudo gated like root_text), and giving it back the
    # package original found offline (a write, gated like the others).
    "config_files.root_origin": _cf("root_origin", {"tool": _tool, "path": _text(4096)}),
    "config_files.restore_origin": _cf("restore_origin", {"tool": _tool, "path": _text(4096)}, dialog=True),
    "config_files.reload_written": _cf("reload_written", {"tool": _tool, "command": _reload_argv}, dialog=True),
    "config_files.trace_own": _cf("trace_own", {
        "op": _one_of("edit", "restore"), "tool": _tool, "path": _text(4096), "before": _text(64),
        "after": _text(64), "copy": _text(512), "removed": _is_str_list, "restored": _text(512)}, dialog=True),
    "config_files.set_copies": _cf("set_copies", {"value": _copies_number}, dialog=True),
    "config_files.set_path": _cf("set_path", {"tool": _tool, "path": _text(4096)}, dialog=True),
    "config_files.add_file": _cf("add_file", {"tool": _tool, "path": _text(4096), "remove": _bool}, dialog=True),
    # v0.58.0 (user, 21 December 2026) — delete a configuration drop-in from
    # disk (an apt source, or an ssh sshd_config.d/ssh_config.d *.conf), a
    # restorable copy kept first; path-constrained, gated like the writes.
    "config_files.remove_config_file": _cf("remove_config_file", {"tool": _tool, "path": _text(4096)}, dialog=True),
    # v0.58.0 (user, 21 December 2026) — delete a host key (ssh_host_* in
    # /etc/ssh), its files as one, a restorable copy kept first; full-sudo gated.
    "config_files.remove_host_key": _cf("remove_host_key", {"name": _text(512)}, dialog=True),
    # v0.48.0 (B-071) — sshd's reload with the timed rollback armed first;
    # keeping the change, or the former text back at once; the delay.
    "config_files.reload_guarded": _cf("reload_guarded", {"tool": _tool, "path": _text(4096),
                                                          "command": _reload_argv}, dialog=True),
    "config_files.rollback_keep": _cf("rollback_keep", {"token": _token}, dialog=True),
    "config_files.rollback_now": _cf("rollback_now", {"token": _token}, dialog=True),
    "config_files.set_rollback": _cf("set_rollback", {"seconds": _rollback_seconds}, dialog=True),
    # v0.59.0 (B-126 lot 3 step 1) — ufw needs root, so the child reads no
    # status; root runs "ufw status verbose" and hands back the text. A read
    # of firewall state only, no argument.
    "config_files.ufw_status": _cf("ufw_status"),
    # v0.59.0 (B-126 lot 3) — the ufw on/off switch applied live, the rollback
    # armed first. action a closed token, ssh_ports a list of TCP ports (kept
    # before an enable) or None, ipv6_off a flag. A dialog: the perimeter and
    # the access confirmation are root's.
    "config_files.apply_ufw_guarded": _cf("apply_ufw_guarded",
                                          {"action": _one_of("enable", "disable", "deny_incoming", "logging"),
                                           "ssh_ports": _int_ports_or_none, "ipv6_off": _bool}, dialog=True),
    # v0.59.0 (B-126 lot 3) — the nftables script loaded live (nft -f) under a
    # ruleset rollback armed first. path a file path (checked = the managed one
    # by the function), nothing else crosses. A dialog (perimeter + access).
    "config_files.apply_nftables_guarded": _cf("apply_nftables_guarded",
                                               {"path": _text(4096)}, dialog=True),
    # v0.50.0 (B-077) — a bash file written in this session, its former text
    # back at once: a new shell no longer started after the write.
    "config_files.give_back_written": _cf("give_back_written", {"tool": _tool, "path": _text(4096)},
                                          dialog=True),
    # v0.48.0 (B-071) — before "keys only": how many keys each account that
    # may log in has, never which (root reads the others' authorized_keys).
    "ssh_keys.allowed_counts": Op("bob.ssh_keys", "allowed_counts", sites=(("bob.ssh_keys", "allowed_counts"),)),
    # v0.48.0 — what sshd applies, measured by root (sshd -T on the main file
    # of root's own list; no argument): the form and the knowledge panel.
    "ssh_knowledge.applied_host": Op("bob.ssh_knowledge", "applied_host",
                                     sites=(("bob.ssh_knowledge", "applied_host"),)),
})
_FUNCTIONS.update(_SCREENS)

#: The optional arguments a class's ``from_system`` may receive — never a path.
_FROM_SYSTEM_KWARGS = {
    "bob.checks.logs.LogsSnapshot.from_system": {"log_days": _int},
    "bob.checks.suid_audit.SuidSnapshot.from_system": {"user_whitelist": _is_str_list},
}

_REGISTRY: "dict[str, Op] | None" = None


def _discover() -> "dict[str, Op]":
    """Every class under ``bob.checks`` with its own ``from_system`` callable
    without arguments, plus :data:`_FUNCTIONS`."""
    import inspect
    import pkgutil
    import bob.checks as checks
    found = dict(_FUNCTIONS)
    for info in pkgutil.walk_packages(checks.__path__, "bob.checks."):
        module = importlib.import_module(info.name)
        for name, cls in inspect.getmembers(module, inspect.isclass):
            if cls.__module__ != module.__name__ or "from_system" not in cls.__dict__:
                continue
            try:
                params = [p for p in inspect.signature(cls.from_system).parameters.values()
                          if p.default is inspect.Parameter.empty
                          and p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
            except (TypeError, ValueError):
                continue
            if params:
                continue
            op = f"{module.__name__}.{name}.from_system"
            found[op] = Op(module.__name__, f"{name}.from_system", _FROM_SYSTEM_KWARGS.get(op, {}),
                           sites=((module.__name__, f"{name}.from_system"),))
    return found


def registry() -> "dict[str, Op]":
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = _discover()
    return _REGISTRY


#: v0.53.0 (B-055 step 5, block A) — what this split serves, None: every
#: operation (the account behind sudo or doas). Set by root in its parent.
_SERVED: "frozenset[str] | None" = None


def collections() -> "frozenset[str]":
    """The operations of an audit run as the account bob-audit: every
    collection — no write, no screen's operation. Found designing the team's
    summary (14 December 2026): served to every split, the screens' writes
    (a system file edited from --manage-config, the journals' archives
    deleted…) were open to the child of a scheduled audit, whom no person is
    behind — team.gate() lets a session without a login through. Measured in
    a Debian 13 container the same night: a scheduled audit (by default,
    another profile and language, --exhaustive, --json) asks for collections
    only (tests/test_v0530_audit_account.py holds the list)."""
    return frozenset(op for op, spec in registry().items()
                     if op not in _WRITES and op not in _SCREENS and spec.scope is None)


def _resolve(module: str, path: str):
    target = importlib.import_module(module)
    for part in path.split("."):
        target = getattr(target, part)
    return target


# ---------------------------------------------------------------------------
# The wire: one JSON line up, one length-prefixed pickle down
# ---------------------------------------------------------------------------

_MAX_REQUEST = 2 << 20     # a ufw rule set travels up: bounded
_MAX_REPLY = 256 << 20     # a reply (journal excerpt, file read) travels down: bounded (v0.56.0)


def _send_request(wfile, op: str, kwargs: dict) -> None:
    line = json.dumps({"op": op, "kwargs": kwargs}, separators=(",", ":")).encode()
    wfile.write(line + b"\n")
    wfile.flush()


def _read_request(rfile) -> "tuple[str, dict] | None":
    line = rfile.readline(_MAX_REQUEST + 1)
    if not line:
        return None
    if len(line) > _MAX_REQUEST or not line.endswith(b"\n"):
        raise ValueError("request too long")
    data = json.loads(line)
    if not isinstance(data, dict) or not isinstance(data.get("op"), str) or not isinstance(data.get("kwargs"), dict):
        raise ValueError("not a request")
    return data["op"], data["kwargs"]


def _send_reply(wfile, reply: tuple) -> None:
    blob = pickle.dumps(reply, protocol=pickle.HIGHEST_PROTOCOL)
    wfile.write(struct.pack("<Q", len(blob)) + blob)
    wfile.flush()


def _read_reply(rfile) -> tuple:
    head = rfile.read(8)
    if len(head) != 8:
        raise CollectionFailed("CollectorGone", "the root collector ended")
    (size,) = struct.unpack("<Q", head)
    if size > _MAX_REPLY:  # defence in depth: a corrupt length prefix must not drive a giant read
        raise CollectionFailed("CollectorGone", "the root collector sent an oversize reply")
    return pickle.loads(rfile.read(size))  # from root: the trusted direction


def answer(op: str, kwargs: dict) -> tuple:
    """What the parent sends back for one request: ("ok", value) or
    ("err", kind, message). An unknown operation, an argument it does not
    accept, or a value that fails its check is refused, and nothing runs."""
    spec = registry().get(op)
    if spec is None:
        return ("err", "Refused", f"not a collection: {op!r}")
    if _SERVED is not None and op not in _SERVED:
        return ("err", "Refused", f"{op}: not served to this split")
    if spec.scope is not None and spec.scope not in _SCOPES:
        # Found writing bloc C (3 December 2026): served to every split, the
        # cron jobs were open to the child of an audit, whose perimeter is not
        # the one --install-cron asks (config).
        return ("err", "Refused", f"{op}: not served to this split")
    control = {}
    if spec.dialog:
        # A screen's operation: its three control values, each required and
        # checked; whatever root supplies itself is never taken from the child.
        for name, check in (("answers", _answers), ("lang", _lang), ("terminal", _bool)):
            if name not in kwargs or not check(kwargs[name]):
                return ("err", "Refused", f"{op}: argument {name!r} refused")
            control[name] = kwargs[name]
    for name, value in kwargs.items():
        if name in control:
            continue
        check = spec.kwargs.get(name)
        if name in _ROOT_SUPPLIED or check is None or not check(value):
            return ("err", "Refused", f"{op}: argument {name!r} refused")
    try:
        real = _resolve(spec.module, spec.target)
        if spec.dialog:
            return ("ok", _dialog_call(real, kwargs))
        call = spec.adapt(real) if spec.adapt else real
        return ("ok", call(**kwargs))
    except _Question as question:
        return ("ask", question.text, question.said)
    except Exception as exc:  # noqa: BLE001 — carried to the child, raised there
        name = f"{type(exc).__module__}.{type(exc).__qualname__}"
        if name in _KNOWN_ERRORS and isinstance(getattr(exc, "key", None), str):
            return ("raise", name, exc.key, dict(getattr(exc, "vars", {}) or {}))
        if name in _KNOWN_ERRORS and isinstance(exc, OSError):     # a refusal without a key
            return ("raise", name, str(exc)[:500], {})
        return ("err", type(exc).__name__, str(exc)[:500])


def serve(rfile, wfile) -> None:
    """The parent's whole job: answer requests until the child closes its end."""
    while True:
        try:
            request = _read_request(rfile)
        except (ValueError, OSError):
            return
        if request is None:
            return
        try:
            _send_reply(wfile, answer(*request))
        except (BrokenPipeError, OSError):
            return


# ---------------------------------------------------------------------------
# The child's side
# ---------------------------------------------------------------------------

class _Client:
    def __init__(self, rfile, wfile) -> None:
        self.rfile, self.wfile = rfile, wfile

    def _exchange(self, op: str, kwargs: dict) -> tuple:
        _send_request(self.wfile, op, kwargs)
        return _read_reply(self.rfile)

    def call(self, op: str, kwargs: dict):
        return _value(self._exchange(op, kwargs))

    def dialog(self, op: str, kwargs: dict, ask, say):
        """v0.46.0 (B-055 step 4) — a screen's operation: root's lines said
        here, its questions asked here (*ask*, else on the terminal, else
        none: then root acts as it did without a terminal), the request sent
        again with the answers until root has done it."""
        from bob import i18n
        terminal = ask is not None or _interactive()
        ask = ask or _terminal_ask
        say = say or _stderr_say
        answers: "list[bool]" = []
        shown = 0
        while True:
            reply = self._exchange(op, {**kwargs, "answers": list(answers),
                                        "lang": i18n.current_lang(), "terminal": terminal})
            if reply[0] == "ask":
                for line in reply[2][shown:]:
                    say(line)
                shown = len(reply[2])
                answers.append(bool(ask(reply[1])))
                continue
            done = _value(reply)
            for line in done["said"][shown:]:
                say(line)
            return done["value"]


def _value(reply: tuple):
    if reply[0] == "ok":
        return reply[1]
    if reply[0] == "raise" and reply[1] in _KNOWN_ERRORS:
        module, _, name = reply[1].rpartition(".")
        raise getattr(importlib.import_module(module), name)(reply[2], **reply[3])
    raise CollectionFailed(reply[1], reply[2])


def _interactive() -> bool:
    try:
        return sys.stdin.isatty()
    except (ValueError, OSError):
        return False


def _stderr_say(text: str = "") -> None:
    print(text, file=sys.stderr)


def _terminal_ask(question: str) -> bool:
    """On stderr, as ``team.gate`` asked: a ``--json`` output stays clean."""
    from bob._tty import safe_input
    print("  " + question + " [y/N] ", end="", file=sys.stderr, flush=True)
    return safe_input().strip().lower() in ("y", "yes", "o", "oui")


def _proxy(client: _Client, op: str, spec: Op):
    import inspect
    real = _resolve(spec.module, spec.target)
    try:
        sig = inspect.signature(real)
    except (TypeError, ValueError):
        sig = None

    def proxy(*args, **kwargs):
        if spec.dialog:
            bound = sig.bind(*args, **kwargs)
            # A path travels as its text (measured in a container, 3 December
            # 2026: --manage-logs passes a report as a Path, which JSON refused).
            sent = {k: (os.fspath(v) if isinstance(v, os.PathLike) else v)
                    for k, v in bound.arguments.items() if k not in _ROOT_SUPPLIED}
            return client.dialog(op, sent, bound.arguments.get("ask"), bound.arguments.get("say"))
        if spec.adapt is _services:
            # v0.53.1 — the services' own adapt only: another adapt (B-100)
            # is root's alone, its arguments sent as their names.
            sent = _services_args(args, kwargs)
        elif sig is not None:
            bound = sig.bind(*args, **kwargs)
            sent = {}
            for name, value in bound.arguments.items():
                if sig.parameters[name].kind is inspect.Parameter.VAR_KEYWORD:
                    sent.update(value)     # append(kind, **data): the data's own names
                else:
                    sent[name] = value
        else:
            sent = dict(kwargs)
        # bytes (a command's stderr) travel as text: JSON carries no bytes.
        sent = {k: (v.decode("utf-8", "replace") if isinstance(v, bytes) else
                    os.fspath(v) if isinstance(v, os.PathLike) else v) for k, v in sent.items()}
        return client.call(op, sent)
    return proxy


def install(client: _Client) -> int:
    """Replace each listed collection, in the child, at each of its sites by
    a request to the parent. Returns how many sites were replaced."""
    count = 0
    for op, spec in registry().items():
        proxy = _proxy(client, op, spec)
        for module, path in spec.sites:
            try:
                mod = importlib.import_module(module)
            except ImportError:
                continue
            owner_path, _, attr = path.rpartition(".")
            owner = _resolve(module, owner_path) if owner_path else mod
            if owner_path:
                setattr(owner, attr, staticmethod(proxy))
            elif hasattr(owner, attr):
                setattr(owner, attr, proxy)
            else:
                continue
            count += 1
    return count


def split(identity, served: "frozenset[str] | None" = None) -> "int | None":
    """Fork: in the parent (root), serve the child and return its exit code;
    in the child, become *identity* (uid, gid, groups), install the proxies
    and return None — the caller goes on with the audit. *served*: the only
    operations root answers this child (v0.53.0; None: every one)."""
    global _SERVED
    up_r, up_w = os.pipe()        # child → parent: requests
    down_r, down_w = os.pipe()    # parent → child: replies
    registry()                    # discovered once, before the fork
    # Flushed first: a buffer copied by the fork would be written twice.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    pid = os.fork()
    if pid:
        os.close(up_w)
        os.close(down_r)
        saved = _stdin_to_null()
        before = signal.signal(signal.SIGINT, signal.SIG_IGN)   # Ctrl+C is the child's
        _SERVED = served
        try:
            with os.fdopen(up_r, "rb") as rfile, os.fdopen(down_w, "wb") as wfile:
                serve(rfile, wfile)
            _pid, status = os.waitpid(pid, 0)
        finally:
            _SERVED = None
            signal.signal(signal.SIGINT, before)
            _restore_stdin(saved)
        return os.waitstatus_to_exitcode(status)
    os.close(up_r)
    os.close(down_w)
    try:
        _drop(identity)            # v0.55.0 (B-105) — undumpable before it is the account's
    except OSError as exc:
        print(f"BOB: could not give up root ({exc}); nothing was run", file=sys.stderr)
        os._exit(3)
    install(_Client(os.fdopen(down_r, "rb"), os.fdopen(up_w, "wb")))
    global _IN_CHILD
    _IN_CHILD = True
    return None


def _stdin_to_null() -> "int | None":
    """v0.45.0 — measured under a real sudo (Fedora 44, sudo 1.9.17p2, 29
    November 2026): with a terminal, root's collections inherited sudo's
    terminal as their input — the very terminal the child, as the calling
    account, holds too; ``use_pty`` exists so that no unprivileged process
    shares a root command's terminal. Root reads no terminal: while it serves
    the child its input is /dev/null; the child keeps the terminal for its
    screens. Returns the former input, restored once the child is gone."""
    try:
        saved = os.dup(0)          # not inheritable (PEP 446): no collection gets it
    except OSError:
        saved = None               # no input at all
    null = os.open(os.devnull, os.O_RDONLY)
    try:
        os.dup2(null, 0)
    finally:
        os.close(null)
    return saved


def _restore_stdin(saved: "int | None") -> None:
    if saved is None:
        return
    try:
        os.dup2(saved, 0)
    finally:
        os.close(saved)


_IN_CHILD = False


def privileged() -> bool:
    """v0.46.0 (B-055 step 4) — whether this process may ask for root's
    operations: root itself, or the child of a split (they go to the parent)."""
    return os.geteuid() == 0 or _IN_CHILD


def in_child() -> bool:
    """Whether this process is the split's child: the calling account, root's
    collections and writes asked of the parent."""
    return _IN_CHILD


def _undumpable() -> None:
    """v0.54.0 (B-103) — the child, not traceable by the account it became.
    Measured on a real Mint (18 December 2026): with fs.suid_dumpable=1 the
    kernel left the child dumpable after its setresuid, and the calling
    account read its memory and attached to it — from the process that ran
    sudo, ptrace_scope=1 did not stop it — with root's pipes at hand. With
    0 or 2 it was refused. Said here, whatever the host's setting."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, "prctl(PR_SET_DUMPABLE, 0): " + os.strerror(err))


_PR_SET_DUMPABLE = 4
_PR_GET_DUMPABLE = 3


def _dumpable() -> int:
    """The kernel's dumpable flag of this process (PR_GET_DUMPABLE)."""
    import ctypes
    return ctypes.CDLL(None, use_errno=True).prctl(_PR_GET_DUMPABLE, 0, 0, 0, 0)


def become(uid: int, gid: int, groups) -> None:
    """v0.55.0 (B-105) — become *uid*/*gid*/*groups*, never traceable by that
    account on the way. Found by an external review of 0.54.0 (18 December
    2026): the child gave up root (setresuid to the account), THEN said
    PR_SET_DUMPABLE 0 — between the two, under fs.suid_dumpable=1, the
    account could attach to it. Saying it first does not hold: the kernel
    sets the flag back to fs.suid_dumpable when the effective uid changes.
    So: the saved uid stays 0 while the flag is cleared — the kernel lets an
    account trace only a process whose real, effective AND saved uids are its
    own — then the saved uid is given up too, the effective one unchanged
    (the flag is kept), and the flag is read again."""
    os.setgroups(list(groups))
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, 0)
    _undumpable()
    os.setresuid(uid, uid, uid)
    if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid):
        raise OSError(0, "the process kept other ids")
    if _dumpable() != 0:
        raise OSError(0, "the process became traceable again")


def _drop(identity) -> None:
    import pwd
    uid, gid, groups = identity
    if os.getresuid() == (uid, uid, uid) and os.getresgid() == (gid, gid, gid):
        return  # already that account (the tests; never under sudo)
    become(uid, gid, groups)
    try:
        pw = pwd.getpwuid(uid)
        os.environ.update(HOME=pw.pw_dir, USER=pw.pw_name, LOGNAME=pw.pw_name)
    except KeyError:
        pass
