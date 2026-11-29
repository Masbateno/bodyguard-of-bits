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
    loaded by root itself, its sets sent as lists)."""

    def __init__(self, module, target, kwargs=None, sites=(), adapt=None):
        self.module, self.target = module, target
        self.kwargs = kwargs or {}
        self.sites = tuple(sites)
        self.adapt = adapt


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
    root (the child's object is not sent), the port sets sent as lists."""
    def call(**kw):
        from bob.registry import ServiceRegistry
        for name in ("loopback_ports", "all_listening_ports"):
            if kw.get(name) is not None:
                kw[name] = set(kw[name])
        return real(ServiceRegistry.load(), **kw)
    return call


def _services_args(args, kwargs):
    """The child's side: drop the registry, send the sets as lists."""
    kw = dict(kwargs)
    if args:
        args = args[1:]
    for name, value in zip(("ufw_rules", "loopback_ports", "all_listening_ports"), args, strict=False):
        kw[name] = value
    for name in ("loopback_ports", "all_listening_ports"):
        if isinstance(kw.get(name), (set, frozenset)):
            kw[name] = sorted(kw[name])
    return kw


_PORTS = {"ufw_rules": _str_or_none, "loopback_ports": lambda v: v is None or _is_str_list(v),
          "all_listening_ports": lambda v: v is None or _is_str_list(v)}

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
    "team_journal.append": Op("bob.team_journal", "append", {
        "kind": _one_of("attempt", "altered"), "action": _text(64), "attribute": _text(64),
        "outcome": _one_of("confirmed", "abandoned", "unconfirmed", "unattributed", "refused"),
        "account": _text(64), "master": _text(64), "digest": _text(128)},
        sites=(("bob.team_journal", "append"),)),
    "team.full_sudo": Op("bob.team", "full_sudo", {"account": _text(64)}, sites=(("bob.team", "full_sudo"),)),
    "fix_journal.check_writable": Op("bob.fix_journal", "check_writable", {"name": lambda v: v is None},
                                     sites=(("bob.fix_journal", "check_writable"),)),
    "fix_journal.start": Op("bob.fix_journal", "start", {
        "finding": _text(256), "message": _text(4000), "command": _text(4000),
        "how": _one_of("shell", "native"), "action": _action_or_none},
        sites=(("bob.fix_journal", "start"),)),
    "fix_journal.finish": Op("bob.fix_journal", "finish", {
        "entry_id": _text(32), "status": _one_of("ok", "failed", "timeout", "unconfirmed"),
        "rc": _int_or_none, "error": _text(8000), "seconds": _seconds},
        sites=(("bob.fix_journal", "finish"),)),
    "fixes.apply_native": Op("bob.fixes", "apply_native_for_caller", {"action": _sysctl_action},
                             sites=(("bob.fixes", "_apply_native"),)),
}
_FUNCTIONS.update(_WRITES)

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


def _resolve(module: str, path: str):
    target = importlib.import_module(module)
    for part in path.split("."):
        target = getattr(target, part)
    return target


# ---------------------------------------------------------------------------
# The wire: one JSON line up, one length-prefixed pickle down
# ---------------------------------------------------------------------------

_MAX_REQUEST = 2 << 20     # a ufw rule set travels up: bounded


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
    return pickle.loads(rfile.read(size))  # from root: the trusted direction


def answer(op: str, kwargs: dict) -> tuple:
    """What the parent sends back for one request: ("ok", value) or
    ("err", kind, message). An unknown operation, an argument it does not
    accept, or a value that fails its check is refused, and nothing runs."""
    spec = registry().get(op)
    if spec is None:
        return ("err", "Refused", f"not a collection: {op!r}")
    for name, value in kwargs.items():
        check = spec.kwargs.get(name)
        if check is None or not check(value):
            return ("err", "Refused", f"{op}: argument {name!r} refused")
    try:
        real = _resolve(spec.module, spec.target)
        call = spec.adapt(real) if spec.adapt else real
        return ("ok", call(**kwargs))
    except Exception as exc:  # noqa: BLE001 — carried to the child, raised there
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

    def call(self, op: str, kwargs: dict):
        _send_request(self.wfile, op, kwargs)
        reply = _read_reply(self.rfile)
        if reply[0] == "ok":
            return reply[1]
        raise CollectionFailed(reply[1], reply[2])


def _proxy(client: _Client, op: str, spec: Op):
    import inspect
    real = _resolve(spec.module, spec.target)
    try:
        sig = inspect.signature(real)
    except (TypeError, ValueError):
        sig = None

    def proxy(*args, **kwargs):
        if spec.adapt is not None:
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
        sent = {k: (v.decode("utf-8", "replace") if isinstance(v, bytes) else v) for k, v in sent.items()}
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


def split(identity) -> "int | None":
    """Fork: in the parent (root), serve the child and return its exit code;
    in the child, become *identity* (uid, gid, groups), install the proxies
    and return None — the caller goes on with the audit."""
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
        try:
            with os.fdopen(up_r, "rb") as rfile, os.fdopen(down_w, "wb") as wfile:
                serve(rfile, wfile)
            _pid, status = os.waitpid(pid, 0)
        finally:
            signal.signal(signal.SIGINT, before)
            _restore_stdin(saved)
        return os.waitstatus_to_exitcode(status)
    os.close(up_r)
    os.close(down_w)
    try:
        _drop(identity)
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


def in_child() -> bool:
    """Whether this process is the split's child: the calling account, root's
    collections and writes asked of the parent."""
    return _IN_CHILD


def _drop(identity) -> None:
    import pwd
    uid, gid, groups = identity
    if os.getresuid() == (uid, uid, uid) and os.getresgid() == (gid, gid, gid):
        return  # already that account (the tests; never under sudo)
    os.setgroups(list(groups))
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid):
        raise OSError(0, "the process kept other ids")
    try:
        pw = pwd.getpwuid(uid)
        os.environ.update(HOME=pw.pw_dir, USER=pw.pw_name, LOGNAME=pw.pw_name)
    except KeyError:
        pass
