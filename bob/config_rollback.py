"""v0.48.0 (B-071) — the timed rollback of a file written for sshd.

Decided with the user (4 and 5 December 2026): after sshd's reload, the
former text comes back by itself unless the person, from a *new* connection,
says the access still works; 120 seconds by default, set in --manage-config
(30 to 600).

Root arms it before the reload; it must outlive the session that asked (a
cut connection takes BOB with it):

* with systemd, a transient timer (``systemd-run --on-startup``, a fixed
  point on systemd's clock — see :func:`_when`): it runs outside the
  session's scope, which logind may kill;
* without (OpenRC), a process of its own session (``setsid``), which sleeps.

Either one runs :func:`fire` with the token. The state is root's
(``/var/lib/bob/rollback/<token>.json``, 0600 in a 0700 folder): the path,
the former text, the digest of the text written. Keeping it is removing the
state: a timer that wakes without one does nothing. Firing restores only a
file still as BOB wrote it (a later change is never undone), with the
owner, mode, SELinux context and ACL of the file then, and reloads the
service with root's own command (``config_files.reload_command``).

v0.59.0 (B-126, lot 0) — the same timer, state folder, ``keep``/``fire``/``now``
also roll a **firewall** back, for the same reason (a rule can cut the session
that set it). The state's ``kind`` is then ``"ruleset"``: it holds a *backend*
(``nftables``, ``iptables``, ``ip6tables`` — a closed list, each with a fixed
restore command, never a stored argv) and a snapshot that restores the live
ruleset (``nft -f -`` / ``iptables-restore`` on stdin). There is no file to
guard, so firing restores unconditionally — the access was not confirmed —
the stale guard aside.

The firewall caller (the live apply, B-126 lot 3) reads the current ruleset
with :func:`capture_ruleset` and arms it with :func:`arm_ruleset` before it
writes the new one; the rest of the flow (``keep``/``fire``) is the file's.
"""

from __future__ import annotations

import base64
import json
import math
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

STATE_DIR = Path("/var/lib/bob/rollback")
SECONDS_DEFAULT = 120
SECONDS_MIN = 30
SECONDS_MAX = 600
#: A state older than this was left by a rollback that never ran (the host
#: rebooted): said, never acted on.
_STALE = SECONDS_MAX * 4

#: v0.59.0 (B-126, lot 0) — the firewall backends a ruleset rollback knows, each
#: with how to read the live ruleset and how to put one back. A closed list,
#: fixed commands: the state never holds a command to run, only a backend name.
#: nftables' dump is prefixed with ``flush ruleset`` so a reload replaces it
#: rather than appending; ``iptables-restore`` replaces each table on its own.
_RULESET: "dict[str, dict]" = {
    "nftables":  {"save": ("nft", "list", "ruleset"), "restore": ("nft", "-f", "-"), "flush": b"flush ruleset\n"},
    "iptables":  {"save": ("iptables-save",),  "restore": ("iptables-restore",),  "flush": b""},
    "ip6tables": {"save": ("ip6tables-save",), "restore": ("ip6tables-restore",), "flush": b""},
}


#: v0.59.0 (B-126, lot 3) — ufw drives its config file (``ENABLED=``) and the
#: live ruleset together, so a raw-ruleset snapshot would leave the two out of
#: step. Its rollback is the opposite sub-command instead: the revert of an
#: enable is a disable, of a disable an enable. A closed list, fixed argv
#: (``--force`` so the timer never waits on a prompt); the state holds only the
#: revert's name, never a command.
_UFW: "dict[str, tuple[str, ...]]" = {
    "enable":  ("ufw", "--force", "enable"),
    "disable": ("ufw", "--force", "disable"),
}

#: v0.59.0 (B-126, lot 3, 24 December 2026) — deny-incoming and logging are
#: reverted to the value ufw had before (read server-side at apply time), not a
#: fixed opposite: the revert of ``default deny incoming`` is the prior policy,
#: of ``logging low`` the prior level. The state still holds only a short name,
#: never a command; every field is checked against a closed enum below before a
#: single, fixed ``ufw`` argv is built — nothing unchecked reaches a subprocess.
_UFW_POLICIES = ("allow", "deny", "reject")
_UFW_DIRECTIONS = ("incoming", "outgoing", "routed")
_UFW_LEVELS = ("off", "on", "low", "medium", "high", "full")


def _ufw_argv(revert: str) -> "tuple[str, ...] | None":
    """The fixed ``ufw`` command a *revert* name maps to, or None when it is not
    one of the closed set: ``"enable"``/``"disable"`` (the on/off switch);
    ``"default:<policy>:<direction>"`` (a default-policy revert); or
    ``"logging:<level>"`` (a logging revert). Each field is validated against a
    closed enum, so the restore never runs a command the state merely names."""
    if revert in _UFW:
        return _UFW[revert]
    parts = revert.split(":")
    if len(parts) == 3 and parts[0] == "default" and parts[1] in _UFW_POLICIES and parts[2] in _UFW_DIRECTIONS:
        return ("ufw", "default", parts[1], parts[2])
    if len(parts) == 2 and parts[0] == "logging" and parts[1] in _UFW_LEVELS:
        return ("ufw", "logging", parts[1])
    return None


def _ruleset_run(argv: "tuple[str, ...]", data: "bytes | None" = None) -> "tuple[int, bytes]":
    """Run a ruleset command (a seam for the tests): (code, stdout bytes).
    *data*, when given, is fed on stdin (a snapshot to restore)."""
    try:
        done = subprocess.run(list(argv), input=data,
                              stdin=subprocess.DEVNULL if data is None else None,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return 127, b""
    return done.returncode, done.stdout or b""


def capture_ruleset(backend: str) -> "bytes | None":
    """Root: the live ruleset of *backend* as the bytes that restore it (a nft
    dump prefixed with ``flush ruleset``), or None when it could not be read."""
    spec = _RULESET.get(backend)
    if spec is None:
        raise ValueError(f"not a firewall backend: {backend!r}")
    code, out = _ruleset_run(spec["save"])
    return spec["flush"] + out if code == 0 else None


def _valid_token(token: str) -> bool:
    return isinstance(token, str) and len(token) == 32 and all(c in "0123456789abcdef" for c in token)


def _state_path(token: str) -> Path:
    if not _valid_token(token):
        raise ValueError(f"not a rollback token: {token!r}")
    return STATE_DIR / f"{token}.json"


def _systemd() -> bool:
    """Whether systemd runs this host (a seam for the tests)."""
    return os.path.isdir("/run/systemd/system") and bool(shutil.which("systemd-run"))


def _launcher(token: str, delay: int) -> "list[str]":
    """The command that runs :func:`fire`: this interpreter, isolated (-I),
    with BOB's own package folder first on its path."""
    package_parent = str(Path(__file__).resolve().parent.parent)
    code = (f"import sys; sys.path.insert(0, {package_parent!r}); "
            f"from bob.config_rollback import fire; sys.exit(fire({token!r}, {delay}))")
    return [sys.executable, "-I", "-c", code]


def unit_name(token: str) -> str:
    return f"bob-rollback-{token}"


def _manager_started() -> "float | None":
    """When systemd started, on the monotonic clock, in seconds (None:
    unread). It is the origin of a timer's OnStartupSec= — on a host as in a
    container."""
    try:
        done = subprocess.run(["systemctl", "show", "--property=UserspaceTimestampMonotonic", "--value"],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              text=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    value = done.stdout.strip()
    if done.returncode != 0 or not value.isdigit() or int(value) == 0:
        return None
    return int(value) / 1_000_000


def _when(seconds: int) -> str:
    """The timer's deadline, *seconds* from now.

    Measured on Ubuntu 26.04 (systemd 259, 5 December 2026): a
    ``daemon-reload`` starts an OnActiveSec= timer over — snapd runs one every
    few seconds at times, and a 30 s rollback came back after 70 s. So the
    deadline is fixed on systemd's own clock (OnStartupSec=, which a reload
    leaves alone); OnActiveSec= only when that clock could not be read."""
    started = _manager_started()
    if started is None:
        return f"--on-active={seconds}s"
    at = time.clock_gettime(time.CLOCK_MONOTONIC) - started + seconds
    return f"--on-startup={math.ceil(at)}s"


def _start(token: str, seconds: int) -> str:
    """The timer armed: "systemd" or "detached". Raises OSError when it
    could not be (nothing is reloaded then)."""
    if _systemd():
        argv = ["systemd-run", "--quiet", f"--unit={unit_name(token)}", _when(seconds),
                "--timer-property=AccuracySec=1s", "--description=BOB: timed rollback of a configuration file",
                *_launcher(token, 0)]
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=20, check=False)
        if done.returncode != 0:
            raise OSError(done.stderr.strip() or f"systemd-run: {done.returncode}")
        return "systemd"
    subprocess.Popen(_launcher(token, seconds), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True, cwd="/")
    return "detached"


def _arm(state: dict, seconds: int) -> "tuple[str, str]":
    """Root: *state* written to a fresh 0600 token file, then the timer armed;
    *seconds* and the arming time added. (token, how). A timer that cannot
    start leaves no state (nothing is then applied on the strength of it).

    Reported by a static scanner (PkgRadar, on 0.49.0) as "base64 decode
    combined with exec/subprocess". A false positive, read on 6 December 2026:
    a former text (or ruleset) kept as base64 in this 0600 JSON state and given
    back as a file or fed to a fixed restore command, never executed; the
    subprocesses here are systemctl, systemd-run and the timer's launcher
    (BOB's own fire, python -I), fixed arguments or a hexadecimal token.
    Kept as it is (SECURITY.md, "What static package scanners report")."""
    if not SECONDS_MIN <= seconds <= SECONDS_MAX:
        raise ValueError(f"rollback delay out of range: {seconds}")
    token = secrets.token_hex(16)
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    p = _state_path(token)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(dict(state, seconds=seconds, armed=time.time()), fh)
    try:
        how = _start(token, seconds)
    except (OSError, subprocess.SubprocessError):
        p.unlink(missing_ok=True)
        raise
    return token, how


def arm(tool: str, path: str, before: bytes, after_digest: str, seconds: int) -> "tuple[str, str]":
    """Root: the rollback of *path* to *before* in *seconds*, unless kept.
    (token, how)."""
    return _arm({"tool": tool, "path": path, "before": base64.b64encode(before).decode("ascii"),
                 "after": after_digest, "file": _identity(path)}, seconds)


def arm_ruleset(backend: str, snapshot: bytes, seconds: int) -> "tuple[str, str]":
    """Root: the rollback of *backend*'s live ruleset to *snapshot* in
    *seconds*, unless kept. (token, how). v0.59.0 (B-126, lot 0)."""
    if backend not in _RULESET:
        raise ValueError(f"not a firewall backend: {backend!r}")
    return _arm({"kind": "ruleset", "backend": backend,
                 "snapshot": base64.b64encode(snapshot).decode("ascii")}, seconds)


def arm_ufw(revert: str, seconds: int) -> "tuple[str, str]":
    """Root: the rollback of a ufw change in *seconds*, unless kept. *revert*
    names what undoes the change just made — ``"disable"`` after an enable,
    ``"enable"`` after a disable, ``"default:<policy>:<direction>"`` after a
    default-policy change, ``"logging:<level>"`` after a logging change — and
    must be one of the closed set (:func:`_ufw_argv`). (token, how). v0.59.0
    (B-126, lot 3)."""
    if _ufw_argv(revert) is None:
        raise ValueError(f"not a ufw rollback: {revert!r}")
    return _arm({"kind": "ufw", "revert": revert}, seconds)


def _take(token: str) -> "dict | None":
    """The state, removed: whoever takes it first acts (kept, or fired)."""
    p = _state_path(token)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, encoding="utf-8") as fh:
        raw = fh.read(4 << 20)
    try:
        p.unlink()
    except FileNotFoundError:
        return None             # taken meanwhile
    return json.loads(raw)


def keep(token: str) -> bool:
    """Root: the change kept. False: too late, the rollback already ran
    (or was never armed)."""
    state = _take(token)
    if state is None:
        return False
    if _systemd():
        subprocess.run(["systemctl", "stop", f"{unit_name(token)}.timer"], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, check=False)
    from bob import journals
    tool, path = _names(state)
    journals.record("fichiers", "config_file", op="rollback_kept", tool=tool, path=path)
    return True


def fire(token: str, delay: int = 0) -> int:
    """Root, from the timer (or at once when the person says the access is
    cut): the former text back, then the reload. 0 done or nothing to do."""
    if delay:
        time.sleep(delay)
    state = _take(token)
    if state is None:
        return 0                # kept
    return _restore(state)


def now(token: str) -> "str":
    """Root: the rollback at once. "done", "skipped" (the file changed
    since), "failed", or "gone" (already run or kept)."""
    state = _take(token)
    if state is None:
        return "gone"
    if _systemd():
        subprocess.run(["systemctl", "stop", f"{unit_name(token)}.timer"], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, check=False)
    return {0: "done", 3: "skipped"}.get(_restore(state), "failed")


def _names(state: dict) -> "tuple[str, str]":
    """The (tool, path) a journal line names, for a file, a ruleset or a ufw
    state."""
    kind = state.get("kind")
    if kind == "ruleset":
        backend = state.get("backend", "?")
        return backend, "ruleset:" + backend
    if kind == "ufw":
        return "ufw", "ufw:" + state.get("revert", "?")
    return state["tool"], state["path"]


def _restore_ufw(state: dict) -> int:
    """Root: the ufw revert sub-command run (v0.59.0, B-126, lot 3) — the
    opposite switch, or the prior default policy / logging level. 0 done, 1
    failed, 3 the state waited too long (a reboot since: ufw's state persists,
    so it is left as the boot left it). Journaled."""
    from bob import journals
    revert = state.get("revert", "")
    tool, path = _names(state)
    if time.time() - float(state.get("armed", 0)) > _STALE:
        journals.record("fichiers", "config_file", op="rollback_stale", tool=tool, path=path)
        return 3
    spec = _ufw_argv(revert)
    if spec is None:
        journals.record("fichiers", "config_file", op="rollback_failed", tool=tool, path=path,
                        value="unknown ufw revert")
        return 1
    code, _out = _ruleset_run(spec)
    journals.record("fichiers", "config_file", op="rollback", tool=tool, path=path,
                    value=" ".join(spec), outcome=str(code))
    return 0 if code == 0 else 1


def _restore_ruleset(state: dict) -> int:
    """Root: *backend*'s snapshot fed to its fixed restore command (v0.59.0,
    B-126, lot 0). 0 done, 1 failed, 3 the state waited too long (a reboot
    since: the ruleset already came from its boot config). Journaled."""
    from bob import journals
    backend = state.get("backend", "")
    tool, path = _names(state)
    if time.time() - float(state.get("armed", 0)) > _STALE:
        journals.record("fichiers", "config_file", op="rollback_stale", tool=tool, path=path)
        return 3
    spec = _RULESET.get(backend)
    if spec is None:
        journals.record("fichiers", "config_file", op="rollback_failed", tool=tool, path=path,
                        value="unknown backend")
        return 1
    code, _out = _ruleset_run(spec["restore"], base64.b64decode(state["snapshot"]))
    journals.record("fichiers", "config_file", op="rollback", tool=tool, path=path,
                    value=" ".join(spec["restore"]), outcome=str(code))
    return 0 if code == 0 else 1


def _identity(path: str) -> "list[int]":
    """The file BOB wrote, as an object: device and inode of what *path*
    names (a link followed, as every write of config_files follows it)."""
    st = os.stat(path)
    return [st.st_dev, st.st_ino]


def _put_back(state: dict) -> int:
    """The former text back into the file BOB wrote — never into another
    object at its path, never over a later change. 0 done, 3 skipped (the
    file changed or was replaced since), 1 failed; each journaled.

    The file read and its replacement are two steps: a change made in the
    instant between them is not seen (as for e, config_files._apply)."""
    from bob import config_files as C
    from bob import journals
    path = Path(state["path"])
    tool = state["tool"]
    try:
        # v0.48.0 (external review) — the stat of the file, the link followed:
        # a symbolic link's own mode (0777) once made the file given back
        # writable by every account.
        st = os.stat(path)
        if [st.st_dev, st.st_ino] != state.get("file") or C.digest(C._read(path)) != state["after"]:
            journals.record("fichiers", "config_file", op="rollback_skipped", tool=tool, path=str(path))
            return 3
        C._install(path, base64.b64decode(state["before"]), st)
    except OSError as exc:
        journals.record("fichiers", "config_file", op="rollback_failed", tool=tool, path=str(path),
                        value=exc.strerror or str(exc))
        return 1
    return 0


def give_back(tool: str, path: str, before: bytes, after_digest: str) -> str:
    """Root, when the rollback could not be armed (decided with the user,
    5 December 2026): the former text back at once, sshd not reloaded — it
    never read the new one. "done", "skipped" or "failed"."""
    from bob import journals
    try:
        ident = _identity(path)
    except OSError as exc:
        journals.record("fichiers", "config_file", op="rollback_failed", tool=tool, path=path,
                        value=exc.strerror or str(exc))
        return "failed"
    state = {"tool": tool, "path": path, "before": base64.b64encode(before).decode("ascii"),
             "after": after_digest, "file": ident}
    code = _put_back(state)
    if code == 0:
        journals.record("fichiers", "config_file", op="rollback_given", tool=tool, path=path)
    return {0: "done", 3: "skipped"}.get(code, "failed")


def _restore(state: dict) -> int:
    if state.get("kind") == "ruleset":
        return _restore_ruleset(state)
    if state.get("kind") == "ufw":
        return _restore_ufw(state)
    from bob import config_files as C
    from bob import journals
    path = Path(state["path"])
    tool = state["tool"]
    if time.time() - float(state.get("armed", 0)) > _STALE:
        journals.record("fichiers", "config_file", op="rollback_stale", tool=tool, path=str(path))
        return 3
    put = _put_back(state)
    if put:
        return put
    command, _note = C.reload_command(tool)
    code = None
    if command:
        code, _said = C._run(command)
    journals.record("fichiers", "config_file", op="rollback", tool=tool, path=str(path),
                    value=" ".join(command or []), outcome="" if code is None else str(code))
    return 0 if not code else 1

