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


def arm(tool: str, path: str, before: bytes, after_digest: str, seconds: int) -> "tuple[str, str]":
    """Root: the rollback of *path* to *before* in *seconds*, unless kept.
    (token, how)."""
    if not SECONDS_MIN <= seconds <= SECONDS_MAX:
        raise ValueError(f"rollback delay out of range: {seconds}")
    token = secrets.token_hex(16)
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    # Reported by a static scanner (PkgRadar, on 0.49.0) as "base64 decode
    # combined with exec/subprocess". A false positive, read on 6 December
    # 2026: the former text of the file is kept as base64 in this
    # 0600 JSON state and given back as a file, never executed; the
    # subprocesses here are systemctl, systemd-run and the timer's launcher
    # (BOB's own fire, python -I), fixed arguments or a hexadecimal token.
    # Kept as it is (SECURITY.md, "What static package scanners report").
    state = {"tool": tool, "path": path, "before": base64.b64encode(before).decode("ascii"),
             "after": after_digest, "seconds": seconds, "armed": time.time(), "file": _identity(path)}
    p = _state_path(token)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    try:
        how = _start(token, seconds)
    except (OSError, subprocess.SubprocessError):
        p.unlink(missing_ok=True)
        raise
    return token, how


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
    journals.record("fichiers", "config_file", op="rollback_kept", tool=state["tool"], path=state["path"])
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

