"""Shared file I/O — crash-safe writes, and bounded reads.

Consolidates the temp-write + ``os.replace`` pattern previously duplicated
across ``bob/cron/_io.py``, ``bob/config.py``, ``bob/compare.py``,
``bob/history.py``, ``bob/recurrence.py`` — and absent at sites that
should have had it (``bob/ignore.py``, ``bob/cron/_install.py``,
``bob/tui/cron.py`` first-install paths). Extracted in v0.6.1.

Contract: power loss / SIGKILL / OOM between the start of ``atomic_write``
and its successful return leaves the destination file in its previous state.
The temp file may remain on disk (caller should not assume cleanup) but the
destination is never partially written.

v0.7.1 hardening (M-2): ``fsync(fd)`` before close + ``fsync(dir_fd)`` after
rename. On ext4 default + most other Linux filesystems, ``os.replace`` is
durable across the rename metadata only after the parent directory's inode
is fsynced — and the new file's data only after ``fsync(fd)`` on the open
file descriptor. Without those, power loss between the syscall sequence
and the next kernel flush can leave a zero-byte file on disk. Pre-v0.7.1
the docstring promised "crash-safe" but the impl skipped both fsyncs.
"""

from __future__ import annotations

import errno
import os
import secrets
from pathlib import Path

# v0.14.1: generous ceiling for any state file BOB reads back. None of them is
# meant to approach it (history.jsonl is rotation-capped, a baseline is tens of
# KB); it exists so a read can never run away.
_DEFAULT_READ_CAP = 8 * 1024 * 1024  # 8 MB
#: One read(2) at a time. Sized under what procfs will allocate.
_READ_CHUNK = 256 * 1024


def read_text_capped(
    path: Path,
    *,
    max_bytes: int = _DEFAULT_READ_CAP,
    encoding: str = "utf-8",
    errors: str = "replace",
) -> str:
    """Read a *regular* file, never more than ``max_bytes``.

    v0.14.1 — every state-file reader used a bare ``read_text()``, which is
    unbounded and will happily read anything the path resolves to. Measured:

      * ``--diff=/dev/zero``, or ``~/.config/bob/ignore.yml`` symlinked to it,
        read NUL bytes until the process died (exit 3, or an outright OOM kill);
      * ``--diff=<fifo>`` **blocked forever** — the worst outcome of the two,
        because a cron job hangs instead of failing, and does so again on every
        subsequent run.

    ``--diff=PATH`` takes an arbitrary operator-supplied path, so this is
    reachable by a plain typo, not only by self-sabotage.

    Rejecting non-regular files also covers directories and sockets.
    ``Path.is_file()`` follows symlinks, so a symlink to a real file still
    reads normally.

    Raises:
        OSError: if *path* is not a regular file, or exceeds ``max_bytes``.
                 Every caller already degrades on ``OSError``.
    """
    # Order matters: a missing file must still raise FileNotFoundError, exactly
    # as ``read_text()`` did. ``bob.compare.load_baseline`` branches on it to
    # tell "baseline not found" (a normal first run, or a bad --diff path) from
    # "baseline unreadable", and v0.9.2 shipped distinct localised messages for
    # the two.
    if not path.exists():
        raise FileNotFoundError(errno.ENOENT, "no such file", str(path))
    if not path.is_file():
        raise OSError(errno.EINVAL, "not a regular file", str(path))
    # v0.18.0: read in chunks rather than asking for the whole cap at once.
    # procfs allocates a buffer the size of the request, and refuses a large
    # one: on /proc/sys/net/ipv4/conf/all/rp_filter, read(8388609) raises
    # OSError errno 12 while read(1048576) returns the two bytes that are
    # actually there. The cap was 8 MB, so this reader — written to keep BOB
    # from reading a device until it died — could not read a single sysctl.
    # Latent since v0.14.1 because its callers were all state files; found by
    # pointing it at /proc.
    data_parts: "list[str]" = []
    remaining = max_bytes + 1
    # v0.54.0 (B-103) — root reading in the BOB folders of the account behind
    # sudo or doas reads only that account's own file (bob/sysinfo.py).
    from bob import sysinfo
    if sysinfo.root_reads_for_the_account(path):
        fh = os.fdopen(sysinfo.open_the_accounts_own(path), encoding=encoding, errors=errors)
    else:
        fh = path.open(encoding=encoding, errors=errors)
    with fh:
        while remaining > 0:
            chunk = fh.read(min(remaining, _READ_CHUNK))
            if not chunk:
                break
            data_parts.append(chunk)
            remaining -= len(chunk)
    data = "".join(data_parts)
    if len(data) > max_bytes:
        raise OSError(errno.EFBIG, f"file exceeds {max_bytes} bytes", str(path))
    return data


def write_all(fd: int, data: bytes) -> None:
    """Write every byte of *data* to *fd*, looping on a short write.

    v0.55.0 (B-108) — a single ``os.write`` may write fewer bytes than asked
    (a large buffer, a signal, a pipe full) and return the count with no
    error; the unwritten tail would be lost in silence. BOB's raw-descriptor
    writes (a config file installed, a journal line appended, a notepad, a
    crontab) go through here now; ``atomic_write`` already writes the whole
    string through a buffered writer. Zero bytes written with data still to
    go is a failure (``OSError``), never an endless loop. ``os.write`` retries
    ``EINTR`` itself since Python 3.5 (PEP 475)."""
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:                                  # the kernel should not, but a stub could, return 0
            raise OSError(errno.EIO, "short write: zero bytes written")
        view = view[n:]


def atomic_write(path: Path, content: str, *, mode: int = 0o600) -> None:
    """Write *content* to *path* atomically (temp file + os.replace).

    The mode parameter is **required** for any non-private file. Default
    ``0o600`` is correct for state files in ``~/.config/bob/``. Cron files
    (``0o640``), wrapper scripts (``0o755``), and any other file mode MUST
    pass ``mode=`` explicitly — otherwise the destination inherits the tmp
    file's ``0o600``, breaking the original file's permissions.

    Args:
        path:    destination Path
        content: text to write (UTF-8 encoded)
        mode:    file mode for the new file (default 0o600)

    Raises:
        OSError: on filesystem errors. The caller decides whether to swallow
                 (best-effort persistence) or surface to the user.
    """
    # v0.26.1, after review — the whole write goes through one descriptor of
    # the directory, checked first. By name, root followed a symlinked
    # ~/.config/bob (or ~/.config) wherever it pointed: last_baseline.json,
    # recurrence.json, config.conf and ignore.yml were created or replaced
    # there (measured on a bench). Run for another user, a directory under that
    # user's home that resolves outside it is refused (RedirectedOutOfHome);
    # the temp file is created, renamed and fsynced relative to the descriptor,
    # so the name cannot be redirected between the check and the rename.
    from bob.sysinfo import fd_real_path, refuse_if_redirected
    dir_fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        refuse_if_redirected(path.parent, fd_real_path(dir_fd))
        # M-7 (v0.7.2): a per-call unique tmp name. Pre-v0.7.2 it was fixed:
        # two concurrent ``bob`` runs (cron + manual + watch) raced on it, and
        # O_TRUNC let one overwrite the other's bytes mid-flight. O_EXCL as
        # mkstemp did: a name already there, a link included, is refused.
        while True:
            tmp_name = f"{path.name}.{secrets.token_hex(4)}.tmp"
            try:
                tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                                 0o600, dir_fd=dir_fd)
                break
            except FileExistsError:
                continue
        try:
            os.fchmod(tmp_fd, mode)
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                # M-2 (v0.7.1): fsync the data + metadata of the tmp file BEFORE
                # the rename. Without this, ext4's default journal mode
                # (data=ordered) commits the rename metadata before the data,
                # leaving a zero-byte file on power loss.
                os.fsync(fh.fileno())
            os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            # M-7: clean up the tmp file on ANY failure path, otherwise tmpfile
            # litter accumulates in ~/.config/bob/ until the next successful
            # write. Best-effort: a second OSError is swallowed (the original
            # exception is re-raised).
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
        # M-2 (v0.7.1): fsync the parent directory inode so the rename is
        # durable. Best-effort: on filesystems / mounts that disallow
        # directory fsync (rare) the OSError is swallowed.
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    finally:
        os.close(dir_fd)
