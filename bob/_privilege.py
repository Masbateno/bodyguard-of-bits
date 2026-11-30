"""The command a printed fix runs as root through (v0.25.0).

BOB writes every fix as ``sudo …``. Alpine ships ``doas`` and no sudo: a fix
pasted there failed on its first word. The prefix is now the host's — sudo
where it exists, doas where only doas does — applied once, where a finding
is recorded, so no check has to know about it. A host with neither keeps
``sudo``: there is nothing better to name, and root runs the rest unchanged.
"""

from __future__ import annotations

import os
import re
import shutil
from functools import lru_cache

#: ``sudo`` as a command word — not ``visudo``, ``/etc/sudoers`` or ``sudo.d``.
#: v0.25.1: also before a closing parenthesis or a final punctuation mark
#: ("run with sudo)", "re-run with sudo."), which prose uses.
_SUDO_WORD = re.compile(r"(?<![\w./-])sudo(?=\s|\)|[.,;:](?!\w)|$)")


@lru_cache(maxsize=1)
def privilege_prefix() -> str:
    """``sudo`` when it is installed, else ``doas`` when that is, else ``sudo``."""
    try:
        if shutil.which("sudo"):
            return "sudo"
        if shutil.which("doas"):
            return "doas"
    except Exception:  # noqa: BLE001 — v0.25.1: inside the plugin sandbox
        pass           # `os` is restricted; keep the text as written
    return "sudo"


#: v0.45.1 (B-062) — shadow's tools, and what busybox does the same thing
#: with. Measured on Alpine 3.24 and 3.22 without the ``shadow`` package: none
#: of the four is there, and busybox's made the account, made the group, put
#: the account in and took it out. Only these exact forms: an option not
#: listed here has no busybox form known to do the same.
_ARG = r"((?:'[^']*'|<[^>\s]+>|\{\w+\}|[A-Za-z_][\w.@-]*))"
_BUSYBOX_FORMS = (
    ("groupadd", "addgroup", re.compile(rf"(?<=sudo )groupadd {_ARG}"), r"addgroup \1"),
    ("usermod", "addgroup", re.compile(rf"(?<=sudo )usermod -aG {_ARG} {_ARG}"), r"addgroup \2 \1"),
    ("gpasswd", "delgroup", re.compile(rf"(?<=sudo )gpasswd -d {_ARG} {_ARG}"), r"delgroup \1 \2"),
    ("useradd", "adduser", re.compile(rf"(?<=sudo )useradd -m {_ARG}"), r"adduser -D \1"),
)


@lru_cache(maxsize=1)
def busybox_only() -> "frozenset[str]":
    """The shadow tools this host lacks while busybox has its own. The system
    folders are searched too: an ordinary account's PATH may not have
    /usr/sbin, and a tool not seen there is not a tool the host lacks."""
    try:
        path = os.pathsep.join([os.environ.get("PATH", ""), "/usr/local/sbin", "/usr/sbin", "/sbin"])
        lacking = set()
        for tool, applet, _form, _new in _BUSYBOX_FORMS:
            found = None if shutil.which(tool, path=path) else shutil.which(applet, path=path)
            if found and os.path.basename(os.path.realpath(found)).startswith("busybox"):
                lacking.add(tool)
        return frozenset(lacking)
    except Exception:  # noqa: BLE001 — inside the plugin sandbox, as below
        return frozenset()


def _host_account_tools(cmd: str) -> str:
    for tool, _applet, form, new in _BUSYBOX_FORMS:
        if tool in cmd and tool in busybox_only():
            cmd = form.sub(new, cmd)
    return cmd


def with_privilege(cmd: str) -> str:
    """*cmd* with each ``sudo`` command word replaced by the host's prefix,
    and the account and group commands the host lacks by its own."""
    # v0.25.1: look for the word first. Finding prose now passes through here
    # too, and a plugin's findings are built inside the sandbox, where `os` is
    # restricted and `shutil.which` cannot run: most texts never name sudo.
    if not cmd or not _SUDO_WORD.search(cmd):
        return cmd
    cmd = _host_account_tools(cmd)
    prefix = privilege_prefix()
    return cmd if prefix == "sudo" else _SUDO_WORD.sub(prefix, cmd)
