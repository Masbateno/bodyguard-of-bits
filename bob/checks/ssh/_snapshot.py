"""SSH dataclasses and SSHSnapshot.

Extracted from bob/checks/ssh.py in v0.6.0 (#13 split). The dataclasses
have no SSH-internal dependencies — they're plain data. SSHSnapshot.from_system()
uses local imports of ``_parsers`` to break the natural cycle between the
data layer and the parser layer.
"""

from __future__ import annotations

import os
import pwd
import stat
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from bob._fs import strict_is_dir

from bob.checks._run import (
    _command_exists,
    _is_safe_user_path,
    path_exists,
    unit_active_state,
    config_drifted,
    unit_config_applied_at,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_SSHD_CONFIG_PATH = Path("/etc/ssh/sshd_config")
# openSUSE Leap 16+ ships the vendor sshd_config under /usr/etc, with /etc as the
# optional override (the systemd vendor-config split). When /etc/ssh/sshd_config
# is absent, sshd reads this file — and it carries the `Include
# /etc/ssh/sshd_config.d/*.conf` that pulls in the drop-ins — so BOB must parse it
# too, or it reads OpenSSH's compiled-in defaults and can hand a host a false
# "root login is restricted". /etc always wins when present (behaviour unchanged
# on every distro that keeps sshd_config in /etc).
_SSHD_CONFIG_VENDOR_PATH = Path("/usr/etc/ssh/sshd_config")

# Files in ~/.ssh/ that are never private keys
_NON_KEY_FILES: frozenset[str] = frozenset({
    "authorized_keys", "authorized_keys2",
    "known_hosts", "known_hosts2",
    "config", "environment", "rc",
})

# Public key file extensions (their private counterpart is the bare name)
_PUB_SUFFIX = ".pub"

# ---------------------------------------------------------------------------
# Sub-dataclasses
# ---------------------------------------------------------------------------


def _apply_config_drift(snap, seen: "set[str]", unit: str) -> None:
    """Record whether a parsed config file post-dates the running unit's config.

    Silent on every unknown: no systemctl answer, no readable mtime, no files.
    `sshd_config_drifted` stays None, and the check says nothing rather than
    claiming the running service matches its file.
    """
    applied = unit_config_applied_at(unit)
    if applied is None:
        return

    newest_path, newest_mtime = "", 0.0
    for candidate in seen:
        try:
            mtime = Path(candidate).stat().st_mtime
        except OSError:
            continue
        if mtime > newest_mtime:
            newest_path, newest_mtime = candidate, mtime
    if not newest_path:
        return

    snap.sshd_config_drifted    = config_drifted(newest_mtime, applied)
    snap.sshd_config_drift_path = newest_path
    # Seconds, not minutes: the sentence names two moments and says one is
    # after the other, so it has to show enough of them to be readable as an
    # argument rather than as a contradiction.
    snap.sshd_config_changed_at = datetime.fromtimestamp(newest_mtime).strftime("%Y-%m-%d %H:%M:%S")
    snap.sshd_config_applied_at = datetime.fromtimestamp(applied).strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class HostKeyInfo:
    """Information about a server host key in /etc/ssh/."""
    path:     Path
    key_type: str           # "rsa", "dsa", "ecdsa", "ed25519", "unknown"
    rsa_bits: int | None # None for non-RSA keys or when undeterminable

@dataclass
class PrivateKeyInfo:
    """Information about a private SSH key file in ~/.ssh/."""
    path:           Path
    permissions:    int           # raw stat mode bits (S_IMODE)
    key_type:       str           # "rsa", "dsa", "ecdsa", "ed25519", "unknown"
    rsa_bits:       int | None # None for non-RSA keys or when undeterminable
    has_passphrase: bool | None# None if undeterminable

@dataclass
class AuthorizedKeyEntry:
    """A single valid key entry from authorized_keys."""
    line_no:          int
    key_type:         str           # e.g. "ssh-rsa", "ssh-ed25519"
    rsa_bits:         int | None
    has_restrictions: bool          # True if options like command=, from=, no-pty present
    blob_prefix:      str           # first 32 chars of base64 blob (used for dedup)

@dataclass
class KnownHostEntry:
    """A single entry from known_hosts."""
    line_no:   int
    host:      str   # raw host field (may be hashed "|1|…")
    key_type:  str
    is_hashed: bool

@dataclass
class ClientConfigEntry:
    """A directive from ~/.ssh/config."""
    host:  str  # "Host" pattern this applies to ("*" = global)
    key:   str  # directive name (lowercased)
    value: str  # directive value (stripped)

# ---------------------------------------------------------------------------
# System snapshot
# ---------------------------------------------------------------------------

@dataclass
class SSHSnapshot:
    """
    Raw snapshot of SSH configuration state.

    All file I/O and subprocess calls happen in from_system().
    check_ssh() operates on this snapshot only (pure logic).
    """
    sshd_installed:          bool = False
    sshd_active:             bool = False
    #: False until something actually answered. It defaulted to True, which
    #: meant "not measured" and "not running" were the same value on any host
    #: without systemd.
    sshd_active_known:       bool = False
    sshd_config_readable:    bool = True
    sshd_config:             dict = field(default_factory=dict)
    # True when a parsed config file is newer than the moment systemd last
    # applied the unit's configuration: the directives below describe the file,
    # not the sshd currently answering on the port. None when it could not be
    # established (no systemctl, unit never reported, unreadable mtime).
    sshd_config_drifted:     "bool | None" = None
    sshd_config_drift_path:  str = ""
    sshd_config_changed_at:  str = ""
    sshd_config_applied_at:  str = ""

    host_keys:               list[HostKeyInfo] = field(default_factory=list)

    sudo_user:               str = ""
    user_home:               Path | None = None
    #: v0.44.0 (B-055) — the account whose ~/.ssh is read: the one behind sudo,
    #: else the one BOB runs as (root only when BOB runs as root).
    ssh_user:                str = ""
    #: v0.44.0 (B-055) — False when ~/.ssh could not be opened (a denial on it
    #: or on a directory above): not the same as absent.
    ssh_dir_readable:        bool = True
    ssh_dir_exists:          bool = False
    ssh_dir_perms:           int | None = None  # None if dir absent

    private_keys:            list[PrivateKeyInfo] = field(default_factory=list)

    authorized_keys_exists:  bool = False
    authorized_keys_perms:   int | None = None
    authorized_keys_entries: list[AuthorizedKeyEntry] = field(default_factory=list)

    client_config_exists:    bool = False
    client_config_entries:   list[ClientConfigEntry] = field(default_factory=list)

    known_hosts_exists:      bool = False
    known_hosts_entries:     list[KnownHostEntry] = field(default_factory=list)
    install_cmd:             str = ""  # distro-appropriate install command

    @classmethod
    def from_system(cls) -> "SSHSnapshot":
        # Local import to break the snapshot/parsers cycle: _parsers needs the
        # dataclasses defined above, so it imports from _snapshot at module
        # level; _snapshot can therefore only import from _parsers inside
        # function bodies.
        from . import _parsers

        snap = cls()

        # --- distro-appropriate install command ---
        snap.install_cmd = _parsers._detect_ssh_install_cmd()

        # --- sshd installation and status ---
        _resolved_unit = ""
        snap.sshd_installed = (
            _command_exists("sshd")
            or path_exists(Path("/usr/sbin/sshd"))
            or path_exists(Path("/sbin/sshd"))
        )
        # v0.17.1: outside the systemctl guard, not inside it. The field
        # defaults to True, and on a host with no systemd the block below never
        # ran — so `sshd_active` stayed False and the check warned "SSH server
        # is installed but not running". Measured on Alpine Linux 3.22, where
        # OpenRC reports `sshd [started]` and pid 2351 is listening: BOB said
        # it was stopped, having asked nothing. The three-state logic was
        # already written and correct; it was simply unreachable without
        # systemd.
        #
        # A unit systemd never reported on leaves sshd_active_known False, so
        # the check withholds its verdict instead of warning that a running
        # sshd is stopped.
        snap.sshd_active_known = False
        # v0.18.0: no init-system test here. `unit_active_state` asks systemd,
        # then OpenRC, and answers None when neither could say — which is
        # exactly the condition this flag encodes. Testing for systemctl first
        # made the OpenRC answer unreachable, so on Alpine the panorama
        # reported the daemon ACTIVE while this check still called its state
        # undetermined: the two halves of one audit, disagreeing again.
        if snap.sshd_installed:
            for unit in ("ssh", "sshd"):
                state = unit_active_state(unit)
                if state is None:
                    continue
                snap.sshd_active_known = True
                _resolved_unit = unit
                if state == "active":
                    snap.sshd_active = True
                    break

        # --- server host keys ---
        snap.host_keys = _parsers._collect_host_keys()

        # --- sshd_config (server) ---
        #
        # Probe the open rather than asking `exists()` first. The parser
        # swallows a read error and returns an empty dict, and every subcheck
        # then falls back to OpenSSH's compiled-in default — so an unreadable
        # config holding `PermitRootLogin yes` earned the host a green "root
        # login is restricted". `exists()` cannot make the distinction either:
        # under a directory the auditor cannot traverse it does not report
        # False, it raises. Only the open separates the three cases.
        # Resolve the effective main config: /etc wins, else the /usr/etc vendor
        # path (openSUSE Leap 16+). Only when *both* are absent does sshd truly
        # run on its defaults. `st is None` marks "no file to probe" so the three
        # states (absent / unreadable / readable) stay exhaustive below.
        # v0.45.0 (B-048) — or the path set in ``bob --manage-config``: the
        # screen and the audit read the same file (decided with the user).
        from bob import config_files
        chosen = config_files.load_settings().paths.get("ssh")
        config_path = Path(chosen) if chosen else _SSHD_CONFIG_PATH
        st = None
        try:
            st = os.stat(config_path)  # metadata only — never blocks
        except FileNotFoundError:
            config_path = config_path if chosen else _SSHD_CONFIG_VENDOR_PATH
            try:
                st = os.stat(config_path)
            except FileNotFoundError:
                # Genuinely absent everywhere: sshd really would run on its
                # defaults, so the subchecks reading them are right. Leave
                # `sshd_config_readable`.
                config_state = "absent"
            except OSError:
                config_state = "unreadable"
        except OSError:
            config_state = "unreadable"

        if st is not None:
            if not stat.S_ISREG(st.st_mode):
                # A FIFO / char device / directory / socket at sshd_config is
                # not a legitimate config — and a plain ``open("rb")`` on a FIFO
                # blocks forever waiting for a writer, so ``mkfifo
                # /etc/ssh/sshd_config`` would hang the whole audit (the samba
                # FIFO class, v0.20.1). Fail closed: a non-regular file reads as
                # unreadable, is never parsed, and never falls back to defaults.
                config_state = "unreadable"
            else:
                # Regular file: ``open`` can no longer block, so the probe only
                # separates readable from permission-denied.
                try:
                    with config_path.open("rb"):
                        pass
                except OSError:
                    config_state = "unreadable"
                else:
                    config_state = "readable"

        if config_state == "unreadable":
            snap.sshd_config_readable = False
        elif config_state == "readable":
            seen: set[str] = set()
            config: dict[str, str] = {}
            _parsers._parse_config_file(config_path, config, seen)
            # v0.41.0 (B-001) — a Match setting an earlier block may override:
            # sshd asked for a connection where it applies (bob/checks/ssh/_probe.py).
            from bob.checks.ssh import _probe
            import shutil
            sshd_bin = shutil.which("sshd") or ("/usr/sbin/sshd" if path_exists(Path("/usr/sbin/sshd")) else None)
            _probe.probe_blocks(config, config_path, sshd_bin)
            snap.sshd_config = config

            # The findings below describe this file. sshd loads it at start and
            # on reload, so an edit that was never applied leaves BOB reporting
            # an intention as a behaviour — including in the direction that
            # matters most, where a hardened file makes BOB report OK on a
            # daemon still running the old settings. The newest of *every*
            # parsed file counts, Include'd drop-ins included, which is why the
            # parser's own `seen` set is used rather than the entry path.
            if snap.sshd_active and _resolved_unit:
                _apply_config_drift(snap, seen, _resolved_unit)

        # --- resolve the real user behind sudo ---
        from bob.sysinfo import invoking_user_name
        sudo_user = invoking_user_name()   # sudo or (v0.25.1) doas
        snap.sudo_user = sudo_user
        if sudo_user:
            try:
                snap.user_home = Path(pwd.getpwnam(sudo_user).pw_dir)
                snap.ssh_user = sudo_user
            except KeyError:
                pass
        if snap.user_home is None:
            # v0.44.0 (B-055) — the account BOB runs as: root's home for root,
            # one's own for an ordinary account (measured on a test host:
            # without root, BOB looked at /root/.ssh and called it absent).
            try:
                _pw = pwd.getpwuid(os.geteuid())
                snap.user_home, snap.ssh_user = Path(_pw.pw_dir), _pw.pw_name
            except KeyError:
                snap.user_home, snap.ssh_user = Path("/root"), "root"

        ssh_dir = snap.user_home / ".ssh"

        # --- ~/.ssh directory ---
        # The whole user-side probe is guarded: ~/.ssh can sit under a directory
        # the auditor cannot search (e.g. /root/.ssh under a user namespace where
        # root maps to an unprivileged uid), making is_dir()/iterdir() raise
        # PermissionError. A read-only auditor degrades to "couldn't read ~/.ssh"
        # rather than aborting the audit or leaking the OSError into its output.
        # Mirrors ddns._config_present.
        try:
            # strict_is_dir raises on a denial, on every Python (3.14's
            # Path.is_dir() answers False to one, which reads as "absent").
            if strict_is_dir(ssh_dir):
                snap.ssh_dir_exists = True
                try:
                    snap.ssh_dir_perms = stat.S_IMODE(ssh_dir.stat().st_mode)
                except OSError:
                    pass

                # private keys
                snap.private_keys = _parsers._collect_private_keys(ssh_dir)

                # authorized_keys — accept dotfiles symlinks inside home, reject
                # symlinks pointing outside (e.g. attacker linking authorized_keys
                # to /etc/shadow would leak its content into the audit report).
                ak_path = ssh_dir / "authorized_keys"
                if ak_path.is_file() and _is_safe_user_path(ak_path, snap.user_home):
                    snap.authorized_keys_exists = True
                    try:
                        snap.authorized_keys_perms = stat.S_IMODE(ak_path.stat().st_mode)
                    except OSError:
                        pass
                    snap.authorized_keys_entries = _parsers._parse_authorized_keys(ak_path)

                # client config — same symlink-out-of-home protection.
                cfg_path = ssh_dir / "config"
                if cfg_path.is_file() and _is_safe_user_path(cfg_path, snap.user_home):
                    snap.client_config_exists = True
                    snap.client_config_entries = _parsers._parse_client_config(cfg_path)

                # known_hosts — public data but apply the same protection by symmetry.
                kh_path = ssh_dir / "known_hosts"
                if kh_path.is_file() and _is_safe_user_path(kh_path, snap.user_home):
                    snap.known_hosts_exists = True
                    snap.known_hosts_entries = _parsers._parse_known_hosts(kh_path)
        except PermissionError:
            # v0.44.0 (B-055) — a denial is not an absence. What was read is
            # dropped: a part of ~/.ssh is not a verdict on it.
            fresh = cls()
            for name in _USER_SIDE:
                setattr(snap, name, getattr(fresh, name))
            snap.ssh_dir_readable = False
        except OSError:
            pass

        return snap


#: v0.44.0 (B-055) — what is read from ~/.ssh, reset together when it is denied.
_USER_SIDE = (
    "ssh_dir_exists", "ssh_dir_perms", "private_keys",
    "authorized_keys_exists", "authorized_keys_perms", "authorized_keys_entries",
    "client_config_exists", "client_config_entries",
    "known_hosts_exists", "known_hosts_entries",
)
