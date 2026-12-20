"""v0.56.1 — the three defects the 0.56.0 multiboot field pass turned up, each
fixed and guarded here (found 19 December 2026 on real Mint, Fedora, openSUSE and
Alpine).

B-116 (Mint, real cupsd) — the CUPS ``<Location>`` reader matched its directives
by a name plus a literal space, but cupsd tokenizes on ANY whitespace: a
tab-separated ``Allow<TAB>from all`` read as no grant (a world-open block left
silent), a ``Deny<TAB>from all`` as a grant.

B-117 (Fedora + openSUSE, SELinux) — the world-writable sweep took
``/sys/fs/selinux`` (type ``selinuxfs``) for a local on-disk root, because
``selinuxfs`` was missing from ``_PSEUDO_FS_TYPES``, and reported its 0666
kernel-API nodes as world-writable on every SELinux host.

B-118 (Alpine, doas) — the ``permit nopass`` audit read only ``/etc/doas.conf``,
blind to ``/etc/doas.d/*.conf`` where the live rules sit; a passwordless-root
grant dropped there went unreported.
"""

from __future__ import annotations

import os

import pytest

from bob.cups_knowledge import locations, _allow_token
from bob.checks import disk, file_perms, world_writable
from bob.checks.world_writable import _skipped, _local_roots, _SKIP_FS


# --- B-116: CUPS <Location> directives are whitespace-tokenised --------------

def _grant(text: str) -> str:
    locs = locations(text)
    assert len(locs) == 1
    return locs[0].grant


class TestB116CupsTab:
    def test_allow_from_all_with_a_space_is_open(self):
        assert _grant("<Location />\nOrder allow,deny\nAllow from all\n</Location>") == "all"

    def test_allow_from_all_with_a_tab_is_open(self):
        # the defect: a tab after Allow read as no grant → a world-open block silent
        assert _grant("<Location />\nOrder allow,deny\nAllow\tfrom all\n</Location>") == "all"

    def test_require_all_granted_with_a_tab_is_open(self):
        assert _grant("<Location />\nRequire\tall granted\n</Location>") == "all"

    def test_order_with_a_tab_is_read(self):
        assert _grant("<Location />\nOrder\tallow,deny\nAllow from all\n</Location>") == "all"

    def test_deny_from_all_with_a_tab_is_not_a_false_grant(self):
        # Deny<TAB>from all under default-allow must NOT be read as open-to-everyone
        assert _grant("<Location />\nOrder deny,allow\nDeny\tfrom all\n</Location>") != "all"

    def test_allow_token_tab_between_from_and_host(self):
        # _allow_token strips a `from` even when a tab, not a space, follows it
        assert _allow_token("from\tall") == "all"

    def test_a_bare_allow_without_a_host_does_not_crash(self):
        assert _grant("<Location />\nOrder allow,deny\nAllow\n</Location>") in {"restricted", "unknown"}


# --- B-117: selinuxfs is a pseudo-filesystem, never swept --------------------

class TestB117Selinuxfs:
    def test_selinuxfs_in_pseudo_fs_types(self):
        assert "selinuxfs" in disk._PSEUDO_FS_TYPES

    def test_world_writable_skips_selinuxfs(self):
        assert _skipped("selinuxfs") is True
        assert "selinuxfs" in _SKIP_FS

    def test_selinuxfs_is_not_a_local_root(self, monkeypatch):
        mounts = [("/", "ext4"), ("/sys/fs/selinux", "selinuxfs"), ("/boot/efi", "vfat")]
        monkeypatch.setattr(world_writable, "_mounts", lambda: mounts)
        roots = _local_roots()
        assert "/sys/fs/selinux" not in roots
        assert "/" in roots and "/boot/efi" in roots


# --- B-118: doas.d drop-ins are read -----------------------------------------

class TestB118DoasDropIn:
    def test_permit_nopass_in_doas_d_is_flagged(self, tmp_path, monkeypatch):
        d = tmp_path / "doas.d"
        d.mkdir()
        (d / "20-wheel.conf").write_text("permit nopass baduser as root\n", encoding="utf-8")
        monkeypatch.setattr(file_perms, "_DOAS_CONF", tmp_path / "doas.conf")   # absent
        monkeypatch.setattr(file_perms, "_DOAS_D", d)
        nopass_all, _specific, readable = file_perms._collect_doas_nopass()
        assert readable is True
        assert any("baduser" in r for r in nopass_all)
        assert any("20-wheel.conf" in r for r in nopass_all)   # the source file is named

    def test_doas_conf_is_still_read(self, tmp_path, monkeypatch):
        conf = tmp_path / "doas.conf"
        conf.write_text("permit nopass baduser as root\n", encoding="utf-8")
        monkeypatch.setattr(file_perms, "_DOAS_CONF", conf)
        monkeypatch.setattr(file_perms, "_DOAS_D", tmp_path / "none")   # absent dir
        nopass_all, _specific, readable = file_perms._collect_doas_nopass()
        assert any("baduser" in r for r in nopass_all)

    def test_unreadable_doas_d_is_a_blind_spot(self, tmp_path, monkeypatch):
        # A REAL denied /etc/doas.d (not a fake object): iterdir() must raise so
        # the denial is recorded (readable False), where Path.glob() swallows it
        # on Python 3.13+ and reads the dir as a silent empty — the ChatGPT review
        # of 0.56.1 caught the original glob()-based code hiding this (B-118).
        if os.geteuid() == 0:
            pytest.skip("root bypasses directory permissions; the denial cannot be staged")
        d = tmp_path / "doas.d"
        d.mkdir()
        (d / "10-root.conf").write_text("permit nopass baduser as root\n", encoding="utf-8")
        os.chmod(d, 0o000)
        monkeypatch.setattr(file_perms, "_DOAS_CONF", tmp_path / "doas.conf")   # absent
        monkeypatch.setattr(file_perms, "_DOAS_D", d)
        try:
            nopass_all, _specific, readable = file_perms._collect_doas_nopass()
        finally:
            os.chmod(d, 0o755)   # restore so tmp_path cleanup can remove it
        assert readable is False          # the denial is a blind spot…
        assert nopass_all == []           # …not a silent "no rules"
