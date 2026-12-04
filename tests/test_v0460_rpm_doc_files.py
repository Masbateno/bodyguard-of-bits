"""v0.46.0 (B-046) — rpm -Va: a changed documentation file is listed.

Measured on the real openSUSE Leap 16.0 (4 December 2026): smartmontools'
/usr/share/doc/packages/smartmontools/TODO changed, ``rpm -V`` said
``S.5....T.  d`` and BOB said nothing — the doc (d), licence (l) and readme
(r) marks were left out with the config files, unsaid, while debsums lists
such a file on Debian. Config files (c) are expected to be edited and ghost
files (g) are not shipped: those two stay out.
"""

from __future__ import annotations

from bob.checks.package_integrity import _parse_rpm

_OUT = (
    "S.5....T.  d /usr/share/doc/packages/smartmontools/TODO\n"
    "..5......  l /usr/share/licenses/x/COPYING\n"
    "S.5....T.  r /usr/share/doc/y/README\n"
    "S.5....T.  c /usr/lib/foo/foo.conf\n"
    "S.5....T.  g /var/lib/smartmontools/drivedb.h\n"
    "S.5....T.    /usr/lib/smartmontools/generate_smartd_opts\n"
    "missing    d /usr/share/doc/z/NEWS\n"
)


def test_a_changed_doc_licence_or_readme_file_is_listed():
    found = _parse_rpm(_OUT)
    assert "/usr/share/doc/packages/smartmontools/TODO" in found
    assert "/usr/share/licenses/x/COPYING" in found
    assert "/usr/share/doc/y/README" in found


def test_config_and_ghost_files_stay_out():
    found = _parse_rpm(_OUT)
    assert "/usr/lib/foo/foo.conf" not in found
    assert "/var/lib/smartmontools/drivedb.h" not in found


def test_a_missing_doc_file_is_not_a_changed_one():
    """--excludedocs installs report doc files missing: no digest compared."""
    assert "/usr/share/doc/z/NEWS" not in _parse_rpm(_OUT)


def test_the_whole_list_in_order():
    assert _parse_rpm(_OUT) == [
        "/usr/share/doc/packages/smartmontools/TODO",
        "/usr/share/licenses/x/COPYING",
        "/usr/share/doc/y/README",
        "/usr/lib/smartmontools/generate_smartd_opts",
    ]
