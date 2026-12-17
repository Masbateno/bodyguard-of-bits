"""B-098 — an auth.log stamped in RFC 3339 was not read at all.

rsyslog writes ``2026-12-14T09:11:23.077098+01:00`` by default on Ubuntu 24.04
and later (Linux Mint 22 among them). Until 0.52.0 BOB's two expressions knew
only ``Dec 14 09:11:23``: not one line matched, and the audit said "no
successful SSH login recorded" — and counted no failure — while the file held a
hundred logins of the day (a real Mint 22.3, 14 December 2026). Found while
measuring B-055 block B: with the read capabilities removed, the audit fell
back on journald and suddenly saw them.

The lines below have the shape of that host's, with documentation addresses.
"""

from __future__ import annotations

from bob.checks import auth_log as A
from bob.checks.auth_log import AuthLogSnapshot, check_auth_log

_ISO_ACCEPTED = ("2026-12-14T09:11:23.077098+01:00 host sshd[29735]: Accepted publickey for root "
                 "from 203.0.113.10 port 35362 ssh2: ED25519 SHA256:abc")
_ISO_SESSION = ("2026-12-14T09:11:23.083604+01:00 host sshd[29735]: pam_unix(sshd:session): "
                "session opened for user root(uid=0) by root(uid=0)")
_ISO_FAILED = "2026-12-14T09:12:00.000001+01:00 host sshd[29800]: Failed password for root from 203.0.113.9 port 1 ssh2"
_ISO_INVALID = "2026-12-14T09:12:01Z host sshd-session[29801]: Invalid user intrus from 203.0.113.9 port 2"
_LEGACY_ACCEPTED = ("Dec 13 22:00:00 host sshd[100]: Accepted password for admin "
                    "from 10.0.0.5 port 3 ssh2")


def _keys(result):
    return {f.key for f in result.findings}


def test_an_rfc3339_login_is_counted():
    snap = AuthLogSnapshot.from_text("\n".join([_ISO_ACCEPTED, _ISO_SESSION]))
    assert [(e.method, e.user, e.source, e.is_public) for e in snap.entries] == [
        ("publickey", "root", "203.0.113.10", True)]


def test_rfc3339_failures_are_counted():
    snap = AuthLogSnapshot.from_text("\n".join([_ISO_FAILED, _ISO_INVALID, _ISO_SESSION]))
    assert snap.failed_count == 2


def test_both_stamps_in_one_text_are_read():
    """A host upgraded mid-file: the old lines and the new both count."""
    snap = AuthLogSnapshot.from_text("\n".join([_LEGACY_ACCEPTED, _ISO_ACCEPTED, _ISO_FAILED]))
    assert sorted(e.user for e in snap.entries) == ["admin", "root"]
    assert snap.failed_count == 1


def test_an_attack_stamped_in_rfc3339_raises_the_brute_force_warning():
    lines = [_ISO_INVALID.replace("[29801]", f"[{30000 + i}]") for i in range(A._BRUTE_FORCE_THRESHOLD)]
    assert "auth_log.brute_force" in _keys(check_auth_log(AuthLogSnapshot.from_text("\n".join(lines))))


def test_rfc3339_logins_are_not_reported_as_none():
    keys = _keys(check_auth_log(AuthLogSnapshot.from_text(_ISO_ACCEPTED)))
    assert "auth_log.no_logins" not in keys
    assert "auth_log.summary" in keys


def test_the_span_of_rfc3339_lines_is_counted_on_their_dates():
    """Files are read newest first: the span is max - min, not last - first."""
    text = "\n".join([_ISO_ACCEPTED,
                      _ISO_FAILED.replace("2026-12-14", "2026-11-27"),
                      _ISO_SESSION.replace("2026-12-14", "2026-12-01")])
    assert A._estimate_days(text) == 18


def test_a_year_boundary_is_crossed_in_rfc3339():
    text = "\n".join([_ISO_ACCEPTED.replace("2026-12-14", "2027-01-02"),
                      _ISO_FAILED.replace("2026-12-14", "2026-12-31")])
    assert A._estimate_days(text) == 3


def test_the_traditional_span_is_unchanged():
    assert A._estimate_days("Dec 1 00:00:00 h x\nDec 3 00:00:00 h y") == 3


def test_the_files_of_the_host_are_read_in_rfc3339(tmp_path, monkeypatch):
    """Through from_system: auth.log (new stamps) then auth.log.1 (old ones)."""
    new, old = tmp_path / "auth.log", tmp_path / "auth.log.1"
    new.write_text("\n".join([_ISO_ACCEPTED, _ISO_FAILED]) + "\n")
    old.write_text(_LEGACY_ACCEPTED + "\n")
    monkeypatch.setattr(A, "_LOG_PATHS", [new, old])
    snap = AuthLogSnapshot.from_system()
    assert snap.source == "auth.log"
    assert sorted(e.user for e in snap.entries) == ["admin", "root"]
    assert snap.failed_count == 1
