"""B-055 step 5, block C (v0.57.0) — the AppArmor profile for the audit unit.

The scheduled-audit systemd unit (and the team summary unit) attach a shipped
AppArmor profile, best-effort, and the profile ships in the wheel in COMPLAIN
mode. The leading `-` keeps the unit working where AppArmor is absent or the
profile is not loaded; complain-by-default keeps it from enforcing (and so from
breaking an audit) until a per-distro measurement opts in. The enforce step is
field work, measured per distro — not asserted here.
"""

from __future__ import annotations

from pathlib import Path

from bob.cron import _timer

_PROFILE = Path(__file__).parent.parent / "bob" / "data" / "apparmor" / "bob-audit"


def _service() -> str:
    service, _timer_text = _timer.unit_texts(
        "nightly", "Nightly", "ops@example.org", "0 3 * * *",
        "/usr/local/bin/bob-nightly", "2026-12-20T10:00:00+01:00 by x",
    )
    return service


class TestUnitWiring:
    def test_unit_requests_the_profile_best_effort(self):
        """Attached, and best-effort — the `-` so a host without the profile
        loaded runs the unit as before instead of failing to start."""
        assert "AppArmorProfile=-bob-audit" in _service()

    def test_profile_name_is_bob_audit(self):
        assert "bob-audit" in _timer.hardening()


class TestShippedProfile:
    def test_profile_ships_in_the_wheel(self):
        assert _PROFILE.is_file(), f"profile missing at {_PROFILE}"

    def test_profile_is_complain_by_default(self):
        """Never ship an enforcing profile: unmeasured on the installing host,
        it could deny a read the audit needs. Complain logs, enforces nothing."""
        text = _PROFILE.read_text(encoding="utf-8")
        assert "flags=(complain)" in text
        assert "flags=(enforce)" not in text

    def test_profile_is_a_named_profile(self):
        """A named `profile bob-audit` is what systemd's AppArmorProfile= attaches;
        it does not confine the interactive `sudo bob` command."""
        text = _PROFILE.read_text(encoding="utf-8")
        assert "profile bob-audit flags=(complain) {" in text

    def test_profile_packaged(self):
        pyproject = (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
        assert '"data/apparmor/*"' in pyproject
