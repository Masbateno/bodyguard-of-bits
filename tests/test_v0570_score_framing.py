"""B-115 (v0.57.0) — framing the score without changing it.

(a) A detection domain shown at 10/10 gets one dim line saying the number means
    "no defect measured in the tools present", not complete detection coverage.
(b) The scope pointer (scope_line1/2) is printed next to the score — before the
    findings — while the verdict-framing disclaimer stays after them.

Presentation only: no new penalty, the number is unchanged. ``_t`` returns the
key, so (b) asserts on key order; (a) uses a t that resolves the note key to a
sentinel (the render suppresses the line when t returns the key unchanged).
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from bob.display import print_audit_summary
from bob.domain_scores import render_domain_scores
from bob.scoring import MAX_SCORE, RiskLevel
from tests.helpers import _t

_NOTE_KEY = "domain_scores.detection_coverage_note"
_SENTINEL = "COVERAGE-NOTE-SENTINEL"


def _t_note(key, **kw):
    """Like _t, but resolves the coverage-note key to a sentinel so the render,
    which suppresses the line when t echoes the key, actually emits it."""
    return _SENTINEL if key == _NOTE_KEY else key


# ---------------------------------------------------------------------------
# (a) detection domain at 10/10 — the coverage note
# ---------------------------------------------------------------------------

class TestDetectionCoverageNote:
    def _render(self, domain: str, score: int) -> str:
        scores = {domain: {"score": score, "label": domain.replace("_", " ").title()}}
        lines = render_domain_scores(scores, _t_note, active_domains=frozenset({domain}))
        return "\n".join(lines)

    def test_note_shown_for_detection_at_ten(self):
        assert _SENTINEL in self._render("detection", MAX_SCORE)

    def test_note_absent_for_detection_below_ten(self):
        assert _SENTINEL not in self._render("detection", MAX_SCORE - 1)

    def test_note_absent_for_other_domain_at_ten(self):
        assert _SENTINEL not in self._render("firewall_network", MAX_SCORE)

    def test_note_suppressed_when_t_echoes_key(self):
        """With a t that returns the key (no translation), the line is dropped
        rather than printing the raw key to the user."""
        scores = {"detection": {"score": MAX_SCORE, "label": "Detection Tools"}}
        out = "\n".join(render_domain_scores(scores, _t, active_domains=frozenset({"detection"})))
        assert _NOTE_KEY not in out

    def test_locale_values_present_both_languages(self):
        for lang in ("en", "fr"):
            data = json.loads((Path(__file__).parent.parent / "bob" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
            assert data["domain_scores"]["detection_coverage_note"]


# ---------------------------------------------------------------------------
# (b) scope pointer next to the score, disclaimer after findings
# ---------------------------------------------------------------------------

class _FakeEngine:
    def __init__(self):
        self.findings = []
        self.score = 8
        self.score_is_upper_bound = False
        self.score_is_uncertain = False
        self.score_span = (8, 8)
        self.blinded_domains = []
        self.unverified = []
        self.level = RiskLevel.MEDIUM
        self.breakdown = []
        self.cap_info = None
        self.ok_count = self.warn_count = self.alert_count = 0


def _summary_out() -> str:
    report = MagicMock()
    report.write_summary = MagicMock()
    buf = io.StringIO()
    with redirect_stdout(buf):
        print_audit_summary(
            engine=_FakeEngine(),
            network_context="local",
            public_ip=None,
            config=SimpleNamespace(lang="en", quiet=False),
            t=_t,
            report=report,
            snapshots=[],
        )
    return buf.getvalue()


class TestScopePointerPlacement:
    def test_scope_lines_appear(self):
        out = _summary_out()
        assert "summary.scope_line1" in out
        assert "summary.scope_line2" in out
        assert "summary.context_disclaimer" in out

    def test_scope_is_before_findings(self):
        out = _summary_out()
        # no findings → the category line is summary.clean
        assert out.index("summary.scope_line1") < out.index("summary.clean")

    def test_disclaimer_is_after_findings(self):
        out = _summary_out()
        assert out.index("summary.clean") < out.index("summary.context_disclaimer")

    def test_scope_is_above_the_disclaimer(self):
        out = _summary_out()
        assert out.index("summary.scope_line1") < out.index("summary.context_disclaimer")
