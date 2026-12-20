"""B-119 (v0.57.0) — the first-audit discoverability hint.

On the very first audit (no history.jsonl and no last_baseline.json under
~/.config/bob) the summary footer carries one dim line pointing at the guided
wizards (``bob --bob-tui``) and the per-finding ``bob --explain <key>`` hint.
Shown once — the run's own save_baseline/save_score make it false next time.
Discoverability only: no score, verdict, or new penalty.

Strategy mirrors tests/test_display_explain_hint.py: a minimal FakeEngine,
stdout captured from print_audit_summary(). ``_t`` returns the key, so the
display tests assert on the key ``summary.first_run_hint``; a separate test
checks the real locale values carry the two commands.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import bob.compare as compare
import bob.history as history
from bob.display import print_audit_summary
from bob.scoring import FindingLevel, RiskLevel
from tests.helpers import _t

_HINT_KEY = "summary.first_run_hint"


class FakeEngine:
    """Only the attributes print_audit_summary reads (see the explain-hint test)."""

    def __init__(self):
        self.findings = []
        self.score = 7
        self.score_is_upper_bound = False
        self.score_is_uncertain = False
        self.score_span = (7, 7)
        self.blinded_domains = []
        self.unverified = []
        self.level = RiskLevel.MEDIUM
        self.breakdown = []
        self.cap_info = None
        self.ok_count = 0
        self.warn_count = 0
        self.alert_count = 0


def _run(*, first_run: bool, quiet: bool = False) -> str:
    import io
    from contextlib import redirect_stdout

    report = MagicMock()
    report.write_summary = MagicMock()
    buf = io.StringIO()
    with redirect_stdout(buf):
        print_audit_summary(
            engine=FakeEngine(),
            network_context="local",
            public_ip=None,
            config=SimpleNamespace(lang="en", quiet=quiet),
            t=_t,
            report=report,
            snapshots=[],
            first_run=first_run,
        )
    return buf.getvalue()


# ---------------------------------------------------------------------------
# is_first_run() — both markers must be absent
# ---------------------------------------------------------------------------

class TestIsFirstRun:
    def _wire(self, monkeypatch, tmp_path):
        h = tmp_path / "history.jsonl"
        b = tmp_path / "last_baseline.json"
        monkeypatch.setattr(history, "_HISTORY_FILE", h)
        monkeypatch.setattr(compare, "BASELINE_PATH", b)
        return h, b

    def test_both_absent_is_first_run(self, monkeypatch, tmp_path):
        self._wire(monkeypatch, tmp_path)
        assert history.is_first_run() is True

    def test_history_present_not_first_run(self, monkeypatch, tmp_path):
        h, _b = self._wire(monkeypatch, tmp_path)
        h.write_text("{}\n", encoding="utf-8")
        assert history.is_first_run() is False

    def test_baseline_present_not_first_run(self, monkeypatch, tmp_path):
        """The baseline alone is enough to say it is not the first run — this is
        the case the `and`→`or` mutation would break (save_baseline runs before
        the summary, so the baseline exists while history may not yet)."""
        _h, b = self._wire(monkeypatch, tmp_path)
        b.write_text("{}\n", encoding="utf-8")
        assert history.is_first_run() is False

    def test_both_present_not_first_run(self, monkeypatch, tmp_path):
        h, b = self._wire(monkeypatch, tmp_path)
        h.write_text("{}\n", encoding="utf-8")
        b.write_text("{}\n", encoding="utf-8")
        assert history.is_first_run() is False


# ---------------------------------------------------------------------------
# The footer line is gated on first_run and on quiet
# ---------------------------------------------------------------------------

class TestFirstRunHintDisplay:
    def test_hint_shown_on_first_run(self):
        assert _HINT_KEY in _run(first_run=True)

    def test_hint_absent_when_not_first_run(self):
        assert _HINT_KEY not in _run(first_run=False)

    def test_hint_silenced_by_quiet(self):
        assert _HINT_KEY not in _run(first_run=True, quiet=True)


# ---------------------------------------------------------------------------
# The real locale values carry both commands, in both languages
# ---------------------------------------------------------------------------

class TestFirstRunHintLocale:
    def _value(self, lang: str) -> str:
        data = json.loads((Path(__file__).parent.parent / "bob" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        return data["summary"]["first_run_hint"]

    def test_en_names_both_paths(self):
        v = self._value("en")
        assert "bob --bob-tui" in v
        assert "bob --explain" in v

    def test_fr_names_both_paths(self):
        v = self._value("fr")
        assert "bob --bob-tui" in v
        assert "bob --explain" in v
