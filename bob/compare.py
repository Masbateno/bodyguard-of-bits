"""
Comparative audit report for BOB.

Saves a compact JSON baseline after each audit and, on the next run,
computes and displays what changed since the last audit.

Baseline file: ~/.config/bob/last_baseline.json

Usage:
    from bob.compare import (
        build_baseline, save_baseline, load_baseline,
        compute_delta, display_delta,
    )

    prev  = load_baseline()
    # ... run audit ...
    curr  = build_baseline(engine, ports_snapshot, snapshots)
    if prev:
        display_delta(compute_delta(prev, curr), t, output_mod)
    save_baseline(curr)
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from bob._atomic import atomic_write, read_text_capped
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # avoid circular imports at runtime
    from bob.checks.ports import PortsSnapshot
    from bob.checks.services import ServiceSnapshot
    from bob.scoring import ScoreEngine

from bob.sysinfo import chown_to_sudo_user, ensure_user_dir, get_user_home

from bob.visibility import section_of

logger = logging.getLogger(__name__)

_CONFIG_DIR    = get_user_home() / ".config" / "bob"
_BASELINE_FILENAME = "last_baseline.json"
_BASELINE_PATH = _CONFIG_DIR / _BASELINE_FILENAME

# Public alias — external code should reference this instead of the underscore
# version. Kept side-by-side so existing callers (bob.__main__) keep working
# during the migration. The underscore form may be removed in a future major.
BASELINE_PATH = _BASELINE_PATH


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class AuditBaseline:
    """
    Compact snapshot of one audit run, persisted between invocations.

    Args:
        timestamp:       ISO-8601 UTC string of when the audit ran.
        score:           Final score (0–10).
        alert_count:     Number of ALERT findings.
        warn_count:      Number of WARN findings.
        info_count:      Number of INFO findings.
        open_ports:      Sorted list of 'port/proto' strings listening on all
                         interfaces (0.0.0.0 or ::) at audit time.
        active_services: Sorted list of service labels that were active.
    """
    timestamp:       str
    score:           int
    alert_count:     int
    warn_count:      int
    info_count:      int = 0
    open_ports:      list[str]       = field(default_factory=list)
    active_services: list[str]       = field(default_factory=list)
    finding_keys:    list[str] | None = None  # None = pre-v1.22 baseline (key absent)
    deduction_total: int | None = None        # None = pre-v0.2.3 baseline (field absent)
    hostname:        str | None = None        # v0.9.0 F-2 — None = pre-v0.9.0 baseline
    # v0.16.0 — sections the audit could not fully read. None marks a baseline
    # written before the field existed, which must not be read as "everything
    # was visible then": that would turn an unknown into a claim, the defect
    # this whole field exists to remove.
    unverified:      list[str] | None = None
    # v0.18.3 — per-key deduction points {key: total_points}, so a "variable
    # deductions" move (score changed with no finding key appearing or
    # resolving — a graduated deduction like ssl_certs expiry count) can be
    # attributed to the controls behind it. None marks a baseline written
    # before the field existed; {} is a genuinely deduction-free audit.
    deduction_breakdown: dict[str, int] | None = None
    # v0.26.1 — whether the run was an --exhaustive one. None marks a baseline
    # written before the field existed: its mode is unknown, not "normal".
    exhaustive: bool | None = None
    # v0.28.0 — the filterable sections this run read (--check, --skip and the
    # profile decide). None marks a baseline written before the field existed.
    sections: list[str] | None = None
    # v0.52.0 — whether --check or --skip took sections out of this run (the
    # summary beside --bob-tui's menu says such a score is of a part). None
    # marks a baseline written before the field existed: unknown, not whole.
    partial: bool | None = None


#: v0.26.1 — the sections only an --exhaustive run reads (the keys of
#: runner._REQUIRES_EXHAUSTIVE; a guard holds the two equal).
EXHAUSTIVE_SECTIONS = frozenset({"package_integrity", "world_writable"})


@dataclass
class AuditDelta:
    """
    Differences between two consecutive audit baselines.

    Positive score_delta means improvement (score went up).
    Positive alert_delta / warn_delta / info_delta means more findings (regression).
    """
    prev_timestamp:   str
    score_delta:      int         # current - previous
    alert_delta:      int         # current - previous
    warn_delta:       int         # current - previous
    info_delta:       int         # current - previous
    new_ports:        list[str]   # appeared since last audit
    closed_ports:     list[str]   # gone since last audit
    new_services:     list[str]   # became active
    stopped_services: list[str]   # became inactive
    new_finding_keys:      list[str] = field(default_factory=list)  # ALERT/WARN keys new since last audit
    resolved_finding_keys: list[str] = field(default_factory=list)  # ALERT/WARN keys resolved
    # Keys that vanished only because their section could not be read this
    # time. They are not resolved — they were not re-evaluated, and calling
    # that an improvement is the score-goes-up-when-BOB-sees-less defect
    # reappearing one layer up.
    unreevaluated_finding_keys: list[str] = field(default_factory=list)
    # True when this run could read less than the previous one.
    visibility_dropped: bool = False
    # v0.26.1 — the two runs were not run the same way (--exhaustive on one
    # side, or the previous mode not recorded): the exhaustive-only sections
    # and the finding counts are left out of the comparison.
    mode_mismatch: bool = False
    prev_exhaustive: bool | None = None
    curr_exhaustive: bool | None = None
    # v0.28.0 — the two runs did not read the same sections (--check, --skip,
    # another profile): findings are compared over the sections both read, and
    # the score and the counts are not compared.
    sections_mismatch: bool = False
    # v0.28.0, after review — the previous baseline predates the field: its
    # coverage is unknown, so only the always-on sections are compared and the
    # score and the counts are not (an unknown is not a full audit).
    sections_unrecorded: bool = False
    prev_score: int = 0
    sections_only_prev: list[str] = field(default_factory=list)
    sections_only_curr: list[str] = field(default_factory=list)
    deduction_delta:       int = 0                                   # change in total raw deduction points
    # v0.18.3 — per-key point changes behind a variable-deductions move, as
    # (key, prev_points, curr_points), sorted by key. Populated only when both
    # baselines carry a deduction_breakdown (else empty — an old baseline gives
    # the single-line total, unchanged). Rendered under the variable-deductions
    # line so the operator sees which control moved, not just that one did.
    deduction_key_deltas: list[tuple[str, int, int]] = field(default_factory=list)

    def is_empty(self) -> bool:
        """Return True when no changes were detected since the previous audit."""
        return (
            self.score_delta == 0
            and self.alert_delta == 0
            and self.warn_delta == 0
            and self.info_delta == 0
            and not self.new_ports
            and not self.closed_ports
            and not self.new_services
            and not self.stopped_services
            and not self.new_finding_keys
            and not self.resolved_finding_keys
        )


# ---------------------------------------------------------------------------
# Build / save / load
# ---------------------------------------------------------------------------

def build_baseline(
    engine: "ScoreEngine",
    ports_snapshot: "PortsSnapshot",
    snapshots: "list[ServiceSnapshot]",
    exhaustive: bool | None = None,
    sections: "list[str] | None" = None,
    partial: "bool | None" = None,
) -> AuditBaseline:
    """
    Build an AuditBaseline from the current audit results.

    Args:
        engine:         Finalized ScoreEngine.
        ports_snapshot: PortsSnapshot with all listening ports.
        snapshots:      List of ServiceSnapshot objects (all registered services).

    Returns:
        AuditBaseline ready for serialization.
    """
    # Exclude ephemeral ports (>= 32768) — they change between audits and
    # produce noise in the comparative report (AVAHI, libvirt, VPN, etc.)
    open_ports = sorted({
        lp.port_proto
        for lp in ports_snapshot.ports
        if lp.is_all_interfaces and _is_stable_port(lp.port_proto)
    })

    unverified = sorted(getattr(engine, "unverified", []) or [])

    active_services = sorted({
        snap.service.label
        for snap in snapshots
        if snap.installed and snap.state and snap.state.is_active
    })

    from bob.scoring import FindingLevel
    finding_keys = sorted({
        f.key
        for f in engine.findings
        if f.key and f.level in (FindingLevel.ALERT, FindingLevel.WARN)
    })
    deduction_total = sum(d.points for d in engine.breakdown)

    # v0.18.3 — aggregate the breakdown by key (a key may carry more than one
    # deduction). Same source as deduction_total, kept per-key so the diff can
    # attribute a variable-deductions move. Keyless deductions (none today) are
    # folded into the total but not the per-key map, by construction.
    deduction_breakdown: dict[str, int] = {}
    for d in engine.breakdown:
        if d.key:
            deduction_breakdown[d.key] = deduction_breakdown.get(d.key, 0) + d.points

    # v0.9.0 F-2: capture hostname so cross-machine ``--diff PATH`` can
    # surface a friendly ``baseline from <host>`` line. ``socket.gethostname``
    # never raises and is consistent with what the report headers use.
    import socket
    try:
        _host = socket.gethostname()
    except OSError:
        _host = ""

    return AuditBaseline(
        timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        score=engine.score,
        alert_count=engine.alert_count,
        warn_count=engine.warn_count,
        info_count=engine.info_count,
        open_ports=open_ports,
        active_services=active_services,
        finding_keys=finding_keys,
        deduction_total=deduction_total,
        hostname=_host or None,
        unverified=unverified,
        deduction_breakdown=deduction_breakdown,
        exhaustive=exhaustive,
        sections=sorted(sections) if sections is not None else None,
        partial=partial,
    )


def save_baseline(baseline: AuditBaseline, path: Path | None = None) -> None:
    """
    Persist the baseline to disk using an atomic write.

    Silently swallows OS errors — baseline persistence is best-effort.
    """
    dest = path or (_CONFIG_DIR / _BASELINE_FILENAME)
    try:
        ensure_user_dir(dest.parent)
        atomic_write(
            dest,
            json.dumps(asdict(baseline), ensure_ascii=False, indent=2),
            mode=0o600,
        )
        chown_to_sudo_user(dest)
    except OSError as exc:
        logger.debug("save_baseline: could not write %s: %s", dest, exc)


class BaselineLoadError(ValueError):
    """v0.9.0 F-2 — raised when an explicit baseline path cannot be loaded.

    Distinguishes "explicit ``--diff PATH`` failed" (loud, user typed a path
    so they expect a result) from "default baseline missing" (silent — the
    auto-managed file may simply not exist yet on a first run).
    """


def load_baseline(path: Path | None = None, *, strict: bool = False) -> AuditBaseline | None:
    """
    Load a baseline from disk.

    Args:
        path: explicit baseline file path. ``None`` (default) loads the
            auto-managed ``~/.config/bob/last_baseline.json`` — the
            behaviour established in v0.3.0 and used by the bare ``--diff``
            flag in v0.8.x.
        strict: when True, errors (missing file, invalid JSON, schema
            mismatch) raise ``BaselineLoadError`` instead of returning None.
            v0.9.0 F-2 wires this to True when the caller passed an
            explicit ``--diff PATH`` so the user gets actionable feedback
            instead of silent ``"No previous baseline yet"`` messaging.

    Returns:
        AuditBaseline if the file exists and is valid, None otherwise
        (when ``strict=False``).

    Raises:
        BaselineLoadError: when ``strict=True`` and the file cannot be
            loaded or carries the v0.6.x ``schema_version="1"`` (retired
            in v0.9.0 F-3).
    """
    # v0.9.2: i18n the BaselineLoadError messages. The raise sites run
    # AFTER ``i18n.init()`` (load_baseline lives in the audit path, not
    # parse_args), so ``t_or_hardcoded`` resolves to the locale-rendered
    # message when i18n is initialised and falls back to the English
    # baseline otherwise. Same pattern as ``bob._i18n_safe`` (v0.8.2).
    from bob._i18n_safe import t_or_hardcoded

    src = path or (_CONFIG_DIR / _BASELINE_FILENAME)
    try:
        raw = json.loads(read_text_capped(src))
    except FileNotFoundError as exc:
        if strict:
            msg = t_or_hardcoded(
                "compare.baseline_load.not_found",
                f"Baseline file not found: {src} — check the path and "
                f"that the file exists on this machine.",
            ).format(path=src)
            raise BaselineLoadError(msg) from exc
        logger.debug("load_baseline: %s does not exist", src)
        return None
    except (OSError, ValueError) as exc:
        if strict:
            msg = t_or_hardcoded(
                "compare.baseline_load.invalid_json",
                f"Baseline file {src} could not be read or parsed as "
                f"JSON: {exc}",
            ).format(path=src, error=exc)
            raise BaselineLoadError(msg) from exc
        logger.debug("load_baseline: could not read %s: %s", src, exc)
        return None

    # v0.9.0 F-2: reject the legacy v0.6.x schema explicitly. Pre-v0.9.0
    # baselines emitted by `--json-v1` (retired in v0.9.0 F-3) carried
    # ``schema_version="1"``; the v2 layout has no such field. We check
    # for the marker only when present to avoid false positives.
    schema_version = raw.get("schema_version") if isinstance(raw, dict) else None
    if schema_version == "1":
        msg = t_or_hardcoded(
            "compare.baseline_load.v1_schema",
            f"Baseline file {src} carries the legacy v0.6.x schema "
            f"(schema_version=\"1\") which was retired in v0.9.0 F-3. "
            f"Re-generate the baseline on a v0.9.0+ host.",
        ).format(path=src)
        if strict:
            raise BaselineLoadError(msg)
        logger.warning("load_baseline: %s", msg)
        return None

    # v0.18.0: a JSON document that carries none of a baseline's fields is
    # not a baseline. Every baseline BOB has written since v0.3.0 goes
    # through ``asdict(AuditBaseline)``, so ``timestamp`` and ``score`` are
    # always present — their absence means this file was never one of ours.
    #
    # Without this gate ``{"unrelated": {"nested": 1}}`` loaded as a baseline
    # of zero, and the diff then announced "Score improved by 72 point(s)",
    # two newly opened ports and two newly active services. Not one of those
    # claims was measured against anything: they were the current audit read
    # back against a document that had recorded nothing.
    if not isinstance(raw, dict) or not all(k in raw for k in ("timestamp", "score")):
        msg = t_or_hardcoded(
            "compare.baseline_load.not_a_baseline",
            f"File {src} parsed as JSON but is not a BOB baseline "
            f"(no 'timestamp' and 'score' fields) — point --diff at a file "
            f"written by a previous audit.",
        ).format(path=src)
        if strict:
            raise BaselineLoadError(msg)
        logger.warning("load_baseline: %s", msg)
        return None

    try:
        # v0.9.2: cross-version baseline migration shim. When a baseline
        # written by v0.7.x / v0.8.x carries finding keys with prefixes
        # renamed in v0.9.0 D-1 (e.g. ``iptables_nft.input_accept``), the
        # diff against a v0.9.0+ audit (emitting the canonical
        # ``firewall_iptables.input_accept``) would surface the SAME
        # physical issue as both resolved (old key) AND new (new key)
        # — see the v0.9.1 CHANGELOG entry for the field-test repro on
        # Ubuntu 26.04. The shim remaps each legacy prefix to its
        # canonical form at load time so the comparison is clean. Keys
        # already using canonical names (or keys with no rename
        # mapping) pass through unchanged.
        from bob._v0160_renames import remap_finding_key as remap_v0160
        from bob._v090_renames import remap_finding_key
        raw_keys = raw.get("finding_keys")
        if isinstance(raw_keys, list):
            # Two migrations compose: v0.9.0 remapped section prefixes, v0.16.0
            # renames one whole key. Prefix first, then key — a baseline old
            # enough to carry `logs.brute_found` under a legacy prefix needs
            # both, in that order.
            finding_keys = [
                remap_v0160(remap_finding_key(str(k))) for k in raw_keys
            ]
        else:
            finding_keys = None

        # v0.18.3 — the per-key breakdown carries finding keys too, so it must
        # ride the same rename migrations as finding_keys or a cross-version
        # diff would attribute a move to a key that no longer exists. Absent or
        # malformed → None ("written before the field existed"), never {}.
        raw_bd = raw.get("deduction_breakdown")
        if isinstance(raw_bd, dict):
            deduction_breakdown: dict[str, int] | None = {}
            for k, v in raw_bd.items():
                try:
                    pts = int(v)
                except (TypeError, ValueError):
                    continue
                deduction_breakdown[remap_v0160(remap_finding_key(str(k)))] = pts
        else:
            deduction_breakdown = None

        return AuditBaseline(
            timestamp=str(raw.get("timestamp", "")),
            score=int(raw.get("score", 0)),
            alert_count=int(raw.get("alert_count", 0)),
            warn_count=int(raw.get("warn_count", 0)),
            info_count=int(raw.get("info_count", 0)),
            open_ports=list(raw.get("open_ports", [])),
            active_services=list(raw.get("active_services", [])),
            finding_keys=finding_keys,
            deduction_total=int(raw["deduction_total"]) if isinstance(raw.get("deduction_total"), int) else None,
            hostname=(str(raw["hostname"]) if isinstance(raw.get("hostname"), str) and raw["hostname"] else None),
            # v0.16.1 — this line was missing since v0.16.0. ``save_baseline``
            # wrote ``unverified`` and ``load_baseline`` dropped it, so
            # ``prev.unverified`` was always None on a real run and
            # ``visibility_dropped`` could never be True. The whole --diff
            # visibility protection was therefore dead outside the unit tests,
            # which build AuditBaseline objects in memory and never round-trip
            # through the file. Absent stays None ("written before the field
            # existed"); an empty list stays a legitimately clean run.
            unverified=(list(raw["unverified"]) if isinstance(raw.get("unverified"), list) else None),
            deduction_breakdown=deduction_breakdown,
            exhaustive=(raw["exhaustive"] if isinstance(raw.get("exhaustive"), bool) else None),
            sections=(list(raw["sections"]) if isinstance(raw.get("sections"), list) else None),
            partial=(raw["partial"] if isinstance(raw.get("partial"), bool) else None),
        )
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        if strict:
            msg = t_or_hardcoded(
                "compare.baseline_load.bad_shape",
                f"Baseline file {src} has unexpected shape: {exc}",
            ).format(path=src, error=exc)
            raise BaselineLoadError(msg) from exc
        logger.debug("load_baseline: could not unpack %s: %s", src, exc)
        return None


# ---------------------------------------------------------------------------
# Delta computation
# ---------------------------------------------------------------------------

def compute_delta(prev: AuditBaseline, curr: AuditBaseline) -> AuditDelta:
    """
    Compute the differences between two baselines.

    Args:
        prev: Baseline from the previous audit run.
        curr: Baseline from the current audit run.

    Returns:
        AuditDelta describing what changed.
    """
    prev_ports = set(prev.open_ports)
    curr_ports = set(curr.open_ports)

    prev_svcs = set(prev.active_services)
    curr_svcs = set(curr.active_services)

    # v0.26.1 — measured on a Mint host: an --exhaustive run after a normal one
    # said "This run could read less of the host" (package_integrity was
    # unread, and had not been attempted before) and "6 new info notice(s)";
    # the next normal run said "4 info notice(s) resolved" with nothing fixed.
    # Those sections and the counts are only compared between runs of one mode.
    mode_mismatch = curr.exhaustive is not None and prev.exhaustive != curr.exhaustive

    # v0.28.0 — measured on the user's Mint host: the run before was a
    # `--check=firewall` one, and the full run after it said "Score degraded by
    # 1 point(s)" and "New finding" for three keys whose sections had simply
    # not run; reproduced with --check=ssh then --check=clamav ("7 info
    # notice(s) resolved", nothing fixed). A key is compared only where its
    # section ran both times; a key of an always-on section always is; a
    # correlation (corr.*) spans sections and is compared only between runs
    # that read the same ones.
    #
    # After review: a baseline without the field (written before 0.28.0) may
    # itself come from a --check run — the Mint host's did — so its coverage is
    # unknown, not full: as for an unrecorded --exhaustive mode, only the
    # always-on sections are compared, and neither the score nor the counts.
    both_known = prev.sections is not None and curr.sections is not None
    sections_unrecorded = prev.sections is None and curr.sections is not None
    sections_mismatch = both_known and set(prev.sections) != set(curr.sections)
    common = set(prev.sections) & set(curr.sections) if both_known else set()
    restricted = sections_mismatch or sections_unrecorded
    if restricted:
        from bob.runner import _ALL_SECTIONS
        filterable = set(_ALL_SECTIONS)

    def _compared(keys):
        out = set(keys)
        if mode_mismatch:
            out = {k for k in out if section_of(k) not in EXHAUSTIVE_SECTIONS}
        if restricted:
            out = {k for k in out if section_of(k) != "corr"
                   and (section_of(k) not in filterable or section_of(k) in common)}
        return out

    # Only diff finding keys when the previous baseline is v1.22+ (finding_keys is not None).
    # None means an older baseline that never stored the key — skip to avoid false "new" noise.
    # An empty list [] is a legitimately clean audit and must be diffed normally.
    if prev.finding_keys is not None:
        prev_keys = _compared(prev.finding_keys)
        curr_keys = _compared(curr.finding_keys or [])
        new_finding_keys = sorted(curr_keys - prev_keys)
        vanished = prev_keys - curr_keys
        # A key whose section could not be read this time was not re-evaluated.
        blind = {section_of(k) for k in (curr.unverified or [])}
        unreevaluated_finding_keys = sorted(
            k for k in vanished if section_of(k) in blind
        )
        resolved_finding_keys = sorted(vanished - set(unreevaluated_finding_keys))
    else:
        new_finding_keys           = []
        resolved_finding_keys      = []
        unreevaluated_finding_keys = []

    # None on the previous baseline means "written before the field existed",
    # not "nothing was unverified" — so no drop is claimed either way.
    visibility_dropped = (
        prev.unverified is not None
        and _compared(curr.unverified or []) > _compared(prev.unverified)
    )

    # v0.18.3 — per-key point changes. Only when both baselines carry the
    # breakdown (None on either = an old baseline; fall back to the single
    # total line, which stays correct). A key present in one and absent in the
    # other counts as 0 on the missing side.
    # v0.28.0 — not across different sections: an always-on section's points
    # can depend on what another one read (measured: firewall.inactive 7 → 6
    # between a --check=ssh run and a --check=clamav one).
    if restricted:
        deduction_key_deltas = []
    elif prev.deduction_breakdown is not None and curr.deduction_breakdown is not None:
        prev_bd = prev.deduction_breakdown
        curr_bd = curr.deduction_breakdown
        deduction_key_deltas = sorted(
            (k, prev_bd.get(k, 0), curr_bd.get(k, 0))
            for k in _compared(set(prev_bd) | set(curr_bd))
            if prev_bd.get(k, 0) != curr_bd.get(k, 0)
        )
    else:
        deduction_key_deltas = []

    _counts = not mode_mismatch and not restricted
    return AuditDelta(
        prev_timestamp=prev.timestamp,
        score_delta=curr.score - prev.score,
        unreevaluated_finding_keys=unreevaluated_finding_keys,
        visibility_dropped=visibility_dropped,
        mode_mismatch=mode_mismatch,
        prev_exhaustive=prev.exhaustive,
        curr_exhaustive=curr.exhaustive,
        sections_mismatch=sections_mismatch,
        sections_unrecorded=sections_unrecorded,
        prev_score=prev.score,
        sections_only_prev=sorted(set(prev.sections or []) - common) if sections_mismatch else [],
        sections_only_curr=sorted(set(curr.sections or []) - common) if sections_mismatch else [],
        alert_delta=(curr.alert_count - prev.alert_count) if _counts else 0,
        warn_delta=(curr.warn_count - prev.warn_count) if _counts else 0,
        info_delta=(curr.info_count - prev.info_count) if _counts else 0,
        new_ports=sorted(curr_ports - prev_ports),
        closed_ports=sorted(prev_ports - curr_ports),
        new_services=sorted(curr_svcs - prev_svcs),
        stopped_services=sorted(prev_svcs - curr_svcs),
        new_finding_keys=new_finding_keys,
        resolved_finding_keys=resolved_finding_keys,
        deduction_delta=(
            curr.deduction_total - prev.deduction_total
            if _counts and prev.deduction_total is not None and curr.deduction_total is not None
            else sum(c - p for _k, p, c in deduction_key_deltas) if not _counts
            else 0
        ),
        deduction_key_deltas=deduction_key_deltas,
    )


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def display_delta(delta: AuditDelta, t, output_mod) -> None:
    """
    Print a human-readable summary of changes since the last audit.

    Args:
        delta:      AuditDelta from compute_delta().
        t:          Translation function.
        output_mod: The bob.output module (passed to avoid circular import).
    """
    output_mod.print_section(t("compare.section_title"))

    # --- Previous audit timestamp ---
    output_mod.print_dim(t("compare.previous_run", timestamp=delta.prev_timestamp))

    # --- Visibility, before the score ---
    #
    # A rising score on a run that read less is not an improvement, and saying
    # so afterwards is too late: the reader has already taken the green line.
    if delta.visibility_dropped:
        output_mod.print_warn(t("compare.visibility_dropped"))
    if delta.mode_mismatch:
        def _mode(v):
            return t("compare.mode_unknown") if v is None else t(
                "compare.mode_exhaustive" if v else "compare.mode_normal")
        output_mod.print_info(t("compare.mode_changed",
                                curr=_mode(delta.curr_exhaustive),
                                prev=_mode(delta.prev_exhaustive),
                                sections=", ".join(sorted(EXHAUSTIVE_SECTIONS))))

    if delta.sections_mismatch:
        none = t("compare.sections_none")
        output_mod.print_info(t("compare.sections_changed",
                                only_curr=", ".join(delta.sections_only_curr) or none,
                                only_prev=", ".join(delta.sections_only_prev) or none))

    if delta.sections_unrecorded:
        output_mod.print_info(t("compare.sections_unrecorded"))

    # --- Score ---
    if delta.sections_mismatch or delta.sections_unrecorded:
        # v0.28.0 — two scores over different (or unknown) sections are not
        # one host's change: no "degraded" or "improved".
        output_mod.print_info(t("compare.score_not_compared" if delta.sections_mismatch
                                else "compare.score_not_compared_unrecorded",
                                prev=delta.prev_score, curr=delta.prev_score + delta.score_delta))
    elif delta.score_delta > 0 and delta.visibility_dropped:
        # Deliberately not print_ok: the delta is real but it is not a verdict
        # about the host, because part of the host was not looked at this time.
        output_mod.print_info(t("compare.score_up_but_blinder",
                                delta=delta.score_delta))
    elif delta.score_delta > 0:
        output_mod.print_ok(t("compare.score_improved",
                               delta=delta.score_delta))
    elif delta.score_delta < 0 and delta.visibility_dropped:
        # v0.16.1 — the symmetric case, and the one v0.16.0 did not foresee.
        # It reasoned that a check unable to read makes no deductions, so the
        # score can only be too high. That holds for a check abstaining inside
        # a domain, but not for a whole domain: the global score is an average
        # over *active* domains, and a domain whose input went unreadable
        # leaves the average entirely, changing the denominator. Masking
        # /etc/passwd takes `file_perms` (10/10) out and the score from 7 to 6
        # with the deductions byte-identical — a drop no finding explains.
        # Calling that a degradation blames the operator for BOB's own
        # eyesight, and a nightly cron mails the false alarm.
        output_mod.print_info(t("compare.score_down_but_blinder",
                                delta=abs(delta.score_delta)))
    elif delta.score_delta < 0:
        output_mod.print_warn(t("compare.score_degraded",
                                 delta=abs(delta.score_delta)))
    else:
        output_mod.print_info(t("compare.score_unchanged"))

    # --- Alerts ---
    if delta.alert_delta > 0:
        output_mod.print_warn(t("compare.alerts_increased", delta=delta.alert_delta))
    elif delta.alert_delta < 0:
        output_mod.print_ok(t("compare.alerts_decreased", delta=abs(delta.alert_delta)))

    # --- Warnings ---
    if delta.warn_delta > 0:
        output_mod.print_warn(t("compare.warns_increased", delta=delta.warn_delta))
    elif delta.warn_delta < 0:
        output_mod.print_ok(t("compare.warns_decreased", delta=abs(delta.warn_delta)))

    # --- Info findings ---
    if delta.info_delta < 0:
        output_mod.print_ok(t("compare.info_decreased", delta=abs(delta.info_delta)))
    elif delta.info_delta > 0:
        output_mod.print_info(t("compare.info_increased", delta=delta.info_delta))

    # --- Variable deductions (score moved without structural key/count changes) ---
    has_structural_explanation = (
        delta.alert_delta != 0
        or delta.warn_delta != 0
        or delta.new_finding_keys
        or delta.resolved_finding_keys
        or delta.unreevaluated_finding_keys
    )
    if delta.deduction_delta != 0 and not has_structural_explanation:
        if delta.deduction_delta > 0:
            output_mod.print_info(t("compare.variable_deductions_increased",
                                     delta=delta.deduction_delta))
        else:
            output_mod.print_info(t("compare.variable_deductions_decreased",
                                     delta=abs(delta.deduction_delta)))
        # v0.18.3 — attribute the move to the controls behind it, when both
        # baselines carried the per-key breakdown (else the single line above
        # is all an older baseline can support).
        for key, prev_pts, curr_pts in delta.deduction_key_deltas:
            output_mod.print_dim("    " + t("compare.deduction_key_delta",
                                            finding=key, prev=prev_pts, curr=curr_pts))

    # --- New / resolved ALERT+WARN finding keys ---
    for key in delta.new_finding_keys:
        output_mod.print_warn(t("compare.key_appeared", finding=key))
    for key in delta.resolved_finding_keys:
        output_mod.print_ok(t("compare.key_resolved", finding=key))
    # Not print_ok, and not "resolved": these vanished because their section
    # could not be read this time. Reporting them as fixed is the same false
    # reassurance as the score going up when BOB sees less.
    for key in delta.unreevaluated_finding_keys:
        output_mod.print_info(t("compare.key_unreevaluated", finding=key))

    # --- Ports ---
    for port in delta.new_ports:
        output_mod.print_warn(t("compare.port_appeared", port=port))

    for port in delta.closed_ports:
        output_mod.print_ok(t("compare.port_closed", port=port))

    # --- Services ---
    for svc in delta.new_services:
        output_mod.print_info(t("compare.service_appeared", service=svc))

    for svc in delta.stopped_services:
        output_mod.print_info(t("compare.service_stopped", service=svc))

    # --- No changes ---
    if delta.is_empty():
        output_mod.print_ok(t("compare.no_changes"))


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _is_stable_port(port_proto: str) -> bool:
    """Return True if the port number is below the Linux ephemeral range.

    Ephemeral ports (>= 32768 by default on Linux) change between audits
    and would flood the comparative report with false-positive "new port"
    findings from AVAHI, libvirt, VPN, and other transient UDP sockets.
    """
    try:
        return int(port_proto.split("/")[0]) < 32768
    except (ValueError, IndexError):
        return False


# ---------------------------------------------------------------------------
# v0.39.0 — the state kept beside each report, for --manage-logs
# ---------------------------------------------------------------------------
#
# ``--diff`` compares with one file, last_baseline.json, rewritten by every
# audit: nothing told what the audit before an old report looked like, and the
# report itself does not carry the comparison. Each report written with ``-d``
# now gets ``<report>.state`` beside it: the baseline of that run (what --diff
# compares), plus the line --history keeps for it. --manage-logs reads them to
# show, above a report, its comparison with the previous report of the same
# host in that directory, and the history of that host's reports there —
# shared by every operator who writes to it, where ~/.config/bob is one
# operator's. A report written before 0.39.0 has none: its blocks say so.

STATE_SUFFIX = ".state"


def state_path(report: Path) -> Path:
    """Where *report*'s state lives."""
    return report.with_name(report.name + STATE_SUFFIX)


def save_report_state(report: Path, baseline: AuditBaseline, history_line: dict,
                      breakdown: "dict | None" = None, fixes: "list[dict] | None" = None) -> None:
    """Write *report*'s state beside it, as the report itself is written (0600,
    handed to the invoking user, the directory checked). Best effort: the audit
    is not lost for a state that could not be written. Since 0.40.0 it also
    holds the score's computation (bob.breakdown.breakdown_state)."""
    dest = state_path(report)
    data = asdict(baseline)
    data["history"] = history_line
    if breakdown is not None:
        data["breakdown"] = breakdown
    # v0.49.0 (B-063) — its fixes (bob.fixes.fix_state), for --bob-tui's audit screen.
    if fixes is not None:
        data["fixes"] = fixes
    # v0.45.0 (B-055 step 3, option A chosen by the user, 28 November 2026) —
    # in the team's folder, like the report: 0640, the group bob kept (setgid
    # gives it); handed to the caller's own group, the team could not read it.
    from bob import shared_reports
    shared = shared_reports.is_shared(dest.parent)
    try:
        atomic_write(dest, json.dumps(data, ensure_ascii=False, indent=2),
                     mode=shared_reports.REPORT_MODE if shared else 0o600)
        if not shared:
            chown_to_sudo_user(dest)
    except OSError as exc:
        logger.debug("save_report_state: could not write %s: %s", dest, exc)


def load_report_fixes(report: Path) -> "list[dict] | None":
    """v0.49.0 (B-063) — *report*'s fixes as its state keeps them; None when
    the state holds none (written before 0.49.0, or not written at all)."""
    try:
        raw = json.loads(read_text_capped(state_path(report)))
    except (OSError, ValueError):
        return None
    fixes = raw.get("fixes") if isinstance(raw, dict) else None
    if not isinstance(fixes, list):
        return None
    keep = []
    for entry in fixes:
        if (isinstance(entry, dict) and entry.get("kind") in ("auto", "steps", "read", "diag", "manual")
                and all(isinstance(entry.get(k), str) for k in ("key", "message", "cmd"))):
            keep.append({k: entry[k] for k in ("key", "message", "cmd", "kind")})
    return keep


def load_report_state(report: Path) -> "tuple[AuditBaseline | None, dict | None]":
    """*report*'s baseline and history line, (None, None) when it has no state."""
    path = state_path(report)
    baseline = load_baseline(path)
    if baseline is None:
        return None, None
    try:
        raw = json.loads(read_text_capped(path))
    except (OSError, ValueError):
        return baseline, None
    line = raw.get("history") if isinstance(raw, dict) else None
    from bob.history import _readable_entry
    return baseline, (_readable_entry(line) if isinstance(line, dict) else None)


def breakdown_block(report: Path, t) -> "list[str]":
    """v0.40.0 (B-032) — the breakdown block for *report*: the computation of
    its score as ``--breakdown`` printed it, from its state; a report with no
    state, or written before 0.40.0, says it has no such detail."""
    from bob.breakdown import breakdown_lines
    path = state_path(report)
    try:
        raw = json.loads(read_text_capped(path))
    except FileNotFoundError:
        return [t("manage_logs.breakdown_no_state")]
    except (OSError, ValueError):
        return [t("manage_logs.breakdown_unreadable")]
    if not isinstance(raw, dict):
        return [t("manage_logs.breakdown_unreadable")]
    if "breakdown" not in raw:
        return [t("manage_logs.breakdown_older")]
    lines = breakdown_lines(raw["breakdown"], t)
    return lines if lines is not None else [t("manage_logs.breakdown_unreadable")]


def _reports_of(directory: Path) -> "list[Path]":
    try:
        return sorted(p for p in directory.iterdir() if p.name.startswith("bob_") and p.name.endswith(".log"))
    except OSError:
        return []


def previous_report(report: Path, host: "str | None") -> "tuple[Path | None, AuditBaseline | None]":
    """The newest report older than *report* in its directory whose state names
    the same host, with that state; (None, None) when there is none."""
    for older in reversed([p for p in _reports_of(report.parent) if p.name < report.name]):
        base, _ = load_report_state(older)
        if base is not None and base.hostname == host:
            return older, base
    return None, None


class _Lines:
    """Collects what :func:`display_delta` prints, as plain lines — so the
    block --manage-logs shows says exactly what ``--diff`` says."""

    _GLYPHS = {"ok": "✔ ", "warn": "⚠ ", "info": "ℹ ", "alert": "✖ ", "dim": "", "section": ""}

    def __init__(self) -> None:
        self.lines: "list[str]" = []

    def _add(self, kind: str, text: str) -> None:
        self.lines.append(f"{self._GLYPHS[kind]}{text}")

    def print_section(self, text: str) -> None:
        self._add("section", text)

    def print_dim(self, text: str) -> None:
        self._add("dim", text)

    def print_ok(self, text: str) -> None:
        self._add("ok", text)

    def print_warn(self, text: str) -> None:
        self._add("warn", text)

    def print_info(self, text: str) -> None:
        self._add("info", text)

    def print_alert(self, text: str) -> None:
        self._add("alert", text)


def comparison_lines(report: Path, t) -> "list[str]":
    """The comparison block for *report*: what changed since the previous report
    of the same host in its directory, as ``--diff`` would say it."""
    curr, _ = load_report_state(report)
    if curr is None:
        return [t("manage_logs.compare_no_state")]
    prev_report, prev = previous_report(report, curr.hostname)
    if prev is None:
        return [t("manage_logs.compare_no_previous")]
    sink = _Lines()
    display_delta(compute_delta(prev, curr), t, sink)
    return [t("manage_logs.compare_with", name=prev_report.name)] + sink.lines[1:]


def history_lines(report: Path, t) -> "list[str]":
    """The history block for *report*: the history lines of the reports of the
    same host in its directory, up to and including this one, rendered as
    ``--history`` renders its own."""
    curr, line = load_report_state(report)
    if curr is None:
        return [t("manage_logs.history_no_state")]
    entries = []
    for p in _reports_of(report.parent):
        if p.name > report.name:
            break
        base, entry = load_report_state(p)
        if base is not None and entry is not None and base.hostname == curr.hostname:
            entries.append(entry)
    if line is None or not entries:
        return [t("manage_logs.history_no_state")]
    from bob.history import render_history
    return render_history(entries, t)
