"""Audit runner — sequentially executes all audit checks."""

from __future__ import annotations

import contextlib
import difflib
import logging
import re
import sys
import traceback
from typing import NamedTuple

from bob import output
from bob.cli import AuditConfig
from bob.config import UserConfig
from bob.profiles import AuditProfile
from bob.display import (
    check_single_service_display,
    display_disk_partitions,
    display_geoip_notice,
    display_log_results,
    display_network_context,
    display_ports_overview,
    display_result,
    display_risk_context,
    display_services_panorama,
)
from bob.output import print_group, print_info, print_section, print_service_header
from bob.registry import ServiceRegistry, shown_label
from bob.report import AuditReport, Report
from bob.scoring import CheckResult, ScoreEngine
from bob.sysinfo import shown_network_context
from bob.checks import _ufw
from bob.checks.ddns import DdnsSnapshot, check_ddns, ddns_effective_context
from bob.checks.auth_log import AuthLogSnapshot, check_auth_log
from bob.checks.docker import DockerSnapshot, check_docker
from bob.checks.docker import _check_daemon_json as _docker_daemon_json
from bob.checks.firewall import (
    FirewallStatus,
    check_firewall,
    check_rules,
    check_ufw_logging,
    resolve_firewall_posture,
)
from bob.checks._firewalld import FirewalldStatus
from bob.checks.iptables_nftables import (IptablesNftSnapshot, check_iptables_nftables, read_default_drop_v6,
                                          read_input_policy_v6)
from bob.checks.umask import UmaskSnapshot, check_umask
from bob.checks.firewall_stack import FirewallStackSnapshot, check_firewall_stack
from bob.checks.network_context import NetworkContextSnapshot, check_network_context
from bob.checks.logs import LogsSnapshot, check_logs, geoip2_status
from bob.checks.ports import PortsSnapshot, check_ports
from bob.checks.services import ServiceSnapshot
from bob.checks.virtualization import VirtSnapshot, check_virtualization
from bob.checks.hardening import HardeningSnapshot, check_hardening
from bob.checks.kernel_hardening import KernelHardeningSnapshot, check_kernel_hardening
from bob.checks.suid_audit import SuidSnapshot, check_suid_audit
from bob.checks.file_capabilities import FileCapabilitiesSnapshot, check_file_capabilities
from bob.checks.cpu_security import CpuSecuritySnapshot, check_cpu_security
from bob.checks.package_authenticity import PackageAuthenticitySnapshot, check_package_authenticity
from bob.checks.crypto_policy import CryptoPolicySnapshot, check_crypto_policy
from bob.checks.world_writable import WorldWritableSnapshot, check_world_writable
from bob.checks.docker_audit import DockerAuditSnapshot, check_docker_audit
from bob.checks.kubernetes import KubernetesSnapshot, check_kubernetes
from bob.checks.log_rotation import LogRotationSnapshot, check_log_rotation
from bob.checks.ipv6 import IPv6Snapshot, _ipv6_input_closed, check_ipv6, ipv6_closed_by_chains
from bob.checks.ssh import SSHSnapshot, check_ssh
from bob.checks.file_perms import FilePermsSnapshot, check_file_perms
from bob.checks.updates import UpdatesSnapshot, check_updates
from bob.checks.kernel_modules import KernelModulesSnapshot, check_kernel_modules
from bob.checks.mac_policy import MacPolicySnapshot, check_mac_policy
from bob.checks.cron_audit import CronAuditSnapshot, check_cron_audit
from bob.checks.services_state import ServicesStateSnapshot, check_services_state
from bob.checks.user_accounts import UserAccountsSnapshot, check_user_accounts
from bob.checks.password_policy import PasswordPolicySnapshot, check_password_policy
from bob.checks.memory import MemorySnapshot, check_memory
from bob.checks.disk import DiskSnapshot, check_disk
from bob.checks.samba import SambaSnapshot, check_samba
from bob.checks.clamav import ClamAVSnapshot, check_clamav
from bob.checks.smtp import SmtpSnapshot, check_smtp
from bob.checks.desktop_apps import DesktopAppsSnapshot, check_desktop_apps
from bob.checks.backup import BackupSnapshot, check_backup
from bob.checks.auditd import AuditdSnapshot, check_auditd
from bob.checks.secure_boot import SecureBootSnapshot, check_secure_boot
from bob.checks.grub import GrubSnapshot, check_grub
from bob.checks.mount_hardening import MountHardeningSnapshot, check_mount_hardening
from bob.checks.core_dumps import CoreDumpsSnapshot, check_core_dumps
from bob.checks.kexec_lockdown import KexecLockdownSnapshot, check_kexec_lockdown
from bob.checks.module_blacklist import ModuleBlacklistSnapshot, check_module_blacklist
from bob.checks.dev_privileged import DevPrivilegedSnapshot, check_dev_privileged
from bob.checks.root_path import RootPathSnapshot, check_root_path
from bob.checks.package_integrity import PackageIntegritySnapshot, check_package_integrity
from bob.checks.faillock import FaillockSnapshot, check_faillock
from bob.checks.disk_encryption import DiskEncryptionSnapshot, check_disk_encryption
from bob.checks.polkit import PolkitSnapshot, check_polkit
from bob.checks.cups import CupsSnapshot, check_cups
from bob.checks.file_integrity import FileIntegritySnapshot, check_file_integrity
from bob.checks.ntp import NtpSnapshot, check_ntp
from bob.checks.fail2ban import Fail2banSnapshot, check_fail2ban
from bob.checks.rootkit import RootkitSnapshot, check_rootkit
from bob.checks.ssl_certs import SslCertsSnapshot, check_ssl_certs
from bob.checks.systemd_timers import SystemdTimersSnapshot, check_systemd_timers
from bob.checks.systemd_hardening import ServiceHardeningSnapshot, check_service_hardening
from bob.checks.container_security import ContainerSecuritySnapshot, check_container_security
from bob.checks.socket_units import SocketUnitsSnapshot, check_socket_units
from bob.checks.cloud_context import CloudContextSnapshot, check_cloud_context
from bob.checks.raspberry_pi import RaspberryPiSnapshot, check_raspberry_pi
from bob.checks.firmware import FirmwareSnapshot, check_firmware
from bob.plugin_checks import load_plugin_checks


# v0.9.0 D-2: single source of truth for both filterable and always-on
# sections. Pre-v0.9.0, two parallel tuples (``_ALL_SECTIONS`` for filterable
# and ``_ALWAYS_ON_SECTIONS`` for unconditional sections) had to be kept in
# sync manually: adding a section meant remembering which tuple to update,
# and the validation logic plus the ``bob --check=list`` rendering had to
# union the two. The unified ``_SECTIONS`` tuple carries an ``always_on``
# flag per entry, and the back-compat derived views ``_ALL_SECTIONS`` /
# ``_ALWAYS_ON_SECTIONS`` are computed from it for existing consumers
# (``bob/__main__.py`` + tests + the bash-completion sync guard).
#
# M-7 (v0.7.0) context — always-on sections (``firewall``, ``ports``,
# ``services``, ``firewall_rules``, ``ufw_logging``, ``firewall_drivers``,
# ``network_context``, ``ddns``, ``docker``, ``virtualization``) are not
# gated by ``_section_enabled``; ``--check``/``--skip`` warn but have no
# effect on them. Pre-fix, ``--check=firewall`` raised a fatal
# "matches no known section" error even though ``bob --check=list``
# advertises these as "core checks always run".


class _Section(NamedTuple):
    """v0.9.0 D-2: single section descriptor unifying the v0.5.x-v0.8.x split."""
    name:      str
    always_on: bool


_SECTIONS: tuple[_Section, ...] = (
    # Filterable sections (gated by --check / --skip / profile)
    _Section("ipv6",              False),
    _Section("smtp",              False),
    _Section("cups",              False),
    _Section("ssh",               False),
    _Section("auth_log",          False),
    _Section("user_accounts",     False),
    _Section("password_policy",   False),
    _Section("faillock",          False),
    _Section("polkit",            False),
    _Section("file_perms",        False),
    _Section("hardening",         False),
    _Section("kernel_hardening",  False),
    _Section("suid_audit",        False),
    _Section("file_capabilities", False),
    _Section("cpu_security",      False),
    _Section("package_authenticity",   False),
    _Section("crypto_policy",     False),
    _Section("docker_hardening",  False),
    _Section("kubernetes",        False),
    _Section("log_rotation",      False),
    _Section("kernel_modules",    False),
    _Section("module_blacklist",  False),
    _Section("dev_privileged",    False),
    _Section("root_path",         False),
    _Section("package_integrity", False),
    _Section("world_writable",    False),
    _Section("mac_policy",        False),
    _Section("cron",              False),
    _Section("services_health",   False),
    _Section("systemd_hardening", False),
    _Section("container_security", False),
    _Section("socket_units",      False),
    _Section("cloud_context",     False),
    _Section("raspberry_pi",      False),
    _Section("updates",           False),
    _Section("umask",             False),
    _Section("memory",            False),
    _Section("disk",              False),
    _Section("backup",            False),
    _Section("auditd",            False),
    _Section("secure_boot",       False),
    _Section("grub",              False),
    _Section("mount_hardening",   False),
    _Section("core_dumps",        False),
    _Section("kexec_lockdown",    False),
    _Section("disk_encryption",   False),
    _Section("fail2ban",          False),
    _Section("clamav",            False),
    _Section("file_integrity",    False),
    _Section("rootkit",           False),
    _Section("ntp",               False),
    _Section("systemd_timers",    False),
    _Section("ssl_certs",         False),
    _Section("firmware",          False),
    _Section("firewall_iptables", False),
    _Section("samba",             False),
    _Section("desktop_apps",      False),
    # Always-on sections (run unconditionally; --check / --skip warn)
    _Section("firewall",          True),
    _Section("firewall_rules",    True),
    _Section("ufw_logging",       True),
    _Section("firewall_drivers",  True),
    _Section("network_context",   True),
    _Section("services",          True),
    _Section("ports",             True),
    _Section("ddns",              True),
    _Section("docker",            True),
    _Section("virtualization",    True),
)

# Back-compat derived views. Existing consumers (``bob/__main__.py``,
# ``tests/test_cli.py``, ``tests/test_v082_items.py``,
# ``tests/test_v082_bash_completion.py``) keep referring to these names —
# the views are immutable tuples built once at import time. New code
# should consume ``_SECTIONS`` directly to access the ``always_on`` flag.
_ALL_SECTIONS:        tuple[str, ...] = tuple(s.name for s in _SECTIONS if not s.always_on)
_ALWAYS_ON_SECTIONS:  tuple[str, ...] = tuple(s.name for s in _SECTIONS if s.always_on)

# v0.9.0 D-1: section renames. When a user passes one of these legacy names
# via ``--check`` or ``--skip``, the validator emits a hard migration error
# pointing at the new canonical name. The map is read-only and consulted
# only by ``validate_check_filters``; ``_section_enabled`` works exclusively
# against ``_ALL_SECTIONS`` + ``_ALWAYS_ON_SECTIONS`` so the legacy names
# cannot accidentally re-enable a section.
#
# v0.9.2: extracted to ``bob/_v090_renames.py`` so ``bob.compare`` can also
# consume it for the baseline migration shim without forming a circular
# import (runner already imports from compare). Imported here under the
# legacy name ``_RENAMED_SECTIONS_V090`` for back-compat with any out-of-tree
# script that happened to reference it.
from bob._v090_renames import SECTION_RENAMES_V090 as _RENAMED_SECTIONS_V090


def plugin_files_unread(registry, t) -> "CheckResult":
    """v0.54.0 (B-103) — one INFO per plugin that names files of its own:
    split from root, root read none of them for this account."""
    from bob.registry import reads_files
    result = CheckResult()
    for plugin in registry.plugins():
        if reads_files(plugin):
            result.info(message=t("services.plugin_files_unread", id=plugin.id),
                        key="services.plugin_files_unread")
    return result


def _requires_exhaustive(_snapshot, t=None, *, section_name: str) -> "CheckResult":
    """The one finding of a slow section asked for by name without --exhaustive."""
    result = CheckResult()
    _t = t if t is not None else (lambda k, **kw: k)
    key = _REQUIRES_EXHAUSTIVE[section_name]
    result.info(message=_t(key), key=key)
    return result


#: Literal keys, so the orphan-key guard can see them.
_REQUIRES_EXHAUSTIVE = {
    "package_integrity": "package_integrity.requires_exhaustive",
    "world_writable":    "world_writable.requires_exhaustive",
}


def _section_enabled(section: str, config: "AuditConfig", profile: "AuditProfile | None") -> bool:
    """Return True if the section should be run given config filters and the active profile.

    Token matching is prefix-aware: a token matches a section when the section
    name equals the token OR starts with it (e.g. "kernel" matches both
    "kernel_hardening" and "kernel_modules").
    """
    if config.check_only:
        if not any(section == tok or section.startswith(tok) for tok in config.check_only):
            return False
    if config.skip_checks:
        if any(section == tok or section.startswith(tok) for tok in config.skip_checks):
            return False
    return profile is None or not profile.should_skip_section(section)


def sections_run(config: "AuditConfig", profile: "AuditProfile | None") -> "list[str]":
    """v0.28.0 — the filterable sections this run reads, as the baseline
    records them so that a later run compares only what both read."""
    return sorted(s for s in _ALL_SECTIONS if _section_enabled(s, config, profile)
                  and (s not in _REQUIRES_EXHAUSTIVE or config.exhaustive))


def sections_left_out(config: "AuditConfig") -> "list[str]":
    """v0.52.0 — the filterable sections --check and --skip take out of this
    run, by name (filters are prefixes): the profile's own choices are not
    filters. Empty for a whole run — ``--skip=ports`` names a section always
    read and takes nothing out."""
    return sorted(s for s in _ALL_SECTIONS if not _section_enabled(s, config, None))


def validate_check_filters(config: "AuditConfig") -> str | None:
    """Validate --check / --skip tokens against known sections.

    Prints warnings to stderr for unrecognised tokens and returns a fatal error
    string when every --check token matches neither a filterable nor an
    always-on section (nothing would run beyond the always-on core).
    Returns None when all is well.

    M-7 (v0.7.0): always-on section names (firewall, rules, ports_analysis…)
    are now recognised — they previously triggered "matches no known section"
    warnings + a fatal error on ``--check=firewall``.
    """
    def _matches_filterable(tok: str) -> bool:
        return any(s == tok or s.startswith(tok) for s in _ALL_SECTIONS)

    def _matches_always_on(tok: str) -> bool:
        return any(s == tok or s.startswith(tok) for s in _ALWAYS_ON_SECTIONS)

    def _suggest(tok: str) -> str:
        from bob import i18n
        all_known = _ALL_SECTIONS + _ALWAYS_ON_SECTIONS
        matches = difflib.get_close_matches(tok, all_known, n=3, cutoff=0.5)
        if matches:
            return i18n.t("cli.runner.suggest_did_you_mean",
                          matches=", ".join(matches))
        return i18n.t("cli.runner.suggest_run_list")

    # I-2 pass 8 (v0.8.1 audit): the validate_check_filters warning sites
    # (3 hardcoded "Warning:" prefixes) were left un-i18n'd when T10
    # i18n'd the cli.error.* family in __main__.py. The runner runs after
    # ``i18n.init`` (called at __main__.py:184) so accessing ``i18n.t``
    # directly is safe here. We use the locale prefix value, which since
    # I-2 pass 7 includes its own trailing ``": "`` / ``" : "`` for
    # consistent FR typography.
    from bob import i18n

    # v0.9.0 D-1: detect legacy section names and fail loud with a clear
    # migration hint. We surface the rename BEFORE the generic
    # ``check_no_match`` warning so the user sees the precise instruction
    # instead of a fuzzy "did you mean" guess that may or may not nail it.
    if config.check_only:
        renamed = sorted(
            tok for tok in config.check_only if tok in _RENAMED_SECTIONS_V090
        )
        if renamed:
            for tok in renamed:
                new = _RENAMED_SECTIONS_V090[tok]
                print(
                    f"{i18n.t('cli.error.warning_prefix')}"
                    + i18n.t("cli.runner.section_renamed",
                             old=repr(tok), new=repr(new)),
                    file=sys.stderr,
                )
            return i18n.t("cli.runner.section_renamed_fatal")

    if config.check_only:
        bad = sorted(
            tok for tok in config.check_only
            if not (_matches_filterable(tok) or _matches_always_on(tok))
        )
        if bad:
            for tok in bad:
                print(
                    f"{i18n.t('cli.error.warning_prefix')}"
                    + i18n.t("cli.runner.check_no_match",
                             tok=repr(tok), suggestion=_suggest(tok)),
                    file=sys.stderr,
                )
            # Fatal only when NO token matches anything — always-on tokens
            # still count as "something will run".
            if len(bad) == len(config.check_only):
                return i18n.t("cli.runner.check_no_match_fatal")

    if config.skip_checks:
        # v0.9.0 D-1: mirror the renaming guard for --skip so the user gets
        # the same precise migration error.
        renamed = sorted(
            tok for tok in config.skip_checks if tok in _RENAMED_SECTIONS_V090
        )
        if renamed:
            for tok in renamed:
                new = _RENAMED_SECTIONS_V090[tok]
                print(
                    f"{i18n.t('cli.error.warning_prefix')}"
                    + i18n.t("cli.runner.section_renamed",
                             old=repr(tok), new=repr(new)),
                    file=sys.stderr,
                )
            return i18n.t("cli.runner.section_renamed_fatal")

        for tok in sorted(config.skip_checks):
            # v0.9.0 D-1: check always-on BEFORE filterable. After the section
            # renumber (`firewall_iptables` / `firewall_rules` / `firewall_drivers`
            # added to ``_ALL_SECTIONS``), the token ``firewall`` matches a
            # filterable via the startswith rule, which would silence the
            # "no effect" warning that operators legitimately expect for
            # ``--skip=firewall``. Exact always-on matches now take precedence
            # over prefix filterable matches.
            if tok in _ALWAYS_ON_SECTIONS:
                # --skip on an always-on section is a no-op: warn the user
                # rather than silently swallow their intent.
                # v0.52.0 — not always: the token is also a prefix, and
                # `--skip=firewall` leaves out firewall_iptables (services:
                # services_health; docker: docker_hardening) while this said
                # "no effect". Say what it does leave out.
                left = [s for s in _ALL_SECTIONS if s.startswith(tok)]
                print(
                    f"{i18n.t('cli.error.warning_prefix')}"
                    + (i18n.t("cli.runner.skip_partly", tok=repr(tok), sections=", ".join(left)) if left
                       else i18n.t("cli.runner.skip_no_effect", tok=repr(tok))),
                    file=sys.stderr,
                )
                continue
            if _matches_filterable(tok):
                continue
            if _matches_always_on(tok):
                # Prefix-matched always-on (rare — only when the user types a
                # prefix that ONLY appears in ``_ALWAYS_ON_SECTIONS``). Same
                # warning, but reached via the fallback path.
                print(
                    f"{i18n.t('cli.error.warning_prefix')}"
                    + i18n.t("cli.runner.skip_no_effect", tok=repr(tok)),
                    file=sys.stderr,
                )
                continue
            print(
                f"{i18n.t('cli.error.warning_prefix')}"
                + i18n.t("cli.runner.skip_no_match",
                         tok=repr(tok), suggestion=_suggest(tok)),
                file=sys.stderr,
            )

    return None


logger = logging.getLogger(__name__)


class ChecksResult(NamedTuple):
    snapshots:          list
    ports_snapshot:     PortsSnapshot
    stack_snapshot:     FirewallStackSnapshot
    net_snapshot:       NetworkContextSnapshot
    hardening_snapshot: HardeningSnapshot
    ipv6_snapshot:      IPv6Snapshot
    fw_active:          bool = False
    fw_policy:          str  = "unknown"
    fw_backend:         str  = ""
    fw_unread:          bool = False   # v0.30.0 — firewall-cmd silent
    network_context:    str  = "local"
    # v0.14.1: sections whose check raised and were degraded rather than
    # aborting the whole audit (see ``_sec``). Machine-readable mirror of the
    # ``<section>.unavailable`` INFO findings, surfaced as the top-level JSON
    # ``degraded_sections`` so a pipeline can gate on "the audit was
    # incomplete" without parsing findings.
    degraded_sections:  tuple[str, ...] = ()


def init_report(config: AuditConfig, user_config: UserConfig, t, version: str) -> AuditReport:
    """Open a timestamped report file, or return a null (no-op) report."""
    if config.detailed:
        from bob.manage_logs import get_or_prompt_log_dir
        log_dir = get_or_prompt_log_dir(user_config, config, t)
        try:
            report = AuditReport.open(directory=log_dir, version=version)
        except OSError as exc:
            # The report is opened before any check runs, so letting this
            # propagate cost the whole audit — a read-only or full log
            # directory produced "Fatal error: Read-only file system" and
            # nothing else. AuditReport already degrades to "report writing
            # disabled" when a write fails mid-run and lets the audit finish;
            # a failure one step earlier deserves the same answer, not a
            # worse one. The findings do not depend on the file.
            logger.warning("Report could not be opened in %s: %s", log_dir, exc)
            output.print_warn(t("audit.report_unavailable", path=log_dir, error=exc))
            if not config.quiet:
                print()
            return AuditReport.null()
        output.print_ok(t("audit.report_saved", path=report.path))
        if not config.quiet:
            print()
        return report
    return AuditReport.null()


def run_checks(
    config: AuditConfig,
    t,
    engine: ScoreEngine,
    report: Report,
    registry: ServiceRegistry,
    network_context: str,
    profile: AuditProfile | None = None,
    prev_recurrence: "dict[str, int] | None" = None,
    user_config: UserConfig | None = None,
) -> ChecksResult:
    """Run all audit checks in sequence."""
    _pr: dict[str, int] = prev_recurrence or {}
    _pname = profile.name if profile is not None else "server"

    # v0.14.1: sections degraded by the ``_sec`` fault barrier.
    _degraded: list[str] = []

    def emit_section(section_key: str) -> None:
        """Print and write a section header (respects ``--quiet``)."""
        title = t(f"sections.{section_key}")
        if not config.quiet:
            print_section(title)
        report.write_section(title)

    def emit_group(group_key: str) -> None:
        """Print and write a group header (respects ``--quiet``)."""
        title = t(f"groups.{group_key}")
        if not config.quiet:
            print_group(title)
        report.write_group(title)

    def _sec(
        section: str,
        snapshot,
        check_fn,
        *,
        skip_if=None,
        post_display=None,
        **check_kwargs,
    ) -> None:
        """Run one audit section.

        Args:
            section: section key (drives header text + `_section_enabled` gate
                via profile / `--check`).
            snapshot: either a pre-collected snapshot object, or a zero-arg
                callable returning one (``XxxSnapshot.from_system``). A
                callable is invoked *after* the ``_section_enabled`` gate, so
                a section excluded by ``--check`` / ``--skip`` / the active
                profile costs nothing — pre-v0.13.3 every snapshot was
                collected eagerly at the call site and `--check=ssh` still
                paid for all 47 checks. No snapshot class produces a callable
                instance, so ``callable()`` distinguishes the two without
                ambiguity.
            check_fn: pure check function returning a ``CheckResult``.
            skip_if: optional ``Callable[[snapshot], bool]`` — when truthy,
                the section is skipped without emitting the header (used for
                "if installed" / "if detected" gates that depend on the
                snapshot rather than the profile).
            post_display: optional ``Callable[[snapshot, result], None]``
                invoked after ``display_result`` (still inside the ``if not
                config.quiet`` block conceptually). Used by checks that need
                an extra display call — e.g. partition bars for ``disk``, port
                tables for ``ports_analysis``.
            **check_kwargs: forwarded to ``check_fn`` after ``snapshot`` and ``t``.
        """
        if not _section_enabled(section, config, profile):
            return
        # v0.14.1 — fault isolation. Pre-v0.14.1 ``_sec`` had no exception
        # handling, so ANY exception raised by a snapshot factory or a check
        # function propagated out of ``run_checks`` to the broad handler in
        # __main__: the operator lost the ENTIRE audit (exit 3, zero bytes on
        # stdout) because one section could not read one file. Proven live —
        # a single latin-1 byte in an /etc/passwd GECOS field killed the run.
        # A failing section is now degraded in place: the audit completes and
        # the failure surfaces as a ``<section>.unavailable`` INFO finding in
        # every output format plus ``ChecksResult.degraded_sections``.
        #
        # Scope — this barrier covers the sections dispatched through ``_sec``,
        # which are genuinely independent (snapshot → check → apply). The
        # always-on core above (firewall / rules / ports / services / logs /
        # ddns / docker / virtualization) is deliberately NOT guarded: it is a
        # data pipeline, not a set of sections. ``fw_status``,
        # ``ports_snapshot``, ``network_context`` and ``audited_ports`` flow
        # into one another and into the ``_sec`` calls, so swallowing a failure
        # there would leave downstream code reading names that were never bound
        # (a NameError cascade) — strictly worse than the current abort. If the
        # firewall core cannot be read there is genuinely no audit to render.
        try:
            if callable(snapshot):
                snapshot = snapshot()
            if skip_if is not None and skip_if(snapshot):
                return
            emit_section(section)
            result = check_fn(snapshot, t=t, **check_kwargs)
            # v0.14.0 E: the profile is applied inside engine.apply() now — it is
            # the single choke point every result passes through, so the 12
            # hand-rolled always-on sections below get their overrides too.
            engine.apply(result, section=section)
            display_result(result, report, config.verbose, quiet=config.quiet, recurrence=_pr)
            if post_display is not None and not config.quiet:
                post_display(snapshot, result)
            if not config.quiet:
                print()
        except Exception as exc:  # noqa: BLE001 — deliberate section-level barrier
            _degrade_section(section, exc)

    def _safe_exc_text(exc: BaseException) -> str:
        """Describe *exc* without trusting its own ``__str__``.

        An exception object is arbitrary user code: formatting one can raise.
        Falling back through class name to a constant keeps the barrier's
        reporting path total.
        """
        try:
            return f"{type(exc).__name__}: {exc}"
        except Exception:  # noqa: BLE001
            try:
                return type(exc).__name__
            except Exception:  # noqa: BLE001
                return "unknown error"

    def _safe_section_message(section: str) -> str:
        """Localised "section not evaluated" text, with an English fallback.

        Mirrors the ``bob._i18n_safe`` pattern: a missing or malformed locale
        key must not be able to abort the audit from inside the handler that
        exists to keep it alive.
        """
        try:
            return t("audit.section_unavailable", section=t(f"sections.{section}"))
        except Exception:  # noqa: BLE001
            return (f"Section not evaluated ({section}) — an internal error "
                    f"prevented this check from running")


    @contextlib.contextmanager
    def _core(section: str):
        """Fault barrier for an always-on core block that is a *leaf*.

        The v0.14.1 note on ``_sec`` said the always-on core is deliberately
        unguarded because it is "a data pipeline, not a set of sections", and
        that swallowing a failure there would leave downstream code reading
        names that were never bound. Checked against the actual data flow, that
        holds for three of its twelve collections. The other nine are ordinary
        sections that happen not to be profile-gated: nothing outside their own
        block reads them.

        Measured by injecting a decode error into each core collector before
        this barrier existed: seven of eight lost the whole audit, and they lost
        it *late* — the fail2ban snapshot aborted after 29 962 bytes of output
        had already reached the operator, who then got exit 3 with no score, no
        summary and no JSON. That is the exact failure v0.14.1 set out to end,
        surviving in the half of the runner the barrier did not reach.

        Three collections stay unguarded on purpose, and the reason is not the
        NameError cascade — it is verdict honesty. ``fw_status``,
        ``fwd_status`` and ``ports_snapshot`` are read by nearly every check
        below. Substituting an empty default for any would not degrade the
        audit, it would make it *lie*: an unreadable port table would render as
        "nothing is listening", an unreadable UFW as a firewall with no rules,
        and an absent ``fwd_status`` would read a firewalld host as unprotected
        — the exact false positive v0.20.2 exists to stop. (``FirewalldStatus``
        also never raises: it queries via ``run_result`` and returns a False
        state rather than propagating.) A failed audit an operator can see is
        worth more than a clean one that is wrong.

        Any variable a guarded block assigns must be bound to a safe default
        *before* the block, or not read after it.
        """
        try:
            yield
        except Exception as exc:  # noqa: BLE001 — deliberate core-leaf barrier
            _degrade_section(section, exc)

    def _degrade_section(section: str, exc: BaseException) -> None:
        """Record a section that raised, without aborting the audit.

        Two steps, in this order and for this reason:

        1. **Record** — appending to ``_degraded`` cannot fail, and it is what
           makes the degradation visible in ``degraded_sections`` even when the
           rendering below cannot complete.
        2. **Render** — best-effort, and *entirely* wrapped. A v0.14.1 stress
           pass found four ways to defeat the barrier from inside its own
           handler: ``report.write_raw`` on a full disk, a raising
           ``output.sanitize``, a missing locale key, and an exception whose
           ``__str__`` raises. Each reproduced the exact loss the barrier
           exists to prevent — exit 3 with zero bytes of stdout — one level up.
           Nothing in this step may propagate.

        The finding is emitted through the normal ``engine.apply`` path so it
        reaches every output format (text, JSON, CSV, Markdown, HTML) and the
        ``-d`` report.
        """
        if section not in _degraded:
            _degraded.append(section)

        try:
            detail = _safe_exc_text(exc)
            try:
                # Traceback goes to the debug log (BOB_DEBUG=1) and the detailed
                # report — never to stdout, which must stay machine-parseable.
                trace = traceback.format_exc()
            except Exception:  # noqa: BLE001
                trace = "<traceback unavailable>"
            logger.debug("Section %r failed: %s", section, trace)
            try:
                report.write_raw(f"\n  !! section {section} failed: {detail}\n{trace}")
            except Exception:  # noqa: BLE001 — a full disk must not cost the audit
                logger.debug("Could not write the failure of %r to the report", section)

            from bob.scoring import CheckResult, FindingLevel
            try:
                safe_detail = output.sanitize(detail, max_len=200)
            except Exception:  # noqa: BLE001
                safe_detail = ""
            result = CheckResult()
            result.add_finding(
                level=FindingLevel.INFO,
                message=_safe_section_message(section),
                detail=safe_detail,
                key=f"{section}.unavailable",
            )
            engine.apply(result, section=section)
            display_result(result, report, config.verbose,
                           quiet=config.quiet, recurrence=_pr)
            if not config.quiet:
                print()
        except Exception:  # noqa: BLE001 — reporting a failure must never fail
            logger.debug("Could not report failure of section %r", section, exc_info=True)

    # =========================================================================
    # GROUP 1 — FIREWALL & RÉSEAU
    # =========================================================================
    emit_group("firewall_network")

    # ---- CHECK 1 — Firewall status ----
    emit_section("firewall")

    fw_status  = FirewallStatus.from_system()
    fwd_status = FirewalldStatus.from_system()
    # When no managed front-end is present (UFW not installed, firewalld not
    # active), consult the raw netfilter layer so the prerequisite does not
    # demand UFW on a host an nftables/iptables ruleset already protects. Only
    # probed in that edge case — a one-off ``nft list ruleset`` on a host that
    # would otherwise be mis-flagged, not a cost on the common path.
    # v0.24.1: also when UFW is installed but inactive — Ubuntu's default state.
    _netfilter_protective: bool | None = None
    _netfilter_policy: str | None = None
    _netfilter_partial = False     # v0.27.0 — accept by default, refusals not weighed
    _netfilter_unknown = False     # v0.30.0 — INPUT read, a table refused
    _nf_snap = None                # v0.28.0 — read again for the per-port verdicts
    # v0.26.0 — awall (Alpine) is read only where no managed front-end runs,
    # the only case check_firewall consults it. A failure there degrades the
    # section and leaves the 0.25.1 reading (no front-end named), not a lie.
    _awall = None
    if not fw_status.active and not fwd_status.active:
        _nf_snap = IptablesNftSnapshot.from_system()
        _netfilter_protective = (
            _nf_snap.backend != "none" and _nf_snap.input_policy in ("DROP", "REJECT")
        )
        _netfilter_partial = _nf_snap.backend != "none" and _nf_snap.input_policy == "PARTIAL"
        # v0.30.0 — INPUT read, the default not established (a table refused).
        _netfilter_unknown = _nf_snap.backend != "none" and _nf_snap.input_policy == "unknown"
        if _netfilter_protective or _netfilter_partial or _netfilter_unknown:
            _netfilter_policy = _nf_snap.input_policy
        from bob.checks._awall import AwallStatus
        with _core("firewall"):
            _awall = AwallStatus.from_system()
    fw_posture = resolve_firewall_posture(fw_status, fwd_status, _netfilter_policy)
    # v0.27.0 — the services and ports texts for a raw ruleset say it denies by
    # default; a PARTIAL one (accept, refusals not weighed) does not.
    _netfilter_denies = fw_posture.backend == "netfilter" and fw_posture.policy in ("deny", "reject")
    # v0.30.0 — firewalld present but silent: not "no firewall" downstream.
    _firewalld_unread = fw_posture.backend == "firewalld" and fw_posture.policy == "unknown" and not fwd_status.active

    def _v4_port_verdict(port: int, proto: str) -> "tuple[str, str]":
        """v0.28.0 — the raw ruleset's IPv4 verdict for a service's port, given
        only where that port listens on IPv4 (a service does not keep its
        listeners' address family)."""
        if _nf_snap is None or not (_netfilter_denies or _netfilter_partial):
            return "UNKNOWN", ""
        if not any(lp.port == port and lp.proto == proto and ":" not in lp.address
                   and not lp.is_loopback for lp in ports_snapshot.ports):
            return "UNKNOWN", ""
        return _nf_snap.port_verdict(port, proto)

    def _v4_on_all_interfaces(port: str) -> bool:
        """v0.28.0, after review — a service port ("22/tcp") listening on every
        IPv4 interface (0.0.0.0). Only such a service is scored as exposed by a
        permissive raw ruleset, as only an all-interfaces port is in the ports
        section: one bound to a single address is said, not scored."""
        m = re.fullmatch(r"(\d+)/(tcp|udp)", port)
        return bool(m) and any(lp.port == int(m.group(1)) and lp.proto == m.group(2)
                               and lp.is_all_interfaces and ":" not in lp.address
                               for lp in ports_snapshot.ports)
    # v0.24.4: the listening set is read before the firewall check — its
    # enable fixes allow the ports sshd answers on first (a bare `ufw enable`
    # cut a remote operator off, measured on a Raspberry Pi).
    ports_snapshot = PortsSnapshot.from_system()
    fw_result  = check_firewall(
        fw_status, firewalld=fwd_status,
        netfilter_protective=_netfilter_protective, t=t,
        netfilter_partial=_netfilter_partial,
        netfilter_unknown=_netfilter_unknown,
        ssh_ports=ports_snapshot.ssh_ports,
        ssh_on_ipv6=ports_snapshot.ssh_on_ipv6,
        awall=_awall,
    )
    engine.apply(fw_result, section="firewall")
    display_result(fw_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)

    if fw_status.ufw_output:
        report.write_section("UFW STATUS")
        report.write_raw(fw_status.ufw_output)

    # ---- CHECK 2 — UFW rules ----
    ufw_numbered = fw_status.numbered_output
    ufw_verbose  = fw_status.ufw_output
    # v0.31.3 — what services and DDNS weigh is what the network meets: an
    # `on <iface>` admission limited to an interface no network client arrives
    # on is left out of their exposure (_ufw.network_rules). The rules analysis
    # (duplicates, IPv6 coherence) still reads every rule.
    ufw_network = _ufw.network_rules(ufw_numbered or "", _ufw.read_outward_interfaces())

    # Ports were collected before the firewall check; orphan-rule detection
    # cross-references the same snapshot.
    loopback_only_ports   = ports_snapshot.loopback_only_ports
    active_external_ports = ports_snapshot.active_external_ports
    # `None` is the services check's own encoding for "the listening set is
    # unknown"; it suppresses the "not actively listening" verdict rather than
    # inferring it from an empty set that `ss` never filled.
    all_listening_ports   = (
        loopback_only_ports | active_external_ports
        if ports_snapshot.ports_readable
        else None
    )

    # v0.26.0 — UFW's rules are analysed only while UFW is active: `ufw status`
    # lists none otherwise, and the section said "No duplicate UFW rules" and
    # "no matching UFW (v6) rule" on hosts without UFW (openSUSE, Fedora) or
    # with UFW off (Ubuntu Server), the UFW RULES ANALYSIS header included.
    if fw_status.active:
        emit_section("firewall_rules")

        # Application profiles resolve a rule written as `ufw allow OpenSSH`,
        # which prints the profile name and no port in non-verbose output.
        _ufw_app_profiles = _ufw.read_app_profiles()
        rules_result = check_rules(
            ufw_verbose, ufw_numbered, t, fw_status.ipv6_ufw_enabled,
            listening_ports=all_listening_ports,
            app_profiles=_ufw_app_profiles,
            firewalld_active=fwd_status.active,
        )
        engine.apply(rules_result, section="firewall_rules")
        display_result(rules_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)

        if config.verbose and ufw_verbose and not config.quiet:
            output.print_dim(t("firewall_rules.ufw_status_detail"))
            print()
            print(ufw_verbose)

    # ---- CHECK 40 — UFW logging level (skipped when UFW inactive — covered by check_firewall) ----
    if fw_status.active:
        emit_section("ufw_logging")

        ufw_logging_result = check_ufw_logging(fw_status, t=t)
        engine.apply(ufw_logging_result, section="ufw_logging")
        display_result(ufw_logging_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)

    # ---- CHECK 46 — iptables / nftables (UFW inactive only) ----
    if not fw_status.active and _section_enabled("firewall_iptables", config, profile):
        emit_section("firewall_iptables")
        with _core("firewall_iptables"):
            ipt_snapshot  = IptablesNftSnapshot.from_system()
            ipt_result    = check_iptables_nftables(ipt_snapshot, ufw_installed=fw_status.installed, firewalld=fwd_status, t=t,
                                                    ssh_ports=ports_snapshot.ssh_ports,
                                                    ufw_ipv6_off=fw_status.ipv6_ufw_enabled is False
                                                    and ports_snapshot.ssh_on_ipv6 is not False)
            engine.apply(ipt_result, section="firewall_iptables")
            display_result(ipt_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)
        if not config.quiet:
            print()

    # ---- CHECK 2b — Firewall stack analysis ----
    emit_section("firewall_drivers")

    stack_snapshot = FirewallStackSnapshot()
    with _core("firewall_drivers"):
        stack_snapshot = FirewallStackSnapshot.from_system()
        stack_result   = check_firewall_stack(stack_snapshot, t=t, ufw_active=fw_status.active)
        engine.apply(stack_result, section="firewall_drivers")
        display_result(stack_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)
    if not config.quiet:
        print()

    # ---- CHECK 2c — Network context (interfaces + connections) ----
    emit_section("network_context")

    net_snapshot = NetworkContextSnapshot()
    with _core("network_context"):
        net_snapshot = NetworkContextSnapshot.from_system()
        net_result   = check_network_context(net_snapshot, t=t)
        engine.apply(net_result, section="network_context")
        display_result(net_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)
        if not config.quiet:
            display_network_context(net_snapshot, t, output)

    # ---- CHECK 10 — IPv6 consistency ----
    ipv6_snapshot = IPv6Snapshot()
    with _core("ipv6"):
        ipv6_snapshot = IPv6Snapshot.from_system()
    # v0.27.0 — a raw ruleset's IPv6 default, read as its IPv4 one is.
    _v6_policy = "unknown"
    _v6_drop: tuple = ()
    # v0.28.0 — also with UFW installed but not active (it filters nothing).
    if fw_posture.backend == "netfilter" and not (ipv6_snapshot.ufw_present and fw_status.active):
        with _core("ipv6"):
            _v6_policy = read_input_policy_v6()
            # v0.30.0 — the IPv6 chains at policy drop, named.
            _v6_drop = tuple(read_default_drop_v6()) if _v6_policy == "PARTIAL" else ()
    _sec("ipv6", ipv6_snapshot, check_ipv6, ufw_active=fw_status.active,
         firewalld_active=fwd_status.active,
         netfilter_active=fw_posture.backend == "netfilter",
         firewalld_policy=fwd_status.family_policy("ipv6") if fwd_status.active else "",
         firewalld_family_rules=tuple(fwd_status.family_scoped_accepts()) if fwd_status.active else (),
         netfilter_v6_policy=_v6_policy,
         netfilter_v6_drop_chains=_v6_drop,
         firewalld_unread=_firewalld_unread,
         ufw_incoming_policy=fw_status.incoming_policy,
         behind_ipv4_nat=network_context == "local")

    # =========================================================================
    # GROUP 2 — EXPOSITION & SERVICES
    # =========================================================================
    emit_group("exposure_services")

    # ---- CHECK 3 — Network services ----
    # Upgrade network_context to "ddns" when DDNS is active with open ports
    # so that service exposure deductions are scored at public-equivalent weight.
    ddns_snapshot = None
    with _core("ddns"):
        ddns_snapshot = DdnsSnapshot.from_system()
        if network_context == "local":
            network_context = ddns_effective_context(
                ddns_snapshot, ufw_network, loopback_only_ports, active_external_ports,
            )

    # SSH exposure known here: used both in services loop (risk context note)
    # and later in CHECK 11 (ssh_exposed flag).
    _ssh_exposed = (
        network_context != "local"
        or fw_posture.policy not in ("deny", "reject")
    )

    emit_section("services")

    snapshots     = ServiceSnapshot.collect(
        registry, ufw_rules=ufw_network, loopback_ports=loopback_only_ports,
        all_listening_ports=all_listening_ports,
    )
    # v0.54.0 (B-103) — split from root, the plugins went to root stripped
    # of the files they name (bob/registry.py): said, plugin by plugin.
    from bob import _collector as _split
    if _split._IN_CHILD:
        _unread = plugin_files_unread(registry, t)
        if _unread.findings:
            engine.apply(_unread, section="services")
            display_result(_unread, report, config.verbose, quiet=config.quiet, recurrence=_pr)
    audited_ports: set[str] = set()

    _SEVERITY_ORDER = {"critical": 0, "critique": 0, "high": 1, "élevé": 1,
                       "medium": 2, "moyen": 2, "low": 3, "faible": 3}

    def _snap_severity(snap) -> int:
        svc_id = (snap.service.label.lower()
                  .replace(" ", "_").replace("/", "_")
                  .replace("(", "").replace(")", ""))
        level = t(f"service_risk.{svc_id}.level").lower()
        for kw, rank in _SEVERITY_ORDER.items():
            if kw in level:
                return rank
        return 4  # inactive / unknown → last

    snapshots = sorted(snapshots, key=_snap_severity)

    for snap in snapshots:
        if not config.quiet:
            print_service_header(shown_label(snap.label, t))
        report.write_raw(f"\n  > {shown_label(snap.label, t)}")
        if snap.is_active or (snap.installed and not snap.is_active and snap.service.is_high_or_critical):
            _risk_note = (
                t("service_risk.local_exposure_note")
                if snap.service.id == "ssh" and not _ssh_exposed
                else None
            )
            _port_note = None
            if snap.service.id == "ssh" and snap.ports and not any(
                p.startswith("22/") for p in snap.ports
            ):
                _port_note = t("service_risk.nonstandard_port_note")
            display_risk_context(snap.service.label, config.lang, t, report,
                                 context_note=_risk_note,
                                 is_local=(shown_network_context(
                                     network_context, ipv6_snapshot.has_global_ipv6) == "local"),
                                 quiet=config.quiet, running=snap.is_active)
            if _port_note and not config.quiet:
                print_info(_port_note)
        svc_result = check_single_service_display(
            snap, network_context, t, report, config.verbose,
            quiet=config.quiet, ufw_active=fw_status.active,
            firewalld_active=fwd_status.active,
            netfilter_active=_netfilter_denies,
            netfilter_partial=_netfilter_partial,
            netfilter_unknown=_netfilter_unknown,
            firewalld_unread=_firewalld_unread,
            netfilter_port_verdict=_v4_port_verdict,
            netfilter_all_interfaces=_v4_on_all_interfaces,
            loopback_reachable=ports_snapshot.loopback_reachable,
            loopback_v4_ports=ports_snapshot.loopback_v4_ports,
            ufw_incoming_policy=fw_status.incoming_policy,
        )
        engine.apply(svc_result, section="services")
        # v0.17.1 — only a service BOB judged *active* has really had its ports
        # accounted for. This used to run unconditionally, and the ports check
        # skips anything in this set ("already handled by services"), so a
        # service wrongly believed inactive silently removed its own port from
        # the exposure analysis.
        #
        # Measured on a real Fedora 43: httpd active, enabled, listening on
        # *:80. The registry declared Apache's unit as `apache2` — Debian's
        # name — so BOB reported "installed but stopped and disabled, no
        # immediate risk", added 80/tcp here anyway, and the ports section
        # dropped it. A web server on every interface produced no warning
        # anywhere in the audit.
        #
        # The gate is not about that naming bug, which is fixed separately: a
        # service believed inactive whose port is nonetheless listening is the
        # case the ports section exists for. It may be another process on the
        # same port, or a wrong verdict — either way the operator needs to see
        # it, and silence is the one answer that helps nobody.
        if snap.is_active:
            audited_ports.update(snap.ports)

    if not config.quiet:
        display_services_panorama(registry, ufw_network, loopback_only_ports,
                                   all_listening_ports, config, t,
                                   port_scopes={s.service.id: s.port_scope for s in snapshots})

    # ---- CHECK 4 — Listening ports ----
    emit_section("ports")

    # v0.26.0 — firewalld's StrictForwardPorts decides whether Docker's
    # published ports bypass the zone (measured on Debian 13, firewalld 2.3.1).
    from bob.checks._firewalld import forwarded_ports, strict_forward_ports
    _firewalld_strict = bool(fwd_status.active and strict_forward_ports())
    # firewalld issue #1536: a port a zone forwards is not rejected under strict.
    _firewalld_forwarded = forwarded_ports() if _firewalld_strict else frozenset()
    if _firewalld_forwarded is None:     # zones unread: not taken as rejected
        _firewalld_strict, _firewalld_forwarded = False, frozenset()

    ports_result = check_ports(
        ports_snapshot,
        audited_ports=audited_ports,
        network_context=network_context,
        default_incoming_policy=fw_status.incoming_policy,
        ufw_active=fw_status.active,
        firewalld_active=fwd_status.active,
        netfilter_active=_netfilter_denies,
        netfilter_partial=_netfilter_partial,
        netfilter_unknown=_netfilter_unknown,
        firewalld_unread=_firewalld_unread,
        # v0.28.0 — each listener weighed against the rules for its port.
        netfilter_port_verdict=(_nf_snap.port_verdict
                                if _nf_snap is not None and (_netfilter_denies or _netfilter_partial) else None),
        # v0.30.0 — each IPv6 listener's verdict, shown, not scored.
        netfilter_port_verdict6=(_nf_snap.port_verdict_v6
                                 if _nf_snap is not None and (_netfilter_denies or _netfilter_partial) else None),
        t=t,
        # v0.26.0 — with {"iptables": false} Docker writes no IPv4 rule for its
        # ports: the zone filters them (measured on openSUSE, Docker 29.4.0).
        docker_rules_off=_docker_daemon_json()[1],
        firewalld_strict=_firewalld_strict,
        firewalld_forwarded=_firewalld_forwarded,
        # v0.26.1 — with IPV6=no, "all interfaces filtered" holds for IPv6 only
        # where the IPv6 section established that inbound is closed.
        ipv6_unproven=(ipv6_snapshot.ufw_ipv6_enabled is False
                       and bool(ipv6_snapshot.ipv6_listeners)
                       and not _ipv6_input_closed(ipv6_snapshot)),
        ipv6_closed_by_chains=ipv6_closed_by_chains(ipv6_snapshot),
    )
    engine.apply(ports_result, section="ports")
    display_result(ports_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)
    display_ports_overview(ports_snapshot, config, t, report, output)

    # ---- CHECK 5 — UFW log analysis ----
    # v0.26.0 — only where UFW is installed: there is no UFW log to read
    # otherwise, and the section credited "No UFW BLOCK events" (openSUSE,
    # Fedora). Installed but off, past BLOCK events may still be in the window.
    if fw_status.installed:
        if not config.quiet:
            print_section(t("sections.logs"))

        with _core("logs"):
            logs_snapshot = LogsSnapshot.from_system(log_days=config.log_days)
            display_geoip_notice(geoip2_status(), t, output, quiet=config.quiet)
            logs_result, logs_report = check_logs(logs_snapshot, audited_ports=audited_ports, t=t,
                                                  ufw_active=fw_status.active)
            engine.apply(logs_result, section="logs")
            display_log_results(logs_result, logs_snapshot, logs_report, config, t, report)

    # ---- CHECK 6 — DDNS / external exposure ----
    emit_section("ddns")

    with _core("ddns"):
        if ddns_snapshot is None:
            raise RuntimeError("DDNS snapshot unavailable")
        ddns_result   = check_ddns(
            ddns_snapshot, ufw_rules=ufw_network, t=t,
            loopback_ports=loopback_only_ports,
            active_ports=active_external_ports,
        )
        engine.apply(ddns_result, section="ddns")
        display_result(ddns_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)
    # v0.4.4: the port list is now interpolated into the WARN message itself
    # (see ddns.py); we no longer print "→ 22/tcp" sub-items here.

    # ---- CHECK 7 — Docker ----
    emit_section("docker")

    with _core("docker"):
        docker_snapshot = DockerSnapshot.from_system()
        docker_result   = check_docker(docker_snapshot, network_context=network_context, t=t,
                                       firewalld_strict=_firewalld_strict,
                                       firewalld_forwarded=_firewalld_forwarded)
        engine.apply(docker_result, section="docker")
        display_result(docker_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)

        # I-1 (v0.7.4): gate the exposed-ports block on --quiet to honour the
        # `bob -q` empty-stdout contract. Pre-v0.7.4 this block printed even in
        # quiet mode whenever Docker containers exposed ports.
        if docker_snapshot.exposed_ports and not config.quiet:
            output.print_dim(t("docker.exposed_ports") + " :")
            for port in docker_snapshot.exposed_ports:
                safe_name = output.sanitize(port.container_name, max_len=128)
                output.print_dim(
                    f"  {safe_name}: {port.port_proto} → "
                    f"{port.container_port}/{port.proto}"
                )
    if not config.quiet:
        print()

    # ---- CHECK 8 — Virtualisation ----
    emit_section("virtualization")

    with _core("virtualization"):
        virt_snapshot = VirtSnapshot.from_system()
        virt_result   = check_virtualization(virt_snapshot, t=t)
        engine.apply(virt_result, section="virtualization")
        display_result(virt_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)
    if not config.quiet:
        print()

    # ---- CHECK 24 — Samba security audit ----
    _sec("samba", SambaSnapshot.from_system, check_samba,
         skip_if=lambda s: not s.installed)

    # ---- CHECK 26 — SMTP local exposure ----
    _sec("smtp", SmtpSnapshot.from_system, check_smtp)

    _sec("cups", CupsSnapshot.from_system, check_cups)

    # =========================================================================
    # GROUP 3 — CONTRÔLE D'ACCÈS
    # =========================================================================
    emit_group("access_control")

    # ---- CHECK 11 — SSH security ----
    _sec("ssh", SSHSnapshot.from_system, check_ssh, ssh_exposed=_ssh_exposed)

    # ---- CHECK 42 — SSH auth.log login analysis ----
    _sec("auth_log", AuthLogSnapshot.from_system, check_auth_log)

    # ---- CHECK 17 — User account audit ----
    _sec("user_accounts", UserAccountsSnapshot.from_system, check_user_accounts)

    # ---- CHECK 18 — Password policy audit ----
    _sec("password_policy", PasswordPolicySnapshot.from_system, check_password_policy)

    _sec("faillock", FaillockSnapshot.from_system, check_faillock, profile_name=_pname)

    _sec("polkit", PolkitSnapshot.from_system, check_polkit)

    # ---- CHECK 12 — Sensitive file permissions + sudoers ----
    _sec("file_perms", FilePermsSnapshot.from_system, check_file_perms)

    # =========================================================================
    # GROUP 4 — SYSTEM HARDENING
    # v0.18.3: regrouped. This group now holds only genuine hardening controls
    # (an operator turning defences on or off). Resource/currency sections
    # (disk, memory, backup, updates, log_rotation, ntp, timers, certs,
    # firmware) moved to HEALTH & RESILIENCE, and the anti-intrusion tools to
    # THREAT DETECTION, so no single group carries a third of the audit. Only
    # ``_sec`` sections moved; the always-on ``_core`` pipeline (groups 1-2) is
    # untouched, and section reordering is display-only — the score is computed
    # from accumulated findings, order-independent.
    # =========================================================================
    emit_group("system_hardening")

    # ---- CHECK 9 — System hardening ----
    # Eager, unlike its neighbours: the snapshot is returned in ``ChecksResult``
    # and read by the caller, so it cannot be a lazy factory. Bound to a default
    # first so a failed collection degrades instead of aborting the audit.
    hardening_snapshot = HardeningSnapshot()
    with _core("hardening"):
        hardening_snapshot = HardeningSnapshot.from_system()
    _sec("hardening", hardening_snapshot, check_hardening)

    # ---- CHECK 36 — Kernel hardening ----
    _sec("kernel_hardening", KernelHardeningSnapshot.from_system, check_kernel_hardening)

    # ---- CHECK 14 — Kernel module audit ----
    _sec("kernel_modules", KernelModulesSnapshot.from_system, check_kernel_modules, profile_name=_pname)

    # ---- CHECK — Kernel-module blacklist (defense-in-depth, INFO-only) ----
    _sec("module_blacklist", ModuleBlacklistSnapshot.from_system, check_module_blacklist)

    # ---- CHECK — Privileged /dev device-node permissions (INFO-only) ----
    _sec("dev_privileged", DevPrivilegedSnapshot.from_system, check_dev_privileged)

    # ---- CHECK — Root PATH hardening (configured PATH sources) ----
    _sec("root_path", RootPathSnapshot.from_system, check_root_path)

    # ---- CHECK — Package-file integrity (slow; only under --exhaustive) ----
    # Held out of the default fast audit by design: rpm -Va / debsums -c re-hash
    # every packaged file. The opt-in flag is the whole point of the section.
    if config.exhaustive:
        _sec("package_integrity", PackageIntegritySnapshot.from_system,
             check_package_integrity)
        # Whole-filesystem sweep (CIS 7.1.11 / 7.1.12) — same reason.
        _sec("world_writable", WorldWritableSnapshot.from_system, check_world_writable)
    else:
        # v0.24.0: `--check=world_writable` without `--exhaustive` printed the
        # "Active checks" line and then nothing at all — an explicit request
        # silently ignored. Say why, for the sections that need the flag.
        for _slow in _REQUIRES_EXHAUSTIVE:
            if _slow in (config.check_only or ()):
                _sec(_slow, lambda: None, _requires_exhaustive, section_name=_slow)

    # ---- CHECK 34 — MAC policy (AppArmor / SELinux) ----
    _sec("mac_policy", MacPolicySnapshot.from_system, check_mac_policy, profile_name=_pname)

    # ---- CHECK 37 — SUID/SGID binary audit ----
    _sec("suid_audit",
         lambda: SuidSnapshot.from_system(
             user_whitelist=user_config.get_suid_whitelist() if user_config is not None else []
         ),
         check_suid_audit)

    # ---- CHECK — File capabilities (privilege with no SUID bit) ----
    _sec("file_capabilities", FileCapabilitiesSnapshot.from_system, check_file_capabilities)

    # ---- CHECK — CPU security (kernel-reported vulnerabilities, IOMMU) ----
    _sec("cpu_security", CpuSecuritySnapshot.from_system, check_cpu_security)

    # ---- CHECK — Package signature enforcement (apt/dnf/zypper/pacman) ----
    _sec("package_authenticity", PackageAuthenticitySnapshot.from_system, check_package_authenticity)

    # ---- CHECK — System-wide crypto policy (crypto-policies) ----
    _sec("crypto_policy", CryptoPolicySnapshot.from_system, check_crypto_policy)

    # ---- CHECK 41 — System umask ----
    _sec("umask", UmaskSnapshot.from_system, check_umask)

    # ---- CHECK 15 — Cron job audit ----
    _sec("cron", CronAuditSnapshot.from_system, check_cron_audit)

    # ---- CHECK 46 — Service hardening (systemd-analyze security) ----
    _sec("systemd_hardening", ServiceHardeningSnapshot.from_system, check_service_hardening)

    # ---- CHECK 38 — Docker container security audit ----
    _sec("docker_hardening", DockerAuditSnapshot.from_system, check_docker_audit,
         skip_if=lambda s: not s.runtime and not s.rootless_containers and not s.docker_group_members and not s.lxd_group_members
         and not s.rootless_dockerd and not s.containerd_other
         and not s.incus_admin_members and not s.incus_user_members)

    # ---- CHECK — Kubernetes node: pods' rights, kubelet anonymous access ----
    _sec("kubernetes", KubernetesSnapshot.from_system, check_kubernetes,
         skip_if=lambda s: not s.kubelet_running)

    # ---- CHECK 47 — Container self-hardening posture (only inside a container) ----
    _sec("container_security", ContainerSecuritySnapshot.from_system, check_container_security,
         skip_if=lambda s: not s.in_container)

    # ---- CHECK 48 — Orphan / failed systemd socket units ----
    _sec("socket_units", SocketUnitsSnapshot.from_system, check_socket_units)

    # ---- CHECK 32 — Secure Boot ----
    _sec("secure_boot", SecureBootSnapshot.from_system, check_secure_boot, profile_name=_pname)

    _sec("grub", GrubSnapshot.from_system, check_grub)

    _sec("mount_hardening", MountHardeningSnapshot.from_system, check_mount_hardening)

    _sec("core_dumps", CoreDumpsSnapshot.from_system, check_core_dumps)

    _sec("kexec_lockdown", KexecLockdownSnapshot.from_system, check_kexec_lockdown)

    _sec("disk_encryption", DiskEncryptionSnapshot.from_system, check_disk_encryption,
         profile_name=_pname)

    # ---- CHECK 49 — Host-side cloud context (only on a cloud instance) ----
    _sec("cloud_context", CloudContextSnapshot.from_system, check_cloud_context,
         skip_if=lambda s: not s.is_cloud)

    # ---- CHECK 50 — Raspberry Pi boot partition (only on a Pi) ----
    _sec("raspberry_pi", RaspberryPiSnapshot.from_system, check_raspberry_pi,
         skip_if=lambda s: not s.is_pi)

    # =========================================================================
    # GROUP 5 — HEALTH & RESILIENCE (v0.18.3)
    # Currency, capacity and recoverability — is the system patched, is there
    # room and a way back. Not "is a defence switched on" (that is group 4).
    # =========================================================================
    emit_group("health_resilience")

    # ---- CHECK 13 — System updates ----
    _sec("updates", UpdatesSnapshot.from_system, check_updates, profile_name=_pname)

    # ---- CHECK 16 — Service state audit ----
    _sec("services_health", ServicesStateSnapshot.from_system, check_services_state)

    # ---- CHECK 39 — Log rotation & system journaling ----
    _sec("log_rotation", LogRotationSnapshot.from_system, check_log_rotation)

    # ---- CHECK 44 — Systemd timers audit ----
    _sec("systemd_timers", SystemdTimersSnapshot.from_system, check_systemd_timers)

    # ---- CHECK 28 — NTP time synchronisation ----
    _sec("ntp", NtpSnapshot.from_system, check_ntp)

    # ---- CHECK 23 — Memory & Swap ----
    _sec("memory", MemorySnapshot.from_system, check_memory, profile_name=_pname)

    # ---- CHECK 22 — Disk health (SMART + partition usage) ----
    _sec("disk", DiskSnapshot.from_system, check_disk,
         post_display=lambda snap, _r: display_disk_partitions(snap, t, output))

    # ---- CHECK 35 — Backup solution ----
    _sec("backup", BackupSnapshot.from_system, check_backup, profile_name=_pname)

    # ---- CHECK 43 — TLS/SSL certificate expiry ----
    _sec("ssl_certs", SslCertsSnapshot.from_system, check_ssl_certs)

    # ---- CHECK 45 — Firmware & microcode audit ----
    _sec("firmware", FirmwareSnapshot.from_system, check_firmware)

    # ---- CHECK 19 — Desktop application audit ----
    _sec("desktop_apps", DesktopAppsSnapshot.from_system, check_desktop_apps,
         skip_if=lambda s: not s.detected)

    # =========================================================================
    # GROUP 6 — THREAT DETECTION (v0.18.3)
    # The tools that would catch an intrusion after the fact: audit logging,
    # brute-force blocking, malware and rootkit scanning, file integrity.
    # =========================================================================
    emit_group("detection")

    # ---- CHECK 31 — Linux Audit Framework (auditd) ----
    _sec("auditd", AuditdSnapshot.from_system, check_auditd, profile_name=_pname)

    # ---- CHECK 29 — Fail2ban intrusion prevention ----
    # Nothing reads this snapshot outside its own check, so it takes the lazy
    # factory form: ``_sec`` then covers the collection with the same barrier
    # that already covered the check, and a run that skips the section pays
    # nothing for it.
    _sec("fail2ban", Fail2banSnapshot.from_system, check_fail2ban)

    # ---- CHECK 25 — ClamAV antivirus audit ----
    _sec("clamav", ClamAVSnapshot.from_system, check_clamav)

    # ---- CHECK 33 — File integrity monitoring (AIDE / Tripwire) ----
    _sec("file_integrity", FileIntegritySnapshot.from_system, check_file_integrity)

    # ---- CHECK 30 — Rootkit & integrity scan ----
    _sec("rootkit", RootkitSnapshot.from_system, check_rootkit)

    # ---- Plugin checks (user-defined, checks.d/) ----
    for plugin in load_plugin_checks():
        if profile is not None and profile.should_skip_section(plugin.name.lower()):
            continue
        if not config.quiet:
            print_section(plugin.name)
        report.write_section(plugin.name)
        plugin_result = plugin.run(t)
        engine.apply(plugin_result, section=plugin.name.lower())
        display_result(plugin_result, report, config.verbose, quiet=config.quiet, recurrence=_pr)
        if not config.quiet:
            print()

    return ChecksResult(
        snapshots=snapshots,
        ports_snapshot=ports_snapshot,
        stack_snapshot=stack_snapshot,
        net_snapshot=net_snapshot,
        hardening_snapshot=hardening_snapshot,
        ipv6_snapshot=ipv6_snapshot,
        # A firewall is active if UFW, firewalld or a filtering raw ruleset is
        # — without the firewalld arm, the posture floor lifted a
        # firewalld-protected host's risk level to HIGH ("firewall inactive"),
        # measured on Fedora 44; v0.24.1 adds the raw-ruleset arm and the
        # backend's own default policy (it was UFW's, "unknown" elsewhere).
        fw_active=fw_posture.active,
        fw_policy=fw_posture.policy,
        fw_backend=fw_posture.backend,
        fw_unread=_firewalld_unread,
        network_context=network_context,
        degraded_sections=tuple(_degraded),
    )
