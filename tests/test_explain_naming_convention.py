"""
EXPLAIN_KEYS canonical naming convention guard.

Pins the v0.7.0 canonical convention (Sub-scope C-4 of Phase 2 T2 schema v2):

  Pattern    : ``<prefix>.<finding_id>``
  Prefix     : snake_case identifier (alpha + underscore + digits)
  Finding ID : snake_case identifier
  Exception  : ``file_perms.<path>.<finding_id>`` allows path-segment middles
               (resolved by ``bob.explain.normalize_key``)

Adding a key that breaks this pattern fails one of the tests below. The
intent is to keep the EXPLAIN_KEYS contract (and its mirror in JSON
``deductions[].key`` / ``findings[].key``) predictable for clients writing
matchers against it.

The audit performed in v0.7.0 Step 5 of Phase 2 confirmed:
  - 117 keys, 100% conforming
  - 30 distinct prefixes
  - 0 orphan keys (all referenced in bob/ as string literals)
  - 0 candidates for D-3 retirement in v0.8.0

This file documents the rules so that any FUTURE addition that deviates
surfaces immediately in CI rather than slipping into a release.
"""

from __future__ import annotations

import re

import pytest

from bob.explain import (
    EXPLAIN_KEY_ALIASES,
    EXPLAIN_KEYS,
    normalize_key,
)


# Single-dot canonical form: <prefix>.<finding_id>
_SINGLE_DOT_RE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$")

# Multi-segment file_perms exception: file_perms.<path...>.<finding_id>
_FILE_PERMS_MULTI_RE = re.compile(
    r"^file_perms\.[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$"
)

# Multi-segment services exception (v0.8.0 drift batch): the services check
# uses a two-tier taxonomy `services.<category>.<finding_id>` where
# <category> ∈ {exposure, state} groups findings about port exposure vs.
# systemd unit state. Renaming to flat form would break the wire-format
# JSON output and the existing locale namespace structure.
_SERVICES_MULTI_RE = re.compile(
    r"^services\.(exposure|state)\.[a-z][a-z0-9_]*$"
)

# v0.10.1 D-4 Rank 1 exception: ``ssh.x11_forwarding`` was split into
# ``ssh.x11.forwarding.{server,client}`` to express server vs client side
# as orthogonal sub-keys. The legacy single-dot form is kept as an
# EXPLAIN_KEY_ALIASES entry so old --explain calls and old ignore.yml
# files keep working. Future D-4 ranks may need to extend this exception
# pattern when they ship.
_SSH_X11_FORWARDING_RE = re.compile(
    r"^ssh\.x11\.forwarding\.(server|client)$"
)


# v0.15.4 exception: the plugin sandbox emits ``plugin.sandbox.<reason>``.
# The ``sandbox`` segment is not decoration — it namespaces failures of the
# plugin *runner* against any future ``plugin.<other>`` family, and the keys
# were already emitted in this shape before they became explainable. Renaming
# them would break ignore.yml entries and the wire-format JSON.
_PLUGIN_SANDBOX_RE = re.compile(
    r"^plugin\.sandbox\.[a-z][a-z0-9_]*$"
)


def _is_canonical(key: str) -> bool:
    """Single-dot, file_perms multi-segment, services category, or
    v0.10.1 ssh.x11.forwarding sub-check exception."""
    return bool(
        _SINGLE_DOT_RE.match(key)
        or _FILE_PERMS_MULTI_RE.match(key)
        or _SERVICES_MULTI_RE.match(key)
        or _SSH_X11_FORWARDING_RE.match(key)
        or _PLUGIN_SANDBOX_RE.match(key)
    )


class TestExplainKeysCanonicalFormat:
    """All keys follow ``<prefix>.<finding_id>`` snake_case."""

    @pytest.mark.parametrize("key", EXPLAIN_KEYS)
    def test_key_matches_canonical_pattern(self, key):
        assert _is_canonical(key), (
            f"Key {key!r} does not match canonical pattern "
            f"'<prefix>.<finding_id>' (snake_case). "
            f"Allowed exception: 'file_perms.<path>.<finding_id>'."
        )

    @pytest.mark.parametrize("key", EXPLAIN_KEYS)
    def test_key_is_lowercase(self, key):
        assert key == key.lower(), (
            f"Key {key!r} must be lowercase. Mixed case is not allowed."
        )

    @pytest.mark.parametrize("key", EXPLAIN_KEYS)
    def test_key_has_no_double_underscore(self, key):
        assert "__" not in key, (
            f"Key {key!r} has double underscore; use single underscore segments."
        )

    @pytest.mark.parametrize("key", EXPLAIN_KEYS)
    def test_key_has_no_hyphen(self, key):
        assert "-" not in key, (
            f"Key {key!r} has hyphen; use snake_case (underscore)."
        )

    @pytest.mark.parametrize("key", EXPLAIN_KEYS)
    def test_key_has_no_leading_digit_in_segments(self, key):
        for seg in key.split("."):
            assert seg and not seg[0].isdigit(), (
                f"Segment {seg!r} in key {key!r} starts with a digit. "
                f"Each segment must begin with a letter."
            )


class TestExplainKeysUnique:
    """No duplicate entries in the flat list."""

    def test_no_duplicate_keys(self):
        duplicates = {k for k in EXPLAIN_KEYS if EXPLAIN_KEYS.count(k) > 1}
        assert not duplicates, (
            f"Duplicate keys in EXPLAIN_KEYS: {duplicates}. "
            f"Each key appears at most once per group."
        )

    def test_aliases_do_not_collide_with_canonical(self):
        """An alias must NEVER map to itself or to a key that's already canonical."""
        for old, new in EXPLAIN_KEY_ALIASES.items():
            assert old != new, (
                f"Alias {old!r} → {new!r} maps to itself — broken entry."
            )
            assert old not in EXPLAIN_KEYS, (
                f"Alias source {old!r} appears as a canonical key. "
                f"Aliases must point AWAY from the canonical list."
            )


class TestExplainPrefixDiscipline:
    """Prefix vocabulary is finite and reflects the audit sections."""

    # The known set of prefixes. v0.7.0 audit baseline = 30 ; v0.8.0
    # drift batch added the 15 prefixes whose WARN/ALERT findings were
    # silently uncovered by --explain pre-backfill (see DOCUMENTS/SNAPSHOT
    # and tests/test_explain_coverage.py for the backfill rationale).
    # New additions to this set require explicit thought — DO NOT silently
    # widen by adding here without updating the EXPLAIN_KEYS audit in
    # DOCUMENTS/README_TECH.md.
    KNOWN_PREFIXES = frozenset({
        "kubernetes",          # v0.25.0 — the Kubernetes node section
        # v0.17.0 — the Raspberry Pi section. Its two deduction-carrying
        # findings are about the FAT boot partition and the historical
        # default account; the rest of the section stays INFO.
        "raspberry_pi",
        "cloud_context",       # v0.15.4 "teeth" — world-readable user-data
        "socket_units",        # v0.15.4 "teeth" — orphan socket on a network address
        "container_security",  # v0.15.4 "teeth" — privileged / CAP_SYS_ADMIN / seccomp
        "plugin",           # v0.15.4 — plugin.sandbox.* runner failures
        # v0.7.0 baseline (30)
        "ssh", "clamav", "samba", "file_perms", "updates", "hardening",
        "kernel_modules", "firewall_rules", "ipv6", "password_policy",
        "user_accounts", "cron", "services_health", "disk", "memory",
        "auditd", "secure_boot", "file_integrity", "virt", "auth_log",
        "umask", "prerequisites", "firewall", "ssl_certs",
        "systemd_timers", "firmware", "docker_hardening", "kernel_hardening",
        "suid_audit", "risk",
        # v0.8.0 drift batch additions (15)
        "firewall_iptables", "mac_policy", "firewall_drivers", "docker",
        "services", "rootkit", "ports", "ntp", "fail2ban", "ddns",
        "log_rotation", "logs", "smtp", "backup", "network_context",
        # v0.21.0 additions
        "grub", "cups", "mount_hardening", "faillock", "disk_encryption",
        "polkit",
        # v0.22.0 additions — root PATH hardening (suid_audit already known)
        "root_path",
        # v0.24.0 — file capabilities (the privilege with no SUID bit)
        "file_capabilities",
        "cpu_security",
        "package_authenticity",
        "crypto_policy",
    })

    @pytest.mark.parametrize("key", EXPLAIN_KEYS)
    def test_key_prefix_is_known(self, key):
        prefix = key.split(".", 1)[0]
        assert prefix in self.KNOWN_PREFIXES, (
            f"Key {key!r} uses unknown prefix {prefix!r}. "
            f"If this prefix is intentional, add it to "
            f"TestExplainPrefixDiscipline.KNOWN_PREFIXES and document "
            f"in DOCUMENTS/README_TECH.md → EXPLAIN_KEYS audit."
        )

    def test_no_unused_prefix_in_known_set(self):
        """KNOWN_PREFIXES must not drift away from actual usage either."""
        used = {k.split(".", 1)[0] for k in EXPLAIN_KEYS}
        unused = self.KNOWN_PREFIXES - used
        assert not unused, (
            f"Prefixes declared in KNOWN_PREFIXES but no longer used by any "
            f"key in EXPLAIN_KEYS: {unused}. Remove them from KNOWN_PREFIXES "
            f"to keep the invariant tight."
        )


class TestFilePermsMultiSegmentNormalisation:
    """The single multi-segment exception is handled by normalize_key."""

    def test_normalize_strips_middle_path_segments(self):
        # Real example from production checks/file_perms.py
        assert normalize_key("file_perms.shadow.world_writable") == "file_perms.world_writable"
        assert normalize_key("file_perms.a.b.c.world_writable") == "file_perms.world_writable"

    def test_normalize_preserves_canonical_keys(self):
        for key in EXPLAIN_KEYS:
            # Canonical keys map to themselves
            assert normalize_key(key) == key, (
                f"Canonical key {key!r} normalised to {normalize_key(key)!r} — "
                f"normalize_key should be idempotent on canonical keys."
            )

    def test_normalize_resolves_aliases(self):
        for old, new in EXPLAIN_KEY_ALIASES.items():
            assert normalize_key(old) == new, (
                f"Alias {old!r} did not resolve to {new!r} (got {normalize_key(old)!r})."
            )


class TestExplainAuditInvariants:
    """Top-level expectations from the v0.7.0 Step 5 audit, pinned as
    regression guards."""

    def test_total_keys_match_audit_count(self):
        """v0.7.0 baseline = 117. v0.8.0 drift batch backfilled 51 missing
        WARN/ALERT findings → 168, then 169. v0.15.4 added the 12
        plugin.sandbox.* entries → 181, then the 3 container_security keys the
        teeth promoted from INFO to WARN → 184: they were the last WARN keys a user
        could meet in a report and not look up. v0.15.4 added two more with the
        cloud and socket teeth → 186, and v0.15.5 one with
        firewall_iptables.nft_no_input_filter → 187, which splits "no firewall
        backend" from "a backend that filters nothing". Drifts beyond require a
        doc update in DOCUMENTS/README_TECH.md → EXPLAIN_KEYS audit."""
        # v0.17.0 → 189: the Raspberry Pi section's two deduction-carrying
        # findings (userconf.txt left on the FAT boot partition, the
        # distribution's default account able to log in).
        # v0.18.0 → 190: suid_audit.unowned_suid, which separates a SUID binary
        # the distribution ships from one no package owns — Kali carries
        # fifteen of the first kind, and the second is what an operator needs
        # woken for.
        # v0.18.0 → 191: services.state.inactive_enabled — the one state in
        # the enum that rendered nothing, found on Alpine by stopping sshd.
        # v0.18.1 → 193: raspberry_pi.seed_password and seed_wifi_key — trixie
        # provisions through cloud-init, and on a real Pi Zero W its seed held
        # the sudo account's current hash and the Wi-Fi PSK while BOB said OK.
        # v0.18.1 → 194: mac_policy.apparmor_off_in_kernel — AppArmor built in
        # and disabled at boot, which aa-status reports as "module is loaded".
        # v0.21.0 → 200: grub.cfg_perms, cups.listen_exposed,
        # mount_hardening.options_missing, faillock.not_configured,
        # disk_encryption.root_unencrypted, polkit.rule_writable.
        # v0.21.1 → 205: five backfilled --explain entries.
        # v0.21.3 → 206: file_perms.doas_nopass_all (doas audit, Alpine/OpenBSD).
        # v0.22.0 → 208: suid_audit.writable_suid (group/other-writable set-id
        # binary = local root) and root_path.dangerous (unsafe root PATH).
        # v0.24.0 → 210: hardening.protected_fifos_disabled and
        # protected_regular_disabled (completes the fs.protected_* family);
        # → 211: password_policy.weak_hash (MD5/DES/bigcrypt hashing);
        # → 215: file_capabilities.root_equivalent, user_accounts.su_unrestricted,
        # home_unsafe, netrc_exposed; → 216: cpu_security.vulnerable;
        # → 218: package_authenticity.disabled, crypto_policy.legacy.
        # → 219: firewall.firewalld_policy_open (v0.24.2).
        # → 220: fail2ban.ssh_jail_blind (v0.24.4).
        # → 221: clamav.socket_open_to_all (v0.25.0).
        # → 225: kubernetes.privileged_pod, host_mount, kubelet_anonymous,
        # kubelet_readonly_port (v0.25.0).
        # → 226: disk_encryption.data_unencrypted (v0.25.0).
        # → 227: logs.port_scan_public (v0.27.0).
        # → 228: file_perms.nopass_root_equivalent (v0.27.0).
        # → 229: ipv6.netfilter_v6_open (v0.27.0).
        # → 230: root_path.world_writable (v0.27.0).
        # → 234: kubernetes.apiserver_anonymous, apiserver_always_allow,
        # cluster_admin_broad, runtime_socket_open (v0.28.0, the cluster
        # beyond the node, measured on MicroK8s 1.35.6).
        # → 235: ports.uncovered_netfilter_open (v0.28.0, lot 4 scoring: a
        # listener the PARTIAL raw ruleset reaches by default is scored).
        # → 236: kernel_modules.usb_storage (v0.31.1: a storage driver, not a
        # filesystem module — its own finding).
        # → 237: ssh.host_key_rsa_weak (v0.32.0: an RSA host key below
        # 2048 bits is scored, as a user's key below 2048 has been).
        # → 238: docker_hardening.docker_group_root (v0.34.0: the docker group
        # grants root-level privileges, Docker's documentation).
        # → 239: docker_hardening.lxd_group_root (v0.35.0).
        # → 241: firewall_drivers.ip6_forward_enabled, docker_hardening.incus_admin_group_root (v0.36.0).
        # → 242: cups.location_open_exposed (v0.56.0, B-112: a <Location> open to all with no auth).
        assert len(EXPLAIN_KEYS) == 242, (
            f"EXPLAIN_KEYS length drifted from the v0.8.0 baseline 168 "
            f"to {len(EXPLAIN_KEYS)}. If intentional, update the audit "
            f"document and bump the constant in this test."
        )

    def test_prefix_count_does_not_drift_silently(self):
        """v0.7.0 baseline = 30 distinct prefixes ; v0.8.0 drift batch
        added 15 (iptables_nft, mac_policy, firewall_stack, docker, services,
        rootkit, ports, ntp, fail2ban, ddns, log_rotation, logs, smtp,
        backup, network_context) → 45. Further drift requires updating
        KNOWN_PREFIXES + the audit doc."""
        prefixes = {k.split(".", 1)[0] for k in EXPLAIN_KEYS}
        # v0.17.0 → 50: raspberry_pi.
        # v0.21.0 → 56: grub, cups, mount_hardening, faillock, disk_encryption,
        # polkit.
        # v0.22.0 → 57: root_path (suid_audit.writable_suid reuses an existing prefix).
        # v0.24.0 → 61: file_capabilities, cpu_security, package_authenticity,
        # crypto_policy.
        # v0.25.0 → 62: kubernetes.
        assert len(prefixes) == 62, (
            f"Prefix count drifted from v0.8.0 baseline 45 to "
            f"{len(prefixes)}. Update KNOWN_PREFIXES + audit doc."
        )
