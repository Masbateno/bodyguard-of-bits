# BOB — Project snapshot

> **Purpose.** A single-page bird's-eye view of the codebase, designed to be loaded once before a refactor pass or an audit so you don't have to re-discover the structure module by module. **Line counts** outside the history blockquotes are regenerated from the source by `scripts/regen_loc.py` (last run 2026-10-16 on the 0.25.1 work tree); counters are checked by the documentation guards (`tests/test_v0170_doc_counters_sweep.py`, `tests/test_v0211_live_count_claims.py`, `tests/test_v0180_snapshot_maps_every_module.py`), which read a line that names a release as dated and skip it — so a figure on such a line is only as current as its last manual check (all of them were rechecked on 2026-10-16). Tables that say *recomputed at …* are dated by that note. The history blockquotes below describe each release as it shipped. Conventions and contracts are observable in the code, not aspirational.

> **Snapshot history.** v0.4.6 → v0.6.0 drift, in one paragraph: the v0.5.x branch ran a deep-audit campaign on 25 modules + ~25 spot-checks (4 phases of refactor v0.5.0–v0.5.4, then 4 hardening releases v0.5.5–v0.5.8), introduced `CheckResult.{warn,alert}_with_deduction` helpers (~120 call sites migrated, net −519 LoC across `bob/checks/*.py`), unified private-IP detection to `sysinfo._is_private_or_loopback_ipv4/_ipv6`, added the `_atomic_write(path, content, mode=)` contract with explicit mode parameter, split `_BadDirective` / `_LEVEL_DISPATCH` declarative tables, and added AST-based locale parity tests. **v0.6.0** then landed two architectural splits: `bob/checks/ssh.py` (1296 L monolith) → `bob/checks/ssh/` package with 4 submodules, `bob/cron.py` (1204 L monolith) → `bob/cron/` package with 4 submodules — both contract-preserving via `__init__.py` re-exports. The `UFW_AUDIT_SHARE` legacy env var was removed (deprecation chain v0.4.2 → v0.5.4 → v0.6.0).
>
> **v0.6.0 → v0.7.4 drift, in one paragraph:** v0.6.1 extracted `bob/_atomic.py` as the single source of truth for atomic file writes (consolidates 5 duplicate sites + adds 3 missing ones) and uniformised `safe_input` EOFError handling. v0.6.2 was a packaging hotfix (wheels v0.6.0/v0.6.1 were missing `bob/checks/ssh/` and `bob/cron/`: `pyproject.toml` find-list was frozen since v0.4.x — fixed with glob `["bob*"]` + non-editable smoke install on CI). v0.7.0 opened the next stable branch with three majors: T1 = posture escalation API (`set_posture` / `effective_level` / `posture_escalation` / `unpack_posture_escalation` / `set_posture_from_engine` — lifts displayed risk when firewall is structurally broken even though score is high), T2 = JSON schema v2 dispatch (`DEFAULT_SCHEMA_VERSION = "2"`, legacy `"1"` opt-in via `--json-v1`, frozen + audited EXPLAIN_KEYS surface), T3 = plugin sandbox (`bob/_sandbox.py` ~960 L SandboxRunner, Tier 2 restrictions, threat-model recadré post sub-agent audit: in-process sandbox is defence-in-depth not a security boundary, see `BOB_SANDBOX_LEGACY` trap door), plus 4 release-engineering CI guards (integration-first / smoke-after-commit / version-consistency / smoke-plugin). Then v0.7.1 (4I + 3M same-day hardening: webhook HTTPS-only + `BOB_WEBHOOK_ALLOW_INSECURE` env var, ignore-key canonical regex, fsync on `_atomic`), v0.7.2 (6/6 deferred minors + v0.6.x EOL: `tempfile.mkstemp` for tmp atomic collision, M-10 `_compute_posture_annotation` single helper, i18n on markdown_output.py + html_output.py), v0.7.3 (full deep-audit pass: 6I + 8M shipped — **BREAKING**: CSV column `section` → `nature` to match actual data, `set_posture_from_engine` helper extracted into scoring.py, M-5 report.py field labels i18n), v0.7.4 (4th hardening pass: `_VALUE_TAKING_OPTS` frozenset cli.py, services.py `_PRIVATE_ADDR` constant retired, sandbox WARN `key=` enrichment + threading hardening, M-7 `json_output` uses `engine.domain_scores` cache when populated). See `DOCUMENTS/CHANGELOG_FULL.md` for the full per-release breakdown.
>
> **v0.7.4 → v0.9.2 drift, in one paragraph:** **v0.8.0** = drift batch + framing + silent-feature-gap audit (closes v0.7.x): 11-item drift sweep + 8 silent-feature-gap tiers (T1 = +51 `--explain` entries opening 15 new prefixes, EXPLAIN_KEYS 117/30 → 168/45; T2 = services.json 32 → 38 with 6 modern services; T3 = `warn_with_deduction` backfill on 4 previously-flat findings; T9 = Markdown/HTML format parity for Finding.detail+note) + 2 framing actions (A1 = hypotheses footer in summary box, A2 = "what BOB is/is NOT" README+SECURITY section) + 5th CI guard `test_doc_version_consistency.py`. **v0.8.1** = 3 sub-agent audit passes (6/7/8) closing 26 gap tiers including T57 `--unignore`, T60 `_t_or_hardcoded` helper, T74 webhook URL credential redaction, **workstation alias removal (BREAKING)**. **v0.8.2** = conservative-bundle: bash completion v0.8.2 sync + `bob/_i18n_safe.py` consolidation + `--test-webhook` smoke + `--check=list` section descriptions + D-3 deprecation warning + locale linter. **v0.8.3** hotfix `UnboundLocalError` audit path (v0.8.2 shadowed `UserConfig` module import inside `main()`). **v0.8.4** = final v0.8.x: cleanup `is_unit_enabled` dead code (7-month monitoring) + new `DOCUMENTS/TUTORIAL{,_FR}.md` (269 L × 2). **v0.9.0** = BREAKING bundle closing the v0.7.0-deferred items: D-1 (7 section renames with fatal `_RENAMED_SECTIONS_V090` migration error: `cron_audit→cron`, `docker_audit→docker_hardening`, `services_state→services_health`, `ports_analysis→ports`, `rules→firewall_rules`, `iptables_nft→firewall_iptables`, `firewall_stack→firewall_drivers`) + D-2 (fusion `_SECTIONS` tuple with `_Section(name, always_on)`, back-compat derived views) + D-3 (removal of `EXPLAIN_KEY_ALIASES` source-side drift fix) + TD-1 (removal of `BOB_SANDBOX_LEGACY=1` trap door) + F-3 (removal of `--json-v1` legacy schema) + F-2 (NEW `--diff [PATH]` cross-machine compare with `AuditBaseline.hostname` + `BaselineLoadError`) + bash completion `cur="="` companion fix. **v0.9.1** hotfix F-3 message UX (`i18n.t()` pre-init bracketed-fallback — fixed by inlining EN string + 2 ast guard tests). **v0.9.2** closes 2 v0.9.1 deferred items: `BaselineLoadError` i18n (4 new `compare.baseline_load.*` locale keys via `t_or_hardcoded`) + cross-version baseline migration shim (new `bob/_v090_renames.py::SECTION_RENAMES_V090` + `remap_finding_key` helper extracted to break circular import + wired into `load_baseline` to remap legacy finding keys at load, killing the "resolved+new" diff noise observed on Ubuntu 26.04 during the v0.9.0 field test). Test count: 5466 (v0.7.0) → 5521 (v0.7.4) → 6008 (v0.8.0) → 6198 (v0.8.1) → 6244 (v0.8.2) → 6246 (v0.8.3/0.8.4) → 6210 (v0.9.0, net −36) → 6212 (v0.9.1) → 6242 (v0.9.2) → 6242 (v0.10.0, no behaviour change) → 6261 (v0.10.1) → 6268 (v0.10.2).
>
> **v0.10.x branch (this snapshot).** **v0.10.0** was a **preparation release** that opened the v0.10.x branch with the D-4 migration shim foundation (`bob/_v100_subcheck_renames.py` + `ScoreEngine.apply` ignore.yml back-compat wiring — legacy v0.9.x entries continue to suppress findings via `fnmatch` glob match against `SUBCHECK_RENAMES_V100`). The actual D-4 sub-check splits (8 ranked candidates per sub-agent audit) and the F-1 parallel-check refactor (Option B per F-1 thread-safety audit: Phase 0 sequential firewall/ports/network_context + Phase 1 `ThreadPoolExecutor` snapshot+check fan-out + Phase 2 sequential merge in canonical `_SECTIONS` order) were intentionally deferred — both audits ran by sub-agents on 2026-06-08 with concrete file:line citations + effort estimates (~20 h D-4, ~6-8 h F-1). **v0.10.1** shipped only **D-4 Rank 1** through the conservative "gain × risque = STOP" filter: `ssh.x11_forwarding` split into server-side (`ssh.x11.forwarding.server`) + a NEW client-side `ForwardX11` detection (`ssh.x11.forwarding.client`), first live use of the `EXPLAIN_KEY_ALIASES` map (after v0.9.0 D-3 emptied it) and of the `SUBCHECK_RENAMES_V100` shim; EXPLAIN_KEYS 168 → 169. The other 7 D-4 ranks + F-1 stay deferred without user signal. **v0.10.2** (same-day after v0.10.1) shipped **I-1 only** from a deep hardening audit (4 findings, 1I + 3M): `set_posture_from_engine` (then at `bob/scoring.py:739`, today line 790) was still comparing against the retired `iptables_nft.input_accept` literal — the v0.9.0 D-1 rename had moved the canonical key to `firewall_iptables.input_accept`, so the iptables-only posture escalation had been **silently dead since v0.9.0** (3 majors), masked in practice by the `firewall_inactive` branch (UFW-active hosts with a legacy iptables ACCEPT passthrough silently regressed HIGH → LOW). Fix + a static AST-style guard (`tests/test_v0102_posture_iptables_key.py`) forbidding live comparisons against the legacy literal. **F-1 is now tranché DEFER indéfiniment — do not re-propose each cycle.**
>
> **v0.10.2 → v0.13.1 drift, in one paragraph (surgical refresh — all shipped).** **v0.11.0** = the planned BREAKING hygiene bundle: M-3 ssh client `Host`-scope semantics (forwarding directives inside a restricted `Host` block are now scope-aware → INFO without deduction, BREAKING), D-4 Rank 2–8 KILL (13 inert shim entries removed, behaviour-preserving), a CI literal-drift guard (generalises the v0.10.2 AST guard) + an 8-cell posture matrix test. **v0.11.1** = i18n template fix + `--test-webhook --offline` + 3 UX-audit fixes + a doc-accuracy pass (DOC-A→G). **v0.11.2** = i18n completeness (60 best-practice refs → locale-aware `get_cis_ref`). **v0.12.0** = BREAKING UX bundle: F1 headline cap to 9 on deduction + F2 per-severity symbol + F4 `--explain` exit-3 + fuzzy + F6 validate-before-root + F9 `alert_count`/`warning_count` **+ JSON schema v2 → v3**. **v0.12.1** = domain-display completeness (all 7 domains shown with reason) + naive/advanced audit fixes. **v0.12.2** = branch-closing deep-audit (0C/0I) + `_DOMAIN_SECTIONS` prefix→section fix + cron-name defence-in-depth. **v0.13.0** = first real scope growth (end of the internal-hardening cycle): two INFO-only runtime checks — `systemd_hardening` (systemd-analyze security of running services) + `container_security` (caps/seccomp/userns/rootfs via `/proc`, suppressed off-container); v0.12.x declared EOL. **v0.13.1 (this snapshot)** = additive runtime-context checks, INFO-only: `socket_units` (orphan/failed systemd sockets at the systemd × listening-sockets intersection) + `cloud_context` (host-side cloud exposure — IMDS-on-link / world-readable user-data, suppressed off-cloud, conservative detection: DMI provider or cloud-init + on-link IMDS, strictly no cloud API) + `ddns` + `ssh` robustness fixes (`_config_present()` / guarded `~/.ssh` probe degrade an unreadable `/root` path under userns instead of crashing or leaking — the latter surfaced by the v0.13.1 live field test). **v0.13.2 (this snapshot, same-day)** = finding-command safety/coherence patch from a sub-agent semantic-coherence pass: docker `userns_not_configured` remediation no longer overwrites `daemon.json` (create-if-absent only); kernel `apt purge` re-typed `check`→`fix` (renders under "What to do? →", not "Verify:"); invalid `cmd_type="action"`→`fix`; + a contract guard in `CheckResult.add_finding` rejecting any `cmd_type` outside `("fix","check")`. The **teeth** — operator-choice deductions (privileged container, nftables scoring parity) — are reserved for the planned **v0.14.0** BREAKING bundle (do not open without user signal; see `project_v0140_backlog.md`). Test count: 6268 (v0.10.2) → 6336 (v0.11.0) → 6362 (v0.11.1) → 6381 (v0.11.2) → 6401 (v0.12.0) → 6437 (v0.12.1) → 6442 (v0.12.2) → 6461 (v0.13.0) → 6504 (v0.13.1) → 6511 (v0.13.2) → 6533 (v0.13.3) → 6545 (v0.13.4) → 6590 (v0.14.0) → **6719 (v0.14.1)**. Counters: filterable sections 34 → **38**, check modules 43 → **47**, EXPLAIN_KEYS unchanged at **169/45** (the four new sections are INFO-only), services.json **38**, **~34.3 kLoC**.
>
> **v0.13.3 (this snapshot).** Hardening patch, additive and non-BREAKING — no score, output field or exit code changed. Five items, all self-audit rather than user report. **(1) Logging** — the package never configured logging, so all ~45 `logger.warning`/`logger.error` sites fell through Python's *lastResort* handler onto stderr, bypassing `--quiet`, skipping i18n, and doubling the `--profile=typo` message. `bob/__init__.py` now installs a `NullHandler` on the `bob` logger (kills lastResort, keeps propagation — `caplog` and downstream handlers verified unaffected) plus an opt-in `BOB_DEBUG=1` real handler, deliberately placed in `__init__.py` because `i18n.py`/`registry.py` call `resolve_share_dir()` at import time. **(2) Filtered-run performance** — snapshots were built at the `_sec` call site, i.e. *before* `_section_enabled`, so `--check`/`--skip`/profile filtering saved nothing. `_sec` now also accepts a factory unwrapped after the gate and before `skip_if`; the 5 costliest snapshots (`updates`, `services_health`, `socket_units`, `systemd_hardening`, `disk`) converted → **`--check=ssh` 5.40 s → 2.57 s**, full audit unchanged, structural finding signature `(key, level, nature)` proven identical across 4 filter combos. `hardening_snapshot` + `ipv6_snapshot` **must stay eager** — they feed the `--json-full` `sysctl` block via `ChecksResult`. 29 sites deferred (planned for v0.13.4 at the time; actually closed in v0.14.1, when the fault barrier made lazy collection a correctness requirement rather than a performance one — see the v0.14.1 entry below). **(3) `NO_COLOR`** honoured in `output.init()` (spec semantics; strictly additive). The TTY auto-detection `supports_color()` was written for stays BREAKING → v0.14.0 with `FORCE_COLOR`. **(4) Doc-counter drift** — five counters stale, one by six minors (correlation rules 5→**6**, explain keys 116→**169**, groups 29→**45** prefixes, runner sections 29→**38+10**, locale keys 1401→**2008**); fixed in README_TECH + README_DEV (EN+FR) and pinned by a new counter-drift guard that skips lines narrating past releases. **(5) Lint** — new `.ruff.toml` + CI job `ruff check bob/` at **zero**, correctness-only (`E9`/`F`/`B`, no style rules), scoped to `bob/` (tests carry ~140 churn findings); `B904`/`B905` documented as deferred, not waived. Three `_run` imports removed as "unused" were **restored** — they are `monkeypatch.setattr` seams, caught by the suite, now annotated.
>
> **v0.13.4 (this snapshot).** Documentation accuracy pass — factual corrections only, no audit behaviour change (one `--help` addition aside). A machine audit of the whole corpus (19 public markdown files, 3 man pages) against the code found **7 defects, 2 of them introduced by v0.13.3** (which updated only this header and the changelog, not the document bodies). **(1) `SECURITY_FR.md` "Plugin checks" was factually inverted**, not merely abridged (83 words vs 562 EN): it claimed plugins are **NOT** sandboxed and referenced "la ligne 0.6.x" — the sandbox shipped in **v0.7.0**, so the French security policy contradicted reality for seven minors, and the entire threat model (defence-in-depth ≠ security boundary, PEP 416, AppArmor is the real boundary, code-review your plugins) existed only in English. Fully translated, 15% → 121%. **(2) Five working CLI flags absent from `--help`**: `--json`, `--json-full`, `--html`, `--output=FORMAT`, `--no-colour`. **(3) 29 broken/leaked markdown links** — 17 `](bob/…)` instead of `](../bob/…)` in `CHANGELOG_FULL.md` (FR twin had zero, hence invisible to symmetry), 8 pointing at Claude's internal memory store, 4 stale targets. **(4) This document contradicted itself** on `NO_COLOR` (header vs line 633) — resolved, with the still-unwired TTY auto-detection stated explicitly. **(5) `BOB_DEBUG`** documented as traceback-only in SECURITY EN+FR despite v0.13.3 adding the logging handler. **(6)** `README_DEV{,_FR}` missing the four v0.13.x check modules. **(7)** `--english` absent from README_TECH + man. **Three guards** (`tests/test_v0134_docs_accuracy.py`): link resolution, **per-section** EN/FR word ratio ≥ 55% (a whole-file ratio misses defect 1 — `SECURITY_FR.md` was at 92% overall), and CLI-surface coverage both ways. **Verified healthy, do not re-audit:** 5 of 6 doc pairs at 106–113% EN/FR ratio, `CHANGELOG_FULL` carrying all 65 releases in both locales, `README_DEV`'s module inventory otherwise complete (it is organised by *filename*, which is correct — the v0.9.0 D-1 renames are section names, an internal surface).
>
> **v0.14.0 (this snapshot).** BREAKING contract-fix bundle. The **teeth stay deferred** — calibrating a privileged-container or nftables deduction needs a real container and a real cloud instance, neither available; the backlog rule is *ne pas deviner*. **(1) The audit profile reached only 2 of the 14 `engine.apply()` paths.** Callers had to invoke `apply_profile()` themselves; only `_sec` and the plugin path did, so the 12 hand-rolled always-on sections never applied it and **8 shipped desktop/workstation overrides were inert** (`ddns.warn`, `services.exposed.avahi`, `services.exposure.open_local`, `firewall_drivers.ip_forward_enabled`). Because `warning_count` counts by *level* and maps to `EXIT_WARNINGS`, a LAN host with Samba behind a UFW rule — the recommended setup — could never return **exit 0**, a documented stable-API value. `ScoreEngine` now carries `profile=` and applies it inside `apply()`, the single choke point; repeating the call per site was rejected as the design that drifted. Live: desktop/workstation warn 4 → 2, server 13 → 13, score unchanged. **The full suite passed before the fix too** — `apply_profile` was tested only in isolation, never its wiring. **(2) Colour is auto-detected**: `--no-color` → `NO_COLOR` → `FORCE_COLOR` (new) → `isatty()`. `supports_color()` existed all along, called from nowhere. `print_help` hardcoded `\033[1m` and now obeys the same decision. **(3)** the ambiguous `NO_COLOR=` help wording, **(4)** B904/B905 — `.ruff.toml` ignores nothing now, **(5)** 8 wrong weekdays in the debian/rpm changelogs. **+43 guards**, all mutation-tested; the profile ones are behavioural, not structural, because the old design was "correct" at every site that remembered.
>
> **v0.14.0 — validation limits and two open findings.** A second validation pass covered the interaction paths the first had missed (profile `skip`, downgrade-drops-deduction, profile × ignore ordering, `--watch` iterations, plugin findings, machine-output purity on TTY and pipe, `--breakdown` colour) and found **no defect**. Regression vs v0.13.4 is surgical: `server` byte-identical, and on the other three profiles the only key whose (key, level, nature) changes is `services.exposure.open_local` (`container` inherits it via `extends = desktop`). **Not validated, do not read as validated:** cloud *runtime* findings (`cloud_context.imds_reachable`, world-readable user-data) have never fired — only DMI provider detection was exercised, through fixtures authored for the test, so it proves the matcher works *given* those values, not that Hetzner/Linode/Alibaba publish them; three of the four resurrected overrides (`ddns.warn`, `services.exposed.avahi`, `firewall_drivers.ip_forward_enabled`) are covered by targeted tests against the real `.conf` files (8/8, no skip) but this host emits none of them, so only `open_local` was seen live; `docker` / `docker_hardening` remain unexercised because the field-test runtime is **podman** (chosen deliberately — Docker would add a daemon, iptables rules and a bridge, altering the host posture used as the comparison baseline). **Two findings recorded, not fixed:** (1) `container_security.privileged` is *defined* as "CAP_SYS_ADMIN present" (`container_security.py:75`) and its detail says so correctly, but its **headline claims "full Linux capability set available"** — false for `--cap-add SYS_ADMIN` (measured cap_bnd 2149844475 vs 2199023255551 for a real privileged container, seccomp still enforcing). The backlog lists `privileged` and `CAP_SYS_ADMIN` as distinct conditions while the code conflates them, so a deduction keyed on `privileged` as computed today would punish a FUSE-scoped container as hard as a fully privileged one — **fix the semantics before adding the teeth**. (2) **nftables scoring parity was never actually blocked**: the backlog filed it behind field-test hardware, but that blocker was containers and cloud instances; `nft` and `iptables-nft` are present on an ordinary workstation.
>
> **v0.14.1 (this snapshot).** Correctness patch, INFO-only surface. `container_security.privileged` was computed as `cap_bnd & (1 << CAP_SYS_ADMIN)` — literally "CAP_SYS_ADMIN present" — so `--cap-add SYS_ADMIN` (a targeted grant, seccomp still enforcing) was reported PRIVILEGED under the headline *"full Linux capability set available"*. Measured on podman: 2149844475 for the targeted grant vs **2199023255551** = `(1 << 41) - 1` for a real one (`cap_last_cap = 40`). `privileged` now means the **full** set, read from `/proc/sys/kernel/cap_last_cap` with a bounds-checked fallback; a lone CAP_SYS_ADMIN gets the new additive key `container_security.cap_sys_admin`. **This gates the v0.15.0 teeth** — the container deduction was to be keyed on `privileged`, which under the old semantics would have punished a FUSE-scoped container as hard as a fully privileged one. **Why it survived:** the tests set `privileged=` by hand and never derived it from a bounding set. The first draft of the new guards fell into the same trap — it reimplemented the mask logic in the test and passed when the buggy line was restored; rewritten to drive the real `from_system()`, now mutation-tested against both a reverted classification and a removed emission branch. Also: the v0.14.0 release surfaces were dated 28 Aug but it shipped on the 29th (publish workflow stamped `2026-08-29T16:46:08Z`) — corrected on the v0.14.0 surfaces only, v0.13.3/v0.13.4 genuinely shipped on the 28th. Also in v0.14.1, a **robustness batch** from a local stress campaign: `runner._sec` had no exception handling, so one failing check cost the operator the ENTIRE audit (exit 3, zero bytes of stdout) — reproduced with a latin-1 byte in an `/etc/passwd` GECOS field. A failing section is now degraded in place (`<section>.unavailable` INFO finding + new additive JSON field `degraded_sections`, no schema bump; exit codes deliberately unchanged), which required converting **29 eager `_sec` snapshot call sites to lazy factories** — closing the lazy-snapshot reliquat deferred since v0.13.3. The always-on firewall core stays deliberately unguarded: it is a data pipeline, not independent sections. Plus `UnicodeDecodeError` escaping 33 `except OSError` guards (it is a `ValueError`), `load_history` dying on a JSON-valid non-object line, `--lang` accepting an absolute path into `i18n.init()`, report files opened without `O_NOFOLLOW`, CSV formula injection, and the missing v0.7.3 M-4 dash guard on `--profile`/`--check`/`--skip`. A **second stress campaign** then attacked those fixes: the barrier could be defeated from inside its own handler (rendering outside the inner try — it now records first, renders best-effort); report writes had no error handling at all, so a full disk under `-d` cost the whole audit; `--ignore` silenced the score but not the terminal (`display_result` renders the raw `CheckResult`); terminal escape sequences from system-derived values reached the terminal, now sanitized in `Finding.__post_init__` — every construction path, plugin-supplied findings included; and unbounded reads on non-regular files (plugin symlinked to `/dev/zero` → OOM; `--diff=<fifo>` → **hung forever**) — the state-file half closed by the shared `_atomic.read_text_capped()`, the plugin half by an `is_file()` guard plus a bounded `fh.read(_MAX_PLUGIN_SIZE + 1)` in `plugin_checks.py`. A **third campaign** targeted what the tool reports: the active audit profile appeared only in the terminal despite changing severities and the exit code since v0.14.0 (now an additive `profile` field in JSON v3 + Markdown/HTML headers; CSV deliberately untouched), `-p NAME` silently persists as the operator's default (undocumented since v0.12.1, now in `--help` and both READMEs), and both READMEs documented `-d` as "French output". Verified clean: the entire i18n key space (966 literal + 637 runtime-built expansions resolve in both locales), scoring invariants over 6 000 random engine states, the profile loader against circular / deep / malformed / `/dev/zero` profiles, and JSON schema conformance over 16 payloads.
>
> **v0.15.x branch, through v0.15.4 (this snapshot).** Five releases of verdict
> accuracy, then the backlog. **v0.15.0–v0.15.2** closed "I could not look" reading
> as "nothing to see" at its root, and made all five claimed distributions actually
> work — `dpkg-query` alone had made every service read as NOT INSTALLED on four of
> them. **v0.15.3** restored `-r/--reconfigure`, parsed and dropped since v0.1.0;
> translated `--help`, byte-identical English under `--french` since v0.1.0; found
> `--diff` printing nothing at all since v0.3.0; and fixed a leap day that took out
> the whole UFW log section. **v0.15.4 emptied the backlog in one pass** — and with
> it the teeth that v0.14.0 above records as deferred. They are no longer deferred:
> container privileged −3 / CAP_SYS_ADMIN −2 / seccomp-off −1 (field-tested against
> four real podman containers), a non-loopback orphan socket −1, world-readable
> cloud user-data −2, and nftables scoring parity — which turned out to be a *false*
> deduction, `iifname` unread, penalising a correctly hardened host. IMDS-on-link
> without IMDSv2 was **dropped, not deferred**: enforcement is a property of the
> instance's metadata options and cannot be read host-side, so no bench would have
> unblocked it. BREAKING on a patch number, deliberately — see the versioning note
> at the top of the v0.15.4 changelog entry.

> **v0.15.5 (this snapshot).** A single campaign, five angles, all on one
> question: is what BOB says verifiable, and is it the reality? **(1) An absence
> of answer collapsed into an assertion** — seven instances, found with a blind
> audit run three ways: tool removed from PATH, tool present but stubbed to
> refuse, then existing files masked so reading them raises `PermissionError`.
> The sharpest was `package_installed()` answering None both for "absent" and
> for "no package manager to ask", which `firmware` turned into a deducted
> point. Fixed by a sentinel probe: each manager is asked for a package it
> necessarily owns — itself — and a negative is not trusted until the layer has
> produced a positive. **(2) Over-interpretation**, the mirror: `backup`
> deduced about *configuration* from a name on PATH (artefacts sat behind the
> binary gate, inverting the evidence hierarchy), and `logs` named a brute-force
> attack from packets the firewall had already dropped, counting packets where
> `tcp_syn_retries=6` produces six per attempt. The discriminator was already in
> every log line and had never been read: a retransmission reuses its source
> port. **(3) What the verdict is about** — the SSH findings are phrased as
> behaviour but read from a file sshd loads at start and on reload;
> `StateChangeTimestamp` is the only systemd property that follows a reload,
> established on a disposable user unit rather than assumed. **(4) Aggregation**
> — "All SUID binaries are known-safe" over a walk whose exit code was never
> read. **(5) Composed verdicts** — a qualification lived as a sibling entry in
> a flat list, so `correlation.py` built ALERTs from findings the same audit had
> just qualified; `Finding.qualified_by` now carries it, and `json_output` and
> `webhook` expose it additively.
>
> **Verified before release, not asserted.** A/B of `origin/main` against HEAD on
> the same host: **under privilege, zero difference** — score, deductions,
> findings and every level counter identical across 15 commits. Unprivileged,
> exactly one change, `suid_audit.ok` → `ok_partial`, which is the fix working.
> Bilingual read: no bracketed fallback, no unsubstituted placeholder. A v0.15.4
> baseline reads under v0.15.5 with no migration shim. Two guards had to be
> repaired mid-campaign because they reported confidence they had not earned —
> one asserted key names appeared in a source file and stayed green when the
> branch that printed them was deleted; the other counted `FAILED` and read an
> ERROR as the guard holding.

> **v0.16.0 (this snapshot).** What the score *means* when BOB cannot read part
> of the host. It is a sum over the checks that ran, and a check unable to read
> its input made deductions that are **unknown, not zero**: masking
> `/etc/ssh/sshd_config` removed four and moved the score from 7 to **8** — up,
> on a host BOB could see less of, while `degraded_sections` stayed empty
> (correctly: it is reserved for a section whose check *raised*). The number now
> renders as the ceiling it is, `≤ 8/10`; the risk level derived from it reads
> as a best case; the trend arrow is withheld while bounded; and a summary line
> names how many sections were not fully read — eight, unprivileged, on the
> development host. Deducting for unreadability was rejected: it penalises the
> operator for BOB's own privileges. `score` stays an integer in JSON;
> `score_is_upper_bound` and `unverified` are additive, and `--diff` no longer
> calls a finding resolved when its section was not re-evaluated.
>
> `logs.brute_found` is renamed to `logs.blocked_repeat_public`, joining the two
> siblings the v0.15.5 fix created, with `bob/_v0160_renames.py` keeping the old
> name working on all three surfaces that would otherwise break — baselines,
> `ignore.yml`, `--explain` — each with its own test, because each fails
> differently.
>
> **What the audit-report review found.** Six sinks render the score
> independently and the change had reached two: the archived report said
> `Score : 7/10` where the terminal said `≤ 7/10`, about the same audit. All six
> carry it now, and the guard — not the six edits — is the fix. It immediately
> found that **`--target` could be satisfied by a ceiling**, so a CI gate went
> green on an audit that could not read part of the host; a gate fails closed
> now. Separately, `bob -q -d` wrote a 440-line report with **no summary block
> at all**: `-q` is about stdout, `-d` is a file explicitly asked for, and this
> module's own rule already said so. Fixing that introduced the v0.8.3
> UnboundLocalError shape, caught by the tests and now by a static guard.
>
> **And a regression the whole suite missed.** `--format=html` crashed —
> `'>=' not supported between instances of 'str' and 'int'` — because the bound
> was applied by reassigning `score` to a string above a `_score_color(score)`
> that compares it against thresholds. 8144 tests were green: the HTML stub
> defaults the bound to False, so the bounded path was never rendered. It was
> found by running the binary. A source-presence check is not a rendering
> check, and the three format builders that had only one are now driven in both
> states.


---

## One-screen view

```
┌─────────────────────────────────────────────────────────────────────────┐
│  bob 0.58.0     ~101.6 kLoC Python · 0 runtime deps outside stdlib        │
│                 34991 unit tests · 33 doc files · 7+ distros field-tested │
└─────────────────────────────────────────────────────────────────────────┘

LAYER (top→bottom = imports flow down)

    bob/__main__.py  ← orchestrator (1489 L)
        │
        ├──► bob/cli.py             ← AuditConfig + parse_args() (1158 L)
        ├──► bob/runner.py          ← run_checks(), _sec closure (1396 L)
        ├──► bob/scoring.py         ← ScoreEngine + Finding + Deduction + posture API + v0.10.0 D-4 legacy-ignore shim + v0.10.2 I-1 firewall_iptables literal fix (1095 L)
        ├──► bob/domain_scores.py   ← per-domain averaging, 6 domains
        │                              (called AFTER run_checks via
        │                               apply_domain_score_override)
        ├──► bob/sysinfo.py         ← collect_system_info, network ctx
        └──► bob/{display,i18n,output,history,...}  (direct output-layer
                                                     imports — see grep
                                                     `^from bob\.` for
                                                     the full 33 deps)
             (bob/report.py is *not* a direct import of __main__ —
              accessed via runner.init_report's return value)

    bob/runner.py
        │
        ├──► bob/cli.py        (AuditConfig type hint)
        ├──► bob/config.py     (UserConfig)
        ├──► bob/profiles.py   (server/desktop/workstation/container + user)
        ├──► bob/scoring.py    (ScoreEngine + posture escalation API)
        └──► bob/checks/*.py   (66 check modules — ssh is a sub-package since v0.6.0)

    bob/checks/*.py  ← 66 check modules · Snapshot+check_xxx pattern
        │  > Note: section *names* are v0.9.0 D-1 canonical (`cron`, `docker_hardening`,
        │  > `services_health`, `ports`, `firewall_rules`, `firewall_iptables`, `firewall_drivers`).
        │  > The bob/checks/ *filenames* still use the legacy spellings (cron_audit.py,
        │  > docker_audit.py, services_state.py, ports.py, firewall.py, iptables_nftables.py,
        │  > firewall_stack.py) — internal API, not user-visible.
        │  ├ 57 filterable sections (--check / --skip) + 10 always-on = 67 sections
        │  │   across the 66 check modules (a module may register more than one section —
        │  │   e.g. firewall.py → firewall + firewall_rules + ufw_logging).
        │  └ Always-on (cannot be skipped): firewall, firewall_rules, ufw_logging,
        │      firewall_drivers, network_context, services, ports, ddns, docker,
        │      virtualization. The full per-section list is the Module index below.
        │
        ▼
    bob/display.py + bob/output.py + bob/panorama.py + bob/breakdown.py
        ← terminal rendering
    bob/json_output.py + html_output.py + csv_output.py + markdown_output.py + report_markdown.py
        ← export formatters
    bob/formatter.py + bob/i18n.py + bob/_i18n_safe.py + bob/locales/{en,fr}.json
        ← locale-independent reconstruction + i18n (6753 keys per language;
          _i18n_safe.py since v0.8.2 = shared make_fallback_t + t_or_hardcoded)

DATA (read-only at runtime, shipped in the package)

    bob/data/services.json        ← 39 services (id+ports+risk+detection)
    bob/data/cis_refs.json        ← 242 CIS references
    bob/data/ssh_directives.json  ← 71 SSH directives + recorded defaults (0.48.0; 9 more in 0.53.0)
    bob/data/profiles/*.conf      ← server/desktop/container/workstation
    bob/data/schemas/*.json       ← service / services-list / plugin-file (Draft 2020-12)
    bob/data/bob.bash-completion  ← shipped, installed via --install-completion

EXTERNAL CONTRACTS (frozen, do not break without major bump)

    schema_version = "3" only       ← JSON output top-level (v1 retired v0.9.0 F-3, v2 retired v0.12.0 F9)
    EXIT CODES 0/1/2/3/4            ← stable public API
    EXPLAIN_KEYS                    ← 242 keys / 62 prefixes; alias map emptied v0.9.0 D-3, first live alias v0.10.1 (ssh.x11)
    6 domain keys                   ← firewall_network, exposure_services, access_control, system_hardening, health_resilience, detection
    57 --check/--skip section names ← stable filter surface (filterable; D-1 renames v0.9.0)
    10 always-on section names      ← firewall/firewall_rules/ports/… (recognised by --check since v0.7.0 M-7)
    services.json schema v1         ← plugin contract for users
    CSV column = "nature" (BREAKING ← was "section" pre-v0.7.3; rename to match Finding.nature semantics)

INTERNAL CONTRACTS (load-bearing — do not re-introduce the legacy patterns)

    bob/_atomic.py::atomic_write    ← single source of truth, fsync(fd) + fsync(dir_fd) since v0.7.1
    bob/_atomic.py::read_text_capped ← v0.14.1 read side: regular files only, bounded
    bob/platform.py                 ← v0.17.0 what machine this is: uname -m, and the board
                                       name from /proc/device-tree (fallback /proc/cpuinfo).
                                       Answers "" rather than guessing — same contract as
                                       package_installed and read_pam_stack
    sysinfo._is_private_or_loopback_ipv4/_ipv6  ← single source of truth for private-IP detection
    bob/_tty.py::safe_input         ← single EOFError-swallowing wrapper around input()
    bob/_sandbox.py::SandboxRunner  ← single plugin execution path (Tier 2); trap door removed v0.9.0 TD-1
    bob/_i18n_safe.py               ← shared make_fallback_t + t_or_hardcoded helpers (v0.8.2)
    bob/_v090_renames.py            ← SECTION_RENAMES_V090 + remap_finding_key (v0.9.0 D-1 + v0.9.2 shim)
    bob/_v100_subcheck_renames.py   ← SUBCHECK_RENAMES_V100 + any_legacy_ignore_matches (v0.10.0 D-4 shim)
```

---

## Project structure (annotated)

```
bodyguard-of-bits/
├── bob/                       ← Python package (the tool)
│   ├── __init__.py            ← __version__ + NullHandler / BOB_DEBUG logging setup (v0.13.3, 31 L)
│   ├── __main__.py            ← orchestrator, 1489 L, 33 outgoing bob.* imports
│   ├── runner.py              ← run_checks(), 1396 L, _sec closure (57 filterable + 10 always-on sections via unified `_SECTIONS` tuple, v0.9.0 D-2)
│   ├── cli.py                 ← parse_args() + AuditConfig + _VALUE_TAKING_OPTS (v0.7.4) + --diff/--reset-baseline wiring (v0.9.0 F-2); --json-v1 retired (v0.9.0 F-3 — now hits CLIError with hardcoded EN fallback per v0.9.1) — 1158 L
│   ├── config.py              ← UserConfig, EmailStore, ~/.config/bob/
│   ├── profiles.py            ← audit profile loader (**4 built-in** + user); v0.8.1 BREAKING retired the *alias* — workstation is now first-class
│   ├── scoring.py             ← ScoreEngine, Finding, Deduction, FindingLevel, warn_with_deduction/alert_with_deduction (v0.5.x), set_posture/effective_level/posture_escalation/set_posture_from_engine (v0.7.0+); ScoreEngine.apply consults `any_legacy_ignore_matches` for v0.9.x ignore.yml back-compat (v0.10.0 D-4); `set_posture_from_engine` matches canonical `firewall_iptables.input_accept` (v0.10.2 I-1 — was stale `iptables_nft.*` literal dead since v0.9.0 D-1) — 1095 L
│   ├── domain_scores.py       ← 6-domain attribution, active set, capping
│   ├── annotations.py         ← **NEW 0.39.0** notes beside a -d report (`<report>.note`): a journal one action per line (add, edit, withdraw, purge), author by the kernel's login uid + SUDO_USER/DOAS_USER, root-owned 0640 in the report's group (a journal not owned by root is not BOB's), chained digests (tamper-evident, no signature), purge removes text and salt from every line, flock + bounded reopen; read by --manage-logs's preview (616 L)
│   ├── selection.py           ← **NEW 0.39.0** the one way a list of numbers is read (`all`, `3`, `1,3`, `2-5`, mixed): a number must be an entry, a range takes the entries there are; notes, plain-text reports, cron jobs, addresses (67 L)
│   ├── _atomic.py             ← **v0.6.1** single source atomic_write(path, content, mode=) with fsync(fd)+fsync(dir_fd) (v0.7.1 M-2), tempfile.mkstemp unique tmp (v0.7.2 M-7) + **v0.14.1** read_text_capped() — 196 L
│   ├── _privilege.py          ← **v0.25.0** `with_privilege(cmd)`: printed commands use `doas` where no `sudo` is installed (Alpine); **v0.45.1** (B-062) busybox's account and group commands where shadow's are missing
│   ├── _python_support.py     ← **v0.25.1** `DEPRECATED_PYTHON` + `deprecation_for()`: a Python version stays supported 6 months after its upstream end of life (3.10 → 2027-04-01), then is dropped by a BREAKING release; read by `--help` and the audit start
│   ├── _sandbox.py            ← **v0.7.0 T3** SandboxRunner (Tier 2) for plugin_checks; **BOB_SANDBOX_LEGACY trap door removed v0.9.0 TD-1**; threat-model recadré post-audit (defence-in-depth, not security boundary) — 1220 L
│   ├── _i18n_safe.py          ← **NEW v0.8.2** shared `make_fallback_t(labels)` factory + `t_or_hardcoded(key, fallback)` helper; consolidates the 4 pre-v0.8.2 private `_fallback_t` sites (config/webhook/markdown_output/html_output) into a single contract — 89 L
│   ├── _v090_renames.py       ← **NEW v0.9.2** `SECTION_RENAMES_V090` dict (7 D-1 renames) + `remap_finding_key()` shim; extracted from `bob/runner.py` to break the circular import with `bob/compare.py::load_baseline` (cross-version baseline migration) — 66 L
│   ├── _v100_subcheck_renames.py ← **v0.10.0** `SUBCHECK_RENAMES_V100` dict (**1** live entry since the v0.11.0 D-4 KILL removed the 13 inert ones) + `matches_legacy_ignore` / `any_legacy_ignore_matches` helpers; ignore.yml-only back-compat (NOT baseline diff — see module docstring) — 126 L
│   ├── _sysctl_apply.py       ← **NEW v0.18.0** `apply_sysctl(param, conf) -> SysctlResult`: the native `--fix --apply` path for the sysctl fixes (thirteen when it shipped, 19 keys now) — sets the value, persists exactly one line per key through `atomic_write`, then **reads it back** before claiming success; `parse_param()` refuses any key/value outside the kernel's shape since the value reaches argv — 145 L
│   ├── _fs.py                 ← **NEW v0.18.0** `strict_is_file` / `strict_is_symlink`: the ≤3.13 pathlib contract (ENOENT/ENOTDIR/EBADF/ELOOP → False, every other OSError raised) built on `stat()`, because from **Python 3.14** `Path.is_file()` answers False to a PermissionError — use wherever the exception *is* the answer — 65 L
│   ├── checks/                ← 66 check modules, see Module index below
│   │   ├── _awall.py          ← **NEW 0.26.0** `AwallStatus.from_system()` — awall installed, enabled policies (`awall list`), unreadable kept apart; read only where neither UFW nor firewalld is active (39 L)
│   │   ├── _docker_daemon.py  ← **NEW 0.35.0** the system Docker daemon as /proc shows it, without asking it: `socket_listener` (holders of a Unix socket and their uids), `system_dockerd_state` (running / socket-activated by PID 1 / stopped / unknown — a `docker ps` started a socket-activated dockerd, measured), `moby_containers`, `rootless_dockerd`, `containerd_elsewhere`; used by `docker`, `docker_audit`, `firewall_stack` — 234 L
│   │   ├── _firewalld.py      ← **NEW v0.20.2** `FirewalldStatus.from_system()` — `firewall-cmd` state/default-zone/services/ports, shared by `firewall`, `iptables_nftables`, `ports`, `ipv6` and `services` so a firewalld host (Fedora/RHEL/openSUSE) is not read as "wide open / UFW not installed" — 936 L
│   │   ├── _rootless_oci.py   ← **NEW 0.36.0** rootless containers examined from their OCI `config.json`: `rootless_containers` (a rootless dockerd's shims through `/proc/<pid>/cwd`, rootless podman's conmon through `/proc/<pid>/root` + `-b`; a `podman exec` session's conmon skipped), `read_config` (looked at through `O_PATH` before it is opened for reading — v0.38.0; no final symlink, regular file of the container's user, ≤ 1 MiB, the same inode reopened through `/proc/self/fd`), `shape` (privileged, CAP_SYS_ADMIN, host network/PID, host paths); used by `docker_audit` — 324 L
│   │   ├── _run.py            ← shared subprocess helper with _C_LOCALE_ENV (centrality anchor — see Dependency graph)
│   │   ├── _ufw.py            ← **v0.15.0** one parser for `ufw status numbered`, shared by `ports` and `services` — their two matchers disagreed, and `ALLOW IN 192.168.1.22` made port 22 look covered by a rule for port 80; `parse_rule`, `expand_port_spec`, `ranges_cover`, `read_app_profiles` — 642 L
│   │   └── ssh/               ← split package since v0.6.0 (was 1296 L monolith)
│   │       ├── __init__.py    ← public re-exports for backwards-compat (64 L)
│   │       ├── _directives.py ← _BadDirective table + _BAD_DIRECTIVES + _WEAK_CIPHERS/_WEAK_MACS/_WEAK_KEX sets (284 L)
│   │       ├── _snapshot.py   ← 5 dataclasses + SSHSnapshot + from_system (400 L)
│   │       ├── _parsers.py    ← pure parsers, key-type helpers, collect_host_keys (643 L)
│   │       ├── _probe.py      ← **NEW 0.41.0** asks `sshd -T -C` where a Match setting an earlier block may override applies: a witness connection shown, or "not proven" — never a reason to drop the setting
│   │       └── _subchecks.py  ← check_ssh entry point + per-area _check_* helpers, incl. v0.10.1 client-side ForwardX11 detection (973 L)
│   ├── cron/                  ← split package since v0.6.0 (was 1204 L monolith)
│   │   ├── __init__.py        ← public re-exports incl. datetime + _EMAIL_RE (114 L)
│   │   ├── _crontab.py        ← **NEW 0.26.0** BusyBox crond: BOB jobs as `# BEGIN/END BOB cron bob-<slug>` blocks of `/etc/crontabs/root`, then `root` to `cron.update` (108 L)
│   │   ├── _parse.py          ← CronEntry + parsing + listing + validators + MTA + constants (513 L)
│   │   ├── _io.py             ← atomic-write delegation (bob/_atomic.py) + build_script_content + apply_cron_* (233 L)
│   │   ├── _options.py        ← v0.16.1 the 3 closed audit dimensions a scheduled run carries (104 L)
│   │   ├── _mail.py           ← **NEW 0.53.0** (B-094, B-055 step 5) the scheduled audit mails its own report, once its exit code is known (70 L)
│   │   ├── _account.py        ← **NEW 0.53.0** (B-055 step 5) --install-cron's offer of the account bob-audit + --manage-cron's « runs as root » tag (91 L)
│   │   ├── _install.py        ← prompt_emails/prompt_email + plain wizard + run_install_cron (432 L)
│   │   └── _manage.py         ← edit_cron_email/schedule + plain wizard + run_manage_cron (449 L)
│   ├── tui/                   ← optional curses subpackage (v0.4.1 extraction)
│   │   ├── __init__.py
│   │   ├── _keys.py           ← v0.16.3 THE curses key contract: actions, footer, dispatch (696 L)
│   │   ├── _palette.py        ← v0.16.1 THE curses colour chart, single source for all 3 screens (176 L)
│   │   ├── _chrome.py         ← v0.16.3 THE bottom chrome: reserved context line + orange key banner (273 L)
│   │   ├── _help.py           ← **NEW 0.45.0** (B-059) `h` on every wizard screen: that screen's help, from `screen_help.<topic>` (44 L)
│   │   ├── cron.py            ← curses wizard for --install-cron / --manage-cron (1567 L)
│   │   ├── fixlog.py          ← **NEW 0.40.0** the journal of --fix --apply in --manage-logs: days → commands → one command (a: note, root only), r: lines cut (251 L)
│   │   ├── notepads.py            ← **NEW 0.45.0** (B-052) the notepads screen of `--manage-team`: a row per notepad with what you may do and what is wrong, Enter reads, `e` edits, `p` permissions or repair
│   │   ├── config.py              ← **NEW 0.45.0** (B-048) `bob --manage-config`: the four tools, a tool's files, a file with BOB's findings beside its lines, `e` edit, `d` delete a drop-in (apt/ssh), `c` copies (compare, restore), the reload proposed
│   │   ├── ssh_keys.py            ← **NEW 0.47.0** (B-069) the ssh entry of `--manage-config`: 1 Files, 2 Your keys (list d=delete, sheet n c p a d=retire), 3 Keys allowed into this account, 4 This host's keys (d deletes, root-served), 5 Directives (0.48.0)
│   ├── ssh_knowledge.py       ← **NEW 0.48.0** (B-070) the SSH directives' base: lookup, the lines read in sshd's (ssh's) order with each one's verdict (wins, no effect, adds, in its block, Match all, listed), the default measured now as the calling account (`sshd -T -f /dev/null` with a throwaway host key, `ssh -G -F /dev/null`), the value applied (`sshd -T`), a line checked alone (`sshd -t`, `ssh -G`; never Match/Host/Include), the recorded default as fallback
│   ├── ssh_assist.py          ← **NEW 0.48.0** (B-071) the assisted edit's engine, pure: the fields (server groups, client Host fields; the cryptographic lists never), the value typed checked, the text generated keeping every line the form does not know (a new directive before the first Match, a new Host block before Host *), what will win (the lines read again with the new text), what may cut the access (refused / asked apart)
│   ├── bash_knowledge.py      ← **NEW 0.50.0** (B-077) bash's settings base and its measure as the calling account: `bash --login -i -x -c` and `bash -i -x -c` (stdin closed, environment emptied, 10 s, the group killed), PS4 naming file:line — the values in bash's own words, the lines it ran in order (the last gives the value), the lines that did not run; a new shell started after a write (`starts`, `broken`, `new_words`)
│   ├── bash_assist.py         ← **NEW 0.50.0** (B-077) bash's assisted edit, pure: a value checked, the line written, the text generated (changed in place on the last standalone line, else added under BOB's mark; BOB's file with a bash-only block sh skips)
│   ├── apt_knowledge.py       ← **NEW 0.50.0** (B-078) APT's base and its measures as the calling account: apt.conf read in apt's order (`#include` followed), `apt-config dump` (the value applied, apt's own defaults), the source entries (one-line and deb822) beside what apt reads (`apt-get indextargets`), the pins (first match wins) beside `apt-cache policy`; the safety net after a write (`check_all`, `broken`, `new_words`)
│   ├── apt_assist.py          ← **NEW 0.50.0** (B-078) APT's assisted edit, pure: a setting checked and written in BOB's `/etc/apt/apt.conf.d/99bob`, a source entry switched off or on / its unsafe options taken out / its `signed-by` named where it is, a pin added, changed, taken out in `/etc/apt/preferences.d/00bob`
│   ├── samba_knowledge.py     ← **NEW 0.50.0** (B-079) Samba's base and its measure as the calling account: smb.conf read as Samba reads it (continuations, includes in place, the last line wins, synonyms, a share parameter in [global] reaching only the shares after it), `testparm -s -v` (a share's own value, else [global]'s), what a new text would change (`predict` on a copy, `changes`); testparm after a write (`check`, `broken`, `new_words`)
│   ├── audit_account.py       ← **NEW 0.53.0** (B-055 step 5) the system account bob-audit the scheduled audits run as: its state (why it does not fit), the decision (scheduled, root, no invoker), its creation measured on 8 distros, `rehome`
│   ├── account_create.py      ← **NEW 0.50.0** (B-064) an account made with the host's tool: Debian's name rule, the host's facts (useradd or busybox adduser, the home's mode from login.defs), the commands in order (`chmod 700` for an open home, `*` for a key, `passwd` last), the account read again
│   ├── secret.py              ← **NEW 0.50.0** (B-047) the secret notepad through pass: who holds it (masters, `secret`), the declared keys, the store `/var/lib/bob/secret` and its ACLs (root), the entries' recipients read from their packets (nothing decrypted), the pass commands and their environment, the editors measured (vim, nano)
│   ├── samba_assist.py        ← **NEW 0.50.0** (B-079) Samba's assisted edit, pure, in smb.conf itself: a value checked (never a global parameter in a share), changed in place or added at the end of its section ([global]'s first block), a share added at the end, a share removed with its comment
│   ├── cups_knowledge.py      ← **NEW 0.51.0** CUPS's base (11 directives of cupsd.conf and cups-files.conf), read as cupsd reads it: the top level only, the last line winning, `Listen`/`Port` line by line; its pure assisted edit (212 L)
│   ├── sysctl_knowledge.py    ← **NEW 0.51.0** the kernel's settings (22, sysctl): the files applied at boot in systemd-sysctl's order, the value now in /proc/sys, BOB's syntax check, the edit of `/etc/sysctl.d/99-hardening.conf` (288 L)
│   ├── modprobe_knowledge.py  ← **NEW 0.51.0** 11 modules kept out or not: modprobe.d read, each module's state (loaded, built in), the edit of `/etc/modprobe.d/bob-blacklist.conf` (166 L)
│   ├── kernels.py             ← **NEW 0.51.0** the kernels installed: release, packages, running, newest; removal never of the running one nor before the newest has booted, apt simulated first (233 L)
│   ├── grub_knowledge.py      ← **NEW 0.51.0** GRUB: /etc/default/grub(.d) read as sh reads it, never run (a block's line conditional, a command's value computed); the kernel's command line beside /proc/cmdline; BOB's superuser script, its pbkdf2 digest, the entry scripts and `--unrestricted` (565 L)
│   ├── nftables_knowledge.py  ← **NEW 0.59.0** (B-126 lot 1) the closed catalogue of nftables hardening rules (bob/data/nftables_rules.json): loopback, conntrack, ICMPv6 ND, input/forward drop policy; recognizers reused from the audit (iptables_nftables); `state()` present/absent/unknown (the audit→edit pont B-124 is wired in config_files.edit_targets)
│   ├── ufw_knowledge.py       ← **NEW 0.59.0** (B-126 lot 2) the closed catalogue of ufw actions (bob/data/ufw_rules.json): enable, deny incoming, logging; `read_status()` mirrors the audit's FirewallStatus, `state()` present/absent/unknown, `command()` (ufw CLI, keeping the SSH ports first) — the command surface comes later
│   ├── nftables_assist.py     ← **NEW 0.59.0** (B-126 lot 1) the pure assisted edit of /etc/nftables.conf: a rule inserted at the top of an existing base chain, an input drop policy that keeps the way in first (loopback, established, ICMPv6 ND, the SSH ports), no bootstrap of a missing chain, idempotent
│   ├── service_control.py     ← **NEW 0.51.0** (B-076) systemd's services as data: the views (installed, enabled/running, all), a unit's details, the commands offered, the timer before a stop of ssh or the network, the effect measured; **0.52.0** OpenRC (B-084) (1011 L)
│   ├── config_rollback.py     ← **NEW 0.48.0** (B-071) the timed rollback of an sshd file: root's state in `/var/lib/bob/rollback` (0600 in 0700), a systemd timer (`systemd-run --on-startup`, a deadline a `daemon-reload` does not move) or a process of its own session, kept = the state removed, fired = the former text back only into the file BOB wrote (same device + inode) while its text is still BOB's, then the reload; not armable = the former text back at once
│   │   ├── ssh_knowledge.py       ← **NEW 0.48.0** (B-070) the directives' index (entry 5 of the ssh menu) and a directive's panel: general knowledge, then what is measured on this host now; `i` in a file of sshd or ssh opens the panel of a line
│   │   ├── ssh_assist.py          ← **NEW 0.48.0** (B-071) `a` in an sshd or ssh file's view: the server's form by groups, the client's Host blocks and a block's form, the review (difference, what will win, what may cut the access), the keep-or-give-back screen after sshd's reload
│   │   ├── bash_knowledge.py      ← **NEW 0.50.0** (B-077) the bash menu (1 files, 2 settings), the settings measured at a login and in a terminal, a setting's panel; `i` in a bash file's view
│   │   ├── bash_assist.py         ← **NEW 0.50.0** (B-077) `a`: the file (~/.bashrc or /etc/profile.d/bob.sh), the form, the review, the write, the new shells (the former text back at once when one no longer starts), the values measured again
│   │   ├── apt_knowledge.py       ← **NEW 0.50.0** (B-078) the apt menu (1 files, 2 settings, 3 sources, 4 pins), each list and its panel (general knowledge, then measured); `i` in an apt file's view
│   │   ├── apt_assist.py          ← **NEW 0.50.0** (B-078) `a`: the settings form, an entry's form, the pins' forms, the review, the write, apt asked to read its files again (what it no longer reads: the former text back at once), the values measured again
│   │   ├── samba_knowledge.py     ← **NEW 0.50.0** (B-079) the samba menu (1 files, 2 [global], 3 shares), a section's parameters, the shares, a parameter's panel; `i` in a Samba file's view
│   │   ├── samba_assist.py        ← **NEW 0.50.0** (B-079) `a`: a section's form, a new share (n), a share removed (d), the review with what Samba will apply differently, the write, testparm again (the former text back at once when it no longer loads the files), the reload proposed
│   │   ├── cups_knowledge.py      ← **NEW 0.51.0** the CUPS menu (1 files, 2 directives), a directive's panel, `i` in a CUPS file (327 L)
│   │   ├── cups_assist.py         ← **NEW 0.51.0** `a`: CUPS's form, its review, the write checked by `cupsd -t`, the restart proposed (210 L)
│   │   ├── kernel_config.py       ← **NEW 0.51.0** the kernel menu (1 files, 2 settings, 3 modules, 4 kernels installed), panels, assisted edits, `sysctl --system` proposed and the values measured again (681 L)
│   │   ├── kernels.py             ← **NEW 0.51.0** the kernels installed, a kernel's panel, its removal through the person's own sudo or doas (185 L)
│   │   ├── grub_config.py         ← **NEW 0.51.0** the GRUB menu (1 files, 2 settings, 3 kernel command line, 4 superuser password), panels, the assisted edits, grub.cfg's making proposed (745 L)
│   │   ├── nftables_config.py     ← **NEW 0.59.0** (B-126 lot 1) `a` in an nftables script: the closed catalogue's rules with their state, a rule's sheet, `a` adds/reverts it in the file (checked by `nft -c`), the live apply only named (armed, lot 3)
│   │   ├── ufw_config.py          ← **NEW 0.59.0** (B-126 lot 2) the ufw screen (9th tool, no files): the catalogue's actions with their state (ufw status verbose), a sheet what/why/danger, the ufw command shown — never run here (live apply = lot 3)
│   │   ├── rollback_panel.py      ← **NEW 0.59.0** (B-126 lot 4) `keep_panel`: the one timed-rollback keep screen shared by sshd's reload, ufw's switch and apply, and nftables' live load (y keeps, n puts back now, Esc leaves armed) — the mechanism only, each caller hands in its own words
│   │   ├── services.py            ← **NEW 0.51.0** (B-076) `--manage-services` (F8): the views cycled by `v`, the selection `*`, a service's sheet and its buttons, each command asked; **0.52.0** F8's menu, OpenRC, the loading screen (768 L)
│   │   ├── pick.py                ← **NEW 0.50.0** what BOB can list, chosen in a list, never typed (user, 11 December 2026): the keys to allow (~/.ssh, the agent's), a new account's key, a closed value of the assisted forms, the line `i`/`a` opens, APT's signed-by keyring
│   │   ├── account_new.py         ← **NEW 0.50.0** (B-064) `+` on `--manage-team`'s team (and the last row of `n`'s list): the name, the access (password, SSH key, none), the commands shown whole, run through the person's sudo or doas, the account read again, offered to the team
│   │   ├── secret.py              ← **NEW 0.50.0** (B-047) the secret notepad's screen, first row of the notepads: Enter shows, e edits, n makes, d deletes, c re-encrypts (a master), m declares your key; pass on the person's terminal, as them, through sudo bob
│   │   ├── journals.py            ← **NEW 0.43.0** the journals in `--manage-logs` (landing screen's third choice), read-only
│   │   ├── switch.py              ← **NEW 0.44.0** (B-051) one curses session for every wizard: F2 team, F3 cron, F4 logs, F5 config, F6 explain, F7 audit (0.49.0), Ctrl+G a selector; switching replaces the wizard; refused screens said
│   │   └── team.py                ← **NEW 0.43.0** `--manage-team` on a full screen: landing (team, what is recorded, notepads, the masters and their mail — 0.45.0), members' attributes as boxes, the same code as `--team` / `--journals`
│   ├── display.py             ← terminal output helpers + _compute_posture_annotation single helper (v0.7.2 M-10), 1269 L
│   ├── output.py              ← low-level terminal primitives, 770 L
│   ├── panorama.py            ← services panorama table builder
│   ├── breakdown.py           ← --breakdown score computation transparency
│   ├── exposure.py            ← attack-surface table (compute_exposure)
│   ├── formatter.py           ← locale-independent reconstruction (v0.4.1)
│   ├── i18n.py                ← t(key, **vars), 6753 keys per locale (strict parity)
│   ├── locales/
│   │   ├── en.json            ← English translation keys
│   │   └── fr.json            ← French translation keys (strict parity)
│   ├── data/
│   │   ├── services.json      ← 39 known services (declarative registry)
│   │   ├── cis_refs.json      ← 242 CIS references
│   │   ├── ssh_directives.json ← **NEW 0.48.0** (B-070) 41 sshd and 21 ssh directives (kind, values, how lines combine, BOB's findings) + the defaults recorded on 11 distributions
│   │   ├── profiles/          ← server.conf, desktop.conf, workstation.conf, container.conf
│   │   ├── schemas/           ← 3 JSON Schemas (Draft 2020-12)
│   │   └── bob.bash-completion ← bash completion script
│   ├── explain.py             ← --explain TUI, EXPLAIN_KEYS (242 keys, 62 prefixes), v0.8.0 backfill of 51 WARN/ALERT gaps + v0.10.1 `ssh.x11.forwarding.client`; `EXPLAIN_KEY_ALIASES` dict emptied (v0.9.0 D-3 — drift fix at source) then first live entry v0.10.1 (ssh.x11 D-4 Rank 1 split migration path)
│   ├── cis_refs.py            ← lookup get_cis_ref() / get_cis_code()
│   ├── compare.py             ← AuditBaseline + AuditDelta + diff; **v0.9.0 F-2** added `AuditBaseline.hostname` + `BaselineLoadError` + `--diff [PATH]` strict-mode loader for cross-machine compare; **v0.9.2** wired `bob/_v090_renames.remap_finding_key` into `load_baseline` (kills "resolved+new" diff noise post-upgrade) + i18n on BaselineLoadError via `_i18n_safe.t_or_hardcoded` (4 new `compare.baseline_load.*` locale keys) — 946 L
│   ├── correlation.py         ← 6 compound-risk rules
│   ├── recurrence.py          ← consecutive-audit finding tracker
│   ├── history.py             ← --history sparkline, rotates at 1000 entries
│   ├── host_summary.py        ← **NEW 0.52.0** this host's summary beside `--bob-tui`'s menu: system and software, hardware, network, security, read as the caller without root (`Host` the seam, `collect`/`lines`, `NotRead` said with why)
│   ├── ignore.py              ← persistent ignore list; canonical key regex validation (v0.7.1 M-3); v0.10.0 D-4 back-compat handled in `scoring.py::ScoreEngine.apply`, not here
│   ├── fix_journal.py         ← **NEW 0.40.0** journal of --fix --apply (`/var/log/bob/fixes.journal`, root:adm 0640): one entry per command launched, written before it starts and completed after, notes added never edited, chained digests, `chattr +a`, a witness line to the system log per line
│   ├── fixlog.py              ← **NEW 0.40.0** the journal of --fix --apply in words: the verdict first, days, entries, one entry with what the system log recorded beside it, the lines cut; shared by the --manage-logs screens and `bob --fix-journal`
│   ├── fix_witness.py         ← **NEW 0.40.0** is the journal the one BOB wrote: chain, witness read back from journald (`_UID=0` only), append-only attribute, journald sealing → intact / unproven / tampered
│   ├── team.py                ← **NEW 0.43.0** team perimeters (B-045): `/etc/bob/team.conf` (root, 0644, written by BOB only), `gate()` before each action (nothing without a declaration; outside → asked, `-y` does not answer, written), `--team` commands
│   ├── shared_reports.py      ← **NEW 0.45.0** (B-055 step 3) with a team, the `-d` reports go to `/var/lib/bob/reports` (root:bob 2770, reports 0640)
│   ├── _collector.py          ← **NEW 0.45.0** (B-055 step 2) `sudo bob` splits: root no longer runs the audit — it keeps the collection, by name, from a closed list (75 operations), and 7 checked operations (6 writes, 1 reading of sudo or doas rules); the audit runs as the account behind sudo or doas
│   ├── notepads.py            ← **NEW 0.45.0** (B-052) the team's notepads: POSIX ACLs in the kernel's format, effective rights, setup/rights/repair/team sync (root), read and edit as the calling account
│   ├── team_journal.py        ← **NEW 0.43.0** the team journal, one of bob/journals.py's (never switched off)
│   ├── team_mail.py           ← **NEW 0.45.0** (B-045, B-049) the masters mailed: at an attempt (written by root), the daily summary, late summaries and their reasons, the systemd timer / cron fallback
│   ├── mail_probe.py          ← **NEW 0.45.0** a test message wherever BOB mails (`e` in --manage-cron's and --manage-team's address screens, the text menus): --test-email's checks, the answer said as it is
│   ├── config_files.py        ← **NEW 0.45.0** (B-048) the configuration files BOB audits: files per tool (Include followed), validation on a copy (sshd -t, bash -n, apt indextargets, testparm and its warnings), atomic install keeping owner/mode/SELinux/ACL, copies, restore, the reload proposed
│   ├── ssh_keys.py            ← **NEW 0.47.0** (B-069) the account's SSH keys: read (type, size, SHA256 fingerprint from the public part or the clear part of an OpenSSH private key, passphrase, files' dates by statx, where each serves: IdentityFile, ssh's default names, the agent, authorized_keys), made by ssh-keygen on the terminal (never -N), BOB's register `~/.config/bob/ssh_keys.json`, comment/passphrase/agent/retire (moved to `~/.ssh/retired/<day>/`), delete (`delete()`, a restorable copy kept first, `_forget` drops the register line), `authorized_keys` lines (options parsed, added, removed through `config_files.write_own`), the host's keys read and deleted (root-served, a restorable copy kept)
│   ├── _columns.py            ← **NEW 0.50.0** rows of fields in columns (`lay_out`, `laid`, `table`), each value in the colour of the audit's verdict; used by the screens and the text outputs
│   ├── _names.py              ← **NEW 0.43.0** account names marked in text (SO/SI), drawn in their colour by the shared screen drawer, stripped from every text output
│   ├── journals.py            ← **NEW 0.43.0** one journal per domain (team, cron, admin) on `fix_journal._append`; `record(category, …)` whoever acts; `--journals` (what is recorded, `/etc/bob/journals.conf`)
│   ├── team_wizard.py         ← **NEW 0.43.0** `--manage-team`: a numbered menu over the `--team` / `--journals` code
│   ├── fixes.py               ← --fix interactive remediation UI
│   ├── manage_logs.py         ← --manage-logs curses TUI (2091 L)
│   ├── completion.py          ← --install-completion installer; bash completion sync to v0.8.2 + `cur="="` companion fix (v0.9.0)
│   ├── webhook.py             ← --webhook generic + Slack; HTTPS-only + BOB_WEBHOOK_ALLOW_INSECURE env var (v0.7.1 I-4); webhook URL credential redaction (v0.8.1 T74) — 560 L
│   ├── watch.py               ← --watch=N live monitoring; watch posture stickiness + ignore handling (v0.7.1 I-1, I-2)
│   ├── plugin_checks.py       ← user plugin loader (size-limited, ANSI-sanitized); delegates execution to _sandbox.SandboxRunner since v0.7.0 T3 (single path — trap door removed v0.9.0 TD-1)
│   ├── registry.py            ← ServiceRegistry.load()
│   ├── report.py              ← AuditReport, NullReport, file output; field labels i18n (v0.7.3 M-5); posture annotation propagation
│   ├── report_markdown.py     ← MarkdownReport, HTML email (817 L); Markdown signature drift fix (v0.7.1 I-5)
│   ├── json_output.py         ← --json / --json-full builder; **schema v3 only** (v1 retired v0.9.0 F-3, v2 retired v0.12.0 F9 — `SCHEMA_V3_*` + `_build_v3` are the only survivors) — posture_escalation block (v0.7.0 T1); per-domain `active`/`reason` (v0.12.1); uses engine.domain_scores cache (v0.7.4 M-7)
│   ├── csv_output.py          ← --format csv; **BREAKING v0.7.3 I-3**: column renamed "section" → "nature"
│   ├── html_output.py         ← --html standalone export; i18n via t (v0.7.2 M-4); section descriptions (v0.8.2 T39)
│   ├── markdown_output.py     ← --format markdown; i18n via t + level emoji prefixes (v0.7.2 M-4)
│   ├── sysinfo.py             ← system info, network context, get_user_home(), _is_private_or_loopback_ipv4/_ipv6 (single source of truth since v0.5.x)
│   ├── _paths.py              ← BOB_SHARE resolution (UFW_AUDIT_SHARE removed in v0.6.0)
│   └── _tty.py                ← safe_input + raw-mode read_line() + prompt_wizard() (Esc-to-cancel); EOFError swallow contract uniform (v0.6.1 I-2)
├── .ruff.toml                 ← v0.13.3 correctness-only lint gate (E9/F/B); nothing ignored since v0.14.0
├── scripts/lint_locales.py    ← v0.8.2 locale linter (EN/FR parity + placeholder sanity)
├── tests/                     ← 697 test files, ~11512 functions, 34991 collected (0.58.0)
├── DOCUMENTS/                 ← public technical documentation
├── debian/                    ← Debian source package (one binary, bob; built in CI since 0.53.0)
├── packaging/rpm/             ← Fedora COPR RPM spec
├── man/                       ← 3 man pages (bob.1, bob.conf.5, bob-profile.5)
├── .github/workflows/         ← CI (tests.yml, integration.yml, publish.yml)
├── pyproject.toml             ← build config + classifiers + metadata
├── SECURITY.md / SECURITY_FR.md
├── README.md / README_FR.md
├── CHANGELOG.md / CHANGELOG_FR.md
└── LICENSE                    ← MIT
```

---

## Module index — bob/ root (51 `.py` files; 50 rows below — `__init__.py` is covered in the tree instead) + bob/cron/ + bob/checks/ssh/ + bob/tui/

| Module | LoC | Role |
|---|---:|---|
| `__main__.py` | 1489 | Orchestrator: argv → AuditConfig → snapshots → run_checks() → display |
| `runner.py` | 1396 | Audit engine: `run_checks()`, `_sec` closure factory (57 filterable + 10 always-on sections via unified `_SECTIONS: tuple[_Section, ...]` since v0.9.0 D-2; `_ALL_SECTIONS` + `_ALWAYS_ON_SECTIONS` kept as back-compat derived views), `_section_enabled()`, `validate_check_filters()` (v0.7.0 M-7 recognises always-on tokens; v0.9.0 D-1 raises fatal migration error via `_RENAMED_SECTIONS_V090 = SECTION_RENAMES_V090` re-import from `bob/_v090_renames.py`) |
| `cli.py` | 1158 | `parse_args()`, `AuditConfig` dataclass, `--help` text, CLIError, `_VALUE_TAKING_OPTS` frozenset (v0.7.4 M); `--diff [PATH]` flag (v0.9.0 F-2); `--json-v1` retired (v0.9.0 F-3) — typing the flag now hits a hardcoded EN CLIError (`v0.9.1 hotfix`: inline string instead of pre-init `t()` to dodge bracketed-fallback `[cli.error.json_v1_retired]`); test guards `test_v091_cli_i18n_safety.py` pin both AST and emitted content |
| `config.py` | 483 | `UserConfig` (key/value config store) + `EmailStore` (email book) + `get_suid_whitelist()` accessor. `bob.config._EMAIL_RE` single source of truth (v0.5.x). Uses `_i18n_safe.make_fallback_t` since v0.8.2. Interactive prompts live in `manage_logs.py`, not here. |
| `profiles.py` | 483 | Profile loader: server/desktop/**workstation**/container + ~/.config/bob/profiles/*.conf. v0.8.1 BREAKING retired the `workstation → desktop` *alias*; `workstation.conf` is a first-class profile with its own overrides. A valid `-p NAME` is persisted as the operator's default (v0.12.1). |
| `scoring.py` | 1095 | `ScoreEngine`, `Finding`, `Deduction`, `FindingLevel`, `ScoreCap`, `warn_with_deduction/alert_with_deduction` (v0.5.x), `set_posture/effective_level/posture_escalation` (v0.7.0 T1), `unpack_posture_escalation/set_posture_from_engine` helpers (v0.7.3); `ScoreEngine.apply` consults `bob._v100_subcheck_renames.any_legacy_ignore_matches` so v0.9.x ignore.yml umbrella entries (`ssh.x11_forwarding`, …) keep silencing the post-D-4 split sub-keys (v0.10.0); **v0.10.2 I-1**: `set_posture_from_engine` now matches `firewall_iptables.input_accept` (the v0.9.0 D-1 rename had left a stale `iptables_nft.input_accept` literal → iptables-only posture escalation silently dead 3 majors, masked by `firewall_inactive` branch) |
| `domain_scores.py` | 729 | `compute_domain_scores()`, `active_domains_from_engine()`, `apply_domain_score_override()` — 6 domains (v0.20.0 realigned 1:1 with the display groups); `_PREFIX_TO_DOMAIN` (67 entries) explicit mapping (fail2ban→detection / virt→exposure_services / backup→health_resilience) |
| `annotations.py` | 616 | **v0.39.0** notes on a `-d` report, kept beside it in `<report>.note` and never inside it: `operator()` (login uid survives sudo — measured), `add` / `edit` / `withdraw` / `purge` (text removed from every line, reason required), `load` / `parse` (chained digests over each line without its text, salted digest per text: a change outside BOB shows at its line), `_open_locked` (root only, O_NOFOLLOW, flock, bounded reopen when replaced, refuses a journal not owned by root) |
| `selection.py` | 67 | **v0.39.0** `parse_selection(answer, available)` → the entries chosen, never empty; `SelectionError(kind)` — `bad`, `missing` (a number with no entry), `empty_range`, `none`. Used by the notes' withdraw/purge, the cron job list and address book (curses and plain text), and the plain-text report list |
| `_atomic.py` | 196 | **v0.6.1** `atomic_write(path, content, *, mode=0o600)` — single source of truth. fsync(fd) + fsync(dir_fd) for crash-safety (v0.7.1 M-2), `tempfile.mkstemp` unique tmp name (v0.7.2 M-7). **v0.14.1** adds the read side: `read_text_capped(path, *, max_bytes=8 MB)` refuses anything that is not a regular file (device / FIFO / directory) and bounds the read, after `--diff=/dev/zero` exhausted memory and `--diff=<fifo>` hung forever. Imported by 36 modules, among them `cron/_io.py`, `config.py`, `compare.py`, `history.py`, `recurrence.py`, `ignore.py`, `profiles.py`, `cron/_install.py`, `tui/cron.py` |
| `_privilege.py` | 84 | **v0.25.0** `privilege_prefix()` (sudo, else doas, else sudo) + `with_privilege(cmd)` — rewrites the `sudo` word of every finding's command, applied once in `CheckResult.add_finding`; in the 0.25.1 work tree also applied to the `explain.*` texts by `explain._host_texts` |
| `_python_support.py` | 56 | **v0.25.1** the deprecated Python versions and their end-of-support dates (6 months after upstream end of life: 3.10 → 2027-04-01); `deprecation_for()` drives the `--help` notice and the INFO line at the start of an audit run on such a version |
| `_sandbox.py` | 1220 | **v0.7.0 T3** `SandboxRunner` — Tier 2 in-process restrictions for plugin execution (banned modules + bytes-limited stdout/stderr + timeout). **`BOB_SANDBOX_LEGACY=1` trap door removed v0.9.0 TD-1** (the `_run_legacy` path went with it — net −75 L). Threat-model recadré post sub-agent audit: sandbox is **defence-in-depth, not a security boundary** (real boundary = AppArmor / namespace). |
| `_i18n_safe.py` | 89 | **NEW v0.8.2** `make_fallback_t(labels)` returns a t-compatible callable for the 4 modules that needed pre-v0.8.2 `_fallback_t` (config/webhook/markdown_output/html_output); `t_or_hardcoded(key, fallback)` gates on `bob.i18n._initialized` for entry points that may fire pre-init (CLIError, catch-all `Exception` handler). Zero runtime side effects, cycle-free. |
| `_v090_renames.py` | 66 | **NEW v0.9.2** `SECTION_RENAMES_V090: dict[str, str]` (7 D-1 renames: `cron_audit`→`cron`, `docker_audit`→`docker_hardening`, `services_state`→`services_health`, `ports_analysis`→`ports`, `rules`→`firewall_rules`, `iptables_nft`→`firewall_iptables`, `firewall_stack`→`firewall_drivers`) + `remap_finding_key(key)`. Used by `runner.validate_check_filters` (fatal migration error path) AND `compare.load_baseline` (v0.9.2 — remaps `AuditBaseline.finding_keys` so v0.7.x/v0.8.x baselines compare cleanly against v0.9.0+ audits, kills the post-upgrade "resolved+new" diff noise). Extracted to break the `runner ↔ compare` circular import. |
| `_v100_subcheck_renames.py` | 126 | **v0.10.0** `SUBCHECK_RENAMES_V100: dict[str, str]` — **1** live entry since the v0.11.0 D-4 KILL removed the 13 inert ones; originally 14 covering Rank 1–8 D-4 splits (ssh x11/dsa/weak crypto, samba shares, kernel modules, auditd rules, journald, firewall duplicates). Helpers: `matches_legacy_ignore(finding_key, entry)` + `any_legacy_ignore_matches(finding_key, ignore_keys)`. **ignore.yml-only back-compat** — baseline diff for 1-to-N D-4 splits is NOT remapped (no defensible "1 → N expansion" semantics); first audit post-D-4 surfaces "1 resolved + N new", self-heals on the second audit. |
| `_v0160_renames.py` | 59 | **v0.16.0** cross-version shim for the one whole-key rename that release made: `logs.brute_found` → `logs.blocked_repeat_public`. `FINDING_RENAMES_V0160`, `remap_finding_key()` applied at baseline load (composed after the v0.9.0 prefix remap, in that order), and `legacy_ignore_matches()` so an `ignore.yml` written before the rename keeps suppressing what it was written to suppress. Each back-compat surface fails differently when forgotten, so each has its own test |
| `_sysctl_apply.py` | 145 | **NEW v0.18.0** native apply path for sysctl fixes: `apply_sysctl()` sets, persists idempotently via `atomic_write`, and reads back — `SysctlResult` distinguishes *applied*, *live but not persisted* and *refused*. Dispatched from `fixes._apply_native()` through `Finding.fix_action`, which bypasses the shell-operator barrier because no shell is run |
| `_fs.py` | 65 | **NEW v0.18.0** version-proof path predicates. Python 3.14 made `Path.is_file()`/`exists()`/`is_symlink()` return False on a denial (3.13 raised), silently turning *off-limits* into *absent* at every call site that caught the raise. Imported by 10 modules, among them `profiles` (`lookup_profile_file`), `services` (`_is_safe_service_config`), `log_rotation` (`_count_logrotate_rules`), `plugin_checks` (`_load_one`) |
| `explain.py` | 1709 | `--explain` TUI + `EXPLAIN_KEYS` (242 keys, 62 prefixes) + `EXPLAIN_KEY_ALIASES` map (emptied v0.9.0 D-3; **first live entry v0.10.1** mapping the old `ssh.x11_forwarding` umbrella to the D-4 Rank 1 server/client split). v0.8.0 drift batch added 51 entries to cover WARN/ALERT findings previously emitted without --explain content; v0.10.1 added `ssh.x11.forwarding.client`. |
| `cis_refs.py` | 236 | CIS lookup with `lru_cache(maxsize=1)`, reads `data/cis_refs.json` (242 entries); **v0.18.1** `cis_family()` (distro-level) + `split_benchmark()` + `benchmark_labels()` + `benchmark_refs()` + `cis_family_sort_key()` drive the three-level `--explain` tree (distro → benchmark version → type) and the per-key **Also cited in** block; `CIS_BENCHMARK_URLS` + `cis_benchmark_url()` link each CIS family to its online benchmark page — all derived from the canonical English ref so grouping is locale-stable |
| `display.py` | 1269 | Terminal output: section boxes, finding emission, summary box, score bar; `_LEVEL_DISPATCH` table + `print_audit_summary` split into 3 helpers (v0.5.x); `_compute_posture_annotation` single helper (v0.7.2 M-10); A1 footer under the summary box — the verdict is conditioned by the profile and network context shown above (v0.8.0) |
| `output.py` | 770 | Low-level primitives: `print_ok/warn/alert/info/section/banner` |
| `panorama.py` | 90 | Services panorama table builder (after-audit summary) |
| `breakdown.py` | 257 | `--breakdown` / `-B` score computation transparency display; **v0.40.0** `breakdown_state` (what the engine held, kept in a `-d` report's `.state`) and `breakdown_lines` (replayed through `display_breakdown` itself, for the `b` block of the `--manage-logs` preview) |
| `exposure.py` | 302 | `compute_exposure()` — attack-surface table for the audit summary (synthesises firewall state + ports + network context + finding keys) |
| `formatter.py` | 119 | `format_finding()`, `format_deduction()` — locale-independent via `template_vars` |
| `i18n.py` | 311 | `t(key, **vars)`, locale auto-detect (POSIX), 6753 keys EN/FR |
| `compare.py` | 946 | `AuditBaseline`, `AuditDelta`, `build_baseline()`, `compute_delta()`, `display_delta()`. **v0.9.0 F-2**: `AuditBaseline.hostname` field + `BaselineLoadError` + strict-mode `load_baseline(path, strict=True)` for `--diff [PATH]` cross-machine compare. **v0.9.2**: `load_baseline` calls `bob._v090_renames.remap_finding_key` per entry to remap legacy section prefixes at load + `BaselineLoadError` raise sites use `_i18n_safe.t_or_hardcoded` for 4 new `compare.baseline_load.*` keys. |
| `correlation.py` | 161 | 6 compound-risk rules (`CorrelationRule` with frozensets) |
| `recurrence.py` | 101 | Recurring finding tracker: consecutive-audit counters |
| `history.py` | 378 | `--history` sparkline, JSONL append at `~/.config/bob/history.jsonl`, rotate@1000 |
| `host_summary.py` | 888 | **v0.52.0** `Host` (the seam), `collect(host, step)` → `Summary`, `lines(summary, t)`, `value_column`/`wrap` (the values aligned), parsers of os-release, cpuinfo, meminfo, `ip addr`, `/proc/net/*`, lspci |
| `ignore.py` | 201 | Persistent ignore list `~/.config/bob/ignore.yml`; canonical key regex validation (v0.7.1 M-3); `--unignore` symmetric helper (v0.8.1 T57). v0.10.0 D-4 back-compat for legacy umbrella entries is centralised in `scoring.py::ScoreEngine.apply`, not here. |
| `fix_journal.py` | 900 | **v0.40.0** the journal of `--fix --apply`: `check_writable` (asked before the first command — none runs without its entry), `start` / `finish` (two lines per command, so one during which BOB dies still shows as started), `add_note`, `load` / `parse` / `days`; root only, O_NOFOLLOW, flock, refuses a journal or directory not owned by root; each line chained to the one before, `chattr +a` set and recorded, a witness line (`bob-fix`) with the line's digest and its content's digest sent through `/dev/log` |
| `fixlog.py` | 274 | **v0.40.0** the journal of `--fix --apply` in words, one rendering for the `--manage-logs` screens and `bob --fix-journal`: `verdict_lines` (the verdict first — falsified / not demonstrated / intact — then each finding and what vouches for the journal: witness, sealing, append-only), `day_row`, `entry_row`, `entry_detail` (with, for an entry its witness contradicts, what the system log recorded when it was written), `removed_lines`, `text_report` |
| `fix_witness.py` | 314 | **v0.40.0** `read_witness` (journald, root-sent lines only — `_UID` is set by journald, not by the sender), `verify` → `Verdict`: line differs from its witness, re-chained after a changed line, two witnesses disagreeing, witness with no line (cut, deleted), no witness though journald covers the date (unproven), witness gone with rotation (said, not a falsification), append-only removed, sealing set up or not |
| `team.py` | 418 | **v0.43.0** team perimeters (B-045): `load`/`write` the declaration, `allows`/`perimeter`, `fix_attribute` (score domain of the finding), `gate(attribute, action, t, ask=, say=)` — BOB prevents nothing: outside the declared perimeter the author is told, asked (not by `-y`), and the attempt written; `run`/`journal_lines` for `--team`/`--team-journal` |
| `shared_reports.py` | 150 | **v0.45.0** (B-055 step 3) the team's reports folder: `team_gid`, **v0.45.1** (B-061) `close_personal` (the folders 0.45.0 gave to an account's own group, taken back), `ensure` (root, before the split: made or brought back to root:bob 2770), `for_me` (the kernel's answer: may this account write there), `is_shared` |
| `_collector.py` | 1195 | **v0.45.0** (B-055 step 2) root collects, the calling account does the rest: `registry` (every `from_system` without arguments, plus the functions measured outside them), `answer` (an unknown operation, argument or value refused, nothing run), `serve` / `_Client` (one JSON line up, one pickle down: root never unpickles what the child sends), `install` (the child's proxies at each site), `split` (fork; the child becomes the caller; **v0.53.0** `served`: the only operations answered — `collections()` for bob-audit's audit, `team_mail.reported` for its summary) |
| `notepads.py` | 618 | **v0.45.0** (B-052) the team's notepads in `/var/lib/bob/notepads`: `Acl` / `decode` (the kernel's `system.posix_acl_access` format), `effective` (owner, named user and mask, groups, other), `look` (what the reader may do; a reducing mask, an open notepad, an ACL gone, a team notepad behind the team), `plan`/`setup`/`set_rights`/`repair`/`sync_team` (root, read back, written to the team journal), `read_text`/`edit` (in a child as the calling account; rewritten in place) |
| `team_journal.py` | 68 | **v0.43.0** the team journal: a thin layer over `journals.py` (`append`, `load`, last declaration digest) |
| `team_mail.py` | 717 | **v0.45.0** (B-045, B-049) the masters' mail: `after_attempt` (called by `team_journal.append`, so as root; `each` / `first` of the day), `masters_changed` (to the other masters), `summary` (`--team mail-summary`: each day due since the mail was set, late ones said with `missed_reason` — off only between two boots `journalctl --list-boots` knows, the running boot lasting until now), `schedule` (`bob-team-mail.timer` with `Persistent=true`, `/etc/cron.d/bob_team_mail`, or root's crontab). Every mail written to the team journal; never raises. **v0.53.0** (B-055 step 5): a scheduled summary (`BOB_SCHEDULED=1`) is prepared by root (`Mail`, `_compose`) and handed to sendmail by `bob-audit` (`_send_as_account`, the op `reported` checked against `_PLAN`); without the account, `_deliver_all` as root, `_as_root_notes` in the mail |
| `mail_probe.py` | 84 | **v0.45.0** (asked by the user, 29 November 2026) `send_test(to, t, purpose)` — a valid address, a `sendmail` binary, the real hand-over, said without its glyph (the screen gives the tone); traced as `--test-email` (admin journal, `config`; for a master the account, never the address); `from_screen` asks the team's perimeter (`config`) on the context row first |
| `config_files.py` | 2224 | **v0.45.0** (B-048) `files(tool)`, `validate(file, text)` (a drop-in checked by redirecting the main file's `Include` to the copy), `edit` (root reads; the editor runs as the caller on a private copy, the text comes back through a pipe; the caller's own `~/.bashrc` entirely as the caller), `restore`, `copies`/`compare`, `reload_command`, `marks` (findings → lines), **v0.58.0** `remove_config_file` / `is_deletable_file` (a drop-in under apt `sources.list.d` or ssh `*_config.d`, root-served, full sudo/doas, a copy kept) and `remove_host_key` / `is_deletable_host_key` (`/etc/ssh/ssh_host_*`, every matching file, same gate); settings `/etc/bob/config-files.conf`, copies `/var/lib/bob/config-copies` (0700) |
| `ssh_keys.py` | 885 | **v0.47.0** (B-069) `keys(home)` → `Panel` (keys, folder/agent/register states), `host_keys()`, `allowed()` / `parse_allowed()` / `added_text()` / `removed_text()`, `keygen_command()` (never `-N`), `comment_command()` / `passphrase_command()` / `agent_command()`, `retire()`, **v0.58.0** `delete()` (a restorable copy kept first, `_forget` drops the register line), `record_key()` / `read_registry()` (a register BOB cannot read is never replaced); seams `_home`, `agent_fingerprints`, `HOST_DIR` (conftest points them away from the host) |
| `ssh_knowledge.py` | 585 | **v0.48.0** (B-070) `directives(side)`, `lookup(side, name)` → `Directive` (kind, values, `many`, aliases, value synonyms, findings); `read_order` (Include followed, depth 8), `verdicts` / `winner`; `defaults(side)`, `applied(main)`, `check_line(side, text)` through `_run` (C locale, own session, 10 s); `recorded_for` (fallback when `-T` is refused: OpenSSH 9.6 without `/run/sshd`), `varies`; `reading(side, files, text_of)` on `config_files.files`; `facts(side, name, read, line)` → `Facts`, the panel's data |
| `ssh_assist.py` | 423 | **v0.48.0** (B-071) `SERVER_GROUPS`, `SERVER_READ_ONLY`, `CLIENT_FIELDS`; `check_value`; `current(text, d)`, `generate_server(text, answers)`; `blocks(text)` → `Block`, `generate_client(text, block, patterns, answers)`; `effective(side, files, text_of, path, new_text, keys, defaults)`; `matches` (sshd's pattern lists), `risks(before, after, changed, caller, groups, own_keys, others)` → `Risk` (refuse / confirm) |
| `bash_knowledge.py` | 606 | **v0.50.0** (B-077) `settings()`, `lookup`, `recorded`; `sets(s, text)`, `prefix_only`; `measure(context)` / `measures()` → `Measure` (values, ran, files, traced); `events`, `written`, `facts`; `starts` / `start_all`, `broken`, `new_words`; `path_risks`, `same` |
| `bash_assist.py` | 278 | **v0.50.0** (B-077) `check_value`, `line_for`, `written_value`; `scan` (a line alone at the top), `lines_setting`, `current`; `generate(text, answers, bob_file)` |
| `apt_knowledge.py` | 822 | **v0.50.0** (B-078) `settings()`, `lookup`, `apt_reads`, `conf_files`, `parse_conf`, `file_lines` → `Line`; `measure()` → `Measure`, `applied`, `facts` → `Facts`, `later_than`; `parse_list`, `parse_deb822`, `entries` → `Entry`, `read_entries`; `policy()` → `Policy`, `priorities`; `parse_prefs`, `pins` → `Pin`, `pin_matches`, `pin_effect`; `check`, `check_all`, `broken`, `new_words` |
| `apt_assist.py` | 274 | **v0.50.0** (B-078) `check_value`, `written_value`, `line_for`, `current`, `generate` (BOB's 99bob); `check_signed_by`, `entry_in`, `change_entry`; `check_pin`, `add_pin`, `set_priority`, `remove_pin` |
| `audit_account.py` | 253 | **v0.53.0** (B-055 step 5) `state` (`State`: ok or absent/root/own_group/team_group/shell/home/home_state), `for_this_run` (euid 0, no invoker, `BOB_SCHEDULED=1`), `said_as_root`, `plan` (useradd or busybox, then `install -d -m 700`), `copy_plan`, `rehome` (`_HOMED`: the paths computed from root's home at import; a guard finds any missed), `root_settings` (a collector op: names only), `offer` |
| `account_create.py` | 232 | **v0.50.0** (B-064) `NAME_RE` (Debian's rule, `\Z`), `check_name`, `facts` (`Facts`), `plan` (`Step`: argv, stdin, asks), `made` (`Made`) — measured on Debian 13, Fedora 44, Alpine 3.24 |
| `secret.py` | 413 | **v0.50.0** (B-047) `holders`, `recipients`, `signers`, `valid_entry`, `editor` (`EDITORS`), `env`, `argv`, `pkesk_keyids`, `key_ids`, `look` (`Store`, `Entry`), `for_whom`; root: `acls`, `sync`, `sync_served`, `ran` — measured on Debian 13 (pass 1.7.4, gpg 2.4.7) and Mint 22.3 (vim 9.1, nano 7.2) |
| `samba_knowledge.py` | 464 | **v0.50.0** (B-079) `settings()`, `lookup`, `for_section`, `canon` / `same`; `read` → `Reading` (`Line`), `events`, `inherited`, `read_value`; `measure` → `Measure`, `applied`, `shares`, `facts` → `Facts`, `changes`, `predict`; `check` → `Start`, `broken`, `new_words` |
| `samba_assist.py` | 249 | **v0.50.0** (B-079) `check_value`, `written_value`, `line_for`; `blocks` → `Block`, `current`, `generate`; `check_share_name`, `add_share`, `share_elsewhere`, `remove_share` |
| `cups_knowledge.py` | 212 | **v0.51.0** `settings()`, `lookup`, `read` → `Line` (top level only), `lines_of`, `values` (Listen/Port each), `check_value`, `written_value`, `generate` |
| `sysctl_knowledge.py` | 288 | **v0.51.0** `settings()`, `lookup`, `norm`; `read` → `Line`, `bad_lines`; `boot()` → `Boot` (systemd-sysctl's order), `lines_of`, `patterns_of`; `measure` → `Now`, `same`; `check_value`, `generate`, `after` |
| `modprobe_knowledge.py` | 166 | **v0.51.0** `MODULES`, `norm`, `read` → `Line`, `state` → `State` (loaded, built in), `lines_of`, `kept`, `generate` |
| `kernels.py` | 233 | **v0.51.0** `manager`, `releases`, `owners`, `installed` → `Kernel`; `refusal` (running, newest not booted), `command`, `simulate` (`apt-get -s purge`), `is_proposed`, `asked`, `ran` |
| `grub_knowledge.py` | 565 | **v0.51.0** `settings()`, `params()`, `weakening_tokens`; `read` → `Line` (plain, conditional), `commands`, `boot()` → `Boot` (`reads_d` measured in grub-mkconfig), `lines_of`, `after`; `tokens`, `weakening`, `with_param`, `proc_cmdline`; `check_value`, `written`, `shell_bound`, `generate`; `script_text`, `body`, `commands_in`, `superuser_of`, `hash_password` (stdin, the tool's words), `executable` (mode bits), `entry_scripts`, `active_cfg`, `newer_than_cfg` |
| `nftables_knowledge.py` | 124 | **v0.59.0** (B-126 lot 1) the closed nftables hardening catalogue: `rules()` → `Rule`, `lookup`, `state()` (present/absent/unknown via the audit's recognizers); the audit→edit pont (B-124) is wired in `config_files.edit_targets` |
| `ufw_knowledge.py` | 159 | **v0.59.0** (B-126 lot 2) the closed ufw catalogue: `actions()` → `Action`, `lookup`, `read_status()` → `Status` (mirrors the audit's FirewallStatus), `state()` (present/absent/unknown), `command()` (ufw CLI, SSH ports kept first) |
| `nftables_assist.py` | 215 | **v0.59.0** (B-126 lot 1) pure edit of the nftables script: `generate` (add/revert a rule, input drop keeping the way in), `_chains`/`_locate` (base chain line spans), `_way_in_rules`, `_set_policy_line`; `UnsupportedEdit` (no base chain, no SSH port) |
| `service_control.py` | 1011 | **v0.51.0** (B-076) `manager`, `parse_unit_files`/`parse_units`, `listing`, `visible`, `Selection` (`load_selection`/`save_selection`/`toggled`), `installed`, `owners`, `details`, `offered`, `armed`/`warned`, `Command`, `arm_command`, `effect`, `measured`, `asked`, `ran` **v0.52.0** (B-084) OpenRC: `parse_servicelist`, `rc_listing`, `rc_installed` (apk), the net (`start-stop-daemon`, its token, `undo_pid`), `valid_name`. |
| `config_rollback.py` | 276 | **v0.48.0** (B-071) `arm(tool, path, before, after_digest, seconds)` → (token, systemd \| detached), `keep`, `now`, `fire` (from the timer), `_launcher` (this interpreter, `-I`, BOB's package folder first), `_when` (`--on-startup` on systemd's clock, `UserspaceTimestampMonotonic`; `--on-active` only when unread), `_put_back` (only into the file BOB wrote: device + inode taken at `arm`, a link followed, the text still BOB's), `give_back` (a rollback that cannot be armed: the former text back at once, no reload); 30–600 s, a state older than 2400 s never acted on |
| `_columns.py` | 142 | **v0.50.0** every list in columns (asked by the user, 10 December 2026): `Cell`/`Row`, `lay_out` (a value over `CAP` takes a line of its own), `laid` (rows and fields mixed), `table` (one line per row); outside `bob.tui` so `report.py` and `display.py` use it |
| `_names.py` | 278 | **v0.43.0** account names in colour in every wizard: `mark`, `cell` (padded), `segments` (for `tui/fixlog._draw`), `plain` (every text output) |
| `journals.py` | 365 | **v0.43.0** journals per domain — `team`, `cron` (scheduled audits, address book), `admin` (configuration, deleted reports, changes of what is recorded); `record()` (never raises: a trace not written is said), settings with hand-edit detection, `journal_lines`, `run` for `--journals` |
| `team_wizard.py` | 203 | **v0.43.0** `--manage-team`: show, init, grant, revoke, remove, what is recorded, read a journal — through `team.command` and `journals.set_categories` |
| `fixes.py` | 903 | `--fix` interactive UI with [y/N] prompts; `_run_fix_command()` runs each fix in its own session so a timeout stops the whole tree (v0.17.1), `_timeout_for()` gives package transactions minutes rather than seconds; an `ufw enable` that exited 0 is read back with `ufw status` before it counts as applied (v0.38.0); every command launched is written to the journal of fixes, a journal that cannot be written stops everything before the first (v0.40.0) |
| `cron/` (package) | **1738** | Split in v0.6.0 from 1204 L monolith. `__init__.py` (114) re-exports the public surface incl. `datetime` + `_EMAIL_RE` · `_parse.py` (419) CronEntry + parsing + validators + MTA detection + day helpers · `_io.py` (233) delegates to `bob/_atomic.py` (v0.6.1) + `build_script_content(notify_email, log_dir, audit_options="")` + `apply_cron_schedule` / `apply_cron_email` · `_options.py` (94) **v0.16.1** `CRON_PROFILES` / `CRON_LANGS` / `build_audit_options` / `default_dimensions` — the profile, language and network dimensions a scheduled audit pins, built from closed sets only because the result lands in a root-owned script · `_install.py` (426) prompt_emails/prompt_email + `_prompt_choice` + plain wizard + `run_install_cron` · `_manage.py` (452) `_manage_email_store` + edit_cron_email/schedule + plain wizard + `run_manage_cron` · `_timer.py` (380) **v0.53.0** (B-055 step 5, block B) the scheduled audit as a hardened systemd timer: `oncalendar` (cron's five fields → `OnCalendar`, None where the semantics differ), `unit_texts` / `write` / `remove` / `set_schedule` / `set_email` / `parse` / `installed`, `HARDENING` (the measured lines; fourteen capabilities) and `TEAM_CAPS`, `SYSTEMCTL_TIMEOUT` (120 s), the screen helpers `tag` / `movable` / `move_text`; `_io.install_job` writes a timer on a systemd host, `_io.to_timer` moves a cron job on request (op `cron.to_timer`) |
| `tui/_keys.py` | 216 | **v0.16.3** the key contract every curses screen obeys. Action constants (`MOVE`/`PAGE`/`EDGE`/`SELECT`/`BACK`/`QUIT`/`LANG` + per-screen ones), `NAVIGATION` (the floor every list gets), `LANDING_EXIT` vs `NESTED_EXIT`, `resolve()` / `direction()` / `is_top()` for the dispatch, `footer_lines()` which composes the translated hint line and wraps it rather than truncating, `conflicts()`, and `toggle_language()`. A screen declares its actions once and both the footer and the dispatch derive from that, so the line and the bindings cannot drift apart. Never imports curses — the constants are resolved against a module passed in — so BOB stays importable on a Python without curses. **Do not spell key hints out anywhere else**; a guard rejects it |
| `tui/_palette.py` | 128 | **v0.16.1** the five curses colour pairs, defined once. `SELECTION` / `ACCENT` / `NORMAL` / `NOTICE` / `BANNER` + `init_palette(curses, notice=)` + `selection_background(curses)`. Before it, `explain.py`, `manage_logs.py` and `tui/cron.py` each called `init_pair` themselves with the same chart — they agreed, which is why the cursor row and the banner shared a cyan background on all three screens. Selection is now orange (xterm-256 index 208, falling back to `COLOR_YELLOW` on an 8-colour terminal). `notice` is the one per-screen slot: red for a warning list, cyan for `--explain`'s detail heading. **Do not call `init_pair` outside this module** — a guard rejects it. **v0.16.3** adds `marked_attr(curses, has_color)`: a row toggled with Space reads red bold, or underlined without colour, on every screen — it was red in `--manage-logs`, yellow in `--manage-cron` and uncoloured in both e-mail screens. **v0.16.3** also adds three pairs: `PROFILE` (the `[ profile ]` heading in `--explain`), `FOOTER` (white on orange — the key banner) and `CONTEXT` (white on black — the line reserved above it). All three take their orange from the same `selection_background()` call as the cursor row, so the chart cannot disagree with itself |
| `tui/_chrome.py` | 135 | **v0.16.3** the bottom of every wizard, drawn once. `chrome_height()` sizes a screen's body; `context_row()` says where a prompt belongs; `draw()` paints the reserved line and the orange key banner under it. Before it, the hints were accent-coloured text on the last row and two screens painted over that row: `--manage-logs` replaced the whole key line with its delete confirmation — asking for a destructive confirmation on a screen that had just hidden the cancel key — and the cron wizards drew seven text prompts at `h - 1`, on top of the footer they had just drawn. Every screen also sized its body `h - 2`, one short whenever the hints wrapped, so the second banner row landed on the body's last entry. The banner takes a second row rather than truncating: at 80 columns five screens overflow in French, and a `[:w]` slice cuts from the right, where the exit hint sits. Never imports curses |
| `tui/_help.py` | 44 | **v0.45.0** (B-059, asked by the user) the help of a wizard screen on `h`: `lines` (the topic's text, `# ` headings in the title colour), `show` (drawn by the journal reader, Esc back), `handled` (True when the action was help). Each screen names its topic; the texts are `screen_help.<topic>.title/.body` in both locales; a guard ties every topic named in code to its text and back |
| `tui/ssh_keys.py` | 757 | **v0.47.0** (B-069) the ssh menu of `--manage-config` and its screens: `menu`, `key_list`, `sheet_lines` (what is measured, where it serves, what is not), `new_key` (type, purpose, name, comment, the command confirmed, ssh-keygen on the terminal with BOB's pause line), the sheet's c/p/a/d, `allowed_list` (n, d; two confirmations), `host_list` (**v0.58.0** `d` deletes host keys, root-served, a restorable copy kept), **v0.58.0** `_delete_keys` / `_delete_host_keys` (the list's `d`: pick, confirm, through `ssh_keys.delete` and `config_files.remove_host_key`); sheets wrapped, never cut |
| `tui/ssh_knowledge.py` | 232 | **v0.48.0** (B-070) `panel_lines(t, f, findings)` (general knowledge, then measured: version, default, recorded default, applied, the lines with ▶ on the one opened, unread files, the disagreement, the line check, BOB's findings + the host's CIS reference), `show`, `index_rows`, `index` (scroll kept) |
| `tui/ssh_assist.py` | 556 | **v0.48.0** (B-071) `assist` (a), `server_form`, `server_rows`, `client_blocks`, `block_form`, `review_lines` + `diff_lines`, `_write` (the edit with BOB's own "editor" comparing root's text with the form's; the account's own file through `config_files.write_own`), `_after_write` (reload with `reload_guarded`), `_keep_screen` (y keeps, n now, Esc leaves it armed) |
| `tui/bash_knowledge.py` | 334 | **v0.50.0** (B-077) `menu`, `settings_list`, `list_rows`, `panel_lines`, `show`, `for_line` |
| `tui/bash_assist.py` | 379 | **v0.50.0** (B-077) `choose_and_assist`, `assist`, `form`, `review_and_write`, `give_back`, `after_write` (also after e and a copy restored) |
| `tui/apt_knowledge.py` | 605 | **v0.50.0** (B-078) `menu`, `settings_list`, `panel_lines`, `show`; `sources_list` (**v0.58.0** `d` deletes a source file through `config._delete_files`), `entry_lines`, `entry_panel`; `pins_list`, `pin_lines`, `pin_panel`; `for_line` (i) |
| `tui/apt_assist.py` | 511 | **v0.50.0** (B-078) `settings_form`, `settings_review`, `entry_form`, `pin_add` / `pin_change` / `pin_remove`, `review_lines`, `propose`, `after_write` (the net: `check_all` before and after, `give_back`) |
| `tui/account_new.py` | 205 | **v0.50.0** (B-064) `create` (the whole flow; the status and the account made), `plan_lines` (the page before anything runs), `result_lines` (each command's code, the account read again), `key_back` (the key read back, as root only) |
| `tui/secret.py` | 360 | **v0.50.0** (B-047) `run` (the screen), `info_lines` (the tool, your key, the recipients, the editor, the limits), `entry_rows`, `refusal` (never as root, through sudo bob), `secret_keys`, `CLEAR` (the terminal wiped after an entry shown) |
| `tui/samba_knowledge.py` | 437 | **v0.50.0** (B-079) `menu`, `section_list`, `section_rows`, `panel_lines`, `show`; `shares_list`, `share_rows`; `line_at`, `for_line` (i) |
| `tui/samba_assist.py` | 443 | **v0.50.0** (B-079) `form`, `share_new`, `share_remove`, `for_line` (a); `change_lines`, `review_lines`, `propose`, `after_write` (testparm before and after, `give_back`, then `config.propose_reload`) |
| `tui/cups_knowledge.py` | 327 | **v0.51.0** `menu`, `directives_list`, `list_rows`, `panel_lines`, `show`, `for_line` (i) |
| `tui/cups_assist.py` | 210 | **v0.51.0** `assist`, `form`, `form_rows`, `generate`, `review_lines`, `review_and_write` |
| `tui/kernel_config.py` | 649 | **v0.51.0** `menu`; `sysctl_list`, `sysctl_panel`, `sysctl_assist`, `measured_again`; `modules_list`, `module_panel`, `module_toggle`; `for_line` (i), `assist` (a) |
| `tui/kernels.py` | 185 | **v0.51.0** `screen`, `rows`, `panel`, `remove`, `boot_space` |
| `tui/grub_config.py` | 745 | **v0.51.0** `menu`; `settings_list`, `setting_panel`, `assist`, `review_and_write`; `cmdline_list`, `param_panel`, `param_toggle`; `password_screen`, `password_lines`, `set_password`, `remove_password`; `for_line` (i), `assist_file` (a) |
| `tui/nftables_config.py` | 195 | **v0.59.0** (B-126 lot 1) `rules_list` (a in the script's view), `rule_rows`, `rule_panel`, `rule_show`, `rule_toggle` (add/revert, checked by `nft -c`), `_ask_ports`, `_review_and_write`; the live apply only named (armed, lot 3) |
| `tui/ufw_config.py` | 127 | **v0.59.0** (B-126 lot 2) `screen` (9th tool, no files), `action_rows`, `action_sheet`, `_status` (ufw status verbose, said when unread), `_ask_ports`; each action's command shown, never run (live apply lot 3) |
| `tui/services.py` | 768 | **v0.51.0** (B-076) `run`, `list_rows`, `next_view`, `sheet`, `button_lines`, `act_on`, `what_follows`, `text_report` (without a terminal) **v0.52.0** F8's menu (systemd / OpenRC), `loading()` (each step drawn before it runs), a failed stop said with the net or timer still armed. |
| `tui/pick.py` | 134 | **v0.50.0** `choose` (one, or several marked; a row skipped; the last row typed, `OTHER`), `rows`, `value` (a closed set, the current one said), `line` (the lines that say something, as the file holds them) |
| `tui/audit.py` | 427 | **v0.49.0** (B-063) --bob-tui's sixth entry (F7): `run` (profile, sections, `--exhaustive`, run, last report, its fixes), `command` (`bob -d` + the choices + the language, after the person's sudo or doas), `handover` (the terminal handed over, output never captured, Enter back), `_after` (the report written, opened in --manage-logs's preview), `_fixes` (the fixes the report's state keeps, Space ✔, x → `--fix --apply --fix-only`; **B-060** its reads run with x, a change in `&&` steps through `--fix-only`, what it does not run said why) |
| `tui/key_table.py` | 198 | **v0.49.0** `t` on --bob-tui's menu: every key of every screen, one ruled box per wizard (screen, key, action) — `SCREENS` (wizard → help topic → the key tuples its banner reads), `NOT_LISTED` (text fields, confirmations); a sweep fails on a screen's tuple left out |
| `tui/fixlog.py` | 251 | **v0.40.0** the journal of `--fix --apply` under `--manage-logs`'s landing screen: `run` (the verdict in its colour, then one line per day, most recent first; `r` the lines cut, announced only when there are some), `_day` (its commands in the order they ran), `_entry` (detail, witness, notes; `a` adds one, offered to the journal's owner only, the others told how). Never imports curses at top level |
| `tui/cron.py` | 1284 | Curses TUI for `--install-cron` / `--manage-cron`; `_Schedule(IntEnum)` (DAILY/WEEKDAYS/MONTHDAYS/CUSTOM) + `_is_printable_input_char` helper (v0.5.x) + `_curses_choice_screen` (v0.16.1, the three audit-dimension screens). `_WizardEntry` carries `time_simple` since v0.16.1 — its absence crashed every interactive `--install-cron` from v0.7.0 to v0.16.0 |
| `manage_logs.py` | 2091 | `--manage-logs` curses TUI with score history chart; **v0.18.1** opens on a folder picker (`_dir_picker`) of tracked log directories (`_declared_dirs` / `_forget_dir` — kept until explicitly forgotten), Enter browses one (`_browse_dir`, nested); `_is_finding_continuation` helper + 3 bare `input()` now catch EOFError (v0.5.x) |
| `completion.py` | 167 | `--install-completion` → writes `/etc/bash_completion.d/bob` and, under `sudo`, splits: the child (the account, served no operation) offers `/usr/local/bin/bob` → its `~/.local/bin/bob` through its own sudo or doas, confirmed and read again, never over a program (v0.54.0, B-103); v0.8.2 bash completion sync + v0.9.0 `cur="="` companion fix |
| `webhook.py` | 560 | Generic JSON / Slack payload + send (10s timeout); HTTPS-only + `BOB_WEBHOOK_ALLOW_INSECURE=1` escape hatch (v0.7.1 I-4; HTTPS:// prefix tolerance v0.7.3); URL credential redaction (v0.8.1 T74); `--test-webhook` smoke entry point (v0.8.2). Uses `_i18n_safe.make_fallback_t`. |
| `visibility.py` | 286 | **v0.16.0** the keys that mean BOB could not see part of the host: `VISIBILITY_KEYS`, `NOT_A_VISIBILITY_LIMIT`, `section_of()`. A key here makes `ScoreEngine.score_is_upper_bound` true, so the score renders as `≤ N/10` and `--diff` stops comparing like for like. **v0.16.2** also adds `is_visibility_key()` — a predicate, because `_sec`'s `<section>.unavailable` is generated per section and cannot be enumerated; without it a section that *raised* counted as more verified than one that degraded honestly. And: a key here no longer implies a *ceiling* — when blindness drops a whole domain out of the score average the direction is unknown, so `ScoreEngine` exposes `score_is_upper_bound` (a ceiling), `score_is_uncertain` (anything unread — what a gate must read) and `score_span`. **v0.16.1** added `user_accounts.no_passwd` / `no_shadow`: the set was first enumerated by name (`*_unreadable` / `*_unknown`) and neither matches, so a third guard now sweeps by position — any key emitted inside an `if not snapshot.<x>readable` body must be in this set or in `NOT_A_VISIBILITY_LIMIT`, whatever it is called |
| `watch.py` | 191 | `--watch=N` live monitoring loop; posture stickiness + ignore key wiring (v0.7.1 I-1, I-2) |
| `plugin_checks.py` | 386 | `PluginCheck`, size-limited + ANSI-sanitized user plugin loader; **execution delegated to `_sandbox.SandboxRunner` since v0.7.0 T3** — single path now that the `BOB_SANDBOX_LEGACY` trap door is gone (v0.9.0 TD-1) |
| `registry.py` | 531 | `ServiceRegistry.load()`: bundle services.json + ~/.config/bob/services.d/ |
| `report.py` | 666 | `AuditReport` + `NullReport`, immediate flush, ASCII art header. `NullReport` is the canonical Protocol type since v0.5.x (`bob/watch.py:_NullReport` removed); field labels i18n (v0.7.3 M-5); posture annotation propagation (v0.7.0 I-3) |
| `report_markdown.py` | 817 | `MarkdownReport` + `send_html_email()` (multipart/alternative); XSS fix in `_safe_url` (html.escape with quote=True, v0.5.x); Markdown signature drift fix (v0.7.1 I-5); uses `_i18n_safe.make_fallback_t` since v0.8.2 |
| `json_output.py` | 490 | `build_json_data(..., schema_version=DEFAULT_SCHEMA_VERSION="3")` — **v3-only** (v1 retired v0.9.0 F-3, v2 retired v0.12.0 F9); `posture_escalation` block (v0.7.0 T1); per-domain `active`/`reason` (v0.12.1, ADV-1); uses `engine.domain_scores` cache when populated (v0.7.4 M-7). Module validates `schema_version` and raises `ValueError` for any value other than `"3"`. |
| `csv_output.py` | 136 | `--format csv` formatter; **BREAKING v0.7.3 I-3**: column renamed `section` → `nature` to match the Finding field it actually carries |
| `html_output.py` | 310 | `build_html_output()` standalone HTML (no JS, XSS-safe); i18n via `t` (v0.7.2 M-4); section descriptions (v0.8.2 T39); uses `_i18n_safe.make_fallback_t` |
| `markdown_output.py` | 306 | `--format markdown` formatter; i18n via `t` + level emoji prefixes (v0.7.2 M-4); uses `_i18n_safe.make_fallback_t` |
| `sysinfo.py` | 729 | `collect_system_info()`, `detect_network_context()`, `get_user_home()` (sudo-aware), `audit_user()` (v0.17.1 — measured from `geteuid()`, not read from `$USER`); hostname and kernel come from `os.uname()`; `_is_private_or_loopback_ipv4/_ipv6` single source of truth since v0.5.x |
| `platform.py` | 96 | `machine()`, `raspberry_pi_model()`, `is_raspberry_pi()`, `boot_firmware_dir()` (v0.17.0) — what machine this is, so a *missing* x86 concept degrades instead of lying: no UEFI is reported as "no UEFI found", not "Legacy BIOS", and no microcode package on ARM is the correct state, not a gap |
| `_paths.py` | 53 | `resolve_share_dir()`: BOB_SHARE only — `UFW_AUDIT_SHARE` legacy alias **removed in v0.6.0** after the v0.4.2 → v0.5.4 deprecation chain |
| `_tty.py` | 137 | `safe_input(prompt)` thin EOFError-swallowing wrapper around `input()` (v0.6.1 I-2), `read_line(prompt) → str|None`, Esc returns None, TTY fallback; `prompt_wizard()` helper added v0.5.x |

## Module index — bob/checks/ (66 check modules)

> All but one follow the same shape: `XxxSnapshot.from_system()` collects raw data (only place with subprocess calls); `check_xxx(snapshot, t)` is pure logic, testable without mocks. **Exception: `services.py`** — `ServiceSnapshot` uses `.collect(registry, ufw_rules=..., ...)` / `.collect_all(registry, ...)` instead of `from_system()`, because it builds one snapshot *per service* from a registry rather than one snapshot of system-wide state. The active domain for each check is decided by `domain_scores._PREFIX_TO_DOMAIN`.

| Check | LoC | Domain (scoring) | Notes |
|---|---:|---|---|
| `firewall.py` | 1082 | firewall_network | UFW state, `check_rules()` for duplicates / open-any (section name `firewall_rules` since v0.9.0 D-1; file still `firewall.py`); `FirewallPosture` / `resolve_firewall_posture()` — the one answer every summary reads: UFW, firewalld (zone target) or a raw DROP/REJECT ruleset (v0.24.1) |
| `firewall_stack.py` | 989 | firewall_network | Docker iptables bypass, nftables parallel rules (section name `firewall_drivers` since v0.9.0 D-1) |
| `iptables_nftables.py` | 2246 | firewall_network | Fallback audit when UFW inactive (INPUT/FORWARD policy) (section name `firewall_iptables` since v0.9.0 D-1) |
| `ipv6.py` | 841 | firewall_network | IPv6 listener vs UFW v6 rule consistency; on a host without UFW, listeners attributed to the governing filter, no address-family claim (v0.24.1) |
| `network_context.py` | 355 | firewall_network | Interface table, established TCP, sensitive remote ports |
| `services.py` | 1534 | exposure_services | 39 known services, risk context, exposure classification; `_PRIVATE_ADDR` constant retired (v0.7.4 M) — now delegates to `sysinfo._is_private_or_loopback_ipv4`; +6 modern services in v0.8.0 T2 (32 → 38); states include socket-activated (v0.18.1) and condition-unmet — skipped by its own Condition…/ExecCondition (v0.24.1); a single-host UFW source named as such (v0.24.1) |
| `services_state.py` | 243 | health_resilience | Boot-enabled but currently inactive security services (section name `services_health` since v0.9.0 D-1) |
| `ports.py` | 896 | exposure_services | Listening ports analysis, `_parse_ufw_covered_ports()` (v0.4.4 refactor) (section name `ports` since v0.9.0 D-1, was `ports_analysis`) |
| `logs.py` | 1120 | exposure_services | UFW log analysis, brute-force, top IPs (GeoIP optional); hand-rolled private-IP regex retired — now delegates to `sysinfo._is_private_or_loopback_ipv4/_ipv6` (v0.5.6) |
| `log_rotation.py` | 461 | health_resilience | logrotate, journald persistence, SystemMaxUse |
| `auth_log.py` | 383 | access_control | SSH connection log, brute-force detection |
| `ddns.py` | 473 | exposure_services | DDNS client + crossed with open UFW ports |
| `docker.py` | 446 | exposure_services | iptables bypass detection, container port exposure |
| `docker_audit.py` | 867 | system_hardening | daemon.json hardening, privileged containers, sensitive mounts (section name `docker_hardening` since v0.9.0 D-1) |
| `kubernetes.py` | 1440 | system_hardening | **v0.25.0** Kubernetes node: pods' rights through `ctr` (containerd, MicroK8s, k3s) or `crictl` (CRI-O) (privileged, node-handing host paths, host namespaces; kube-system said, not deducted), kubelet anonymous access (10250) and read-only port (10255); the API server (v0.28.0 MicroK8s args file, v0.31.3 a k3s server's journal line); skipped where no kubelet runs |
| `virtualization.py` | 380 | exposure_services | KVM/VirtualBox/VMware/LXC + Snap network packages |
| `samba.py` | 576 | exposure_services | SMBv1, signing, map-to-guest, bind interfaces |
| `smtp.py` | 193 | exposure_services | MTA exposure (Postfix/Exim/Sendmail) |
| `hardening.py` | 685 | system_hardening | sysctl net.* / fs.* (rp_filter, send_redirects, syncookies…) |
| `kernel_hardening.py` | 347 | system_hardening | sysctl kernel.* (ASLR, ptrace_scope, kptr_restrict…) |
| `kernel_modules.py` | 668 | system_hardening | risky modules + apt kernel updates + installed listing (dpkg `ii` filter since v0.4.6) |
| `module_blacklist.py` | 188 | system_hardening | rarely-needed modules kept from loading — modprobe.d blacklist / install directives vs /proc/modules (INFO-only, CIS §3.4) |
| `dev_privileged.py` | 140 | system_hardening | world access on sensitive /dev nodes — /dev/mem,/kmem,/port + raw block devices, stat-only (INFO-only) |
| `root_path.py` | 206 | system_hardening | root PATH integrity — configured PATH (login.defs ENV_SUPATH, sudoers secure_path) free of world-writable / '.' / relative components |
| `package_integrity.py` | 543 | system_hardening | packaged files that differ from the manager's recorded digest — rpm -Va / debsums -c / apk audit / pacman -Qkk, config-filtered (INFO-only, `--exhaustive` only); the files the verifier does not compare counted — dpkg (v0.43.0), rpm `%verify(not md5)` or no digest (**v0.45.0**) |
| `mac_policy.py` | 569 | system_hardening | AppArmor / SELinux state; the 0-profile case is read from securityfs (v0.17.1), because `aa-status` cannot tell "not allowed to look" from "nothing loaded" |
| `updates.py` | 729 | health_resilience | `apt-get -s dist-upgrade`, stale cache, cross-check (since v0.4.4); cache-age INFO option C when no security/regular finding (v0.5.3+); phased-rollout and kept-back counts read from the simulation instead of an "inconsistent" verdict (v0.24.1) |
| `ssh/` (package) | **1817** | access_control | **Split in v0.6.0** from 1296 L monolith. `__init__.py` (64) re-exports for backwards-compat · `_directives.py` (250) `_BadDirective` + `_BAD_DIRECTIVES` + `_apply_bad_directive` + `_WEAK_CIPHERS/_WEAK_MACS/_WEAK_KEX` · `_snapshot.py` (355) 5 dataclasses (HostKeyInfo, PrivateKeyInfo, AuthorizedKeyEntry, KnownHostEntry, ClientConfigEntry) + SSHSnapshot · `_parsers.py` (490) pure parsers + RSA-bits + collect_host_keys + install probe · `_subchecks.py` (658) `check_ssh` + all `_check_*` helpers + v0.10.1 D-4 Rank 1 client-side `ForwardX11` detection (`ssh.x11.forwarding.client`) |
| `file_perms.py` | 1394 | access_control | /etc/passwd, /etc/shadow, sudoers, SSH host keys |
| `suid_audit.py` | 425 | system_hardening | SUID/SGID with whitelist (config.conf), targeted-roots scan |
| `file_capabilities.py` | 351 | system_hardening | **v0.24.0** file capabilities (`security.capability` xattr, read directly — no getcap dependency) on the SUID scan roots; root-equivalent caps outside the measured distro grants → WARN, others INFO, partial walk never "clean" |
| `cpu_security.py` | 187 | system_hardening | **v0.24.0** kernel-reported CPU vulnerability status (/sys/devices/system/cpu/vulnerabilities), mitigation-disabling boot switches, IOMMU (x86) — "Vulnerable" → WARN, the rest INFO |
| `package_authenticity.py` | 281 | system_hardening | **v0.24.0** written-down switches that disable package signature checks — apt trusted=yes / deb822 Trusted / apt.conf, dnf/zypper gpgcheck=0, pacman SigLevel Never/Optional; defaults never inferred; apk 3 `allow-untrusted` in /etc/apk/config |
| `crypto_policy.py` | 144 | system_hardening | **v0.24.0** crypto-policies applied policy (state/current over config): LEGACY → WARN, weakening modules / dated / unknown → INFO, absent mechanism → INFO |
| `world_writable.py` | 304 | system_hardening | **v0.24.0** `--exhaustive` only: GNU/BusyBox `find -xdev` over local on-disk filesystems (tmpfs/proc/overlay/squashfs/network excluded, container storage pruned) — world-writable files, world-writable non-sticky dirs, unowned files; INFO-only, bounded + group-killed; find errors at or under an excluded mount point (a user's FUSE mount) are not a partial sweep (v0.24.1) |
| `user_accounts.py` | 610 | access_control | UID 0 non-root, empty passwords, expired accounts |
| `password_policy.py` | 483 | access_control | PAM pam_pwquality/pam_cracklib, PASS_MAX_DAYS, login.defs |
| `umask.py` | 293 | system_hardening | login.defs, common-session, profile, current process |
| `cron_audit.py` | 374 | system_hardening | Pipe-to-shell (`curl/wget \| sh`), world-writable scripts, unexpected users with root crontabs (section name `cron` since v0.9.0 D-1). The cron *range* validator (`_validate_custom_cron`) lives in `bob/cron/_parse.py`, not here. |
| `disk.py` | 518 | health_resilience | SMART (skip all-virtual since v0.4.4), partition usage, NVMe |
| `backup.py` | 694 | health_resilience | borgmatic / restic / timeshift / duplicati / rclone |
| `memory.py` | 371 | health_resilience | SSD wear, unjustified swap, swappiness |
| `desktop_apps.py` | 152 | health_resilience | GUI app process detection (Brave, VSCode, ExpressVPN…) |
| `ntp.py` | 209 | health_resilience | systemd-timesyncd/chronyd/ntpd active + synced |
| `auditd.py` | 452 | detection | Linux Audit Framework, loaded rules, sensitive file watches |
| `secure_boot.py` | 196 | system_hardening | UEFI state via mokutil/efivars/bootctl |
| `grub.py` | 202 | system_hardening | GRUB bootloader — grub.cfg perms + superuser password (CIS §1.4) |
| `cups.py` | 296 | exposure_services | CUPS print service — cupsd.conf listen address + Browsing (network exposure) |
| `mount_hardening.py` | 208 | system_hardening | /tmp,/var/tmp,/dev/shm effective mount options nodev/nosuid/noexec (CIS §1.1) |
| `core_dumps.py` | 189 | system_hardening | core-dump disposition — core_pattern/systemd-coredump/hard core limit (INFO-only, CIS §1.5) |
| `kexec_lockdown.py` | 174 | system_hardening | kexec_load_disabled + kernel lockdown mode (INFO-only, boot integrity) |
| `faillock.py` | 170 | access_control | PAM account lockout — pam_faillock/tally2 + deny threshold (CIS §5.3, profile-aware) |
| `disk_encryption.py` | 390 | system_hardening | root filesystem on LUKS/dm-crypt — /proc/mounts + dm stack walk (profile-gated: desktop / workstation WARN −1, server INFO); **v0.25.0** the data beside an encrypted root (other local filesystems, disk swap) + N/A in a detected container |
| `polkit.py` | 249 | access_control | polkit rule files — non-root-writable .rules/.pkla = privesc (WARN), ResultAny=yes .pkla (INFO) |
| `fail2ban.py` | 715 | detection | Service state, jails, SSH jail detection |
| `clamav.py` | 544 | detection | DB freshness via mtime, last scan, daemon status |
| `file_integrity.py` | 260 | detection | AIDE/Tripwire installation, DB existence, last check |
| `rootkit.py` | 234 | detection | rkhunter / chkrootkit, DB age, scan age |
| `ssl_certs.py` | 379 | health_resilience | Let's Encrypt, /etc/ssl/private, nginx/apache2/postfix configs |
| `systemd_timers.py` | 340 | health_resilience | pipe-to-shell, world-writable scripts, user-created root timers |
| `firmware.py` | 368 | health_resilience | fwupd pending updates, CPU microcode package |
| `systemd_hardening.py` | 205 | system_hardening | **v0.13.0** `systemd-analyze security` exposure of running services; INFO-only, no deduction |
| `container_security.py` | 300 | system_hardening | **v0.13.0** container self-posture (CapBnd/seccomp/userns/rootfs via `/proc`); suppressed off-container; **v0.15.4** teeth: privileged −3 / CAP_SYS_ADMIN −2 / seccomp-off −1, defaults stay INFO |
| `socket_units.py` | 262 | system_hardening | **v0.13.1** orphan/failed `.socket` units (backing service gone/masked **or** `ActiveState=failed`, any of several triggers; merely-inactive is healthy); empty-`Triggers` internals never flagged; **v0.15.4** teeth: non-loopback orphan −1 |
| `cloud_context.py` | 243 | system_hardening | **v0.13.1** host-side cloud exposure (IMDS-on-link / world-readable user-data); conservative detection (DMI provider, or cloud-init + on-link IMDS); suppressed off-cloud, no cloud API; **v0.15.4** teeth: world-readable user-data −2; IMDS stays INFO |
| `raspberry_pi.py` | 401 | system_hardening | **v0.17.0** Raspberry Pi boot partition: the Imager's `userconf.txt` (a password hash on FAT, which carries no ownership of its own), the first-boot `ssh` marker, and the historical `pi` account when it can actually log in; skipped off-Pi via `skip_if`. No default-password test — that needs `crypt`, removed from the stdlib in Python 3.13 |

---

## Dependency graph

### Centrality — modules most depended upon (top in-degree; recomputed 2026-10-16 on the 0.25.1 work tree)

These are the **stability anchors**. Refactoring them needs care because many modules read from them.

| In-degree | Module | Why central |
|---:|---|---|
| 85 | `scoring` | Every check returns `CheckResult`; `Finding`, `Deduction` types touched everywhere |
| 77 | `checks._run` | Shared subprocess helper with `_C_LOCALE_ENV`, used by every check |
| 36 | `_atomic` | `atomic_write()` + `read_text_capped()` (v0.14.1) — the file-I/O choke point |
| 15 | `sysinfo` | `collect_system_info()`, `detect_network_context()`, `get_user_home()` (sudo-aware) |
| 15 | `output` | Terminal primitives + `sanitize()` / `sanitize_multiline()`. **Count with care**: 7 of the 15 importers use `from bob import output`, a form that a `from bob.output import` grep misses — that undercount once put this row at 10. `scoring.py` took a hard dependency in v0.14.1 (`Finding.__post_init__` sanitises through it), so `output.py` is bedrock too. |
| 10 | `i18n` | `t(key, **vars)` + locale detection — imported by `__main__`, `runner`, `cli`, `output`, `formatter`, `history`, `cis_refs`, `_i18n_safe`, `completion`, `tui._keys` |
| 10 | `_fs` | `strict_is_file` / `strict_is_symlink` (v0.18.0) — the stat-based checks that keep a refused read from reading as "absent" |
| 8 | `report` | `AuditReport` + `NullReport` used by orchestrator + plugin checks |
| 8 | `domain_scores` | `apply_domain_score_override()`, `key_to_domain()`, etc. |
| 8 | `config` | `UserConfig` + `EmailStore` — read by the orchestrator, cron, webhook and manage_logs |
| 7 | `registry` | `ServiceRegistry` + `service_label_to_subkey` — consumed by runner, checks, display, explain |
| 7 | `checks._ufw` | the one parser for `ufw status numbered` (v0.15.0) |
| 6 | `_i18n_safe` | `make_fallback_t` / `t_or_hardcoded` — the English-fallback helper (v0.8.2) |
| 5 | `profiles`, `checks.ports`, `checks.services` | the profile loader, and 2 core checks reused by display/exposure |

### Out-degree — modules with most outgoing imports (top 5; recomputed 2026-10-16 on the 0.25.1 work tree)

These are the **integration points**. They're the entry/orchestration layer.

| Out-degree | Module | Why fan-out |
|---:|---|---|
| 80 | `runner.py` | Imports every check + scoring + display |
| 33 | `__main__.py` | Orchestrator wires runner + cli + report + i18n + sysinfo |
| 12 | `watch.py` | Wraps the full audit loop |
| 11 | `display.py` | Renders findings from many sub-modules |
| 9 | `json_output.py`, `compare.py` | Build the full payload / the baseline from many snapshots |

### Refactoring implication

- **scoring.py** and **checks/_run.py** are bedrock — touching them = risk of broad regression. Cover with extra tests before changing.
- **runner.py** has 80 outgoing imports → if you change a check's signature (e.g. `Finding.template_vars` migration), the impact lands here first.
- The orchestration layer (`__main__.py` + `runner.py`) is the **only place with heavy fan-out**. Everything else is a focused module → safe to refactor in isolation.

---

## Hotspots

### Biggest source files (top 15 — recomputed and re-sorted 2026-10-16 on the 0.25.1 work tree)

> Since v0.6.0, the two former 1k+ L monoliths (`bob/checks/ssh.py`, `bob/cron.py`) are split packages. The biggest *single file* is `bob/explain.py` at 1587 L (the `--explain` TUI plus its EXPLAIN_KEYS table), which overtook the curses TUIs as new check sections backfilled explain content.

| LoC | File | Hotspot reason |
|---:|---|---|
| 1709 | `bob/explain.py` | EXPLAIN_KEYS (242 keys / 62 prefixes) + alias map (emptied v0.9.0 D-3, first live entry v0.10.1) + interactive TUI |
| 1514 | `bob/checks/_run.py` | Shared helpers every check module imports: `_run()` / `run_result()` and the timeout policy, `_C_LOCALE_ENV`, unit and OpenRC state, sysctl fix and boot-drift helpers, package ownership / installation queries and install commands, PAM stack paths, safe path probes |
| 1567 | `bob/tui/cron.py` | Curses TUI for cron wizards (extracted v0.4.1) |
| 1534 | `bob/checks/services.py` | 39 services × detection paths × risk classification (32 → 38 via v0.8.0 T2, 39 in 0.31.4) |
| 1396 | `bob/runner.py` | `_sec()` closure + unified `_SECTIONS` tuple (v0.9.0 D-2) + v0.9.0 D-1 fatal migration error path via `SECTION_RENAMES_V090` |
| 1269 | `bob/display.py` | Renders all sections + risk context blocks + summary box + posture annotation helper (v0.7.2 M-10) + the A1 footer under the summary box (v0.8.0) |
| 2091 | `bob/manage_logs.py` | Full curses TUI: folder picker (tracked dirs) → per-directory list + preview + score chart |
| 1095 | `bob/scoring.py` | ScoreEngine + Finding + Deduction + posture API (v0.7.0 T1) + v0.10.0 D-4 legacy-ignore shim wiring + v0.10.2 I-1 firewall_iptables literal fix |
| 1489 | `bob/__main__.py` | Orchestrator: argv → AuditConfig → snapshots → run_checks() → display |
| 1220 | `bob/_sandbox.py` | v0.7.0 T3 plugin SandboxRunner (Tier 2 in-process restrictions); net −75 L vs v0.7.4 after v0.9.0 TD-1 retired `_run_legacy` + `BOB_SANDBOX_LEGACY` trap door |
| 1158 | `bob/cli.py` | `parse_args()` covers 53 long-form spellings + 21 short options + `_VALUE_TAKING_OPTS` frozenset (v0.7.4) + `--diff [PATH]` (v0.9.0 F-2); `--json-v1` rejection branch with hardcoded EN fallback (v0.9.1 hotfix) |
| 1082 | `bob/checks/firewall.py` | UFW state and rules, firewalld zones / policies / sources, and `resolve_firewall_posture()` — the one firewall answer every summary reads (v0.24.1) |
| 1120 | `bob/checks/logs.py` | UFW log parser + repeated attempts and port scans + GeoIP + IoT detection |
| 817 | `bob/report_markdown.py` | Markdown report + HTML email (MIME multipart) |
| 770 | `bob/output.py` | Low-level terminal primitives (grew with v0.5.x helpers) |

> The biggest *split package* totals: `bob/checks/ssh/` at 1817 L (across 5 files, largest sub `_subchecks.py` at 658) and `bob/cron/` at 1738 L (across 6 files, largest sub 452). Both are net-larger than the pre-split monolith because the split added docstrings and re-export boilerplate, but per-file LoC is now well under the 1000-L soft ceiling.
>
> Notable shrink: `bob/json_output.py` dropped 545 L → 350 L in v0.9.0 F-3 when `--json-v1` and the entire v1 builder path (`_build_v1`, `_populate_v1_full_blocks`, `SCHEMA_V1_REQUIRED_KEYS`, `SCHEMA_V1_FULL_KEYS`) were retired. Cleanest "schema removal" in the v0.7.x → v0.9.x cycle.

### Biggest test files (top 10 — recomputed and re-sorted at v0.14.1)

| LoC | File | Covers |
|---:|---|---|
| 1168 | `tests/test_manage_logs.py` | curses TUI flows (heavy fixturing) |
| 1081 | `tests/test_ssh.py` | sshd_config + host keys + user keys (covers the new ssh/ package via re-exports) |
| 1002 | `tests/test_cron.py` | massive growth post-split (was 382 L) — covers cron/ package via re-exports + new helpers |
| 951 | `tests/test_kernel_modules.py` | risky modules + apt kernel + dpkg ii filter (v0.4.6) |
| 930 | `tests/test_cli.py` | argv parsing + AuditConfig + alias maps |
| 895 | `tests/test_services.py` | 39 services × detection paths × risk classification |
| 865 | `tests/test_domain_scores.py` | per-domain attribution + ScoreCap + TestActiveDomainsIncludesOK (v0.4.6) |
| 807 | `tests/test_logs.py` | UFW log parser + repeated attempts and port scans + IoT dominance |
| 738 | `tests/test_scoring.py` | ScoreEngine invariants, caps, posture API, F1 headline rule |
| 727 | `tests/test_profiles.py` | profile inheritance + overrides + extends chain |

### Tests-to-code ratio (rough proxy for risk — source LoC against the module's main test file(s), recomputed 2026-10-16 on the 0.25.1 work tree; other guards exercise most modules too, so a low ratio is a prompt to look, not a verdict)

| Check / module | Source LoC | Test LoC | Ratio | Verdict |
|---|---:|---:|---:|---|
| `bob/checks/ssh/` (package) | 1817 | 1073 (test_ssh) | 0.59× | SSH is critical. Post-v0.6.0 split, the test file still exercises the public `check_ssh` surface via `bob.checks.ssh.__init__` re-exports — no test churn needed; v0.10.1 client x11 split added dedicated cases |
| `bob/checks/services.py` | 1277 | 891 (test_services) | 0.70× | The source more than doubled since v0.14.1 (615 L — states, socket activation, OpenRC); its main test file grew far less |
| `bob/checks/kernel_modules.py` | 527 | 932 (test_kernel_modules) | 1.77× | Heavily tested — Bug 1 fix (v0.4.6) added 5 tests on top |
| `bob/domain_scores.py` | 689 | 863 (test_domain_scores) | 1.25× | Scoring engine — critical, well tested |
| `bob/cron/` (package) | 1738 | 1002 (test_cron) + 364 (test_cron_audit) | 0.79× | **Refactor done (v0.6.0)** — was 0.60× before split |
| `bob/manage_logs.py` | 1118 | 1167 (test_manage_logs) | 1.04× | Curses UI — hard to test, but test_manage_logs grew significantly (882 → 1108) through the v0.5.x audit |
| `bob/_sandbox.py` | 985 | 662 (test_plugin_sandbox) | 0.67× | v0.7.0 T3 plugin runner — tests pin Tier 2 restrictions + known-bad plugin suite; v0.9.0 TD-1 retired the legacy bypass path (−75 L) |
| `bob/scoring.py` | 1042 | 738 (test_scoring) | 0.71× | Plus the posture-specific files (`test_v0102_posture_iptables_key.py`, `test_v0110_posture_matrix.py`, `test_v0241_firewall_posture.py`); v0.10.0 D-4 back-compat shim covered by `test_v092_baseline_i18n_and_shim.py` + D-4 ignore.yml tests |
| `bob/tui/cron.py` | 1284 | (covered by test_cron) | — | **Still under-tested** — soft-ceiling candidate remaining after v0.6.0 splits; curses code dominates |

---

## Patterns & conventions (snapshot of "how the code is shaped")

### 1. Snapshot + check_xxx separation (every check follows this — except `services.py`, see notes in the check index)

```python
@dataclass
class XxxSnapshot:
    field_a: str
    field_b: int

    @classmethod
    def from_system(cls) -> "XxxSnapshot":
        # ONLY place where subprocess.run() / open() happen
        return cls(field_a=..., field_b=...)


def check_xxx(snapshot: XxxSnapshot, t: TranslationFunc | None = None) -> CheckResult:
    # Pure logic — no system calls, fully testable
    _t = t if t is not None else _identity_t
    result = CheckResult()
    if snapshot.field_a == "bad":
        # v0.5.x: prefer the fused helper instead of warn() + add_deduction() pair
        result.warn_with_deduction(
            message=_t("xxx.bad_a"), key="xxx.bad_a", points=1,
        )
    return result
```

> Note: **55 of 66** check modules use positional `, t` as above (incl. the four v0.13.x additions `systemd_hardening`, `container_security`, `socket_units`, `cloud_context`, the eight v0.21.0 additions, the v0.22.0 `module_blacklist`, the v0.23.0 `package_integrity` and everything added since). The **11** keyword-only checks (`backup`, `cron_audit`, `disk`, `file_perms`, `kernel_modules`, `mac_policy`, `memory`, `password_policy`, `services_state`, `updates`, `user_accounts`) use `, *, t`. No module mixes the two forms. Both forms are valid — the codebase is mid-convergence, no decision yet on which becomes canonical.
>
> Note (v0.5.x): `CheckResult.warn_with_deduction()` and `.alert_with_deduction()` fuse the two-step `warn/alert(...) + add_deduction(...)` pattern into a single call. ~120 sites in `bob/checks/*.py` were migrated during the v0.5.0–v0.5.4 refactor (net −519 LoC). The two-step pattern still works (additive change), but new code should use the fused helpers.

**Why it matters**: pulls the I/O side effects to a single function (`from_system`), making `check_xxx` deterministic for unit tests. **Do not break this contract during refactoring** — it's the foundation for a test suite that runs the checks with no mocks.

### 2. Subprocess via `_run()` helper (every check *module* uses this)

```python
from bob.checks._run import _run, _C_LOCALE_ENV

out = _run("ufw", "status", timeout=10)  # captures, no shell=True, no exception propagation
```

`_C_LOCALE_ENV` is required for any subprocess whose output is parsed with `strptime("%b ...")` (v0.4.3 lesson — `LC_TIME=fr_FR.UTF-8` broke month parsing).

### 3. `result.add_deduction(..., key=...)` mandatory

Every `add_deduction` and (where appropriate) every `warn/alert` carries a stable dotted `key=`. This is the contract for `--ignore`, audit profiles, JSON consumers, and `--explain` lookups. v0.4.2 fixed the last 4 missing keys (firewall.py); v0.4.3 + v0.4.4 covered the rest.

### 4. i18n via `t(key, **template_vars)`

```python
# Real example from bob/checks/ssh/_subchecks.py (a pilot since v0.4.1; package split v0.6.0)
result.warn(
    message=_t("ssh.host_key_rsa_short", name=name, bits=hk.rsa_bits),
    key="ssh.host_key_rsa_short",
    template_vars={"name": name, "bits": hk.rsa_bits},   # pilot v0.4.1
)
```

`template_vars` is **additive** since v0.4.1 — the three pilot checks (ssh, hardening, firewall) populate it, and so do `clamav`, `disk_encryption`, `fail2ban`, `kubernetes` and `mount_hardening` since, plus `kernel_hardening` through the shared `_run.report_boot_drift` helper; every other check module ships without it and rely on `message` being pre-rendered. **Phase 2 Option A** — migrate all checks to set `template_vars`, enabling fully locale-independent JSON output — was deferred to v0.5.0+ and has not been done.

### 5. The active domain set (v0.4.6 fix)

```python
# bob/domain_scores.py::active_domains_from_engine
_actionable = (FindingLevel.OK, FindingLevel.WARN, FindingLevel.ALERT)  # v0.4.6: OK added
```

A domain enters the global score average as soon as any check emits `OK`, `WARN`, or `ALERT`. `INFO`-only domains intentionally stay hidden. **This filter changed in v0.4.6** to fix a scoring inversion after remediation (Bug 2): when `apt upgrade` resolved a WARN, the domain went from "WARN at 8/10" to "OK at 10/10", and the old filter dropped it from the average → score *decreased*. The new filter keeps the now-clean 10/10 in the denominator.

### 6. ScoreEngine usage contract

```python
# v0.14.0: the engine carries the audit profile and applies its severity
# overrides inside apply(). A bare ScoreEngine() applies none — which is what
# left 8 shipped overrides dead until v0.14.0.
engine = ScoreEngine(profile=active_profile)
engine.apply(check_result_1)   # CheckResult may carry ScoreCap(s) via result.set_cap(...)
engine.apply(check_result_2)
engine.finalize()              # processes any caps registered, must come first
apply_domain_score_override(engine)  # then override global with domain average

score = engine.score           # int 0–10
level = engine.level           # RiskLevel.LOW / MEDIUM / HIGH / CRITICAL
```

> Caps are attached to a `CheckResult` from inside the check via `result.set_cap(maximum=N, reason=..., key="...")` — `bob/checks/firewall.py` (inactive UFW → 3; no active firewall → 3 since 0.26.0) is the only file that sets one. `finalize()` applies the cap to the raw score and `compute_domain_scores()` to the domain of the cap's key; since the headline is the domain average, the cap ends up bounding that domain, not the headline — measured: a run whose breakdown said *Score capped at 3 (firewall inactive)* — the 0.25.0 wording, which 0.25.1 changed to *Firewall & Network domain capped at 3/10* — showed `≤ 7/10` overall and *Firewall & Network* at 3/10. `engine.cap(...)` exists too but is discouraged in orchestrators because it scatters cap logic away from the check.

**Critical ordering**: `finalize()` must run before `apply_domain_score_override()`. `engine.set_global_score()` should never be called directly — use the override helper.

---

## Frozen contracts (DO NOT BREAK)

### 1. JSON schema version `"3"` only (legacy `"1"` retired v0.9.0 F-3, `"2"` retired v0.12.0 F9)

`build_json_data(..., schema_version=DEFAULT_SCHEMA_VERSION)` dispatches on the version string. `DEFAULT_SCHEMA_VERSION = "3"` since v0.12.0 F9 (was `"2"` v0.7.0→v0.11.x). **v0.9.0 F-3 retired `--json-v1` and the entire v1 builder path** (`_build_v1`, `_populate_v1_full_blocks`, `SCHEMA_V1_*` removed, net −195 L); **v0.12.0 F9 bumped v2→v3** for the breaking count-key rename (`alerts`→`alert_count`, `warnings`→`warning_count`, for symmetry with `info_count`) — following the clean-cut rule, the v2 constants/builder became v3 in place and the module raises `ValueError` for any `schema_version` other than `"3"`. Within a major:

- Top-level keys cannot disappear, be renamed, or change semantics
- New top-level keys MAY be added (clients ignore unknowns)
- Nested dicts follow the same rule
- Breaking changes bump to `"4"` (next major)

Top-level always-present keys (v3): `schema_version`, `version`, `host`, `timestamp_utc`, `score`, `score_max`, `risk`, `network_context` (object `{context: …}`), `public_ip`, `alert_count`, `warning_count`, `info_count`, `deductions`, `posture_escalation` (object `applied`/`reason_key`/`score_level`), `domain_scores` (object; per domain `score` + `label` + `deductions` + **`active` + `reason`** — the last two new in v0.12.1 so a machine consumer can tell scored from shown-but-not-scored domains and reproduce the headline average). The v3 surface is pinned in `tests/test_json_schema_v2.py`. **Plus, since v0.14.x: `profile`** (the audit profile that produced the result — it changes severities and therefore the exit code) **and `degraded_sections`** (sections whose check raised and were degraded in place; empty list on a healthy run). Also always present: `duration_seconds`; `score_high` / `score_low` (the score uncertainty band); `score_is_upper_bound` (true when a check could not read its input, so the score is a ceiling) with `unverified` (the finding keys behind it); `target` / `target_met` (the `--target N` value and whether the score met it); `unscored_domains` (domains shown but not scored); since v0.52.0, `scope` (`partial`, `check`, `skip`: what the run was asked to read); and, since v0.54.0, `scheduled_run` (null, or who a scheduled audit ran as: `bob-audit`, or root and why). `SCHEMA_V3_REQUIRED_KEYS` holds 27 keys.

`--json-full` additionally emits: `findings`, `services`, `open_ports`, `open_ports_all`, `deductions_raw`, `firewall_drivers` (always when full=True), plus `hardening` and `ipv6` (only when the respective snapshot is passed in). `firewall_stack` was renamed `firewall_drivers` by the v0.9.0 D-1 section rename. `network_context` is a dict in BOTH modes — the A-2 fix (v0.7.0) made it always an object; full mode only *enriches* it with `interfaces` / `connections_count` / `top_remote_ips`, it never changes its type.

### 2. Exit codes (stable public API)

| Code | Constant | Meaning |
|---|---|---|
| `0` | `EXIT_OK` | Clean audit |
| `1` | `EXIT_WARNINGS` | Warnings present |
| `2` | `EXIT_ALERTS` | Alerts present |
| `3` | `EXIT_ERROR` | Technical error (CLI parsing, IO, internal) |
| `4` | `EXIT_TARGET_MISSED` | `--target N` specified and either the score is below N **or anything could not be read** — `score_is_uncertain` (v0.16.2, widened from `score_is_upper_bound`, which stops being true when blindness drops a whole domain and would have opened the gate on the least trustworthy run of all) — a gate fails closed rather than passing on a ceiling. The summary line was aligned with this in v0.16.1; before that it printed `✔ target reached` while the same run exited 4 |

Codes only added, never removed/renamed within a major. Exposed in `bob.__main__`.

### 3. EXPLAIN_KEYS (242 keys, 62 prefixes)

`bob.explain.EXPLAIN_KEYS` is a frozen canonical list. Adding a new key = additive (no breaking change). Renaming a key = breaking, must go through the alias map (`EXPLAIN_KEY_ALIASES`). Removing a key = major bump. Audited against the locale namespace + canonical naming convention in `tests/test_explain.py` and `tests/test_explain_naming_convention.py` (v0.7.0 T2 Sub-scope C).

The `--explain KEY` interactive TUI shows: **title**, **WHY** it matters, **HOW** to fix, a **CIS reference**, an **Also cited in** block naming the same control's number in every other benchmark that covers it, one line per profile (full weight, downgraded to INFO, or the profile's own prose), and a **SCORING** block (domain, tool cap where one applies, pointer to `--breakdown`). The first three (title/why/how) live in `en.json` and `fr.json` under `explain.{key}.{title,why,how}` and are validated for cross-locale parity by `test_locale_coverage.py::TestExplainNamespaceCoverage`. The CIS references are sourced separately from `bob/data/cis_refs.json` (242 entries) via `bob/cis_refs.py::get_cis_ref(key)` / `benchmark_refs(key)` — not stored in the locale files.

### 4. 6 domain keys

`bob.domain_scores.DOMAINS`: `['firewall_network', 'exposure_services', 'access_control', 'system_hardening', 'health_resilience', 'detection']` (v0.20.0: realigned 1:1 with the six display groups; the previous seven keys were BREAKING-removed). These are stable JSON keys; the human labels (`'Firewall & Network'`, etc.) live in `LABELS` and may change.

### 5. Section names: 57 filterable + 10 always-on

`bob --check=list` prints the canonical lists. Filterable sections (`_ALL_SECTIONS` in `runner.py`) gate via `--check` / `--skip`. Always-on sections (`_ALWAYS_ON_SECTIONS`: firewall, firewall_rules, ufw_logging, firewall_drivers, network_context, services, ports, ddns, docker, virtualization — canonical v0.9.0 D-1 names) **run unconditionally** but `--check=firewall` no longer raises "matches no known section" since v0.7.0 M-7 — `validate_check_filters` recognises the token and warns that `--skip` on an always-on section is a no-op. New sections may be added; renaming = breaking. Verified by `test_cli.py`.

### 6. services.json plugin schema v1

`bob/data/schemas/service.schema.json` + `services-list.schema.json` + `plugin-file.schema.json` (Draft 2020-12). User plugins at `~/.config/bob/services.d/*.json` are checked at load time by the registry's own code (required fields, risk value, ports, a port or config file, unique id); an entry that fails is skipped, and `BOB_DEBUG=1` says why. The JSON Schemas themselves are used by the test suite only — `jsonschema` is not a runtime dependency. Schema bumps from v1 to v2 = breaking change with explicit migration path via the `plugin-file.schema.json` `schema_version` wrapper.

### 7. CIS references (242 entries)

`bob/data/cis_refs.json`: stable mapping from finding key → `{ref, code}`. Adding new refs = additive. Removing/renaming = breaking (clients matching on `code` would break).

### 8. CSV column header (`--format csv`) — **BREAKING in v0.7.3**

Pre-v0.7.3 the column was labelled `section` but carried `Finding.nature` strings (`"action"` / `"improvement"` / `"structural"` / `""`) — not audit section names. v0.7.3 I-3 renamed the column header to `nature` to match the actual semantics. The header now has **16 columns** (`host, timestamp, score, score_is_upper_bound, score_low, score_high, risk, alerts, warnings, level, nature, message, detail, fix_cmd, note, key`), so `nature` is **column 11** and `alerts` is column 8. It was column 8 as `section` before the rename, but later releases inserted the score-band columns (`score_is_upper_bound` / `score_low` / `score_high`, v0.16.x) after `score` and appended `key`, which shifted the middle columns — so a consumer must parse by *header name*, not by position.

### 9. Webhook URL scheme — HTTPS-only by default (v0.7.1 I-4)

`bob/webhook.py` rejects `http://` URLs unless `BOB_WEBHOOK_ALLOW_INSECURE=1` is set in the environment. Pre-v0.7.1 BOB happily POSTed audit content (host, IP, finding keys) over plaintext HTTP. v0.7.3 added `HTTPS://` prefix tolerance (case-insensitive scheme check) — pre-v0.7.3 a tool that uppercased the scheme got bogus "must start with https://" rejections.

### 10. Plugin sandbox boundary (`bob/_sandbox.py`) — **defence-in-depth, not security boundary**

v0.7.0 T3 introduced `SandboxRunner` (Tier 2 restrictions) as the **single execution path** for user plugins from `~/.config/bob/checks.d/*.py`. After a sub-agent threat-model audit, the public docs now state explicitly: in-process Python sandboxing in CPython is **not a security boundary** (PEP 416 frozen 2012 — see also the v0.7.0 T3 threat-model note). 3 PoCs documented escape vectors (pathlib.os smuggle / pickle RCE / real `__import__` via stdlib `__globals__`). Real boundary = AppArmor or namespace isolation (open improvement). The `BOB_SANDBOX_LEGACY=1` trap door that bypassed the sandbox **was removed in v0.9.0 TD-1** — there is now no opt-out of the SandboxRunner path.

---

## CLI surface — 53 long-form spellings + 21 short options (alphabetical)

| Option | Section | Purpose |
|---|---|---|
| `--apply` | Remediation | **Execute** the fixes, interactively with a [y/N] prompt each. Requires `--fix`. |
| `--breakdown`, `-B` | Display | Show full score computation path |
| `--check=A,B,...` | Filters | Run only named sections |
| `--detailed`, `-d` | Audit | Write full report file (`bob_*.log` in the saved log directory — `~/.local/share/bob/logs/` by default, asked on first use) |
| `--diff[=PATH]`, `-D` | Comparison | Show only baseline delta; the value is optional — with a path, compares against an arbitrary baseline file (v0.9.0 F-2, cross-machine) |
| `--exhaustive` | Audit | Also run the slow checks — package integrity (v0.23.0, verifier bounded at 1800 s) and the world-writable sweep (v0.24.0); both INFO-only |
| `--explain[=KEY]`, `-e` | Inspection | Structured per-finding explanation; `--explain list` for all |
| `--fix`, `-f` | Remediation | **Dry run** — preview the available fixes; nothing is executed without `--apply` |
| `--fix-journal` | Inspection | **v0.40.0** the journal of `--fix --apply`, its chain checked (exit 0, 2 or 4) |
| `--format=FMT` | Output | One of `json`/`json-full`/`csv`/`markdown`/`html`. Text is the default output when no format flag is set — it is not a valid value of `--format=`. |
| `--french` | i18n | Force French; auto-detected from `$LANG` otherwise (shortcut for `--lang=fr`) |
| `--help`, `-h` | Misc | Print help and exit (no sudo required) |
| `--history` | Comparison | Sparkline of the last 50 scores, table of the last 10 |
| `--html` | Output | Standalone HTML export |
| `--ignore=KEY` | Setup | Add a finding key to `~/.config/bob/ignore.yml` and exit (does not run the audit) |
| `--install-completion` | Setup | Install bash completion + sudo symlink |
| `--install-cron`, `-c` | Automation | Create a scheduled audit: since v0.44.0 `--manage-cron`'s list on a new one (curses TUI + plain fallback) |
| `--json`, `-j` | Output | JSON short form (alias for `--format=json`); emits schema v3 (v2 retired in v0.12.0 F9) |
| `--json-full`, `-J` | Output | JSON full form (alias for `--format=json-full`); emits schema v3 (v2 retired in v0.12.0 F9) |
| `--journals [ACTION]` | Setup | **v0.43.0** what the journals record: show; `on`/`off` CAT[,CAT] (root); `show NAME` prints one journal; **v0.44.0** `max-size SIZE` (root): every journal's ceiling (8M default, 64K–16M), archived past it |
| ~~`--json-v1`~~ | Output | **Retired in v0.9.0 F-3** — passing it now raises a CLIError (hardcoded EN fallback per v0.9.1 hotfix). Schema v3 is the only emitted format. |
| `--lang=CODE` | i18n | Force language (`en` / `fr`); else POSIX auto-detect |
| `--log-days=N`, `-l N` | Audit | UFW log analysis window (default 7) |
| `--log-max-size=SIZE` | Automation | **v0.43.0** retention threshold of the reports' folder (`50M`, `500K`, `2G`, `off`): the oldest go first; the newest and annotated reports are kept, so it is not a hard limit |
| `--manage-cron`, `-C` | Automation | TUI to create (`n`, v0.44.0)/edit (Enter)/delete cron jobs + email book; F2-F7 / Ctrl+G switch wizards from its list |
| `--manage-logs`, `-m` | Automation | TUI to list/preview/delete reports |
| `--manage-team` | Automation | **v0.43.0** the team on a full screen: everything `--team` and `--journals` do |
| `--manage-config` | Automation | **v0.45.0** (B-048) the configuration files BOB audits (SSH, .bashrc, apt sources, Samba): view with findings beside the lines, edit checked before written, copies, restore |
| `--bob-tui` | Automation | **v0.44.0** the menu of every wizard (arrows + Enter, digits, F2-F7; **v0.49.0** F7 runs an audit); Ctrl+G and Esc on a landing screen open it; opens without root; **v0.45.0** `r` relaunches it as root (`sudo bob --bob-tui=SCREEN`), `--bob-tui=SCREEN` opens on one wizard |
| `--min-level=LEVEL` | Filters | Hide findings below severity. Valid values: `warn` or `alert` only (NOT `info` — `info` is the implicit floor). |
| `--no-color`, `-n` (alias `--no-colour`) | Output | Disable ANSI escapes |
| `--offline`, `-o` | Network | No outbound HTTP (public IP lookup + webhook off) |
| `--output=FMT` | Output | Full alias of `--format=` — accepts `csv` / `json` / `json-full` / `markdown` / `html`, case-insensitive (v0.12.1 E-fix + ADV-D2) |
| `--output-dir=PATH` | Audit | Override log dir for this run (non-persistent) |
| `--profile=NAME`, `-p NAME` | Audit | Apply profile (`server`/`desktop`/`workstation`/`container` + user). **A valid name is persisted** as the operator's default for later runs (v0.12.1); an invalid one warns and leaves the saved profile untouched |
| `--quiet`, `-q` | Output | Suppress all output, use exit code |
| `--reconfigure`, `-r` | Setup | Delete the saved configuration and exit (confirms first) |
| `--english` | Config | Force English output (symmetric counterpart of `--french`; overrides `$LANG` detection) |
| `--reset-baseline` | Comparison | Wipe `last_baseline.json` |
| `--test-email` | Integrations | Send a real message through the configured mail transport and exit — proves the email path, no audit runs (v0.17.0) |
| `--test-webhook` | Integrations | POST a minimal smoke payload to the configured webhook and exit — no audit runs |
| `--unignore=KEY` | Filters | Remove a key from `ignore.yml` (counterpart of `--ignore`) |
| `--show-ignored` | Display | Show previously-ignored findings as dimmed lines during the audit (doesn't list `ignore.yml` entries — for that, read the file directly) |
| `--skip=A,B,...` | Filters | Inverse of `--check` |
| `--target=N` | Audit | Score gate; exit code 4 if score < N **or anything could not be read** (v0.16.2 widened this from "is a ceiling": making the bound honest would otherwise have opened the gate). `target` / `target_met` are additive JSON fields |
| `--team [ACTION]` | Setup | **v0.43.0** team perimeters: show; `init`, `grant`, `revoke`, `remove` (root) — confirmation and accountability, not access control |
| `--team-journal` | Inspection | **v0.43.0** the team journal, its chain checked (exit 0, 2 or 4) |
| `--verbose`, `-v` | Output | Print each finding's detail, command, note and CIS reference, plus the listening-port table and `ufw status verbose` |
| `--version`, `-V` | Misc | Print version |
| `--watch[=N]` | Comparison | Re-run every N seconds; the value is optional (default 60), minimum 10 |
| `--webhook=URL`, `-w` | Network | POST audit to webhook (Slack auto / generic) |
| `--webhook-format=FMT` | Network | Force webhook format (`auto`/`slack`/`generic`) |
| `--yes`, `-y` | Remediation | Auto-confirm every fix (requires `--fix --apply`; does not answer `--reconfigure`'s confirmation) |

> Note on `--check=list`: BOB has no separate `--list-checks` flag — pass `list` as the value of `--check` (`bob --check=list`) to print the 57 filterable + 10 always-on section names, each with a one-line description, plus the prefix-matching note and two usage examples. See `man bob(1)` for the full short-option table.

---

## File paths & env vars (external surface)

### Files (read/write at runtime)

| Path | Mode | Purpose | Lifecycle |
|---|---|---|---|
| `~/.config/bob/config.conf` | `0600` | User config (profile, log dir and tracked extra log dirs, suid_whitelist, webhook URL and format) | Created on first run; reconfigure with `--reconfigure` |
| `~/.config/bob/emails` | `0600` | Email address book of the cron notifications (`EmailStore`) | Filled by `--install-cron` / `--manage-cron` |
| `~/.config/bob/services.d/*.json` | r | User plugin services (extends `services.json`) | Created manually by user |
| `~/.config/bob/checks.d/*.py` | r | User plugin checks (Python files) | Created manually; **executed inside the `SandboxRunner` spawn child** (v0.7.0 T3) — see frozen contract #10. The parent never `exec`s plugin source. Since v0.14.1 the loader also rejects non-regular files and bounds the read. |
| `~/.config/bob/profiles/*.conf` | r | User audit profiles | Created manually |
| `~/.config/bob/ignore.yml` | `0600` | Persistent ignore list — written via `atomic_write(..., mode=0o600)` since v0.6.1 I-6 | Built with `--ignore=KEY` |
| `~/.config/bob/last_baseline.json` | `0600` | Baseline for `--diff` | Auto-rewritten after each audit; `--reset-baseline` clears |
| `~/.config/bob/history.jsonl` | `0600` | Score history (rotates at 1000) | Append-only after each audit |
| `~/.config/bob/recurrence.json` | `0600` | Consecutive-audit finding counter — `atomic_write(..., mode=0o600)`; relying on umask would leave it world-readable | Updated each audit |
| `~/.local/share/bob/logs/bob_YYYYMMDD_HHMMSS.log` | `0600` | Detailed audit report (`-d`) — `os.open(..., 0o600)` | One per `-d` run; managed via `--manage-logs` |
| `<report>.state` | `0600` | **v0.39.0** the run's baseline + history line, owned like the report | One per `-d` run; moved/deleted with its report |
| `<report>.note` | `0640` root:report's group | **v0.39.0** notes journal (`bob/annotations.py`) | Written by `sudo bob --manage-logs`; moved/deleted with its report |
| `/var/log/bob/fixes.journal` | `0640` root:adm, `chattr +a`; directory `0750` root:adm | **v0.40.0** journal of `--fix --apply` (`bob/fix_journal.py`) | Written by `sudo bob --fix --apply` (and notes from `--manage-logs`); never rewritten by BOB; `chattr -a` needed to remove it |
| `/var/log/bob/team.journal` | `0640` root:adm, `chattr +a` (same directory) | **v0.43.0** team journal (`bob/team_journal.py`): attempts outside a declared perimeter, unattributed actions, declaration changes |
| `/var/log/bob/cron.journal`, `admin.journal` | `0640` root:adm, `chattr +a` (same directory) | **v0.43.0** journals of what was done with BOB, whoever did it (`bob/journals.py`) |
| `/var/log/bob/<name>.journal.0001`… | as the journal, `chattr +a` kept | **v0.44.0** archives of each journal past its ceiling (`bob --journals max-size`): never renamed again, never deleted by BOB; the next file chains onto the archive's last line |
| `/etc/bob/journals.conf` | `0644` root | **v0.43.0** what is recorded (`bob --journals`), written by BOB only |
| `/etc/bob/team.conf` | `0644` root | **v0.43.0** team declaration (`bob/team.py`), written by `bob --team` only |
| `/usr/local/bin/bob` | exec | Sudo PATH symlink to pipx venv binary | Created by `--install-completion` |
| `/etc/bash_completion.d/bob` | r | Bash completion script | Created by `--install-completion` |
| `/usr/local/bin/bob-{slug}` | exec | Cron wrapper script. `{slug}` is the slugified user-entered name via `bob/cron/_parse.py::make_slug(name)` (re-exported from `bob.cron`) — lowercased, non-alphanum → `-`, stripped. Runs `bob --quiet --detailed` plus the profile / language / network options chosen in the wizard (v0.16.1); before that the audit line was fixed, so a root cron silently used root's saved profile and cron's bare `$LANG` | Created by `--install-cron` |
| `/etc/cron.d/bob-{slug}` | r | Cron entry (system) — same `{slug}` rule | Created by `--install-cron`; managed by `--manage-cron` |
| `/etc/systemd/system/bob-audit-{slug}.timer`, `.service` | `0644` root | **v0.53.0** (block B) the scheduled audit as a hardened systemd timer, on a host run by systemd — instead of the cron entry; the timer's `# BOB timer` header holds what `--manage-cron` lists | Created by `--install-cron` or by a move from `--manage-cron` |
| `/var/lib/bob/audit/` | `0700` | **v0.53.0** (B-055 step 5) home of the system account `bob-audit` the scheduled audits run as: `.config/bob` (settings, history, baseline), `logs/` (reports) | Created by `--install-cron` once confirmed (the commands through the caller's sudo or doas) |

> When BOB runs under `sudo`, all writes to `~/.config/bob/` are auto-`chown`-ed back to `$SUDO_USER` (since v0.3.6); under `doas`, to `$DOAS_USER` (since 0.25.1, `sysinfo.invoking_user_name`).

### Environment variables

| Var | Effect |
|---|---|
| `BOB_SHARE` | Override package data dir (locales/, data/) — for distro packaging (`/usr/share/bob/`) |
| ~~`UFW_AUDIT_SHARE`~~ | **Removed in v0.6.0** after v0.4.2 → v0.5.4 deprecation chain. Installers still setting it will see no effect — update them to `BOB_SHARE`. |
| `BOB_DEBUG` | Set to any non-empty value to install a real logging handler (`bob/__init__.py`, v0.13.3) and print the full traceback on a fatal error |
| `NO_COLOR` | Any non-empty value disables colour ([no-color.org](https://no-color.org) semantics) — honoured since v0.13.3 |
| `FORCE_COLOR` | Any non-empty value forces colour ON even when stdout is not a terminal — the v0.14.0 escape hatch for the new TTY auto-detection |
| `BOB_WEBHOOK_ALLOW_INSECURE` | Set to `"1"` to permit `http://` webhook URLs. Default behaviour rejects plaintext to avoid leaking audit metadata (added v0.7.1 I-4). |
| ~~`BOB_SANDBOX_LEGACY`~~ | **Removed in v0.9.0 TD-1.** Previously bypassed the v0.7.0 T3 plugin sandbox; no longer honored — the `SandboxRunner` is now the only execution path. |
| `SUDO_USER`, `DOAS_USER` | Auto-detected (`DOAS_USER` since 0.25.1; `SUDO_USER` wins) — controls config path resolution and chown-back |
| `LC_ALL` / `LC_MESSAGES` / `LANG` | POSIX locale detection (`fr_*` → French, else English fallback) |
| `LC_TIME` | Not read directly, but forced to C through `LC_ALL=C` in `_C_LOCALE_ENV` for subprocesses — avoids `strptime("%b ...")` regressions under `LC_TIME=fr_FR.UTF-8` (v0.4.3 fix) |

> **Honoured since v0.13.3**: `NO_COLOR` env var — read in `bob/output.py::init()`, reaching the same state as the `--no-color`/`-n` CLI flag ([no-color.org](https://no-color.org) semantics: any non-empty value disables, empty is ignored). **Honoured since v0.14.0**: TTY auto-detection — `output.supports_color()` is now wired into `init()`, with resolution order `--no-color` → `NO_COLOR` → `FORCE_COLOR` (new escape hatch) → `isatty()`. Redirected output no longer carries ANSI; set `FORCE_COLOR=1` to restore the old behaviour. This was the BREAKING change flagged here as reserved for v0.14.0.

---

## Tests-to-source mapping (471 test files cover 132 non-`__init__` modules)

Naming convention: `tests/test_<module_basename>.py` mirrors `bob/<module>.py` or `bob/checks/<module>.py`. Some shared tests:

| Test file | Covers |
|---|---|
| `test_scoring.py` | `bob/scoring.py` (engine, Finding, Deduction, FindingLevel, warn_with_deduction/alert_with_deduction helpers v0.5.x) |
| `test_domain_scores.py` | `bob/domain_scores.py` + active set + TestActiveDomainsIncludesOK (v0.4.6) |
| `test_domain_scores_mapping_complete.py` | AST-based parity check: every check prefix has a `_PREFIX_TO_DOMAIN` entry (v0.5.x) |
| `test_breakdown.py` | `bob/breakdown.py` (score transparency display) |
| `test_golden_scenarios.py` | End-to-end scoring scenarios — 32 tests across 9 classes (clean, hardened, desktop, poorly configured, firewall inactive, Debian minimal, tool caps, stability, multi-domain), introduced v0.3.0 |
| `test_json_schema_v2.py` | JSON output contract — frozen + drift detection (name kept from the v2 era; it pins the current v3 schema) |
| `test_services_schema.py` | Plugin services JSON Schema (Draft 2020-12) |
| `test_locale_coverage.py` | All `t()`/`_t()` keys exist in both `en.json` and `fr.json` (AST-based since v0.4.5; AST-coverage hardened in v0.5.x) |
| `test_template_vars_migration.py` | Phase 2 migration debt visibility (v0.4.2) |
| `test_compare.py` | Baseline + delta logic |
| `test_correlation.py` | 6 compound-risk rules |
| `test_recurrence.py` | Consecutive-audit counter |
| `test_exit_codes.py` | Exit code public API |
| `test_explain.py` | EXPLAIN_KEYS, alias map, freeze policy |
| `test_cis_refs.py` | 242 CIS references mapping |
| `test_degraded.py` | Graceful behavior when `ss` / `iptables` / `journalctl` absent |
| `test_html_output.py`, `test_csv_output.py`, `test_markdown_output.py` | Output formatters |
| `test_webhook.py` | Generic + Slack payload, `--offline` strict mode |
| `test_formatter.py` | Locale-independent reconstruction via `template_vars` (v0.4.1) |

---

## Architectural decisions (active, do not undo without discussion)

### Kept

- **Audit-only by default** (no auto-fix without explicit `--fix --apply`). Foundational security stance.
- **Zero runtime deps outside stdlib**. Major asset for distro packaging; preserve at all costs.
- **Snapshot + check_xxx separation**. Enables the entire test suite to run with no mocks.
- **Equal-domain weighting** in global score. All active domains contribute equally — intentional, retained through v0.10.x. The "main architectural question for v0.3.0" was answered: keep equal weighting.
- **JSON schema_version dispatch** (v0.7.0 T2). `DEFAULT_SCHEMA_VERSION="3"` since v0.12.0 F9; the `"1"` legacy path and `--json-v1` were retired in v0.9.0 F-3, `"2"` in v0.12.0 (any non-`"3"` value now raises `ValueError`). Breaking changes = `"4"` + major bump.
- **EXPLAIN_KEYS frozen** with alias map for renames. 242 keys / 62 prefixes today (v0.7.0 baseline was 117 / 30; v0.8.0 drift batch backfilled 51 missing WARN/ALERT findings → 168 / 45; v0.10.1 D-4 Rank 1 added `ssh.x11.forwarding.client` → 169 and registered the first live `EXPLAIN_KEY_ALIASES` entry since v0.9.0 D-3 emptied it; later check sections grew the list to 226 — see `tests/test_explain_coverage.py` whitelist for the closed-gap ledger).
- **`OK` in active domain set** (Bug 2 fix in v0.4.6). `INFO`-only domains stay hidden by design — terrain-validated boundary.
- **`bob/_atomic.py::atomic_write(path, content, *, mode=)` single source of truth** (v0.6.1). Every persistent write goes through a tmp + `os.replace` rename + explicit mode (no umask surprises) + `fsync(fd)` + `fsync(dir_fd)` for crash-safety (v0.7.1 M-2) + `tempfile.mkstemp` unique tmp name (v0.7.2 M-7). The mode parameter exists specifically to support the cron wrapper script (0o755) regression seen in v0.5.7. Imported by 36 modules, among them `cron/_io.py`, `config.py`, `compare.py`, `history.py`, `recurrence.py`, `ignore.py`, `cron/_install.py`, `tui/cron.py`. **Do not re-introduce hand-rolled `open(tmp, 'w')` + `os.replace` snippets.**
- **`bob/_tty.py::safe_input` single EOFError-swallowing wrapper** (v0.6.1 I-2). Replaces every bare `input()` in non-curses contexts so that piped/non-TTY invocation never crashes with an uncaught EOFError. Do not call `input()` directly in new code.
- **Private-IP detection unified** to `sysinfo._is_private_or_loopback_ipv4/_ipv6` (v0.5.6 + v0.7.4 M for services.py). Single source of truth — the hand-rolled regex in `bob/checks/logs.py` and the `_PRIVATE_ADDR` constant in `bob/checks/services.py` were the last duplicates and are now retired. Do not re-introduce ad-hoc CIDR matching.
- **Posture escalation API** (v0.7.0 T1). `ScoreEngine.set_posture` records firewall-broken state; `effective_level` lifts the displayed risk; `posture_escalation` returns the floor + reason. Consumer outputs (text, JSON v3, HTML, Markdown, history, the `-d` report) all propagate via the `unpack_posture_escalation` defensive unpacker + `_compute_posture_annotation` display helper (v0.7.2 M-10). Decouples posture from raw score so a high-scoring host with `ufw inactive` still shows HIGH.
- **`SandboxRunner` as single plugin execution path** (v0.7.0 T3). `plugin_checks.py` delegates to `bob/_sandbox.py::SandboxRunner` — no direct `exec(plugin_src)`. The `BOB_SANDBOX_LEGACY=1` trap door was **removed in v0.9.0 TD-1** (no opt-out remains). Threat-model recadré (defence-in-depth, not security boundary).
- **HTTPS-only webhook by default** (v0.7.1 I-4). `bob/webhook.py` rejects `http://` URLs unless `BOB_WEBHOOK_ALLOW_INSECURE=1`. Prevents plaintext leak of host + IP + finding keys.

### Discarded (do not re-attempt)

- **M7 — Lazy `_PLUGIN_DIR` resolution.** Attempted in v0.4.3, broke 20 tests that patch `bob.registry._PLUGIN_DIR`. The "SUDO_USER changes mid-process" scenario doesn't happen in practice (BOB is one-shot per audit). Decision **permanent** (frozen 2026-05-15).
- **`registry.py` SUDO_USER import-time capture** — **kept, deliberately.** `_PLUGIN_DIR = get_user_home() / ".config" / "bob" / "services.d"` is resolved once at import (`registry.py:47`). BOB runs one-shot per audit, so "SUDO_USER changes mid-process" does not arise, and `tests/test_registry.py` patches `bob.registry._PLUGIN_DIR` directly. This is the same decision as the M7 bullet above — the two must not be read as contradicting each other. (Before v0.14.1 this bullet said the opposite and would have led a maintainer to re-attempt exactly what M7 froze.)
- **`formatter.py` legacy API path** with optional positional `template_vars` — discarded; keyword-only since v0.4.1.
- **In-process Python sandbox as security boundary** — explicitly discarded after v0.7.0 T3 sub-agent threat-model audit (3 PoCs of escape: pathlib.os smuggle / pickle RCE / real `__import__` via stdlib `__globals__`). `bob/_sandbox.py` is defence-in-depth only; real boundary = AppArmor or namespace isolation (open improvement). Do not claim cryptographic isolation from the SandboxRunner in user-facing docs.
- **Pre-v0.7.3 CSV column header `"section"`** carrying `Finding.nature` strings — discarded as a misleading label. Header is now `"nature"` (breaking, audited via `test_csv_output.py`).
- **Hand-rolled IPv4/IPv6 private-range matching** in checks — discarded; delegate to `sysinfo._is_private_or_loopback_ipv4/_ipv6`.

### Deferred (still open after v0.14.1)

- **Phase 2 Option A — full `Finding.template_vars` migration** on every check module that does not set it yet (9 of the 66 check modules do). Currently `template_vars` is additive on 9 (the 3 pilots ssh, hardening, firewall, plus clamav, disk_encryption, fail2ban, kubernetes, kernel_hardening (via `_run.report_boot_drift`), mount_hardening). Full migration would allow `Finding.message` to be derived from `(key, template_vars)` entirely, enabling locale-independent JSON output. **Largest single chunk of refactor work pending.** Did not land across v0.5.x → v0.10.x.
- **F-1 parallel checks** — `ThreadPoolExecutor` snapshot+check fan-out (Option B per the v0.10.0 thread-safety audit). **Tranché DEFER indéfiniment in the v0.11.0 plan — do not re-propose each cycle.**
- ~~**D-4 Rank 2–8 sub-check splits**~~ — **KILLED in v0.11.0**: the 13 inert shim entries were removed (behaviour-preserving); `SUBCHECK_RENAMES_V100` keeps the single live Rank 1 entry. Original note: — the remaining 7 ranked candidates (ssh dsa/weak crypto, samba shares, kernel modules, auditd rules, journald, firewall duplicates) after Rank 1 (ssh.x11) shipped in v0.10.1. Planned as a KILL bundle in v0.11.0. The `SUBCHECK_RENAMES_V100` shim already covers all 8 ranks for ignore.yml back-compat.
- ~~**M-3 ssh client `Host`-scope semantics**~~ — **SHIPPED in v0.11.0** (BREAKING): directives inside a restricted `Host` block are now scope-aware and emit `ssh.x11.forwarding.client_scoped` as INFO without deduction. Original note: — `_check_client_config` ignores `entry.host`, so directives in restricted `Host` blocks fire as if global (a contract leak surfaced by the v0.10.1 explain text recommending per-`Host` restriction). Needs design (which `Host` scopes WARN vs INFO?), applies to 4 directives at once. Planned for v0.11.0.
- **M3 cosmetic** — `os.path` → `pathlib` in remaining files. Pure cosmetic; partially absorbed during v0.5.x audits, but not driven to completion.
- **AUR PKGBUILD** — community contribution welcome.
- **Tighter AppArmor lock-down** — read-only on /etc/, /proc/, /sys/; deny exec of non-whitelisted; restrict network egress to known endpoints. Deferred to a future hardening pass — also the **real boundary** for plugin sandbox (see Discarded above).
- ~~**v0.8.0 deferred contract (D-1 to D-4)**~~ — D-1/D-2/D-3 shipped in v0.9.0; D-4 shim foundation v0.10.0, Rank 1 shipped v0.10.1, Rank 2–8 KILLED in v0.11.0. Contract fully closed.
- ~~**Compare breakdown diff**~~ — killed in v0.8.4 (zero user signal after 5 majors).

### Known debt (post-v0.14.1)

- `bob/manage_logs.py` (1118 LoC) — UI heavy, curses, but tests/source ratio is ~1×. Accept as-is.
- `bob/_sandbox.py` (985 LoC; v0.9.0 TD-1 dropped the legacy bypass path, regrown since) — single-file sandbox runner. Soft-ceiling candidate but cohesive (single responsibility); split would scatter the in-process restriction policy. Accept as-is for now.
- `bob/tui/cron.py` (1284 LoC) is the largest single-file curses unit after the v0.6.0 splits. Soft-ceiling candidate but works — touching curses code is high-risk-for-low-reward, and the v0.5.7 targeted audit already swept it.
- ~~`bob/checks/ssh.py` (1296 LoC)~~ **Done in v0.6.0** — split into the `bob/checks/ssh/` package (5 files, largest `_subchecks.py` at 658 L). Contract preserved via `__init__.py` re-exports.
- ~~`bob/cron.py` (1204 LoC)~~ **Done in v0.6.0** — split into the `bob/cron/` package (6 files since v0.16.1, largest 452 L). Test file grew from 382 → ~850 L over the cycle.
- `bob/runner.py` `_sec()` closure pattern works but adds an extra layer of indirection. Was a refactor in v0.3.5 (-295L from previous form). Could potentially flatten further, but not urgent.

---

## CI matrix (validated cross-distro on every PR)

`.github/workflows/integration.yml` runs BOB inside containers of:
- Debian 12 (bookworm), Debian 13 (trixie)
- Ubuntu 22.04, 24.04, 26.04
- Kali Rolling
- Fedora 44
- openSUSE Leap 16.0 (zypper), Alpine 3.24 (musl, BusyBox, OpenRC) — since 0.28.2, which also
  replaced the end-of-life Ubuntu 25.04 and Fedora 41

plus an emulated arm64 job (`debian:bookworm-slim` under QEMU, `ci/arm64_smoke.sh`) that refuses to pass unless `uname -m` says `aarch64`, and since 0.53.0 a `debian-package` job (Debian 13: `dpkg-buildpackage` with the suite, lintian without error, the `.deb` installed and an audit run from it). Each container job asserts: exit code ≤ 3, no locale sentinel keys `[xxx.yyy]`, no Python tracebacks. The container matrix shipped 2026-05-17. `integration.yml` runs on every push to `main` (and `v*.x`) and on every pull request to `main`; `tests.yml` on every push and pull request.

`.github/workflows/tests.yml` runs the full pytest suite on Python 3.10 / 3.11 / 3.12 / 3.13 / 3.14 (matching the support policy declared in `pyproject.toml` classifiers), plus a separate `lint` job running the ruff correctness gate over `bob/` (v0.13.3; `.ruff.toml` ignores nothing since v0.14.0).

`.github/workflows/publish.yml` triggers on a bare SemVer tag push (`X.Y.Z`, since 0.21.0; the legacy `v*` pattern is kept so the last `v`-tagged release still matches): full tests + sdist/wheel build + PyPI publish via Trusted Publishing (OIDC, no token) + GitHub Release.

### Release-engineering CI guards (5 permanent + the ruff gate)

1. **integration-first** — the distro matrix is expected green before a release tag is pushed. This is a **convention, not an enforced edge**: `integration.yml` triggers on push/PR, `publish.yml` on `v*` tags with `needs: test → build → publish`; no dependency links the two workflows.
2. **smoke-after-commit** — `pip install .` non-editable + smoke import on CI (closes the v0.6.0/v0.6.1 wheel-missing-subpackage class — see `pyproject.toml::find = ["bob*"]` glob).
3. **version-consistency** — guards `bob/__init__.py::__version__` vs `pyproject.toml::version` vs `CHANGELOG.md` (closes the v0.7.0b1→b2 `__version__` drift).
4. **doc-version-consistency** — `tests/test_doc_version_consistency.py` (v0.8.0) pins **11 files** against `pyproject.toml::version` through 6 test functions (3 man pages, both `README_TECH`, `debian/changelog`, the rpm spec, and all 4 changelogs), so a release cannot ship with a doc still naming the previous version.
5. **smoke-plugin** — runs a known-good user plugin under `SandboxRunner` on `tests.yml` + `integration.yml` (closes the 4th release-engineering bug class identified during T3).

---

## Quick references

- **Add a service**: edit `bob/data/services.json` (38 entries, schema in `bob/data/schemas/`). No Python code change. See [README_DEV.md § Adding a service](README_DEV.md).
- **Add a language**: copy `bob/locales/en.json` → `bob/locales/de.json`, translate all 6753 values keeping the exact key tree, then append `"de"` to `SUPPORTED_LANGS` in `bob/i18n.py` (currently `("en", "fr")`). `cli.py` validates the *shape* since v0.14.1 (`_LANG_RE = ^[A-Za-z]{2,3}([_-][A-Za-z]{2,4})?$`, enforced by `_validate_lang`) — a well-formed but unsupported code still falls back to English, while a path-shaped value is rejected outright and `i18n.init()` falls back to `DEFAULT_LANG` if the file is missing.
- **Add a check** (full checklist):
  1. Create `bob/checks/foo.py` with `FooSnapshot.from_system()` + `check_foo(snapshot, t)` (follow the pattern of an existing simple check, e.g. `ntp.py`).
  2. Wire in `bob/runner.py`: add the import at the top, add a `_Section` entry to the `_SECTIONS` tuple (`bob/runner.py`, v0.9.0 D-2) — `_ALL_SECTIONS` is *derived* from it (`tuple(s.name for s in _SECTIONS if not s.always_on)`) and cannot be appended to, and invoke via `_sec("foo", foo_snapshot, check_foo)` in the appropriate GROUP block.
  3. Add locale keys to `bob/locales/{en,fr}.json`: at minimum a `sections.foo` title plus any `t("foo.xxx")` keys your check emits (validated by `test_locale_coverage.py`).
  4. Add the test file `tests/test_foo.py` (the suite will auto-discover it).
  5. Add the prefix `"foo"` to `bob/domain_scores.py::_PREFIX_TO_DOMAIN` — `tests/test_domain_scores_mapping_complete.py` fails on an unmapped prefix unless it is allow-listed there with a reason (an unmapped prefix scores under the `firewall_network` catch-all).
  6. Add EXPLAIN_KEYS entries in `bob/explain.py` for every WARN/ALERT key the check emits — `tests/test_explain_coverage.py` fails on an uncovered one (INFO-only keys are optional).
- **Add an explain key**: append to `EXPLAIN_KEYS` in `bob/explain.py` + write title/why/how/CIS in both `en.json` and `fr.json`. `test_locale_coverage.py::TestExplainNamespaceCoverage` enforces parity.
- **Bump a version** — files to touch (verified with `grep -rl "<previous version>"` at each refresh; the `version-consistency` guard (v0.7.0) covers the source files, and the `doc-version-consistency` guard (v0.8.0) the 3 man pages, the 2 README_TECH badges, `debian/changelog`, the rpm spec and the 4 changelogs; the README banners and TESTING still need a manual touch):
  - **Source/build** : `bob/__init__.py::__version__` · `pyproject.toml::version` · *(the 3 schema `$id` URLs in `bob/data/schemas/*.schema.json` are deliberately **not** bumped — pinned at `v0.6.2` for eight minors; a `$id` is a published identifier, not a version stamp)*
  - **READMEs (ASCII banners)** : `README.md` · `README_FR.md` · `DOCUMENTS/README_TECH.md` · `DOCUMENTS/README_TECH_FR.md`
  - **shields.io badges** : `DOCUMENTS/README_TECH.md` and `DOCUMENTS/README_TECH_FR.md` (`![Release](https://img.shields.io/badge/version-vX.Y.Z-...`)
  - **Changelogs (short + full, EN + FR — 4 files)** : `CHANGELOG.md` · `CHANGELOG_FR.md` · `DOCUMENTS/CHANGELOG_FULL.md` · `DOCUMENTS/CHANGELOG_FULL_FR.md`
  - **Test journal** : `DOCUMENTS/TESTING.md` and `DOCUMENTS/TESTING_FR.md` (new release row + section)
  - **Man pages `.TH` lines (3 files)** : `man/bob.1` · `man/bob.conf.5` · `man/bob-profile.5`
  - **Distro packaging** : `debian/changelog` · `packaging/rpm/bob.spec` (`Version:` field)
  - Then bring the release to `main` and tag it there (two branches since 0.29.0: `main` for releases, `unstable` for the work in progress — the five steps are in `DOCUMENTS/CI.md`, *Branches*): assemble and commit on `unstable`, fast-forward `main` (`git checkout main && git merge --ff-only unstable`), `git push origin main`, wait for the `Tests` and `Integration` runs on `main` to finish green, then push the bare tag `X.Y.Z` (no `v` since 0.21.0: `git tag -a X.Y.Z` + `git push origin X.Y.Z`) — `publish.yml` publishes to PyPI via OIDC, and its `ci-green` job refuses a commit that never ran green on `main`.

---

## Numbers at a glance

| Metric | Value | Source |
|---|---:|---|
| Python source (bob/) | 53,849 LoC across 137 files (0.26.0 work tree) | `find bob -name '*.py' | xargs wc -l` |
| Tests | 697 test files, ~11512 functions, **34991 collected** (0.58.0) | `pytest --collect-only -q` |
| Runtime deps outside stdlib | **0** | `pyproject.toml` |
| Optional runtime deps | `geoip2` (IP geolocation) | `pipx inject bodyguard-of-bits geoip2` |
| Distro CI matrix | 9 distro containers + 1 emulated arm64 job + 1 Debian package job | `.github/workflows/integration.yml` |
| Python versions tested | 3.10, 3.11, 3.12, 3.13, 3.14 | `.github/workflows/tests.yml` + `pyproject.toml` classifiers |
| Locale keys | 6753 EN ↔ 6753 FR (strict parity) | `bob/locales/{en,fr}.json` |
| EXPLAIN_KEYS | 242 (in 62 prefixes) | `bob.explain.EXPLAIN_KEYS` |
| CIS references | 242 primary (91 CIS Ubuntu 22.04 + 7 CIS Docker 1.6 + 7 CIS Kubernetes 2.0 + **1 CIS Red Hat 8/9** + 136 BOB-authored best-practice) + **339 cross-benchmark citations** on 95 keys (91 CIS Debian 12 + 82 CIS Debian 13 + 91 CIS Ubuntu 24.04 + 75 CIS Ubuntu 26.04, the last Level 1 only as ComplianceAsCode publishes it since 20 November 2026; sourced from ComplianceAsCode/content by `scripts/gen_cis_benchmarks.py`, which also re-bases the primary Ubuntu 22.04 numbering onto CAC v2.0.0 from the rule anchor) | `bob/data/cis_refs.json` |
| Known services | 39 | `bob/data/services.json` |
| Score domains | 6 | `bob.domain_scores.DOMAINS` |
| `_PREFIX_TO_DOMAIN` mappings | 67 (since v0.5.x explicit table) | `bob.domain_scores._PREFIX_TO_DOMAIN` |
| Filterable sections (`--check` / `--skip`) | 57 | `bob --check=list` |
| Always-on sections (recognised by `--check` since v0.7.0 M-7) | 10 | `bob.runner._ALWAYS_ON_SECTIONS` |
| Audit profiles | 4 built-in (server / desktop / workstation / container — all first-class) + user | `bob/data/profiles/` |
| CLI options | 53 long-form spellings (aliases such as `--no-colour` included) + 21 short | `bob.cli.parse_args` |
| Doc files | 26 public markdown (20 in `DOCUMENTS/` + 6 at the repo root) + 3 man pages | `DOCUMENTS/` + `man/` |
| JSON schema_version | `"3"` only (v1 retired v0.9.0 F-3, v2 retired v0.12.0 F9) | `bob.json_output.DEFAULT_SCHEMA_VERSION` |
| Release-engineering CI guards | 5 — 3 workflow-level (integration-first / smoke-after-commit / smoke-plugin) + 2 pytest guards (`tests/test_version_consistency.py`, `tests/test_doc_version_consistency.py`) **plus the ruff correctness gate** (v0.13.3, `bob/` only, nothing ignored since v0.14.0) | `.github/workflows/*.yml` |
| Version | 0.58.0, released 2026-12-22 (bare SemVer, no `v` prefix since 0.21.0) | `pyproject.toml::version` |
| Supported branch | 0.58.x (everything ≤ 0.57.x is EOL — latest-minor-only policy) | `SECURITY.md` |
| First release | v0.1.0 (2026-04-26) | `CHANGELOG.md` |

---

© 2026 Cédric Clauzel
