"""v0.53.0 (B-055 step 5, block A) — --install-cron and the account bob-audit.

Once the job is written, the wizard says under which account it will run
(bob/audit_account.py). The account missing, it offers to create it: the
commands shown whole, then run one after the other through the person's own
sudo or doas after a confirmation, the first that fails stopping the rest —
and with them, once, the copy of root's settings the scheduled audit used
(config.conf, ignore.yml), decided with the user on 13 December 2026. The
account is read again afterwards: a code 0 proves nothing. An account that
exists but does not fit is said, never changed.
"""

from __future__ import annotations

import subprocess

from bob import audit_account as A


def lines(t, o: "A.Offer", prefix: "list[str] | None") -> "list[str]":
    """What the wizard says of the account, the commands included; *prefix*
    None: neither sudo nor doas to run them through, said."""
    if o.state.why == "ok":
        return [t("install_cron.account.ok", account=A.NAME, logs=str(A.LOGS), config=str(A.CONFIG))]
    if o.state.why != "absent":
        return [t("install_cron.account.unfit", account=A.NAME, why=t("audit_account.why." + o.state.why))]
    if not o.create:
        return [t("install_cron.account.absent", account=A.NAME), t("install_cron.account.no_tool")]
    out = [t("install_cron.account.absent", account=A.NAME), t("install_cron.account.create_head")]
    out += ["    " + s.said(prefix or []) for s in o.create]
    if o.copy:
        out.append(t("install_cron.account.copy_head", files=", ".join(o.copied)))
        out += ["    " + s.said(prefix or []) for s in o.copy]
    if prefix is None:
        out.append(t("account_new.no_privilege"))
    return out


def run(steps, prefix: "list[str]", runner=None) -> "list[tuple[object, int]]":
    """Each step through *prefix*, until one fails: [(step, code)]."""
    runner = runner or (lambda argv: subprocess.run(argv).returncode)
    ran = []
    for step in steps:
        try:
            code = runner(prefix + list(step.argv))
        except OSError:
            code = 127
        ran.append((step, code))
        if code != 0:
            break
    return ran


def after(t, ran, prefix: "list[str]", state_now: "A.State") -> "list[str]":
    """What was done, read again."""
    out = []
    failed = next(((s, c) for s, c in ran if c != 0), None)
    if failed:
        out.append(t("install_cron.account.step_failed", command=failed[0].said(prefix), code=failed[1]))
    if state_now.why == "ok":
        out.append(t("install_cron.account.made", account=A.NAME, logs=str(A.LOGS)))
    else:
        out.append(t("install_cron.account.not_made", account=A.NAME, why=t("audit_account.why." + state_now.why)))
    return out


def offer_plain(t, ask=None, say=print, runner=None, _offer=None, _state=None, _prefix=...) -> None:
    """The text wizard's step (no terminal screens)."""
    from bob import team
    o = (_offer or A.offer)()
    prefix = team.run_prefix() if _prefix is ... else _prefix
    say("")
    for line in lines(t, o, prefix):
        say("  " + line)
    if not o.create or prefix is None:
        return
    if ask is None:
        from bob._tty import safe_input as ask
    if ask(f"  {t('install_cron.account.ask')} ").strip().lower() != "y":
        say("  " + t("install_cron.account.declined", account=A.NAME))
        return
    ran = run(list(o.create) + list(o.copy), prefix, runner)
    for line in after(t, ran, prefix, (_state or A.state)()):
        say("  " + line)


def as_root_tag(entry, t) -> str:
    """--manage-cron, beside a job's schedule: its script was written before
    0.53.0, so its audit runs as root (bob/cron/_parse.py)."""
    from bob.cron import _parse
    return f"  [{t('manage_cron.as_root_tag')}]" if _parse.runs_as_root(entry.script_path) else ""
