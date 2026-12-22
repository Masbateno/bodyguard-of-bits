*[Lire en français](AUTOMATION_FR.md)*

# Automation — BOB

This document explains how to configure BOB to run automatically on a schedule and notify you of any issues.

---

## Quick setup

```bash
sudo bob --install-cron
```

Since v0.44.0 the creation is part of `--manage-cron`: `--install-cron` opens
its list of scheduled audits on a new one, and `n` in that list starts another.
Once the job is written — or abandoned with Esc on its first step — you are back
on the list.

The wizard guides you through 7 steps:

1. **Name** — a short label for this cron job (e.g. `nightly`, `weekly`). Press Enter to use the suggested name.
2. **Schedule** — choose from:
   - Every day
   - Certain days of the week (e.g. `1 3 5` for Mon/Wed/Fri)
   - Certain days of the month (e.g. `1 15` for the 1st and 15th)
   - Custom cron expression (e.g. `0 3 * * 1`)
3. **Time** — execution time in `HH:MM` format (default: `03:00`). Not shown for custom expressions.
4. **Email** — optional notification address(es): pick saved ones from the address book, type a new one, or `0` for none (see *Multiple notification emails* below).
5. **Profile** — `server`, `desktop`, `workstation` or `container`.
6. **Language** — English or French, for both the report and the notification email.
7. **Outbound probes** — enabled, or disabled (`--offline`).

A plain-language preview is shown before confirmation:
```
  → Schedule: every Monday, Wednesday, Friday at 02:30
```

`y` applies it and `Esc` goes back; since v0.39.0 no other key does anything there (`Enter` applied it, any other key abandoned it, neither announced). When a job of that name already exists, the wizard asks before overwriting it, in the wording every confirmation uses: *Press y to confirm, any other key to cancel* — a refusal steps back.

### What the scheduled audit runs

Steps 5 to 7 exist because **a cron runs as root**. Before v0.16.1 the generated
script ran a fixed `bob --quiet --detailed`, so the scheduled audit read *root's*
saved profile — not yours — and cron's bare environment, where `$LANG` is
usually unset, so the report came out in English whatever you had chosen.

That mattered beyond cosmetics: the profile decides which findings deduct,
therefore the warning count, therefore the exit code, therefore whether the
notification email is sent at all.

Each of the three screens opens on the value given to the command installing
the cron — its `-p`, its language (`--french` / `--lang`, else the detected
`$LANG`) and its `--offline` — so `sudo bob -p desktop --french --install-cron`
needs three keystrokes. Without `-p` the profile screen opens on your saved
profile (since 0.25.1; it opened on `server` before), else on `server`.
The resulting command line is printed before anything is written:

```
  Scheduled command: bob --quiet --detailed --profile desktop --french
```

`--quiet` and `--detailed` are structural rather than preferences: cron has no
terminal, and the notification email *is* the `.log` that `--detailed` writes.
Since v0.18.0 that file carries each finding's explanation, its command and its
key. Before, the `--quiet` path wrote a level and a message and nothing else, so
a scheduled report named every problem and none of the fixes the same audit
printed on a terminal.

Existing cron jobs are untouched by an upgrade — their script keeps the command
line it was generated with. Re-run `sudo bob --install-cron` with the same name
to regenerate one.

### The account it runs as (0.53.0)

Since 0.53.0 the script marks its run `BOB_SCHEDULED=1`, and the audit, started
as root by cron, splits as `sudo bob` does: root keeps the collection, and the
analysis, the score, the reports and the mail run as the system account
`bob-audit` — its own group (never the team's), a shell that refuses a login, no
password, its home `/var/lib/bob/audit` 0700 its own. Its settings are in
`/var/lib/bob/audit/.config/bob`, its history and baseline beside them, its
reports in `/var/lib/bob/audit/logs`. The audit mails its own report, as that
account, when its exit code is above 0; until 0.52.0 the script did, through a
`python3` run as root that took the newest report of the folder — an older one
when the run wrote none.

Once a job is written, `--install-cron` says under which account it will run.
The account missing, it shows the commands that create it and, once, the copy of
root's `config.conf` and `ignore.yml` (the settings the scheduled audit used
until now), and runs them through your own sudo or doas once you confirm; the
account is read again afterwards. An account named `bob-audit` that exists but
does not fit — uid 0, another primary group, a member of the team's group, a
login shell, another home, a home missing or open to others — is said, never
changed. Without a fitting account the scheduled audit runs as root, as before,
and says why on its error output and in its report — and, since 0.54.0, in the
`scheduled_run` field of the JSON and of the webhook (a line in Slack's). An audit you start by hand
from a root login stays root.

Since 0.54.0 (B-103) root reads none of the files of the plugins in
`/var/lib/bob/audit/.config/bob/services.d`, as under `sudo bob`: their services
reach root without a binary given by its path nor `config_files`, their declared
ports still used, and an INFO line of the report names each one. Measured on a
real Linux Mint 22.3 (18 December 2026, `systemd-run`, no login session): with no
`bob-audit` account, `{"ran_as": "root", "why": "absent"}`; once the account is
made by the commands `--install-cron` shows, `{"ran_as": "bob-audit"}`; an audit
started by hand, `null`.

A script written before 0.53.0 has no `BOB_SCHEDULED=1`: its audit runs as root
until `sudo bob --install-cron` writes it again, and `--manage-cron` says so
beside the job.

### A hardened systemd timer instead of cron (0.53.0)

On a host run by systemd (`/run/systemd/system` present, `systemctl` installed),
a new job of `--install-cron` is a systemd timer and a hardened service instead
of a cron line, without a question:

```
/etc/systemd/system/bob-audit-NAME.timer     OnCalendar=, the job's name, addresses and schedule
/etc/systemd/system/bob-audit-NAME.service   Type=oneshot, ExecStart=/usr/local/bin/bob-NAME, the hardening
```

The service runs the same script a cron line would, so the addresses, the
options and the account (`bob-audit`, above) are those of the script. BOB
writes both units, runs `systemctl daemon-reload` and `systemctl enable --now`
on the timer, and reads back that it is enabled; if a step fails, both units and
the script are removed and the failure is said. A missed run is not caught up
(no `Persistent=`): as with cron, a night the machine was off is lost.

A schedule systemd cannot say exactly stays in cron, and the wizard says so:
cron runs a job when a restricted day of the month **or** a restricted day of
the week matches, a timer only when both do, and a stepped day of the week
(`*/2` in the fifth field) has no `OnCalendar` form. Every other schedule the
wizard builds is translated; the translation was checked against
`systemd-analyze calendar` (the next 40 runs of 12 schedules, the same as
cron's). A host without systemd (Alpine, OpenRC) keeps cron. A host with
neither cron nor a schedule systemd can say gets nothing written, said.

**A job already in cron moves only when you ask.** In `--manage-cron` the list
marks each job `[cron]` or `[systemd timer]`, and a cron job's menu offers
*Move it to a hardened systemd timer* (option 3) when its schedule can be said
(not for the single `/etc/cron.d/bob` file of a version before 0.13).
The screen shows what will be done — the two units, the commands, the
read-back — and asks; the cron line is removed last, only once the timer is
enabled and read back, so a failure leaves the job as it was. Should the cron
line then fail to go, the timer is taken back, so that one schedule runs, not
two; if that fails too, the screen says that both are active, with their
paths. The move is written in the cron journal (`scheduled audit moved to a
systemd timer`).

**The hardening.** Every directive below was measured, on real Linux Mint 22.3,
Fedora 44 (SELinux enforcing), Ubuntu Server 26.04 (MicroK8s, snaps), Debian 13
and openSUSE Leap 16 (SELinux, postfix): the audit under the unit gives the same
findings, score, caps and unread sections as a bare unit run just before or just
after it; the mail leaves under postfix (Leap, and a Debian 13 container) and
Exim (a Debian 13 container). `ProtectSystem=full` makes `/usr`, `/boot` and
`/etc` read-only; the rest of the file system stays writable, as for root —
`ReadWritePaths` names BOB's two folders, it does not restrict the others.

```
ProtectSystem=full                 ReadWritePaths=-/var/lib/bob -/var/log/bob
UMask=0077                         ProtectKernelTunables=yes
ProtectKernelLogs=yes              ProtectControlGroups=yes
ProtectClock=yes                   ProtectHostname=yes
RestrictSUIDSGID=yes               LockPersonality=yes
RestrictRealtime=yes               RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native     SystemCallFilter=@system-service @mount
MemoryDenyWriteExecute=yes         SuccessExitStatus=1 2
CapabilityBoundingSet=  (the fourteen below)
```

Each capability was removed in turn, and the audit changed on at least one host
(Mint, Fedora or Ubuntu Server; Debian and Leap needed none more):

| Capability | Without it |
|------------|------------|
| `CAP_DAC_READ_SEARCH`, `CAP_DAC_OVERRIDE` | homes not inspected, `auth.log` unread |
| `CAP_SYS_PTRACE` | listening ports lose their process |
| `CAP_NET_ADMIN` | firewall rules unreadable |
| `CAP_NET_RAW` | iptables-legacy refused: kube-proxy's tables unread |
| `CAP_SETUID`, `CAP_SETGID` | the audit cannot become `bob-audit`: nothing is run |
| `CAP_AUDIT_CONTROL` | auditd rules unreadable |
| `CAP_SYS_RAWIO` | SMART health unknown |
| `CAP_SYS_ADMIN` (+ `@mount` calls) | podman, as root, believes itself rootless and fails; without `@mount` it is killed by the filter, a core dump each run |
| `CAP_SYS_CHROOT`, `CAP_CHOWN`, `CAP_FOWNER`, `CAP_SYS_RESOURCE` | snap-confine stops: MicroK8s' pods unread |

Left out, measured: `PrivateTmp` (the audit read the unit's own `/tmp` as the
host's), `NoNewPrivileges` and `ProtectSystem=strict` (postfix's `postdrop`
looped, Exim refused: no mail), `ProtectHome=read-only` (without `bob-audit`
the audit runs as root, keeps its settings in `/root` and often its reports
under `/home`: a fatal error every run), `ProtectKernelModules` (it hides
`/usr/lib/modules`, 9531 files the file-capability check no longer read; with
no `CAP_SYS_MODULE` in the set, no module can be loaded anyway), `CAP_SYSLOG`
(no effect on any host: BOB reads no kernel log). `PrivateNetwork`,
`ProtectProc` and `PrivateDevices` were left out before measuring.
`SuccessExitStatus=1 2`: an audit that found warnings (1) or alerts (2) ran;
only 3, a technical error, leaves the service failed.

`systemd-analyze security` rates the service 5.0 MEDIUM; a bare unit is 9.4
UNSAFE. The team's daily summary (`bob-team-mail.service`) carries the same
lines plus `CAP_LINUX_IMMUTABLE`, which the append-only team journal needs.
The audit does not count the unit it runs in among the host's services
(`systemd_hardening`), and says so when it is one.

Changes made from `--manage-cron` reach the timer: a new schedule rewrites
`OnCalendar=` (and is refused, nothing changed, when systemd cannot say it), new
addresses rewrite the script and the timer's header, a deletion stops and
disables the timer and removes both units and the script.

### Hosts without `/etc/cron.d`

BOB writes its jobs to `/etc/cron.d`, the directory cronie, cron and Vixie-cron derivatives read. BusyBox crond (Alpine) reads one file per user in `/etc/crontabs/` and has no `/etc/cron.d`. Since 0.26.0 a job there is a block of root's crontab, `/etc/crontabs/root`, between two marker lines:

```
# BEGIN BOB cron bob-NAME
# BOB cron — generated YYYY-MM-DD by bob --install-cron
# name: NAME
# email: 
0 3 * * *  /usr/local/bin/bob-NAME
# END BOB cron bob-NAME
```

Only that block is ever rewritten — by `--manage-cron` (schedule, e-mail) and on removal; the lines the system or you put in the crontab stay as they are. Each change ends by writing `root` to `/etc/crontabs/cron.update`, which is what makes BusyBox crond re-read the file (measured on Alpine 3.24: without it, an edit was not picked up in three minutes; with it, within a minute). 0.25.1 refused the wizard on such a host.

### Files created

- `/usr/local/bin/bob-{name}` — wrapper script
- `/etc/cron.d/bob-{name}` — system cron entry (BusyBox crond: a `# BEGIN/END BOB cron bob-{name}` block of `/etc/crontabs/root` instead)
- `/etc/systemd/system/bob-audit-{name}.timer` and `.service` — instead of the cron entry, on a host run by systemd (0.53.0)
- `/var/lib/bob/audit` — the home of the account `bob-audit`, when you let `--install-cron` create it (0.53.0)

---

## Managing cron jobs

```bash
sudo bob --manage-cron
```

Lists all installed cron jobs with their schedule and notification email. In a
terminal this is a curses screen (the shared keys below, plus `Enter` to edit a
job, `Space` / `a` to mark one or all, `d` to delete jobs by their numbers — the
prompt starts with the marked ones, else the one under the cursor, and takes
`3`, `1,3`, `2-5` or `all` (CONVENTIONS.md) — `m` for the address book, `l` for the language and `q` to quit); when stdout is not a
terminal, the plain menu below is used instead. Both loop until you quit:

```
  1. nightly              every day at 03:00
     → email: you@example.com
  2. weekly-monday        every Monday at 02:00

  Manage your cron jobs:

    1        edit cron job #1
    e:1      edit notification email for cron #1
    d:1      delete cron #1
    d:1,3    delete crons #1 and #3
    d:1-3    delete crons #1 through #3
    d:all    delete all cron jobs
    m        manage the email address book

  Press Enter or 'q' to quit.
  >
```

| Command | Action |
|---------|--------|
| `N` | Edit cron N — choose between schedule or notification email, and, for a job still in cron whose schedule a timer can say, moving it to a hardened systemd timer (0.53.0) |
| `e:N` | Edit the notification email of cron N directly |
| `d:N` | Delete cron N and its associated script |
| `d:1,3` | Delete cron jobs 1 and 3 (comma list) |
| `d:1-3` | Delete cron jobs 1 through 3 (range) |
| `d:all` | Delete all installed cron jobs |
| `m` | Open the email address book (see below) |
| Enter / `q` | Quit |

After each action the menu redisplays so you can chain multiple operations.

---

## Removing a cron job

In the plain menu, enter `d:N` to delete a single job, or use a comma list, range, or `all` for bulk deletion:

```
  > d:1
  Delete cron 'nightly'? [y/N] y
  ✔ Cron 'nightly' deleted

  > d:1,2
  Delete 2 cron jobs (nightly, weekly)? [y/N] y
  ✔ 2 cron jobs deleted

  > d:all
  Delete ALL 2 cron jobs? [y/N] y
  ✔ 2 cron jobs deleted
```

---

## Email address book

The email address book (`m`) lets you manage saved notification addresses independently of any cron job. It is available even when no cron jobs are installed:

```
  ╔════════════════════════════════════════════════════════════╗
  ║  EMAIL ADDRESS BOOK                                        ║
  ╚════════════════════════════════════════════════════════════╝

  1. you@example.com
  2. admin@example.com

  Manage your saved email addresses:

    1        delete address #1
    1,3      delete addresses #1 and #3
    1-3      delete addresses #1 through #3
    all      delete all addresses
    a        add a new address

  Press Enter or 'q' to quit.
  >
```

In a terminal the address book is a curses screen too: `Space` / `a` mark one or all, `n` adds an address, `d` deletes addresses by their numbers (the prompt starts with the marked ones, else the one under the cursor; `3`, `1,3`, `2-5` or `all`), `e` sends a test message to the one under the cursor (0.45.0), `Esc` goes back. Since v0.39.0 the addresses and the jobs are numbered, and every deletion is confirmed.

| Command | Action |
|---------|--------|
| `a` | Add a new validated email address |
| `N` | Delete address N |
| `1,3` | Delete addresses 1 and 3 |
| `1-3` | Delete addresses 1, 2 and 3 |
| `all` | Delete all saved addresses |

Since v0.39.0 every deletion here asks first (`[y/N]`; it deleted without asking), and the numbers follow the rule of every list of numbers in BOB (CONVENTIONS.md): a range takes the addresses there are between its bounds, a number given alone — on its own or in a list — must be an address, or nothing is deleted and that number is named; forms mix (`1,3-5`).

| Enter / `q` | Return to the cron management menu |

Addresses saved here are offered as suggestions whenever `--install-cron` or `--manage-cron` asks for a notification email.

---

## Multiple notification emails 

`--install-cron` supports multiple recipients. After each selection, you are asked whether to add another:

```
  Notification email(s):
    → Selected so far: admin@example.com
    0. (none / done)
    1. admin@example.com ✔
    2. security@example.com
    3. Enter a new address...
  > 2
  Add another email address? [y/N] n
```

All selected addresses are stored comma-separated and each receives an individual email when the audit detects issues.

> **Postfix note:** No additional configuration is needed for multiple recipients. Postfix always sends as the single account configured in `sasl_passwd` (the sender). Recipients can be any valid email addresses — on the same domain or different ones — without any extra setup.

---

## Email requirements

Notifications require `sendmail` — provided by any standard MTA:

```bash
# Local MTA (recommended for servers):
sudo apt install postfix

# Relay-only MTA (for desktops relaying via Gmail, Outlook, etc.):
sudo apt install msmtp-mta
```

The commands above are Debian's. `postfix` and `msmtp` carry the same package
name on most distributions; the `-mta` companion that installs the `sendmail`
binary does not, so check your own package manager for it.

`--install-cron` detects your MTA (Postfix, Exim, msmtp, ssmtp) and says which
one it found. **Detection is not delivery.** All it establishes is that a
`sendmail` binary exists, which a Postfix installed and never configured also
satisfies while delivering nothing — see the relay setup below, which is the
part that actually makes mail leave the host.

```bash
bob --test-email                 # send a real message through the cron transport
```

This is the only way to know before the first scheduled run. It uses the same
code path the cron script does and exits non-zero when `sendmail` refuses the
message. A zero exit means the MTA *accepted* it — a relay or a spam filter can
still drop it, so check the inbox once.

The same test from the screens (0.45.0, asked by the user): `e` sends a test
message to the address under the cursor in `--manage-cron`'s address book, in
the address list of a job (`--install-cron` and `--manage-cron`), and in
`--manage-team`'s masters screen and address book; `e 2` in the text address
book; *Send a test message to your address* in the text team menu. Same checks
(a valid address, a `sendmail` binary, then the real answer), the same trace in
the admin journal — for a master, the account, never the address — and
`--offline` sends nothing.

Email is sent **only when the audit exits non-zero** — warnings, alerts, a technical error, or a missed `--target`. If your configuration is healthy, you receive nothing, so silence alone does not prove the mail route works: that is what `bob --test-email` is for.

---

## Cron file format

Each cron file includes metadata comments for identification. Multiple emails are stored comma-separated:

```
# BOB cron — generated 2026-10-16 by bob --install-cron
# name: nightly
# email: admin@example.com,security@example.com
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

0 3 * * *  root  /usr/local/bin/bob-nightly
```

---

## Webhooks

In addition to (or instead of) email notifications, BOB can POST the audit summary to a webhook URL. Two formats are supported: Slack-compatible payloads and a generic JSON envelope.

```bash
sudo bob --webhook https://hooks.slack.com/services/T00.../B00.../XX...
sudo bob --webhook https://my-internal-endpoint.example.com/audit
```

### Format auto-detection

BOB inspects the URL to pick the payload format:

| URL pattern | Payload format |
|-------------|----------------|
| `hooks.slack.com/services/...` | Slack (rich attachment with color-coded blocks) |
| anything else | Generic JSON envelope |

Force a specific format with `--webhook-format`:

```bash
sudo bob --webhook URL --webhook-format=slack    # force Slack format
sudo bob --webhook URL --webhook-format=generic  # force generic JSON
```

### Slack payload

The Slack message includes:

- A summary line: BOB version, host, score, hardening gap (the `risk` field), and the alert and warning counts
- The list of ALERT and WARN findings, each with its detail, cut at 2500 characters (an ellipsis marks the cut)
- A colour-coded attachment: red when there is an alert, orange when there are only warnings, green otherwise
- A scheduled audit that stayed root (0.54.0): one line under the summary, why — as its report says it

It carries no per-domain scores, and its score is the plain number — it does not show the `≤` of a score that is only a ceiling; the generic envelope below has the fields that say so.

### Generic JSON envelope

The generic payload is intentionally minimal and stable:

```json
{
  "source": "bob",
  "version": "0.25.0",
  "host": "example.local",
  "timestamp": "2026-06-11T18:42:01+00:00",
  "score": 8,
  "score_is_upper_bound": false,
  "score_low": 8,
  "score_high": 8,
  "unscored_domains": [],
  "unverified": [],
  "max_score": 10,
  "risk": "low",
  "alerts": 1,
  "warnings": 2,
  "profile": "server",
  "degraded_sections": [],
  "scheduled_run": null,
  "domain_scores": {"firewall_network": 10, "exposure_services": 9, "access_control": 7, "system_hardening": 8, "health_resilience": 9, "detection": 8},
  "findings": [
    {"level": "ALERT", "key": "ssh.permit_root_login", "message": "Root login allowed via SSH", "qualified_by": [], "detail": "", "note": ""}
  ]
}
```

This generic envelope is its **own** flat contract (distinct from the `bob --json` audit schema): top-level `source`/`max_score`/`timestamp` and a flat `domain_scores` map of `{domain: score}` over the six domain keys. `alerts` and `warnings` are **counts (integers)**; the `findings` array always enumerates the ALERT- and WARN-level findings (each with `level`/`key`/`message`/`qualified_by`/`detail`/`note`). `risk` is the **effective** (posture-escalated) level, lowercase (`"low"` / `"medium"` / `"high"` / `"critical"`). Note: the webhook keeps the `alerts`/`warnings` names — only the `bob --json` audit schema renamed them to `alert_count`/`warning_count` in v0.12.0 (F9).

**Fields added since v0.14.1**, all additive — existing receivers are unaffected:

  - **`profile`** — the audit profile that produced these numbers. Since v0.14.0 the profile changes finding severities, `warnings` and therefore the exit code, so two payloads from the same host can legitimately disagree; without this field nothing explains why. Use it to group or compare hosts.
  - **`degraded_sections`** — the sections whose check raised and were degraded in place instead of aborting the audit (empty list on a healthy run). **This is the field to alert on.** A receiver seeing `score: 9, alerts: 0` cannot otherwise tell a clean host from one where two sections never ran; the exit code deliberately stays driven by the real findings (unless `--target` is set), so a receiver sees the incompleteness here — the `<section>.unavailable` INFO findings are not in the envelope, which carries ALERT and WARN only.
  - **`score_is_upper_bound`** — true when a check could not read its input. The deductions it did not make are **unknown, not zero**, so `score` is a ceiling. An audit run without the privileges it needs reads *higher* than a full one, which is why a monitoring rule on `score` alone can go green on a blinder run. **`unverified`** lists the finding keys behind it, and (v0.16.2) `score_low` / `score_high` bound the true score while `unscored_domains` names the domains blindness removed from the average. Since v0.16.0 `--target N` also fails closed on a bounded score: a gate cannot be satisfied by a ceiling.

  - **`scheduled_run`** (0.54.0) — as in the `bob --json` schema: `null` when the run is not a scheduled one (or BOB cannot tell), `{"ran_as": "bob-audit"}`, or `{"ran_as": "root", "why": …}` when no fitting `bob-audit` account was there (the reasons are listed in `DOCUMENTS/README_TECH.md`).

A reasonable monitoring rule is therefore *"page on `alerts > 0`, and warn separately whenever `degraded_sections` is non-empty"* — the second condition means the audit itself is unhealthy, not the host.

### Behaviour

- The webhook is POSTed **every time a webhook URL is configured** (CLI flag or `webhook_url` in config). It is *not* conditional on alerts/warnings being present — see `bob/__main__.py` `if _webhook_url and not config.offline:`. A clean audit still triggers a delivery; you can filter on the receiving side by inspecting `alerts`/`warnings`/`score`.
- `--offline` (or `-o`) disables webhook delivery entirely. Use it for distro build sandboxes and air-gapped environments.
- A failed webhook POST does **not** affect the audit exit code — it's a best-effort notification, not a gate. Errors are written to stderr.
- Each webhook URL is hit with a **10-second timeout** (`bob.webhook._TIMEOUT_SECONDS = 10`).

### Combining with cron

The cron wrapper script generated by `--install-cron` does not include a `--webhook` flag. Which saved webhook URL a scheduled audit fires depends on the account it runs as (see *The account it runs as (0.53.0)* above): with a fitting `bob-audit` account the audit's network runs as that account and fires the webhook from **its** configuration (`/var/lib/bob/audit/.config/bob/config.conf`, seeded as a copy of root's when the account was created); without a fitting account it falls back to running as root and reads **root's** (`/root/.config/bob/config.conf`). Either way `sudo bob --webhook=URL` does not put the URL there — under `sudo` BOB saves it in the invoking user's configuration, which the scheduled run does not read. The direct way, independent of the account, is to edit the generated wrapper at `/usr/local/bin/bob-{name}` and append the flag to the `bob` invocation:

```bash
sudo nano /usr/local/bin/bob-nightly
# change:  /usr/local/bin/bob --quiet --detailed --profile server --english
# to:      /usr/local/bin/bob --quiet --detailed --profile server --english --webhook https://hooks.slack.com/...
```

Re-running `--install-cron` with the same name regenerates the script and drops the edit.

---

## Monitoring and follow-up

Beyond scheduled audits, BOB offers a handful of flags that help operators look at the system state over time. They are not "automation" in the cron sense but they fit the same operational toolbox.

### `--watch=N` — live monitoring mode

Re-runs the audit every `N` seconds until interrupted with `Ctrl-C`:

```bash
sudo bob --watch=60
```

Each pass prints one line — time, score, score bar and hardening gap — then *No changes detected since last audit* or the findings that appeared or were resolved since the previous pass, then the time of the next pass; the first pass only sets the comparison point. The output scrolls; nothing is redrawn in place. The interval is 10 s at least. Use cases:

- Watching a hardening change take effect (`sudo sysctl -w ...` → next pass shows the WARN disappear)
- Demoing the audit live in a meeting
- Verifying a fail2ban / firewall change without manually rerunning

`--watch` is incompatible with `--json`, `--output=csv`, `--output=markdown`, and `--html` (it uses interactive terminal output).

### `--diff` — show only what changed

Compares the current audit against the previous one and prints only the delta:

```bash
sudo bob --diff
```

After the score and count lines, one line per ALERT/WARN key that appeared or was resolved — or that could not be compared because its section was not read this time (*Not re-evaluated*):

```
⚠ [WARNING] New finding: clamav.scan_old
✔ [OK] Resolved: hardening.send_redirects_enabled
✔ [OK] Resolved: ssh.x11.forwarding.server
```

The baseline file lives at `~/.config/bob/last_baseline.json` (mode `0600`) and is rewritten at the end of every full audit run. A file passed to `--diff` that carries no `timestamp` and `score` is refused as *not a BOB baseline* (exit 3) rather than compared against as a baseline of zero. To wipe the baseline and start fresh:

```bash
sudo bob --reset-baseline
```

### `--history` — score trend over time

Renders a sparkline over the last 50 audit scores from
`~/.config/bob/history.jsonl`, then a table of the ten most recent with their
trend arrow:

```bash
bob --history
```

```
  Score History
  ────────────────────────────────────────────
  ▅▅▆▆▇▇▇▇

  2026-05-17 00:00   8/10  →  low
  2026-05-16 00:00   8/10  →  low
  2026-05-15 00:00   8/10  ↑  low
  2026-05-14 00:00   7/10  →  medium
  2026-05-13 00:00   7/10  ↑  medium
  2026-05-12 00:00   6/10  →  medium
```

The sparkline covers up to 50 entries; the table below it lists 10.

The history file appends one line per audit (timestamp + score + level) and rotates at 1000 entries. A line whose score or timestamp cannot be read is skipped rather than repaired, so a damaged file shortens the table instead of drawing a trend that never happened. No sudo required for `--history` alone.

### `--breakdown` (`-B`) — score computation transparency

Prints the full score computation after the audit summary: every deduction, every cap, and the per-domain raw scores before they were averaged.

```bash
sudo bob --breakdown
sudo bob -B                       # short form
```

Use this when the displayed score doesn't match your intuition and you want to know *which* deductions added up to it. The output is human-readable but quite verbose — typically used once after a configuration change rather than in routine audits.

---

## Team perimeters

*Since 0.43.0.* Several people run BOB on the same host, with different levels
of trust. The team leader — the **master** — declares what each account is
expected to do with BOB. **BOB prevents nothing**: an action outside the
declared perimeter of the account behind it is announced, asked again, and
written to the team journal, whether it is then carried out or abandoned. It
measures a gap to a declaration; it does not judge a fault. What an account
may really do stays Linux's (accounts, groups, sudoers).

Without a declaration, nothing changes: no question, no journal, no line.

### Declaring the team

```bash
sudo bob --team init                          # your login account becomes the master
sudo bob --team grant carol audit,note,fix:firewall_network
sudo bob --team grant dave audit
sudo bob --team revoke carol fix:firewall_network
sudo bob --team remove dave
sudo bob --team key 0123…CDEF                 # your gpg key, for the secret notepad (0.50.0; none: withdrawn)
bob --team                                    # the declaration, and your own perimeter
sudo bob --manage-team                        # the same, on a full screen
```

`--manage-team` is a full screen like `--manage-logs`: the team (the master,
each member's attributes as boxes to tick — Space ticks, Enter applies; `n`
adds an account, `d` removes one, `+` makes a new one) and what is recorded; the journals are
read in `--manage-logs`, the landing screen's third choice. Each
change calls the same code as the commands, with the same checks, the same
traces, and the same question outside a declared perimeter — asked on the
screen. Without a terminal (a pipe, a script) it offers the same as a
numbered menu.

The declaration lives in `/etc/bob/team.conf` (root's, `0644`: everyone can
read their perimeter) and is written by BOB only. Each write is recorded in
the team journal with the file's digest; a declaration changed by hand is
said at every action, written once to the journal, and still applied.

**Notepads** (v0.45.0) — the landing screen's third choice. In
`/var/lib/bob/notepads`: `equipe.md`, read and written by every account of the
declaration (one ACL entry each, kept up to date when the team changes), and one
`<account>.md` per member, private until its owner or the master gives an
account the right to read it, or to write it. The master creates them all at
once (`sudo`, shown and confirmed). Each row says what *you* may do with the
notepad, by the kernel's rules (entry and mask), and anything wrong with it — a
mask cut by a `chmod`, a notepad replaced by a rename and now readable by every
account, a team notepad behind the team; `p` repairs what a repair can. Keys:
`Enter` reads (no root needed), `e` edits, `p` sets who may read or write a
member's notepad (Space: no access → read → read and write; Enter applies).
Editing and rights go through `sudo` — each is written to the team journal,
never the text — and the editor runs as you, never root. Since v0.46.0 the
screen itself runs as you, and root checks the team's perimeter where it acts:
creating the notepads, a member's rights — asked once, when `Enter` applies
them (before, when the screen opened) — and a repair, which 0.45.1 did not
check. A notepad's owner and the master are not asked. Nothing here is
secret: root reads every notepad — secrets go in the secret notepad, below.

**Making an account** (v0.50.0) — `+` on the team's list, the last row of the
list `n` offers, or a name typed that no account has. The name follows
Debian's rule (`^[a-z_][a-z0-9_-]{0,31}$`); the account is made with the
host's tool (`useradd -m -s /bin/bash`, `/bin/sh` where bash is missing;
busybox's `adduser -D` where useradd is), and its access is chosen: a password
— `passwd` asks it on the terminal, BOB never sees it —, an SSH key (one of
yours, or a line pasted; the password field becomes `*`, since sshd without
PAM refuses even a key to an account locked by `!`), or none for now. A home
other accounts could read is closed (`chmod 700`). Every command is shown,
then run on the terminal through your own sudo or doas; the account is read
again afterwards, adding it to the team is proposed, and root writes the
account made to the team journal.

**The secret notepad** (v0.50.0) — the 🔐 row at the top of the notepads. A
front to `pass`: BOB encrypts nothing and captures none of pass's output; pass and gpg
run on your terminal, under your account and key, never as root, and only
through `sudo bob --manage-team` (root writes each action to the team journal:
the action, the entry's name, pass's code). One store per team,
`/var/lib/bob/secret` (root's, 0770), opened by ACLs to the holders of the
attribute `secret` — a master makes it and keeps it in step with the team.
Each holder declares a gpg key (`m` on the screen, or `--team key`), its
public part added to a keyring in the store; entries are encrypted for every
declared key, pinned by fingerprint, and the recipients file is signed by a
master (pass refuses one replaced or planted). Keys: `Enter` shows an entry
(the screen cleared after, and its scrollback where the terminal honours that — a multiplexer or a recorder may keep it), `e` edits, `n` makes one, `d`
removes one, `c` re-encrypts (a master), `m` declares your key. The editor is
`vim -i NONE -n` or `nano -I` — measured to leave nothing outside `/dev/shm` —
and no other; without a writable `/dev/shm`, editing is refused. Each entry
says whether it is encrypted for every declared key. Limits: root, who can
read any member's memory, is not kept out; a member taken out keeps what they
read; entry names are in clear; gpg-agent keeps a passphrase in its cache for
a while.

| Attribute | Covers |
|---|---|
| `audit` | any audit run, `--exhaustive`, `--watch`, `--diff` included |
| `fix:<domain>` | `--fix --apply` commands answering a finding of that score domain (`firewall_network`, `exposure_services`, `access_control`, `system_hardening`, `health_resilience`, `detection`); `fix:*` for all |
| `note` | the notes on audit reports (`--manage-logs`), not the notepads: adding one, editing or withdrawing one's own |
| `note-autres` | editing or withdrawing another account's notes; purging notes |
| `purge` | deleting reports (`--manage-logs`), `--reset-baseline` |
| `config` | `--ignore`, `--unignore`, `--reconfigure`, `--install-cron`, `--manage-cron`, `--test-email`, `--test-webhook`, `--install-completion` |
| `equipe` | `--team grant`, `revoke`, `remove`, what is recorded (`--journals`); creating the notepads, a member's notepad rights and its repair (not asked of the notepad's owner) |
| `archives` | deleting the journals' oldest archives (0.45.0) |
| `secret` | not a perimeter: holding the secret notepad — its store opened to the account, entries encrypted for its key once declared (0.50.0) |

The master holds every attribute. Reading (`--help`, `--explain`,
`--history`, `--fix-journal`, `--team`, the views of `--manage-logs`) needs
none.

### Who acts

The account BOB names is the one the kernel's login uid gives — the session
that ran `sudo`, not root. A direct root login is an account like any other:
not declared, all its actions are outside. With no login session (cron, a
service), the action is **not attributed**: carried out, and written as such.
On a host without PAM — measured on Alpine 3.24 — the kernel never sets a login
uid: every action as root is not attributed, even one typed in a session, and
`bob --team init` cannot name a master. BOB lacks the session's identity there;
nothing is lost from the journal.

### Outside the declared perimeter

```
⚠ a --fix --apply command: outside the perimeter declared for dave — it does
  not include "fix:detection". If carried out, it is written to the team
  journal as outside the declared perimeter (master: alice).
  Carry it out anyway? [y/N]
```

- **y**: carried out, written *confirmed*; **anything else**: not carried out,
  written *abandoned*.
- `-y` does not answer this question — with `--fix --apply -y`, each command
  outside the perimeter is still asked.
- Without a terminal to ask (a script), the action is carried out and written
  *not confirmed*.
- The question goes to stderr: a `--json` output stays clean.
- **Applied** (0.45.0): a member whose rules do not grant every command —
  read with `sudo -l` (no `ALL` run as root: since 0.53.1, `(postgres) ALL`
  runs anything as postgres, not root) or in `/etc/doas.conf` and
  `/etc/doas.d` (a `cmd` on every `permit`, or — since 0.53.1 — a later `deny`:
  doas applies the last rule that matches) — has the action *refused*, and written so
  (`✖ … Refused: dave may run only some commands as root…`). Measured with an
  account limited to BOB, which cannot get round the refusal; BOB does not
  judge whether a command a member may run (a shell, an editor) gives root
  anyway.
  A member who may run anything is asked, as above; when the rules cannot be
  read, or name an account BOB does not resolve (a group of users, a name
  sudo knows and the host's accounts do not), nothing is refused on a guess.
  Measured on a real Linux Mint 22.3 (0.54.0, B-103): sudo 1.9.15 lists a
  `Runas_Alias` already expanded (`(root, alice) ALL`), so BOB reads the names
  in it; eight sudo rules and eleven doas rules (`permit` then `deny`, `deny`
  then `permit`, `setenv { … }`, `:group`, `cmd`, `as` another account) — BOB's
  verdict was each time what sudo or doas did. On a host with both, BOB reads
  sudo's rules, the tool its `--fix --apply` uses. Under `sudo bob`, the account named
  in the team journal and whose rules are read is the one root measures (the
  login uid), never one the unprivileged side sends (0.53.1).

### The masters and their mail (0.45.0)

```bash
sudo bob --team master add carol              # a second master (three at most)
sudo bob --team master remove carol           # never the last one
sudo bob --team handover dave                 # your role to dave; you stay, with no attribute
sudo bob --team mail alice@example.com        # your own address, as a master (off: none)
sudo bob --team mail-when first               # each | first (the default) | summary | off
sudo bob --team mail-at 23:59                 # the daily summary's time
```

Also `--manage-team`'s fourth choice, *The masters and their mail* (`n` names
a master, `d` removes the one under the cursor, `t` hands your role over,
Enter on a row changes your address, when, or the time; `e` sends a test
message to the address of the master under the cursor). Enter on your own row
opens your address book — `~/.config/bob/emails`, the one `--manage-cron` keeps
for the reports' mail: Enter chooses an address, `n` adds one to the book, the
first row (*no address*) stops your mail. The text menu offers the same book.

- **Masters**: every attribute; at most three; only a master names, removes or
  hands over — anyone else is refused, and the refusal written. Each change is
  written to the team journal, in red, and mailed to the other masters.
- **What is mailed**: an action outside a declared perimeter (confirmed,
  abandoned, not confirmed, refused), to every master with an address —
  `each` one; the `first` of the day, the rest in the summary (the default);
  the `summary` only; `off`. An action with no login session (cron) is only
  summarised. The mail is sent by root, where the attempt is written.
- **The daily summary**: the day's team journal — or "nothing to report", a
  sign of life — and whether its chain is intact. BOB writes and starts a
  systemd timer, `bob-team-mail.timer`, with `Persistent=true`: a time missed
  while the machine is off is caught up at the next boot (measured on Linux
  Mint 22.3, 29 November 2026: the timer stopped over its time, then started —
  the summary went at once). Without systemd, `/etc/cron.d/bob_team_mail`, or a
  block of root's crontab (BusyBox). `mail-when off`, or no address left,
  removes it.
- **Nothing missed goes unsaid**: a mail not sent is written to the team
  journal with its reason — `--offline`, no sendmail, refused by sendmail; a
  summary that did not go at its time is written, then sent late, saying so,
  with what is established of why: **off** when the time falls between two
  boots the system log knows; **not established** when a boot covers it (the
  machine was up — or suspended) or when it is older than the oldest boot the
  system log remembers. At most 31 days are caught up; older ones are said.
- "Handed to sendmail" is not "delivered": BOB proves the hand-over, not the
  delivery (`--test-email` proves a transport).
- The addresses are in `/etc/bob/team-mail.conf`, root's alone (`0600`) —
  not in `/etc/bob/team.conf`, which every account reads (decided with the
  user, 29 November 2026). The team journal, read by the team, names the master
  and never the address (*address set*, *address withdrawn*, *mail handed to
  sendmail … to alice*). Its digest is recorded beside the declaration's: a
  change by hand is said and written once; a file root does not own is not used.
  Choosing an address copies it: changing the address book later does not
  change it.

### The team's group, its reports and its journals (0.45.0)

One Linux group, `bob`: the declaration is compared with its real members, and
the gap is said with the commands that close it (`groupadd bob`, `usermod -aG
bob <account>`, `gpasswd -d <account> bob`) — said by `--team`, run from
`--manage-team` since 0.46.0 (below). The perimeters
stay in `/etc/bob/team.conf`. On a host that has only busybox's tools (Alpine
without the `shadow` package), the commands shown are busybox's: `addgroup bob`,
`addgroup <account> bob`, `delgroup <account> bob`.

**Run from the screen (0.46.0)**: on `--manage-team`'s team screen, and on the
page that says what a change of group did, `x` shows the commands as they will
run — through your own sudo or doas (it asks the password its rules require;
BOB reads none), directly as root when no account is behind the session — then
asks once for all of them, and once more for each one that takes an account out
(it cuts that account's access to the shared reports and journals). They run one
after the other on the terminal — BOB paused, a line first naming the command
and saying that sudo or doas asks there for a password if one is needed — the
first that fails stopping the rest; the
group is then read again (a code 0 proves nothing), and an account added takes
it at its next login. Under `sudo bob`, each command and its code, as the
screen reports them (root runs nothing here and sees nothing run), and whether
the group reads as asked, read by root itself, go to the team journal; run without
root, the screen says they were not written there (the journal is root's). The
command line still only says them, and creating an account stays said
(`useradd`: its password is not decided).

**An account's own group (0.45.1)**: if `bob` is the primary group of an account,
whatever its name and declared or not, it is that account's, not the team's. BOB
names the account, shares no report and no journal with that group, and proposes
adding no one to it; the other declared accounts in it are listed with the
command that takes them out, in case they were added for the team. 0.45.0 took
such a group for the team's: **an account named `bob` could read the team's
reports and journals, and write in the reports' folder**. The first audit run as
root with 0.45.1 takes both folders back from that group, keeps their content,
and says so: `/var/lib/bob/reports` becomes root's alone (`0700`), and
`/var/log/bob` goes back to root:adm (root's own group where there is no `adm`),
which the members of `adm` read, as without a team. BOB cannot say what was read
or changed before. Such a host has no shared reports until a master gives the
team's group another name (0.46.0, below). As without a team, the first `-d` on a terminal
asks where to store them, unless a folder was already chosen. An account that a
directory service does not list is seen only if it is named `bob`.

With a team declared and the group present:

- new `-d` reports go to `/var/lib/bob/reports` (root:bob, `2770`; each report
  and its `.state` `0640`): the group reads them without root. An account
  outside the group keeps its own folder, and is told; `--output-dir` still
  wins; older reports stay where they are.
- the journals (`/var/log/bob`) are root:bob instead of root:adm: members of
  `adm` outside `bob` no longer read them. An existing journal follows at its
  next write.

**Another name for the group (0.46.0)**: where `bob` is taken — an account's own
group — a master names another, which the declaration keeps as a
`team-group:` line:

```bash
sudo groupadd bobteam                   # or x on the page of the refusal (0.46.0)
sudo bob --team group bobteam           # or --manage-team: c on the team's screen
```

On the screen, what the change did — or why it was refused, with the command
that creates the group — shows on a page of its own, until Esc.

Root refuses a name that is not a group name, a group that does not exist (the
command that creates it is said), an account's primary group, and a system
group — a gid outside `GID_MIN`–`GID_MAX` of `/etc/login.defs` (1000–60000
without it) — since BOB proposes adding every member to the team's group. The
change is a master's alone and is written to the team journal. At once, the
reports' folder is given to the new group, and so are the reports in it that
carried the old one: each opened without following a link, and only a regular
file with one link — a link or a hard link a member left there is named, never
followed. The journals follow at their next write: until then, the old group
still reads them. The old group is left to the administrator. A group never
takes the name of a perimeter attribute (`note`, `audit`…): `team-group: note`
could be a member named `team-group` declared before 0.46.0, and such a line is
said not read. A `bob` group already serving a team keeps serving it,
whatever its gid: the system-group refusal applies when a name is chosen.

### The journals: what was done, whoever did it

For follow-up, an action leaves a trace **whoever runs it, the master
included** — "outside the declared perimeter" is marked on top of it. One
journal per domain, kept even without a team:

| Journal | Holds |
|---|---|
| `team` | the declaration's changes, attempts outside a declared perimeter, actions with no login session, a declaration changed outside BOB |
| `cron` | scheduled audits created, changed (schedule, addresses), removed; addresses added to or removed from the address book |
| `admin` | `--ignore`, `--unignore`, `--reconfigure`, `--reset-baseline`, `--test-email`, `--test-webhook`, `--install-completion` when they succeed; reports deleted in `--manage-logs`; every change of what is recorded |

```bash
sudo bob --journals                       # what is recorded, each journal's chain
sudo bob --journals show cron             # one journal (exit 0 intact, 2 broken, 4 unreadable)
sudo bob --journals off rapports          # stop recording report deletions
sudo bob --journals max-size 8M           # every journal's ceiling (0.44.0): archived past it, never cut
sudo bob --team-journal                   # = --journals show team
```

What can be switched off: `cron`, `carnet` (address book), `config`,
`rapports`. **Never**: the team journal, and the changes of this setting —
switching a journal off is itself written to the admin journal, so it cannot
be done silently. Only the master sets it (`equipe`); anyone else is asked
and marked, like any action outside their perimeter. A settings file
(`/etc/bob/journals.conf`) changed by hand is said, written once, and still
applied; one that cannot be read switches nothing off.

Each journal (`/var/log/bob/<name>.journal`) is kept like the journal of
`--fix --apply` ([FIX_JOURNAL.md](FIX_JOURNAL.md)): root's, `0640` group adm,
each line chained to the one before, append-only where the file system allows
it, each line also sent to the system log (`bob-team`, `bob-cron`,
`bob-admin`). A line changed shows at the next one; the last line is the
system log witness's to vouch for. In `--manage-logs`, the landing screen's
third choice opens them: each line reads "action — details", the action in the
colour of its effect (green adds or turns on, red removes, turns off or alarms,
yellow the rest) and the account in cyan ([CONVENTIONS.md](CONVENTIONS.md#2-colour--curses-screens)); the text outputs carry no colour codes.

### The ceiling: archived, never cut (0.44.0)

Each journal — these three and the journal of `--fix --apply` — has a size
ceiling: **8 MiB by default, settable from 64 KiB up to 16 MiB** (the size BOB
reads a file to, so a journal always stays readable), with
`sudo bob --journals max-size SIZE` or `p` on the journals screen of
`--manage-logs`. Decided with the user (27 November 2026): **past the ceiling
nothing is cut**. A last line says the journal is archived; the file becomes
`<name>.0001` (then `.0002`…, never renamed again) and keeps its append-only
attribute; the new journal's first line chains onto that last line. Read end to
end, the archives and the journal are one chain: an archive deleted or changed
breaks it, and the break is said in its own file ("line 812 (cron.journal.0002,
line 3)"). The space they take keeps growing, and the screen says how much.
**Deleting the oldest archives** (0.45.0): `sudo bob --journals delete-archives
team|cron|admin|fixes N`, or `d` on the journals screen of `--manage-logs` — the
master's action, which they may delegate with the team attribute `archives`;
asked first. Only the oldest, in one run (a hole in the middle could not be told
from a falsification); the deletion is written in the journal itself first —
which archives, and the digest its first line kept follows — so the chain then
reads as starting there, and the journal says so. For the journal of fixes, the
system log's witness lines up to the last line deleted are not taken for lines
removed (measured on the real Mint: by the clock alone, lines written in the same
second read as removed). A limit: lines of an earlier life of the journal under
the same system-log tag, older than the cut, are set aside with it — the chain
left is recognised from the cut on, not the whole history before it. An archive
deleted any other way still breaks the chain. A viewer reads the archives back, newest first, up
to 32 MiB (a small machine is not asked for more); the older ones left unread
are counted and said, and their lines in the system log are not taken for
lines removed. Setting the ceiling is warned, confirmed, outside the declared
perimeter asked like any team setting (`equipe`), and written to the admin
journal.

### What BOB does not see

BOB sees only its own actions: an edit of `sshd_config` by hand, a `ufw` run by
hand, escape it — that is auditd's business. Root can rewrite the declaration
and the journal; the chain and the system-log witness make a rewrite
visible, not impossible.

---

## Report management

**A retention threshold for the reports** (since v0.43.0, called a ceiling up to
v0.44.0). BOB never deletes a report on its own unless a threshold is set — useful on a small machine (a Pi Zero's SD
card) where a scheduled audit adds a report every day:

```bash
sudo bob --log-max-size=50M     # or 500K, 2G; off removes it (the default)
```

After each new report, the oldest reports of the folder where reports are
written are deleted until it is back under the threshold (older folders are not
touched); a report counts with the files beside it (notes, state). Never deleted: the report just written, and a report that
carries notes (its notes would go with it) — when only those are left above
the threshold, BOB says so: it is a retention threshold, not a hard disk-usage
limit. Each deletion is written to the admin journal. Setting a threshold warns
that, set too low, it limits how much proof is kept, and asks to confirm. In
`--manage-logs`, the folder list shows the threshold and the space used, and
`p` sets it.

To list and delete generated reports:

```bash
sudo bob --manage-logs
```

In an interactive terminal, a full curses TUI opens. A plain text fallback is used when stdout is not a TTY (pipes, scripts).

### TUI mode (interactive terminal)

Since v0.40.0 it opens on **two choices**: `1` the audit reports, `2` the
journal of fixes (`--fix --apply`), kept apart. The journal's row carries its
verdict in its colour — ✔ intact, ⚠ not demonstrated, ✖ FALSIFIED — and opens on
that verdict, then one line per day, most recent first; `Enter` opens a day (its
commands in the order they ran), then a command (its detail, what the system
log recorded of it, its notes — `a` adds one, root only; without the right, the
screen says how). `r` lists the lines cut from the journal, when there are some.
What the journal records and how a falsification shows, with a demonstration
measured on a real host: [FIX_JOURNAL.md](FIX_JOURNAL.md). The same in text, with
the verdict as exit code: `bob --fix-journal`.

The audit reports open on a **folder picker** (`Esc` back to the two choices): the current report directory and every earlier one BOB still tracks, each with what it holds. `Enter` browses a folder, `c` changes (or adds) the directory new reports go to, `d` forgets a tracked folder (its files are kept). A tracked folder the account cannot reach is said *unreadable by* that account (v0.46.0: the screen runs as the account behind sudo or doas; before, root listed it), never left out nor called missing. Inside a folder, the list shows each report with its date, size and score, under a score history chart.

**The shared floor** — since v0.16.3 every curses screen in BOB accepts the
same navigation, and an **orange banner** across the bottom of the screen always
lists exactly what that screen accepts, in the interface language. It mirrors
the cyan header, and wraps onto a second row rather than truncating when the
hints do not fit the terminal — cutting from the right would take the exit hint
first. The line immediately above it is **reserved for prompts and status**: a
delete confirmation or a text field appears there, and the key banner stays
visible underneath instead of being painted over. Since v0.39.0 the banner lists
**exactly** the keys the screen accepts — no key that is not shown does
anything, and a key that acts only in some states (say `u`, once something is
marked) is shown only then; a numbered menu shows its own digits (`1-4 by
number`). Every deletion, overwrite, withdrawal or purge is confirmed one way:
the question, then *Press y to confirm, any other key to cancel*, over a banner
that shows `y` alone. And that line takes
the colour of what it says, as the text output does: a **prompt** or a question
waiting for an answer in **yellow**; an action that took effect in **green**,
`✔`; an action refused or failed — nothing was changed — in **red**, `✖`;
information (an action you cancelled) in **cyan**, `ℹ`. The same in every
wizard: `--manage-logs`, `--manage-cron` (where `--install-cron` opens since v0.44.0),
`--manage-team`, `--explain`.

| Key | Action |
|-----|--------|
| `↑` / `↓` or `j` / `k` | Move cursor |
| `PgUp` / `PgDn` | Page |
| `g` / `G` | Jump to top / bottom |
| `Enter` | Select (on `--manage-cron`'s list: edit the job, announced "edit", v0.44.0) |
| `F2` … `F8` | Open `--manage-team` / `--manage-cron` / `--manage-logs` / `--manage-config` / `--explain` / the audit run from BOB / `--manage-services`, from a wizard's first page only (v0.44.0; this order since v0.45.0, F7 since v0.49.0, F8 since v0.51.0) |
| `Ctrl+G` | `bob --bob-tui`, the menu of those seven (v0.44.0) |
| `t` | On that menu: every key of every screen, in one table (v0.49.0) |

**Text fields.** Where a screen asks you to type something — a job name, an
e-mail address, a time — the prompt sits on the reserved line and the banner
below it shows `⏎ submit` and `Esc back` — and `Tab complete` where the field
completes a path (a new report directory). All of these prompts are translated;
before v0.16.3 they were English on a French wizard.

**Exits.** `q` quits, and only from a wizard's **first page** — deeper in, `Esc`
steps back one screen and nothing leaves outright, so a single keystroke cannot
abandon a half-entered cron job from three screens down. On a first page, `Esc`
opens `bob --bob-tui`, the menu of every wizard (v0.44.0); in that menu, `q`
leaves BOB and `Esc` does nothing. Run without root, the menu says on a screen
of its own that `--manage-logs` and `--manage-cron` need it; there, `r` (v0.45.0)
relaunches the whole menu through sudo on that wizard — `sudo bob --bob-tui=logs`, or
doas, written in full on that screen; sudo asks for the password, BOB never sees
it; since v0.46.0 that menu runs as you, root serving what it writes — and
leaving that menu ends the first one too. Since v0.46.0, `--manage-team` and
`--manage-config` opened without root offer the same `r` on their own screens
(not where `r` restores a copy), opened on themselves, and a change refused
for want of root says so.

**`l` switches the interface language**, on first pages only. It exists because
these wizards run under `sudo` and sudo resets the environment: an operator
whose shell is French can land in an English wizard through no choice of their
own. The hint names the language it switches *to* — `l Français` in English,
`l English` in French — and the whole screen flips live.

**What the report list adds** (it is nested: `Esc` goes back to the folder picker):

| Key | Action |
|-----|--------|
| `Space` | Mark / unmark report for deletion (marked rows read red) |
| `a` | Mark all reports |
| `d` | Delete marked reports (confirmation required) |
| `u` | Unmark all — shown only once something is marked |

### Report preview viewer

Pressing `Enter` on a report opens a scrollable read-only viewer. It is a
nested screen, so `Esc` returns to the list and `q` does not quit:

| Key | Action |
|-----|--------|
| `↑` / `↓` / `j` / `k` / `PgUp` / `PgDn` / `g` / `G` | Scroll (the shared floor) |
| `←` / `→` | Older / newer report, without going back to the list (since v0.32.0) |
| `s` | Toggle between full log and summary view (score + ALERT/WARN findings only) |
| `n` | Show / hide the notes block — offered when the report has notes |
| `a` | Manage the notes (add, edit, withdraw, purge, journal) |
| `c` | Show / hide the comparison with the previous report |
| `i` | Show / hide the history of this host's reports (on `h` until v0.45.0) |
| `h` | This screen's help (since v0.45.0; every wizard screen has one) |
| `b` | Show / hide the computation of the score, as `--breakdown` prints it (since v0.40.0) |
| `t` | Show everything at once — the notes with their journal, the comparison, the history, the computation, the line numbers (full log); again, hide them all (since v0.43.0) |
| `#` | Number the report's lines (full log only) |
| `Esc` | Return to report list |

**Blocks above the report** (since v0.39.0). The notes, the comparison, the
history and (since v0.40.0) the computation are blocks of their own, shown above
the report and never part of it, in that order. When the viewer opens, the notes
are open (if the report has any), the comparison, the history and the
computation closed, the line numbers off. A block you
open or close stays so while `←` / `→` move to another report, and shows that
report's content (or says there is none); it changes only when you press its
key again. Leaving the viewer and opening it again starts over.

**Line numbers** (`#`) number the report's own lines, never the blocks, so a
number always names a line of the file. They are offered on the full log only:
the summary's lines are not consecutive.

#### Notes on a report

Notes record what was done after an audit — *"UFW re-enabled after the
audit"* — beside the report, never inside it: the report is evidence and is
never rewritten. `a` opens their actions; every prompt and confirmation is on
the context line, and `Esc` returns to the viewer:

| Key | Action |
|-----|--------|
| `a` | Add a note — you type the text; the date and time are added |
| `e` | Edit a note — it is marked *edited*, with when and by whom; its earlier text stays in the journal |
| `r` | Withdraw notes — one, several (`1,3`, `2-5`) or `all`; they leave the block; their text stays in the journal |
| `p` | Purge notes — one, several or `all`; their text is removed from every version, a reason is required; who, when and why are kept |
| `v` | Show / hide the journal: every action on the notes, oldest first |

The notes an action is for are read first — before a reason or a
confirmation is asked — by the rule every list of numbers follows
(CONVENTIONS.md): a range takes the notes there are between its bounds (`2-4`
over notes 1, 2 and 4 takes 2 and 4); a number given alone must be a note, and
one that is not refuses the selection and is named. Several notes are withdrawn
or purged in one write, all of them or none. Every withdrawal and purge is confirmed on
the context line: the question, then *Press y to confirm, any other key to
cancel.* (the wording every confirmation uses, CONVENTIONS.md).

**Edit or purge.** Editing corrects a note and keeps every version, so that on
a server several operators share nobody rewrites a note without a trace. A
secret pasted by mistake is **purged**: its text leaves every line of the
journal, its earlier versions included, and only *"purged on … by … (reason)"*
remains.

**Who did it.** Every action records its author and its time. On a shared
server everyone runs `sudo bob`, so "root" would say nothing: BOB records the
account the kernel's login uid names — on the test host it survived `sudo`,
`sudo -i`, `sudo su -` and `sudo env -i` (measured) — and the
`SUDO_USER`/`DOAS_USER` claim beside it, shown as `alice (sudo: bob)` when the
two differ. The login uid is the session's identity as the kernel keeps it,
not a proof of who sits at the keyboard. With no login uid — measured for a
systemd service — the claim names the author, else the effective account.
Times are stored with their offset from UTC and shown in the reader's local
time.

**Who can write it.** Notes are written by BOB run as root
(`sudo bob --manage-logs`; since v0.46.0 the screen runs as you and asks root
for each note, root checking that the report is a BOB report of a declared
folder and reading itself whose notes they are): the journal belongs to root, mode `0640`, in the
report's group, so the report's owner can read it and only root can change
its content. Owned by the report's owner, as first designed, that account
rewrote it without root and BOB read it back as intact (measured on the test
host). Whoever owns the report's directory can still delete the file or put
another in its place: a notes file not owned by root is said not to be BOB's,
and BOB writes nothing more to it; a link in its place is not followed.

**What the journal can and cannot show.** It is tamper-evident, not
tamper-proof. Each line carries the digest of the one before it, computed over
the line without the note's text and salt — so over the text's salted digest,
which checks the text while it is there. A text changed (its salted digest no
longer matches) or an author changed, a line removed from the middle or
reordered outside BOB, or a journal copied beside another report, shows: the
block says *"journal changed outside BOB at line N"*, and BOB writes nothing
more to it. The digests are no signature: whoever can write the file — root —
can recompute the whole chain and leave no trace in it. Lines removed from the
**end**, or the file deleted by whoever owns the report's directory, leave no
trace in the file itself. On the test host (a Linux Mint 22.3 whose audit
setting does not make the login uid immutable) root could rewrite its own
login uid: nothing in a file root can write stops root from lying about who it
is. A purge removes the text and its salt from the journal — the digest left
behind can no longer be tested against candidate texts; copies made outside
BOB — backups, filesystem snapshots — keep what they hold.

#### Comparison and history

**`c` — comparison** with the previous report **of the same host** in the
folder (a shared folder can hold several hosts), said exactly as `--diff`
says it: score, findings that appeared or were resolved, ports, services.
**`i` — history** of that host's reports in the folder, up to the one shown,
drawn as `--history` draws it. Both come from a small state file BOB writes
beside each `-d` report since v0.39.0; a report written before has none, and
the block says so — no comparison is guessed from the report's text.
The history shows each audit's end in UTC, as `--history` does; a report's
name carries its start, in local time.

**`b` — computation** of the report's score, printed by `--breakdown`'s own
code from what the engine held when the report was written — deductions, tool
caps, the engine cap, the domains, the average and the final score. Kept in the
state file since v0.40.0; a report written before says it has no such detail,
rather than recomputing one from the report's text. The block shows each line
with its sign (✔ ⚠ ℹ ✖) where the text output adds `[WARNING]`, `[INFO]`, `[ALERT]`.

#### Files beside each report

Three files, two levels of trust:

| File | Owner, mode | Who can change it |
|------|-------------|-------------------|
| `bob_<date>.log` — the report | the report's owner, `0600` | its owner |
| `bob_<date>.log.state` — its state, for the comparison, the history and the computation | the report's owner, `0600` | its owner — so the comparison and history drawn from it are only as trustworthy as the report |
| `bob_<date>.log.note` — its notes | root, `0640`, the report's group | root's content; the directory's owner can delete or replace the file, and BOB says so |

The two companion files are never listed — every list shows `bob_*.log` only —
and are moved and deleted with their report.

### Plain text fallback (non-TTY)

Used automatically when stdout is not a terminal:

| Input | Action |
|-------|--------|
| `1`, `3`, `1,3`, `2-5` | Delete report(s) by number (confirmation required, `[y/N]`, since v0.39.0; a number with no report is refused and named, a range takes the reports there are) |
| `all` | Delete all visible reports (confirmation required) |
| `c` | Change storage location |
| Enter / `q` | Quit |

### Changing the storage location

Press `c` to enter a new path. If reports exist in the current directory, you will be prompted:

```
Move 28 report(s) to the new location? [y/N]
```

- **y** — all visible reports are moved to the new path, each with its notes and its state, through checked descriptors of both directories (since v0.26.1, a directory under your home that resolves outside it is refused)
- **n / Enter** — reports stay in the old directory; the old path is remembered

### Multi-directory view

In the plain fallback, if you previously changed the storage location without moving the reports, all known directories are displayed together in a single unified list (the curses screen shows them as folders in its picker instead):

```
  Reports in: /var/log/bob-audits  [current]

  ℹ No reports found

  ─── Previous location: /home/user/.local/share/bob/logs ───

  [ 1]  bob_20260416_053234.log  (20 KB)  2026-04-16 05:32
  ...
  [28]  bob_20260413_124813.log  (19 KB)  2026-04-13 12:48
```

All entries share a continuous index — you can delete, select, or use `all` regardless of which directory the file is in. Old directories that become empty are automatically removed from the list.

---

## Postfix configuration for HTML emails

Cron reports are sent as HTML (MIME multipart/alternative) rather than plain text. Postfix must be installed and configured to relay these emails through an external SMTP server.

### Step 1 — Install Postfix and mailutils

```bash
sudo apt install postfix mailutils
```

During installation, an interactive wizard appears:
- **General type of mail configuration** → choose **"Internet Site"**
- **System mail name** → your hostname or domain (e.g. `myserver.com`)

### Step 2 — Configure an SMTP relay

A desktop or home server usually cannot send mail directly to the internet: many ISPs block outbound port 25. Relay through an external SMTP provider.

**Example with Mailo:**

```bash
sudo postconf -e "relayhost = [smtp.mailo.com]:587"
sudo postconf -e "smtp_sasl_auth_enable = yes"
sudo postconf -e "smtp_sasl_security_options = noanonymous"
sudo postconf -e "smtp_tls_security_level = encrypt"
sudo postconf -e "smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd"
sudo postconf -e "inet_interfaces = loopback-only"
```

> `inet_interfaces = loopback-only` prevents Postfix from listening on external network interfaces — recommended for desktops and workstations.

**Example with Gmail** (requires an [App Password](https://myaccount.google.com/apppasswords) — 2FA must be enabled):

```bash
sudo postconf -e "relayhost = [smtp.gmail.com]:587"
sudo postconf -e "smtp_sasl_auth_enable = yes"
sudo postconf -e "smtp_sasl_security_options = noanonymous"
sudo postconf -e "smtp_tls_security_level = encrypt"
sudo postconf -e "smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd"
sudo postconf -e "inet_interfaces = loopback-only"
```

### Step 3 — Save SMTP credentials

Use a text editor to avoid issues with special characters in passwords:

```bash
sudo nano /etc/postfix/sasl_passwd
```

Add one line in this format:
```
[smtp.mailo.com]:587 you@mailo.com:YOUR_PASSWORD
```

Then secure and compile the file:

```bash
sudo chmod 600 /etc/postfix/sasl_passwd
sudo postmap /etc/postfix/sasl_passwd
```

### Step 4 — Rewrite the sender address

Postfix sends mail using the local system address (e.g. `root@hostname.lan`), which is rejected by external SMTP servers. Rewrite it to your real address:

```bash
sudo bash -c 'cat > /etc/postfix/sender_canonical << EOF
/^.*@/ you@mailo.com
EOF'

sudo postmap /etc/postfix/sender_canonical
sudo postconf -e "sender_canonical_maps = regexp:/etc/postfix/sender_canonical"
```

### Step 5 — Apply and test

```bash
sudo systemctl restart postfix

echo "Test BOB" | mail -s "Test Postfix" you@mailo.com
sudo tail -10 /var/log/mail.log
```

Expected output in the log:
```
status=sent (250 Message to be delivered)
```

### Common issues

#### Error: "553 bad address format"

The sender rewriting in Step 4 was not applied. Check that `sender_canonical_maps` is active:

```bash
sudo postconf sender_canonical_maps
# Expected: sender_canonical_maps = regexp:/etc/postfix/sender_canonical
```

#### Error: "530 Authentication required" or "535 Authentication failed"

The credentials in `/etc/postfix/sasl_passwd` are incorrect or the file was not compiled. Re-edit the file with `sudo nano`, then rerun:

```bash
sudo postmap /etc/postfix/sasl_passwd
sudo systemctl restart postfix
```

For Gmail, make sure you are using an **App Password**, not your regular Google account password.

### Technical notes

- The generated script exports `PYTHONPATH` only when the `bob` package cannot be imported without it (an install outside pip; since v0.16.2)
- SMTP envelope uses `sendmail -t -f` for sender address control
- No external dependencies (HTML generated in pure Python)

---

© 2026 Cédric Clauzel
