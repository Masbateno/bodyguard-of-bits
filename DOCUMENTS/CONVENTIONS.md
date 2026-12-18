*[Lire en français](CONVENTIONS_FR.md)*

# BOB — Conventions

How this project does things, in one place: what a colour means, what a symbol
means, and the code patterns a check must follow. For the *why* these serve —
what BOB asserts and how it is proven — see [`DOCTRINE.md`](DOCTRINE.md).

Everything here was true when it was written, and most of it is now checked.
That distinction matters: this project has twice found a convention that lived
in three modules which happened to agree — the curses colour chart shared its
cyan between the cursor row and the banner for nine releases because nothing
compared them. A rule that can be checked mechanically has a guard named beside
it; a rule that cannot says so.

---

## 1. Colour — terminal output

Fifteen ANSI escapes are defined in `bob/output.py` (`_Colours`): `reset` and
fourteen colours and weights. The table gives the meaning of those that carry
one; it is the authority, and no module builds an escape sequence itself.

| Colour | Means |
|---|---|
| green | an OK finding, a score that rose |
| yellow | a warning, a score that fell, a target that cannot be verified |
| red | an alert |
| cyan | information, a recurrence marker |
| `dim` | secondary detail: CIS codes, hints, the prose around a command |
| **`violet_bold`** | **material to reproduce exactly** — a command to run, or a directive to write |
| `orange` | a `[ profile ]` heading in `--explain` |
| `blue_bold` | the border of a summary box |
| `bold` | a box title, a section heading |
| `yellow_bold` | a heading inside the fix screen |

**Violet is the one that carries information rather than mood.** It marks what
must be reproduced exactly — *do not paraphrase this, copy it* — whether that
is a command to run or a line to write into a config file. A flag *named* in
prose is neither: "the run was narrowed by `--check` / `--skip`" describes what
happened and offers nothing to transcribe. Colouring every `--flag` in the
locale would make violet stop signalling anything.

**Why it is not "a runnable command".** That was the first wording, and
`server signing = mandatory` in a `HOW TO FIX` block is not a command. Narrowing
violet to commands is neither reliable nor useful. Not reliable: 37 of those
lines are `sudo nano <file>  →  <directive>` — a command and a directive on one
line, which no per-line colour can separate — and classifying the rest took a
sixty-binary regex that still left 16% unsorted. A rule needing such a list is
a heuristic, and it drifts the first time a check uses a binary nobody listed.
Not useful: from the operator's side both say the same thing, and the prose
above already says whether to run it or write it — *"Edit /etc/samba/smb.conf →
In the `[global]` section set:"*.

One honest cost: a handful of lines pair a command with its expected output
(`ls -la <key_path>  →  -rw------- owner owner`), so the expected output is
violet too. It is still material to compare literally.

**A mention is not the canonical place to copy from.** *"Run `sudo fwupdmgr
update` to apply pending firmware updates"* is a sentence, and the same command
sits a line away as the finding's `cmd`, where it is violet. Colouring both
would make the colour ambient. Violet marks the one place to copy from — the
start of a line, or what follows the `→` / `ℹ` / `?` that introduces it.

A command spliced into a sentence goes through `output.command()`, and the
sentence itself is a locale template with a `{cmd}` placeholder — never a
string with the command baked in, which cannot be coloured without colouring
the prose.

**Asking whether colour is on has one answer.** `_c` holds empty strings when
colour is off, so `f"{_c.red}…{_c.reset}"` is already correct in both states.
Do not consult `_no_color` — that was a second way to ask the same question,
and `print_help` used it while everything else used the first.

*Guarded:* every declared colour is consumed · a command hint is a template ·
`output.command` paints violet · `print_dim` re-establishes dim after an
embedded reset.

---

## 2. Colour — curses screens

Eighteen pairs, defined once in `bob/tui/_palette.py`. **Do not call `init_pair`
outside that module** — a guard rejects it, and it exists because three screens
once initialised the same chart independently and agreed, which is how the
cursor row and the banner shared a background unnoticed.

| Pair | Role |
|---|---|
| `SELECTION` | the row under the cursor — black on orange |
| `ACCENT` | group headers, prompts |
| `NORMAL` | ordinary rows |
| `NOTICE` | per-screen: red for a warning list, cyan for `--explain`'s detail heading |
| `BANNER` | the top title bar — white on cyan |
| `PROFILE` | a `[ profile ]` heading |
| `FOOTER` | the bottom key banner — white on orange |
| `CONTEXT` | the line above it, for prompts and status — white on black |
| `VERBATIM` | material to reproduce exactly — violet, as in the text output |
| `CONTEXT_PROMPT` | the context line holding a prompt or a question — yellow on black |
| `CONTEXT_OK` | the context line saying an action took effect (`✔`) — green on black |
| `CONTEXT_ERROR` | the context line saying an action was refused or failed (`✖`) — red on black |
| `CONTEXT_INFO` | the context line only informing (`ℹ`, an action cancelled) — cyan on black |
| `KEYCAP` | a key's cap in the bottom banner — black on white (v0.40.0) |
| `ACCOUNT` | an account name, in every wizard — cyan, bold (v0.43.0) |
| `POSITIVE` | a journal's term for what adds or turns on — green, bold (v0.43.0) |
| `NEGATIVE` | a journal's term for what removes, turns off or alarms — red, bold (v0.43.0) |
| `TOOL` | the name of a package, a tool or a distribution (`pass`, `ufw`, Debian…), or a version measured (OpenSSH_9.6p1…), in a yellow line or the prose of `--explain` and the knowledge bases — blue, bold; the 256-colour DodgerBlue where the terminal has it (v0.50.0) |

**The context line says what a message means** (v0.39.0, decided with the
user). Its colour is the text output's for the same meaning — green done, red
refused, cyan information — and a prompt takes `ACCENT`'s yellow, the curses
colour for prompts. Not yellow for a refusal: in curses yellow is a prompt, and
a refusal in yellow would read as a question. A status carries its meaning in
its first glyph, built with `_chrome.done()` / `refused()` / `info()`, and the
chrome reads the tone from it; a prompt is declared (`tone=_chrome.PROMPT`).
**Nothing is drawn on the key banner's row** but the banner: a message or a
confirmation goes on the context line above it. Found while doing this:
`--manage-cron`'s address book, its store and its job list, and two
`--manage-logs` confirmations, still replaced the banner. *Guarded:* each
glyph's tone · each tone's pair · every status built with its glyph · no write
on the banner's row · prompts in the prompts' colour.

**A context longer than the screen is wide is wrapped, never cut** (v0.47.0,
found with B-069): it was one row, cut at the screen's edge — a confirmation's
command no longer written in full, "any other key cancels" lost, a status's
last words gone. Its first rows go over the body's last ones, for that frame,
six at most; a status past six ends with "…". **A question never does**: one
that does not fit whole (more than six rows, or a screen too short) is refused
— nothing done, the screen says so, any key goes on — since a "y" must confirm
what was read. A key's sheet is wrapped the same way. *Guarded:* a long
confirmation read whole on a 60-column screen; one too long refused on 32.

**A message on a screen's body says what it means too** (v0.44.0, asked by
the user, 27 November 2026, "ici comme ailleurs"). Each paragraph or line that
informs takes the text output's colour for its meaning — green done or a guard
in place (`✔`), yellow a warning or a guard missing (`⚠`), red refused (`✖`),
cyan information (`ℹ`) — and every command it names is violet, inside the
line (`_names.verbatim_in`, `_names.tone(…, "verbatim")`). A line built with
its glyph gets its colour from it (`bob/tui/fixlog.glyph_kind`); a line built
without one declares its kind (`ok`, `warn`, `alert`, `info`). A marked
command cut by a wrap stays violet on both lines (`carry_marks`). Found while
doing this: the message closing a new scheduled audit and the guards of
`--manage-logs`' journal of fixes were drawn in plain white. *Guarded:* the
closing message, the journal's guards and its empty verdict, both surfaces.

**A choice screen's help is information too** (v0.55.0, B-104, seen by the
user on 18 December 2026): the lines under a choice screen's list (F7's
profile, `--manage-cron`'s profile and language steps) were drawn in plain
white; they inform, so cyan — not yellow, a warning or a question. They are
drawn by the common choice screen, so one rule covers every screen that gives
it a help. Wrapped, never cut: on 80 columns the end of a sentence was lost
(the cron profile step's help, 85 columns in English, 102 in French); it stops
above the context line, the keys never covered. *Guarded:* each line of the
help in cyan, plain without colours, the question and the options not; every
help read whole on 80 columns, in both languages; a short screen's help
stopped above the context line; F7's picker driven whole; every help given to
a choice screen in `bob/` listed, its text read as information — a new one
fails until it is read.

**A package's or a tool's name is blue** (v0.50.0, decided with the user, 11
December 2026, on the secret notepad's "pass is not installed"): marked with
`_names.tool`, drawn in `TOOL`'s blue, bold, inside a line of any colour — the
line keeps its own (a warning stays yellow and bold). Not violet: violet is
what is typed as it is, and the install command beside the name already
takes it. Without colours, a tool's name is bold, and underlined too on a
line already bold. A word marked strong (`_names.strong`: the team's group)
is bold in its line's colour, underlined too on a bold line, for the same
reason.

Where the blue goes (the user, the same day: "la coloration bleue doit
apparaître avec les textes jaunes", then, on the SSH knowledge base,
"OpenSSH_9.6p1 Ubuntu-3ubuntu13.20 devrait être bleu et sshd -V violet", "dans
les clés explain aussi", and the blue in their prose too): in a **yellow
line** — a warning — on a page with no menu, and in the **prose of
`--explain` and of the knowledge bases** (SSH, Bash, APT, Samba, CUPS, the kernel, GRUB: white,
yellow and red lines). Not their headings, nor `--explain`'s header — its key,
title, CIS line and benchmarks ("il y a des fuites dans les en-têtes") —, nor
an information line (cyan on grey), a green line ("pareil pour les lignes
vertes") nor `--explain`'s notes at the foot (ⓘ, orange): those keep their commands in violet and nothing in blue (the user,
the same evening: "ne garder que les commandes en violet"). A version measured is blue too
(OpenSSH's, in the SSH base). Never in a menu's entries (on a menu a colour
says an entry's state: the journals' chains); a menu's own yellow lines are
marked by their screen (the secret notepad's). Never inside a command: a
command is **violet whole**, its tools included. Never in what a file holds
(a notepad's text, a copy of a configuration file: kind `raw`; a file's line
BOB marks with its verdict's colour, a review diff, a comparison with a copy:
the file's text kept as it is, `_names.as_is`), nor in an audit report, which
carries no colour at all. The names come from a closed, case-kept list
(`_names.TOOL_NAMES`, and `DISTRO_NAMES`: a distribution's name is blue too,
"Debian/Ubuntu" included, and `NET_NAMES`: the protocols and network terms
the texts name, IPv4, IPv6, LAN, SSH, TCP, PAM… — "IPv4 et IPv6, LAN etc !?",
the same blue); the words the prose uses otherwise stay out (`pass`, `aide`,
`su`, `at`, `ping`, `find`…), and so do a manual page's name ("bash(1)"), a
firewall's chains and targets (INPUT, ACCEPT…) and a heading in capitals. A tool is a command's, so not blue, when an option follows it or
`sudo`/`doas` runs it, and so is `sudo` running something; a path, a file or
a unit name are left as they are.

**A command a sentence writes is violet** (the user: "une commande doit être
entièrement violette"), in every line but a file's text and a line already
violet whole: a command of the closed list `_names.COMMANDS` (the ones the
knowledge bases write: `sshd -V`, `sshd -T -f /dev/null`, `bash --login -i`,
`testparm -s -v`, `apt-config dump`…), a literal between backquotes (its
backquotes left out of the colour), and, after a colon, a command starting
with `sudo` or `doas` up to the end of the line or the parenthesis that
comments it ("check: sudo aa-status"). A command wrapped over two lines is
violet on both. A command written inline without any of these signs ("then
ufw reload", "ls -ld <dir>") is not recognised as one. *Guarded:* the pair
made (blue, the 256-colour one where it exists), `pass` drawn blue on its bold
warning, with and without colours · yellow lines blue, other lines of an
ordinary screen not · a menu's entries, a command line, a file's text (raw,
marked by a verdict, a diff, a comparison) and a report without blue nor
violet · `--explain`'s prose blue, its lines to reproduce violet whole, its
header without colour · the
knowledge panels' prose blue, their headings not, each panel wired · the SSH
version blue and `sshd -V` violet · the commands found, the literals, `sudo`
after a colon and the comment after it, a command cut by the wrapping · the
detection, the distributions, the protocols, the words left out, a manual
page's name.

**Each key sits in its own cap** (v0.40.0, decided with the user, 20 November
2026: on the plain orange line the keys were hard to tell apart). In the
bottom banner every key — `⏎`, `Esc`, `d`, `1-4` — is drawn black on white
(`KEYCAP`), with the space on each side of it; its label stays white on orange.
The three navigation keys (`↑↓ jk`, `PgUp/PgDn`, `g/G`) each have a cap of their
own, tight on the key, an orange space between them: one cap over the whole
cluster read as a single white block (the user). Without colours the cap is plain video on the banner's
reverse video. The banner's text is the text it always was: no width moves and
no row wraps differently (`_keys.footer_layout` gives each row its caps). *Guarded:* the caps cover each key and nothing else · they are drawn in their
colour, and apart without colours · the text is unchanged on every screen.

**Every confirmation is asked one way** (v0.39.0, decided with the user, 19
November 2026). An action that deletes, overwrites, withdraws, purges or moves
something asks first, on the context line, in the prompts' yellow, the key
banner left under it: the question, then `Press y to confirm, any other key to
cancel.` It is built with `_chrome.confirm_text()` or asked with
`_chrome.ask_confirm()`; a question never spells out its own instruction, which
lives in one key, `tui.confirm_suffix`. `y` confirms; every other key, Esc
included, cancels, and a cancellation says so (`ℹ`). What the action is for is
read before anything else is asked: a number with no such entry is refused at
once, not after a reason was typed. In plain-text mode (no terminal) the same
question ends in `[y/N]`, Enter meaning no. Applying a new schedule in
`--manage-cron`, which deletes nothing, keeps `y` or Enter. Found while doing
this: `--manage-cron`'s address book deleted without asking, its job list asked
without saying how to answer, `--install-cron` waited for `y` or Esc before
overwriting a job and ignored every other key, and the plain-text report list
deleted reports by number without asking. *Guarded:* the wording · `y`
confirms, any other key cancels · no question carries its own instruction ·
every wizard asks through the shared one · the address book and the plain-text
list ask.

**A screen accepts exactly the keys it announces** (v0.39.0, decided with the
user, 19 November 2026). The banner lists every key the screen answers to, and
the screen answers to no other: a key it does not announce does nothing — no
move, no mark, no redraw, no exit. 0.16.3 made every announced key work; this is
the other half. A key that acts only in some states is announced only in those
states: `u` once something is marked; `n` on a report that has notes; Enter and
`m` leave the job list's banner while jobs are marked. A numbered menu announces
its digits with its own range (`1-4 by number`, `_keys.pick(n)`). A text field
draws its own banner — Enter, Esc, and Tab where it completes a path; typing and
Backspace are the field itself. A confirmation's banner is `y`, its question
saying that any other key cancels. Case does not make another key: `Q` is `q`.
What a screen announces and what it accepts come from one tuple of actions
(`_keys.accepted()`). Found while doing this: the schedule confirmation took
Enter as yes and any other key as no, its banner saying `y` and Esc; the job
editor announced Enter and Esc and took the arrows, `jk`, PgUp/PgDn, `g`/`G` and
two digits (a digit acted only when the cursor already stood on its entry);
every numbered menu took its digits unannounced; the address book took `u`
unannounced; a text field of `--manage-logs` and the confirmations kept the
screen's banner, none of whose keys did what it said meanwhile. *Guarded:*
black-box, screen by screen — the banner drawn is the banner of the screen's
actions, and every key outside them leaves the screen unchanged.

**A key's label names what it acts on** (v0.49.0, B-075, asked by the user, 5
December 2026). "a add" in the journal of `--fix --apply` said too little: it
reads "a add note". Every label was reviewed in a table, measured at 80 columns
in both languages, accepted by the user before any change; four banners took a
line more (the notes and the preview in French, the copies and the notepads in
English). `n` and `d`, which serve on many screens, are labelled screen by
screen (`_keys.labelled(DELETE, "job")`: the key, its glyph and its action
unchanged, its label `tui.keys.delete_job`) — `n new job`, `d remove member`,
`d forget folder` on `--manage-logs`'s folders, where "delete" said the
opposite of what the key does (the folder is forgotten, its files kept).
*Guarded:* no screen announces a bare `n` or `d`; every label a screen
announces exists in both languages.

**A list of numbers is read one way** (v0.39.0, decided with the user, 19
November 2026; `bob/selection.py`). Wherever BOB asks for entries by number —
notes, reports, cron jobs, addresses — it reads `all`, a number, a range `a-b`,
or any of these separated by commas; spaces and case do not matter. A number
given alone — on its own or in a list such as `1,7` — must be an entry: one that is not refuses the whole selection, and
says which. A range takes every entry there is between its bounds, holes
included, and is refused only when none is there. A selection never chooses
nothing. Found while doing this: four readers had four rules — the notes refused
a range with a hole ("2-4" over notes 1, 2 and 4 said "no note 3", found by the
user), the plain-text report list dropped an unknown number without a word, the
plain-text job list refused a range reaching past the end and any mix of forms,
the plain-text address book capped a range at a thousand numbers (and deleted
without asking). *Guarded:* the forms · a number that is not an entry · a range
over holes and past the end · an empty range · the plain-text lists.

**Account names and action terms carry their own colour** (v0.43.0, asked by
the user, 22 and 23 November 2026, for reading). Wherever a screen shows an
account — the team, the accounts to add, a journal's author, a note's author,
the operator of `--fix --apply` — the name is drawn in `ACCOUNT`'s cyan. In the
journals (`team`, `cron`, `admin`), the term that says what was done takes the
colour of its effect:

| Colour | Terms |
|---|---|
| green (`POSITIVE`) | what adds or turns on — `init`, `grant`, a scheduled audit created, an address added, a category `on`, `unignore` |
| red (`NEGATIVE`) | what removes, turns off or alarms — `revoke`, `remove`, a scheduled audit removed, an address removed, a report deleted, a category `off`, `ignore`, `reset_baseline`, a declaration or a setting changed outside BOB, an action carried out outside a declared perimeter |
| yellow (`ACCENT`) | the rest — a schedule or the addresses of a scheduled audit changed, `reconfigure`, the tests of e-mail and webhook, `install_completion`, an attempt abandoned, an action not attributed |

In the list of `--fix --apply`'s journal, each command's status takes the same
colours (applied green, failed red, the rest yellow) and the command itself is
violet (`VERBATIM`), as in its detail. A journal line reads "action — details"
so the action is always where the eye starts. Every event that carries a detail
writes it after " — ": the heads are padded to the longest one, and an event
without the dash laid out columns of its own — "Journals › team" drew its
declarations off the column of its attempts and notepads (v0.50.0, found by the
user: "Dans les journaux de --manage-logs, controle l'allignenment des colones").
A value inside a line (a key's fingerprint in a declaration) keeps no dash.
*Guarded:* the team and admin journals drawn with every event, and each event
text, en and fr. The text carries marks around a name or a term (`bob/_names.py`:
SO for a name, DC1/DC2/DC3 for a tone, DC4 for a command, SI to close); one function draws them,
`bob/tui/fixlog.put_marked`, which every screen that draws such a line calls —
the report preview once drew its own lines and showed `^Nalice^O` (found by the
user). Every text output — `--fix-journal`, `--journals show`, `--team-journal`,
a numbered menu, a pipe — strips the marks. The row under the cursor keeps the
selection's single colour. *Guarded:* each tone's term · each tone's pair · the
preview's note author · no mark in any text output.

**Only Esc goes back; an action stays on its screen** (v0.43.0, asked by the
user, 22 November 2026). A key that acts — Enter that applies the ticked
boxes, `d` that removes, `n` that adds — leaves the screen where it is, read
again from what is now declared, its outcome on the context line. Leaving is
Esc's alone (and `q` on a landing screen, which `LANDING_EXIT` announces). The
one exception, since v0.44.0: Esc on a landing screen does not go back — there
is nothing before it — it opens the menu of every wizard (below).
Found while doing this: Enter on `--manage-team`'s "What is recorded" applied,
then went back to the screen before. *Guarded:* the frame after Enter is still
the same screen, its boxes read back.

**A list marks the way every list marks** (the report list of
`--manage-logs`, v0.32.0; `--manage-team`, v0.43.0). Entries are numbered;
Space marks one, `a` marks all; once something is marked, `u` unmarks and the
banner says so; a ✔ before the number, in addition to the colour, shows a
mark. `d` acts on the marked entries — with none marked, it asks which, read as
every selection is read (`2`, `1,3`, `2-4`, `all`) — and confirms naming them.
Enter on a list of choices takes the marked ones, else the one under the cursor.

**What BOB can list is chosen in a list, never typed** (v0.50.0, asked by the
user, 11 December 2026: "il ne serait pas possible d'afficher la liste des clés
disponibles et permettre de sélectionner dans cette liste ?", then "il faudrait
généraliser ce comportement partout pour chaque situation équivalente";
`bob/tui/pick.py`). The key to allow into an account (the account's `~/.ssh`,
then its agent's, `ssh-add -L`; several at once, one confirmation naming them),
the key of a new account, a value of a closed set in the assisted forms (SSH,
Bash, APT, Samba: yes/no, a choice the manual lists, the current one said), the
line `i` or `a` opens (the lines that say something: neither blank nor a
comment) and APT's `signed-by` keyring (the folders sources.list(5)
recommends). Where something outside the list may still be given, the last row
says so ("Paste a public key line…", "Another path…"); a closed set has no such
row, since its form would refuse anything else. A row that cannot be taken (a
key already allowed) is shown in the information colour and the cursor skips
it; what was not read (an agent not asked, a folder refused) is said under the
list. Typing stays for what has no list: a name, a number, a time, a path of
one's own. *Guarded:* the list's keys, a row skipped, the last row, the
current value, a long list's scroll, each place wired, the keys offered and
the agent's states as measured (OpenSSH 9.6), the keyrings' folders.

**Esc on what a list opened comes back to that list** (v0.50.0, asked by the
user, 11 December 2026: "il faudrait pouvoir revenir en arrière avec echap et
sélectionner une autre entrée … sans avoir à invoquer l'option i à chaque
fois", then "il faut généraliser ce comportement partout où c'est
pertinent"; `pick.browse`). The panel `i` opens (SSH, Bash, Samba, APT, CUPS, the kernel, GRUB) and the
form `a` opens (APT sources, Samba): Esc is the list of lines again, its cursor
on the line opened, what the panel or form said shown beneath it; Esc on the
list goes back to the file. After `a`, the file is read again before the list
is drawn: the line just written is offered, and a file gone or refused since
is said, its list not shown. The other lists of the wizards already worked so
(an action stays on its screen). *Guarded:* the return, the cursor, the status,
the reading again and its failure.

**Wherever Space marks a row, ✔ is shown, never the colour alone** (v0.49.0,
asked by the user, 5 December 2026). A marked row of a list: ` ✔` before its
number, the row in the marks' red (`marked_attr`). A ticked box: `[✔]`, the row
in the green of what turns on. Without colour the mark is underlined, the box
bold — the ✔ is there either way. Found while doing this: four ways lived side
by side (`[x]`, `✓` without colour, `✓` coloured, `✔`). The notepad rights
screen is not one of them: Space there cycles three rights written in words.
*Guarded:* no `✓` left in BOB; each screen that marks hands its row the
marked or ticked kind.

**Coming back, the selection stays on the entry just left** (v0.43.0, asked
by the user, 23 November 2026). Esc from a screen opened from a list returns to
that list with the cursor on the entry that was opened — by name where the
list can change meanwhile (a member added or removed), at the same rank when
that entry is gone. Checked screen by screen: `--manage-team`'s landing screen
and team list, `--manage-logs`'s landing screen and folder list did not
(fixed); the report list, the journals, `--explain`'s pickers and
`--manage-cron`'s lists did. *Guarded:* each of the four fixed.

**F2 to F8 open another wizard; Ctrl+G a selector of them** (v0.44.0, asked by
the user, 23 November 2026). F2 `--manage-team`, F3 `--manage-cron`, F4
`--manage-logs`, F5 `--manage-config`, F6 `--explain`, F7 the audit run from
BOB (0.49.0, F2 to F6 unmoved), F8 `--manage-services` (0.51.0) — the menu's order, the
keys following it (0.45.0, decided by the user, 29 November 2026; in 0.44.0 F2
was `--manage-logs` and F4 `--manage-team`), from the landing screen of any of them —
**and from there only** (the user, 27 November 2026, the same day: not from
the screens below a landing one, nor from a field being typed). Switching
replaces the wizard. The keys are announced on the landing screens ("F2-F8 ^G
screens", carried by `LANDING_EXIT` alone in `bob/tui/_keys.py`) and act only
where they are announced. A
wizard the session cannot open (`--manage-logs` and `--manage-cron` need root,
as their own commands do; the reports before a first audit) is said on a
screen of its own, and Esc returns to the wizard the key was pressed in.
Measured by the user: the five keys reach curses in a local terminal, over
`ssh -t`, in tmux, and in tmux over ssh; F7 measured in tmux (0.49.0), F8 in tmux (0.51.0). *Guarded:* the keys, the
announcement on landing screens only, the switcher (`bob/tui/switch.py`), the
menu key by key, the screens below a landing one and both text fields, where
they do nothing.

**`bob --bob-tui`, the menu of every wizard; Esc on a landing screen opens it**
(v0.44.0, asked by the user, 27 November 2026 — an exception to "Esc goes
back one step", decided knowingly and written here). The menu lists the seven
wizards with their keys: the arrows and Enter, a digit, or F2-F8 open one; the
wizard just left is marked and selected. `t` there (v0.49.0, asked by the user,
5 December 2026) shows every key of every screen, under its wizard — read from
the very tuples the banners are drawn from, so the table and a banner cannot
disagree (*guarded:* a screen's keys left out of it fail a sweep). Some prefer the function keys, others
the arrows, Enter and Esc alone: with this menu, both move freely between every
wizard. Ctrl+G opens it from anywhere; **Esc on any wizard's landing screen
opens it too, however the wizard was opened** (directly by its command, or from
the menu). `q` on a landing screen still leaves BOB, and so does `q` in the menu;
there, Esc does nothing (it would only repeat `q`). Below a landing screen, Esc goes back one step as always. The menu
opens without root; the reports and the scheduled audits still ask for it,
said on a screen of their own. **On that screen, `r` relaunches the whole menu
as root** (v0.45.0, B-058, asked by the user, 28 November 2026 — **an exception
to "said, never executed", decided knowingly and written here**): BOB suspends
its screen and runs `sudo bob --bob-tui=SCREEN` (or doas) in the terminal, the
command written in full on the screen before the key is pressed, opened on the
wizard that was asked for. `bob` is named, not the path of the running copy
(root runs what its own PATH finds; the calling account's copy could be changed
by that account). sudo asks for the password; BOB reads and passes nothing.
Leaving that menu ends the first one too (one `q`); a command that ends
otherwise is said on the same screen, with its code and the last line it wrote.
No sudo nor doas on the host, or root already: the key is not offered.
**`--manage-team` and `--manage-config` take `r` too** (v0.46.0, reported by
the user on 4 December 2026: a master's address refused for want of root, and
nothing offered `r`): opened without root, each announces `r relaunch with
root` on every screen of its own that announces `h` and where `r` means nothing
else (it restores a copy in `--manage-config`: there it keeps that meaning), and
a refusal for want of root ends on "r relaunches the menu through sudo". The
same command, opened on the same wizard (`sudo bob --bob-tui=team|config`),
the same end: leaving that menu ends this one; a command that ends otherwise
is said on the status line. Not on a confirmation, nor while a line is typed.
Since B-060 (v0.46.0, decided with the user on 4 December 2026), `r` asks
first, the command written in full in the question — on B-058's screen too:
a command BOB proposes runs only after a confirmation.

**The team's group: BOB runs its commands** (v0.46.0, B-060, decided by the
user, 4 December 2026 — **a second exception to "accounts and sudoers said,
never executed", decided knowingly and written here**). Where the gap between
the declaration and the group is shown, `x` opens the commands as they will
run, then asks once for all of them and once more for each one that takes an
account out; they run through the person's own sudo or doas, never a right BOB
gives; the group is read again after, and each command written to the team
journal by root. Creating an account (`useradd`) stays said: its password is not
decided (B-064).

**The audit screen runs what it shows** (v0.49.0, B-060, decided by the user, 5
December 2026). On the fixes of the last report (F7), a read — a command that
changes nothing (`stat`, `getcap`, `smartctl`…) — runs with `x`: its steps
shown, `y`, then on the terminal through the person's own sudo or doas,
stopping at the first that fails, nothing journaled. A change made of steps
joined by `&&` runs through `--fix --apply --fix-only`, one step after the
other, each asked and journaled, never under `-y`. A command is always a list
of arguments, never given to a shell (`fixes.plan`): one that needs a shell
(another operator, a brace, `$`, `~`, a pattern), an editor, or one that can
cut the access to the host (the firewall, a group withdrawn) is not run, and
why is said beside it. *Guarded:* each reason, the order of the steps, the
stop at the first failure, the sudo or doas, nothing under `-y`.

**The team's notepads: BOB sets their ACLs itself** (v0.45.0, B-052, decided by
the user, 27 November 2026 — **an exception to "accounts and sudoers said, never
executed", decided knowingly and written here**). These are BOB's own files
(`/var/lib/bob/notepads`), and an ACL is undone as it was set: so BOB shows what
it will do (the `setfacl` equivalent), asks, sets it, reads it back, and writes
it to the team journal. The kernel applies the rights; BOB never decides who
reads what. Editing goes through sudo (the journal is root's) but the editor and
the rewrite run as the calling account, never root. Accounts and sudoers stay
said, never executed — but for the team's group (above, B-060). *Guarded:* Esc raises the menu on landing
screens only, announced "Esc BOB menu"; the menu key by key; the cron list
(which reads raw keys); the option, and its text fallback without a terminal.

**`h`, the help of the screen it is pressed on** (v0.45.0, B-059, asked by the
user, 29 November 2026). Every wizard screen, landing or below, announces
`h help`: a screen of text, in both languages, that says what this screen is
for, what each of its keys does, and the context a newcomer lacks (the user's
example: the team attribute `note` is about the notes on audit reports, not the
notepads — its label says so too). Esc comes back to the screen as it was.
The history of a report's host, on `h` until then, moved to `i`. Not on a field
being typed nor on a y/n question: every printable key is typed there. A help
names only the keys its screen takes. *Guarded:* every key tuple of the
wizards carries it (the exceptions named); no screen binds `h` to anything
else; every topic a screen names has its text in both languages, and no text
is left without its screen; `h` then Esc on the journals, key by key.

**The masters' daily summary: BOB writes and starts its own timer** (v0.45.0,
B-045, decided with the user, 22 November 2026 — **an exception to "said,
never executed", decided knowingly and written here**). A daily summary needs
something that runs every day: BOB writes `bob-team-mail.service` and
`.timer` (`Persistent=true`) and runs `systemctl daemon-reload` and `enable
--now` on that timer only — its own files, as `--manage-cron` writes its own
cron jobs; without systemd, `/etc/cron.d/bob_team_mail` (not `bob-*`:
`--manage-cron` lists those as audits) or a block of root's crontab. Removed
the same way when no summary is due. *Guarded:* the files and the two
`systemctl` calls; the cron fallback; the removal; no test touches the host's
systemd or mails anyone (tests/conftest.py fails a test that tries).

**A master's action alone: refused, not asked** (v0.45.0, B-049, decided with
the user, 29 November 2026). Naming, removing or handing over a master, and the
masters' mail, are refused to anyone but a master — not asked as an action
outside a perimeter is — and the refusal is written to the team journal: the
rule "only a master names a master" is a rule, not a perimeter. Root editing
`team.conf` by hand stays possible, and is seen. *Guarded:* refused and written,
for each.

**An empty row under the header banner** (v0.43.0, asked by the user, 23
November 2026). On every screen, row 0 is the banner and row 1 stays empty —
scrolled or not; the body starts at `BODY_TOP` (`bob/tui/_chrome.py`), and a
body's height is `h - BODY_TOP - chrome_height(...)`. A screen does not add an
empty first row of its own. Found while doing this: the journals, the journal
of `--fix --apply`, `--explain`, the report preview and the folder list drew
right under the banner; others had an empty first row of their own, which
scrolled away. *Guarded:* the shared drawer (scrolled too), the report
preview, `--explain`'s lists, `--manage-team`.

**Columns line up** (v0.43.0, asked by the user, 23 November 2026). In any
list BOB prints or draws — a journal, the team, what is recorded, the address
book, the cron jobs — a field that follows a field of varying length starts in
one column: the field before it is padded to the longest of the list shown
(or to a fixed width when the list is drawn piece by piece), measured on the
visible text — never on the colour marks — and the padding stays outside the
colour. A line too long for the screen goes on under its last column — after
its last run of two spaces or more — never under the line's start. A journal line pads its action (the part before " — ") to the longest
action of the journal, its author to the longest author. Found while doing
this: the team journal's accounts and attributes followed the length of the
word before them, the cron journal's details the length of the action, and
the French "NON enregistré" overran `--journals`'s fixed column. *Guarded:*
the team, cron and admin journals, `--team`, `--journals`, the address book.
**A value longer than its column never pushes the columns after it** (v0.44.0,
asked by the user, 27 November 2026, as the default for the whole project): it
takes a line of its own — wrapped, never cut — and the fields after it start
in their columns on the line below; a row that no longer fits once padded to
a column puts what follows on the next line, in its column when it fits
there, else under the column before. Found while doing this: `--manage-cron`'s
20-column name field (now doubled to 40, giving way below 80 columns, down to
20, so the schedule keeps 36), which a longer name overran, and a job padded
past the screen that fell back to an unpadded line. *Guarded:* the cron list.

**Inside a row too, on every screen and every output** (v0.50.0, asked by the
user, 10 December 2026, on the assisted edit of `sshd_config`, then "the logic
must apply everywhere"). A row of fields — `this file: … · applied: … ·
default: …` — lines each field up with the same field of the other rows: the
head (number and name) padded to the longest of the list, each label and each
value to the longest of its column. A value longer than 24 columns does not
widen its column for the whole list: it is written whole, and what follows it
starts on the next line, in its column (the rule above). A column no row fills
is left out, never drawn as a gap. One module lays rows out, `bob/_columns.py`
(`lay_out` and `laid` for rows of labelled fields, `table` for a list drawn one
line per row), outside `bob.tui` so the text outputs use it too. A fixed width
(`:<14`, `ljust(16)`) is a fault: a longer name or a French label overruns it.
**A value takes the colour of the audit's verdict on it**: green, the check ran,
read its files and raised nothing about the setting; yellow, a WARN; red, an
ALERT (`config_files.verdict`, with the tones of `bob/_names.py`). There is no
colour in these cases:
- the check did not run, or did not read its files (`UNREAD_KEYS`);
- it only informs (INFO);
- the value is "—" (nothing set);
- the value is a default (nothing measured);
- it is the file's value but not the value applied;
- the audit does not judge the value shown. That is the case for Bash (the
  umask check reads `login.defs` and PAM, not the shell the form starts) and
  for an SSH client's Host block (the audit reads the global file).

A Samba share's parameter takes only the findings that name that share.
Found while doing this:
- the French passphrase label overran the 14 columns of the key sheets;
- a 42-character key overran the 40 columns of `bob --explain list`;
- an IPv6 address overran the 20 columns of the log section;
- the copies list cut the account at 12 characters and drew it without its
  colour;
- the shared wrapper broke paths and commands at their hyphens
  (`20auto-` / `upgrades`);
- the tests of the Samba screens ran the host's Samba check.

*Guarded:* the layout, the overflow, the empty column, the padding outside the
colour, the verdict's outcomes, a share's own findings, the SSH row's three
cells, the wrapper, the key sheet in French, `bob --explain list`.

**The two surfaces agree on meaning.** Orange marks the thing under attention
(the cursor row, the key banner); violet marks what must be reproduced exactly,
on both sides. `VERBATIM` was added in v0.16.4 because the convention stopped
at the curses boundary for no reason anyone had stated: the same lines that
were violet in `bob --explain` read as ordinary prose inside the wizard.

Inside a `HOW TO FIX` block, indentation is what marks the material,
consistently across all explain keys (English locale, 2026-10-16: 903 indented
lines against 636 numbered steps, the rest being notes and prose). Painting a whole block violet was tried and emptied the colour of
meaning: two thirds of a block is prose.

Both orange and violet fall back to the nearest 8-colour approximation rather
than disappearing, and every pair degrades to an attribute (`A_REVERSE`,
`A_BOLD`, `A_UNDERLINE`) on a terminal without colour at all.

*Guarded:* no `init_pair` outside `_palette.py` · the cursor row and the banner
never share a background · a marked row reads red on every screen.

---

## 3. Symbols

| Symbol | Means |
|---|---|
| `✔` | an OK result, an applied fix |
| `✖` | an alert, a refusal, a fix that was not applied |
| `⚠` | a warning |
| `ℹ` | information — and, before a command, that it only *diagnoses* |
| `→` | before a command, that it *changes state* |
| `•` | an item in a list the operator must handle themselves |

`→` and `ℹ` before a command are the visible half of `cmd_type`: `fix` draws
`→`, `check` draws `ℹ`. That field also decides whether `--fix --apply` may run
the command at all, so the symbol and the behaviour come from one place.

---

## 4. Boxes and rules

Two styles, one rule:

* **double `╔═╗`** — a summary box: a top-level result. `print_titled_box`,
  `print_summary_box`, the fix screen's header.
* **single `┌─┐`** — a section header: structure within a run. `print_section`.

Modules that *parse* saved reports recognise both, which is not a style choice.

---

## 5. Text that reaches a terminal

`Finding.__post_init__` strips ANSI escapes and control characters from
`message`, `detail`, `note` and `cmd`. **Do not sanitise finding text
yourself** — that is the chokepoint, and it is why a process name from `ss`
cannot carry an escape sequence into a root-run audit's output.

Data that reaches the terminal *outside* a Finding — a hostname, a domain, a
container name — goes through `output.sanitize()` at the point it is read. There
are several such places and they are the fragile ones: a new one added without it
is a terminal-escape vector that no test would notice.

---

## 6. Width

Help output is capped at 100 **visible** columns. Escape sequences are zero
columns wide and must be stripped before measuring — `\x1b[1m…\x1b[0m` is eight
characters `len()` counts and a terminal does not.

---

## 7. Code conventions

### Snapshot / check pattern

Each check module strictly follows this pattern:

```python
@dataclass
class XxxSnapshot:
    # Raw data collected from the system
    field_a: str
    field_b: int

    @classmethod
    def from_system(cls) -> "XxxSnapshot":
        # Subprocess calls here — ONLY here
        data = _run("command", "arg")
        return cls(field_a=data, field_b=0)


def check_xxx(snapshot: XxxSnapshot, t=None) -> CheckResult:
    # Pure logic — NEVER any subprocess calls here
    _t = t if t is not None else _identity_t
    result = CheckResult()
    # ...
    return result
```

**Absolute rule:** `check_xxx()` never calls subprocess. All data collection is in `from_system()`.

**Since v0.14.1 — three rules that follow from the fault barrier:**

1. **Register the collector, not the snapshot.** `runner._sec` takes
   `XxxSnapshot.from_system` (a callable), never `XxxSnapshot.from_system()`
   (an already-built object). The collector is invoked *inside* the barrier,
   so a failure there degrades the section instead of aborting the audit — and
   a section excluded by `--check` / `--skip` / the profile costs nothing.
   Passing a pre-built snapshot silently moves the collection outside the
   barrier; `tests/test_v0141_robustness.py` fails the build if any call site
   does. (`hardening_snapshot` and `ipv6_snapshot` are the exceptions — both are
   returned in `ChecksResult` for `--json-full`, so they are collected eagerly,
   inside the `_core` barrier rather than `_sec`'s.)

2. **Read files through `bob._atomic.read_text_capped()`**, not `read_text()`.
   It refuses anything that is not a regular file (device, FIFO, directory) and
   caps the read, and it declares `errors="replace"` so a non-UTF-8 byte in a
   system file degrades instead of raising. A bare `read_text()` inside an
   `except OSError` block is rejected by an AST guard over the whole package.

3. **Do not sanitise finding text yourself.** `Finding.__post_init__()`
   strips ANSI escapes and control characters from `message` / `detail` /
   `note` (and from `cmd`, preserving newlines) at the single point every
   finding passes through. Interpolate system-derived values directly.

A check that raises is no longer fatal, but it is not free either: the section
is reported as a `<section>.unavailable` INFO finding and listed in the JSON
`degraded_sections`. Degrading gracefully inside the check is still better than
relying on the barrier.

### CheckResult

```python
result = CheckResult()

result.ok(message=_t("key"))                          # ✔ finding
result.warn(message=_t("key"), nature="improvement")  # ⚠ finding
result.alert(message=_t("key"), nature="action",      # ✖ finding
             cmd="sudo ufw ...")
result.info(message=_t("key"))                        # ℹ finding

result.add_deduction(
    reason=_t("key"),
    points=2,
    context="local",   # or "public"
    key="xxx.something",
)

# usual form since v0.5.x: the finding and its deduction in one call
result.warn_with_deduction(key="xxx.something", message=_t("xxx.something"), points=1)
```

`warn()` and `alert()` take no `points`; a deduction always carries a `key`.

### Finding natures

| Nature | Meaning | Summary block |
|---|---|---|
| `"action"` | Correction required | *Action required* |
| `"improvement"` | Possible improvement | *Possible improvements* |
| `"structural"` | Normal but notable configuration | No block of its own — shown in its section |
| `None` | Purely informational | Not shown in summary |

### Translation function

Always pass `t` as a parameter with an identity fallback:

```python
def check_xxx(snapshot, t=None) -> CheckResult:
    _t = t if t is not None else _identity_t
```

This allows testing without initialising i18n:

```python
result = check_firewall(make_status())          # raw keys in messages
result = check_firewall(make_status(), t=my_t)  # custom translation
```

### Subprocess

Always through the shared helpers in `bob/checks/_run.py` — `_run()` for the
output, `run_result()` when the exit status matters — which every check module
imports:

```python
from bob.checks._run import _run, _C_LOCALE_ENV

out = _run("ufw", "status", timeout=10)   # no shell, a timeout, "" on any failure
```

Never call `subprocess` directly from a check, and never let a subprocess
exception propagate.

### Tests

Each check module is covered by tests — in `tests/test_<module>.py` for most of
them, and for the others in the file named after the release that added the
check (`tests/test_v0170_raspberry_pi.py`, `tests/test_v0210_polkit.py`,
`tests/test_v0250_kubernetes_node.py`, …). Check tests:

- Make no system calls
- Build snapshots directly
- Test pure logic in `check_xxx()`
- Test parsing helpers separately

Typical structure:

```python
def make_snapshot(**overrides) -> XxxSnapshot:
    defaults = dict(field_a="default", field_b=0)
    defaults.update(overrides)
    return XxxSnapshot(**defaults)

def test_nominal_case():
    snap = make_snapshot(field_a="value")
    result = check_xxx(snap)
    assert "ok" in [f.level.value for f in result.findings]
```

---

## 8. Versioning

Versions are **SemVer** `MAJOR.MINOR.PATCH` with **no `v` prefix** — in code, in
git tags, and in everything BOB displays. The canonical version lives in
`bob/__init__.py` (`__version__`) and `pyproject.toml`; PyPI and SemVer both call
it `0.21.0`, so the banner, `--version`, the report/markdown header, the webhook
and the TUI title bar print `0.21.0`, never `v0.21.0`. Third-party tool versions
(ufw, firewalld) are shown the same way — bare.

A release is a git tag named for the version with **no prefix** (`0.21.0`, not
`v0.21.0`); the publish workflow triggers on it. The legacy `v*` form is kept in
the trigger only so the last v-tagged release (`v0.20.5`) still publishes — every
tag from v0.21.0 on carries no `v`. `tests/test_v0210_semver_no_v_prefix.py` pins
the display surfaces and `tests/test_doc_version_consistency.py` the badges.

**Branches.** `main` holds releases only; the work in progress between two
releases lives on `unstable`. A release is assembled on `unstable`, brought to
`main` without a merge commit, and tagged on `main` — the publish workflow
refuses a tag whose commit never ran green on `main`. Details in
[CI.md](CI.md#branches).

**Is the `--version` text a stable contract?** No. The version *string* is a
display surface, not part of BOB's compatibility contract. It changed exactly
once — the `v` was dropped in 0.21.0 — and is now fixed as the bare SemVer core.
The stable CLI contract is: exit codes, the JSON schema (`schema_version` and its
keys), option names, and finding keys — those do not change without a MAJOR/MINOR
bump and a changelog note. Dropping a supported Python version is BREAKING too: it
happens only in a release labelled BREAKING, 6 months at least after that version's
upstream end of life (see README_TECH, *Python support policy*). A script that parsed `bob --version` and hard-coded the
`v` (or `sed 's/^v//'`) must read the bare form from 0.21.0 on; scripts that need a
machine-stable version should read `--format json` (`schema_version`) rather than
scrape human output. This is called out so the de-`v` is a one-time, documented
decision, not an open precedent for churning the version text.

---

## 9. Localisation, explain, and the registries a check touches

The Snapshot/check pattern (§7) is half of a new check. The other half is wiring it
into every registry that must agree with it. Miss one and a guard fails; miss the
counter and `test_v0170_doc_counters_sweep` / `test_v0211_live_count_claims` fail.

### Locale keys (`bob/locales/{en,fr}.json`)

Every operator-visible string is a key, and the two files are **strictly equal in
key set** (`test_i18n.py`) — add a key to one, add it to the other, or the parity
guard fails. A check named `xxx` typically touches three places in each file:

- the **section header** block (`"xxx": "XXX SECTION TITLE"`),
- the **section description** block (one line shown under the header),
- a **messages** block (`"xxx": { "finding_key": "…", … }`), whose keys are the
  `.key` suffixes the check emits (`xxx.something`).

A WARN/ALERT finding also needs an **explain** entry (below). The total key count is
documented in SNAPSHOT and pinned live — bump it when you add keys.

Interpolate with `{name}` placeholders, never f-strings in the JSON. Do not put a
distribution-specific command (`apt install …`) in a *message*: the finding's `cmd`
field carries the host-specific command, and `test_v0170_distro_paths.py` rejects a
package manager named in message prose (explain blocks that name the family are
exempt).

**The service labels stay English by design.** The 38 `services.json` labels
(`Samba (Windows file sharing)`, …) are not translated — a deliberate, documented
exception, not drift.

### `--explain` keys

Every WARN or ALERT finding key must have a matching `--explain` entry
(`test_explain_coverage.py`), with `title` / `why` / `how` in **both** locales. An
INFO-only check needs **no** explain (this is why `module_blacklist`, `dev_privileged`
and `package_integrity` have none). Explain keys follow the `prefix.name` naming
convention pinned by `test_explain_naming_convention.py` (known prefixes + counts).
The explain set is wired in `bob/explain.py` (`_EXPLAIN_GROUPS`), the locale explain
blocks, and `bob/data/bob.bash-completion` (`_EXPLAIN_KEYS`).

### CIS references (`bob/data/cis_refs.json`)

A finding key may carry a CIS/benchmark reference. The numbers are **generated from
ComplianceAsCode by the rule's name**, never hand-typed (see DOCTRINE principle 21);
the per-benchmark breakdown is pinned by `test_v0163_readme_tech_claims.py`.

### Visibility keys (`bob/visibility.py`)

A finding that means "this could not be verified" (`xxx.unreadable`, `xxx.unknown`,
`xxx.tool_missing`, `xxx.timed_out`) belongs in the visibility set, so the
"N unverified" count is honest (DOCTRINE principle 2). A section that *raises* is
degraded to `xxx.unavailable` by the fault barrier automatically — that one is not
listed by name.

### Domain mapping (`bob/domain_scores.py`)

Each section's prefix maps to one of the **6 score domains** via `_PREFIX_TO_DOMAIN`,
and the mapping must match the section's **display group** (`test_v0200`). A new
check adds one entry.

### Registration and completion

The section is registered in `runner.py` (`_SECTIONS`, with its `always_on` flag) and
dispatched through `_sec` (§7). Add its name to `bob/data/bob.bash-completion`
(`_SECTIONS`). A section held out of the default run (like `package_integrity` under
`--exhaustive`) is still a registered, filterable section — it is gated at its call
site, not omitted from the registry.

### Guard + mutation + counters

Finally: a guard (`tests/test_vXXXX_<check>.py`), its mutation in `tests/mutations.py`
(DOCTRINE principle 13), and the documented counters bumped (sections, check modules,
`_PREFIX_TO_DOMAIN`, locale total, explain/CIS if touched, test-file count in
SNAPSHOT). The sweep tells you the exact live values; a coincidental number beside an
unwatched noun goes in the sweep's `_COINCIDENCES`.

## 10. Glossary

The words this project uses for the parts of an audit, each with the code that
defines it. They are not interchangeable: "section" and "check" in particular
are often said for one another, and a sentence that mixes them is usually wrong
about one of the two.

| Term | Meaning | Where it lives |
|---|---|---|
| **check module** | A file under `bob/checks/` that collects one subject and judges it (the counter in SNAPSHOT). A module may serve more than one section. | `bob/checks/*.py`, `bob/checks/ssh/` |
| **snapshot** | What a module read from the host, collected by `from_system()`, which never raises. Tests build it by hand. | `XxxSnapshot` dataclasses |
| **check** | The pure function `check_xxx(snapshot, t)` that turns a snapshot into a `CheckResult`. It reads nothing from the host. | `check_*` functions |
| **section** | One named step of an audit run, with its own heading on screen; what `--check` and `--skip` select. The runner applies each section's `CheckResult` under that name. | `emit_section()`, `engine.apply(…, section=…)` in `bob/runner.py` |
| **finding** | One line of a `CheckResult`: a level (OK / INFO / WARN / ALERT), a key, a message, and optionally a detail, a command and a deduction. | `Finding`, `FindingLevel` in `bob/scoring.py` |
| **key** | A finding's dotted identifier, `<prefix>.<name>` (`ssh.password_auth`). It is what `--explain`, `ignore.yml`, the CIS map and the domain map are indexed by. | every `key=` argument |
| **deduction** | Points a finding removes from its domain's score. INFO never carries one. | `warn_with_deduction`, `alert_with_deduction`, `add_deduction` |
| **cap** | An upper bound a finding sets on its domain's score (an inactive UFW, or no active firewall at all, holds *Firewall & Network* at 3/10); the headline is the average of the domains, so it is not capped itself. | `CheckResult.set_cap` |
| **visibility key** | A key that says a section could not be read. Its presence turns the score into a ceiling (`≤ N/10`) — unknown is not clean. | `VISIBILITY_KEYS` in `bob/visibility.py` |
| **domain** | One of the six scored areas — firewall & network, exposure & services, access control, system hardening, health & resilience, detection tools — each scored 0–10; a key belongs to one through its prefix. | `DOMAINS`, `_PREFIX_TO_DOMAIN` in `bob/domain_scores.py` |
| **group** | The on-screen heading that gathers a domain's sections. Since v0.20.0 groups and domains are the same six. | `emit_group()` in `bob/runner.py` |

---

© 2026 Cédric Clauzel
