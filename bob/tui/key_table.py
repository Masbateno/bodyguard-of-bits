"""v0.49.0 (asked by the user, 5 December 2026) — every key of BOB's wizards
in one table, screen by screen: ``t`` on the menu of ``bob --bob-tui``.

The table is drawn from the very tuples the screens announce their keys
from — each screen's banner and this table read the same actions — so the two
cannot disagree. A screen is named by its help's title (``screen_help.*``),
under its wizard. Text fields and confirmations draw a banner of their own
(Enter, Esc; ``y``) and are not listed: the table says so at its foot.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

import importlib
import itertools

from bob.tui import _keys

#: The wizards in the menu's order, each with its screens: a help topic (the
#: screen's name) and the key tuples that screen announces, as
#: ``"module:NAME"`` — several when the screen's banner changes with its state
#: (something marked, a report with neighbours…).
SCREENS: "tuple[tuple[str, tuple[tuple[str, tuple[str, ...]], ...]], ...]" = (
    ("hub", (
        ("hub", ("bob.tui.switch:_HUB_KEYS", "bob.tui.switch:_HUB_SUMMARY_KEYS")),
        ("needs_root", ("bob.tui.switch:_SAID_KEYS", "bob.tui.switch:_SAID_ROOT_KEYS")),
    )),
    ("team", (
        ("team_home", ("bob.tui.team:_HOME_KEYS",)),
        ("no_team", ("bob.tui.team:_NOTEAM_KEYS",)),
        ("team", ("bob.tui.team:_TEAM_KEYS", "bob.tui.team:_TEAM_MARKED_KEYS",
                  "bob.tui.team:_RESULT_KEYS")),
        ("team_run", ("bob.tui.team:_RUN_KEYS", "bob.tui.team:_RUN_MARKED_KEYS")),
        ("member", ("bob.tui.team:_CHECK_KEYS",)),
        ("pick_accounts", ("bob.tui.team:_PICK_KEYS", "bob.tui.team:_PICK_MARKED_KEYS")),
        ("account_access", ("bob.tui.account_new:_ACCESS_KEYS",)),
        ("account_new", ("bob.tui.account_new:_RUN_KEYS", "bob.tui.account_new:_DONE_KEYS")),
        ("masters", ("bob.tui.team:_MASTERS_KEYS",)),
        ("masters_address", ("bob.tui.team:_ADDRESS_KEYS",)),
        ("notepads", ("bob.tui.notepads:_LIST_KEYS",)),
        ("notepad_read", ("bob.tui.notepads:_READ_KEYS",)),
        ("notepad_perms", ("bob.tui.notepads:_PERMS_KEYS",)),
        ("secret", ("bob.tui.secret:_KEYS", "bob.tui.secret:_MASTER_KEYS")),
        ("secret_my_key", ("bob.tui.secret:_MY_KEY_KEYS",)),
        ("journals", ("bob.tui.journals:_LIST_KEYS",)),
        ("journal_read", ("bob.tui.journals:_READ_KEYS",)),
    )),
    ("cron", (
        ("cron_jobs", ("bob.tui.cron:_MANAGE_KEYS",)),
        ("cron_schedule", ("bob.tui.cron:_SCHEDULE_KEYS",)),
        ("cron_emails", ("bob.tui.cron:_EMAIL_KEYS",)),
        ("cron_address_book", ("bob.tui.cron:_STORE_KEYS",)),
        ("cron_edit", ("bob.tui.cron:_EDIT_KEYS",)),
        ("cron_choice", ("bob.tui.cron:_CHOICE_KEYS",)),
        ("cron_account", ("bob.tui.cron:_ACCOUNT_KEYS", "bob.tui.cron:_ACCOUNT_DONE_KEYS")),
    )),
    ("logs", (
        ("logs_home", ("bob.manage_logs:_HOME_KEYS",)),
        ("log_dirs", ("bob.manage_logs:_DIR_KEYS",)),
        ("reports", ("bob.manage_logs:_LIST_KEYS", "bob.manage_logs:_MARKED_KEYS")),
        # ←/→ join the preview's keys when its list holds another report.
        ("preview", ("bob.manage_logs:_PREVIEW_KEYS", "bob.manage_logs:_PREVIEW_KEYS_SUMMARY",
                     "bob.manage_logs:_preview_keys(full,peers)")),
        ("notes", ("bob.manage_logs:_NOTES_KEYS",)),
        ("fix_days", ("bob.tui.fixlog:_FIXDAYS_KEYS", "bob.tui.fixlog:_FIXDAYS_CUT_KEYS")),
        ("fix_day", ("bob.tui.fixlog:_FIXDAY_KEYS",)),
        ("fix_entry", ("bob.tui.fixlog:_FIXENTRY_KEYS", "bob.tui.fixlog:_FIXENTRY_RO_KEYS")),
        ("fix_cut", ("bob.tui.fixlog:_FIXCUT_KEYS",)),
    )),
    ("config", (
        ("config_home", ("bob.tui.config:_HOME_KEYS",)),
        ("config_tool", ("bob.tui.config:_TOOL_KEYS", "bob.tui.config:_TOOL_PATH_KEYS",
                         "bob.tui.config:_TOOL_NODROPIN_KEYS")),
        ("config_file", ("bob.tui.config:_FILE_KEYS", "bob.tui.config:_SSH_FILE_KEYS",
                         "bob.tui.config:_BASH_FILE_KEYS", "bob.tui.config:_APT_FILE_KEYS",
                         "bob.tui.config:_SAMBA_FILE_KEYS", "bob.tui.config:_CUPS_FILE_KEYS",
                         "bob.tui.config:_KERNEL_FILE_KEYS", "bob.tui.config:_GRUB_FILE_KEYS",
                         "bob.tui.config:_NFTABLES_FILE_KEYS")),
        ("config_copies", ("bob.tui.config:_COPIES_KEYS",)),
        ("config_copy", ("bob.tui.config:_READ_KEYS",)),
        ("config_origin", ("bob.tui.config:_ORIGIN_KEYS", "bob.tui.config:_ORIGIN_RESTORE_KEYS")),
        ("ssh_menu", ("bob.tui.ssh_keys:_MENU_KEYS",)),
        ("ssh_keys", ("bob.tui.ssh_keys:_LIST_KEYS",)),
        ("ssh_key", ("bob.tui.ssh_keys:_SHEET_KEYS",)),
        ("ssh_allowed", ("bob.tui.ssh_keys:_ALLOWED_KEYS",)),
        ("ssh_allowed_line", ("bob.tui.ssh_keys:_ALLOWED_SHEET_KEYS",)),
        # v0.50.0 — what BOB can list, chosen (bob/tui/pick.py): one, or several marked.
        ("pick_value", ("bob.tui.pick:_ONE_KEYS",)),
        ("ssh_allow_pick", ("bob.tui.pick:_MANY_KEYS", "bob.tui.pick:_MANY_MARKED_KEYS")),
        ("ssh_host", ("bob.tui.ssh_keys:_HOST_KEYS", "bob.tui.ssh_keys:_HOST_SHEET_KEYS")),
        ("ssh_knowledge_index", ("bob.tui.ssh_knowledge:_INDEX_KEYS",)),
        ("ssh_knowledge", ("bob.tui.ssh_knowledge:_PANEL_KEYS",)),
        ("ssh_assist_blocks", ("bob.tui.ssh_assist:_BLOCKS_KEYS",)),
        ("ssh_assist_form", ("bob.tui.ssh_assist:_FORM_KEYS",)),
        ("ssh_assist_review", ("bob.tui.ssh_assist:_REVIEW_KEYS", "bob.tui.ssh_assist:_REVIEW_REFUSED_KEYS")),
        ("ssh_assist_keep", ("bob.tui.ssh_assist:_KEEP_KEYS",)),
        ("bash_menu", ("bob.tui.bash_knowledge:_MENU_KEYS",)),
        ("bash_settings", ("bob.tui.bash_knowledge:_LIST_KEYS",)),
        ("bash_knowledge", ("bob.tui.bash_knowledge:_PANEL_KEYS",)),
        ("bash_assist_form", ("bob.tui.bash_assist:_FORM_KEYS",)),
        ("bash_assist_review", ("bob.tui.bash_assist:_REVIEW_KEYS",)),
        ("bash_assist_result", ("bob.tui.bash_assist:_RESULT_KEYS",)),
        ("apt_menu", ("bob.tui.apt_knowledge:_MENU_KEYS",)),
        ("apt_settings", ("bob.tui.apt_knowledge:_LIST_KEYS",)),
        ("apt_knowledge", ("bob.tui.apt_knowledge:_PANEL_KEYS",)),
        ("apt_sources", ("bob.tui.apt_knowledge:_SOURCES_KEYS",)),
        ("apt_pins", ("bob.tui.apt_knowledge:_PINS_KEYS",)),
        ("apt_assist_form", ("bob.tui.apt_assist:_FORM_KEYS",)),
        ("apt_entry_form", ("bob.tui.apt_assist:_ENTRY_KEYS",)),
        ("apt_assist_review", ("bob.tui.apt_assist:_REVIEW_KEYS",)),
        ("apt_assist_result", ("bob.tui.apt_assist:_RESULT_KEYS",)),
        ("samba_menu", ("bob.tui.samba_knowledge:_MENU_KEYS",)),
        ("samba_section", ("bob.tui.samba_knowledge:_LIST_KEYS",)),
        ("samba_shares", ("bob.tui.samba_knowledge:_SHARES_KEYS",)),
        ("samba_knowledge", ("bob.tui.samba_knowledge:_PANEL_KEYS",)),
        ("samba_assist_form", ("bob.tui.samba_assist:_FORM_KEYS",)),
        ("samba_assist_review", ("bob.tui.samba_assist:_REVIEW_KEYS",)),
        ("samba_assist_result", ("bob.tui.samba_assist:_RESULT_KEYS",)),
        ("cups_menu", ("bob.tui.cups_knowledge:_MENU_KEYS",)),
        ("cups_directives", ("bob.tui.cups_knowledge:_LIST_KEYS",)),
        ("cups_knowledge", ("bob.tui.cups_knowledge:_PANEL_KEYS",)),
        ("cups_assist_form", ("bob.tui.cups_assist:_FORM_KEYS",)),
        ("cups_assist_review", ("bob.tui.cups_assist:_REVIEW_KEYS", "bob.tui.cups_assist:_RESULT_KEYS")),
        ("kernel_menu", ("bob.tui.kernel_config:_MENU_KEYS",)),
        ("kernel_sysctl", ("bob.tui.kernel_config:_SYSCTL_KEYS",)),
        ("kernel_setting", ("bob.tui.kernel_config:_PANEL_KEYS",)),
        ("kernel_assist_form", ("bob.tui.kernel_config:_FORM_KEYS",)),
        ("kernel_assist_review", ("bob.tui.kernel_config:_REVIEW_KEYS", "bob.tui.kernel_config:_RESULT_KEYS")),
        ("kernel_modules", ("bob.tui.kernel_config:_MODULES_KEYS",)),
        ("kernel_module", ("bob.tui.kernel_config:_PANEL_KEYS",)),
        ("kernels", ("bob.tui.kernels:_LIST_KEYS",)),
        ("kernel_panel", ("bob.tui.kernels:_PANEL_KEYS",)),
        ("kernel_remove", ("bob.tui.kernels:_COMMAND_KEYS",)),
        ("grub_menu", ("bob.tui.grub_config:_MENU_KEYS",)),
        ("grub_settings", ("bob.tui.grub_config:_LIST_KEYS",)),
        ("grub_setting", ("bob.tui.grub_config:_PANEL_KEYS",)),
        ("grub_assist_form", ("bob.tui.grub_config:_FORM_KEYS",)),
        ("grub_assist_review", ("bob.tui.grub_config:_REVIEW_KEYS", "bob.tui.grub_config:_RESULT_KEYS")),
        ("grub_cmdline", ("bob.tui.grub_config:_CMDLINE_KEYS",)),
        ("grub_param", ("bob.tui.grub_config:_PANEL_KEYS",)),
        ("grub_password", ("bob.tui.grub_config:_PASSWORD_KEYS",)),
        ("grub_password_review", ("bob.tui.grub_config:_REVIEW_KEYS", "bob.tui.grub_config:_RESULT_KEYS")),
        # v0.59.0 (B-126) — nftables (the script's rules) and ufw (the on/off switch).
        ("nftables_rules", ("bob.tui.nftables_config:_RULES_KEYS",)),
        ("nftables_rule", ("bob.tui.nftables_config:_PANEL_KEYS",)),
        ("nftables_review", ("bob.tui.nftables_config:_REVIEW_KEYS",)),
        ("nftables_apply", ("bob.tui.nftables_config:_KEEP_KEYS",)),
        ("ufw_actions", ("bob.tui.ufw_config:_ACTIONS_KEYS",)),
        ("ufw_action", ("bob.tui.ufw_config:_SHEET_KEYS",)),
        ("ufw_switch", ("bob.tui.ufw_config:_KEEP_KEYS",)),
        ("ufw_apply", ("bob.tui.ufw_config:_KEEP_KEYS",)),
    )),
    ("explain", (
        ("explain_home", ("bob.explain:_FAMILY_KEYS",)),
        ("explain_versions", ("bob.explain:_VERSION_KEYS",)),
        ("explain_findings", ("bob.explain:_KEY_PICKER_KEYS",)),
        ("explain_detail", ("bob.explain:_DETAIL_KEYS",)),
    )),
    ("audit", (
        ("audit_home", ("bob.tui.audit:_HOME_KEYS", "bob.tui.audit:_COMMAND_KEYS")),
        ("audit_sections", ("bob.tui.team:_CHECK_KEYS",)),
        ("audit_fixes", ("bob.tui.audit:_FIX_KEYS", "bob.tui.audit:_FIX_MARKED_KEYS",
                         "bob.tui.audit:_FIX_READS_KEYS", "bob.tui.audit:_FIX_NONE_KEYS")),
        # v0.59.0 (B-124) — the audit's editable-findings list → --manage-config.
        ("audit_edits", ("bob.tui.audit:_EDITS_KEYS",)),
    )),
    # v0.51.0 (B-076) — the services (F8).
    ("services", (
        # v0.52.0 — F8 opens on a menu of the service managers (systemd, OpenRC).
        ("services_menu", ("bob.tui.services:_MENU_KEYS",)),
        ("services", ("bob.tui.services:_LIST_KEYS", "bob.tui.services:_LIST_SERVICES_KEYS",
                      "bob.tui.services:_LIST_ALL_KEYS", "bob.tui.services:_LIST_MINE_KEYS",
                      "bob.tui.services:_LIST_RC_SERVICES_KEYS", "bob.tui.services:_LIST_RC_ALL_KEYS",
                      "bob.tui.services:_LIST_EMPTY_KEYS", "bob.tui.services:_LIST_STOP_KEYS",
                      "bob.tui.services:_LIST_START_KEYS",
                      "bob.tui.services:_NONE_KEYS")),
        ("service", ("bob.tui.services:_SHEET_KEYS", "bob.tui.services:_COMMAND_KEYS")),
        ("service_keep", ("bob.tui.services:_KEEP_KEYS",)),
    )),
)

#: The tuples a text field or a confirmation draws (Enter and Esc; y): said at
#: the table's foot, not listed screen by screen; and the help page's own.
NOT_LISTED = frozenset({
    "bob.manage_logs:_INPUT_KEYS", "bob.manage_logs:_PATH_INPUT_KEYS", "bob.tui.cron:_CONFIRM_KEYS",
    "bob.tui.cron:_INPUT_KEYS", "bob.tui.fixlog:_NOTE_INPUT_KEYS", "bob.tui._help:_KEYS",
})

#: This page's own keys: read, h its help, Esc back to the menu.
_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT


def _tuple(ref: str) -> "tuple[str, ...]":
    module, name = ref.split(":")
    if name == "_preview_keys(full,peers)":
        return importlib.import_module(module)._preview_keys("full", peers=True)
    return getattr(importlib.import_module(module), name)


def actions(refs: "tuple[str, ...]") -> "list[str]":
    """The actions of *refs*, in the order the banners give them, each once
    (an action and its label: ``n new job`` and ``n new`` would be two)."""
    seen: "list[str]" = []
    for ref in refs:
        for action in _tuple(ref):
            if action not in seen:
                seen.append(action)
    return seen


def rows(t) -> "list[tuple[str, list[tuple[str, list[tuple[str, str]]]]]]":
    """The table's content: each wizard's name, its screens, each screen's
    keys as (key, what it does) — the navigation keys on one row, as the
    banners draw them."""
    out = []
    for wizard, screens in SCREENS:
        name = "bob --bob-tui" if wizard == "hub" else t("switch." + wizard)
        listed_screens = []
        for topic, refs in screens:
            listed = actions(refs)
            nav = [a for a in listed if a in _keys.NAVIGATION]
            keys = [(" ".join(_keys._glyph(a) for a in nav), ", ".join(t(_keys._label_key(a)) for a in nav))] if nav else []
            keys += [(_keys._glyph(a), t(_keys._label_key(a))) for a in listed if a not in _keys.NAVIGATION]
            listed_screens.append((t(f"screen_help.{topic}.title"), keys))
        out.append((name, listed_screens))
    return out


def _cell(text: str, width: int) -> "list[str]":
    import textwrap
    return textwrap.wrap(text, width) or [""]


def lines(t, width: int = 100) -> "list[tuple[str, str]]":
    """The table as the screen draws it, *width* columns wide: under each
    wizard's name, one box — screen, key, action — a rule between two screens.
    v0.49.0 (user, 5 December 2026) — a box with its columns ruled, not a list
    in indents: "le tableau n'est pas assez lisible"."""
    import textwrap
    data = rows(t)
    head = (t("key_table.col_screen"), t("key_table.col_key"), t("key_table.col_action"))
    inner = max(36, width - 2) - 2 - 10          # the margin, then "│ " " │ " " │ " " │"
    kw_nat = max([len(head[1])] + [len(k) for _n, scr in data for _s, keys in scr for k, _l in keys])
    sw_nat = max([len(head[0])] + [len(s) for _n, scr in data for s, _keys in scr])
    lw_nat = max([len(head[2])] + [len(lab) for _n, scr in data for _s, keys in scr for _k, lab in keys])
    kw = min(kw_nat, max(len(head[1]), inner // 3))
    rest = inner - kw
    lw = min(lw_nat, max(rest - sw_nat, rest * 3 // 5))
    sw = min(sw_nat, rest - lw)
    widths = (sw, kw, lw)

    def rule(left: str, mid: str, right: str) -> str:
        return "  " + left + mid.join("─" * (w + 2) for w in widths) + right

    def row(cells: "tuple[str, str, str]") -> str:
        return "  │ " + " │ ".join(c.ljust(w) for c, w in zip(cells, widths, strict=True)) + " │"

    out: "list[tuple[str, str]]" = [(p, "info") for p in textwrap.wrap(t("key_table.intro"), max(36, width - 2) - 2,
                                                                     initial_indent="  ", subsequent_indent="  ")]
    for name, screens in data:
        out += [("", "body"), ("  " + name, "title"), (rule("┌", "┬", "┐"), "body")]
        out.append((row(head), "warn"))
        for screen, keys in screens:
            out.append((rule("├", "┼", "┤"), "body"))
            left = _cell(screen, sw)
            pairs = [pair for k, lab in keys
                     for pair in itertools.zip_longest(_cell(k, kw), _cell(lab, lw), fillvalue="")]
            for i in range(max(len(left), len(pairs))):
                k, lab = pairs[i] if i < len(pairs) else ("", "")
                out.append((row((left[i] if i < len(left) else "", k, lab)), "body"))
        out.append((rule("└", "┴", "┘"), "body"))
    out += [("", "body")] + [(p, "info") for p in textwrap.wrap(t("key_table.fields", confirm=t("tui.confirm_suffix").strip()), max(36, width - 2) - 2,
                                                                initial_indent="  ", subsequent_indent="  ")]
    return out


def show(stdscr, curses, t, has_color) -> None:
    """The table on a page of its own, scrolled, until Esc."""
    from bob.tui import fixlog as _fl
    _h, w = stdscr.getmaxyx()
    title = "  bob --bob-tui    " + t("key_table.title")
    _fl._read(stdscr, curses, t, title, lines(t, w), _KEYS, has_color, topic="key_table")
