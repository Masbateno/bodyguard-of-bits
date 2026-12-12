"""v0.50.0 — what the SSH knowledge base and two explain keys say, held to measures.

A review of the base (another AI's, judged point by point on 11 December 2026)
found sentences that said more than OpenSSH does. Each one was replayed on
OpenSSH 9.6p1 against an sshd run by an ordinary account on 127.0.0.1, with
throwaway host keys, or read in ssh_config(5) / sshd_config(5):

- ssh PasswordAuthentication no alone: the server's PAM still asked
  "Password:" through keyboard-interactive; with KbdInteractiveAuthentication
  no as well, "Permission denied" at once, no prompt.
- Host * at the top with User, then Host web with Port 2222: ``ssh -G web``
  gave the user of Host * and port 2222 — Host * fixes only what it sets.
- StrictHostKeyChecking no, a changed key: the warning, then "Password /
  Keyboard-interactive authentication / Agent / X11 / Port forwarding is
  disabled", and a key opened the session all the same.
- A client knowing the host only by its ECDSA key, the server offering
  ed25519 only: "Host key ... has changed", refused (not asked again); no
  algorithm in common: "no matching host key type found".
- UserKnownHostsFile /dev/null: ask asked again; a key held in the
  GlobalKnownHostsFile was still checked ("Offending ... key", refused).
- ForwardAgent: a process of the same remote account listed the agent's key
  and signed with it, no permission bypassed.
- The manual: MaxStartups' rate rises linearly; PermitTunnel yes is both
  modes and the tun device's permissions apply; ControlPersist no closes with
  the first session, yes or 0 keep it; PermitEmptyPasswords and
  PermitRootLogin act through the other authentication and access rules.

Each case names what the corrected text must say, and what the old one said.
"""
import json
from pathlib import Path

import pytest

_LOCALES = Path(__file__).resolve().parent.parent / "bob" / "locales"


def _text(lang, *path):
    node = json.loads((_LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
    for part in path:
        node = node[part]
    return node


# (path, {lang: (what it must say, ...)}, {lang: (what it must no longer say, ...)})
_CASES = {
    "client-password-alone": (
        ("ssh_kb", "ssh", "passwordauthentication", "why"),
        {"en": ("KbdInteractiveAuthentication no", "no alone does not"),
         "fr": ("KbdInteractiveAuthentication no", "no seul ne suffit pas")},
        {"en": (), "fr": ()}),
    "client-password-method": (
        ("ssh_kb", "ssh", "passwordauthentication", "what"),
        {"en": ("keyboard-interactive",), "fr": ("keyboard-interactive",)},
        {"en": (), "fr": ()}),
    "client-password-danger": (
        ("ssh_kb", "ssh", "passwordauthentication", "danger"),
        {"en": ("With KbdInteractiveAuthentication no",),
         "fr": ("Avec KbdInteractiveAuthentication no",)},
        {"en": (), "fr": ()}),
    "host-star": (
        ("ssh_kb", "ssh", "host", "danger"),
        {"en": ("every value it sets", "only what it leaves unset"),
         "fr": ("chaque valeur qu'il pose", "seulement ce qu'il ne pose pas")},
        {"en": ("change nothing",), "fr": ("ne changent rien",)}),
    "strict-no": (
        ("ssh_kb", "ssh", "stricthostkeychecking", "danger"),
        {"en": ("shows its warning", "a key still opens the session"),
         "fr": ("affiche son avertissement", "une clé ouvre encore la session")},
        {"en": ("is ignored",), "fr": ("est ignoré",)}),
    "hostkey-algorithm-removed": (
        ("ssh_kb", "sshd", "hostkeyalgorithms", "danger"),
        {"en": ("for a changed key", "no matching host key type found"),
         "fr": ("pour une clé changée", "no matching host key type found")},
        {"en": ("asks again",), "fr": ("redemande",)}),
    "known-hosts-global": (
        ("ssh_kb", "ssh", "userknownhostsfile", "danger"),
        {"en": ("GlobalKnownHostsFile", "every key you accepted"),
         "fr": ("GlobalKnownHostsFile", "toutes les clés que vous avez acceptées")},
        {"en": ("never noticed",), "fr": ("jamais remarquée",)}),
    "known-hosts-global-what": (
        ("ssh_kb", "ssh", "userknownhostsfile", "what"),
        {"en": ("GlobalKnownHostsFile",), "fr": ("GlobalKnownHostsFile",)},
        {"en": (), "fr": ()}),
    "agent-same-account": (
        ("ssh_kb", "ssh", "forwardagent", "danger"),
        {"en": ("any process of your account", "(root)"),
         "fr": ("tout processus de votre compte", "(root)")},
        {"en": (), "fr": ()}),
    "maxstartups-linear": (
        ("ssh_kb", "sshd", "maxstartups", "what"),
        {"en": ("probability of rate%", "linearly"),
         "fr": ("probabilité de rate %", "linéairement")},
        {"en": ("rate% of new ones refused",), "fr": ("rate % des nouvelles refusées",)}),
    "tunnel-both": (
        ("ssh_kb", "sshd", "permittunnel", "what"),
        {"en": ("yes (both)", "permissions"), "fr": ("yes (les deux)", "droits du périphérique")},
        {"en": (), "fr": ()}),
    "controlpersist-no": (
        ("ssh_kb", "ssh", "controlpersist", "what"),
        {"en": ("no closes it", "yes or 0 keeps it"), "fr": ("no la ferme", "yes ou 0 la gardent")},
        {"en": ("no, yes or 0",), "fr": ("no, yes ou 0",)}),
    "root-password-accepted": (
        ("ssh_kb", "sshd", "permitrootlogin", "danger"),
        {"en": ("when passwords are accepted",), "fr": ("quand les mots de passe sont acceptés",)},
        {"en": (), "fr": ()}),
    "empty-password-access-rules": (
        ("ssh_kb", "sshd", "permitemptypasswords", "danger"),
        {"en": ("that the access rules let in",), "fr": ("que les règles d'accès laissent entrer",)},
        {"en": (), "fr": ()}),
    "explain-strict-no": (
        ("explain", "ssh", "client_strict_host_no", "why"),
        {"en": ("prints its warning", "a key still opens the session"),
         "fr": ("affiche son avertissement", "une clé ouvre encore la session")},
        {"en": ("no warning displayed",), "fr": ("sans aucun avertissement",)}),
    "explain-known-hosts-devnull": (
        ("explain", "ssh", "client_known_hosts_devnull", "why"),
        {"en": ("asks again each time", "GlobalKnownHostsFile"),
         "fr": ("redemande à chaque fois", "GlobalKnownHostsFile")},
        {"en": ("entirely",), "fr": ("entièrement",)}),
    "finding-strict-no": (
        ("ssh", "client_strict_host_no"),
        {"en": ("a changed host key no longer stops the connection",),
         "fr": ("une clé d'hôte changée n'arrête plus la connexion",)},
        {"en": ("disables host verification",), "fr": ("vérification de l'hôte désactivée",)}),
}


@pytest.mark.parametrize("lang", ["en", "fr"])
@pytest.mark.parametrize("case", sorted(_CASES))
def test_the_text_says_what_was_measured_not_more(case, lang):
    path, must, must_not = _CASES[case]
    text = _text(lang, *path)
    for needle in must[lang]:
        assert needle in text, (case, lang, needle, text)
    for needle in must_not[lang]:
        assert needle not in text, (case, lang, needle, text)
