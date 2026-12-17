"""v0.53.0 (B-081) — the SSH directives that open an access or set a destination.

Nine directives joined the knowledge base: AllowStreamLocalForwarding,
PermitOpen, PermitListen, AcceptEnv and PubkeyAcceptedAlgorithms for sshd;
GlobalKnownHostsFile, KnownHostsCommand, ProxyCommand and IdentityAgent for
ssh. What their texts claim as measured was replayed on 13 December 2026 on
OpenSSH 9.2p1 (Debian 12), 9.6p1 (Linux Mint 22.3) and 10.0p2 (Debian 13),
the same on all three, against an sshd run by an ordinary account on
127.0.0.1 with throwaway keys:

- AllowTcpForwarding no refused Unix-socket forwarding too, and so did
  PermitOpen 127.0.0.1:8001 or none; AllowStreamLocalForwarding no left TCP
  ports forwarded.
- PermitOpen: a destination not listed was refused when used ("the request
  was denied"), ssh -L itself started; ssh -R was not limited by it.
- PermitListen none: ssh -R to a TCP port refused ("remote port forwarding
  failed"), to a socket path passed; AllowTcpForwarding local refused both.
- AcceptEnv LD_PRELOAD with a ForceCommand: the forced command's loader tried
  to load the file the client named. Several AcceptEnv lines added up
  (sshd -T); PermitOpen, PermitListen, GlobalKnownHostsFile,
  KnownHostsCommand, ProxyCommand and IdentityAgent kept their first line.
- PubkeyAcceptedAlgorithms: an RSA key with a SHA-1 signature refused by
  default, accepted with +ssh-rsa; a list of ssh-ed25519 alone refused the
  RSA key; ^ put first; PubkeyAcceptedKeyTypes accepted as the old name.
- GlobalKnownHostsFile holding the key: in, with UserKnownHostsFile
  /dev/null and StrictHostKeyChecking yes.
- KnownHostsCommand: its output trusted; called twice (ORDER, HOSTNAME); a
  pipe in it failed (no shell); a non-zero exit stopped the connection even
  with the key in the global file.
- ProxyCommand: a redirection in it worked (a shell); the host key checked
  under the name typed; a host name with shell characters refused
  ("hostname contains invalid characters"); the first of ProxyCommand and
  ProxyJump read won (ssh -G).
- IdentityAgent none or a dead path: the agent's key not offered, login
  refused; the agent's folder 0700; root listed its keys, another account
  was refused.

The packaged files (each distribution's own package): AcceptEnv LANG LC_* on
Debian 12 and Mint 22.3, with COLORTERM NO_COLOR on Debian 13, Ubuntu 26.04
and Kali; COLORTERM on Fedora 43 and 44; LANG and the LC_ variables by name
on openSUSE Leap 16.0; none on Alpine 3.22 and 3.24.
"""
import json
from pathlib import Path

import pytest

from bob import ssh_knowledge as K

_ROOT = Path(__file__).resolve().parent.parent
_LOCALES = _ROOT / "bob" / "locales"
_DATA = _ROOT / "bob" / "data" / "ssh_directives.json"

_NEW = {"sshd": ("allowstreamlocalforwarding", "permitopen", "permitlisten", "acceptenv",
                 "pubkeyacceptedalgorithms"),
        "ssh": ("globalknownhostsfile", "knownhostscommand", "proxycommand", "identityagent")}


def _text(lang, *path):
    node = json.loads((_LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
    for part in path:
        node = node[part]
    return node


def _directive(side, key):
    return next(d for d in K.directives(side) if d.key == key)


# (side, directive, part, {lang: (what it must say, ...)})
_CASES = {
    "socket-tcp-no": ("sshd", "allowstreamlocalforwarding", "danger",
        {"en": ("AllowTcpForwarding no refuses socket forwarding too", "TCP ports are still forwarded"),
         "fr": ("AllowTcpForwarding no refuse aussi la redirection de sockets", "les ports TCP sont encore redirigés")}),
    "socket-permitopen": ("sshd", "allowstreamlocalforwarding", "danger",
        {"en": ("a PermitOpen other than any",), "fr": ("un PermitOpen autre que any",)}),
    "permitopen-when-used": ("sshd", "permitopen", "danger",
        {"en": ("refused when the tunnel is used, not at login", "the request was denied"),
         "fr": ("refusée quand le tunnel sert, pas à la connexion", "the request was denied")}),
    "permitopen-not-r": ("sshd", "permitopen", "danger",
        {"en": ("It does not limit ssh -R",), "fr": ("Elle ne limite pas ssh -R",)}),
    "permitopen-first": ("sshd", "permitopen", "what",
        {"en": ("Only the first PermitOpen line counts",), "fr": ("Seule la première ligne PermitOpen compte",)}),
    "permitlisten-socket": ("sshd", "permitlisten", "danger",
        {"en": ("a socket path is not limited", "passed under PermitListen none"),
         "fr": ("un chemin de socket n'est pas limité", "est passé sous PermitListen none")}),
    "permitlisten-tcp-local": ("sshd", "permitlisten", "danger",
        {"en": ("AllowTcpForwarding local or no refuses every ssh -R",),
         "fr": ("AllowTcpForwarding local ou no refuse tout ssh -R",)}),
    "acceptenv-forcecommand": ("sshd", "acceptenv", "danger",
        {"en": ("reaches a ForceCommand too", "LD_PRELOAD accepted"),
         "fr": ("atteint aussi un ForceCommand", "LD_PRELOAD accepté")}),
    "acceptenv-add-up": ("sshd", "acceptenv", "what",
        {"en": ("several lines add up", "None by default"),
         "fr": ("plusieurs lignes s'additionnent", "Aucune par défaut")}),
    "acceptenv-packaged": ("sshd", "acceptenv", "what",
        {"en": ("Debian, Ubuntu, Mint and Kali ship LANG LC_*", "Fedora COLORTERM", "Alpine nothing"),
         "fr": ("Debian, Ubuntu, Mint et Kali livrent LANG LC_*", "Fedora COLORTERM", "Alpine rien")}),
    "pubkey-sha1": ("sshd", "pubkeyacceptedalgorithms", "danger",
        {"en": ("+ssh-rsa lets an RSA key log in with a SHA-1 signature again",),
         "fr": ("+ssh-rsa laisse de nouveau une clé RSA se connecter avec une signature SHA-1",)}),
    "pubkey-not-default": ("sshd", "pubkeyacceptedalgorithms", "what",
        {"en": ("in the default list of no version recorded here", "PubkeyAcceptedKeyTypes"),
         "fr": ("n'est dans la liste par défaut d'aucune version relevée ici", "PubkeyAcceptedKeyTypes")}),
    "global-trusted": ("ssh", "globalknownhostsfile", "danger",
        {"en": ("trusted without a question", "UserKnownHostsFile /dev/null"),
         "fr": ("crue sans question", "UserKnownHostsFile /dev/null")}),
    "khc-no-shell": ("ssh", "knownhostscommand", "what",
        {"en": ("without a shell", "a pipe in it fails"), "fr": ("sans shell", "un tube dedans échoue")}),
    "khc-fails": ("ssh", "knownhostscommand", "danger",
        {"en": ("the connection stops — even for a host your files know",),
         "fr": ("la connexion s'arrête — même pour un hôte que vos fichiers connaissent",)}),
    "proxy-shell": ("ssh", "proxycommand", "what",
        {"en": ("Run through your shell",), "fr": ("Lancée par votre shell",)}),
    "proxy-name": ("ssh", "proxycommand", "danger",
        {"en": ("checked under the name you typed", "hostname contains invalid characters", "the first one read wins"),
         "fr": ("vérifiée sous le nom tapé", "hostname contains invalid characters", "le premier lu gagne")}),
    "agent-root": ("ssh", "identityagent", "danger",
        {"en": ("another account is refused, root opens it all the same",),
         "fr": ("un autre compte est refusé, root l'ouvre quand même",)}),
}


@pytest.mark.parametrize("lang", ["en", "fr"])
@pytest.mark.parametrize("case", sorted(_CASES))
def test_the_text_says_what_was_measured(case, lang):
    side, key, part, must = _CASES[case]
    text = _text(lang, "ssh_kb", side, key, part)
    for needle in must[lang]:
        assert needle in text, (case, lang, needle, text)


def test_the_nine_directives_are_in_the_base():
    for side, keys in _NEW.items():
        names = {d.key for d in K.directives(side)}
        assert set(keys) <= names, (side, set(keys) - names)


def test_only_acceptenv_adds_its_lines_up():
    """Measured with sshd -T / ssh -G: AcceptEnv appends, the others keep
    their first line (a later one has no effect)."""
    assert _directive("sshd", "acceptenv").many == "append"
    for side, keys in _NEW.items():
        for key in keys:
            if key != "acceptenv":
                assert _directive(side, key).many == "first", (side, key)


def test_the_old_name_of_pubkeyacceptedalgorithms_is_known():
    assert "pubkeyacceptedkeytypes" in _directive("sshd", "pubkeyacceptedalgorithms").names()


def test_socket_forwarding_offers_the_values_sshd_accepts():
    assert _directive("sshd", "allowstreamlocalforwarding").values == ("yes", "all", "no", "local", "remote")


def test_the_recorded_defaults_back_the_texts():
    """Every version recorded: socket forwarding yes, PermitOpen and
    PermitListen any, no AcceptEnv compiled in, ssh-rsa absent from the
    default list (the text says so)."""
    data = json.loads(_DATA.read_text(encoding="utf-8"))
    assert len(data["recorded"]) == 11
    for rec in data["recorded"]:
        sshd = rec["sshd"]
        assert sshd["allowstreamlocalforwarding"] == "yes", rec["where"]
        assert sshd["permitopen"] == "any" and sshd["permitlisten"] == "any", rec["where"]
        assert sshd["acceptenv"] is None, rec["where"]
        assert "ssh-rsa" not in sshd["pubkeyacceptedalgorithms"].split(","), rec["where"]
        assert rec["ssh"]["globalknownhostsfile"] == "/etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2", rec["where"]
