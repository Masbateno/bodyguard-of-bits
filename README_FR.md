<p align="center">
  <img src="https://raw.githubusercontent.com/Masbateno/bodyguard-of-bits/main/assets/logo_bob.png" alt="BOB — Bodyguard Of Bits" width="180">
</p>

*[Read in English](README.md)*

# BOB — Bodyguard Of Bits

![License](https://img.shields.io/badge/license-MIT-green)
![Release](https://img.shields.io/badge/version-0.57.0-brightgreen)
![PyPI](https://img.shields.io/pypi/v/bodyguard-of-bits?label=pypi&color=blue)
![Downloads](https://img.shields.io/pypi/dm/bodyguard-of-bits?label=downloads&color=blue)
![CI](https://github.com/Masbateno/bodyguard-of-bits/actions/workflows/tests.yml/badge.svg)
![Integration](https://github.com/Masbateno/bodyguard-of-bits/actions/workflows/integration.yml/badge.svg)
![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)
![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu%20%7C%20Mint%20%7C%20Kali%20%7C%20Fedora%20%7C%20openSUSE%20%7C%20Alpine%20%7C%20Raspberry%20Pi-informational)
![Python](https://img.shields.io/pypi/pyversions/bodyguard-of-bits)

> [!NOTE]
> **Incident des certificats eMudhra / emSign (octobre 2026) : chaîne de publication de BOB vérifiée le 23 octobre 2026.**
> Aucune différence entre les 105 versions publiées sur PyPI (et les 104 wheels construits par piwheels)
> et la source étiquetée dans ce dépôt ; BOB est publié sans aucun jeton PyPI stocké.
> Ce qui a été vérifié, et ce que cela ne couvre pas : [SECURITY_FR.md](SECURITY_FR.md#vérification-de-la-chaîne-de-publication--incident-emsign).

**Auditeur de durcissement Linux pour les admins qui lisent vraiment la sortie.**

BOB est un outil d'audit de sécurité et de durcissement Linux en ligne de commande. Il exécute 57 sections de vérification sur 6 domaines de score, mappe les résultats aux sections du benchmark CIS quand applicable, et vous dit non seulement *ce qui ne va pas* — mais *pourquoi c'est important* et *comment y remédier avec des commandes concrètes*.

---

## Pour qui

- Admins système qui font des revues de durcissement périodiques
- Power users qui veulent plus qu'un score et une liste de flags
- Quiconque en a assez des outils d'audit bruyants et sans suite

BOB n'est pas un scanner. Il n'exploite pas, ne sonde pas, ne devine pas. Il évalue de façon déterministe votre configuration contre les benchmarks CIS et les bonnes pratiques établies.

---

## Pourquoi BOB ?

Lynis et OpenSCAP sont des outils solides et éprouvés — si vous avez besoin d'une couverture de conformité large ou de workflows de certification formels, ce sont les bons choix.

BOB répond à un besoin différent : **du durcissement pratique pour les admins qui ont besoin d'agir sur les résultats, pas de les archiver**. Chaque avertissement est accompagné d'une explication en langage clair (`--explain`) et, quand il en existe une, d'une commande de remédiation prête à l'emploi. Le score de sécurité est contextuel — une machine directement exposée sur internet est jugée plus sévèrement qu'une machine derrière NAT. La sortie est conçue pour être lue dans un terminal, pas classée.

Si vous utilisez déjà Lynis, BOB n'est pas un remplacement — c'est un autre angle de lecture, axé sur ce qu'il faut faire ensuite.

---

## Ce que BOB est — et ce qu'il n'est pas

**BOB est** un auditeur de durcissement (hardening). Il évalue l'hygiène de configuration vs les benchmarks CIS et les bonnes pratiques établies, **modulée par le profil d'audit actif et le contexte réseau détecté**. Le score reflète *l'hygiène de configuration sous les hypothèses affichées* — pas un verdict de sécurité absolu.

**BOB n'est pas :**

- un scanner de vulnérabilités — il ne sonde pas de bases CVE, ne fingerprinte pas les versions logicielles vs des exploits connus, et ne teste pas les chemins d'exploitation (utilisez OpenVAS, Nessus, etc.) ;
- un moteur d'analyse de menaces (threat modeling) — il n'énumère pas les chemins d'attaque, ne teste pas la joignabilité depuis l'extérieur de l'hôte, et ne simule pas les scénarios de compromission (utilisez des scanners externes, du red-team tooling, des équipes sécurité) ;
- un système de verdict autonome — un score propre signifie *"hygiéniquement configuré pour le profil choisi dans le contexte réseau détecté"*, pas *"impossible à compromettre"*. Une interprétation humaine est requise pour traduire le verdict en risque opérationnel.

**Conséquences concrètes :**

- Un score 10/10 sur un poste de travail en LAN ne signifie **pas** un 10/10 sur le même hôte déplacé sur un cloud public — re-auditer avec le profil approprié.
- Un constat marqué `improvement` au lieu de `action` reflète le contexte réseau (ex. l'authentification SSH par mot de passe est une hygiène acceptable sur un hôte LAN-only, mais à durcir avant d'exposer l'hôte directement sur internet).
- Le profil d'audit (`server` / `desktop` / `workstation` / `container`) encode le modèle de menace. Changer de profil change le verdict — c'est par design.
- La détection de contexte réseau (NAT / IP publique / état des interfaces) est **heuristique**, pas un probing actif de joignabilité. Elle indique ce que BOB infère depuis le système local, pas ce qu'un attaquant observerait de l'extérieur.
- La note est un indice construit par les règles de BOB (points par constat, plafonds, moyenne des six domaines), pas une probabilité mesurée de compromission : deux notes ne se comparent qu'à profil et périmètre égaux. `--check` et `--skip` réduisent le périmètre, et `--target` les refuse.
- Les corrélations signalent les combinaisons de constats que BOB connaît (six règles, listées dans [README_TECH](DOCUMENTS/README_TECH_FR.md)), pas toutes les attaques qui combinent plusieurs faiblesses.

Un mode CIS strict (sans modulation contextuelle) est prévu sur la roadmap.

---

## Installation

> **Sécurité d'exécution** : BOB est en lecture seule. Un audit n'exécute que des commandes en lecture seule (`ss`, `dpkg-query`, `systemctl status`, `sysctl -n`, `ufw status`, etc.) et n'écrit que dans `~/.config/bob` et son répertoire de journaux. Les modifications du système passent uniquement par des commandes explicites : `--install-completion`, `--install-cron` et `--fix --apply`, ainsi que par les actions des assistants, chacune confirmée à l'écran (depuis la 0.46.0, `--manage-team` lance les commandes du groupe de l'équipe par votre propre sudo ou doas). Le mode `--fix --apply` demande confirmation avant chaque correction, et seulement pour les commandes que BOB peut exécuter sans surveillance — un diagnostic comme `smartctl -a` est affiché, jamais exécuté. `--yes` supprime les demandes de confirmation : personne ne relit chaque commande avant qu'elle parte, ce que BOB dit avant la première, et le journal des correctifs inscrit chaque commande comme lancée sans confirmation. Un audit prend de quelques secondes à quelques minutes selon l'hôte, et **indique sa propre durée** depuis la v0.16.4 : inutile donc de le croire sur parole.

### Prérequis

`pipx` (installateur d'apps Python isolées) :

```bash
sudo apt install pipx && pipx ensurepath
```

> Ouvrez un nouveau terminal après `pipx ensurepath` pour que le changement de `PATH` soit pris en compte.

### Installer BOB

```bash
pipx install bodyguard-of-bits
```

> **Étape suivante requise** — activez `sudo bob` + la complétion en lançant `--install-completion` une fois (voir [ci-dessous](#activer-sudo-bob--complétion-bash)). BOB affiche aussi ce rappel à la fin de chaque audit tant que ce n'est pas fait.

> **Sur un Raspberry Pi ?** Voir le [guide Raspberry Pi](DOCUMENTS/RASPBERRY_PI_FR.md) — spécificités d'installation et d'utilisation, les vérifications d'identifiants sur la partition de boot, et exactement ce qui a été validé sur un vrai Pi Zero W.

---

## Activer `sudo bob` + complétion bash

pipx installe le binaire `bob` dans `~/.local/bin/`, qui **n'est pas** dans le `PATH` restreint de sudo. Lancez `--install-completion` une fois avec le chemin absolu — il installe le script de complétion bash et propose le lien symbolique `/usr/local/bin/bob` → votre `~/.local/bin/bob`, fait par votre propre sudo une fois confirmé (depuis la 0.54.0 ; un `/usr/local/bin/bob` qui est un programme n'est jamais remplacé) :

```bash
sudo ~/.local/bin/bob --install-completion
source /etc/bash_completion.d/bob
```

Après cette étape, `sudo bob` fonctionne normalement et `bob --<TAB>` complète les options.

---

## Après une montée de version majeure de l'OS

Une montée de version majeure de la distribution (une nouvelle version d'Ubuntu,
Mint ou Fedora) peut remplacer le Python système par une version plus récente et
retirer l'ancienne. pipx lie chaque application au Python avec lequel elle a été
construite : ensuite, toute application pipx — BOB compris — échoue au démarrage
avec `ModuleNotFoundError: No module named 'bob'`. Reconstruisez chaque venv pipx
sur le nouvel interpréteur :

```bash
pipx reinstall-all
```

Utilisez `reinstall-all`, et **non** `pipx upgrade-all` : ce dernier ne peut pas
s'exécuter dans les venvs cassés (leur Python a disparu). Votre lien symbolique
`/usr/local/bin/bob`, la complétion bash, la configuration et l'historique restent
intacts.

---

## Désinstaller

```bash
sudo bob --manage-cron                    # d'abord, supprimer les audits programmés
sudo rm -f /usr/local/bin/bob /etc/bash_completion.d/bob
pipx uninstall bodyguard-of-bits
```

Vos réglages, votre liste d'exclusions, votre ligne de base, votre historique et vos
rapports restent dans `~/.config/bob/` et dans le répertoire de rapports
(`~/.local/share/bob/logs/` par défaut) jusqu'à ce que vous les supprimiez.

---

## Démarrage rapide

```
sudo bob                          # audit complet (profil server, ou desktop si un gestionnaire d'affichage est actif)
sudo bob --verbose                # refs CIS et commandes de remédiation par résultat
sudo bob --french                 # sortie en français
sudo bob -d                       # enregistre le rapport complet dans un fichier
sudo bob --profile workstation    # profil workstation (MÉMORISÉ comme défaut)
sudo bob --check ssh,hardening    # uniquement les sections sélectionnées (voir bob --check=list)
sudo bob --format json > out.json # sortie machine
bob --explain ssh.password_auth   # expliquer un résultat (sans sudo)
```

---

## Aperçu de la sortie

Extrait d'un vrai audit sur une Linux Mint 22.3 de test (BOB 0.38.0, lancé en root ; profil `desktop` choisi automatiquement). `⋮` marque des lignes omises ; le cadre d'en-tête omet aussi le logo et quelques lignes.

```
$ sudo bob

ℹ [INFO] Environnement de bureau détecté — profil « desktop » utilisé (il rapporte en INFO l'absence de sauvegarde, les règles auditd, AppArmor sans profil en mode enforce et la connexion SSH par mot de passe, entre autres). Forcer avec --profile server.
╔══════════════════════════════════════════════════════════════════════════════╗
║                            — Bodyguard Of Bits —                             ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  BOB 0.38.0  │  Auditeur de durcissement Linux                               ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Système       : 🌿  Linux Mint 22.3                                         ║
║  Noyau         : 7.0.0-43-generic                                            ║
║  UFW           : 0.36.2                                                      ║
╚══════════════════════════════════════════════════════════════════════════════╝

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ DURCISSEMENT SYSTÈME ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


┌──────────────────────────────────────────────────────────────────────────────┐
│  ANALYSE DU DURCISSEMENT SYSTÈME                                             │
└──────────────────────────────────────────────────────────────────────────────┘

ℹ [INFO] Filtrage par chemin inverse en mode permissif (rp_filter=2) — envisagez le mode strict (=1)
⚠ [ATTENTION] Redirections ICMP acceptées — risque de manipulation de la table de routage
ℹ [INFO] Journalisation des paquets martiens désactivée — les paquets usurpés ne seront pas tracés
✔ [OK] L'écho de diffusion ICMP est ignoré
✔ [OK] Protection SYN flood active (tcp_syncookies=1)
✔ [OK] Routage source IP désactivé (accept_source_route=0)
⚠ [ATTENTION] Redirections ICMP IPv6 acceptées — usurpation de routeur possible sur le réseau local
ℹ [INFO] Envoi de redirections ICMP activé (send_redirects=1)
✔ [OK] Protection des liens durs activée (fs.protected_hardlinks=1)
✔ [OK] Protection des liens symboliques activée (fs.protected_symlinks=1)
✔ [OK] Protection des FIFO activée (fs.protected_fifos=1)
✔ [OK] Protection des fichiers réguliers activée (fs.protected_regular=2)
⋮

╔══════════════════════════════════════════════════════════════════════════════╗
║  Score de sécurité : ≤ 7/10                                                  ║
║  Écart au durcissement : ✖ ÉLEVÉ au mieux  (majoré par posture : pare-feu inactif) ║
║  Visibilité : 1 section(s) non entièrement lue(s) — le score est un plafond  ║
║  Contexte réseau : IPv4 en NAT, IPv6 publique (filtrage box non vérifié)     ║
║  Profil d'audit : Desktop                                                    ║
║  Durée : 45.9 s                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  ✖ À corriger                                                                ║
║    ✖  Le pare-feu UFW est désactivé. Votre machine n'est actuellement pas    ║
║       protégée.                                                              ║
║       → sudo ufw allow 22/tcp && sudo ufw --force enable                     ║
║       [CIS:4.1.3]                                                            ║
║       ? bob --explain firewall.inactive                                      ║
⋮

  Scores par domaine
  ────────────────────────────────────────
  Pare-feu & Réseau     ≤ 3/10  ███░░░░░░░
  Exposition & Services   9/10  █████████░
  Contrôle d'accès       10/10  ██████████
  Durcissement système    7/10  ███████░░░
  Santé & Résilience      8/10  ████████░░
  Outils de détection        —  signalé, non noté
```

Chaque point de la liste *À corriger* affiche une référence CIS quand il y en a une, une commande de remédiation quand il en existe une, et un indicateur `--explain` qui pointe vers l'explication détaillée.

---

## Vérifications de sécurité — 57 sections de vérification, 6 domaines de score

| Thème | Ce qu'il couvre |
|-------|----------------|
| **Pare-feu** | Règles UFW, zones firewalld, iptables/nftables (quand UFW ne tourne pas), cohérence IPv6, exposition des ports, routage à côté d'UFW (règles FORWARD, `ip_forward`) |
| **SSH** | Durcissement sshd_config — PermitRootLogin, qualité des clés, timeouts, forwarding |
| **Durcissement noyau** | Paramètres sysctl (dont `fs.protected_*`), surface d'attaque du noyau (eBPF non privilégié, événements perf, espaces de noms utilisateur), vulnérabilités CPU rapportées par le noyau et IOMMU, modules noyau, Secure Boot, firmware/microcode |
| **Boot & stockage** | Mot de passe/permissions de config GRUB, options de montage (nodev/nosuid/noexec), chiffrement disque LUKS, politique de core dumps, kexec/lockdown noyau, hidepid de `/proc` |
| **Services** | 39 services connus avec classification du risque ; détection du contournement pare-feu Docker ; exposition réseau du service d'impression CUPS |
| **Permissions fichiers** | Audit SUID/SGID, capabilities de fichiers, fichiers sensibles, sudoers, permissions des règles polkit ; fichiers modifiables par tous et sans propriétaire (`--exhaustive`) |
| **Comptes utilisateurs** | Comptes expirés, politique et algorithme de hachage des mots de passe, login.defs, PAM, verrouillage de compte (pam_faillock), restriction de su (pam_wheel / mode du binaire / su de BusyBox), permissions des répertoires personnels et de `.netrc`, UID dupliqués |
| **Mises à jour & détection** | Mises à jour en attente (apt, dnf, zypper, pacman, apk), authenticité des paquets (vérification des signatures / dépôts), politique crypto système, intégrité des fichiers de paquets (`--exhaustive`), règles auditd, Fail2ban, ClamAV, AppArmor/SELinux, intégrité AIDE/Tripwire, rkhunter, SMART, firmware/microcode |
| **Opérations** | Rotation des logs, analyse des journaux UFW (tentatives bloquées répétées, balayages de ports), analyse auth.log, synchro NTP, expiration certificats TLS, timers systemd, Samba, tâches cron, sauvegarde (Timeshift compris) |
| **Réseau** | Contexte IP publique, détection du type de réseau (serveur/LAN/VPN), GeoIP optionnel |
| **Docker / Podman** | Durcissement du daemon, conteneurs privilégiés, montages sensibles |
| **Nœud Kubernetes** | Kubelet et serveur d'API interrogés sans identifiants une fois leur certificat vérifié, mode d'autorisation, liaisons `cluster-admin` trop larges, capacités des pods, montages hostPath sensibles, espaces de noms de l'hôte |

---

## Mapping des benchmarks CIS

242 entrées : **91 CIS Ubuntu 22.04 · 7 CIS Docker 1.6 · 7 CIS Kubernetes 2.0 · 1 CIS Red Hat 8/9 · 136 bonnes pratiques**, plus **339 citations inter-benchmarks** sur 95 clés (CIS Debian 12/13 et CIS Ubuntu 24.04/26.04 — 26.04 depuis la 0.40.0, niveau 1 seulement, tel que ComplianceAsCode le publie), sourcées depuis [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) pour que chaque numéro de contrôle soit vérifiable et non inventé.

Chaque résultat avec un code CIS formel affiche `[CIS:X.Y.Z]` en ligne dans la boîte de synthèse.  
Le texte de référence complet est montré en mode `--verbose`.  
`--explain CLÉ` retourne le POURQUOI, le COMMENT, la section CIS, et un bloc **Aussi référencé dans** nommant le numéro du même contrôle dans chaque autre benchmark qui le couvre. `--explain list` et le wizard groupent toutes les clés en arborescence de dossiers — distribution CIS → version de benchmark → type.

---

## --explain

```
bob --explain                     # TUI interactif — ↑↓/jk PgUp/PgDn g/G pour naviguer, Entrée pour voir, l pour la langue
bob --explain ssh.password_auth   # consultation directe
bob --explain list                # lister toutes les clés explicables
```

Sans sudo. Entièrement hors ligne — aucun appel externe ni collecte de données.

---

## Profils d'audit

| Profil | Cas d'usage |
|--------|------------|
| `server` | Par défaut — chaque constat à sa pleine sévérité. Utilisé quand aucun profil n'est défini, sauf si BOB trouve un gestionnaire d'affichage actif : il prend alors `desktop` et le dit dans une ligne INFO |
| `desktop` | Assoupli pour les machines personnelles — étend `server` et ramène 38 constats en INFO, dont l'authentification SSH par mot de passe et les redirections SSH, les mises à jour automatiques, l'absence de sauvegarde, auditd, AppArmor sans profil en mode enforce, Secure Boot, et la fraîcheur des analyses rootkit / ClamAV / intégrité des fichiers |
| `workstation` | Profil business first-class depuis v0.8.1 (plus un alias vers `desktop`) — garde backup / auditd / AppArmor (aucun profil chargé, aucun en mode enforce) au niveau WARN tout en relâchant la même ergonomie SSH / clamav / rootkit / file-integrity que `desktop` |
| `container` | Étend `desktop` et saute 17 sections propres à l'hôte : durcissement sysctl, modules noyau et durcissement noyau, Secure Boot, Raspberry Pi, auditd, suid_audit, Docker-in-Docker, disque et mémoire, fail2ban, ClamAV, NTP, politique MAC, sauvegarde, et les outils de détection d'intrusion et d'intégrité (rootkit, intégrité des fichiers) |

```
sudo bob --profile workstation
```

Profils personnalisés : `~/.config/bob/profiles/`

---

## Formats de sortie

```
sudo bob                          # terminal (défaut)
sudo bob --format json            # JSON
sudo bob --format csv             # CSV
sudo bob --format markdown        # Markdown
sudo bob --html                   # rapport HTML autonome
sudo bob --output-dir /var/reports --format json
```

---

## Automatisation

**Planification cron :**
```
sudo bob --install-cron           # assistant interactif
sudo bob --bob-tui                # tous les assistants dans un menu (F2-F8, Ctrl+G, Échap)
sudo bob --manage-config          # SSH, Bash, APT, Samba, CUPS, noyau, GRUB : modifier/supprimer, vérifié avant, copies
bob --manage-services             # services systemd : voir ; démarrer, arrêter, au démarrage (demandé, votre sudo)
sudo bob --manage-cron            # gérer les jobs installés
```
Les jobs sont dans `/etc/cron.d/bob-{nom}` — ou, depuis la 0.53.0 sur un hôte géré par systemd, dans un minuteur systemd durci, `/etc/systemd/system/bob-audit-{nom}.timer` ([AUTOMATION_FR.md](DOCUMENTS/AUTOMATION_FR.md)). Notification email si code de sortie > 0.

**Webhooks** (JSON générique ou Slack) :
```
sudo bob --webhook https://hooks.slack.com/...
```

**Historique et tendances des scores :**
```
sudo bob --history                # sparkline des scores passés
```

**Mode diff :**
```
sudo bob --diff                   # afficher uniquement les changements depuis la dernière baseline
```

**Décomposition du score :**
```
sudo bob --breakdown              # chemin complet de calcul du score (raccourci -B)
sudo bob -B
```

**Mode watch :**
```
sudo bob --watch=60               # relancer toutes les 60 secondes
```

---

## Services personnalisés

Déposez un fichier `.json` — un tableau JSON d'entrées de service — dans `~/.config/bob/services.d/` pour étendre le registre de services :

```json
[
  {
    "id": "my_app",
    "label": "My App",
    "packages": ["my-app"],
    "services": ["my-app"],
    "ports": ["9000/tcp"],
    "risk": "medium"
  }
]
```

Une entrée que BOB ne peut pas utiliser est ignorée et le reste du fichier se charge quand même ; `BOB_DEBUG=1` affiche pourquoi une entrée a été ignorée.

---

## Liste blanche SUID

Sur Kali et autres distributions orientées sécurité, des outils légitimes sont livrés avec le bit SUID positionné. Déclarez les basenames approuvés ou des patterns glob dans `~/.config/bob/config.conf` pour les supprimer du warning "SUID inattendu" :

```
# ~/.config/bob/config.conf
suid_whitelist = kismet_cap_*, mon_outil_maison
```

Les patterns sont appliqués sur le basename du binaire via `fnmatch`. Les binaires supprimés sont rapportés en INFO pour que la liste blanche reste toujours visible.

---

## Codes de sortie

> **API publique stable** — ces codes ne changeront pas au sein d'une version majeure.

Le code reflète les *constats*, pas le score :

| Code | Constante | Signification |
|------|-----------|---------------|
| `0` | `EXIT_OK` | Audit propre — aucune alerte, aucun avertissement |
| `1` | `EXIT_WARNINGS` | Avertissements détectés (améliorations suggérées) |
| `2` | `EXIT_ALERTS` | Alertes détectées — action requise |
| `3` | `EXIT_ERROR` | Erreur technique (parsing CLI, E/S, interne) |
| `4` | `EXIT_TARGET_MISSED` | `--target N` spécifié et score < N, **ou quelque chose n'a pas pu être lu** (v0.16.2, élargi depuis « borne supérieure ») : un score que rien n'a vérifié ne peut pas satisfaire un portail, il échoue fermé |

Notez que `3` est une **erreur technique**, pas un mauvais score : un audit qui
échoue ne sort jamais en 3. Utilisez `--target N` pour poser un seuil de score en CI. Il
demande un audit complet : `--target` avec `--check` ou `--skip` est refusé avant tout lancement (v0.52.0).

---

## Prérequis

- Python 3.10+
- Root (`sudo`)
- `ss`, `systemctl` — standards sur la plupart des systèmes Linux

Optionnel : `geoip2` pour la géolocalisation IP (`pipx inject bodyguard-of-bits geoip2`)

---

## Compatibilité par distribution

| Niveau | Distros | État |
|--------|---------|------|
| **Tier 1** (validé sur matériel réel) | Linux Mint 22.3, Debian 13, Ubuntu Server 26.04, Fedora 44 Server, openSUSE Leap 16, Alpine 3.24 (OpenRC, sans systemd), Kali Rolling | Fonctionnalités complètes, chacune stress-testée sur une machine réelle au fil des cycles v0.20.x–v0.22.x — passes multi-angles exhaustives couvrant firewalld et SELinux (Fedora, openSUSE), AppArmor (Kali), les services socket-activés, les updates cross-distro et les allers-retours de remédiation. Mint et Debian sont en production quotidienne ; les autres sont des machines de test dédiées — Ubuntu 26.04 (Python 3.14), Fedora 44 (SELinux enforcing, firewalld), openSUSE Leap 16 (zypper, SELinux), Kali Rolling (AppArmor, updates sans canal sécurité ; aussi exercée en CI à chaque PR) |
| **Tier 2** (validé en CI à chaque PR) | Debian 12, Ubuntu 22.04/24.04 · **Debian Bookworm arm64** (émulé) | La CI lance un smoke + un audit hors ligne à chaque PR — sur celles-ci et, depuis la 0.28.2, sur un conteneur de chaque version du Tier 1 (Debian 13, Ubuntu 26.04, Fedora 44, openSUSE Leap 16, Alpine 3.24, Kali Rolling) ; pas de sentinelles locale, pas de traceback Python, et le job arm64 vérifie en plus que les concepts firmware x86 dégradent et que la section Raspberry Pi se déclenche. Les releases précédentes ont aussi été auditées à la main sur des VM jetables (Fedora 43, openSUSE Leap 15.6, Alpine 3.22) — c'est cette passe qui a trouvé les défauts de v0.17.1 et v0.18.0 — mais ces familles d'OS sont désormais couvertes par du matériel réel en Tier 1, donc la passe VM par release a été abandonnée |
| **Tier 3** (fonctionne, non validé sur matériel) | Autres Debian / RHEL / SUSE / Arch-family · **Raspberry Pi OS** (Bookworm, arm64) | Best-effort ; les vérifications dégradent proprement. La *section* Raspberry Pi est couverte par le job CI arm64 ci-dessus ; la *carte* a été auditée une fois sur du matériel physique (un Pi Zero W, trixie, v0.18.1) — voir ci-dessous |

**Le Raspberry Pi** est reconnu depuis la v0.17.0. BOB lit le nom de la carte dans le device tree et rapporte ce qu'un PC n'a pas : les identifiants de provisionnement laissés sur la partition FAT de boot — le `userconf.txt` de l'Imager sous Bookworm et, sous trixie, l'amorçage cloud-init, dont `user-data` contient l'empreinte du mot de passe du compte et `network-config` la clé Wi-Fi, sur un système de fichiers sans notion de propriétaire — le marqueur `ssh` de premier démarrage, et le compte `pi` historique de la distribution quand il peut réellement se connecter. Les concepts firmware x86 dégradent au lieu de déduire : le microcode ne s'applique pas, et Secure Boot rapporte qu'aucun UEFI n'a été trouvé plutôt que d'affirmer un BIOS que la carte n'a pas. BOB ne teste **pas** si le compte `pi` a gardé le mot de passe par défaut : il faudrait `crypt`, que Python a retiré de la bibliothèque standard en 3.13. La section a été testée sur `aarch64` émulé (qemu-user) : la carte y est lue dans le device tree, la partition de boot se résout en `/boot/firmware` (chemin Bookworm), le hash yescrypt de l'imager est reconnu et le round trip `--fix --apply` supprime le fichier et efface le constat. L'émulation n'est pas du matériel, et elle n'y est pas non plus silencieusement équivalente : `setrlimit(RLIMIT_AS)` y retourne un succès sans rien appliquer, ce qui est précisément ainsi qu'on a surpris le bac à sable des plugins à revendiquer un plafond mémoire jamais obtenu. Un job arm64 tourne sur chaque PR : il refuse de passer si `uname -m` ne répond pas réellement `aarch64`, puis vérifie que l'audit sort proprement, que le microcode dégrade, qu'un UEFI absent n'est pas annoncé comme un BIOS, et que la section Raspberry Pi se déclenche sur une carte simulée. **v0.18.1 est la première version auditée sur un Pi physique** — un Zero W sous Raspbian 13 trixie — et elle a trouvé ce que l'émulation ne pouvait pas trouver : le contrôle de la partition de boot cherchait un fichier que trixie n'écrit plus, pendant que l'amorçage cloud-init d'à côté contenait l'empreinte actuelle du compte sudo, et la détection de force brute SSH était aveugle à OpenSSH ≥ 9.8. Une carte n'est pas une matrice : les retours sur d'autres modèles valent toujours plus que n'importe quel nombre d'exécutions émulées.

Les mises à jour en attente sont lues par le gestionnaire de paquets de l'hôte — apt, dnf, zypper, pacman ou apk. Les mises à jour de sécurité en attente coûtent 2 points là où le gestionnaire sait distinguer un correctif de sécurité d'une mise à jour ordinaire (apt avec une suite `-security`, dnf, zypper). pacman, apk et une distribution apt « rolling » sans suite `-security` (Kali) ne le savent pas : BOB y signale les paquets en attente en INFO et dit qu'il ne peut pas les classer, plutôt que de lire « aucune mise à jour de sécurité » comme « à jour ». Le contrôle unattended-upgrades est propre à apt ; sur Linux Mint, l'automatisation du gestionnaire de mises à jour (`mintupdate-automation upgrade enable`) compte aussi comme mises à jour automatiques, depuis la 0.38.0. Les références CIS Ubuntu 22.04 restent émises quand le contrôle sous-jacent (flags sysctl, config SSH, permissions de fichiers) est indépendant de l'OS. Depuis la 0.42.0, l'écran cite le benchmark de l'hôte quand une citation existe pour lui — CIS Ubuntu 24.04 sur Linux Mint 22, lu dans `/etc/os-release` — et la référence CIS Ubuntu 22.04 sinon.

**Les commandes de remédiation sont choisies pour votre gestionnaire de paquets** depuis la v0.17.0. Auparavant, chaque constat « installez ceci » affichait `sudo apt install …` sur tous les hôtes, avec les noms de paquets de Debian — or `sudo dnf install auditd` n'installe rien, Fedora l'appelant `audit`. Les noms ont été mesurés en conteneur, pas récités ; et là où BOB n'a pas de nom mesuré pour votre gestionnaire, il le dit au lieu d'inventer une commande : une instruction qui n'installe rien est pire qu'un aveu, puisque vous n'avez aucune raison d'en douter.

La même version corrige une interrogation qui répondait oui à tout sur toute la famille RPM. `rpm -q paquet-inexistant` écrit « package paquet-inexistant is not installed » sur **stdout** et sort en 1 ; BOB comptait toute sortie comme preuve d'installation, si bien que sur Fedora, RHEL et openSUSE tout paquet était réputé installé — y compris des noms qui n'existent nulle part. L'effet visible : un audit qui rendait compte de services absents, et un verdict microcode « OK » qui n'avait rien vérifié. **Si vous faites tourner BOB sur une distribution RPM, la v0.17.0 n'est pas optionnelle.**

La même version a cessé de faire lire à BOB les noms de fichiers de Debian pour décider. `/etc/pam.d/common-password` est le nom Debian de la pile PAM « password », et le check de politique de mots de passe déduisait un point sur chaque hôte Fedora, RHEL, openSUSE et Arch sans avoir rien lu — le `system-auth` de Fedora porte `pam_pwquality.so` en ligne 13. Alpine, qui n'a aucun PAM, reçoit désormais « non établi » plutôt qu'une déduction, et le score annonce qu'il est un plafond.

---

## Voir aussi

- [Tutoriel — démarrer](DOCUMENTS/TUTORIAL_FR.md)
- [Guide Raspberry Pi](DOCUMENTS/RASPBERRY_PI_FR.md)
- [Référence technique complète](DOCUMENTS/README_TECH_FR.md)
- [Journal des modifications](CHANGELOG_FR.md)
- [Backlog — points ouverts par gravité, et une annexe sur l'exécution en root (B-055)](BACKLOG_FR.md)
- [Guide développeur](DOCUMENTS/README_DEV_FR.md)
- [Guide d'automatisation](DOCUMENTS/AUTOMATION_FR.md)
- [Le journal de `--fix --apply`, et comment une falsification se voit](DOCUMENTS/FIX_JOURNAL_FR.md)
- [Périmètres d'équipe : qui est censé faire quoi avec BOB, et ce qui est inscrit quand quelqu'un en sort](DOCUMENTS/AUTOMATION_FR.md#périmètres-déquipe)

---

## Licence

MIT — voir [LICENSE](LICENSE).

---

## Contribuer

Les issues et pull requests sont les bienvenues sur [github.com/Masbateno/bodyguard-of-bits](https://github.com/Masbateno/bodyguard-of-bits/issues). Pour les fonctionnalités significatives, ouvrir une issue d'abord pour discuter du périmètre est apprécié.

---

© 2026 Cédric Clauzel
