*[Read in English](README_DEV.md)*

# BOB — Documentation développeur

Ce document s'adresse aux personnes qui souhaitent contribuer au projet, ajouter un service, ajouter une langue, ou comprendre l'architecture interne.

---

## Table des matières

1. [Architecture](#architecture)
2. [Structure du projet](#structure-du-projet)
3. [Lancer les tests](#lancer-les-tests)
4. [Ajouter un service](#ajouter-un-service)
5. [Ajouter une langue](#ajouter-une-langue)
6. [Conventions de code](#conventions-de-code)
7. [Flux d'exécution](#flux-dexécution)
8. [Système de scoring](#système-de-scoring)
9. [Internationalisation](#internationalisation)

---

## Architecture

Le projet est structuré autour d'un principe central : **séparer la collecte de données de la logique métier**.

Chaque module de vérification suit le même pattern en deux étapes :

```
SystemSnapshot.from_system()   →   données brutes du système (subprocess)
check_xxx(snapshot, t)         →   logique pure, testable sans appels système
```

Cette séparation permet de tester toute la logique métier en instanciant directement des snapshots dans les tests, sans mock ni appels système réels.

### Modules principaux

| Module | Rôle |
|---|---|
| `__main__.py` | Orchestrateur — parsing des arguments, collecte des snapshots, appelle `run_checks()`, affiche le résumé (~1489 lignes) |
| `runner.py` | Moteur d'exécution de l'audit — `run_checks()` avec closure `_sec` (57 sections filtrables + 10 always-on), `_section_enabled()` (~1396 lignes) |
| `cli.py` | Parsing des arguments — retourne un `AuditConfig` dataclass |
| `config.py` | Configuration utilisateur — `UserConfig` (`~/.config/bob/config.conf`), `EmailStore` |
| `display.py` | Helpers d'affichage terminal — `display_result()`, `print_audit_summary()`, etc. |
| `fixes.py` | Interface du mode fix — interactif et correction automatique (`-f`/`-y`) |
| `i18n.py` | Internationalisation — `t("clé.sous_clé")` avec notation pointée |
| `manage_logs.py` | Interface `--manage-logs` — `run_manage_logs()`, `get_or_prompt_log_dir()` |
| `output.py` | Primitives terminal bas niveau — `print_ok/warn/alert/info/section/banner` |
| `panorama.py` | Constructeur du tableau panorama services — `build_panorama_rows()` |
| `registry.py` | Registre des services — charge `services.json`, expose `ServiceRegistry` |
| `report.py` | Fichier rapport — `AuditReport`, `NullReport`, écrit avec flush immédiat |
| `report_markdown.py` | Rapport markdown/HTML pour email — `MarkdownReport`, `send_html_email()` |
| `scoring.py` | Moteur de score — `ScoreEngine`, `CheckResult`, `Finding`, `Deduction` |
| `sysinfo.py` | Info système — `collect_system_info()`, `detect_network_context()`, `get_user_home()` |
| `compare.py` | Rapport comparatif — `AuditBaseline` (avec `finding_keys`), `AuditDelta` (avec `new_finding_keys`/`resolved_finding_keys`), `build_baseline()`, `save_baseline()`, `load_baseline()`, `compute_delta()`, `display_delta()` |
| `plugin_checks.py` | Chargeur de plugins — `PluginCheck`, `load_plugin_checks()`, sanitisation ANSI |
| `explain.py` | `--explain KEY` — `normalize_key()`, `run_explain()`, 242 clés canoniques dans 62 préfixes, prose par profil pour 75 clés (sections server, desktop et container pour 71 d'entre elles, server et desktop pour 2, container seule pour 2 — chacune affichée après le texte générique, que toute clé imprime), lookup référence CIS via `cis_refs.py` |
| `cis_refs.py` | Lookup référence CIS — `get_cis_ref(key)`, `get_cis_code(key)`, `_load()` avec `lru_cache` ; données dans `data/cis_refs.json` (242 entrées : 92 CIS formels, 136 best-practice, 7 Docker, 7 Kubernetes) |
| `domain_scores.py` | Sous-scores par domaine — `compute_domain_scores()`, `render_domain_scores()`, attribution 6 domaines (`backup` → `health_resilience`) |
| `webhook.py` | Envoi webhook — `build_generic_payload()`, `build_slack_payload()`, `send_webhook()`, auto-détection format |
| `correlation.py` | Moteur de corrélation — `CorrelationRule` (frozensets all_of/any_of), `CorrelatedFinding`, `run_correlations()`, 6 règles de risque composé intégrées |
| `exposure.py` | Analyse d'exposition des ports — regroupe par portée d'interface et niveau de risque ; allowlist fw_policy |
| `recurrence.py` | Suivi constats récurrents — `load_recurrence()`, `save_recurrence()`, `update_recurrence()` ; compteurs consécutifs dans `~/.config/bob/recurrence.json` |

### Module cron

| Module | Rôle |
|---|---|
| `cron/` | Gestion cron — `CronEntry`, `list_installed_crons()`, `build_script_content()`, logique wizard planification (`run_install_cron()` / `run_manage_cron()` dispatchers — flux texte brut + dispatch curses en import paresseux) |
| `tui/cron.py` | TUI curses pour l'installation et la gestion cron — `_WizardEntry`, `_draw()`, `_read_key()`, `_run_install_cron_curses()`, `_run_manage_cron_curses()`. Vit sous `bob.tui` afin que le reste de `bob.*` reste importable sur les systèmes sans curses (extraction v0.4.1). |
| `_tty.py` | Lecteur ligne mode raw — `read_line(prompt) → str \| None` ; Échap retourne `None` ; repli `input()` en non-TTY |

### Modules de vérification (`checks/`)

| Module | Ce qu'il vérifie |
|---|---|
| `firewall.py` | Statut UFW, politique par défaut, cohérence IPv6 ; `check_rules()` pour la détection doublons/wildcards ; `resolve_firewall_posture()` — la réponse pare-feu unique (UFW, cible de zone firewalld, ou jeu de règles brut en DROP/REJECT) que lisent toutes les synthèses (v0.24.1) |
| `firewall_stack.py` | Contournement iptables brut, règles nftables parallèles, détection ip_forward ; règles ACCEPT de FORWARD excusées tant qu'un mécanisme de routage tourne (v0.32.0 : un `dockerd` en marche, une interface WireGuard), sauf celles qu'aucun mécanisme en marche ne possède (v0.33.0) |
| `iptables_nftables.py` | Audit iptables/nftables quand UFW est inactif — politiques INPUT/FORWARD, règles loopback et ESTABLISHED/RELATED, détection du backend (iptables-legacy vs nftables) ; une chaîne INPUT dont la première règle accepte tout derrière une politique DROP est lue comme acceptant tout (v0.25.0) ; le verdict par port (v0.28.0–v0.31.0 : destinations, ensembles, tables de verdicts, interfaces, chaînes avant et sur le crochet d'entrée, NAT de destination, tables legacy IPv4 ; v0.32.0 : tables legacy IPv6 dans le verdict IPv6) |
| `ipv6.py` | Cohérence ports IPv6 / règles UFW v6 ; champ `has_global_ipv6` ; link-local/ULA uniquement → INFO (pas WARN) ; sans UFW, ports attribués au filtre qui les régit (v0.24.1) |
| `network_context.py` | Tableau d'interfaces réseau, connexions TCP établies, ports sensibles distants |
| `services.py` | Services réseau installés, état systemd/OpenRC (dont activé par socket, v0.18.1, et condition non remplie, v0.24.1), exposition selon le pare-feu |
| `services_state.py` | État des services : services de sécurité activés au boot mais inactifs |
| `ports.py` | Ports en écoute via `ss`, classification, déduplication |
| `logs.py` | Logs UFW (le fichier et ses rotations, ou le journal) — tentatives bloquées, tentatives répétées et balayages de ports (v0.27.0), top IPs/ports |
| `log_rotation.py` | Rotation des logs : présence config logrotate, persistance journald, SystemMaxUse, rsyslog distant |
| `auth_log.py` | Analyse log de connexions SSH : connexions réussies, IPs sources, anomalies dans auth.log/journald |
| `ddns.py` | Clients DDNS actifs (ddclient, inadyn, No-IP DUC, DuckDNS), domaine configuré, croisé avec les ports UFW ouverts |
| `docker.py` | Détection install Docker, contournement iptables via chaîne DOCKER, exposition ports conteneurs |
| `docker_audit.py` | Durcissement des conteneurs, Docker et Podman (v0.20.3) : conteneurs privilégiés, socket du runtime monté dans un conteneur (`docker.sock` / `podman.sock`), réseau de l'hôte, conteneurs lancés en root, `userns-remap` de Docker dans `daemon.json` (sa correction crée l'utilisateur dockremap et une plage d'identifiants qui lui est propre, v0.25.0) ; chaque moteur que root peut interroger, sans doublon, et un moteur qui ne répond pas ou des conteneurs podman sans root dits, non examinés (v0.33.0) |
| `kubernetes.py` | Nœud Kubernetes (v0.25.0) : droits des pods lus via `ctr` (containerd, MicroK8s, k3s) ou `crictl` (CRI-O) (privileged, chemins de l'hôte qui livrent le nœud, namespaces de l'hôte ; kube-system signalé, non déduit), accès anonyme au kubelet sur 10250 et port lecture seule 10255 ; le serveur d'API (v0.28.0 : fichier d'arguments de MicroK8s ; v0.31.3 : ligne du journal d'un serveur k3s) — AlwaysAllow, accès anonyme, liaisons cluster-admin larges ; ne tourne que là où tourne un kubelet |
| `virtualization.py` | Hyperviseurs actifs (libvirt/KVM, VirtualBox, VMware, LXD/LXC) et paquets Snap réseau |
| `samba.py` | Audit sécurité Samba : SMBv1 désactivé, rejet null-password, signing serveur, `map to guest`, `bind interfaces only` |
| `smtp.py` | Exposition du serveur SMTP : détection du MTA (Postfix/Exim/Sendmail), écoute sur toutes les interfaces ou sur localhost seulement |
| `hardening.py` | Durcissement système (sysctl) : rp_filter, send_redirects, accept_redirects, syncookies, accept_source_route, log_martians, écho ICMP broadcast, `fs.protected_hardlinks`/`symlinks`/`fifos`/`regular` |
| `kernel_hardening.py` | Durcissement noyau (sysctl) : ASLR, ptrace_scope, kptr_restrict, dmesg_restrict, suid_dumpable |
| `kernel_modules.py` | Modules noyau à risque — systèmes de fichiers (cramfs, freevxfs, jffs2, hfs, hfsplus, squashfs, udf, usb_storage) et protocoles réseau (dccp, sctp, rds, tipc) — + disponibilité d'une mise à jour noyau apt + liste des noyaux installés (filtrée sur l'état dpkg `ii` depuis v0.4.6) |
| `mac_policy.py` | Politique MAC (AppArmor / SELinux) : état framework, comptes de profils (enforce/complain/loaded), détection 0-profile |
| `updates.py` | État des mises à jour via le gestionnaire de paquets de l'hôte (multi-distro depuis v0.19.0) : apt (`apt-get -s dist-upgrade`, détection de cache obsolète, recoupement `apt list --upgradable` — paquets en déploiement progressif et retenus comptés, v0.24.1), `dnf updateinfo list --security`, `zypper list-patches --category security` ; pacman/apk n'ont pas de canal de sécurité (paquets en attente en INFO) ; détection d'unattended-upgrades (apt) |
| `ssh/` | Audit sécurité SSH (paquet : `_snapshot`, `_parsers`, `_directives`, `_subchecks`) : directives sshd_config, qualité clés hôte, permissions clés user, authorized_keys, known_hosts |
| `file_perms.py` | Permissions des fichiers sensibles : /etc/passwd, /etc/shadow, sudoers (dont `NOPASSWD:ALL`), `permit nopass` dans `/etc/doas.conf` (v0.21.3), clés hôte SSH ; règles sans mot de passe pour une commande qui est root de toute façon (v0.27.0), `Defaults` dans leur portée (v0.28.0–v0.30.0) |
| `suid_audit.py` | Audit binaires SUID/SGID avec whitelist (`config.conf`), scan targeted-roots pour la performance |
| `user_accounts.py` | Audit des comptes : UID 0 non-root, mots de passe vides, comptes expirés ; v0.24.0 : restriction de `su` (pam_wheel, mode de `su` lui-même, `su` de BusyBox), permissions des répertoires personnels et de `.netrc`, UID et noms dupliqués |
| `password_policy.py` | Politique de mots de passe : PAM pam_pwquality / pam_cracklib, minlen, PASS_MAX_DAYS, login.defs ; l'algorithme de hachage des mots de passe (MD5/DES/bigcrypt dans `login.defs` ou une pile `pam_unix`, v0.24.0) |
| `umask.py` | Umask système : /etc/profile, /etc/bash.bashrc, /etc/login.defs, /etc/pam.d/common-session |
| `cron_audit.py` | Sécurité cron : pipe-to-shell, scripts world-writable, validateur de range |
| `disk.py` | Santé disques : SMART (smartctl), attributs critiques, utilisation partitions ; support NVMe ; skip si tous les disques sont virtuels |
| `backup.py` | Détection des sauvegardes : binaires et leurs artefacts (borg/borgmatic, restic, timeshift, duplicati, rclone, kopia, deja-dup, duplicity, rsnapshot, tarsnap, …) et outil de sauvegarde nommé dans une tâche planifiée ; actif vs simplement installé ; planifications et instantanés de Timeshift (v0.31.4), ses exclusions (v0.32.0) et un dernier instantané trop ancien (v0.33.0) |
| `memory.py` | Mémoire & swap : détection usure SSD, swap injustifié (swap > 0 alors que RAM libre), swappiness |
| `desktop_apps.py` | Détection applications de bureau : applis GUI connues en cours d'exécution (Brave, kDrive, VSCode, ExpressVPN…) |
| `ntp.py` | Synchronisation NTP : systemd-timesyncd/chronyd/ntpd actif et synchronisé ; chrony jugé sur sa ligne `Leap status` (v0.25.0) |
| `auditd.py` | Linux Audit Framework : installation, état service, règles chargées, surveillance fichiers sensibles |
| `secure_boot.py` | Secure Boot : état UEFI via mokutil/efivars/bootctl ; scoring adapté au profil |
| `fail2ban.py` | Prévention d'intrusion Fail2ban : état du service, jails actives, détection de la jail SSH ; une jail SSH qui lit un fichier qu'aucun démon syslog n'écrit est signalée aveugle (v0.24.4) |
| `clamav.py` | Antivirus ClamAV : installation, âge de la base freshclam, état du démon, âge du dernier scan ; socket local de clamd accessible à tout utilisateur local (v0.25.0) |
| `file_integrity.py` | Intégrité des fichiers : installation AIDE/Tripwire, existence BDD, récence du dernier check |
| `rootkit.py` | Scan rootkit & intégrité : installation rkhunter/chkrootkit, fraîcheur BDD, date dernier scan |
| `ssl_certs.py` | Expiration certificats TLS/SSL : Let's Encrypt, `/etc/ssl/private` (snakeoil filtré), configs nginx/apache2/postfix |
| `systemd_timers.py` | Sécurité timers systemd : pipe-to-shell dans ExecStart, scripts world-writable, timers root utilisateur |
| `firmware.py` | Firmware & microcode : mises à jour fwupdmgr en attente, paquet de microcode CPU via le gestionnaire de paquets de l'hôte (dpkg, rpm, pacman, apk) |
| `systemd_hardening.py` | **v0.13.0** — score d'exposition `systemd-analyze security` des services *en cours d'exécution* ; INFO-only, aucune déduction (la plupart des units sont livrées non durcies par défaut) |
| `container_security.py` | **v0.13.0** — posture du conteneur lue depuis `/proc` (CapBnd, mode seccomp, uid_map, rootfs inscriptible) ; section entièrement supprimée hors conteneur via `skip_if` ; **v0.15.4** privileged (−3) / CAP_SYS_ADMIN (−2) / seccomp désactivé (−1) déduisent comme choix opérateur, le reste reste INFO |
| `socket_units.py` | **v0.13.1** — units `.socket` systemd orphelines / en échec, à l'intersection systemd × sockets en écoute ; un `Triggers=` vide n'est jamais signalé, un service backing simplement inactif est sain ; **v0.15.4** une orpheline liée à une adresse non-loopback déduit (−1), le loopback seul reste INFO |
| `cloud_context.py` | **v0.13.1** — exposition cloud côté hôte (IMDS joignable on-link, user-data lisible par tous) ; détection conservatrice (provider DMI, ou cloud-init + route IMDS on-link) ; supprimée hors cloud, aucune API cloud ; **v0.15.4** le user-data lisible par tous déduit (−2) ; l'accessibilité IMDS reste INFO — l'application d'IMDSv2 ne se lit pas depuis l'hôte |
| `raspberry_pi.py` | **v0.17.0** — détection de la carte Raspberry Pi (device tree) + identifiants de provisionnement sur la partition FAT de boot (`userconf.txt` de l'Imager, amorçage cloud-init), marqueur `ssh` de premier démarrage, compte `pi` historique quand il peut se connecter |
| `grub.py` | **v0.21.0** — bootloader GRUB : `grub.cfg` lisible par le groupe/tous (escaladé s'il porte un hash `password_pbkdf2`), absence de mot de passe du menu de boot (INFO) |
| `cups.py` | **v0.21.0** — service d'impression CUPS : `Listen`/`Port` non-loopback (depuis la v0.25.0, la remédiation réécrit les lignes lues par BOB en `Listen localhost:<port>` et redémarre CUPS avec le système d'init de l'hôte — `cupsctl --no-remote-any` ne changeait rien sur un `Listen` écrit à la main), Browsing activé (INFO) |
| `mount_hardening.py` | **v0.21.0** — `nodev`/`nosuid`/`noexec` sur `/tmp`, `/var/tmp`, `/dev/shm` ; un montage *séparé* qui les manque est WARN, un non-séparé est INFO (piège CIS de la partition séparée évité) |
| `core_dumps.py` | **v0.21.0** (INFO) — `core_pattern`, `Storage=` de systemd-coredump, limites `hard core 0` — si les core dumps peuvent persister |
| `kexec_lockdown.py` | **v0.21.0** (INFO) — `kexec_load_disabled` + `/sys/kernel/security/lockdown` |
| `faillock.py` | **v0.21.0** — verrouillage de compte PAM : absence de `pam_faillock` (ou `pam_tally2` legacy) dans la pile auth (WARN −1 sur server, INFO sur desktop/workstation) |
| `disk_encryption.py` | **v0.21.0** — système de fichiers racine sur LUKS/dm-crypt via `/proc/mounts` + parcours de la pile dm (LVM-sur-LUKS reconnu) ; WARN sur une racine en clair desktop/workstation, INFO sur server, N/A en conteneur (profil ou détecté, v0.25.0) ; **v0.25.0** autres systèmes de fichiers de données locaux et swap sur disque à côté d'une racine chiffrée (`/proc/swaps`, fichier de swap jugé par son système de fichiers, zram ignoré) |
| `polkit.py` | **v0.21.0** — règles polkit : un `.rules`/`.pkla` (ou le dossier `rules.d`) inscriptible par non-root est un chemin d'escalade (WARN + `chown`/`chmod`) ; un `.pkla` legacy accordant `ResultAny=yes` (INFO) |
| `module_blacklist.py` | **v0.22.0** (INFO) — modules noyau rarement utiles (cramfs, udf, usb_storage, dccp, sctp…) ni chargés ni empêchés de charger par un `blacklist` / `install … /bin/true` de modprobe.d (CIS §3.4) |
| `dev_privileged.py` | **v0.22.0** (INFO) — accès « tous » sur les nœuds `/dev` sensibles (`/dev/mem`, `/dev/kmem`, `/dev/port`, périphériques bloc bruts), par stat seulement |
| `root_path.py` | **v0.22.0** — PATH configuré de root (`ENV_SUPATH` de `login.defs`, `secure_path` de sudoers) : composants modifiables par tous, `.` ou relatifs |
| `package_integrity.py` | **v0.23.0** (INFO, `--exhaustive` seulement) — fichiers de paquets différant de l'empreinte enregistrée par le gestionnaire : `rpm -Va` / `debsums -c` / `apk audit` / `pacman -Qkk`, fichiers de configuration filtrés ; borné + groupe tué |
| `file_capabilities.py` | **v0.24.0** — xattrs `security.capability` lus directement (sans dépendre de `getcap`) sur les racines du scan SUID : une capability équivalente à root hors des droits distro mesurés → WARN, toute autre → INFO ; sur un hôte RPM, la base de paquets décide (`rpm -qf`, v0.25.0) |
| `cpu_security.py` | **v0.24.0** — le verdict du noyau dans `/sys/devices/system/cpu/vulnerabilities` (« Vulnerable » → WARN), options de démarrage qui désactivent une mitigation et IOMMU (x86) → INFO |
| `package_authenticity.py` | **v0.24.0** — options écrites qui désactivent l'authentification des paquets : apt `trusted=yes` / `AllowUnauthenticated`, dnf/zypper `gpgcheck=0` (dont `/usr/etc/zypp/zypp.conf`), pacman `SigLevel Never`/`Optional`, apk `allow-untrusted` → WARN |
| `crypto_policy.py` | **v0.24.0** — crypto-policies, la politique *appliquée* jugée (`state/current` avant `config`) : `LEGACY` → WARN ; module affaiblissant, politique datée ou inconnue, configurée ≠ appliquée, mécanisme absent → INFO |
| `world_writable.py` | **v0.24.0** (INFO, `--exhaustive` seulement) — `find -xdev` (GNU ou BusyBox) sur les systèmes de fichiers locaux sur disque : fichiers modifiables par tous, répertoires modifiables par tous sans sticky bit, fichiers sans propriétaire ; un chemin que les autres comptes ne peuvent pas traverser est signalé comme latent |

---

## Structure du projet

```
bob/
├── __init__.py
├── __main__.py          # Orchestrateur (~1489 lignes — coordination pure)
├── _atomic.py           # Écritures sûres face aux crashs (atomic_write) et lectures bornées (read_text_capped)
├── _fs.py               # strict_is_file/dir/symlink — un chemin refusé lève au lieu d'être lu comme absent
├── _i18n_safe.py        # Aides de sûreté i18n — motifs de repli partagés
├── _paths.py            # Résolution des chemins de données
├── _privilege.py        # privilege_prefix(), with_privilege() — sudo, sinon doas, dans les commandes imprimées (v0.25.0)
├── _python_support.py   # DEPRECATED_PYTHON, deprecation_for() — les versions de Python en cours d'abandon et jusqu'à quand (0.25.1)
├── _sandbox.py          # Exécuteur sandbox des plugins (v0.7.0 T3) — rlimits, liste d'imports autorisés, délai réel
├── _sysctl_apply.py     # Appliquer un réglage sysctl sans shell
├── _tty.py              # read_line() — lecteur de ligne mode raw avec Esc-pour-annuler, repli input()
├── _v0160_renames.py    # Renommages de clés de constat v0.16.0 — table partagée
├── _v090_renames.py     # Renommages de sections v0.9.0 — table partagée
├── _v100_subcheck_renames.py # Renommages de sous-checks v0.10.0 — table partagée + compatibilité ignore.yml
├── breakdown.py         # Moteur de décomposition de score — trace per-deduction complète pour --breakdown / -B
├── cis_refs.py          # Lookup référence CIS — get_cis_ref(), get_cis_code() avec lru_cache
├── cli.py               # AuditConfig + parse_args()
├── compare.py           # AuditBaseline (finding_keys) + AuditDelta (new/resolved keys) + rapport comparatif
├── completion.py        # Installeur d'autocomplétion bash — `bob --install-completion`
├── config.py            # UserConfig, EmailStore
├── correlation.py       # CorrelationRule + run_correlations() — 6 règles de risque composé
├── cron/                # CronEntry, logique wizard planification, build_script_content()
├── csv_output.py        # Formatter sortie CSV (--format csv)
├── display.py           # Helpers affichage terminal (display_result, print_audit_summary…)
├── domain_scores.py     # compute_domain_scores(), render_domain_scores() — attribution backup→health_resilience
├── explain.py           # run_explain(), normalize_key(), EXPLAIN_KEYS — 242 clés dans 62 préfixes
├── exposure.py          # Regroupement exposition ports — portée d'interface + niveau de risque
├── fixes.py             # Interface du mode fix (interactif + correction automatique)
├── formatter.py         # bob.formatter — rendu indépendant de la locale via Finding.template_vars (v0.4.1)
├── history.py           # Suivi historique de score — affichage sparkline pour --history
├── html_output.py       # build_html_output() — export HTML autonome (--html)
├── i18n.py              # t(key) avec notation pointée
├── ignore.py            # Liste d'ignore persistante par clé de constat (~/.config/bob/ignore.yml)
├── json_output.py       # Formatter sortie JSON (--json / --json-full) avec schema_version=3
├── manage_logs.py       # Interface --manage-logs, get_or_prompt_log_dir()
├── markdown_output.py   # Formatter sortie Markdown (--format markdown)
├── output.py            # Primitives terminal bas niveau
├── panorama.py          # build_panorama_rows()
├── platform.py          # machine(), modèle de Raspberry Pi lu dans le device tree, répertoire du firmware de démarrage (v0.17.0)
├── plugin_checks.py     # PluginCheck + load_plugin_checks()
├── profiles.py          # Chargeur de profil d'audit (server/workstation/desktop/container + profils utilisateur)
├── recurrence.py        # Suivi des constats récurrents — compteurs consécutifs
├── registry.py          # ServiceRegistry.load()
├── report.py            # AuditReport + NullReport
├── report_markdown.py   # MarkdownReport, email HTML
├── runner.py            # Moteur d'exécution d'audit — run_checks() avec closure _sec (57 sections filtrables + 10 always-on)
├── scoring.py           # ScoreEngine, CheckResult, Finding, Deduction
├── sysinfo.py           # collect_system_info(), detect_network_context(), get_user_home()
├── visibility.py        # VISIBILITY_KEYS — constats qui signifient que BOB n'a pas pu voir une partie de l'hôte
├── watch.py             # Mode --watch=N — relance l'audit toutes les N secondes
├── webhook.py           # build_generic_payload(), build_slack_payload(), send_webhook()
├── tui/                 # sous-package curses optionnel (v0.4.1) — ~30 écrans ; abrégé ici,
│   │                    #   carte complète des modules dans DOCUMENTS/SNAPSHOT.md
│   ├── __init__.py      # bob.tui — garde d'import, points d'entrée partagés
│   ├── _keys.py         # le contrat de touches que tout écran suit (pied + dispatch d'une seule déclaration)
│   ├── cron.py          # --install-cron / --manage-cron
│   ├── config.py        # le hub --manage-config (les écrans de fichiers par outil ; `e` éditer, `d` supprimer un drop-in)
│   └── ssh_keys.py      # l'entrée ssh : fichiers, vos clés, clés autorisées, clés de cet hôte, directives
├── checks/
│   ├── __init__.py
│   ├── _awall.py           # AwallStatus — awall installé, ses politiques activées
│   │                       #   (`awall list`), lu là où ni UFW ni firewalld ne tourne (0.26.0)
│   ├── _docker_daemon.py   # le dockerd système lu dans /proc, jamais interrogé :
│   │                       #   détenteurs du socket, actif / activé par socket,
│   │                       #   shims moby, dockerd sans root, autre containerd (0.35.0)
│   ├── _firewalld.py       # FirewalldStatus — état/zone/services via firewall-cmd,
│   │                       #   partagé par firewall, iptables_nftables, ports,
│   │                       #   ipv6 et services pour qu'un hôte firewalld ne soit
│   │                       #   pas lu comme « grand ouvert / UFW absent » (v0.20.2)
│   ├── _rootless_oci.py    # config.json OCI des conteneurs sans root, lu en root
│   │                       #   (cwd du shim, -b de conmon) sans suivre de lien,
│   │                       #   propriétaire vérifié ; leur forme, rien lancé (0.36.0)
│   ├── _run.py             # Helper subprocess _run() partagé + env locale C,
│   │                       #   run_result() — sortie ET code de retour, pour
│   │                       #   les appelants qui ne doivent pas lire « n'a pas
│   │                       #   pu tourner » comme « rien trouvé » (v0.15.2),
│   │                       #   unit_active_state() — l'état d'une unité, ou
│   │                       #   None si systemd n'a pas répondu (v0.15.2),
│   │                       #   path_exists() — Path.exists() relève EACCES ;
│   │                       #   un seul appel nu a perdu un audit (v0.15.2),
│   │                       #   split_ss_address() — grammaire unique de la
│   │                       #   colonne d'adresse `ss`, partagée par ports et
│   │                       #   network_context (v0.15.2),
│   │                       #   package_installed() — dpkg-query, rpm, pacman
│   │                       #   ou apk ; dpkg seul lisait tout service comme
│   │                       #   absent sur 4 distros sur 5 (v0.15.2),
│   │                       #   join_continuations(), strip_unit_glyph(),
│   │                       #   pipes_into_shell() — une seule copie par règle,
│   │                       #   config_drifted() — systemd répond à la seconde
│   │                       #   entière, st_mtime non ; quatre ms d'artefact
│   │                       #   muselaient une section entière (v0.17.1),
│   │                       #   append_once(), sysctl_fix_cmd() — un conseil
│   │                       #   applicable deux fois sans dégât, et un seul
│   │                       #   fichier par réglage (v0.17.1),
│   │                       #   ssh_unit() — l'unité est `ssh` sur Debian et
│   │                       #   `sshd` sur Arch, Fedora, RHEL, openSUSE ;
│   │                       #   aucun nom statique ne convient (v0.17.1)
│   ├── _ufw.py             # Grammaire `ufw status numbered`, partagée par ports,
│   │                       #   services, ipv6, ddns et firewall (v0.15.1)
│   ├── firewall.py         # FirewallStatus + check_firewall() + check_rules()
│   ├── firewall_stack.py   # FirewallStackSnapshot + check_firewall_stack()
│   ├── iptables_nftables.py # IptablesNftablesSnapshot + check_iptables_nftables() — audit pare-feu brut
│   ├── ipv6.py             # IPv6Snapshot + check_ipv6()
│   ├── network_context.py  # NetworkContextSnapshot + check_network_context()
│   ├── services.py         # ServiceSnapshot + check_services()
│   ├── services_state.py   # ServicesStateSnapshot + check_services_state()
│   ├── ports.py            # PortsSnapshot + check_ports()
│   ├── logs.py             # LogsSnapshot + check_logs()
│   ├── log_rotation.py     # LogRotationSnapshot + check_log_rotation()
│   ├── auth_log.py         # AuthLogSnapshot + check_auth_log() — analyse log de connexions SSH
│   ├── ddns.py             # DdnsSnapshot + check_ddns()
│   ├── docker.py           # DockerSnapshot + check_docker()
│   ├── docker_audit.py     # DockerAuditSnapshot + check_docker_audit() — durcissement daemon + conteneurs
│   ├── kubernetes.py       # KubernetesSnapshot + check_kubernetes() — droits des pods du nœud + accès anonyme au kubelet
│   ├── virtualization.py   # VirtSnapshot + check_virtualization()
│   ├── samba.py            # SambaSnapshot + check_samba() — SMBv1, signing, map-to-guest
│   ├── smtp.py             # SmtpSnapshot + check_smtp() — exposition MTA
│   ├── hardening.py        # HardeningSnapshot + check_hardening() — sysctl net.* / fs.*
│   ├── kernel_hardening.py # KernelHardeningSnapshot + check_kernel_hardening() — sysctl kernel.*
│   ├── kernel_modules.py   # KernelModulesSnapshot + check_kernel_modules() — modules risqués + mise à jour noyau apt
│   ├── mac_policy.py       # MacPolicySnapshot + check_mac_policy() — AppArmor / SELinux
│   ├── updates.py          # UpdatesSnapshot + check_updates() — mises à jour de sécurité par gestionnaire de paquets (apt, dnf, zypper) + cache apt obsolète
│   ├── ssh/                # SSHSnapshot + check_ssh() — package: _snapshot, _parsers, _directives, _subchecks
│   ├── file_perms.py       # FilePermsSnapshot + check_file_perms()
│   ├── suid_audit.py       # SuidSnapshot + check_suid_audit() — SUID/SGID avec whitelist
│   ├── user_accounts.py    # UserAccountsSnapshot + check_user_accounts()
│   ├── password_policy.py  # PasswordPolicySnapshot + check_password_policy()
│   ├── umask.py            # UmaskSnapshot + check_umask() — login.defs, common-session
│   ├── cron_audit.py       # CronAuditSnapshot + check_cron_audit()
│   ├── disk.py             # DiskSnapshot + check_disk() — SMART, partitions, NVMe
│   ├── backup.py           # BackupSnapshot + check_backup() — outils de sauvegarde : binaires, artefacts, tâches planifiées
│   ├── memory.py           # MemorySnapshot + check_memory() — usure SSD, swappiness
│   ├── desktop_apps.py     # DesktopAppsSnapshot + check_desktop_apps() — détection applis GUI
│   ├── ntp.py              # NtpSnapshot + check_ntp() — état synchronisation NTP
│   ├── auditd.py           # AuditdSnapshot + check_auditd() — Linux Audit Framework
│   ├── secure_boot.py      # SecureBootSnapshot + check_secure_boot() — état UEFI
│   ├── fail2ban.py         # Fail2banSnapshot + check_fail2ban() — service, jails, jail SSH
│   ├── clamav.py           # ClamAVSnapshot + check_clamav() — fraîcheur BDD, dernier scan, socket de clamd (v0.25.0)
│   ├── file_integrity.py   # FileIntegritySnapshot + check_file_integrity() — AIDE/Tripwire
│   ├── rootkit.py          # RootkitSnapshot + check_rootkit() — rkhunter/chkrootkit
│   ├── ssl_certs.py        # SslCertsSnapshot + check_ssl_certs() — expiration certs
│   ├── systemd_timers.py   # SystemdTimersSnapshot + check_systemd_timers() — sécurité des timers
│   ├── firmware.py         # FirmwareSnapshot + check_firmware() — fwupd + microcode
│   ├── systemd_hardening.py    # ServiceHardeningSnapshot + check_service_hardening() (v0.13.0)
│   ├── container_security.py   # ContainerSecuritySnapshot + check_container_security() (v0.13.0)
│   ├── socket_units.py         # SocketUnitsSnapshot + check_socket_units() (v0.13.1)
│   ├── cloud_context.py        # CloudContextSnapshot + check_cloud_context() (v0.13.1)
│   ├── raspberry_pi.py         # RaspberryPiSnapshot + check_raspberry_pi() — carte + creds partition de boot (v0.17.0)
│   ├── grub.py                 # GrubSnapshot + check_grub() — perms grub.cfg + mot de passe boot (v0.21.0)
│   ├── cups.py                 # CupsSnapshot + check_cups() — exposition du service d'impression (v0.21.0)
│   ├── mount_hardening.py      # MountHardeningSnapshot + check_mount_hardening() — nodev/nosuid/noexec (v0.21.0)
│   ├── core_dumps.py           # CoreDumpsSnapshot + check_core_dumps() — persistance des core dumps (v0.21.0)
│   ├── kexec_lockdown.py       # KexecLockdownSnapshot + check_kexec_lockdown() — kexec + lockdown (v0.21.0)
│   ├── faillock.py             # FaillockSnapshot + check_faillock() — verrouillage de compte PAM (v0.21.0)
│   ├── disk_encryption.py      # DiskEncryptionSnapshot + check_disk_encryption() — racine LUKS/dm-crypt (v0.21.0), données et swap au-delà de / (v0.25.0)
│   ├── polkit.py               # PolkitSnapshot + check_polkit() — règles polkit inscriptibles (v0.21.0)
│   ├── module_blacklist.py     # ModuleBlacklistSnapshot + check_module_blacklist() — modprobe.d blacklist (v0.22.0)
│   ├── dev_privileged.py       # DevPrivilegedSnapshot + check_dev_privileged() — nœuds /dev sensibles (v0.22.0)
│   ├── root_path.py            # RootPathSnapshot + check_root_path() — PATH configuré de root (v0.22.0)
│   ├── package_integrity.py    # PackageIntegritySnapshot + check_package_integrity() — --exhaustive (v0.23.0)
│   ├── file_capabilities.py    # FileCapabilitiesSnapshot + check_file_capabilities() — file capabilities (v0.24.0)
│   ├── cpu_security.py         # CpuSecuritySnapshot + check_cpu_security() — verdict noyau sur les vulnérabilités CPU (v0.24.0)
│   ├── package_authenticity.py # PackageAuthenticitySnapshot + check_package_authenticity() — options désactivant la signature (v0.24.0)
│   ├── crypto_policy.py        # CryptoPolicySnapshot + check_crypto_policy() — crypto-policies (v0.24.0)
│   └── world_writable.py       # WorldWritableSnapshot + check_world_writable() — --exhaustive (v0.24.0)
├── data/
│   ├── services.json            # Registre déclaratif des 39 services
│   ├── cis_refs.json            # Références CIS — 242 entrées {ref, code}
│   ├── profiles/                # Profils d'audit livrés : server, desktop, workstation, container (.conf)
│   ├── schemas/                 # Schémas JSON : entrée de service, liste de services, fichier plugin
│   └── bob.bash-completion  # Script d'autocomplétion bash
└── locales/
    ├── en.json          # Clés de traduction anglais
    └── fr.json          # Clés de traduction français

tests/                   # un fichier par module de check, gardes de release (test_v0XYZ_*.py) et registre des mutations (mutations.py) — une sélection :
├── helpers.py           # Utilitaires partagés : _t, levels, _has_finding, _get_finding, _deduction_keys…
├── test_check_rules.py
├── test_cli.py
├── test_compare.py
├── test_config.py
├── test_cron.py
├── test_ddns.py
├── test_degraded.py
├── test_docker.py
├── test_email_store_mgmt.py
├── test_firewall.py
├── test_firewall_stack.py
├── test_fixes.py
├── test_hardening.py
├── test_i18n.py
├── test_ipv6.py
├── test_logs.py
├── test_network_context.py
├── test_output.py
├── test_plugin_checks.py
├── test_ports.py
├── test_registry.py
├── test_report.py
├── test_scoring.py
├── test_services.py
├── test_sysinfo.py
├── test_virtualization.py
├── test_updates.py
├── test_explain.py
├── test_domain_scores.py
├── test_webhook.py
├── test_user_accounts.py
├── test_password_policy.py
├── test_display_explain_hint.py
├── test_disk.py
├── test_memory.py
├── test_desktop_apps.py
├── test_ntp.py
├── test_fail2ban.py
├── test_rootkit.py
├── test_exit_codes.py
├── test_ssl_certs.py
├── test_systemd_timers.py
├── test_firmware.py
├── test_html_output.py
├── test_correlation.py
├── test_exposure.py
├── test_recurrence.py
├── test_manage_logs.py
├── test_iptables_nftables.py
└── test_cis_refs.py

pyproject.toml                     # Config de build (setuptools, installation pip/pipx)
README.md / README_FR.md           # Documentation utilisateur (EN/FR)
CHANGELOG.md / CHANGELOG_FR.md     # Tableau des versions (EN/FR)
SECURITY.md / SECURITY_FR.md       # Modèle de menace et divulgation des vulnérabilités (EN/FR)
DOCUMENTS/                         # README_TECH, README_DEV (ce fichier), TUTORIAL, AUTOMATION, TESTING,
                                   #   CHANGELOG_FULL, CONVENTIONS, DOCTRINE, RASPBERRY_PI, CI, FIX_JOURNAL,
                                   #   DISTRO_MATRIX (EN et FR) ; SNAPSHOT (EN seulement : carte de travail du code)
man/                               # bob.1, bob.conf.5, bob-profile.5
debian/ · packaging/rpm/           # Paquet source Debian · spec RPM
scripts/                           # mutate.py (banc de mutations), lint_locales.py, regen_loc.py, gen_cis_benchmarks.py
ci/arm64_smoke.sh                  # passage arm64 du workflow Integration
```

---

## Lancer les tests

### Prérequis

```bash
python3 --version   # 3.10+ requis
```

BOB lui-même n'a aucune dépendance PyPI (stdlib uniquement). La suite demande `pytest` ; `jsonschema` est facultatif — sans lui, les tests de schéma sont sautés.

### Lancer tous les tests

```bash
cd bodyguard-of-bits
python3 -m pytest tests/ -v
```

### Lancer un module spécifique

```bash
python3 -m pytest tests/test_scoring.py -v
python3 -m pytest tests/test_logs.py -v
```

### Sans pytest

Impossible : la suite est écrite pour pytest (fonctions de test simples, fixtures, `parametrize`) — `python3 -m unittest tests/test_firewall.py` n'exécute aucun test.

### Résultats attendus

```
NNNNN passed in X.XXs
```

Tous les tests collectés passent (quelques-uns sont sautés quand un outil facultatif comme `jsonschema` est absent) ; `python3 -m pytest --collect-only -q | tail -n 1` donne le compte réel.

La logique des checks est testée sur des snapshots construits dans les fichiers de test : la suite se lance sans `sudo` et sans UFW. Quelques gardes lancent volontairement un vrai sous-processus : la collecte de pytest elle-même (`test_v0134_docs_accuracy.py`, `test_v0164_mutation_contract.py`), le linter des locales (`test_v082_items.py`) et `python3 -m bob` (`--help` et assimilés, par exemple `test_explain.py`).

---

## Ajouter un service

Tout se passe dans `bob/data/services.json`. Aucune modification de code Python n'est nécessaire pour les services avec détection standard.

### Structure d'une entrée service

```json
{
  "id": "mon_service",
  "label": "Mon Service",
  "packages": ["mon-service"],
  "services": ["mon-service"],
  "ports": ["1234/tcp"],
  "risk": "medium",
  "detection": {
    "binary": [],
    "snap": [],
    "config_files": []
  }
}
```

### Champs (tous obligatoires sauf `detection`)

| Champ | Type | Description |
|---|---|---|
| `id` | string | Identifiant unique, snake_case |
| `label` | string | Nom affiché à l'écran |
| `packages` | array | Noms de paquets à détecter (interrogés via dpkg, rpm, pacman ou apk) |
| `services` | array | Noms d'unités de service (systemd, ou OpenRC depuis v0.18.0) |
| `ports` | array | Ports par défaut — format `"numéro/proto"` |
| `risk` | string | `"critical"`, `"high"`, `"medium"`, `"low"` |
| `detection` | object | Facultatif — méthodes de détection alternatives (`binary`, `snap`, `config_files`) |

### Niveaux de risque

| Valeur | Signification | Effet |
|---|---|---|
| `critical` | Service très sensible | Contexte de risque affiché ; un port ouvert sur internet est une ALERT qui retire 2 points, 3 quand l'hôte a une IP publique ou un client DDNS actif |
| `high` | Service sensible | Comme `critical` : contexte de risque affiché ; ALERT, 2 points, 3 avec IP publique ou DDNS |
| `medium` | Service standard | Pas de contexte de risque ; un port ouvert sur internet est un WARN qui retire 1 point |
| `low` | Service interne | Pas de contexte de risque ; un port ouvert sur internet est un WARN qui retire 1 point |

### Détection par binaire ou snap

Pour les services sans paquet dpkg standard :

```json
"detection": {
  "binary": ["/usr/local/bin/mon-service"],
  "snap": ["mon-service-snap"],
  "config_files": []
}
```

### Port auto-détecté depuis la config

Si le service peut écouter sur un port configurable, nommer son fichier de configuration — BOB l'analyse dès qu'il est déclaré :

```json
"detection": {
  "config_files": ["/etc/mon-service/mon-service.conf"]
}
```

Le module `services.py` tentera d'extraire le port depuis les patterns courants (`port = 1234`, `listen = 1234`, etc.).

### Ajouter le contexte de risque (services critical/high uniquement)

Pour les services `critical` ou `high`, ajouter les clés dans les deux fichiers de locale.

La clé est construite depuis le label : minuscules, espaces → `_`, `/` → `_`, `(` et `)` supprimés.

Exemple pour `"label": "Mon Service (daemon)"` → clé `mon_service_daemon` :

Dans `locales/en.json` :
```json
"service_risk": {
  "mon_service_daemon": {
    "level": "HIGH",
    "exposure": "Description of the exposure vector",
    "threat": "Description of the potential threat"
  }
}
```

Dans `locales/fr.json` :
```json
"service_risk": {
  "mon_service_daemon": {
    "level": "ÉLEVÉ",
    "exposure": "Description du vecteur d'exposition",
    "threat": "Description de la menace potentielle"
  }
}
```

### Vérifier la parité des clés

Après toute modification des locales :

```bash
python3 -c "
import json
def keys(d, p=''):
    out = []
    for a, v in d.items():
        f = f'{p}.{a}' if p else a
        out += keys(v, f) if isinstance(v, dict) else [f]
    return out
en = keys(json.load(open('bob/locales/en.json')))
fr = keys(json.load(open('bob/locales/fr.json')))
print(f'EN keys: {len(en)}')
print(f'FR keys: {len(fr)}')
missing = set(en) - set(fr)
print(f'Missing in FR: {missing if missing else \"none\"}')
print(f'Same order: {en == fr}')
"
```

Résultat attendu — les deux fichiers ont les mêmes clés **dans le même ordre** :
```
EN keys: 6726
FR keys: 6726
Missing in FR: none
Same order: True
```

---

## Ajouter une langue

### 1. Créer le fichier de locale

```bash
cp bob/locales/en.json bob/locales/de.json
```

### 2. Traduire toutes les valeurs

Le fichier contient exactement 6726 clés organisées en sections (vérifié par le test de stricte parité `bob/locales/en.json` vs `fr.json`). Traduire toutes les valeurs en conservant les placeholders `{variable}` intacts.

Exemple :
```json
"ports.listening_count": "{count} listening port(s) detected on this system"
```
devient :
```json
"ports.listening_count": "{count} lauschende(r) Port(s) auf diesem System erkannt"
```

### 3. Déclarer la langue

Ajouter `"de"` à `SUPPORTED_LANGS` dans `bob/i18n.py` (actuellement `("en", "fr")`). Un code non déclaré retombe sur l'anglais, avec un avertissement.

### 4. Ajouter le flag CLI

Dans `bob/cli.py`, ajouter l'option dans `parse_args()` :

```python
elif arg in ("--german", "--deutsch"):
    config.lang = "de"
```

### 5. Vérifier la parité

```bash
python3 -c "
import json
def keys(d, p=''):
    k = set()
    for a,v in d.items():
        f = f'{p}.{a}' if p else a
        k |= keys(v,f) if isinstance(v,dict) else {f}
    return k
en = keys(json.load(open('bob/locales/en.json')))
de = keys(json.load(open('bob/locales/de.json')))
missing = en - de
print(f'Missing: {missing if missing else \"none\"}')
"
```

---

## Conventions de code

Déplacées dans **[CONVENTIONS_FR.md](CONVENTIONS_FR.md)** en v0.16.4, où
elles rejoignent la charte graphique — ce que veut dire une couleur, ce que
veut dire un symbole — qui n'avait jamais été écrite. Un document répond
« comment fait-on ici » ; celui-ci reste sur l'architecture.

## Flux d'exécution

```
main()
  │
  ├── parse_args()                 → AuditConfig
  ├── i18n.init(lang)              → chargement des locales
  ├── commandes autonomes (--version, --explain, --history, --manage-logs,
  │   cron, complétion, liste d'ignorés…) : exécutées ici, puis retour
  ├── ServiceRegistry.load()       → services.json + plugins utilisateur
  ├── UserConfig.load()            → ~/.config/bob/config.conf
  ├── AuditReport.open() / .null()
  ├── ScoreEngine(profile=active_profile)
  │
  ├── run_checks(config, t, engine, report, registry, network_context, …)   ← runner.py
  │     pour chaque section (57 filtrables + 10 toujours actives), via la closure _sec :
  │       ignorée quand le profil ou --check / --skip l'exclut
  │       snapshot = XxxSnapshot.from_system()     (skip_if peut écarter la section)
  │       result   = check_xxx(snapshot, t)
  │       engine.apply(result, section)            → surcharges du profil appliquées d'abord
  │       display_result(result, report, …)
  │       une exception dégrade cette seule section, jamais l'audit
  │
  ├── engine.finalize()                     → score final
  ├── set_posture_from_engine(engine, …)    → plancher du niveau de risque
  ├── update_recurrence() → save_recurrence()
  ├── run_correlations(engine, t)           ← correlation.py
  ├── send_webhook(…)                       si configuré (pas avec --offline)
  ├── save_baseline(…)                      ← compare.py
  ├── print_audit_summary(engine, …)        ← display.py
  ├── render_domain_scores(…)               ← domain_scores.py
  ├── display_delta(compute_delta(…))       ← compare.py
  ├── build_risk_context_entries(…)         ← display.py
  ├── report.close()
  └── save_score(…)                         ← history.py
```

---

## Système de scoring

### Calcul du score

Le score démarre à 10/10. Chaque `Deduction` soustrait des points. Après l'exécution de toutes les vérifications, le score global est remplacé par la moyenne des scores des domaines actifs, plafonnée à 9 dès qu'une déduction a été appliquée (F1 de la v0.12.0 : 10/10 reste réservé à un audit sans rien à corriger).

```python
engine = ScoreEngine(profile=active_profile)   # v0.14.0 : l'engine porte le profil
engine.apply(check_result)              # applique les overrides du profil, puis constats, déductions et plafonds
                                        # (un check plafonne le score avec result.set_cap(maximum=3,
                                        #  reason=..., key="firewall.inactive") ; apply le transmet
                                        #  à engine.cap(maximum, reason, key))
engine.finalize()                       # applique le plafond, clamp à [0, 10]
apply_domain_score_override(engine)     # score global = moyenne des domaines actifs, plafonnée à 9
                                        # si une déduction a été appliquée — DOIT suivre finalize()

score = engine.score         # int 0–10 — domain-averaged si override défini
level = engine.level         # RiskLevel.LOW / MEDIUM / HIGH / CRITICAL
raw   = engine._raw_score    # score brut pré-override (débogage uniquement)
```

**Contrat orchestrateur :** `apply_domain_score_override(engine)` depuis `bob.domain_scores` doit être appelé après `engine.finalize()`. Avant cet appel, `engine.score` retourne le score brut basé sur les déductions. Ne pas appeler `engine.set_global_score()` directement.

**Ensemble des domaines actifs :** un domaine compte comme « actif » dans la moyenne globale dès qu'un check de ce domaine émet un constat `OK`, `WARN` ou `ALERT` (ou une déduction avec une clé). Les constats `INFO` seuls (observations purement consultatives) ne promeuvent pas un domaine à eux seuls — ils sont explicitement exclus pour que les domaines avec uniquement des notices informatives restent cachés. L'inclusion du `OK` est le correctif v0.4.6 (Bug 2) : avant lui, un domaine qui passait clean après remédiation (seul `updates.ok` subsistant après `apt upgrade`) sortait du set actif et le score global *baissait* malgré un système strictement plus sécurisé.

**Pondération égale des domaines :** tous les domaines actifs contribuent également à la moyenne globale — il n'y a pas de pondération par domaine. Une machine où seul SSH est dégradé et tous les autres domaines sont à 10/10 bénéficie de la dilution ; une machine avec les six domaines actifs accorde le même poids au pare-feu qu'à la santé & résilience. C'est un choix de conception intentionnel maintenu à travers la v0.4.x.

**`ScoreCap.key` :** les plafonds portent un champ `key` propagé à leur déduction synthétique de breakdown, permettant l'attribution au domaine pour les déductions déclenchées par un plafond.

### Contexte réseau

Le contexte `"public"` (une IP directement accessible sur internet) et `"ddns"` (un client DDNS actif qui expose un port sans restriction) pèsent plus lourd : un service à risque élevé ou critique exposé à internet retire 3 points au lieu de 2, un port ouvert non couvert 2 au lieu de 1. Le check lit le contexte et choisit les points :

```python
result.add_deduction(reason="...", points=2, context="public")
```

### Niveaux de risque

| Score | Niveau |
|---|---|
| 8–10 | FAIBLE |
| 5–7 | MOYEN |
| 3–4 | ÉLEVÉ |
| 0–2 | CRITIQUE |

---

## Internationalisation

### Accès aux traductions

```python
from bob.i18n import t

# Clé simple
t("firewall.active")
# → "Le pare-feu UFW est actif"

# Clé avec variable
t("ports.listening_count", count=17)
# → "17 port(s) en écoute détecté(s) sur ce système"
```

### Clé manquante

Si une clé n'existe pas, `t()` retourne `"[clé.manquante]"` — jamais une exception. Cela facilite le développement incrémental.

### Localisation des fichiers de données

Les fichiers de locale et `services.json` sont lus depuis les répertoires `locales/` et `data/` relatifs au module Python (`Path(__file__).parent`). Cela fonctionne en développement comme avec pipx (qui inclut les fichiers de données dans l'environnement isolé).

`$BOB_SHARE` peut pointer vers un répertoire de données partagé (ex. `/usr/local/share/bob/`) pour les installs via paquet système. Si défini sur un répertoire absolu existant, il prend la priorité sur le chemin embarqué ; sinon BOB retombe sur les `locales/` et `data/` relatifs au paquet. La résolution est dans `bob/_paths.py` (strict — un chemin manquant, relatif ou non sûr est ignoré avec un warning). Non utilisé avec pipx.

```python
# bob/_paths.py — résolution du share-dir
share = os.environ.get("BOB_SHARE", "").strip()
if share:
    resolved = Path(share).resolve(strict=True)   # ignoré si manquant / non absolu
    # → resolved / "locales", resolved / "data"
```

> L'alias legacy `UFW_AUDIT_SHARE` a été déprécié en v0.5.4 et **supprimé** en v0.6.0 — utiliser `BOB_SHARE`.

---

## Variables d'environnement

| Variable | Effet |
|---|---|
| `BOB_SHARE` | Répertoire des données partagées (locales, services.json) — prioritaire sur le chemin embarqué si défini sur un répertoire absolu existant ; non utilisé avec pipx. (Legacy `UFW_AUDIT_SHARE` : déprécié en v0.5.4, supprimé en v0.6.0.) |
| `SUDO_USER`, `DOAS_USER` | Utilisateur réel sous sudo ou (0.25.1) doas — utilisé pour le chemin de config et le rapport |
| `NO_COLOR` | Désactive les couleurs ANSI (standard) |
| `FORCE_COLOR` | Force la couleur même quand stdout n'est pas un terminal (v0.14.0) |
| `BOB_DEBUG` | Traceback complet sur une erreur interne, et un gestionnaire de journalisation qui rend visibles les avertissements du `logger` de BOB (une entrée de plugin ignorée, par exemple) |
| `BOB_WEBHOOK_ALLOW_INSECURE` | `1` autorise une URL de webhook en `http://` simple (webhooks en HTTPS seulement depuis v0.7.1) |


---

© 2026 Cédric Clauzel
