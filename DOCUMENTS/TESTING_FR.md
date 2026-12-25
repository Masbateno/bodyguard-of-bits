*[Read in English](TESTING.md)*

# BOB — Plan de tests et historique de versions

Deux parties complémentaires :

- **Historique des tests unitaires** (table par version, plus sections détaillées pour les premières releases) — chaque release liste les tests ajoutés, supprimés ou corrigés, avec la plateforme et le compteur de tests de l'époque. C'est la trace d'audit de la croissance de la suite, de v0.1.0 (4200 tests) à la release courante (plus de 34 000). Les releases contract-preserving (comme les splits `ssh.py` / `cron.py` de v0.6.0 et le sunset UFW_AUDIT_SHARE) ajoutent zéro delta test ; les campagnes deep-audit et field-test sur vrai matériel expliquent l'essentiel de la croissance.
- **Plan de régression UFW manuel** (Catégories A–E en bas) — règles UFW délibérément dangereuses et le comportement BOB attendu pour chacune. Utilisé pour valider la détection + remédiation sur de vrais systèmes.

---

## Historique des tests unitaires

| Version | Tests | Notes |
|---------|-------|-------|
| 0.59.0 | 35554 | **Mineure — nftables et ufw gérés dans `--manage-config`, appliqués à chaud sous un repli armé d'abord ; sauter d'un constat vers son correctif ; restaurer un fichier géré vers l'original.** **Pare-feu B-126** : `test_v0590_ruleset_rollback.py` — `config_rollback` capture/restaure un jeu de règles nftables/iptables/ip6tables vivant et un état on/off d'ufw (listes fermées de backends/énumérations), armé sur un minuteur survivant à la session. `test_v0590_nftables_knowledge.py`/`_assist.py`/`_config.py`/`_screen.py` — le catalogue fermé de cinq règles, le générateur texte pur, le formulaire de règles, l'édition de fichier vérifiée par `nft -c -f`. `test_v0590_nftables_apply.py` — chargement à chaud `nft -f` sous le repli du jeu de règles, refusé quand firewalld est actif ou que le jeu de règles est géré par iptables-nft (marqueur ou table iptables standard en `ip`/`ip6` ; une table native à nom personnalisé épargnée). `test_v0590_ufw_knowledge.py`/`_screen.py`/`_switch.py` — ufw outil de commandes (pas de fichiers), état servi par root, l'interrupteur enable/disable et l'apply deny-incoming/logging sous le repli armé avec SSH autorisé d'abord et le revert lu côté root. **Pont B-124** : `test_v0590_edit_bridge.py` — `edit_targets()` associe 55 clés de constat à une cible d'édition sur ssh, samba, cups, kernel et nftables ; grub écarté. **Dérive B-125** : `test_v0590_package_origin.py`/`_pristine_copy.py`/`_origin_restore.py`/`_origin_screen.py` — détection de dérive hors-ligne (`dpkg --verify`/`rpm -Vf`), la cascade original (arbre factory, `/usr/etc`, cache apt, indisponible), et la restauration gardée. **Correctifs** : le minuteur de lecture du plus ancien témoin (B-122) et la journalisation de l'éviction avant l'unlink (B-120). Mutations 4073 → **4163**, toutes tuées (90 nouvelles : b126 66, b124 13, b125 8, b120 2, b122 1). |
| 0.58.0 | 34991 | **Mineure — supprimer des drop-ins de configuration et des clés SSH (du compte et de l'hôte) depuis les assistants, une copie restaurable gardée d'abord.** `test_v0580_delete_source.py` : drop-ins de configuration — `_deletable_file` ne propose qu'un drop-in que BOB liste (apt `sources.list.d` `*.list`/`*.sources`, ssh `sshd_config.d`/`ssh_config.d` `*.conf`), jamais un fichier principal, jamais un fichier du compte appelant ; `remove_config_file` écrit une copie restaurable **avant** l'unlink, passe par les gardes full-sudo et `safe_path`, et `_unlink_file` délie la feuille par le descripteur de son répertoire parent, sans suivre de lien symbolique ; les écrans des fichiers de configuration et des sources APT ne proposent `d` que pour une entrée supprimable et confirment d'abord. `test_v0580_delete_ssh_key.py` : clés — `ssh_keys.delete()` garde une copie de chaque fichier (y compris `-cert.pub`) avant tout unlink, refuse une clé sans fichier sur disque (`nothing_to_delete`), délie par le descripteur du dossier, et la confirmation nomme ce qui utilise encore la clé ; l'écran des clés d'hôte supprime les `ssh_host_*` en groupe sous les gardes full-sudo et `safe_path` et ne propose que des clés supprimables. Mutations 4042 → **4073**, toutes tuées (31 nouvelles pour les chemins de suppression : deletabilité 5, suppression de drop-in de configuration 10, vos clés 8, clés d'hôte 8). |
| 0.57.0 | 34824 | **Mineure — aiguillage du premier audit, cadrage du score, et un profil AppArmor livré pour l'audit programmé.** `test_v0570_first_run_hint.py` : **B-119** — `history.is_first_run()` n'est vrai que si ni `history.jsonl` ni `last_baseline.json` n'existe (une lecture refusée de l'un, chemin présent, n'est pas un premier audit), l'indice atténué ne s'affiche que si `first_run` et hors `--quiet`, et la clé `summary.first_run_hint` est EN↔FR. `test_v0570_score_framing.py` : **B-115** — la ligne « détection à 10/10 » ne s'affiche que pour `domain == "detection"` à `MAX_SCORE` avec une clé qui résout (`domain_scores.detection_coverage_note`), et le pointeur de périmètre s'affiche sous le cadre du score (son index avant la ligne « propre », avant `context_disclaimer`). `test_v0570_apparmor_unit.py` : **B-055 C** — `AppArmorProfile=-bob-audit` est dans `HARDENING` et best-effort (`-` de tête), et le profil livré `bob/data/apparmor/bob-audit` existe, est `flags=(complain)`, nomme `profile bob-audit`, et est empaqueté (`pyproject` `data/apparmor/*`). Mutations 4036 → **4042**, toutes tuées (`b119` 2, `b115` 2, `b055c` 2). |
| 0.56.1 | 34776 | **Correctif — trois défauts relevés par la passe terrain multiboot de la 0.56.0 (Mint, Fedora, openSUSE, Alpine).** `test_v0561_stress_fixes.py` : **B-116** — un `<Location>` CUPS dont la directive `Allow`/`Deny`/`Order`/`Require`/`Satisfy` est séparée par une tabulation est lu comme s'il l'était par un espace (`Allow⇥from all` → ouvert, `Require⇥all granted` → ouvert, `Deny⇥from all` pas un faux octroi, `_allow_token` retirant `from` à travers une tabulation, un `Allow` nu ne plantant pas) ; **B-117** — `selinuxfs` est dans `_PSEUDO_FS_TYPES`, `world_writable._skipped("selinuxfs")`, et un montage `selinuxfs` injecté laisse `/sys/fs/selinux` hors des racines locales ; **B-118** — un `permit nopass` dans un drop-in `/etc/doas.d/*.conf` est signalé et nomme son fichier d'origine, `doas.conf` toujours lu, un `doas.d` illisible est un angle mort (`readable` False). `tests/conftest.py` : une fixture autouse pointe `_DOAS_CONF`/`_DOAS_D` vers des chemins vides par test pour qu'aucun test ne lise les règles doas de l'hôte. Mutations 4031 → **4036**, toutes tuées (`b116` 2, `world_writable/selinuxfs-swept` 1, `file_perms/doas-d-not-read` 1 ; l'ancienne ancre `doas-nopass-not-flagged` repointée sur l'indentation de la boucle des drop-in). |
| 0.56.0 | 34743 | **BREAKING (score) — un <Location> CUPS ouvert à tous sur un cupsd en réseau est signalé ; l'init d'équipe réservée au sudo complet.** `test_v0510_cups_knowledge.py` : `_grant_of` lu bloc par bloc — `Require all granted` ouvert seulement sans authentification obligatoire, le classique `Order allow,deny` (Allow all et aucun Deny) et `deny,allow` (rien de refusé) ouverts, un `Deny` partiel dans l'un ou l'autre ordre et un `AuthType` sous le `Satisfy all` par défaut lus `unknown`, `Satisfy any` levant la garde d'auth, une portée `<Limit>` `unknown`. `test_v0210_cups_service.py` : bout en bout — un `<Location>` ouvert sur un cupsd en réseau WARN et déduit (`cups.location_open_exposed`), localhost seul une INFO (`cups.location_open_local`), `Satisfy any`+`AuthType Basic` atteignant le constat, `AuthType Basic` seul non. `test_v0430_team.py` : `bob --team init` refusé sauf si `full_sudo is True` (`None` et `False` refusés, la raison `init_not_full_sudo`), une session root directe amorçant sans lecture des règles sudo ; l'assistant et les écrans d'équipe passés en full sudo. `test_v0440_plugin_links.py` : le parent et le worker lisent le greffon par un seul descripteur durci, le worker refusant des octets dont le SHA-256 diffère (`not_run_replaced`), les deux refusant un fichier de plus de 64 Ko (`too_big`), la borne gardée égale à celle de l'inventaire. `test_v0450_collector.py` : un préfixe de réponse surdimensionné arrête le service sans lire le corps. `test_v0510_kernel_config.py`, `test_v0510_grub.py` : le marqueur uniforme `takes_effect_reboot`/`takes_effect_initramfs`. Mutations 4013 → **4031**, toutes tuées (`b112` 7, `c01` 2, `b114` 2, `t03` 2, `b113` 2, `b068` 1, `c02` 1, `s05` 1 ; une repointe une ancienne ancre CUPS). |
| 0.55.0 | 34631 | **Mineure — sudo bob : les lectures et écritures root des écrans de configuration exigent un sudo complet ; la chute de l'enfant fermée au traçage.** `test_v0550_screen_write_full_sudo.py` et `test_v0550_screen_read_full_sudo.py` : les écritures root des écrans (début d'édition, restauration) et les lectures root (`root_text`, `root_copies`, `root_copy_text`, `root_compare`) refusent sauf si `team.full_sudo` du compte que root mesure vaut `True`, la garde avant le périmètre d'équipe, une connexion root directe non touchée ; `None` (règles illisibles) dit `sudo_rules_unreadable`, `False` dit `needs_full_sudo`, les deux textes diffèrent. `test_v0550_safe_writes.py` : `_atomic.write_all` boucle sur les écritures courtes, zéro octet avec des octets restants une `OSError`, une vraie écriture courte via `_install`, un xattr présent mais non remis arrête l'installation (original gardé), un xattr absent pas une erreur, un fichier remplacé avant le `rename` non écrasé, un fichier inchangé installé. `test_v0550_drop_untraceable.py` : `become` garde l'uid sauvegardé root pendant qu'il efface le drapeau de dump puis l'abandonne, ids et drapeau vérifiés ou sortie 3/97. `test_v0550_choice_hint_colour.py` : l'aide des écrans de choix dessinée dans `CONTEXT_INFO` (normal sans couleurs), F7 parcouru EN/FR, un balayage AST des trois aides, aucune ne portant ⚠/✖, renvoyées à la ligne à 80 colonnes. `test_v0550_no_shipped_mac_profile.py` : aucun texte de BOB n'annonce de profil AppArmor livré. 25 mutations (`b104/…` 7, `b105/…` 6, `b110/…` 4, `b107/…` et `b108/…` 3 chacune, `b109/…` et `b111/…` 1 chacune) ; de plus anciennes ancres déplacées avec le code. |
| 0.54.0 | 34463 | **Mineure — sudo bob : root ne fait plus confiance aux fichiers de l'appelant (réglages, greffons, liens) ; scheduled_run ; profils dans F7.** `test_v0540_root_reads_nothing.py` : root ne charge ni les réglages ni le `services.d` du compte avant le dédoublement ; greffons envoyés comme données, dépouillés d'un binaire désigné par son chemin et des `config_files`, plafonnés, identifiants invalides ou en double écartés, la ligne INFO ; root n'ouvre un fichier des dossiers BOB du compte que sans lien, ordinaire, à un seul nom, au compte ou à root, dans le dossier personnel (lien symbolique, lien physique, parent en lien, FIFO, propriétaire), cinq chemins de la ligne de commande le refusant ; l'enfant non vidable juste après avoir quitté root, un `prctl` refusé étant une erreur. `test_v0540_root_commands.py` : `--install-completion` ne fait aucun lien en root, son enfant ne reçoit aucune opération, la commande passe par le propre sudo du compte, demandée d'abord, relue, jamais par-dessus un programme, le journal d'administration à root ; le carnet d'adresses et `--reset-baseline` refusent un fichier ou dossier en lien, un parent en lien, un autre propriétaire ; le libellé d'un greffon sans traduction affiché tel qu'écrit. `test_v0540_scheduled_run.py` : les trois valeurs de la clé dans le JSON, le webhook générique et la ligne de Slack, et leur câblage. `test_v0540_audit_profiles.py` : profils personnels proposés, marqués, masquant un profil intégré, dossier dit, dossier illisible, mauvais noms comptés. 78 mutations ; trois ancres plus anciennes déplacées avec le code. |
| 0.53.1 | 34069 | **Patch — une règle sudo pour un autre compte ou un deny doas tardif n'ouvre plus le périmètre ; commande polkit citée.** `test_v0531_privileged_review.py` : seul un `ALL` lancé en root est un sudo complet (`(postgres) ALL`, `(: wheel) ALL`, `(ALL, !root) ALL` limités ; `(toor) ALL`, `(#0) ALL` complets ; un alias ou un groupe de comptes impossible à dire) ; doas applique la dernière règle qui correspond, `deny` compris, une règle à `cmd` ne changeant rien, `setenv { … }` non pris pour l'identité ; le compte d'un événement d'équipe et celui dont root lit les règles sont la mesure de root, quoi qu'envoie le côté appelant, qui envoie toujours ses arguments par leur nom ; la commande polkit citée (un seul argument pour le lanceur de BOB) et aucune pour un fichier `.rules` ou `.pkla` qui, suivi, n'est pas un fichier. 16 mutations ; trois ancres des mutations du périmètre de la 0.45.0 déplacées avec le code. |
| 0.53.0 | 33965 | **BREAKING (audits programmés, ligne de commande) — les audits programmés sous `bob-audit`, en minuteur systemd durci.** `test_v0530_audit_account.py` : le compte convient ou est refusé avec la raison, seule une exécution programmée en root sans compte derrière devient le compte, les commandes de création (sans dossier, puis le dossier 0700 ; jamais un shell de connexion), les réglages de root copiés seulement s'ils existent, chaque chemin recalé avant la lecture d'un réglage, l'enfant servi en collectes et rien d'autre. `test_v0530_install_cron_account.py` : `--install-cron` dit le compte, montre les commandes par le sudo ou le doas de la personne, le premier échec arrêtant la suite, relit le compte (un code 0 ne prouve rien), en texte et sur faux écrans ; un script écrit avant la 0.53.0 dit en root. `test_v0530_team_summary_account.py` : le résumé préparé par root et remis à sendmail par le compte, un rapport par courriel du plan de root, les courriels non rapportés écrits comme tels, le repli en root dit, un ancien minuteur signalé avec sa commande. `test_v0530_cron_report_path.py` : le script lancé par `/bin/sh` avec un `bob` de substitution, l'audit qui envoie son propre rapport une fois son code de sortie connu. `test_v0530_cron_timers.py` : cron vers `OnCalendar`, les unités, leurs directives mesurées et les quatorze capacités, ce qui reste en cron, le déplacement (la ligne cron en dernier, le minuteur repris quand elle reste, les deux dits actifs si cela échoue aussi), l'unité d'équipe, l'unité propre de l'audit laissée de côté, les 120 s de systemctl. `test_v0530_cli_standalone.py` : les actions autonomes refusées ensemble et avec ce que seul un audit lit ; toute action que `__main__` sert avant un audit dans le groupe. `test_v0530_report_unique.py` : deux rapports dans la même seconde font deux fichiers, aucun tronqué. `test_v0530_webhook_redirect.py` : un serveur local qui répond de 301 à 308, aucune redirection suivie, la destination dite par schéma, hôte et port seulement. `test_v0530_auth_log_iso.py` : connexions et échecs RFC 3339 comptés, les deux horodatages dans un même texte, l'avertissement de force brute, l'empan sur les dates ISO, un changement d'année. `test_v0530_ssh_kb_access.py` : les neuf directives et leurs affirmations mesurées. `test_v0530_debian_package.py` : un seul paquet, aucune liste de fichiers qui nomme un paquet non construit, pybuild, les dépendances de construction, la tâche de CI ; `test_v0164_debian_changelog.py` : chaque entrée datée après la précédente. `test_v0520_host_summary.py` : « non lu » pour une table de routes, des tables de sockets et la taille d'un disque, un fichier de plus de 8 Mio dit, pas d'IPv6 n'est pas une lecture ratée. |
| 0.52.0 | 32510 | **Mineure — OpenRC sur F8 ; un récapitulatif de l'hôte à côté du menu de `--bob-tui` ; `--target` demande un audit complet.** `test_v0520_target_scope.py` : `--target` refusé avec `--check` ou `--skip` et accepté seul ou avec `--profile` ; le `scope` du JSON sur un audit complet, un `--check`, un `--skip`, un préfixe (`kernel`), une section toujours lue (`ports`) et une qui est aussi un préfixe (`firewall`) ; l'avertissement de `--skip` qui nomme ce qu'il retire ; le `partial` du baseline écrit, relu, inconnu quand il manque. `test_v0520_openrc.py` : la liste, les vues, la fiche et les commandes d'OpenRC sur faux écrans par doas, activer dans `default`, désactiver de chaque runlevel, `sysinit`/`boot` averti, le filet armé avant l'arrêt de sshd, gardé seulement une fois son jeton trouvé, un filet déjà parti, un filet qui ne peut être armé (rien d'arrêté), un arrêt qui échoue (le filet dit toujours armé). `test_v0520_services_loading.py` : l'écran de chargement lu au moment où chaque commande tourne. `test_v0520_host_summary.py` : les analyseurs du récapitulatif, les quatre blocs sur un faux hôte et une fausse Alpine, « non lu » avec la raison, les valeurs alignées et reprises, deux colonnes ou empilé, Tab, `r`, `l`, le dernier audit d'un autre hôte ou limité, aucun test qui lise la machine. `test_v0520_mutation_shards.py` : `--shard K/N` et la matrice de la CI. |
| 0.51.0 | 32134 | **Mineure — les services sur F8 ; CUPS, le noyau et GRUB dans `--manage-config` ; les droits de l'équipe pour tous d'un coup.** `test_v0510_services.py` : `--manage-services` et F8 sur faux écrans — les trois vues et votre propre sélection, la fiche d'un service et ses boutons (Entrée saute celui qui ne peut pas agir), chaque commande montrée, demandée, lancée par sudo ou doas et son effet relu par root, le minuteur armé avant l'arrêt de ssh ou du réseau et l'arrêt gardé, annulé ou laissé au minuteur, un pare-feu ou un gestionnaire d'affichage demandé à part. `test_v0510_cups_knowledge.py`, `test_v0510_cups_config.py`, `test_v0510_cups_screens.py` : les directives lues comme cupsd les lit (le niveau supérieur, la dernière ligne, chaque Listen et Port), la modification vérifiée par `cupsd -t` sur une copie, le redémarrage lancé seulement sur `y`. `test_v0510_kernel_config.py` : les réglages sysctl maintenant et au démarrage dans l'ordre de systemd-sysctl, le fichier de BOB écrit puis `sysctl --system` proposé et les valeurs mesurées à nouveau, un fichier lu après ou une ligne de `/etc/sysctl.conf` dits avant l'écriture et après (lié ou non, illisible) ; les modules à côté de leur état, le fichier modprobe.d de BOB vérifié par `modprobe -C`, ce qu'une telle ligne n'atteint pas dit. `test_v0510_kernels.py` : les noyaux installés, jamais celui en marche retiré ni aucun avant que le plus récent ait démarré, la simulation d'apt refusant un retrait qui emporte un autre paquet. `test_v0510_grub.py` : les fichiers de GRUB lus comme sh les lit, jamais exécutés (une valeur que le shell tient laissée à `e`, un bloc sur une ligne), les réglages et la ligne de commande du noyau, l'empreinte du mot de passe dans le script 0700 de BOB, son retrait, grub.cfg refait seulement une fois confirmé. `test_v0510_all_rows.py`, `test_v0510_team_split_all.py` : la ligne « Tous les utilisateurs » et la grille des blocs-notes ; tous les attributs donnés sous `sudo` sans l'erreur fatale. `test_v0510_line_marks.py` : la liste de `i` marque les lignes qu'un constat nomme. |
| 0.50.0 | 31218 | **Mineure — Bash, APT, Samba dans `--manage-config` ; des comptes créés depuis BOB ; un bloc-notes secret sur pass ; valeurs aux couleurs de l'audit.** `test_v0500_bash_knowledge.py`, `test_v0500_apt_knowledge.py`, `test_v0500_samba_knowledge.py` : les mesures — la trace de bash lue pour les fichiers dans l'ordre et la ligne qui a posé chaque valeur, un fichier de démarrage qui termine ou bloque le shell ; les fichiers d'apt dans son ordre, `apt-config dump` lu, un fichier que le compte ne peut pas lire dit non lu ; la réponse de testparm, un include lu sur place, un include illisible nommé ; aucune ligne = la valeur propre de l'outil, jamais un désaccord. `test_v0500_bash_assist.py`, `test_v0500_apt_assist.py`, `test_v0500_samba_assist.py` : les modifications assistées — une valeur tapée vérifiée, changée sur sa ligne seulement quand cette ligne est seule et que rien de lu après ne la repose, toute autre ligne gardée, les fichiers de BOB créés avec leur en-tête, ce que BOB écrit accepté par bash, apt ou testparm. `test_v0500_bash_root_side.py` : root crée le fichier de BOB en 0644, jamais par-dessus un objet apparu à son chemin, ne rend l'ancien texte que dans un fichier écrit dans cette session. `test_v0500_bash_screens.py`, `test_v0500_apt_screens.py`, `test_v0500_samba_screens.py` : les écrans sur faux écrans — le menu, chaque réglage à côté de sa valeur mesurée, la fiche (doc puis mesuré), la modification puis la nouvelle mesure, un outil qui ne lit plus ses fichiers rendant l'ancien texte, les mots nouveaux demandés avant de garder le changement ; les épinglages qui l'emportent sur celui ajouté ; le rechargement de smbd lancé seulement sur `y`. `test_v0500_account_create.py` : les règles de nom d'useradd et de busybox, le mode du dossier personnel, chaque accès (mot de passe par passwd, clé, aucun), les commandes montrées puis lancées par sudo ou doas. `test_v0500_secret.py` : les lignes de clé de la déclaration, les détenteurs, les ACL du magasin, ce qui est journalisé (une action, jamais un secret), une entrée montrée au terminal puis effacée. `test_v0500_columns.py`, `test_v0500_tool_colour.py` : les valeurs en colonnes, le verdict de l'audit pour couleur, outils et distributions en bleu. `test_v0500_pick.py` : les listes qui remplacent la saisie, Échap sur ce qu'une liste a ouvert revenant à la liste, la ligne relue. `test_v0500_ssh_kb_measured.py` : chaque texte SSH corrigé dit ce qui a été mesuré, pas plus. `test_v0430_journal_tones.py` : deux gardes rendues vivantes — une ligne de journal coupée essayée à chaque largeur de 80 à 199, le remplissage du mot d'action vérifié dans le texte propre de chaque événement. |
| 0.49.0 | 29385 | **Mineure — des audits lancés depuis `--bob-tui`, leurs correctifs choisis là ; les commandes que BOB propose se lancent sur demande, ou disent pourquoi pas.** `test_v0490_audit_screen.py` : F7 sur faux écrans — l'entrée et `--bob-tui=audit`, les choix qui passent dans la commande (profil, sections, `--exhaustive`, langue de l'audit), la commande montrée entière puis lancée par `x` et `y`, refusée sans sudo ni doas, le terminal rendu et Entrée pour revenir, le rapport ouvert ; les correctifs en trois groupes, cochés ou sous le curseur, appliqués sur un audit refait, chacun demandé ; `--fix-only` (clés de constat, sans repli, sans préfixe, une clé plus trouvée dite) ; l'état écrit à côté d'un rapport, chaque correctif avec sa clé et son genre ; le correctif et la commande du curseur en vue en 80×24. `test_v0490_run_commands.py` : `plan()` — étapes aux seuls `&&`, chaque refus et sa raison, ce que les guillemets gardent lancé tel qu'écrit ; `--fix-only` en étapes — chacune demandée et journalisée, comptées pour un correctif, une étape non appliquée arrêtant les suivantes (les siennes, jamais celles d'un autre correctif), jamais sous `-y` ; les lectures lancées par sudo ou doas, montrées avec leurs guillemets, arrêtées à la première qui échoue. `test_v0490_plan_vs_bash.py` : 87 commandes face au vrai bash — 49 lancées comme bash les lance, 38 refusées avec leur raison, aucune ne diffère. `test_v0490_key_labels.py`, `test_v0490_key_table.py`, `test_v0490_space_marks.py` : des étiquettes qui nomment leur objet, le tableau encadré des touches (toutes les touches annoncées, largeurs de 60 à 160, deux langues), ✔ sur les lignes cochées. `test_v0320_mutate_keeps_mode.py` : un stash par arbre, un second passage sur un arbre refusé. |
| 0.48.0 | 28710 | **Mineure — SSH dans `--manage-config` : chaque directive à côté de ce que l'hôte applique ; modifications assistées, retour arrière minuté.** `test_v0480_ssh_knowledge.py` : la base (62 directives, textes dans les deux langues), défauts et valeurs appliquées tirés de `sshd -T`/`ssh -G` simulés (un refus dit, un défaut relevé dit relevé), lignes dans l'ordre de lecture avec leurs verdicts (la première gagne, s'additionne, blocs Match, Include). `test_v0480_ssh_knowledge_screen.py` : le panneau et `i` sur de faux écrans. `test_v0480_ssh_assist.py` : le moteur pur — lignes inconnues gardées, nouvelle directive avant le premier Match, une ligne par valeur, valeurs vérifiées, ce qui gagne, les risques pour l'accès (refusé / demandé). `test_v0480_ssh_assist_screen.py` : les formulaires, la relecture, l'écran « garder » (`y`, `n`, Échap), une réponse de root perdue dite. `test_v0480_config_rollback.py` : l'état (0600, O_EXCL), l'échéance fixée sur l'horloge de systemd, un fichier changé depuis jamais défait, un état périmé sans action ; le fichier rendu est celui que BOB a écrit (jamais le mode d'un lien, un fichier remplacé depuis laissé tel quel) ; quand le retour arrière ne peut pas être armé, rendre l'ancien texte aussitôt est tenté, et son issue (rendu, sauté, échoué) est dite. `test_v0480_assist_split.py` : la même chose sous un `sudo bob` simulé — root arme, garde, rend, mesure ce que sshd applique, refuse un chemin ou une commande qu'il n'a pas choisis. |
| 0.47.0 | 28149 | **Mineure — vos clés SSH dans `--manage-config` : lues, créées, retirées, autorisées ; confirmations longues entières.** `test_v0470_ssh_keys.py` : clés lues sur des fichiers synthétiques (empreinte comme la donne `ssh-keygen -l -E sha256`, sur un vecteur réel), la `.pub` qui n'est pas celle de sa clé, les lignes IdentityFile sous leur Host ou Match et celles non comparées (`%h`, une config non lue), le registre (illisible, mal formé, jamais remplacé), `ssh-keygen` construit sans `-N`, le retrait sans écrasement, les lignes d'`authorized_keys` avec options entre guillemets, ajoutées une fois, retirées seulement si elles n'ont pas bougé. `test_v0470_ssh_keys_screen.py` : le menu, les listes et les fiches pilotés au clavier sur de faux écrans (étroits compris) ; `ssh-keygen` et `ssh-add` joués par une doublure ; une copie gardée pendant la réécriture de la clé et retirée une fois la clé relue entière ; une seconde confirmation avant de retirer une clé autorisée ; un `authorized_keys` à liens physiques refusé ; une question trop longue pour l'écran refusée ; une ligne de journal non écrite dite dans le statut. |
| 0.46.0 | 27775 | **Mineure — les écrans tournent sous le compte appelant ; root n'écrit que ce qu'il vérifie.** `test_v0460_screen_ops.py` : une opération d'écran passe à root comme une intention — root dit dans la langue de l'enfant, pose ici chaque question une fois et écrit une fois, ne prend jamais de l'enfant ce qu'il fournit lui-même, refuse une valeur de contrôle absente ou fausse. `test_v0460_team_screens_split.py`, `test_v0460_cron_split.py`, `test_v0460_logs_split.py`, `test_v0460_config_split.py` : les écrans de l'équipe, les audits programmés, `--manage-logs` et `--manage-config` se dédoublent — root retrouve ce sur quoi il agit (une tâche par sa clé, un rapport qu'il liste, un fichier de sa liste, une copie par son nom), demande le périmètre, ne prend un texte édité que pour une édition commencée chez lui, une fois, et un rechargement qu'après une écriture. `test_v0460_group_run.py` : les commandes montrées sont celles lancées, un nom lu comme une option jamais lancé, un retrait demandé à part, un code 0 sans effet arrête la suite, root n'écrit que ces commandes et aucune empreinte, le journal donnant la commande et son code comme la parole de l'écran et le groupe comme la lecture de root, `r` demande d'abord, la ligne de pause avant sudo, un refus dit une fois. `test_v0460_team_group_name.py` : la ligne `team-group:`, chaque refus (le nom d'un attribut compris), un membre nommé `team-group` jamais lu comme le groupe, les rapports rendus sans suivre de lien. `test_v0460_root_key.py` : `r` dans les deux assistants. `test_v0460_yes_warning.py` : ce que `-y` abandonne, dit sans question, et inscrit au journal. `test_v0460_rpm_doc_files.py`, `test_v0460_sudo_password_said.py` : comme mesuré sur la vraie Leap 16.0. Corrigés : douze fichiers anciens (les tests de relance, de cron, des blocs-notes, de l'intégrité des paquets et des confirmations, conftest). Mutations 2778 → **2967**. |
| 0.45.1 | 26696 | **Patch — journaux de nouveau écrits avec une équipe ; un groupe principal n'est plus pris pour celui de l'équipe.** `test_v0451_journal_group_change.py` : le groupe d'un journal en ajout seul changé et l'attribut remis, même si le changement échoue encore ; un autre refus ne retire rien ; une écriture refusée rend le verrou et chaque fichier ; un attribut perdu noté dans le journal. `test_v0451_personal_group.py` : à qui est le groupe (huit cas), ce qui est dit, les dossiers repris et aucun autre, l'avertissement entier à 80 et 110 colonnes, le membre sélectionné toujours à l'écran. `test_v0451_host_account_tools.py` : les formes de busybox, chaque outil cherché séparément, l'`addgroup` de Debian laissé tel quel, le retrait jamais lancé sans surveillance. Mutations 2743 → **2778**. |
| 0.45.0 | 26492 | **BREAKING (root, équipes) — `sudo bob` audite sous le compte appelant ; les maîtres et leurs courriels ; `bob --manage-config`.** `test_v0450_collector.py` : la liste fermée, un nom hors liste, un argument non pris (un chemin), une valeur qui échoue à sa vérification, une demande mal formée ou trop longue — refusés ; la séparation sert l'enfant. `test_v0450_fix_apply_split.py`, `test_v0450_perimeter_applied.py`, `test_v0450_shared_reports.py`, `test_v0450_team_group.py` : --fix --apply par le sudo ou le doas de la personne, le périmètre appliqué, les rapports et le groupe de l'équipe. `test_v0450_team_mail.py`, `test_v0450_masters_screen.py`, `test_v0450_mail_test.py` : maîtres, passation, courriels, le résumé quotidien et son minuteur, les adresses en 0600, un message d'essai depuis chaque écran. `test_v0450_notepads.py`, `test_v0450_archive_deletion.py` : blocs-notes à ACL, les plus anciennes archives supprimées, la chaîne gardée. `test_v0450_config_files.py`, `test_v0450_config_screen.py` : --manage-config — les fichiers de chaque outil, chaque vérification sur une copie (le code 0 de testparm et de ssh-keygen pas cru), rien de refusé écrit, copies, restauration, les fichiers de l'appelant sous son compte, les clés privées jamais ouvertes ; l'ordre du menu et F2-F6. `test_v0450_screen_help.py`, `test_v0450_root_relaunch.py`, `test_v0450_rpm_undigested.py`, `test_v0450_doc_language_parity.py`. Mutations 2529 → 2743, toutes tuées. |
| 0.44.0 | 25223 | **BREAKING (greffons, certitude du score) — greffons sans root, refus ≠ absence, assistants reliés, journaux archivés.** `test_v0440_plugins_drop_root.py` (16) : l'enfant des greffons prend l'uid et les groupes du compte derrière sudo ou doas, sinon ceux du propriétaire du fichier, avant de lire le greffon sur le descripteur ouvert ; un changement d'identité raté ne lance rien. `test_v0440_plugin_links.py` (16) : un greffon qui est un lien symbolique, qui aboutit hors du dossier personnel de l'appelant, qui n'est pas un fichier ordinaire, ou qui n'est pas le fichier résolu par le parent n'est ni lu ni lancé par root ; chaque refus dit en anglais et en français. `test_v0440_unreadable_not_absent.py` (17) : un journal UFW, un `~/.ssh`, un `grub.cfg` illisibles et un journal vu en partie sont dits non lus, jamais absents ; deux limitent la certitude du score, deux ne portent aucun point. `test_v0440_audit_needs_root.py` (6) : l'audit refuse toujours de tourner sans root. `test_v0440_switch_screens.py` (39) : F2-F5 et Ctrl+G sur les écrans d'accueil seulement, le menu `--bob-tui` touche par touche, Échap sur un écran d'accueil l'ouvre, couleurs et écran redessiné avant chaque écran. `test_v0440_cron_merged.py` (11) : `--install-cron` fusionné dans `--manage-cron` (`n`, Entrée annoncée « modifier »). `test_v0440_cron_columns.py` (5) : la colonne des noms doublée, un nom long sur sa ligne, chaque colonne tenue, une adresse jamais coupée. `test_v0440_info_colours.py` (13) : les lignes d'information dans la couleur de leur sens, les commandes en violet, à l'écran et dans `--fix-journal`. `test_v0440_journal_ceiling.py` (25) : au-delà du plafond, un journal est archivé et enchaîné, jamais coupé ; aucun fichier ne dépasse le plafond, au plus haut aussi ; une archive supprimée ou modifiée rompt la chaîne dans son propre fichier ; les archives au-delà du budget de lecture comptées, pas prises pour des lignes retirées. `test_v0440_suite_hygiene.py` (3) : aucune fixture automatique ne crée un dossier temporaire par test. |
| 0.43.0 | 24635 | **Mineure — périmètres d'équipe, journaux d'opérations listées, seuil de taille des rapports, empreintes absentes dites.** `test_v0430_team.py` (32) : une action hors d'un périmètre déclaré annoncée, redemandée par une question à laquelle `-y` ne répond pas, écrite confirmée ou abandonnée ; sans terminal, effectuée et écrite comme non confirmée ; sans login uid → non attribuée ; rien de demandé sans déclaration. `test_v0430_team_gates.py` (8) : chaque contrôle passé par le code qui effectue l'action (l'audit, `--fix --apply`, `--manage-logs`). `test_v0430_team_screen.py` (17) : `--manage-team` touche par touche sur un faux écran qui lève une erreur quand ses touches sont épuisées. `test_v0430_team_accounts.py` (12) : les comptes de connexion de l'hôte listés (plage d'UID de `/etc/login.defs`, un shell de connexion) ; un compte absent refusé avec la commande qui le crée. `test_v0430_team_wizard.py` (5) : chaque étape du menu laisse ce que laisse la commande — mêmes contrôles, mêmes traces. `test_v0430_journals.py` (27) : chaque trace passée par le code qui effectue l'action ; catégories désactivables, jamais le journal d'équipe ni un changement de ce qui est consigné. `test_v0430_journal_tones.py` (28) : les termes d'action dessinés dans la couleur de leur effet, retirés de toute sortie texte. `test_v0430_cron_origin.py` (8) : l'origine d'une tâche lue dans le journal cron, sinon dans son en-tête. `test_v0430_report_ceiling.py` (21) : tailles lues ou refusées ; les plus anciens d'abord, chaque suppression tracée ; le plus récent et les rapports annotés jamais supprimés ; les fichiers annexes partent avec leur rapport ; la liste des dossiers et le seuil mesurent pareil. `test_v0430_no_digest.py` (15) : les sorties mesurées dans un conteneur Mint 22.3 (empreinte présente, ligne retirée, pas de `.md5sums`, chemins absolus). `test_v0430_account_colour.py` (5), `test_v0430_blank_under_banner.py` (6), `test_v0430_selection_kept.py` (4), `test_v0430_preview_everything.py` (3) : les conventions d'écran, sur les vrais dessinateurs. |
| 0.42.0 | 23944 | **BREAKING (certitude du score, --target) — dpkg --verify sans debsums, ufw delete qui supprime, sortie en français.** `test_v0420_orphan_delete.py` (39) : les 27 lignes imprimées par le vrai ufw, chacune avec la commande qui l'a supprimée exactement ; une ligne non lue ne reçoit aucune commande ; une règle encore utilisée sur un autre port non plus ; deux règles sur un même port reçoivent les deux ; les règles mesurées du poste. `test_v0420_dpkg_verify.py` (12) : la sortie mesurée de `dpkg --verify` donne les 21 fichiers ; fichiers de configuration, /etc, lignes missing et lignes sans différence d'empreinte écartés ; dpkg prend le relais sans debsums, debsums reste préféré ; un échec sans sortie est non vérifié, jamais propre ; un code 0 avec différences est lu. `test_v0420_host_benchmark.py` (13) : le benchmark lu dans os-release (Mint 22 → Ubuntu 24.04, LMDE → Debian 12, Kali et noms inconnus → aucun), la citation et le numéro de l'hôte, la référence principale sinon. `test_v0420_bounded_wording.py` (34) et `test_v0420_posture_labels.py` (20) : chaque texte réécrit garde l'affirmation mesurée et non la forte, dans les deux langues ; aucun mot de menace ni de risque dans les libellés de posture ; le champ JSON `risk` reste. `test_v0420_french_wording.py` (8) : aucun mot anglais refusé dans la traduction française ; les libellés du catalogue affichés en français, l'identifiant intact. `test_v0420_more_items_translated.py` (5), `test_v0420_high_udp_said.py` (4), `test_v0420_rsa_host_key_regen.py` (5), `test_v0420_report_service_cards.py` (5), `test_v0420_output_state_restored.py` (2) : le suffixe traduit, les ports UDP élevés dits et montrés, l'ancienne paire mise de côté et sshd testé, les fiches du rapport, l'état de sortie remis entre les tests. |
| 0.41.0 | 23585 | **Mineure — le backlog purgé : dossiers rendus à leur utilisateur, sshd interrogé sur les blocs Match, ufw de CIS 26.04 cité.** `test_v0410_parents_handed_over.py` (4) : chaque parent créé par BOB dans le home rendu, un parent déjà présent laissé tel quel, un parent créé hors du home jamais donné, aucun quand on le demande. `test_v0410_match_probe.py` (19) : les connexions essayées (l'exclusion du bloc antérieur, les bornes de ses plages, jamais les exclusions du bloc lui-même, un critère que seul le bloc antérieur a, borné), un témoin gardé, sans témoin dit non prouvé, sshd indisponible dit, la déduction identique avec ou sans témoin, de bout en bout ; un test interroge le sshd de l'hôte sur le cas mesuré (sauté sans sshd). `test_v0410_cis_ufw.py` (3) : 4.1.3 cité en 26.04 pour une politique entrante ouverte ou inconnue, la référence principale inchangée, les constats sur les chaînes du noyau laissés sans numéro ufw. `test_v0410_history_no_trend.py` (2) : des exécutions partielles seulement disent qu'il n'y a pas de tendance ; une exécution complète la trace. |
| 0.40.0 | 23517 | **Mineure — un journal de --fix --apply qui montre sa propre falsification ; le calcul du score dans l'aperçu.** `test_v0400_fix_journal.py` (33) : deux lignes par commande, résultats gardés, champs bornés, chaîne cassée par une ligne modifiée, retirée ou déplacée, un journal modifié qui reçoit encore la commande suivante, notes ajoutées jamais modifiées, root seul, droits, liens au journal et à son dossier, liens physiques et propriétaires étrangers refusés, lecture au-delà de la borne des notes, jours du plus récent au plus ancien, témoin envoyé avec son empreinte ou dit absent. `test_v0400_fix_witness.py` (24) : chaque falsification montrée (ligne modifiée, chaîne recalculée ou non, fin coupée, journal supprimé, ligne retirée au milieu, témoin forgé en root, `witness` passé à none, propriétaire étranger) et chaque cas qui n'en est pas une (rotation, pas de journal système, témoin manquant, illisible, commande interrompue, ajout seul impossible) ; seuls les témoins `_UID=0` gardés. `test_v0400_fix_journal_apply.py` (10) : chaque commande lancée a son entrée, écrite avant qu'elle démarre ; aucune ne tourne si le journal ne peut pas être écrit ou si sa première ligne échoue ; un résultat perdu est dit ; une commande refusée n'en laisse pas. `test_v0400_fixlog_screens.py` (24) : le verdict en tête et en rouge, la preuve dans le détail et le texte (lignes contredites seulement), chaîne seule quand rien n'a été confronté, codes de sortie de `--fix-journal`, écran d'accueil, jours, notes proposées au seul propriétaire du journal. `test_v0400_breakdown_block.py` (16) : le bloc dit ce que `--breakdown` a dit pour cinq moteurs, chacun exerçant sa branche ; rapports plus anciens dits. `test_v0400_key_caps.py` (8) : une pastille par touche, le texte du bandeau inchangé par rapport à la 0.39.0 sur chaque écran, dans les deux langues, à cinq largeurs. La suite envoie le journal dans un dossier à elle et son témoin vers une socket qui n'existe pas. |
| 0.39.0 | 23100 | **Mineure — des notes sur un rapport, dans un journal permettant de détecter ses altérations ; comparaison et historique dans l'aperçu de --manage-logs.** `test_v0390_report_notes.py` (31) : l'auteur par le loginuid à côté de la déclaration sudo/doas, le journal à root en `0640` dans le groupe du rapport et écrit seulement par BOB lancé en root, un journal d'un autre propriétaire dit ne pas être de BOB et jamais écrit, une modification hors de BOB montrée à sa ligne (texte, auteur, ligne du milieu, ordre, copie à côté d'un autre rapport), une purge qui efface texte et sel de chaque ligne, chaîne intacte, deux écrivains qui se chevauchent à coup sûr sous le verrou, un lien à la place refusé et nommé, un journal illisible dit dans la langue de l'écran ; `test_v0390_preview_blocks.py` (27) : blocs notes, comparaison et historique dans cet ordre, la comparaison qui dit ce que dit `--diff` et seulement avec le même hôte, l'historique dessiné par le code de `--history`, blocs gardés à travers ←/→ et remis à zéro à l'ouverture suivante, numérotation sur le log complet seulement, un rapport sans fichier d'état qui le dit ; `test_v0390_context_tones.py` (19) : la couleur de chaque symbole et la paire de chaque couleur, chaque message construit avec son symbole, rien sur la ligne du bandeau, les invites dans la couleur des invites ; `test_v0390_deterministic_order.py` (10) : chaque parcours dont l'ordre décide de ce qui est affiché est trié, /proc par numéro ; `test_v0390_confirm_and_selection.py` (54) : la formulation unique de la confirmation et ses touches, aucune question ne portant sa propre consigne, les sélections lues avant toute question, un intervalle prenant les entrées qui existent et un numéro seul exigé, plusieurs notes retirées ou purgées en une écriture, la barre d'un bloc dans la couleur du cadre, le carnet d'adresses et la liste des tâches de `--manage-cron` numérotés et supprimés par numéro, les listes en mode texte confirmées et précises ; `test_v0390_announced_keys.py` (12) : en boîte noire, écran par écran — le bandeau dessiné est celui de l'écran, et toute touche qu'il n'annonce pas laisse l'écran inchangé. Corrigés : `test_manage_logs.py` (la liste en mode texte confirme une suppression par numéro ; ses tests de sélection testent désormais `bob/selection.py`), `test_email_store_mgmt.py` (confirmation, refus précis, un intervalle dépassant la fin), `test_v0161_tui_palette.py`, `test_v0163_wizard_keys.py`, `test_v0164_graphic_charter.py` (quatre nouvelles paires curses, les nouveaux écrans déclarés). |
| 0.38.0 | 22668 | **Mineure — config sans root examinée avant sa lecture par root, blocs Match couverts écartés, mises à jour auto de Mint comptées.** `test_v0380_rootless_config_not_opened.py` (6) : un périphérique et une FIFO ne sont jamais ouverts qu'en O_PATH et jamais rouverts, un fichier régulier de l'utilisateur toujours lu, un lien final refusé, le fichier rouvert doit être celui examiné, sans /proc/self/fd rien n'est lu ; `test_v0380_sshd_match_cover.py` (32) : les 13 cas de recouvrement mesurés (11a-11m) et les cas de motifs 12a-12d, 12f tranchés comme sshd les tranche (`[` littéral), la casse des noms d'hôte comptée, les cas limites de la 0.37.0 plus comptés, deux clés différentes comptées, un Include suivi dans son bloc, un Match dans le fichier inclus exigeant les deux critères, le bloc qui reprend après l'Include, un fichier inclus illisible gardant le plafond, le même fichier dans deux blocs, un Include dans un bloc coûtant ses points de bout en bout ; `test_v0380_mint_auto_updates.py` (7) : témoin et lien du timer, les deux ou rien, aucun point sous server avec l'automatisation, le point gardé sans elle, l'instantané qui la lit ; `test_v0380_ufw_enable_read_back.py` (21) : seule une ligne `Status:` explicite est une lecture, l'outil de privilège du correctif interrogé avec `-n`, quelles commandes sont relues, inactif = non appliqué, non relu = inconnu, actif = appliqué, une autre commande non relue, les deux textes ; `test_v0380_precise_texts.py` (9) : chaque texte précisé s'affiche dans les deux langues ; `test_v0380_risk_card_not_running.py` (4) : la fiche d'un service qui ne tourne pas le dit, à l'écran et dans le rapport ; `test_v0380_logs_repeat_criterion.py` (4) : le critère dans le titre et la ligne « aucune » du rapport, les mots conformes au détecteur (10 tentatives rien, 11 détectées) ; `test_v0380_ipv6_closed_counts_all.py` (5) : le compte des services IPv6 injoignables inclut les services internes. Corrigés : `test_v0164_command_convention.py` et `test_v0180_no_fix_locks_you_out.py` ne lancent plus de vrai `sudo ufw enable` / `sudo -n ufw status` ; `test_v0310_shown_network_context.py` suit la nouvelle ligne NAT ; `test_v0370_sshd_match_blocks.py` (un Include dans un bloc est suivi) ; tests à retardement (horloge réelle contre dates figées) désamorcés dans `test_v0370_timeshift_btrfs.py`, `test_v0314_timeshift_measured.py`, `test_report.py`, `test_logs.py` — trouvés avec l'horloge du système avancée de 30 et 365 jours. |
| 0.37.0 | 22436 | **Mineure — blocs Match de sshd pesés, UFW désactivé détecté, kubelet d'un agent k3s interrogé, instantanés Timeshift BTRFS listés.** `test_v0370_chain_name_is_not_a_verdict.py` (10) : des sauts vers les chaînes vides d'ufw laissent la politique ACCEPT, la même chaîne avec un reject refuse toujours, un mot de verdict seulement quand il est seul ; `test_v0370_ufw_enable_unattended.py` (5) : toute activation que BOB écrit est forcée, le cas nu toujours appliqué par BOB, l'activation forcée toujours après les autorisations ; `test_v0370_sshd_match_blocks.py` (21) : un Match s'arrête avec son fichier, Match all vaut pour toutes les sessions, un Include dans un bloc dit et non suivi, la portée de chaque critère mesuré, un bloc qui coûte comme le global et une fois par clé, la connexion root seulement là où les critères peuvent correspondre à root, le tableau mesuré par sshd -T -C (dans le bloc et hors du bloc) comme valeurs que BOB pèse, un affaiblissement par Match all compté sans commande globale, une valeur globale morte sans point, AllowTcpForwarding yes dans un bloc qui coûte son point et le détail du défaut qui ne dit plus qu'un bloc n'est pas lu, un Match all d'un fichier inclus qui l'emporte sur une ligne globale placée après, dans les deux sens ; `test_v0370_k3s_agent.py` (6) : le kubelet de l'agent vérifié avec la copie de l'autorité du serveur que garde l'agent, le serveur qu'il rejoint lu dans l'état de k3s et montré seulement si c'est une adresse https simple, un nœud qui fait tourner un serveur n'est pas un agent, le plafond gardé ; `test_v0370_timeshift_btrfs.py` (5) : les instantanés sont les sous-volumes que btrfs liste, une liste en échec reste non lue, aucun instantané en mode BTRFS dit et non actif, le mode nommé ; `test_v0370_rpm_kernel_in_boot.py` (3) : noyaux de Leap 15.6 lus dans /boot, le redémarrage en attente dit, un noyau listé des deux façons compté une fois ; `test_v0370_rootless_docker_names.py` (8) : le nom depuis chaque racine de données mesurée (défaut, --data-root, daemon.json, XDG_DATA_HOME), un nom que Docker ne donnerait pas, le fichier d'un autre conteneur, celui d'un autre propriétaire et un ID qui n'en est pas un gardent l'ID court ; `test_v0370_cis_citation_counts.py` (4) : les nombres de citations inter-benchmarks qu'annoncent README, README_FR et SNAPSHOT sont ceux du fichier de données ; `test_v0370_clamd_shutdown_refused.py` (6) : EnableShutdownCommand false ou no refuse, true, absent, une écriture non mesurée ou un true plus loin garde le point, seul le fichier qui déclare le socket compte, refusé dit sans point, lu par l'instantané. `test_firewall.py`, `test_fix_coverage.py`, `test_v0155_nft_present_but_mute.py`, `test_v0244_default_deny_keeps_ssh.py`, `test_v0244_enable_keeps_ssh.py`, `test_v0250_privilege_prefix.py`, `test_v0314_timeshift_measured.py`, `test_v0320_kubelet_tls.py`, `test_v0360_rpm_kernels_any_family.py` adaptés. Mutations 2030 → 2070. |
| 0.36.0 | 22208 | **Mineure — conteneurs sans root examinés, transfert IPv6 lu, Incus compté, kubeadm lu, synonymes de smb.conf corrigés.** `test_v0360_rootless_oci.py` (23) : chaque forme OCI mesurée (privilégié, CAP_SYS_ADMIN, réseau hôte, PID hôte, chemins de l'hôte) et les montages du moteur écartés, config.json refusé hors fichier régulier du compte, lien final, FIFO, plus de 1 Mio ou pas un objet, shims et conmons sans root trouvés dans /proc (ceux de root et les sessions podman exec non), les conteneurs lus levant le plafond et les non lus le gardant ; `test_v0360_docker_stopped.py` (5) : un dockerd arrêté sans shim root non interrogé, un shim root ou un compte illisible toujours interrogé ; `test_v0360_ipv6_forwarding.py` (11) : all.forwarding lu comme le réglage qui route, Ip6OutForwDatagrams par nom, WARN sans mécanisme, l'INFO WireGuard inactif, chaque famille à part sous les vrais profils server, desktop et workstation ; `test_v0360_lxd_incus_routing.py` (7) : un démon LXD ou Incus avec son pont excuse les deux familles, un pont orphelin ou un démon sans pont non ; `test_v0360_incus_groups.py` (9) : incus-admin −2 une fois par hôte avec docker et lxd quoi qu'écarte --ignore, dormant/inconnu/non root, le groupe incus dit et non compté ; `test_v0360_libvirt_both_backends.py` (4) : une LIBVIRT_FWI iptables vide ne masque plus les règles nftables, un pont nommé par les deux ouvert seulement si les deux admettent ; `test_v0360_samba_synonyms.py` (19) : chaque synonyme mesuré avec testparm, la dernière orthographe gagnant, valeurs de partage de [global] pour les partages déclarés après seulement ; `test_v0360_kubelet_server_bootstrap.py` (5) : serverTLSBootstrap vérifié contre clientCAFile, valeurs entre guillemets, false = défaut auto-signé, tlsCertFile toujours non interrogé ; `test_v0360_kubeadm_apiserver.py` (6) : le seul processus kube-apiserver lancé par root lu, après MicroK8s et k3s ; `test_v0360_rpm_kernels_any_family.py` (5) : noyaux par le répertoire de modules des paquets qui fournissent kernel, le kernel-default d'openSUSE ; `test_v0360_allow_tcp_forwarding_default.py` (5) : absent = INFO avec la ligne à écrire, écrit yes = WARN ; `test_v0360_virt_lxd_incus.py` (6) : Incus nommé, un pont LXD ou Incus orphelin non. `test_ssh.py`, `test_v0340_disable_forwarding.py`, `test_v0290_k8s_apiserver_unread.py`, `test_v0330_container_runtimes.py`, `test_v0310_blind_scans_bound.py` adaptés. Mutations 1990 → 2030. |
| 0.35.0 | 21925 | **Mineure — écouteur du socket Docker vérifié, dockerd activé par socket non démarré, règles libvirt lues, groupe lxd compté.** `test_v0350_docker_daemon.py` (27) : les processus qui tiennent le socket Docker lus dans /proc (root, non root, systemd seul, illisible), un dockerd activé par socket ou d'état inconnu jamais interrogé, des conteneurs en marche alors en plafond, un `docker ps` en échec pas « aucun conteneur », dockerd sans root et shims moby distingués, espaces containerd hors Docker et Kubernetes dits, les deux sections Docker d'accord ; `test_v0350_libvirt_inbound.py` (14) : les règles iptables et nftables mesurées de libvirt, un réseau NAT en INFO, un réseau routé en avertissement, des règles non lues n'affirmant rien, les ensembles `ct state` compris, chaque backend son texte et sa commande ; `test_v0350_lxd_group.py` (21) : le groupe lxd et ses sockets (chemin snap), −2 avec un écouteur root, dormant, inconnu en plafond, docker et lxd coûtant deux points une fois par hôte quoi qu'écartent le profil ou `--ignore`, comptes système nommés à part ; `test_v0350_mac_policy_by_file.py` (8) : constats AppArmor décidés par le fichier de profil, pas par son nom ; `test_v0350_panorama_scope.py` (28) : la portée conclue de chaque service en mots, la plus large affichée, la ligne qui tient, une liste de ports coupée marquée, « — » pour non installé seulement, « non examiné » dit ; `test_v0350_reboot_required.py` (13) : `/run/reboot-required` et ses paquets, le cas du noyau dit une fois, un `kernel-core` rpm plus récent dit, versions comparées comme des nombres ; `test_v0350_breakdown_by_domain.py` (4) : le détail du score groupé par domaine, la ligne des améliorations seulement quand l'une coûte des points ; `test_v0350_systemd_exposed_named.py` (3) : chaque unité UNSAFE ou EXPOSED nommée une fois ; `test_v0350_timeshift_mode.py` (2) : le mode de Timeshift dans ses messages ; `test_v0350_aide_trusted_baseline.py` (4) : le détail d'AIDE dit où prendre la base ; `test_v0350_changelog_anchors.py` (5) : chaque lien des changelogs courts atterrit sur un titre de sa langue ; `test_v0350_profile_counts_in_docs.py` (14) : les nombres par profil que citent les docs sont ceux des profils ; `test_v0350_readme_sample_matches_locales.py` (2) : chaque ligne de constat de l'extrait réel du README est une ligne que BOB affiche. `test_v0270_nopasswd_root_equivalent.py` : les cas « même pouvoir » passent par le moteur de score, une règle écartée ajoutée. Mutations 1904 → 1990. |
| 0.34.0 | 21424 | **Mineure — DisableForwarding lu, groupe docker équivalent root, ICMP et NAT IPv6 dans les verdicts de ports, bannissements fail2ban affichés.** `test_v0340_disable_forwarding.py` (5) : X11Forwarding et AllowTcpForwarding muets sous `DisableForwarding yes`, signalés sinon ; `test_v0340_docker_group.py` (18) : membres de la liste du groupe et des groupes principaux, −2 seulement avec un processus à l'écoute sur un socket système inscriptible par le groupe (`__SO_ACCEPTCON`, chemin résolu), un fichier de socket resté dormant, un état illisible en plafond, `gpasswd -d` jamais sans surveillance, la commande ne nommant que les membres listés ; `test_v0340_icmp_rules.py` (6) : règles ICMP et ICMPv6 par type passées, types de découverte de voisins gardés, un accept IPv6 sous politique drop sans découverte de voisins non établi ; `test_v0340_nat_v6.py` (6) : redirections NAT IPv6 dans le verdict IPv6 des ports, un `dnat` ailleurs non suivi ; `test_v0340_fail2ban_bans.py` (3) : bannissements en cours et au total par jail, une jail à l'état illisible laissée de côté ; `test_v0340_wireguard_idle.py` (8) : WireGuard seul et `ForwDatagrams` à 0 dits sans point ni commande, un autre mécanisme ou un compte non lu n'affirmant rien, le compteur lu par nom de champ ; `test_v0340_field_audit_texts.py` (5) : la section et le message des conteneurs nommant les moteurs, la répartition AppArmor sans snap, le détail kexec, la marque `↩ N×` documentée. Mutations 1868 → 1904. |
| 0.33.0 | 21220 | **Mineure — clés hôte DSA comptées si servies, règles FORWARD par propriétaire, Podman à côté de Docker, workstation garde ses avertissements.** `test_v0330_dsa_host_key.py` (12) : une clé hôte DSA comptée seulement quand une ligne `HostKey` la nomme et que `HostKeyAlgorithms` propose `ssh-dss` (`+`, `^`, listes, motifs ; `-` ne fait que retirer), non servie en INFO, inconnue en plafond, la correction laissant intacte une clé ed25519 existante ; `test_v0330_forward_attribution.py` (20) : les cinq cas FORWARD mesurés, une interface périmée comptée, une interface existante que BOB ne sait pas attribuer excusée, chaque interface jugée séparément (`-i unknown0 -o docker0`), les jokers lus comme préfixes, les interfaces niées ignorées, le commentaire de MicroK8s seulement sur une règle sans interface, des interfaces non listées ne comptant rien, chaque raison avec son message ; `test_v0330_v4_view.py` (7) : les règles nft propres à IPv6 écartées du verdict IPv4, `meta nfproto ipv4` lu comme vrai ; `test_v0330_container_runtimes.py` (8) : Docker et Podman tous deux interrogés, un conteneur compté une fois par Id, un `ps` en échec = runtime injoignable, les conteneurs sans root vus par `conmon` et signalés, un plafond ; `test_v0330_workstation_keeps_its_warns.py` (16) : les WARN sauvegarde et auditd sous `workstation` et `server`, assouplis par `desktop.conf` et `container.conf`, le contrôle aveugle au nom du profil, le fichier workstation n'assouplissant aucune des clés qu'il promet de garder ; `test_v0330_timeshift_stale.py` (10) : instantané le plus récent plus vieux que deux fois la plus longue planification activée compté comme installé, démarrage non jugé ; `test_v0330_escape_sequences.py` (14) : les formes du mode normal des flèches, Début, Fin, Page précédente et Page suivante lues comme une touche, octets inconnus rendus dans l'ordre, de bout en bout dans l'aperçu de `--manage-logs`. Mutations 1825 → 1868. |
| 0.32.0 | 20961 | **Mineure — certificats Kubernetes vérifiés, routage et ports lus en marche, tables IPv6 historiques au verdict IPv6.** `test_v0320_kubelet_tls.py` : l'autorité par distribution (MicroK8s `certs/ca.crt`, k3s `server-ca.crt`, le propre `kubelet.crt` d'un kubelet kubeadm), aucune connexion sans elle, aucune requête HTTP après une poignée de main échouée, les quatre clés `*_tls_unchecked`/`*_tls_mismatch` en plafond ; `test_v0320_exposed_without_listener.py` : un port admis par une règle sans rien à l'écoute est `not_listening`, une liste d'écoute non lue ne change rien ; `test_v0320_docker_wireguard_routing.py` : Docker tant que `dockerd` tourne, WireGuard tant qu'une interface `DEVTYPE=wireguard` existe, un Docker installé et arrêté qui n'explique plus `ip_forward` ; `test_v0320_send_redirects_inert.py` : INFO quand la liste du transfert est lue et vide, WARN −1 quand une interface transfère ou qu'elle n'est pas lue ; `test_v0320_legacy_v6.py` : les tables IPv6 historiques (filter INPUT, politique, raw PREROUTING) dans le verdict IPv6, illisibles = UNKNOWN, familles séparées ; `test_v0320_rsa_host_key.py` : WARN −1 sous 2048 bits seulement pour une clé que sshd sert (lignes HostKey ou défauts, HostKeyAlgorithms `+`/`^`/`-`/motifs), `_unused` et `_unknown` sans point, la correction sur le fichier servi ; `test_v0320_smtp_port25_text.py`, `test_v0320_clamav_socket_perms.py`, `test_v0320_timeshift_excludes.py` (mode rsync seulement), `test_v0320_netbios_firewalld_text.py`, `test_v0320_debsums_limit.py`, `test_v0320_orphan_rule_not_a_fix.py` : les six textes ; `test_v0320_manage_logs_peer.py` : ←/→ dans l'aperçu, bornes, vue gardée, curseur rendu ; `test_v0320_cis_refs_sourced.py` : aucune référence CIS Ubuntu hors du générateur, aucun code sur une bonne pratique, un échantillon des corrections tel que ComplianceAsCode v2.0.0 les lit ; `test_v0320_mutate_keeps_mode.py`, `test_v0320_cis_nopass_anchored.py` : outillage. Mutations 1766 → 1825. |
| 0.31.4 | 20565 | **Correctif — ports NetBIOS pesés, Timeshift lu sur planification et instantanés, cinq constats et une commande corrigés.** `test_v0314_samba_netbios.py` : l'entrée `samba_netbios` (137/udp, 138/udp, risque moyen, unités `nmbd`/`nmb`, aucun fichier de configuration lu pour ses ports), Samba ramené aux unités de smbd, le profil `Samba` d'UFW atteignant les deux ports, réseau local seul = WARN sans point, ouvert à Internet = WARN −1 par port, le texte de risque dans les deux langues. `test_v0314_timeshift_measured.py` : planifications lues dans timeshift.json, périphérique de sauvegarde trouvé par UUID et par un montage de sa propre racine (montage lié d'un sous-répertoire refusé, `\040` décodé), répertoires d'instantanés comptés sans les liens, un répertoire absent lu comme aucun instantané et un répertoire refusé comme non lu, mode BTRFS et périphérique absent ou non défini dits, actif seulement sur une planification sans répertoire lisible vide, les lignes affichées dans les deux langues. `test_v0314_send_redirects_forwarding.py` : les interfaces qui font du transfert d'après leur propre valeur, aucune, ou non lu ; le détail qui les nomme ou dit qu'aucune n'en fait ; « non-routeur », « MITM » et « conservez 1 » disparus. `test_v0314_pam_unix_alone.py`, `test_v0314_logs_verdict_measured.py`, `test_v0314_authorized_keys_scope.py`, `test_v0314_apparmor_complain.py` : les textes tels que mesurés ; noms AppArmor lus dans le noyau, profils de snaps comptés à part, la commande devient une vérification. `test_v0314_libvirt_check_command.py` : la vérification de libvirt liste le ruleset avec nft et `iptables -S` (pour iptables legacy), et non plus `iptables -L FORWARD`, qui n'affiche aucune interface ; l'explication donne les deux, dans les deux langues. 31 mutations (`samba-netbios/*`, `timeshift/*`, `send-redirects/*`, `pam-text/*`, `logs/normal-activity-said`, `ssh-text/authorized-keys-account-unsaid`, `mac-complain/*`, `virt-cmd/*`, `logs/local-scan-charged`). |
| 0.31.3 | 20373 | **Correctif — Kubernetes lu tel qu'il tourne ; une règle UFW sur une interface de pod n'ouvre plus un service à Internet.** `test_v0313_k3s_apiserver.py` : le serveur d'API d'un serveur k3s lu dans la ligne du journal de ce processus même (son PID et son nom, ce démarrage, depuis son lancement), le port dans son kubeconfig et non `--advertise-port`, les liaisons par le `kubectl` placé à côté de son binaire, ce kubeconfig nommé ; ses pods par le `ctr` placé à côté de son binaire, sur son propre socket, rien d'autre interrogé sans lui ; un MicroK8s arrêté (sans `kubelite`) non lu. `test_v0313_ufw_interface_rules.py` : les interfaces par lesquelles un client du réseau peut arriver (une adresse sur un réseau, une route par défaut ou une route vers un réseau, dans n'importe quelle table ; link-local, routes d'hôte et types de route écartés) ; les règles limitées aux autres écartées des sections services, ports et IPv6 et de ce que l'audit transmet aux services et au DDNS. `test_v0313_libvirt_routing.py` : le routage de libvirt lu dans les fichiers d'état de ses réseaux (NAT, route, open ; isolé, détruit, pont absent, illisible, non listable) ; `virt.bypass_risk` pour les réseaux NAT et routés ; le champ JSON `firewall_drivers.libvirt_present` sur la sortie. `test_v0313_forward_drop_k8s.py`, `test_v0313_fail2ban_no_jails.py` : les textes mesurés. Mutations 1673 → **1735**. |
| 0.31.2 | 20003 | **Correctif — les sections ports et IPv6 lisent les règles UFW comme la section services.** `test_v0312_ufw_rest_open.py` : UFW en allow par défaut, un port dont les propres règles ne l'admettent que depuis certaines sources ou ne le refusent qu'en partie — les jeux de règles mesurés — pesé par les sections ports et IPv6, chaque famille pour elle-même, un écouteur sur la boucle locale non ; rien ne change en deny ou reject par défaut ; les cas d'ordre des règles (une admission Anywhere après un refus, une admission puis un refus pour chaque source) ; les commandes refusent ; un service ouvert nomme les sources depuis lesquelles ses règles l'admettent, dit en allow par défaut que d'autres clients l'atteignent, et ne dit jamais non refusée une source refusée ; les textes nomment les clients qu'aucune règle ne vise. Mutations 1655 → **1673**. |
| 0.31.1 | 19886 | **Correctif — ports de pont, usb_storage, filtre IPv6 de la box, persistance sysctl par interface.** `test_v0311_*.py` (5 fichiers) : un port de pont et un esclave de bond non jugés sur leurs propres sysctls, un membre de VRF toujours jugé — les cas de redirection mesurés (`test_v0311_l2_ports.py`) ; le constat propre d'usb_storage, ses profils, sa commande de déchargement et sa référence CIS (`test_v0311_usb_storage.py`) ; derrière une NAT IPv4 avec une adresse IPv6 publique, le plafond et ses deux textes, et chaque cas où rien ne change (`test_v0311_router_filter.py`) ; les interfaces dont le nom contient un point, lues et corrigées comme sysctl les écrit, majuscules acceptées, caractères plus rares refusés bruyamment (`test_v0311_dotted_iface.py`) ; le texte de la clé hôte RSA (`test_v0311_rsa_host_key_text.py`) ; chaque interface nommée rendue persistante par les correctifs de redirection (`test_v0310_sysctl_per_iface.py`). Mutations 1628 → **1655**. |
| 0.31.0 | 19727 | **Mineur — NAT, legacy, UFW, IPv6 relus ; détenteurs Kubernetes vérifiés ; sysctls par interface ; scans figés plafonnés.** `test_v0310_*.py` (9 fichiers) : une NAT de destination suivie jusqu'au port qu'elle atteint (`test_v0310_nat_followed.py`) ; les tables legacy IPv4 filter, raw, mangle et security, règles drop et politiques de chaîne (`test_v0310_legacy_tables.py`) ; les processus qui détiennent le socket d'une sonde Kubernetes, par nom, les quatre champs UID et les espaces de noms (`test_v0310_kubelet_listener.py`) ; les sysctls de redirection, de routage par la source et de journalisation des martiens par interface et sur conf/default (`test_v0310_sysctl_per_iface.py`) ; un écouteur IPv6 sous la politique deny par défaut d'UFW (`test_v0310_ipv6_default_deny.py`) ; les règles UFW ne nommant aucun port, la première règle qui correspond, la source et la famille de chaque règle, la politique par défaut, les refus et admissions partiels — les sorties `ufw status numbered` mesurées comme données de test (`test_v0310_ufw_broad_rules.py`) ; trois recherches figées laissent un plafond, ensemble et à travers la moyenne du domaine, et les erreurs de fwupd se lisent dans la langue de l'audit (`test_v0310_blind_scans_bound.py`, `test_v0310_suid_scan_skipped.py`) ; une IPv6 publique derrière une NAT IPv4 non affichée « derrière NAT » (`test_v0310_shown_network_context.py`). Mutations 1433 → **1628**. |
| 0.30.0 | 18529 | **Mineur — le verdict par port lit plus de règles, inconnu n'est pas absent, portées sudo et includes samba résolus.** `test_v0300_*.py` (11 fichiers) : un jeu de règles lu en partie et un firewalld muet non lus comme « pas de pare-feu » (`test_v0300_netfilter_unknown.py`, `test_v0300_firewalld_unread.py`) ; destinations, sets nommés, verdict maps et route_localnet (`test_v0300_port_sets_maps_dest.py`) ; un écouteur lié à 127.0.0.1 plus dit non exposé quand route_localnet est actif ou illisible — ports, services, CUPS (`test_v0300_route_localnet_listeners.py`) ; interfaces d'entrée, liens actifs sans adresse, ports de pont (`test_v0300_iface_rules.py`) ; les chaînes avant et sur le hook input dans leur ordre (`test_v0300_pre_input_weighed.py`) ; un refus avant le NAT, le point NAT selon la version du noyau, le NAT legacy (`test_v0300_nat_before_refusal.py`) ; le verdict des écouteurs IPv6 (`test_v0300_ipv6_port_verdict.py`) ; motifs, netgroups et noms d'hôte sudo (`test_v0300_sudo_scopes_resolved.py`) ; includes samba et `--fix` (`test_v0300_samba_includes.py`) ; plafonds, plages et lignes écrites avant la 0.30.0 dans `--history`, rotation, une version antérieure intercalée (`test_v0300_history_ceiling.py`). Mutations 1249 → **1433**. |
| 0.29.0 | 17422 | **Mineur — la posture du pare-feu lit les refus hors d'INPUT de filter, les Defaults sudo dans leur portée avec leurs alias, les limites tues dites.** `test_v0290_*.py` (5 fichiers) : le défaut entrant lu avec les chaînes hors d'INPUT de filter — prerouting et ingress nft, PREROUTING de raw et de mangle, INPUT de mangle et de security, une chaîne en politique drop nommée, les adresses de l'hôte et la règle raw de Docker mises de côté, le défaut IPv6 de même (`test_v0290_pre_input_posture.py`) ; sudo — une portée que BOB ne sait pas résoudre dite, env_keep et env_reset dans leur portée, User_Alias, Runas_Alias et Host_Alias résolus (`test_v0290_sudo_scope_unresolved.py`) ; un serveur d'API Kubernetes non lu (`test_v0290_k8s_apiserver_unread.py`) ; un smb.conf que samba refuse de charger, les autres constats toujours pesés (`test_v0290_samba_refused_file.py`) ; le backend nftables de Docker en IPv6 dans `--explain` (`test_v0290_docker_nftables_ipv6.py`) ; une acceptation par règle dans INPUT de filter rencontre toujours INPUT de mangle et de security (`test_v0280_port_verdict.py`). |
| 0.28.3 | 17016 | **Correctif — le contrôle d'identité attend chaque fichier attendu sur PyPI ; trois actions CI en version majeure.** `test_v0282_ci_hardening.py` : le contrôle d'identité de la Release exécuté depuis le workflow contre des réponses PyPI simulées — la roue seule puis les deux fichiers (continue), une empreinte différente (refusé), un fichier en trop sur PyPI (refusé), une réponse illisible puis une bonne (continue), un fichier jamais listé (refusé après exactement le nombre d'essais permis, en le nommant) ; les épinglages des trois actions montées tenus par `test_v0270_release_chain_pins.py`. Mutations 1190 → **1192**. |
| 0.28.2 | 17002 | **Correctif — la CI/CD auditée de bout en bout : publication sur CI verte, conteneur PyPI par digest, builds épinglés.** `test_v0282_ci_hardening.py` (1 fichier, les workflows lus comme du texte) : la publication conditionnée à Tests et Integration verts pour le commit tagué poussé sur main ; le conteneur d'envoi tiré par digest sous le nom que l'action demande, son commit égal à l'épinglage de l'action, vérifié avant et après l'envoi ; la Release créée par `gh release create --verify-tag`, ses fichiers comparés par SHA-256 à ceux de PyPI ; l'épinglage de setuptools prouvé par un build altéré qui doit échouer sur l'empreinte, la copie ne différant que par ses empreintes ; chaque installation de BOB construite avec pip et setuptools épinglés par empreinte, dans les jobs de test, les conteneurs et en arm64 ; jetons en lecture seule, écriture seulement pour l'envoi et la Release, aucun jeton laissé par un checkout, un délai sur chaque job, une concurrence qui n'annule jamais une publication, aucune expression développée dans un script, l'image QEMU épinglée par digest et sans cache, le délai de carence d'une semaine de Dependabot, seul un tag de version nu déclenchant une publication ; la matrice d'intégration sur des versions supportées, la fin de support de chaque image et la revue semestrielle de Kali ; la matrice documentée ; le contrôle des réglages du dépôt face aux réponses mesurées et à sept réglages modifiés. `test_v0270_release_chain_pins.py` corrigé. Mutations 1158 → **1190**. |
| 0.28.1 | 16836 | **Correctif — --manage-logs donne la taille et la date de création de chaque dossier ; le backend de build isolé épinglé.** `test_v0281_*.py` (2 fichiers) : le sélecteur de dossiers de `--manage-logs` rendu sur un écran d'enregistrement et le mode texte — rapports, taille totale, date de création en anglais et en français, une date de création inconnue jamais remplacée par la date de modification, statx sans le bit de création, en échec, absent ou répondant 0, un dossier que BOB ne peut pas lire dit illisible, un rapport dont la taille est illisible rendant le total inconnu, seuls les rapports BOB comptés, la marque du dossier courant sur un écran étroit (`test_v0281_manage_logs_dir_info.py`) ; l'étape de build de la publication qui passe `requirements-build.txt` à l'environnement isolé par `PIP_CONSTRAINT`, chaque build contraint, setuptools épinglé par empreinte, le fichier conforme à son générateur et l'épinglage dans la plage de pyproject (`test_v0281_build_backend_pinned.py`). Mutations 1138 → **1158**. |
| 0.28.0 | 16731 | **Mineur — Kubernetes au-delà du nœud, chaque écouteur pesé, les Defaults sudo dans leur portée, smb.conf lu comme samba.** `test_v0280_*.py` (12 fichiers) : le serveur d'API de MicroK8s — mode d'autorisation lu dans son fichier d'arguments, un argument absent inconnu, les réponses de la sonde anonyme, cluster-admin lié aux quatre sujets larges, le mode et le groupe du socket du runtime (`test_v0280_k8s_cluster.py`) ; chaque écouteur IPv4 face aux règles qui nomment son port — ports seuls, listes, plages, multiport, protocoles, règles mises de côté, sauts, plusieurs chaînes de base, sources et interfaces, un refus avant le hook d'entrée (prerouting, ingress, raw, mangle, security) et des tables que BOB n'a pas pu lire (`test_v0280_port_verdict.py`) ; un écouteur que le défaut atteint noté comme service ou comme port, selon la criticité et le contexte, un écouteur lié à une seule adresse et un jeu en refus par défaut jamais notés (`test_v0280_netfilter_exposed_scored.py`) ; les marques posées depuis une chaîne atteinte par jump, goto, des sauts imbriqués ou une verdict map, et une table qui déclare d'abord un set (`test_v0280_nft_mark_jumps.py`) ; les refus de FORWARD lus comme ceux d'INPUT, et `-P FORWARD DROP` derrière une règle qui accepte tout (`test_v0280_forward_refusals.py`) ; l'IPv6 avec UFW installé mais arrêté lue dans le jeu de règles de l'hôte (`test_v0280_ipv6_ufw_inactive.py`) ; Defaults noexec et runas_default dans leur portée — utilisateur, groupe (primaire et secondaire), hôte, cible, commande, négation, ordre (`test_v0280_sudo_defaults_scope.py`) ; l'UMASK de login.defs lu comme shadow le lit, et les correctifs qui le réécrivent (`test_v0280_login_defs_as_shadow_reads.py`) ; smb.conf lu comme testparm le lit — continuations, indentation, espaces, tirets bas, répétitions, includes (`test_v0280_samba_as_testparm_reads.py`) ; le POURQUOI générique au-dessus des sections par profil (`test_v0280_explain_generic_why.py`) ; les exécutions comparées sur les sections lues par les deux, une baseline sans sections, les exécutions partielles dans `--history`, le plafond par domaine (`test_v0280_compare_by_sections.py`) ; l'étape apt du workflow d'intégration qui échoue après trois tentatives (`test_v0280_ci_apt_step.py`). Mutations 1026 → **1138**. |
| 0.27.0 | 15948 | **Mineur — tout le journal UFW, les balayages, les règles NOPASSWD qui valent root, l'accept qui refuse, l'IPv6 jusqu'au bout.** `test_v0270_*.py` (10 fichiers) : les journaux UFW rotatés lus jusqu'à couvrir la fenêtre, un fichier tronqué ou illisible avant elle un plafond (`test_v0270_ufw_rotated_logs.py`), les balayages de ports avec leurs seuils, les réponses tardives écartées et un point par source publique (`test_v0270_port_scans.py`), les règles NOPASSWD et doas qui valent root — arguments libres, pagers, éditeurs, outils d'écriture vers des chemins protégés, sudoedit, binaires réinscriptibles — avec NOEXEC établi seulement par sa bibliothèque et un binaire dynamique, le pager sécurisé de journalctl, SETENV et env_keep, runas_default, et le même pouvoir compté une fois (`test_v0270_nopasswd_root_equivalent.py`), une politique accept avec des règles qui refusent lue comme non établie, pour nft et `iptables -S`, IPv4 et IPv6, plusieurs chaînes de base, les refus limités à des sources et les textes qui en découlent (`test_v0270_accept_with_refusals.py`), l'IPv6 derrière IPV6=no sur un hôte avec une adresse globale et l'IPv6 d'un jeu de règles brut (`test_v0270_ipv6_complete.py`), une règle riche firewalld pour une seule famille (`test_v0270_firewalld_family_rules.py`), les marques posées par nftables natif (`test_v0270_nft_marks.py`), un répertoire modifiable par tous dans le PATH de root séparé de `.` (`test_v0270_root_path_split.py`), chaque action épinglée par commit, les outils de la CI par empreinte et seule la version du paquet construite (`test_v0270_release_chain_pins.py`), l'explication DOCKER-USER telle que mesurée (`test_v0270_docker_user_measured.py`). Mutations 894 → **1026**. |
| 0.26.1 | 15112 | **Correctif — ce que l'audit d'une Mint réelle a montré : l'IPv6 derrière IPV6=no, le journal UFW, l'historique.** `test_v0261_*.py` (8 fichiers) : la chaîne INPUT IPv6 suivie dans ses chaînes utilisateur, avec les cas de l'espace de noms réseau et la restriction aux hôtes sans adresse globale (`test_v0261_ipv6_user_chains.py`), la période du journal UFW et une source locale dominante décrite par ses ports (`test_v0261_logs_measured_wording.py`), un historique illisible et son propriétaire (`test_v0261_history_unreadable.py`), des exécutions de modes différents comparées (`test_v0261_baseline_exhaustive_mode.py`), les données à côté d'une racine non chiffrée (`test_v0261_disk_beside_plain_root.py`), les libellés de l'IP publique, de SSH et des règles orphelines (`test_v0261_wording.py`), ce que BOB écrit en root dans le répertoire personnel jamais atteint à travers un lien symbolique — ni écrit, ni remis, ni supprimé par `--manage-logs`, et dit ; toujours écrit à travers un lien interne au répertoire personnel ou sans sudo (`test_v0261_no_symlink_followed_as_root.py`), le pip du workflow de publication épinglé par empreinte et vérifié avant tout outil de build, et son action d'envoi épinglée par commit (`test_v0261_release_chain.py`). Mutations 819 → **894**. |
| 0.26.0 | 14673 | **Mineur — le pare-feu tel que l'hôte l'a, au-delà d'UFW ; fail2ban sans journal, cron sans /etc/cron.d.** `test_v0260_*.py` (10 fichiers) : aucun pare-feu plafonné et un firewalld impossible à interroger (`test_v0260_no_firewall_is_capped.py`), les règles INPUT brutes selon leur portée, plus de constats UFW sans UFW, awall nommé, le backend de pare-feu de Docker, les sources firewalld additionnées et prises dans l'ordre de firewalld (`test_v0260_firewalld_nested_sources.py`), une règle finale de rejet, fail2ban sans journal et ses réserves, cron dans la crontab de root. |
| 0.25.1 | 14021 | **Correctif — ce que l'hôte a : doas, le cron d'Alpine, AppArmor sous OpenRC, un firewalld arrêté, Docker à côté de firewalld.** `test_v0251_*.py` (16 fichiers) : doas dans les textes et `DOAS_USER` (`test_v0251_doas_invoking_user.py`, `test_v0251_explain_host_prefix.py`), le cron sans `/etc/cron.d`, le `bob` du script et le conseil webhook, des profils AppArmor non chargés, un firewalld arrêté, Docker à côté de firewalld, l'avis Python 3.10, la datation des compteurs par segment et l'ordre des clés EN/FR. |
| 0.25.0 | 13828 | **Mineur — un nœud Kubernetes audité, les données à côté d'une racine chiffrée, et des correctifs qui s'exécutent tels qu'écrits sur l'hôte.** `test_v0250_*.py` : les verbes et endpoints du kubelet (`test_v0250_kubernetes_node.py`), le chiffrement au-delà de `/`, les correctifs CUPS, Docker, chrony et AppArmor selon l'init, la fenêtre hors ligne de firewalld, la taille des locales. |
| 0.24.4 | 13306 | **Correctif — une campagne de terrain : vingt défauts dans les contrôles de services et dans les corrections qu'imprime BOB, chacun mesuré puis rejoué.** `test_v0244_enable_keeps_ssh.py` (l'autorisation avant chaque enable ; les ports sur lesquels sshd répond — non standard, loopback, activation par socket via `systemctl show -p Listen`, écoutes illisibles ou sans nom qui ne donnent aucune commande, dropbear ; un chemin SSH IPv6 sous `IPV6=no` ; la branche firewalld, sa commande imprimée exécutée contre un `firewall-cmd` de substitution qui répond pour chaque zone active, la fenêtre de démarrage dite ; `enable-keeps-ssh/*`) ; `test_v0244_default_deny_keeps_ssh.py` (la chaîne qu'utilise chaque hook — celle d'iptables-nft telle que nft la nomme sur stderr, nftables natif, aucune ; chaque chaîne de base IPv4 du hook, une règle qui accepte tout, une chaîne ip6 ; accept ajoutés après les règles déjà présentes, ICMPv6 pour inet/ip6, aucune commande derrière une règle qui accepte tout ou avec des ports inconnus ; l'entrée explain ; ufw là où il est installé ; détails « en cours seulement » et « pas de promesse SSH » ; jamais sans surveillance ; `default-deny/*`) ; `test_v0244_sysctl_durable.py` (les fichiers de démarrage lus comme systemd-sysctl, le fichier qui l'emporte, la valeur en cours qu'ils défont ; `sysctl-durable/*`, `sysctl-drift/*`) ; `test_v0244_fail2ban_blind_jail.py` (ce que lit la jail, une FIFO laissée fermée, le dernier message de sshd du journal et le dernier échec de chaque type, le démarrage de rsyslog daté contre le message, syslog-ng et l'absence de journal non vérifiés, la portée que dit l'OK, l'ordre du fichier de surcharge ; `fail2ban-blind/*`, `fail2ban-fed/*`) ; `test_v0244_auditd_field.py` (couverture par répertoire et forme syscall, règles qui ne journalisent rien, les deux ABI sur un noyau qui exécute des programmes 32 bits et comment BOB le sait, filtres restrictifs, `-S` à côté de `perm` tel que chargé, règles verrouillées, le démon par son pid ; `auditd-field/*`, `auditd-negative/*`, `auditd-compat/*`, `auditd-filter/*`) ; `test_v0244_clamd_unit.py` (l'unité que livre chaque famille, le socket et la base de Fedora, qui peut joindre le socket de clamd avec de vrais sockets et modes, un clamd en marche sans systemd ; `clamd-unit/*`, `clamd-socket/*`, `clamd-openrc/*`) ; `test_v0244_ntp_openrc.py` (`ntp-openrc/*`). Chaque cas qui change un verdict a été mesuré avant d'être codé — contre la réponse du service lui-même (compteurs fail2ban, journal d'audit, `systemd-analyze security`) ou un port sondé de l'extérieur — et chaque correction appliquée telle que BOB l'imprime. Terrain : hôtes réels Raspberry Pi Zero W, Mint 22.3, Fedora 44 et Alpine 3.24, une VM Fedora 43 (zones et fenêtre firewalld, ABI et filtres auditd, règles du pare-feu brut), conteneurs Alpine/Debian/Ubuntu/Arch/openSUSE/Fedora (unités et sockets ClamAV, syslog-ng). Une garde affirmait une forme que le terrain n'avait pas (l'avertissement d'iptables-nft dans stdout — nft l'écrit sur stderr) et a été réécrite sur la sortie mesurée ; deux anciens tests ClamAV lisaient le `clamd.conf` de l'hôte et en ont été isolés. Mutations 465 → **600**. **12513 → 13306**. |
| 0.24.3 | 12513 | **Correctif — firewalld jugé par les zones des interfaces, les policies vers l'hôte, les sources et la famille d'adresses ; « IPv6 bloqué » seulement prouvé.** `test_v0243_firewalld_zones.py` (règles globales selon leurs sélecteurs — `log` / `audit` / `limit`, rejet limité en débit, mot inconnu, priorités égales ; l'ordre des policies et de la zone, un test par ligne mesurée sur Fedora 44 ; interfaces adossées à une carte via bridge / bond / VLAN ; zones de sources — famille entière, préfixes additionnés dans une zone et entre zones, priorité d'entrée dans les deux sens, MAC / ipset ; une famille d'adresses à la fois ; listes non lues comme limite de visibilité ; la correction par cause, plusieurs causes tour à tour, ssh d'abord ; messages rendus EN/FR ; mutations `firewalld-zones/*`, `firewalld-order/*`, `firewalld-catch-all/*`, `firewalld-fix/*`, `firewalld-unread/*`, `firewalld-policies/*`, `firewalld-sources/*`, `firewalld-family/*`) ; `test_v0243_ipv6_chain_rules.py` (forme ufw-init contre toute autre règle, l'INFO link-local « ni l'un ni l'autre », le lecteur de chaîne ; `ipv6-chain/*`). Chaque cas qui change un verdict a été mesuré sur Fedora 44 avant d'être codé. Une garde a été trouvée inerte par le banc de mutations (`trust` correspondait au nom de zone `trusted`) et resserrée. Terrain : Fedora 44 (la correction de chaque alerte appliquée, firewalld redémarré, sondé depuis le réseau local) et Mint 22.3 (quatre formes de chaîne IPv6, voisin en netns). Mutations 409 → **465**. **12170 → 12513**. |
| 0.24.2 | 12170 | **Correctif — zones firewalld ACCEPT alertées, UFW IPV6=no lu comme bloquant, « constat » en français, cohérence des changelogs.** `test_v0242_firewalld_policy_open.py` (les deux polarités de la cible de zone, message rendu EN/FR, correction sans enfermement, IPv6 sous firewalld, câblage du runner, descriptions de sections ; mutations `firewalld-accept/*`, `section-descriptions/*`) ; `test_v0242_ufw_ipv6_off.py` (DROP / ACCEPT / non lu × UFW actif / inactif, lecture de la politique ; `ufw-ipv6-off/*`) ; `test_fr_constat_terminology.py` (`fr-terms/*`) ; `test_changelog_fr_parity.py` (`changelog-parity/*`) ; `test_v0153_changelog_dates.py` synthèse ↔ détaillé + bêtas (`changelog-dates/*`) ; `test_v0181…` une ligne par version publiée (`testing-table/*`). La garde de 0.20.2 `firewalld/ipv6-gap-warned-though-firewalld-filters-v6` est devenue inerte derrière la nouvelle branche IPv6 — attrapée seulement par le run complet de mutations — et teste désormais UFW + firewalld tous deux actifs. Terrain : Fedora 44 (A/B sur trois cibles de zone, les deux corrections appliquées) et Mint 22.3 (joignabilité IPv6 par netns + veth, les deux polarités). Mutations 387 → **409**. **12009 → 12170**. |
| 0.24.1 | 12009 | **Correctif — posture de pare-feu indépendante du backend, remédiation SSH par drop-in, quatre faux constats retirés.** Une seule `FirewallPosture` lue par chaque synthèse (gardes `test_v0241_firewall_posture.py`, mutations `posture/*`) ; `--fix` SSH pour 11 directives par drop-in / en tête de `sshd_config` + `sshd -t` (`test_v0241_ssh_directive_fix.py`, aller-retour `sed` réel, mutations `sshd/*`) ; sed insensible à la casse compatible BusyBox (`test_v0241_busybox_sed.py` : scan du source contre `/…/I` + exécution réelle de `busybox sed`, mutations `busybox/*`) ; APT différé / retenu → INFO (`test_v0241_apt_phased.py`, `apt/*`) ; unité écartée par sa condition de démarrage systemd → INFO (`test_v0241_service_condition_unmet.py`, `svcstate/*`) ; les erreurs FUSE ne rendent plus partiel le parcours world-writable — parseur testé sur la ligne `/usr/bin/find:` verbatim capturée sur Mint (`test_v0241_world_writable_fuse.py`, `wwfuse/*`) ; libellés (`test_v0241_wording_precision.py`, `wording/*`) ; nouvelle garde de doc `test_v0241_readme_dev_module_coverage.py` (`docs/readme-dev-*`). A/B terrain sur de vrais Debian 13, Mint 22.3, Fedora 44, Alpine 3.24. Mutations 350 → **387**. **11778 → 12009**. |
| 0.24.0 | 11778 | **Mineure — nouveaux checks : comptes, noyau, privilèges, chaîne d'approvisionnement, plateforme (BREAKING : scores).** Cinq nouvelles sections et huit checks étendus, chacun avec une garde `tests/test_v0240_*` et une mutation (301 → 350). Un stress test complet sur huit machines réelles (Mint, Ubuntu Server 26.04, Pi Zero W, Kali, Fedora 44, openSUSE Leap 16, Alpine 3.24, Debian 13) — baseline, A/B contre 0.23.0, matrice CLI, les deux polarités de chaque nouveau check, entrées hostiles (FIFO, lien cassé, répertoire) sur chaque nouveau chemin, aller-retour `--fix`, intégrité — a trouvé quatorze défauts, tous corrigés et épinglés avant la sortie. Une garde a été prise inerte par sa propre mutation et réparée (un test qui remplaçait la constante qu'il protégeait). |
| 0.23.0 | 11246 | **Mineure — intégrité des paquets opt-in `--exhaustive`, prérequis pare-feu backend-neutre (renommage de clé BREAKING).** Aucun changement score/schéma/ordre CSV ou détection ; aucun score ne bouge sur un hôte existant. **(D)** nouveau flag `--exhaustive` + `package_integrity` (INFO-only) : `debsums -c`/`rpm -Va`/`apk audit`/`pacman -Qkk`, filtré conf (flag `c` de rpm ; `/etc` sinon), **garde anti-hang** 1800 s avec kill du groupe, outil absent/timeout → « non vérifié » honnête (inconnu ≠ propre) ; exclu du run par défaut (garde `test_v0230_package_integrity.py`, mutations `package_integrity/config-files-reported-as-tampered` + `.../tool-missing-read-as-clean`). **(B)** `prerequisites.ufw_missing` → `prerequisites.firewall_missing` (renommage **BREAKING**), nft-aware : crédite un ruleset nftables filtrant en INFO (`firewall.netfilter_active`), n'alerte que si rien ne protège l'hôte, remédiation distro-aware ; non-déductif donc aucun score ne bouge (garde `test_v0202_firewalld_recognized.py::TestFirewallCheck` 3 polarités, mutation `firewall/no-frontend-credits-despite-unprotected-netfilter`). **Doc** : nouveau `DOCTRINE.md` (22 principes), `CONVENTIONS.md §9`, fix datation Tier 1. Compteurs : locale 2640→2652, sections 50→51, modules 59→60, `_PREFIX_TO_DOMAIN` 60→61, mutations 295→301 (explain/CIS inchangés 208). **6 machines réelles, 0 régression** (Pi Zero · Mint · Ubuntu 26.04 Py3.14.4 · Fedora 44 Py3.14.3 · Kali Py3.14.7 · Debian 13) : les 2 vérificateurs testés sur matériel, garde anti-hang validée sous famine, prérequis pare-feu vérifié dans ses trois états. **11220 → 11246** (gardes package_integrity + polarité pare-feu + instances de contrat des nouvelles mutations). |
| 0.22.1 | 11220 | **Correctif — précision wording SUID, timeout de scan SUID, honnêteté de la sortie + UX de premier run.** Aucun changement de formule de score/schéma/ordre CSV ou règle de détection (deux sorties observables changent : le timeout allongé peut laisser l'audit SUID se terminer sous charge ; le fix IPv6 retire un faux OK de couverture). **(1)** Wording `suid_audit.writable_suid` (EN+FR) distingue SUID-root (root direct) de SGID / SUID non-root (chemin de privesc) — l'ancien « s'exécute en tant que propriétaire / root local immédiat » sur-généralisait SGID. **(2)** `_FIND_TIMEOUT` 15→30 s : hôte affamé en CPU (Ubuntu chargée, microk8s) atteignait le plafond 15 s → « SUID scan skipped » ; 30 s laisse un hôte chargé finir (normal ~2 s ; skippe toujours honnêtement si pathologiquement affamé). **(3)** Cohérence IPv6 : « couvert par des règles UFW (v6) » n'est plus affirmé quand UFW IPv6 est désactivé (condition `is True` et non `is not None` ; garde `TestUfwV6CoverageClaimHonesty` + mutation `ipv6/coverage-claimed-when-ufw-v6-disabled`). **(4)** Verdict logs UFW « aucune menace détectée » → « aucun motif d'attaque reconnu dans les événements analysés ». **(5)** `--manage-logs` sur une install fraîche (pas encore de dossier de logs) route vers le mode texte au lieu de flasher un écran curses vide et sortir en silence (garde `test_manage_logs.py::TestNoLogDirRoutesToPlain`, mutation `manage-logs/no-dir-enters-curses-silently`). **(6)** Découvrabilité au premier run : BOB imprime un rappel `--install-completion` d'une ligne à la fin de chaque audit interactif tant que la complétion n'est pas installée (TTY-only, supprimé sous `--quiet` ; garde `test_v0221_completion_hint.py`, mutation `completion/hint-shown-when-already-installed`). Relevé lors de la revue post-publication de l'audit 0.22.0 et de l'usage au premier run ; une refonte de score « latent vs actif » (Telnet enabled-mais-inactif) reportée au backlog. Le `--fix` de writable_suid affiche toujours `chmod go-w` sans l'auto-appliquer (by design). **11199 → 11220** (3 gardes IPv6 + gardes manage-logs et completion-hint + les instances de test de contrat des nouvelles mutations). |
| 0.22.0 | 11199 | **Mineure — cinq nouveaux checks de couverture.** Trois INFO-only, deux peuvent déduire sur un hôte concerné. **blacklist de modules noyau** (INFO, CIS §3.4) — modules rarement utiles ni chargés ni blacklistés sous modprobe.d ; un finding agrégé (garde `test_v0220_module_blacklist.py`, mutation `module_blacklist/candidate-not-flagged`). **nœuds /dev privilégiés** (INFO) — accès monde sur /dev/mem,/kmem,/port + disques bruts, stat-only (garde `test_v0220_dev_privileged.py`, mutation `dev_privileged/world-access-not-flagged`). **enforcement de signature de module** (INFO, intégré à kexec/lockdown) — module.sig_enforce + kernel.modules_disabled (mutation `kexec_lockdown/module-sig-enforced-misread`). **binaires set-id modifiables par groupe/autres** (ALERT −3) — root local immédiat, signalé même pour les noms en whitelist, fix `chmod go-w`, `--explain suid_audit.writable_suid` (mutation `suid_audit/writable-setid-not-flagged`). **intégrité du PATH de root** (WARN −1) — PATH configuré (ENV_SUPATH de login.defs, secure_path de sudoers, pas os.environ) avec composants world-writable/`.`/relatifs, `--explain root_path.dangerous` (garde `test_v0220_root_path.py`, mutation `root_path/world-writable-component-not-flagged`). Explain 206→208 (57 préfixes), refs CIS 206→208, locale 2606→2640, sections filtrables 47→50, mutations 290→295. **Field-testé en VM locale** : Arch (glibc/pacman/systemd/Py3.14) + Alpine (musl/apk/Py3.12) — conforme aux oracles, allers-retours des deux côtés, EN+FR propre. **11119 → 11199**. |
| 0.21.3 | 11119 | **Correctif — BOB lit les vrais chemins de config de la distribution, pas seulement ceux de Debian : `/usr/etc`, doas, précédence SELinux.** Quatre angles morts de mécanisme distro issus de la campagne terrain v0.21.2 (openSUSE Leap 16, Alpine 3.24 fraîche), chacun ne changeant la sortie que sur le layout concerné. **(1)** audit SSH aveugle sur `/usr/etc` (MEDIUM-HIGH) — openSUSE place `sshd_config` sous `/usr/etc`, BOB ne lisait que `/etc`, ne suivait jamais l'`Include` des drop-ins, rapportait les défauts OpenSSH, masquant un vrai `PermitRootLogin yes` ; retombe désormais sur `/usr/etc/ssh/sshd_config` (garde `test_v0213_sshd_config_usr_etc_fallback.py`, mutation `ssh/usr-etc-sshd-config-not-read`). **(2)** doas audité (MEDIUM) — `permit nopass` dans `/etc/doas.conf` (root sans mot de passe Alpine/OpenBSD, équivalent `NOPASSWD:ALL`) était invisible ; désormais WARN −2 avec `--explain file_perms.doas_nopass_all` (garde `test_v0213_doas_audit.py`, mutation `file_perms/doas-nopass-not-flagged`). **(3)** SELinux permissive plus mal diagnostiqué en AppArmor-off (MEDIUM) — la branche AppArmor-off cède à SELinux quand il est le MAC installé (garde `test_v0213_mac_policy_selinux_precedence.py`, mutation `mac_policy/apparmor-off-steals-selinux-permissive`). **(4)** fallback `/usr/etc` login.defs + sudoers (LOW) (garde `test_v0213_usr_etc_login_defs_sudoers.py`, mutations `password_policy/login-defs-usr-etc-not-read`, `file_perms/sudoers-usr-etc-vendor-not-read`). Explain 205→206, refs CIS 205→206, locale 2595→2606. Le score ne change que sur les layouts concernés. **Trois findings de moindre sévérité aussi corrigés** : banner firewalld stoppé désormais « installed (inactive) » (garde `test_v0213_firewalld_banner_presence.py`, mutation `sysinfo/firewalld-stopped-reads-not-installed`) ; doas/bbsuid reconnus SUID standard (garde `test_v0213_suid_doas_bbsuid.py`, mutation `suid/doas-flagged-unexpected`) ; conseils restart SSH OpenRC-aware (garde `test_v0213_openrc_fix_wording.py`, mutation `locale/ssh-restart-hint-systemd-only`). **11053 → 11119**. |
| 0.21.2 | 11053 | **Correctif — un FIFO sur `/etc/ssh/sshd_config` ne fait plus hanger l'audit.** Aucun changement de score/schéma/verdict. Le snapshot ssh sondait la config par un `open("rb")` brut (distinguer absent/illisible/lisible) ; `open` sur un FIFO bloque pour toujours, donc `mkfifo /etc/ssh/sshd_config` faisait hanger tout l'audit — classe FIFO samba (v0.20.1) à un probe-open dédié que la garde `read_text_capped` n'atteignait pas. Fait désormais un `stat` d'abord (ne bloque jamais) et échoue fermé sur un non-régulier (illisible, jamais parsé, pas de fallback aux défauts sshd). Garde `test_v0212_sshd_config_no_hang.py` (watchdog SIGALRM levant une `BaseException` — un `TimeoutError` est un `OSError` que le `except OSError` du probe avalerait), mutation `ssh/fifo-sshd-config-blocks-open`, tuée. Trouvé par un stress test Debian exhaustif (38 cmds CLI, entrées hostiles × 22 chemins, polarité détection) par ailleurs propre. **11048 → 11053**. |
| 0.21.1 | 11048 | **Correctif — justesse documentation, cinq entrées `--explain` complétées, gardes anti-dérive ; aucun changement de score / schéma JSON / ordre CSV / comportement des checks.** **Cinq explains complétés** (`hardening.icmp_broadcast_enabled`, `kernel_modules.kernels_obsolete`/`kernels_reboot_pending`/`kernels_update_available`, `mac_policy.apparmor_complain_profiles`) → explain 200→205 clés / 56 préfixes, `cis_refs` 204→205 ; celui d'apparmor-complain rencontré sur le terrain sur un vrai Debian trixie. **Passe de justesse doc** : SNAPSHOT *Numbers at a glance* gelée à v0.14.1 (domaines 7→6, `_PREFIX_TO_DOMAIN` 36→57, filtrables 38→47, lignes LoC/version — layout `| Métrique | N |` qu'aucune garde ne voyait) ; README_DEV gelé ~v0.13.x (arbre/table sans 9 modules — `raspberry_pi` + les 8 checks v0.21.0 — `schema_version` 1→3, `docker`→`container`, comptes lignes/tests/locale périmés) ; contrat CSV 12→16 col ; table CLI + `--test-email` ; breakdown CIS + ~30 LoC ; derniers « 7 domaines ». **`report_markdown`** version ufw dé-`v`. **Quatre nouvelles gardes + un test relique corrigé**, chacune mutation-testée : `test_v0211_live_count_claims.py` (table nombre-en-second + breakdown CIS par catégorie + total locale + compte modules ; mutations `docs/glance-table-value-drifts`, `docs/module-count-stale-again`), `regen_loc.py` étendu (table hotspot + LoC arbre), et `test_get_public_ip_offline_skips_urllib` corrigé (patchait un seam `sysinfo.urllib` `raising=False` inexistant → vrai `urllib.request.urlopen` ; mutation `sysinfo/offline-still-calls-urlopen`). Audit tests reliques sinon propre (0 skip mort, toutes les mutations tuent). **Field-testé sur 8 machines réelles** (Debian/Ubuntu/Fedora/openSUSE/Alpine/Kali/Mint/Pi — desktop+serveur, systemd+OpenRC, SELinux+AppArmor, firewalld+nft, SSD+mécanique), 0 bug, résultats différenciés selon le contexte. Runtime 9 s – 2 min 14 s (disque/CPU/services, pas l'architecture). **10950 → 11048**. |
| 0.21.0 | 10950 | **Mineure — six nouvelles sections de vérification, et le préfixe « v » de SemVer abandonné partout.** **SemVer** : l'affichage de version (bandeau, `--version`, en-tête d'aide, JSON, webhook, tampon de rapport, badge shields) et les tags git utilisent désormais `0.21.0` nu — sans `v` ; le workflow de publication accepte le sans-`v` `[0-9]+.[0-9]+.[0-9]+` et l'ancien `v*` ; formalisé dans `CONVENTIONS.md §8`. Garde `test_v0210_semver_no_v_prefix.py`, mutation `versioning/help-header-readds-v-prefix`, tuée. **Six nouveaux checks**, chacun `Snapshot.from_system()` + `check_*` pur, sensible au profil, non-dogmatique (inconnu/illisible ≠ propre ; pas d'auto-édition de PAM/fstab) : **GRUB** — `grub.cfg` lisible monde/groupe WARN (escaladé sur un hash `password_pbkdf2` lisible), pas de mot de passe de boot INFO (CIS 1.4.1) ; **CUPS** — `Listen` non-loopback WARN (`cupsctl --no-remote-any`), Browsing INFO ; **durcissement montages** — `nodev`/`nosuid` absents sur un `/tmp`,`/var/tmp`,`/dev/shm` séparé WARN, `noexec`-seul absent INFO, non-séparé INFO sans pénalité (piège CIS partition séparée évité) ; **core dumps** (INFO) — `core_pattern` + `Storage=` systemd + `hard core 0` ; **kexec/lockdown** (INFO) — `kexec_load_disabled` + `/sys/kernel/security/lockdown` ; **verrouillage PAM** — pas de `pam_faillock`/`pam_tally2` dans la pile auth WARN −1 sur serveur, INFO sur desktop/workstation (CIS 5.3.2). Ensemble explain 197→198 clés / 53→54 préfixes, cis_refs 202→204. **chiffrement du disque** (`disk_encryption`) — racine sur LUKS/dm-crypt via `/proc/mounts` + parcours de la pile dm (LVM-sur-LUKS reconnu) ; WARN sur desktop/workstation à racine nue, INFO sur serveur, N/A conteneur, inconnu si non résolu ; bonne pratique, `_MANUAL_BY_DESIGN` (le FDE est destructif/à sens unique). **polkit** (`polkit`, contrôle-d'accès) — un `.rules`/`.pkla` (ou répertoire `rules.d`) modifiable par non-root est un chemin de privesc (polkit évalue les règles en tant que root) → WARN + correctif `chown/chmod` ; `.pkla` legacy `ResultAny=yes` → INFO ; le JS des règles délibérément non parsé pour YES (bruit). Gardes `test_v0210_{grub_bootloader,cups_service,mount_hardening,core_dumps,kexec_lockdown,faillock,disk_encryption,polkit}.py`, huit mutations (`grub/loose-perms-not-flagged`, `cups/exposed-listen-not-flagged`, `mount_hardening/loose-options-not-flagged`, `core_dumps/storage-none-not-recognised-disabled`, `kexec_lockdown/locked-read-as-not-locked`, `faillock/server-lockout-gap-not-flagged`, `disk_encryption/plain-root-read-as-unknown`, `polkit/group-writable-rule-not-flagged`), toutes tuées. Vagues 1–3 de l'arc de croissance des checks v0.21.x. |
| v0.20.5 | 10762 | **Correctif — deux corrections de justesse trouvées sur une Kali réelle.** **Ligne ssh du résumé** : `compute_exposure` bâtissait son verdict ssh sur les clés de sévérité bad seulement, si bien que sur un hôte LAN/desktop (où `PasswordAuthentication yes` est INFO, pas WARN) il retombait sur « clé uniquement, connexion root désactivée » alors que password auth était actif — le résumé contredisant son propre constat détaillé (mesuré sur Kali réelle). Consulte désormais `all_keys` (inclut INFO) → « connexion root restreinte, auth par mot de passe active (OK pour ce contexte) » ; le vrai clé-uniquement garde sa ligne, « désactivée » → « restreinte » (prohibit-password autorise le root par clé). **NOPASSWD groupe vide** : le `%kali-trusted ALL=(ALL:ALL) NOPASSWD: ALL` de Kali sur groupe vide ressemblait à un grant live ; résout maintenant l'appartenance (secondaires + GID primaire) et le signale « latent — aucun membre », en gardant le WARN + déduction ; un groupe non résolvable n'est jamais déclaré vide. **Glance updates rolling** : « mises à jour sécurité : à jour » en vert alors que 1335 updates en attente — Kali (comme Arch/Alpine) n'a pas de canal `-security`, donc 0 classé sécurité et le glance lisait sécurisé. `UpdatesSnapshot.security_channel_present` (False pour pacman/apk, et apt quand `apt-cache policy` sans suite `-security` ; défaut True) pilote maintenant un INFO `updates.no_security_channel` et un glance « ⚠ pas de canal sécurité pour classer » ; un canal propre lit toujours « à jour » (chemin Debian/Ubuntu inchangé). Affichage seulement, INFO. Reste de la passe propre (AppArmor 0-profil via securityfs kernel, desktop auto-détecté, 1335 updates comptés). Guard `test_v0205_kali_findings.py`, mutations `exposure/ssh-summary-ignores-info-password-auth` + `file_perms/nopasswd-empty-group-not-flagged` + `updates/no-security-channel-not-flagged`, tuées. |
| v0.20.4 | 10735 | **Correctif — le check microcode nomme le bon paquet sur openSUSE/zypper.** Le check d'actualité du microcode mappe un vendeur (`microcode-amd` / `microcode-intel`) au paquet qui le fournit, par gestionnaire de paquets ; la colonne zypper manquait, donc sur une vraie openSUSE Leap 16 (AMD) `microcode_name_known` valait False et le constat se lisait « paquet microcode inconnu / aucun gestionnaire de paquets disponible » — trompeur, car `detect_install_manager` renvoyait `zypper` et les requêtes de paquets marchaient ; le vrai verrou était le nom absent, qui plafonnait le domaine à une borne haute de 8. Les maps portent maintenant `"zypper": "ucode-amd"` / `"zypper": "ucode-intel"`, si bien que la sonde adossée à rpm trouve le paquet installé et le check rapporte « ✔ microcode installé », score 8 ferme. Un balayage cross-distro a confirmé que zypper était le seul trou (apt `amd64-microcode`, dnf `amd-ucode-firmware` field-confirmés sur AMD ; apk/pacman standards). Trouvé lors d'une première passe openSUSE Leap 16 réelle (firewalld + SELinux enforcing + zypper, Python 3.13). Guard `test_v0204_opensuse_microcode.py`, mutation `microcode/opensuse-name-unmapped`, tuée. **Visibilité firewalld** : la ligne créditée « la zone autorise … » était bâtie sur `--list-services` + `--list-ports` seulement, si bien qu'un port ouvert par une rich rule `accept`, un forward-port ou les sources d'une zone était invisible ; `FirewalldStatus` lit désormais `--list-rich-rules` / `--list-forward-ports` / `--list-sources` et `allows_summary()` intègre les ports de rich rule `accept` (`5432/tcp (rich)`) et forward-ports à la ligne, les règles de déni jamais montrées comme autorisations. Affichage seulement (les checks utilisent firewalld comme booléen, aucun verdict ne bouge). Field-validé sur Fedora 44 réelle (rich rule 5432/tcp + forward-port affichés). Guard `test_v0204_firewalld_rich_rules.py` (14 tests), mutation `firewalld/rich-rule-port-omitted-from-allows`, tuée. |
| v0.20.3 | 10709 | **Mineure — durcissement conteneurs Podman, état des services packagés en snap, et auto-détection du profil desktop ; trois trous de scope fermés, chacun field-validé sur matériel réel.** **Podman** : le durcissement conteneurs était Docker-only — un conteneur `podman run --privileged` était invisible (mesuré sur Fedora 44 réelle). `DockerAuditSnapshot` scanne désormais docker *ou* podman via un parser `inspect` partagé (JSON compatible Docker), mémorise le `runtime`, le nomme dans la cmd de remédiation, accepte les deux sockets, et saute la section userns (Docker-only) pour podman (`test_v0203_podman_container_audit.py`, mutation `podman/container-audit-is-docker-only`). Field-validé : conteneur podman privilégié flaggé (−1). **Services snap** : `_detect_state` itérait les noms d'unités deb et disait un service snap arrêté ; mesuré sur Ubuntu 26.04 réelle où le snap Nextcloud servait en 200 pendant que BOB disait « ne tourne pas ». Résout maintenant `detection.snap` via `snap services <pkg>` (`test_v0203_snap_service_state.py`, mutation `snap/service-state-ignores-snap-units`) ; field-validé : Nextcloud lu actif, le compare montre le flip inactif→actif. **Auto-détection desktop** : le profil de repli était un `server` en dur, trop strict sur les hôtes graphiques ; désormais `desktop` quand un display-manager est actif, un profil explicite/sauvé gagnant toujours (`test_v0203_desktop_profile_autodetect.py`, mutation `profile/active-display-manager-not-read-as-desktop`). Field-validé sur Fedora + Mint (desktop) et Ubuntu Server — ce dernier a **attrapé une sur-détection** (`graphical.target` seul, sans DM actif, lu comme desktop) que le field-test a trouvée et le guard a été corrigé pour la rejeter. containerd/CRI reste une suite documentée. 3 nouvelles mutations, toutes tuées. |
| v0.20.2 | 10676 | **Mineure — reconnaissance de firewalld (famille RPM/SUSE), un banner nommant le front-end pare-feu + le gestionnaire d'init de chaque distro, et sept angles morts d'une passe CLI exhaustive sur une vraie Fedora 44.** BOB était 100 % UFW-centrique et déclarait une Fedora protégée par firewalld « UFW pas installé / grand-ouvert » ; un `FirewalldStatus` partagé (`firewall-cmd`) est câblé dans les checks firewall, iptables/nftables, firewall-stack, ipv6, services et ports — firewalld crédité par zone, politique de base ACCEPT expliquée, IPv6 lu comme filtré par firewalld, conseil par port reformulé, sa propre table nft plus « en parallèle d'UFW ». Risque ÉLEVÉ→MOYEN, score 6→7 ; crédit conditionnel (firewalld arrêté → ÉLEVÉ ; port de zone reflété en direct) — deux polarités field-validées, plus un roundtrip `--fix --apply` sysctl sur RPM. Banner affiche firewalld + Init (systemd/OpenRC/…). Angles morts : **faux négatif cockpit socket-activé** (`cockpit.service` static+inactive, `cockpit.socket` active sur 9090 lu « ne tourne pas » — fix ssh-socket v0.20.1 généralisé au cas service-inactif, `test_v0202_socket_activated_static.py`) ; `--min-level` laissait fuir les INFO/OK méta imprimées en direct (filtrées à la primitive) ; `--watch` déversait les blocs contexte-de-risque à chaque cycle (silencieux à l'écran sous quiet) et bloc-bufferisait une fois pipé (line-buffered) ; message `--output-dir` localisé ; `--lang <inconnue>` avertit désormais. Clés OK firewalld de `--explain` laissées par design. Install/désinstall/réinstall vérifiés. Guards : `test_v0202_firewalld_recognized.py`, `test_v0202_blind_spots.py`, `test_v0202_socket_activated_static.py` ; 11 nouvelles mutations, toutes tuées. |
| v0.20.1 | 10603 | **Correctif — six fixes récoltés en stress-testant v0.20.0 sur du matériel réel** (un Raspberry Pi, une passe locale exhaustive à `/etc` hostile, et une vraie machine Debian 13 en vrai root sur ~25 angles dont un reboot physique). **blocage FIFO samba** : `_read_smb_conf` passait le chemin à `configparser.read` (`open().read()`, sans garde), donc un `mkfifo /etc/samba/smb.conf` faisait pendre `--check samba` indéfiniment — le blocage exact que `read_text_capped` devait empêcher en v0.14.1 ; désormais routé par le lecteur borné (`test_v0201_samba_fifo_hang`, mutation `robustness/samba-conf-read-bypasses-fifo-guard`, répertoire comme tueur déterministe). **3 failles d'injection ANSI** dans l'affichage à rendu direct fermées — nom d'interface, point de montage/périphérique disque et `Deduction.reason` passent le même assainisseur que `Finding.message` (`test_v0201_display_injection`, mutations `injection/*`). **Span de score** s'élargit maintenant pour un domaine actif partiellement aveuglé, pas seulement entièrement (mutation `span/partial-blinding-not-widened`). **Fix-qui-ment** : le `chmod` des scripts de timer systemd inscriptibles par tous ne couvrait que les cinq premiers ; désormais chacun (mutation `fix-lies/timer-chmod-caps-at-five`, roundtrip sur vrai systemd). **Faux négatif** : sur disque lent `apt-get -s dist-upgrade` (47 s, 468 en attente) dépassait le timeout de 30 s et son résultat vide était lu comme zéro, masquant 322 updates de sécurité en « état incohérent » ; passe désormais par `run_result` avec timeout 90 s + fallback `apt list --upgradable` (`test_v0201_apt_dist_upgrade_timeout`, mutation `updates/dist-upgrade-timeout-read-as-zero`). **Budget disque lent** : le même upgrade de 468 paquets a pris ~25 min via `--fix --apply`, au-delà du cap de 900 s, le stoppant à mi-chemin ; `_TIMEOUT_PACKAGE` porté à 3600 s (garde plancher 300→1800, mutation `fixes/package-budget-back-to-thirty-seconds`). **Faux positif** : sur Ubuntu 24.04+ ssh est socket-activé (ssh.service désactivé, ssh.socket activé) et BOB avertissait « actif mais ne redémarrera pas automatiquement » — le détecteur d'état lit désormais un trigger *activé* comme redémarrage-au-boot (`test_v0201_active_socket_service_restarts`, mutation `services/socket-activated-active-service-warns`). **UI** : `--manage-logs` cachait la dernière entrée derrière le pied de page — la liste des rapports est le seul écran à deux lignes d'en-tête et `body_h` n'en réservait qu'une, donc la fenêtre de scroll dépassait d'une ligne les lignes dessinées (garde pilotant le rendu `test_v0201_manage_logs_viewport`, mutation `tui/log-list-off-by-one-header`). **Flake** : le contrôle de mort du petit-fils ré-échantillonne la vivacité avant de conclure. |
| v0.20.0 | 10539 | **BREAKING — scores par domaine réalignés 1:1 sur les six groupes affichés.** Les domaines de score étaient sept (`ssh`, `samba`, `file_perms`, `updates`, `hardening`, `disk`, `firewall`) et ne coïncidaient pas avec les six groupes affichés : « Santé des disques 10/10 » s'affichait alors que les constats disque défilaient sous SANTÉ & RÉSILIENCE, et les outils de détection avaient un groupe mais aucun domaine de score. Les domaines sont maintenant exactement `firewall_network`/`exposure_services`/`access_control`/`system_hardening`/`health_resilience`/`detection`. Nouvelle garde `test_v0200_domain_group_alignment` : lit le runner et échoue si une section est affichée sous un groupe mais scorée sous un autre ; mutation `domain-alignment/detection-scored-as-hardening` le prouve. BREAKING pour les consommateurs JSON de `domain_scores`. **Aussi — deux fixes-qui-mentent de plus fermés** (ufw-IPv6 et umask) : le `sed` matchait un motif trop littéral, no-op sur `IPV6 = no`/`IPV6=NO`/`umask<tab>002` ; matche désormais ce que la détection matche, avec une garde round-trip forge→fix→re-détecte (`test_v0200_config_fix_matches_detection`) + 3 mutations. **UX** : le banner affiche un logo de distro (emoji) à côté du nom de l'OS ; `test_v0200_distro_logo` épingle le mapping et l'invariant mono-code-point-Wide qui garde le cadre aligné (+1 mutation). |
| v0.19.0 | 10486 | **Une remédiation qui s'applique sur les configs modernes Include/drop-in — field-testée sur un vrai Pi Zero W (Samba 4.22) ; `updates` rendu cross-distro sur des VMs réelles ; les vérifs symlink de frontière de confiance échouent fermé sous refus Python 3.14.** Validée contre le parseur natif du service (`testparm`, `sshd -T`) + round-trip. **samba** : les fixes SMB1/signature/map ajoutaient sans supprimer ; samba est dernière-gagne, `testparm` gardait la mauvaise valeur, et le parseur première-gagne de BOB lisait alors le constat *résolu* — un fix qui ment. Désormais supprime-puis-insère. **ssh** : `PermitRootLogin`/`PasswordAuthentication`/`MaxAuthTries` éditaient le main, mais OpenSSH lit `sshd_config.d/*.conf` en premier (`50-cloud-init.conf` avait `PasswordAuthentication yes`) ; le fix écrit désormais un `00-bob-hardening.conf` gagnant. **updates** : était apt-only (aveugle sur 4/5 familles — un hôte Fedora avec 93 MàJ de sécurité en attente lisait « no apt ») ; détecte désormais dnf/zypper/pacman/apk et lit chacun via son propre résolveur, avec une commande de mise à jour par gestionnaire et la déduction −2 sécurité (pacman/apk sans canal sécurité → INFO régulier). Fixtures épinglées sur la sortie VM réelle. **robustesse** : `_is_safe_config_path`/`_is_safe_user_path` utilisaient `Path.is_symlink()`, qui sous 3.14 répond False à un refus → un symlink que BOB ne peut lstat se lisait « sûr » ; désormais `strict_is_symlink` + fail-closed (indéterminable → non sûr), avec un test de polarité sur refus mode-000. |
| v0.18.3 | 10406 | **`--manage-cron` se recompose à la largeur ; audit pathlib-3.14 lots 1–4.** L1 `/etc/sudoers.d`, `/etc/ssh`, `/etc/cron.d`, `/var/log/journal` ; L2 backup (config refusée → « installé », pas un crash) ; L3 `/etc/letsencrypt/live` + `/etc/ssl/private` (`glob()` avale le refus de lecture → `iterdir()`) ; L4 base AIDE/Tripwire (un répertoire refusé était un faux WARN à −1 pt → `file_integrity.db_unknown`). Un répertoire refusé se lit non-établi, et ne *baisse* plus le score. |
| v0.18.2 | 10321 | **`--install-completion` affichait des clés de locale entre crochets** — sa branche dans `__main__` sautait `i18n.init()` ; trouvé en validant BOB sur le Pi Zero W. Guide Pi étoffé (venv, invocation). |
| v0.18.1 | 10314 | **La détection de force brute SSH était aveugle sous OpenSSH ≥ 9.8** — trouvé sur un vrai Raspberry Pi Zero W. |
| v0.18.0 | 9959 | **BOB lit OpenRC.** Tout service d'un hôte sans systemd revenait UNKNOWN — honnête et inutile, puisque Alpine, Gentoo et Devuan tournent sous OpenRC. Le contrat est mesuré sur Alpine Linux 3.22 : `rc-service status` sort en 0 démarré, 3 arrêté et 1 pour un service inconnu, tandis que l'existence est tranchée par `/etc/init.d/<nom>` — une sonde qui n'a pas pu tourner n'est donc jamais lue comme un démon arrêté, l'erreur que la v0.17.1 a dû défaire quatre fois. `CommandResult` porte désormais le code de sortie, car `ok` confondait « sorti en 3 » et « n'a pas pu démarrer ». Les commandes de remédiation suivent le système d'init et non son orthographe : `rc-service sshd restart`, et un `enable` en deux verbes. Vérifié en exécutant la commande résolue sur les deux types d'hôte. **BREAKING** — UNKNOWN devient un vrai état sur les hôtes OpenRC : verdicts, scores et références y bougent ; rien ne change sous systemd. |
| v0.17.1 | 9528 | **Une VM Fedora réelle a trouvé ce qu'aucun conteneur ne pouvait** : un service que BOB croyait arrêté retirait son propre port de l'audit. Apache actif, activé, en écoute sur `*:80` — aucun avertissement. Le registre déclarait son unité `apache2` (Fedora livre `httpd`), et le runner créditait son port comme « déjà traité par services » quel que soit le verdict, si bien que la section ports le sautait. Noms d'unités mesurés avec `dnf repoquery -l` ; le port n'est crédité que si le service a été jugé actif. **Une Debian 13 réelle en a ensuite trouvé deux autres, tous deux dans `--fix --apply`** : le délai de 30 s tuait `sudo` et rien en dessous, si bien qu'`apt-get upgrade` continuait orphelin pendant que BOB annonçait « 0 correction sur 1 appliquée » et sortait, laissant des paquets dépaquetés mais non configurés — les corrections tournent désormais dans leur propre session, les transactions de paquets reçoivent des minutes, et une commande que BOB a cessé d'attendre est un *résultat inconnu*, jamais un *à faire vous-même*. Et la correction n'aurait pas pu appliquer une mise à jour noyau : la détection utilise `apt-get -s dist-upgrade` là où la correction lançait `upgrade` simple, qui garde en arrière les nouveaux paquets, sort en 0, et affichait `✔ Appliqué` en six secondes sans rien installer. Un cinquième : la réserve de fraîcheur SSH se déclenchait sur quatre millisecondes — `systemctl` répond à la seconde entière, `st_mtime` non, si bien qu'une modification suivie d'un rechargement, faite correctement, affichait « modifié à 15:25, après … à 15:25 » et muselait tous les constats SSH en dessous. Six machines réelles au total — Fedora, Debian 13, Kali, openSUSE Leap, Arch, Alpine — ont produit treize commits de correction. openSUSE affichait `User : unknown` là où le noyau identifie le processus, et `UFW : vN/A` à côté de deux voisins disant `not installed`. Arch ne livre pas de binaire `hostname` (`Host : N/A`) et nomme l'unité `sshd`, ce qui rendait toutes les commandes de correction SSH inertes sur Arch, openSUSE, Fedora et RHEL. Alpine, sans systemd, s'entendait dire que son sshd en marche était arrêté — l'état indéterminé existait mais était inatteignable sans systemctl. Aucun n'est une régression de la v0.17.0. |
| v0.17.0 | 9240 | **Sur toute la famille RPM, BOB répondait oui à tout paquet soumis.** `rpm -q paquet-inexistant` écrit son erreur sur stdout et sort en 1 ; la table comptait toute sortie comme preuve d'installation, si bien qu'un audit Fedora rendait compte de services non installés (137 findings → 60 ; 76 des 77 disparus étaient des lignes `services.*`) et déclarait le microcode OK sans rien vérifier. Les commandes de remédiation suivent désormais le gestionnaire de l'hôte, depuis des noms *mesurés en conteneur* — `sudo dnf install auditd` n'installe rien. Deux défauts qu'une suite verte sur cet hôte Debian ne pouvait pas voir : `cmd=None` levait dans un check et l'isolation de fautes rendait trois sections « unavailable », et la garde v0.16.4 sur le drapeau non interactif est devenue inerte quand ses littéraux ont emménagé dans une table. **BOB lisait aussi les fichiers de Debian pour décider** : `/etc/pam.d/common-password` est le nom Debian de la pile PAM « password », le check déduisait donc un point sur Fedora, RHEL, openSUSE et Arch sans avoir rien lu — le `system-auth` de Fedora porte `pam_pwquality.so` en ligne 13. Alpine, sans PAM, reçoit désormais « non établi » plutôt qu'une déduction. Et une troisième cachette pour une commande Debian a été trouvée : la prose traduite, où un message disait apt pendant que le cmd du même finding disait dnf. **BOB n'avait pas non plus demandé sur quelle machine il tournait** : sans UEFI il annonçait « Legacy BIOS detected », qu'un Raspberry Pi n'a pas davantage. Une section Raspberry Pi rapporte le `userconf.txt` de l'Imager — un hash de mot de passe sur une partition FAT incapable de le protéger — le marqueur ssh de premier démarrage, et le compte `pi` historique quand il peut se connecter. Pas de test du mot de passe par défaut : `crypt` a disparu de la bibliothèque standard en Python 3.13. Testé sur aarch64 émulé : la branche `/boot/firmware` de Bookworm que la simulation x86 ne pouvait pas atteindre, le hash yescrypt, et le round trip complet `--fix --apply`. Passer toute la suite là-bas a produit cinq échecs — quatre venaient du conteneur en root, le cinquième était réel et ne concernait pas ARM : **`setrlimit(RLIMIT_AS)` retourne un succès sans rien appliquer sous qemu-user**, le bac à sable revendiquait donc un plafond de 256 Mio qu'il n'avait jamais obtenu. La limite est désormais relue ; le test des plugins adverses sonde si elle a pris effet et passe en skip avec cette raison au lieu d'accuser le bac à sable. Cela fait, la suite complète sort en 0 sur aarch64 en utilisateur ordinaire. **La matrice CI a ensuite attrapé ce que rien de tout cela ne pouvait voir** : Python 3.14 change le défaut de `multiprocessing` et abandonne `fork`, si bien qu'un `Process(target=…)` visant une fonction imbriquée lève `PicklingError` — deux sondes écrites pour cette version faisaient exactement cela, passaient de 3.10 à 3.13 et échouaient en 3.14. Le bac à sable de BOB n'a jamais été concerné (il demande `spawn` explicitement et vise une fonction de module) ; les sondes font désormais pareil, et une garde balaie toute la suite à la recherche de cette forme. Un **job CI arm64** tourne désormais sur chaque PR (`ci/arm64_smoke.sh`, piloté depuis `integration.yml` via `docker/setup-qemu-action`) : il refuse de passer si `uname -m` ne répond pas réellement `aarch64` — un job vert qui n'a jamais tourné sur ARM est pire que pas de job — puis vérifie que l'audit sort proprement sans sentinelle ni traceback, que le microcode dégrade, qu'un UEFI absent n'est pas affirmé être un BIOS, et que la section Raspberry Pi se déclenche sur une carte simulée. Les deux contrôles négatifs ont été vérifiés localement : forcer `--platform linux/amd64` échoue sur la garde d'architecture, et réintroduire `Legacy BIOS detected` échoue sur la garde d'affirmation. La suite complète n'y est délibérément pas lancée — environ quinze fois plus lente sous émulation, et la partie sensible à l'architecture est vérifiée directement. **Le wizard cron promettait par ailleurs une remise qu'il n'avait jamais établie.** *« sendmail disponible — les notifications seront envoyées »* était décidé par `shutil.which("sendmail")`, auquel un Postfix installé et jamais configuré satisfait tout en jetant chaque message — et le cas où la promesse échoue est celui que personne ne voit. `bob --test-email` envoie un vrai message par le transport même du script cron et rapporte ce que sendmail a répondu — **éprouvé de bout en bout sur la machine du mainteneur** : sendmail a accepté, et le message est arrivé avec son sujet et son corps intacts après avoir traversé un vrai Postfix, un relais et le filtre anti-spam d'un fournisseur, ce qui est précisément la différence entre accepté et délivré que cette commande existe pour tracer ; une tâche sans adresse, dont le seul canal était cet email, s'entend désormais dire qu'elle ne préviendra personne. Neuf mutations, dont deux existent parce qu'une garde était inerte : le test d'ordre du flush n'affirmait que la non-vacuité de stdout, ce que l'interpréteur garantit à la sortie dans les deux cas, et une garde d'AST passait pendant que l'écran gardé levait `TypeError` à vue — trouvée par une exécution du vrai wizard derrière un pty, et remplacée par une garde qui le rend. |
| v0.16.4 | 8951 | **« Cette garde mord » était une affirmation dans un message de commit, que rien ne revérifiait.** Les 26 mutations derrière les gardes de la v0.16.3 vivent désormais dans `tests/mutations.py` et `scripts/mutate.py` les rejoue en CI, le banc énonçant ses propres contrôles à chaque exécution : les gardes doivent passer non mutées, et un changement qui ne peut rien changer doit survivre. |
| v0.16.3 | 8572 | **Une ligne d'aide, une note de profil, un manuel de référence — trois affirmations sur BOB, aucune vérifiée contre BOB.** Huit passes, ouvertes par cinq assistants et cinq contrats de touches (07-09-2026). Chaque écran interactif inventait ses liaisons et écrivait ses indications à la main ; la ligne n'était traduite que dans `--explain`, si bien qu'un opérateur français lisait du contenu français sous des indications anglaises — la classe fermée par la v0.15.3 pour `--help`. Un socle unique désormais (`↑↓`/`jk`, `PgUp`/`PgDn`, `g`/`G`, `⏎`), chaque écran déclarant ses actions une fois, pied de page et répartiteur en dérivant. `q` ne quitte que depuis une première page ; six écrans imbriqués ont perdu le leur. Une bascule de langue (`l`) sur chaque page de garde, parce que ces assistants tournent sous `sudo` qui réinitialise `$LANG`. Six gardes, testées par mutation ; deux étaient inertes à la première écriture. |
| v0.16.2 | 8328 | **Un plafond affirme une direction, et l'aveuglement n'en a pas toujours une (04-09-2026).** Le plafond de la v0.16.0 tient tant que le domaine du check aveuglé est encore noté ; quand le domaine entier quitte la moyenne, c'est le *dénominateur* qui change et le score bouge imprévisiblement — masquer `/etc/passwd` retire `file_perms` (10/10) et fait passer le score de 7 à **6**, si bien que `≤ 6` affirmait un plafond sous la vérité pendant que le domaine affichait `no action needed`. Trois états désormais, avec l'intervalle (`entre 5 et 7`) déduit de l'échelle [0,10] des domaines plutôt que supposé. Le portail `--target` est passé de `score_is_upper_bound` à `score_is_uncertain`, sans quoi rendre le bornage honnête l'aurait ouvert ; sa garde, épinglée sur un littéral trois versions durant, est devenue comportementale. `--target` gagne aussi `target`/`target_met` en JSON après n'avoir laissé aucune trace machine. Le script cron a cessé d'exporter `PYTHONPATH` sans condition — un assistant lancé depuis un dépôt git envoyait des modifications non commitées à l'audit nocturne. Quatre plus petits du balayage d'options : `--webhook` muet sous `--offline`, `--ignore` acceptant une clé qui ne correspond à rien, une raison fausse au refus de `--quiet --fix --apply`, et un plafond de domaine annoncé comme un plafond de score. |
| v0.16.1 | 8282 | **La v0.16.0 n'avait fermé qu'une moitié de sa propre classe, et l'autre était vivante (04-09-2026).** Trouvé par un balayage local exhaustif de toutes les options et combinaisons (~700 invocations). Un domaine dont l'entrée devient illisible quitte entièrement la *moyenne* du score : masquer `/etc/passwd` retire `file_perms` (10/10) et fait passer le score de 7 à **6** avec des déductions identiques au point près — lu face à une baseline voyante comme `Score dégradé de 1 point(s)`, une régression sur un hôte où seule la vue de BOB a changé. Trois défauts, une racine : `user_accounts.no_passwd` / `no_shadow` étaient hors de `VISIBILITY_KEYS` parce que l'ensemble avait été énuméré **par nom** ; `load_baseline` ne restaurait jamais `unverified`, donc **toute la protection de visibilité de `--diff` était morte hors des tests unitaires**, qui ne passent jamais par le fichier ; et aucune branche n'existait pour un score qui *baisse* sur une exécution plus aveugle. Par ailleurs `--target` imprimait `✔ objectif atteint` alors que la même exécution sortait en 4, et la table des codes de sortie — API publique stable documentée — disait encore « score < N » dans README, README_FR, SNAPSHOT et la page de manuel. `--install-cron` gagne trois écrans fermés (profil / langue / réseau) après qu'un audit programmé s'est révélé tourner en root avec le profil de root ; l'assistant interactif lui-même plantait depuis la **v0.7.0**, 40 versions publiées, parce qu'un tuyau n'est pas un terminal et que tous les tests pilotaient le chemin texte. Sélection curses passée en orange — elle partageait le cyan du bandeau sur les quatre écrans. |
| v0.16.0 | 8152 | **Le score montait quand BOB voyait moins (04-09-2026).** Masquer `/etc/ssh/sshd_config` retire quatre déductions et fait passer le score de 7 à **8**, `degraded_sections` restant vide par contrat. Le nombre est désormais rendu comme le plafond qu'il est (`≤ 8/10`), le niveau de risque se lit comme un meilleur cas, la flèche de tendance est retenue tant qu'il est borné, et une ligne Visibilité compte les sections non entièrement lues. `logs.brute_found` renommée `blocked_repeat_public`, avec trois surfaces de compatibilité, chacune son test. Une vérité, six rendus — le rapport archivé disait `7/10` là où le terminal disait `≤ 7/10` ; une garde impose désormais à toute sortie de se déclarer, et elle a immédiatement trouvé `--target` satisfiable par un plafond. `bob -q -d` écrivait un rapport de 440 lignes sans bloc de synthèse. `--format=html` plantait avec toute la suite verte. |
| v0.15.5 | 8089 | **Cinq angles de chasse sur une seule question : ce que BOB affirme est-il vérifiable ? (03-09-2026).** Non cassant — sous privilège l'audit est identique octet pour octet avant et après. Le fil : une absence de réponse collapsée en affirmation, sept instances, toutes trouvées avec le même instrument — l'audit aveugle en trois variantes (outil retiré, outil présent mais refusant, fichier masqué par `mount --bind /etc/shadow`). Rendement mesuré sur la campagne : 7 → 2 → 1 → 1 → 1 → 0 défauts par angle, avec des taux de rejet documentés croissants. |
| v0.15.4 | 7958 | **Le backlog, vidé d'un seul coup (02-09-2026).** 🔴 **BREAKING sur un numéro de patch, délibérément** — voir la note de versionnage du changelog. Sept items de backlog et les trois dents que la v0.14.0 avait reportées : conteneur `privileged` −3 / `CAP_SYS_ADMIN` −2 / seccomp désactivé −1, field-testées contre quatre conteneurs podman réels (un conteneur par défaut ne perd toujours rien) ; socket orpheline non-loopback −1 ; user-data cloud lisible par tous −2 ; et la parité de scoring nftables, qui s'est révélée être une **fausse** déduction — `iifname` non lu, pénalisant un hôte correctement durci. IMDS-sans-IMDSv2 **retiré, non reporté** : l'application ne se lit pas depuis l'hôte, aucun banc ne l'aurait débloqué. Aussi : `config_key` retiré, titres des releases corrigés, synonymes samba `writeable`/`directory`, port systemd d'ollama, et quatre gardes permanentes (aucune option analysée sans lecteur, aucune fonction publique orpheline, aucun WARN inexplicable, aucun binaire système non gardé dans un test). |
| v0.15.3 | 7743 | **Quatre défauts vieux de douze à quatorze versions (02-09-2026).** `-r/--reconfigure` était analysé puis jeté depuis la v0.1.0 — annoncé dans `--help` et deux fois dans le manuel alors que rien ne le lisait. `--help` rendait un anglais identique à l'octet sous `--french`, sur le seul écran qui annonce `--french` ; 83 clés par locale désormais. `--diff` n'affichait **rien du tout** depuis la v0.3.0 : `_silent_mode` le rendait muet et seul `--breakdown` réactivait la sortie. Et une seule ligne de journal « Feb 29 » emportait toute la section UFW, le repli d'année se trouvant hors du garde qui protégeait la construction. |
| v0.15.2 | 7560 | **« Je n'ai pas pu regarder » ne sonne plus comme « rien à voir » (31-08-2026).** Un fichier illisible répondait comme un fichier vide sur tout le chemin d'audit, et `dpkg-query` seul faisait lire chaque service comme NON INSTALLÉ sur quatre des cinq distributions annoncées. Fermé à la racine : `run_result` porte le succès, `path_exists` dégrade au lieu de lever, et `package_installed` parcourt dpkg/rpm/pacman/apk. |
| v0.15.1 | 7288 | **Une seconde chasse, pour éprouver le résultat de la première (31-08-2026).** Angles neufs uniquement : croisement des contrôles qui se recouvrent, ce qu'aucun audit module par module ne peut voir. Porte la passe documentaire reportée de v0.15.0. |
| v0.15.0 | 7220 | **Exactitude des verdicts (31-08-2026).** Tests différentiels contre l'analyseur qui fait autorité (`sshd -T`, `ssh -G`, `cvtsudoers -f json`) au lieu d'attentes écrites à la main. Une classe de défaut domine : les motifs écrits sur la forme *propre* d'une ligne cessaient de correspondre dès qu'un opérateur ajoutait un commentaire final — une règle UFW `allow from anywhere` commentée n'était pas détectée, et `NOPASSWD: ALL # temporaire` était rétrogradé de WARN −2 à un INFO sans score. Chaque correctif est testé par mutation : le défaut est réinjecté et la garde doit échouer. |
| v0.14.1 | 6719 | **Premier patch v0.14.x — sémantique `privileged` + trois campagnes de stress test (30-08-2026).** **Sémantique :** `container_security.privileged` valait `cap_bnd & (1 << CAP_SYS_ADMIN)` — littéralement « CAP_SYS_ADMIN présente » — donc `--cap-add SYS_ADMIN` était rapporté PRIVILÉGIÉ sous le titre *« jeu complet de capabilities »*. Mesuré sur podman : 2149844475 contre **2199023255551** = `(1 << 41) - 1`. C'est désormais le bounding set complet lu depuis `/proc/sys/kernel/cap_last_cap` (borné), plus la clé additive `container_security.cap_sys_admin`. **Campagne 1 — résilience :** `runner._sec` n'avait aucune gestion d'exception, donc un seul check en échec coûtait l'audit ENTIER (exit 3, zéro octet sur stdout) — reproduit avec un octet latin-1 dans un champ GECOS d'`/etc/passwd`. Les sections dégradent maintenant sur place (finding INFO `<section>.unavailable` + nouveau champ JSON `degraded_sections`) ; codes de sortie délibérément inchangés. A nécessité la conversion de 29 sites de snapshot `_sec` impatients en fabriques paresseuses (`--check=ssh` 2,60 s → 1,91 s). `UnicodeDecodeError` échappait à 33 gardes `except OSError` ; `load_history` mourait sur une ligne JSON valide non-objet ; `--lang` acceptait un chemin absolu ; les rapports n'avaient pas `O_NOFOLLOW` ; injection de formules CSV ; garde tiret manquante sur `--profile`/`--check`/`--skip`. **Campagne 2 — les correctifs eux-mêmes :** la barrière pouvait être mise en échec depuis son propre handler (rendu hors du try interne) ; les écritures de rapport n'avaient aucune gestion d'erreur (un tmpfs plein de 64 Ko coûtait tout l'audit) ; `--ignore` faisait taire le score mais pas le terminal (`display_result` parcourt le `CheckResult` brut) ; des séquences d'échappement issues de valeurs système atteignaient le terminal (un *nom de fichier* de script cron portant `\033]0;…\007` réécrivait le titre de la fenêtre) — assaini désormais dans `add_finding`, point unique pour tous les formats ; lectures non bornées sur fichiers non réguliers (plugin lié à `/dev/zero` → OOM ; `--diff=<fifo>` → **blocage indéfini**) fermées par `_atomic.read_text_capped()` ; Ctrl-C affichait un traceback. **Campagne 3 — ce que l'outil dit :** le profil actif n'apparaissait que dans le terminal (désormais champ `profile` en JSON/webhook + en-têtes Markdown/HTML ; CSV délibérément intact) ; `-p NOM` persiste silencieusement comme défaut (non documenté depuis v0.12.1) ; les deux READMEs documentaient `-d` comme « sortie en français ». **Vérifié sain :** 12 000 combinaisons d'argv, 46 sections sous userns restreint, concurrence à 8, tout l'espace de clés i18n (966 littérales + 637 expansions à l'exécution dans les deux locales), invariants de score sur 6 000 états de moteur aléatoires, schéma JSON sur 16 charges utiles, dry-run `--fix` (0 appel subprocess), déterminisme, signaux, un log UFW de 34 Mo. **6590 → 6719 (+129** : 17 privileged + 64 + 32 robustesse + 16 surfaces de contrat). 0 régression. 20 mutations injectées, 20 gardes confirmés les tuer. |
| v0.14.0 | 6590 | **Première release v0.14.x — bundle BREAKING de corrections de contrat (29-08-2026).** **🔴 Le profil d'audit n'atteignait jamais 12 des 14 chemins de résultat** : il incombait à l'appelant d'invoquer `apply_profile()` avant `engine.apply()`, et seuls `_sec` et le chemin plugin le faisaient — 8 overrides livrés dans `desktop.conf`/`workstation.conf` étaient donc inertes, et un hôte LAN avec Samba derrière une règle UFW retournait exit 1 en permanence, rendant inatteignable l'`exit 0` documenté. `ScoreEngine` reçoit désormais `profile=` et applique les overrides dans `apply()`, le point de passage unique. BREAKING sur desktop/workstation (`warning_count` 4 → 2 mesuré en live) ; `server` intact. **La couleur était émise inconditionnellement (BREAKING)** : `bob > fichier` écrivait des codes ANSI ; `supports_color()` existait et n'était appelée nulle part. Câblée avec `--no-color` → `NO_COLOR` → `FORCE_COLOR` → `isatty()`. **Formulation de `--help`** pour les variables de couleur. **Plus** B904/B905, 8 jours de semaine faux dans le packaging, et la table des codes de sortie du README racine (bandes de score inventées → le vrai contrat). **6547 → 6590 (+43**, mutation-testés ; les gardes du profil sont comportementaux et non structurels — l'ancien design était « correct » à chaque site qui y pensait, ce qui explique que la suite passait aussi avant le fix). |
| v0.13.4 | 6545 | **Passe d'exactitude documentaire — corrections factuelles uniquement (28-08-2026).** Audit machine de tout le corpus documentaire. La section sécurité FR était **factuellement inversée** depuis 7 releases mineures ; 5 options CLI étaient indécouvrables ; 29 liens cassés ou fuités. Plus 3 gardes (liens, parité EN/FR par section, surface CLI). **6533 → 6545 (+12).** |
| v0.13.3 | 6533 | **Premier patch de durcissement v0.13.x après la croissance de périmètre de la branche (28-08-2026, additif, sans changement de score).** Hygiène de journalisation (`NullHandler` + `BOB_DEBUG`), performance des runs filtrés (−52 % sur `--check`), un garde de dérive des compteurs documentaires, et une barrière ruff de correction (E9/F/B, rien d'ignoré). **6511 → 6533 (+22).** |
| v0.13.2 | 6511 | **Patch same-day cohérence/sécurité des commandes de finding (21-06-2026, additif, sans changement de score).** Passe de cohérence sémantique par sub-agent sur ~144 commandes (déclenchée par un user remarquant `apt purge` sous « Vérifier : »). **docker `userns_not_configured` 🔴** : la remédiation `tee /etc/docker/daemon.json` écrasait tout le fichier (perte de données) — désormais création-si-absent uniquement (`test -f … \|\| {…}`, sans texte humain), le detail avertit de sauvegarder + fusionner (EN+FR). **kernel `kernels_obsolete`** : `apt purge` destructif déplacé de `cmd_type="check"` (Vérifier ℹ) vers `"fix"` (Que faire →). **kernel `kernels_update_available`** : `cmd_type="action"` invalide → `"fix"`. **garde-fou** : `add_finding` lève sur cmd_type hors `("fix","check")`. L'audit a confirmé que ce sont les seuls bugs de présentation (toutes les autres check-cmds sont des lectures, toutes les fix-cmds des actions, parité de sens EN/FR OK). **6504 → 6511 (+7** : 6 `test_v0132_cmd_semantics.py` + 1 `test_kernel_modules.py`). 0 régression. Validé live EN+FR. v0.12.x reste EOL ; v0.13.x seule ligne supportée. |
| v0.13.1 | 6504 | **Premier patch hardening v0.13.x — checks de contexte runtime additifs (21-06-2026, INFO-only, non-BREAKING, sans changement de score).** Poursuit le virage runtime in-branch ; les dents (scoring conteneur/nftables) gardées pour le bundle BREAKING planifié v0.14.0. **Unités socket systemd orphelines** (`socket_units`) : signale une `.socket` encore active alors que son `.service` backing est cassé — absent (masqué/introuvable) ou crashé (`ActiveState=failed`) — ou la socket elle-même en `failed` ; orpheline si l'un de plusieurs triggers est cassé ; un service backing simplement inactive est sain ; marque les binds non-loopback ; les internes systemd à `Triggers` vide jamais flaguées. **Contexte cloud côté hôte** (`cloud_context`) : supprimée hors cloud ; détection conservatrice (fournisseur DMI, ou cloud-init corroboré par IMDS on-link — une VM homelab à simple cloud-init n'est pas signalée) ; remonte IMDS joignable on-link (rappel IMDSv2) + user-data lisible par tous — strictement côté hôte, aucune API/identifiant cloud. **Robustesse ddns + ssh** : un chemin sous un répertoire non-parcourable (`/root` durci, userns) levait `PermissionError` — dans ddns ça avortait l'audit (`_config_present()` dégrade en « absent ») ; le field test live a révélé la même classe dans `ssh/_snapshot.py` (`~/.ssh` sous un home non-parcourable fuitait la chaîne d'erreur), maintenant gardé aussi. Sections 36 → 38. **6461 → 6504 (+43** : 21 `test_socket_units.py` + 18 `test_cloud_context.py` + 3 `test_ddns.py` + 1 `test_ssh.py`). 0 régression. Validé live EN+FR (socket négatif+positif ; cloud négatif live + positif forgé ; ddns EACCES via répertoire mode-000). v0.12.x reste EOL ; v0.13.x seule ligne supportée. |
| v0.13.0 | 6461 | **Première release v0.13.x — extension de scope : deux nouveaux checks INFO-only (20-06-2026).** Première vraie croissance de couverture après le long cycle de durcissement interne ; les deux additifs, non-BREAKING, sans déduction. **`systemd-analyze security`** (`systemd_hardening`) : remonte le score d'exposition systemd des services en cours (parsé depuis `--json=short`) — résumé par prédicat (UNSAFE/EXPOSED/OK) + services les moins durcis + pointeur `systemd-analyze security <unit>` ; aucune déduction (non-durci par défaut = normal). **Posture conteneur** (`container_security`) : ne tourne que dans un conteneur (supprimée sur un hôte via `skip_if`) ; lit CapBnd → détection privilégié/CAP_SYS_ADMIN, seccomp, userns (uid_map), rootfs en écriture depuis `/proc` ; INFO-only (WARN conteneur privilégié = fast-follow). systemd field-testé live EN+FR ; conteneur validé contre de vraies données noyau `/proc` dans des user namespaces `unshare` (privilégié + non-privilégié + branche userns-supprime-warning-root, EN+FR). Sections 35 → 36. **6442 → 6461 (+19**: 7 + 12). 0 régression. **v0.12.x déclarée EOL** (politique ligne-minor-récente) ; v0.8.x–v0.11.x également EOL ; v0.13.x seule ligne supportée. v0.7.x / v0.6.x restent EOL. |
| v0.12.2 | 6442 | **Cleanup hardening de clôture — deep-audit tool entier + sweep angles inexplorés (12-06-2026). Clôt la branche v0.12.x.** Verdict audit : 0 critique / 0 important. Vérifié propre : `_atomic`, `webhook` (scheme+redaction+timeout), subprocess (pas de shell=True, LC_ALL=C, garde symlink), parsers (anchored, pas de ReDoS), i18n 1975/1975, pas de drift, parser profils (extends borné 8). Deux fixes : **M-1** `_DOMAIN_SECTIONS` contenait les préfixes `virt`/`logs` au lieu des sections réelles `virtualization`/`ufw_logging` (inatteignable — always-on — mais inexact ; remappé + garde de drift). **Défense-en-profondeur nom cron** : nom slugué pour le chemin mais écrit brut dans le commentaire `# name:` du cron root ; `input()` est line-based donc PAS une injection exploitable, mais les control chars sont maintenant strippés (cohérent avec `_validate_custom_cron` strict). **6437 → 6442 (+5**). 0 régression. v0.7.x reste EOL ; v0.6.x reste EOL. |
| v0.12.1 | 6437 | **Premier patch hardening v0.12.x — complétude affichage domaines + fixes audit naive/advanced (12-06-2026, additif/non-BREAKING).** Afficher les 7 domaines même inactifs, étiquetés avec la raison précise (`non installé` / `non évalué (profil <X>)` / `non évalué (--check/--skip)` / `aucune action requise`) ; jamais comptés dans la moyenne (préserve scores + F1 + garde v0.4.5). `disk` n'est jamais "non installé" à tort. Exposé en texte + JSON + Markdown + HTML, EN+FR. Puis un audit naive + 4 tours advanced a corrigé : **A** mislabel `--check`/`--skip` → raison `filtered` via `_section_enabled` ; **B** `--profile=typo` persistait le nom invalide → seuls profils valides sauvés ; **C** `--profile` inconnu signalé avant le root-gate ; **E** `--english`, `--output=html`, `--output=json-full`, casse-insensible `--check`/`--skip`/`--explain`/`--output` ; **ADV-1** `domain_scores[d]` JSON gagne `active`+`reason` (machine reproduit le headline) — additif schema v3 ; **ADV-G2** `history.jsonl` healé à 0600 ; **ADV-B1** breakdown domaines ajouté en Markdown + HTML. Audit aussi vérifié propre : déterminisme, maths scoring (cap domaine × F1 × posture), concurrence, `LC_ALL=C`, `--ignore`, `--no-color`. **6401 → 6437 (+36**). 0 régression. Field test bilingue live propre. v0.7.x reste EOL ; v0.6.x reste EOL. |
| v0.12.0 | 6401 | **Première release v0.12.x — bundle UX BREAKING planifié F1/F2/F4/F6/F9 (11-06-2026).** Les cinq findings du test bilingue live de v0.11.x qui changent un contrat, un code de sortie, ou le score. **F1** (BREAKING, score) : le score de tête = moyenne des domaines actifs, donc une déduction firmware (brut 9) moyennait `(6×10+9)/7=9.86 → 10/10` alors que le résumé disait "Action requise". Désormais "10/10 = audit sans défaut" — dès que `raw_score < MAX_SCORE` le score de tête plafonne à 9 ; `--breakdown` montre moyenne → cap (nouvelle `domain_average_precap` + clé `breakdown.f1_cap`) ; le `score` JSON reflète le cap. **F2** (présentation) : le symbole par item du résumé reflète la sévérité (`⚠`/`✖`) pour matcher le corps (était hardcodé par section de nature) ; l'en-tête groupe toujours par nature. **F4** (BREAKING, sortie) : `--explain <inconnu>` sort maintenant 3 et non 0 (`run_explain`→bool) ; ajoute une suggestion difflib "vouliez-vous dire" (clé `explain.ui.did_you_mean`). **F6** : validation `--check`/`--skip` déplacée avant le root-gate, donc un mauvais token est rapporté sans demander sudo (garde AST statique sur l'ordre). **F9** (BREAKING, schéma v2→v3) : compteurs int `alerts`/`warnings` renommés `alert_count`/`warning_count` (symétrie avec `info_count`) ; un renommage de clé bump `schema_version` "2"→"3" selon la règle documentée + précédent clean-cut (`SUPPORTED={"3"}`) ; le webhook garde `alerts`/`warnings` (contrat plat séparé). Fix d'isolation : les tests de barre de score watch forcent le monochrome (`output.init(no_color=True)`) au lieu d'un global fuité. Audit pre-ship sub-agent : 0 critique / 0 important → SHIP. **6381 → 6401 (+20** : 6 F1 + 3 F2 + 6 F4 + 2 F6 + 3 F9). 0 régression. v0.7.x reste EOL ; v0.6.x reste EOL. |
| v0.11.2 | 6381 | **Second patch de durcissement v0.11.x — complétude i18n F8 + F8b (11-06-2026).** Ferme les deux dernières lacunes de l'audit français relevées par un test bilingue approfondi en live de la v0.11.1. **F8** : les 60 lignes de référence « Best practice — … » rédigées par BOB dans `bob/data/cis_refs.json` (entrées `code:null`) n'existaient qu'en anglais → chacune reçoit un `ref_fr` français ; `get_cis_ref()` devient sensible à la locale (`i18n.current_lang()` paresseux). Les 114 entrées codées CIS conservent leurs titres canoniques en anglais, par conception. **F8b** : deux commentaires `# …` en ligne dans des suggestions `cmd=` (`ipv6.py`, `log_rotation.py`) étaient codés en dur en anglais (même classe que le correctif disk.py de v0.11.1, qui était incomplet) → passés en clés de locale. Nouveau garde anti-dérive interdisant un `  # <texte>` codé en dur dans les littéraux `cmd=`. Deux observations du test approfondi vérifiées comme **non-bugs** et laissées telles quelles : l'en-tête `ignore:` résiduel de `--unignore` (préservation délibérée du commentaire I-1) et l'alignement de la boîte (toutes les lignes font 80 caractères ; le décalage visuel vient de la largeur d'affichage des emoji). **6369 → 6381 (+12** : tous dans `test_v0112_i18n_refs_and_cmd_comments.py` — 9 F8 + 3 F8b). 0 régression. v0.7.x et v0.6.x restent EOL. |
| v0.11.1 | 6369 | **Premier patch de durcissement v0.11.x — deux mineurs d'audit profond + trois finitions issues d'un audit UX (11-06-2026).** 20e passe d'audit profond : 0 critique + 0 important + 2 mineurs (construction des `cmd`, écriture atomique, échappement HTML et contrats de clés littérales tous propres). **M-1** : `bob/i18n.py::t()` n'attrapait que le `KeyError` de `str.format()` — un template de locale malformé (accolade non fermée → `ValueError`, `{0}` positionnel → `IndexError`) faisait planter l'audit dans cette langue. `t()` dégrade désormais sur `(KeyError, IndexError, ValueError)` ; `try_t()` reçoit la garde IndexError/ValueError (en préservant la propagation intentionnelle du KeyError). Nouveau linter de locale `TestTemplateWellFormed` qui rejette les templates malformés en CI. **M-2** : `--test-webhook` honore désormais `--offline` (le chemin d'audit le faisait déjà) — `bob --test-webhook --offline` saute proprement le POST (avis sur stderr, EXIT_OK) au lieu de sortir sur le réseau ; nouvelle clé `cli.test_webhook.offline_skipped` (EN+FR). **Plus trois finitions sans risque issues d'un audit fonctionnel / de qualité perçue (UX)** (le sous-ensemble sans changement de contrat ; modèle de score F1 / présentation F2 / code de sortie F4 / garde root F6 → v0.12.0) : **F3** l'analyse des noms d'appareils fwupd laissait fuir des débris de connecteurs (`?`, `??UEFI dbx:`) quand l'arbre dégradait en `?` sous `LC_ALL=C` — fwupd tourne maintenant sous `C.UTF-8` (`_C_UTF8_LOCALE_ENV`) avec une garde de parseur rejetant les noms ne commençant pas par un alphanumérique ; **F5** l'indice affiché pour une clé d'explication inconnue réclamait à tort sudo (`--explain list` n'en a pas besoin), retiré en EN+FR ; **F7** les règles UFW orphelines sans protocole affichent désormais `57621/tcp+udp` et non un `57621` nu (la commande de suppression garde le port nu). **Plus une passe d'exactitude documentaire** (DOC-A…G) : `--json-v1` (retiré en v0.9.0) supprimé des docs utilisateur ; le profil `workstation` réconcilié comme profil de plein droit et ajouté à `--help` ; compteurs EXPLAIN_KEYS → 169/45, « 43 checks » → 34 sections ; `UFW_AUDIT_SHARE` → `BOB_SHARE` ; dates des pages de man → 11-06. **6336 → 6369 (+33** : 9 i18n/webhook + 2 linter de locale + 9 `test_v0111_ux_audit_fixes.py` + 6 `test_v0111_doc_accuracy.py` anti-dérive). 0 régression. v0.7.x et v0.6.x restent EOL. |
| v0.11.0 | 6336 | **Première release v0.11.x — bundle BREAKING : hygiène + correction de design (10-06-2026).** Ouvre la branche v0.11.x. Deux items BREAKING ; F-1 (checks parallèles) reste différé indéfiniment (aucun signal de performance). **M-3 portée `Host` SSH** : `_check_client_config` est désormais sensible à la portée — un `ForwardX11 yes` / `ForwardAgent yes` limité à un bloc `Host` non global émet un INFO sans déduction (`ssh.x11.forwarding.client_scoped` + `ssh.client_forward_agent_scoped`, avec un placeholder `{host}` EN+FR) ; en portée globale, WARN + déduction sont conservés ; `StrictHostKeyChecking no` et `UserKnownHostsFile /dev/null` restent ALERTE quelle que soit la portée. Une ligne multi-motifs contenant un `*` nu (`Host gitlab *`) compte comme globale (`scoped = "*" not in entry.host.split()`, durci par l'audit pré-livraison). BREAKING : un forwarding limité à une portée ne déduit plus. **KILL D-4 Rank 2-8** : `SUBCHECK_RENAMES_V100` passe de 14 à 1 entrée (seul le Rank 1 est conservé) ; les 13 entrées retirées étaient inertes (motifs canoniques qu'aucun code n'émettait ; les clés monolithiques vivantes sont couvertes par correspondance exacte). Sans changement de comportement. **Garde CI** `tests/test_v0110_legacy_key_drift_guard.py` : balayage AST interdisant tout littéral de production référençant une clé renommée (généralise le garde statique de v0.10.2). **Matrice de posture** `tests/test_v0110_posture_matrix.py` : matrice exhaustive à 8 cellules UFW × iptables × score de domaine + isolation des branches + résolution des priorités (solde la dette de branche masquante qui avait caché le I-1 de v0.10.2). SNAPSHOT.md rafraîchi de v0.10.0 à v0.10.2. Audit sub-agent pré-livraison : 1 important (évasion via `Host` multi-motifs) corrigé avant le tag, 2 mineurs différés. **6268 → 6336 (+68** : 15 matrice de posture + 4 garde de dérive + 37 épinglage du KILL D-4 + 12 portée `Host` SSH). 0 régression. v0.7.x et v0.6.x restent EOL. |
| v0.10.2 | 6268 | **Second patch de durcissement v0.10.x (10-06-2026) — correctif I-1 issu de l'audit de durcissement approfondi post-v0.10.1.** La passe sub-agent du même jour sur la surface post-v0.10.1 a rendu 4 constats (1 important + 3 mineurs) ; le filtre du workflow conservateur « gain × risque = STOP » n'a retenu que I-1. **Le bug** : `bob/scoring.py::set_posture_from_engine` cherchait des findings portant la clé legacy v0.7.x / v0.8.x `iptables_nft.input_accept` pour basculer le drapeau de posture `iptables_input_accept`. Le préfixe a été renommé `firewall_iptables.*` en v0.9.0 D-1, si bien que la comparaison de littéraux ne correspondait plus à rien. **L'escalade de posture propre à iptables était silencieusement morte depuis la v0.9.0** (3 versions majeures). Masquée par la branche `firewall_inactive` sur les hôtes où UFW est arrêté, mais un hôte UFW actif + iptables INPUT ACCEPT régressait de HIGH à LOW. **Correctif** : mettre le littéral à `firewall_iptables.input_accept` pour coller à la clé canonique v0.9.0+ émise par `bob/checks/iptables_nftables.py:174`. La source unique (depuis v0.7.3 M-10) couvre à la fois `bob/__main__.py::audit` et `bob/watch.py:109`. **Tests** (`tests/test_v0102_posture_iptables_key.py`, NOUVEAU, 7 tests) : `TestPostureIptablesKey` (4 — la clé canonique déclenche / la legacy non / cohérence / indépendance de `firewall_inactive`) + `TestNoLegacyKeyInLiveCheck` (2 gardes statiques — scoring.py + balayage complet de `bob/` avec liste d'exception pour le shim de migration v0.9.2) + 1 paramétrage épinglant le contrat `EXPLAIN_KEYS`. 6261 → 6268 (+7). 0 régression. **Workflow conservateur** : M-1 (les blocs `Host` dupliqués déduisent trois fois, 4 directives préexistantes, aucun signal depuis 5+ majeures), M-2 (remontée cosmétique), M-3 (sémantique de portée `Host`, vraie fuite de contrat v0.10.1 via une incohérence du texte d'explication, candidat v0.11.x) différés. v0.7.x et v0.6.x restent EOL. |
| v0.10.1 | 6261 | **Premier patch de durcissement v0.10.x (10-06-2026) — split D-4 Rank 1 de `ssh.x11_forwarding` + NOUVELLE détection ForwardX11 côté client.** Workflow conservateur : un seul split D-4 retenu, celui dont le gain de sécurité est mesurable (il ajoute une détection jusque-là absente) ; les 7 autres rangs et F-1 restent différés jusqu'à signal utilisateur, conformément à la règle « gain × risque = STOP ». **Côté serveur** : `ssh.x11_forwarding` renommé `ssh.x11.forwarding.server` dans `bob/checks/ssh/_directives.py` (ligne `_BadDirective` de `x11forwarding`). **Côté client (NOUVEAU)** : `_check_client_config` reçoit une branche `elif k == "forwardx11" and v == "yes"` émettant `ssh.x11.forwarding.client` avec warn + détail + commande de remédiation complets. Avant la v0.10.1, BOB n'avait **aucune** détection côté client. **Rétrocompatibilité** : les entrées `ignore.yml` antérieures portant `ssh.x11_forwarding` couvrent les deux nouvelles sous-clés via le shim `SUBCHECK_RENAMES_V100` de v0.10.0 (glob fnmatch `ssh.x11.forwarding.*`) ; `bob --explain ssh.x11_forwarding` résout vers le contenu serveur via `EXPLAIN_KEY_ALIASES` (premier alias vivant après que le retrait D-3 de v0.9.0 eut vidé le dictionnaire). Migration des locales (EN + FR) + 6 nouvelles feuilles `explain.*` avec la formulation du risque côté client. EXPLAIN_KEYS 168 → 169 (+1). Références CIS : le serveur garde CIS:5.2.6, le client reçoit une référence « Best practice ». La regex `canonical_pattern` est étendue par une exception `_SSH_X11_FORWARDING_RE` couvrant la forme à 4 segments. 6242 → 6261 tests (+19 : 10 dédiés dans `tests/test_v0101_ssh_x11_client.py` répartis sur `TestServerSideRename` / `TestClientSideDetection` / `TestBackCompat` + 9 ailleurs, issus des mises à jour de constantes, regex, freeze, format, test_ssh et test_profiles). 0 régression. v0.7.x et v0.6.x restent EOL. |
| v0.10.0 | 6242 | **Première release v0.10.x (09-06-2026) — release de préparation** ouvrant la fenêtre du bundle BREAKING suivant. Livre la fondation du shim de migration des sous-checks D-4 (`bob/_v100_subcheck_renames.py::SUBCHECK_RENAMES_V100` + `matches_legacy_ignore` + `any_legacy_ignore_matches`) ainsi que le câblage de rétrocompatibilité `ignore.yml` dans `ScoreEngine.apply` (les entrées legacy v0.9.x continuent de supprimer les findings via une correspondance glob `fnmatch` contre `SUBCHECK_RENAMES_V100`, une fois que v0.10.1+ livrera les splits réels). Les deux audits sub-agent (candidats aux splits D-4 et sûreté vis-à-vis des threads pour F-1) ont tourné le 08-06-2026 avec citations `fichier:ligne` concrètes, listes de candidats classées et estimations d'effort : D-4 ≈ 20 h sur 8 splits classés (Rank 1 ssh.x11 serveur/client, Rank 2 unification de la famille DSA, Rank 3 auditd manquants par bucket, Rank 4 wildcard samba par partage, Rank 5 journald volatile vs storage_unknown, Rank 6 algorithmes de doublons firewall_rules, Rank 7 wildcard kernel_modules par nom, Rank 8 wildcard SSH crypto faible par algorithme), F-1 ≈ 6-8 h de refonte runner.py en 3 phases (Option B) + 4 nouveaux fichiers de tests de déterminisme. **Splits D-4 et implémentation F-1 différés à v0.10.1+** sous forme de patchs de durcissement. SNAPSHOT.md rafraîchi de v0.7.4 à v0.9.2 + paragraphe de préparation v0.10.0. 6242 → 6242 tests (aucun delta — la fondation du shim ne change rien au comportement visible sur les entrées `ignore.yml` existantes tant que v0.10.1 n'a pas livré le premier split). 0 régression. v0.7.x et v0.6.x restent EOL. |
| v0.9.2 | 6242 | **Ferme les deux lacunes i18n / UX documentées dans le CHANGELOG de v0.9.1 comme « différées à v0.10.0+ »**, toutes deux révélées par la campagne de tests terrain cross-distro de v0.9.0. **i18n de `BaselineLoadError`** (`bob/compare.py`) : les 4 sites de `raise` utilisaient des messages anglais codés en dur, même sur un système FR. Câble 4 nouvelles clés de locale `compare.baseline_load.{not_found, invalid_json, v1_schema, bad_shape}` (EN + FR) via le helper `bob._i18n_safe.t_or_hardcoded`. **Shim de migration de baseline entre versions** (`bob/_v090_renames.py::remap_finding_key`) : une baseline écrite par v0.7.x / v0.8.x portait des clés de finding avec les préfixes renommés en v0.9.0 D-1 (`iptables_nft.*`, `cron_audit.*`, …) ; l'audit v0.9.0+ émet les préfixes canoniques (`firewall_iptables.*`, `cron.*`, …), si bien que le diff faisait apparaître le même problème physique à la fois comme *résolu* ET comme *nouveau*. Le shim remappe legacy → canonique au chargement de la baseline, couvrant les 7 renommages D-1. Idempotent sur une entrée déjà canonique — sans effet sur les baselines v0.9.0+. **Extraction de la carte partagée** : `SECTION_RENAMES_V090` extraite de `bob/runner.py` vers `bob/_v090_renames.py` pour que `bob/compare.py` puisse la consommer sans import circulaire. `bob/runner.py` conserve l'ancien nom `_RENAMED_SECTIONS_V090` comme ré-export de rétrocompatibilité (identité d'objet vérifiée par `test_v092_baseline_i18n_and_shim.py::TestV090RenamesSharedModule`). 6212 → 6242 tests (+30 sur 4 classes : rétrocompatibilité de la carte partagée + contrat à 7 entrées ; `remap_finding_key` 8 legacy + 6 canoniques + 4 cas limites ; shim de `load_baseline` v0.7.x / v0.8.x + passe-plat v0.9.x + garde pré-v1.22 ; rendu FR de `BaselineLoadError` + présence des clés de locale). 0 régression. **v0.7.x reste EOL** (déclaré en v0.8.1) ; **v0.6.x reste EOL** (déclaré en v0.7.2). |
| v0.9.1 | 6212 | **Hotfix de l'UX du message F-3 de v0.9.0**. Le chemin de retrait de `--json-v1` appelait `i18n.t()` depuis `parse_args()`, qui s'exécute AVANT `i18n.init()` : l'utilisateur voyait donc `Error: [cli.error.json_v1_retired]` (repli entre crochets) au lieu d'un message actionnable. Reproduit 5 fois sur 5 distributions × 2 locales pendant la campagne de tests terrain cross-distro de v0.9.0 (Mint desktop, Debian 13, Kali Rolling, Mint serveur FR, Ubuntu 26.04 FR). Correctif : anglais brut en ligne dans le `raise CLIError` (conforme à la convention des 18 autres `raise CLIError` de `bob/cli.py`). Clés de locale mortes `cli.error.json_v1_retired` supprimées (EN + FR). Gardes de régression (`tests/test_v091_cli_i18n_safety.py`, +2 tests) : un balayage AST interdit tout futur appel `i18n.t()` dans `parse_args` ; un garde direct épingle le contenu du message actionnable (il doit contenir « v0.9.0 » et l'un de « json-v1 » / « schema », et ne doit PAS être un repli entre crochets). 6210 → 6212 tests. 0 régression. **v0.9.0 N'A PAS été yankée** — F-3 n'affecte que les utilisateurs passant explicitement l'option retirée `--json-v1` ; le chemin d'audit nominal n'est pas concerné. **Deux lacunes i18n documentées mais différées** à v0.10.0+ : (1) les messages de `BaselineLoadError` codés en dur en anglais (postérieurs à l'init, donc localisables) ; (2) le bruit de diff entre versions sur les clés de finding renommées par D-1 (`iptables_nft.*` → `firewall_iptables.*` fait apparaître les mêmes problèmes physiques comme résolus et comme nouveaux). Deux verrues UX cosmétiques sans aucun signal utilisateur. |
| v0.9.0 | 6210 | **Première release v0.9.x — bundle BREAKING clôturant le nettoyage architectural différé de v0.7.0 → v0.8.x.** **D-1 BREAKING** : 7 renommages de sections avec chemin d'erreur de migration ferme (`cron_audit` → `cron`, `docker_audit` → `docker_hardening`, `services_state` → `services_health`, `ports_analysis` → `ports`, `rules` → `firewall_rules`, `iptables_nft` → `firewall_iptables`, `firewall_stack` → `firewall_drivers`). Les titres d'en-tête de section sont inchangés ; la surface BREAKING est uniquement le nom de jeton visible par les scripts. Préfixes de clés de findings, espaces de noms de locale, EXPLAIN_KEYS, références CIS, overrides de profils, complétion bash et ~167 préfixes de tests : tous migrés. **F-3 BREAKING** : `--json-v1` retiré. Le schéma v2 est le seul format supporté ; `SUPPORTED_SCHEMA_VERSIONS = {"2"}` ; `_build_v1` + `_populate_v1_full_blocks` (~170 lignes) supprimés ; `tests/test_json_schema.py` retiré entièrement. **TD-1 BREAKING** : trappe `BOB_SANDBOX_LEGACY=1` retirée ; les plugins sont toujours sandboxés. 2 gardes de retrait vérifient que les helpers ne réapparaissent pas. **Nettoyage D-3** : `EXPLAIN_KEY_ALIASES` retiré, avec correction de la dérive côté source (alignement entre le nom émis par `services_state.py` et le nom de l'entrée EXPLAIN_KEYS) ; la machinerie `_warn_alias_deprecation` de v0.8.2 est supprimée. **D-2 interne** : `_SECTIONS: tuple[_Section(name, always_on), ...]` devient la source unique de vérité ; les anciens `_ALL_SECTIONS` / `_ALWAYS_ON_SECTIONS` sont des vues dérivées (rétrocompatibilité préservée). **F-2 NOUVEAU** : comparaison cross-machine `--diff [CHEMIN]`. Nouveau champ `AuditBaseline.hostname` capturé via `socket.gethostname` ; `load_baseline(path, strict=True)` lève `BaselineLoadError` sur un fichier absent, cassé ou en schéma v1, au lieu de renvoyer silencieusement None. Le `--diff` nu conserve le comportement v0.8.x sur baseline locale. Débloque : auditer l'hôte A → sauvegarder → `scp` vers B → `sudo bob --diff hostA.json` sur B. **Correction de bug** : cas `cur="="` de la complétion bash (`bob --check=<TAB><TAB>` sans sudo ne renvoyait aucun candidat) — pendant du retour arrière sur le dispatcher sudo de v0.8.2. Correction sémantique du validateur, effet de bord de D-1 : l'avertissement « sans effet » de `--skip=firewall` est restauré depuis que `firewall_iptables` et consorts ont rejoint `_ALL_SECTIONS` (la correspondance exacte always-on précède désormais la correspondance de préfixe filtrable). 6246 → 6210 tests (net −36 : −53 tests de baseline v1 et de dépréciation v0.8.2 retirés ; +17 nouveaux tests F-2). 0 régression. **v0.7.x reste EOL** (déclaré en v0.8.1) ; **v0.6.x reste EOL** (déclaré en v0.7.2). Les utilisateurs dont les scripts emploient `--check=<legacy>`, `--json-v1` ou `BOB_SANDBOX_LEGACY=1` doivent migrer. |
| v0.8.4 | 6246 | **Dernière release v0.8.x — lot de nettoyage avant le bundle BREAKING v0.9.0.** **Retrait de code mort** (`bob/checks/_run.py`) : `is_unit_enabled(name, timeout)` avait été ajouté en v0.5.0 (Phase 1 #7) comme miroir symétrique d'`is_unit_active`, et documenté dans la liste de surveillance de release comme « aucun consommateur immédiat — à réexaminer à chaque release v0.5.x ». Sept mois et quatre versions mineures plus tard : zéro consommateur dans `bob/` comme dans `tests/`, et `services.py::_detect_single_unit_state` continue d'utiliser son propre appel `_run` comme prévu. Supprimé. Les entrées de CHANGELOG historiques sont conservées comme archives exactes. **Nouveau tutoriel** (`DOCUMENTS/TUTORIAL{,_FR}.md`, 269 lignes × 2 locales) : parcours de bout en bout pour un premier utilisateur — installation → premier audit → correctifs → profils → ignore → cron et webhook → diff/historique/watch → formats machine → scénarios courants. Référencé depuis la section « Voir aussi » des `README{,_FR}.md`, en première entrée. L'item `tutorial` différé depuis le backlog v0.9.0 a été avancé en v0.8.4 parce qu'il est purement documentaire, sans aucune surface de code. **Clôtures de roadmap** : la liste de surveillance de release ouverte en v0.5.0 est close (les deux entrées sont tranchées — `is_unit_enabled` SUPPRIMÉ, `width=62` CONSERVÉ hors surveillance après sept mois de stabilité). La feuille de route de la fonctionnalité « diff du breakdown de comparaison » est abandonnée — ouverte en v0.3.0 (08-05-2026), zéro signal utilisateur sur 5 versions majeures. Règle retenue : 5 majeures de dormance sans signal = abandon plutôt que conservation indéfinie. 6246 → 6246 tests (aucun delta — le helper supprimé n'avait aucune couverture de test à retirer). 0 régression. **Suite** : bundle BREAKING v0.9.0 (D-1 + D-2 + D-4 + retrait de BOB_SANDBOX_LEGACY + checks parallèles + `--diff baseline.json` cross-machine). La branche v0.8.x est close ; d'éventuels patchs v0.8.x ne sortiront que pour des régressions de sécurité. |
| v0.8.3 | 6246 | **HOTFIX — le chemin d'audit de v0.8.2 plantait avec `UnboundLocalError` à chaque invocation autre que `--test-webhook`.** Cause racine : le handler `--test-webhook` de v0.8.2 faisait un `from bob.config import UserConfig` *à l'intérieur* de `main()`, masquant ainsi la liaison de niveau module pour tout le corps de la fonction et faisant planter le chemin d'audit avec `UnboundLocalError: cannot access local variable 'UserConfig' where it is not associated with a value`. Le même motif de masquage existait pour `os` et `traceback` dans le gestionnaire `except` de plus haut niveau. Correctif : suppression des imports locaux redondants de `UserConfig` et `os` ; promotion de `traceback` en import de portée module. **Garde de régression** (`tests/test_v083_main_scope_guard.py`, +2 tests) : un `ast.walk` statique sur le corps de `main()` vérifie qu'aucun `from`/`import` local ne relie un nom déjà importé au niveau module. Le garde d'intégration smoke-plugin-on-CI a bien attrapé le plantage en conditions réelles, mais seulement après que v0.8.2 fut déjà publiée sur PyPI — les tests unitaires ne l'avaient pas vu parce qu'ils exercent soit `--test-webhook` (qui passe par l'import local et lie donc le nom), soit un mock de `UserConfig.load` (résolu via le décorateur de mock). 6244 → 6246 tests. 0 régression. **v0.8.2 est cassée sur PyPI — les utilisateurs doivent faire `pipx upgrade bodyguard-of-bits` sans attendre.** |
| v0.8.2 | 6244 | Patch en lot conservateur — 6 items visibles par l'utilisateur ou côté confort de développement, aucun BREAKING. **Complétion bash v0.8.2** : synchronisation de `_SECTIONS` et `_EXPLAIN_KEYS` avec l'exécution, ajout des complétions de valeurs pour `--unignore=CLÉ` / `--ignore=CLÉ` / `--explain CLÉ`, ajout de `--json-v1` et `--test-webhook` aux options longues. Plus 21 tests de garde de synchronisation et fonctionnels (`test_v082_bash_completion.py`). **Consolidation i18n** : le nouveau `bob/_i18n_safe.py` expose `make_fallback_t(labels)` et `t_or_hardcoded(key, fallback)`, et remplace 4 `_fallback_t` réimplémentés à la main plus 1 `_t_or_hardcoded` dans config/webhook/markdown_output/html_output/__main__ (source unique de vérité, sémantique « formater ou conserver le template » cohérente). **Commande de test `--test-webhook`** : POST d'une charge utile minimale étiquetée `bob_smoke_test` vers l'URL de webhook configurée, puis sortie ; réutilise toutes les gardes de validation d'URL de `send_webhook` + 4 nouvelles clés de locale EN+FR. **Descriptions de `--check=list`** : 44 sections × 2 langues = 88 descriptions techniques d'une ligne sous le nouvel espace de noms `sections.descriptions.*`. **Avertissement de dépréciation D-3** à la résolution d'`EXPLAIN_KEY_ALIASES` : un `logger.warning` unique pointant vers le nom canonique et le calendrier de retrait en v0.9.0 ; cantonné au logger pour ne pas polluer les sorties lisibles par machine. **Linter de locale** (`scripts/lint_locales.py`) : outil de développement vérifiant la parité stricte des clés EN/FR (1941 × 2, 0 dérive), la parité des jeux de placeholders, le contrat d'espaces en fin de ligne (I-2 passe 7) et la cohérence des longueurs. **D-1 / D-2 / D-4 + retrait de BOB_SANDBOX_LEGACY + checks parallèles + `--diff <baseline.json>` + tutoriel** différés à v0.9.0 comme nettoyage architectural du bundle BREAKING. 6198 → 6244 tests. 0 régression. |
| v0.8.1 | 6198 | Maintenance mineure + cycle d'audit de durcissement approfondi. Ferme **26 paliers de lacunes** sur 3 passes d'audit sub-agent (6/7/8) et un balayage initial dérive / cadrage / lacunes fonctionnelles silencieuses. **Cycle initial (12 paliers)** : T6 couverture des sévérités par profil (desktop +24 / workstation +28 overrides) ; T10 exceptions i18n dans webhook/config/__main__ (14 nouvelles clés de locale EN+FR + motif de dictionnaire de repli issu de v0.7.2 M-4) ; **retrait BREAKING de l'alias workstation** (l'alias de v0.1.0 qui redirigeait silencieusement `bob -p workstation` vers desktop est retiré — workstation.conf devient un profil de plein droit à contexte professionnel, qui maintient backup/auditd/mac_policy en WARN tout en relâchant l'ergonomie d'usage personnel) ; T11 parité du champ `Finding.detail` en CSV et JSON v1/v2 ; T26 dispatch d'explication pour `services.exposed.<id>` via la locale `service_risk.*` existante (38 services explicables automatiquement) ; T27 parité `detail` + `note` dans la charge utile webhook (générique + Slack en ligne) ; T31/T37 rattrapage du champ `nature` sur 90 sites warn/alert (`bob --fix --apply`, filtré par `f.nature == "action"`, était silencieusement aveugle à 88 % des findings actionnables) ; T32 validation des fautes de frappe dans les profils, avec `logger.warning` sur les clés d'override inconnues ; T39 nettoyage de `service_risk.ollama_llm_server` orphelin ; T57 chemin CLI `--unignore` + helper `remove_ignore_key` + 2 clés de locale + entrée de page de man ; T60 le helper `_t_or_hardcoded` câble les préfixes `cli.error.*` dans le `catch-all` de `main()` et le chemin d'erreur de `parse_args` ; T74 masquage des identifiants dans les URL de webhook (`redact_url_credentials` retire `user:pass@` avant tout affichage sur stdout, dans le `.log` ou dans une `WebhookError`). **Passe d'audit 6 (5 constats)** : I-1 préservation des commentaires d'ignore.yml (parcours des lignes au lieu d'une réécriture canonique) ; M-1 la regex de T32 accepte les clés contenant des chiffres (`fail2ban.ssh_jail_active`, `ipv6.ufw_disabled_no_listeners`) ainsi que le préfixe permissif `file_perms.*` ; M-2 ensemble énuméré canonique de `services.exposure` et rejet des `services.exposure.<svc_id>` fantaisistes ; M-3 consolidation de la transformation `service_label_to_subkey` dans `bob/registry.py` (source unique de vérité, ferme une dérive à trois voies) ; M-4 `--unignore` documenté dans man/bob.1 + garde d'exclusion mutuelle avec `--ignore`. **Passe d'audit 7 (3 constats)** : I-1 la regex de `remove_ignore_key` s'aligne sur la grammaire du chargeur (espaces multiples et tabulation désormais supprimables) ; **I-2 dérive de typographie française du deux-points sur les préfixes T10/T60** — l'espace précédant le deux-points est maintenant intégré aux valeurs de locale, donc plus de double deux-points du type `« Avertissement : échec du webhook: … »` ; M-1 réécriture de la description de `--show-ignored` dans man/bob.1. **Passe d'audit 8 (5 constats)** : I-1 unification de `_KEY_LINE_RE` (abandon de l'ancre `\s*$` pour que le chargeur voie les entrées suivies d'un commentaire en ligne ; la regex sœur de la passe 7 était du code mort masqué par une garde défensive) ; I-2 les 3 préfixes `Warning:` codés en dur de `runner.py` sont passés en i18n via `cli.error.warning_prefix` et `cli.runner.*` (6 nouvelles clés de locale EN+FR) ; M-1 retrait du fantôme `--webhook-secret` de `_VALUE_TAKING_OPTS` ; M-2 restriction des variantes `_ufw_inactive` à `(no_rule, loopback_no_rule)` ; M-3 test épinglant le contrat d'espaces en fin de valeur de `t()` (protège I-2 de la passe 7). **Plus** : le `_ensure_i18n_initialised_for_tests` en autouse de `tests/conftest.py` reproduit l'invariant de production. ~190 tests dédiés à v0.8.1 sur 8 fichiers. 5521 → 6198 tests. 0 régression. |
| v0.8.0 | 6008 | Majeure mineure — lot de dérive + actions de cadrage + audit des lacunes fonctionnelles silencieuses. Clôt le cycle v0.7.x (4 patchs de durcissement v0.7.1→v0.7.4) et ouvre v0.8.x. **Lot de dérive (11 items)** resynchronisant toutes les surfaces doc/packaging en retard : rattrapage du CHANGELOG FR v0.7.0→v0.7.4 (5 entrées), pages de man bumpées, badges bumpés, debian/changelog et %changelog rpm rattrapés, TESTING.md rattrapé, section Install des README.md et README_FR.md synchronisée avec le parcours en 4 sous-étapes de README_TECH, nouveau `tests/test_runner.py` en smoke sur l'orchestrateur `_sec()`, nouveau 5e garde CI `tests/test_doc_version_consistency.py` (7 surfaces documentaires contre pyproject), `__version__ = "1.14.0"` orphelin retiré de `bob/checks/__init__.py`, `BOB_DEBUG` documenté dans `SECURITY.md`. **Actions de cadrage** : A1 = la boîte de résumé s'ouvre sur une ligne « Hypothèses : profil=X | contexte=Y | posture=Z » (display.py) ; A2 = nouvel encart « Ce que BOB est / n'est pas » dans README{,_FR} et SECURITY{,_FR}. **Audit des lacunes fonctionnelles silencieuses (8 paliers)** — **T1** +51 entrées `--explain` pour des findings WARN/ALERT jusque-là non couverts, ouvrant 15 nouveaux préfixes (`backup, ddns, docker, fail2ban, firewall_stack, iptables_nft, log_rotation, logs, mac_policy, network_context, ntp, ports, rootkit, services, smtp`) ; référence EXPLAIN_KEYS 117/30 → **168/45**. **T1bis** ajout du champ `_BadDirective.cmd_template` ; 8 directives SSH livrent désormais un `cmd=` (PermitEmptyPasswords/X11Forwarding/IgnoreRhosts/HostbasedAuthentication/PermitUserEnvironment/StrictModes/AllowTcpForwarding/PubkeyAuthentication). **T2** services.json 32 → **38** avec Tailscale/Caddy/AdGuard Home/Vaultwarden/Ollama/Authelia. **T3** rattrapage de `warn_with_deduction` : `services.state.installed_inactive_critical` +1 pt, `services.state.active_disabled` +1 pt, `firewall.policy_unknown` +2 pts, `virt.snap_network` plafonné à 2 pts cumulés. **T4** 5 rattrapages de locale `service_risk.*` (SMTP/NFS/Jenkins/OpenVPN/Squid). **T7** renommage de clé de profil `hardening.auto_updates_missing` → `updates.unattended_not_configured` (la clé réellement émise). **T9** parité de format Markdown et HTML pour `Finding.detail` et `Finding.note` (auparavant limités au terminal, au JSON et au texte). **Différés à v0.8.1** : T6 audit de couverture des sévérités par profil, T10 i18n de 27 messages d'exception anglais codés en dur. Le contrat D-1..D-4 reste ouvert pour la suite de v0.8.x. +487 tests sur l'ensemble du lot. 5521 → ~6008 tests. 0 régression. |
| v0.7.4 | 5521 | Quatrième patch de durcissement v0.7.x — seconde passe d'audit approfondi après v0.7.3. Lot agressif (6 importants + 8 mineurs livrés, aucun report). **I-1** fuites de sortie sous `--quiet` verrouillées sur 4 sites d'affichage (`exposed_ports` Docker / `display_geoip_notice` / `display_ports_overview` / `display_log_results`). **I-2** i18n des libellés d'interface `--explain` (18 nouvelles clés `explain.ui.*`). **I-3** i18n des flux CLI de `__main__` (`--check=list` / `--ignore` / `--reset-baseline` / `--diff` sans baseline). **I-4** symétrie du schéma webhook : `config.py::set_webhook_url` devient insensible à la casse (miroir de v0.7.3 I-5). **I-5** retrait de `services.py::_PRIVATE_ADDR` → délégation aux helpers de sysinfo (restaure l'invariant de v0.5.6). **I-6** alignement du champ CSV `risk` sur le JSON v1 (format de sortie BREAKING). **M-2** UX de la valeur manquante en CLI (frozenset `_VALUE_TAKING_OPTS`). **M-3** piège du deux-points final dans le PYTHONPATH de cron. **M-4** i18n des WARN du sandbox + `key=` (9 nouvelles clés `plugin.sandbox.*`, `--ignore` fonctionne). **M-5** dictionnaire `labels=` pour `report.py::write_header` (motif de v0.7.3 M-5). **M-7** json_output utilise le cache `engine.domain_scores`. **M-8** `set_posture_from_engine` rejette les sous-classes booléennes d'int. +19 tests (1 parité CSV/JSON v1, 1 symétrie de schéma webhook, 4 affichage sous quiet, 9 UX de valeur manquante en CLI, 1 PYTHONPATH cron, 3 épinglages de set_posture). 5502 → 5521 tests. 0 régression. |
| v0.7.3 | 5502 | Troisième patch de durcissement v0.7.x — passe d'audit approfondi complète (sub-agent + 14 correctifs + 5 écartés à raison). **I-1** locale FR « finding » → « découverte ». **I-2** `completion.py` ne validait pas SUDO_USER (KeyError sur une valeur malformée) → protégé par regex + `try/except`. **I-3** colonne CSV `section` → `nature` (format de sortie BREAKING). **I-4** 3 `input()` nus → `safe_input()` dans manage_logs. **I-5** schéma d'URL webhook insensible à la casse (RFC 3986). **I-6** convergence de l'idiome de garde de niveau entre markdown et html. **M-2** forme séparée par une espace `--lang VALEUR` acceptée. **M-3** `bob -e ""` : clé vide rejetée. **M-4** durcissement d'argv (`-w` / `--ignore` / `--output-dir`). **M-5** i18n des libellés de champs de `report.py` (OK/Avertissement/Alerte/Score/Risque/Contexte). **M-6** correction du double échappement des caractères d'URL dans `_inline_format`. **M-10** extraction du helper `set_posture_from_engine`. **M-11** suppression défensive des CRLF dans `send_html_email`. **M-12** libellé de risque traduit dans html_output (badges FR). +12 tests (1 renommage CSV, 3 insensibilité à la casse du schéma webhook, 6 durcissement d'argv CLI, 2 traduction du niveau de risque HTML). 5490 → 5502 tests. 0 régression. |
| v0.7.2 | 5490 | Second patch de durcissement v0.7.x — ferme les 6 mineurs différés par v0.7.1 et formalise la fin de vie de v0.6.x. **M-4** extraction i18n des exports Markdown et HTML (24 + 22 nouvelles clés de locale, avec repli anglais optionnel via `t=None`). **M-6** sysinfo accepte une IP publique IPv6 (`ipaddress.ip_address()` remplace la regex limitée à IPv4). **M-7** collision de fichier temporaire dans `_atomic.py` en écriture concurrente (`tempfile.mkstemp`). **M-8** `SCHEMA_*_KEYS` câblés comme invariants réellement vérifiés. **M-9** texte d'aide de `--json-full --json-v1`. **M-10** dédoublonnage des chemins de détection de posture dans `display.py` (helper `_compute_posture_annotation`). v0.6.x officiellement déclarée EOL dans `SECURITY.md` et `SECURITY_FR.md`. +11 tests (4 épinglages SCHEMA, 3 i18n Markdown, 4 i18n HTML). 5479 → 5490 tests. 0 régression. |
| v0.7.1 | 5479 | Premier patch de durcissement v0.7.x — suivi le jour même de la v0.7.0 finale. 4 importants + 3 mineurs livrés. **I-1** dérive de contrat du mode watch : `bob --watch` créait un `ScoreEngine()` neuf à chaque itération mais n'appelait jamais `set_posture()` ni ne posait `ignore_keys`. **I-2** dérive de signature de `MarkdownReport.write_summary` (le kwarg `posture_annotation` est ajouté au Protocol et à l'implémentation). **I-3** rupture de format du champ `risk` en JSON v1 — la v0.7.0 était silencieusement passée d'`engine.level` à `engine.effective_level` ; retour en arrière pour préserver le contrat de mise en forme v0.6.x. **I-5** URL de webhook en clair acceptée — `http://` est désormais rejeté par défaut ; dérogation via `BOB_WEBHOOK_ALLOW_INSECURE=1`. **M-1** `from typing import Any` inutilisé. **M-2** `_atomic.py` fsync(fd) + fsync(dir_fd). **M-5** `--ignore=CLÉ` valide la clé contre le motif canonique d'EXPLAIN_KEYS avant écriture. +13 tests (5 validation d'ignore, 1 espion sur fsync, 2 rejet http du webhook, 3 parité MarkdownReport, 2 propagation en mode watch). 5466 → 5479 tests. 0 régression. |
| v0.7.0 | 5466 | Bump majeur — ouvre la branche stable v0.7.x. Regroupe le cycle de bêtas b1+b2+b3+b4 en trois phases thématiques. **Phase 1 (T1 Fondation)** : Python 3.14 ajouté à la matrice CI ; nouveaux `ScoreEngine.set_posture()`, propriété `effective_level` et bloc `posture_escalation` ; nouvelle clé EXPLAIN `risk.escalated_posture`. **Phase 2 (T2 Schéma v2)** : `build_json_data(..., schema_version="2")` devient le défaut ; `--json-v1` préserve exactement la mise en forme v0.6.x ; référence EXPLAIN_KEYS = 117 clés / 30 préfixes / 100 % de conformité. **Phase 3 (T3 bac à sable des plugins)** : nouveau `bob/_sandbox.py` (~900 LoC) — isolation de processus via `mp spawn`, timeout mural de 5 s + RLIMIT_AS=256 Mio + RLIMIT_CPU=10 s, liste blanche d'imports, `__builtins__` restreints, wrapper `open()` refusant les écritures et la lecture de chemins sensibles, retrait extensif d'attributs `os` (84 attributs), aller-retour en dict JSON-safe à travers `mp.Queue`. Modèle de menace recadré honnêtement dans SECURITY.md — un bac à sable Python in-process n'est **pas** une frontière de sécurité (PEP 416) ; le profil AppArmor est la vraie frontière. 4 gardes d'ingénierie de release ajoutés en cours de route : integration-first, smoke-after-commit, version-consistency, smoke-plugin-on-CI. +75 tests sur l'ensemble du cycle (15 bêtas + épinglages de durcissement du bac à sable + version-consistency + smoke-plugin). 5391 → 5466 tests. 0 régression. v0.6.x EOL. |
| v0.7.0b4 | 5466 | **Correctif de compatibilité CI pour b3.** Les builtins `MappingProxyType` de b3 levaient `SystemError` sur tous les Python de la CI sauf 3.12.3 ; retour à la sous-classe de dict `_ImmutableBuiltins`. +1 test : `TestKnownInProcessLimitation::test_i1_known_limitation_unbound_dict_setitem_bypass` épingle le contournement par `dict.__setitem__` non lié comme limitation connue. Nouvelle garde pour 0.7.0 finale : une étape de smoke CI charge un plugin inoffensif sur chaque Python de la matrice. |
| v0.7.0b3 | 5465 | **Durcissement du bac à sable + recadrage du modèle de menace** après l'audit adverse par sous-agent de T3 (3C + 5I + 7M) : retrait étendu d'attributs `os` (84 entrées), transport par la file en aller-retour JSON (aucun pickle d'objets du plugin), fermeture de la file, `has_run_check` AST partagé, liste de refus en lecture, `RLIMIT_CPU`, avertissement LEGACY renforcé. `TestHardeningPins` (5 tests) épingle la fermeture de C-1 / C-2 / I-1 / I-2 / I-5 par fichiers sentinelles ; `TestKnownInProcessLimitation` (2) épingle l'évasion architecturale comme hors périmètre. |
| v0.7.0b2 | 5411 | **Correctif d'ingénierie de livraison pour b1** : `bob/__init__.py::__version__` n'avait pas été incrémenté avec `pyproject.toml`, si bien que chaque sortie à l'exécution affichait `v0.6.2`. Le nouveau `tests/test_version_consistency.py` épingle `__version__` == version de `pyproject.toml`. Nombre mesuré au tag `v0.7.0b2` (`pytest --collect-only`). |
| v0.7.0b1 | 5409 | **Première pré-version de v0.7.0** (activation par `--pre`). Phase 1 : Python 3.14 en CI, majoration par la posture (`set_posture()` / `effective_level`). Phase 2 : schéma JSON v2 + `--json-v1`, `tests/test_json_schema_v2.py` écrit avant l'implémentation, audit de nommage des EXPLAIN_KEYS (`tests/test_explain_naming_convention.py`, paramétré). Correctif Phase 2.1. **5391 → 5409**, 0 régression sur la chaîne de 15 commits. |
| v0.6.2 | 4600 | **Hotfix de packaging critique.** Toutes les wheels depuis la v0.6.0 étaient dépourvues des sous-paquets `bob/checks/ssh/` et `bob/cron/` — les deux splits introduits par la v0.6.0. Les utilisateurs ayant fait `pipx upgrade` se heurtaient à un `ModuleNotFoundError` à chaque invocation. Cause racine : `pyproject.toml [tool.setuptools.packages.find].include` était une liste littérale `["bob", "bob.checks", "bob.tui"]` héritée d'un audit de packaging v0.4.x. Les splits de v0.6.0 ont ajouté `bob.checks.ssh` et `bob.cron`, mais la liste n'a pas été mise à jour. Pourquoi personne ne l'a vu : les tests unitaires et le smoke de pré-livraison tournaient depuis l'arbre source (la résolution de `sys.path` contourne la configuration de packaging) ; la CI utilisait `pip install -e .` (le mode editable contourne entièrement la découverte par `find_packages`). Correctif : `include = ["bob*"]`, un glob qui découvre automatiquement tout sous-paquet `bob.*` présent et futur. CI durcie : les jobs d'`integration.yml` utilisent désormais `pip install .` (non-editable, ce qui construit et installe une vraie wheel), plus une nouvelle étape de smoke explicite important chaque module ajouté en v0.6.x (`bob.checks.ssh`, `bob.cron`, `bob._atomic`, `bob._tty.safe_input`), de sorte qu'un module absent de la wheel se manifeste dès l'installation en CI. Aucun changement de code hormis la configuration de packaging (1 ligne) et le garde de workflow (~15 lignes). **4600 tests inchangés.** Contrat JSON, EXPLAIN_KEYS, format de sortie : tous préservés. Utilisateurs en v0.6.0 / v0.6.1 : faire `pipx upgrade bodyguard-of-bits` vers la v0.6.2 pour réparer l'installation cassée. |
| v0.6.1 | 4600 | Première release hardening sur la branche v0.6.x. Sub-agent d'audit profond a remonté 14 findings (0 critique + 6 important + 8 mineur) ; 6 important + 4 mineur shippés. **Consolidation contrat atomic-write** : extraction `bob/_atomic.py::atomic_write(path, content, *, mode=)` source unique ; migration 5 implémentations hand-rolled + fix 4 sites non-atomiques (`bob/cron/_install.py`, `bob/tui/cron.py` paths d'install, `bob/ignore.py`, `bob/history.py` first-write). **Contrat EOF complet** : nouveau `bob/_tty.safe_input()` + `prompt_wizard()` catche maintenant EOFError ; 11 sites `input()` brut migrés. **I-3** `_validate_cron_field` borne les step values (`*/200` pour minute 0-59 était accepté). **I-4** `shlex.quote()` appliqué sur 8 sites `cmd=` avec paths user-contrôlés. **I-5** `history.jsonl` mode `0o600` au first-write. Mineurs : M-2/M-3/M-6/M-8 (4 mineurs déférés à judgment-call). +17 tests régression à travers `tests/test_atomic_v061.py` (12 : TestAtomicWritePublicAPI, TestCronLegacyAliasStillWorks, TestHistoryFileMode, TestIgnoreAtomic, TestSafeInput) et `tests/test_cron.py::TestStepBoundedToFieldRange` (5). 4583 → 4600 tests. Contrat JSON préservé. Sortie wire inchangée (seul `--watch=N` error string diffère). Deux contrats uniformément enforced (atomic-write + gestion EOF). |
| v0.6.0 | 4583 | **Bump majeur** ouvrant la branche v0.6.x. Deux splits architecturaux (`bob/checks/ssh.py` 1296L → package `bob/checks/ssh/` 4 modules ; `bob/cron.py` 1204L → package `bob/cron/` 4 modules) délibérément déférés tout au long du cycle v0.5.x, les deux contract-preserving via re-exports `__init__.py`. Plus le sunset env var legacy `UFW_AUDIT_SHARE` honoré (annoncé "REMOVED in v0.6.0" en v0.5.4). Trois updates triviaux d'infrastructure test : `tests/test_template_vars_migration.py` et `tests/test_domain_scores_mapping_complete.py` switchés de `glob` à `rglob` pour que les AST scanners pickup les nouveaux sous-modules de check-package ; `tests/test_cron.py::TestApplyCronScheduleAtomic` target patch shifté de `bob.cron._atomic_write` (re-export package) à `bob.cron._io._atomic_write` (où `apply_cron_schedule` appelle effectivement). 4583 tests inchangés (0 ajouté, 0 retiré — splits + sunset sont wire-équivalents). Le plus gros module post-split est `ssh/_subchecks.py` à 529L, bien sous le soft ceiling 1000-LoC du projet. Toutes les API publiques v0.5.x préservées via re-exports. Contrat JSON, EXPLAIN_KEYS, keybindings, fallback no-curses, exit codes — tous préservés. Ferme le roadmap architectural déféré depuis v0.5.x. |
| v0.5.8 | 4583 | Cleanup des 5 mineurs cosmétiques explicitement déférés par v0.5.7 (M-2, M-5, M-6, M-7, M-8). **M-2** cursor-shift de `manage_logs.py` après delete traque maintenant `deleted_before_cursor` séparément donc le cursor ne shift que par les deletions à-ou-avant la position active (pré-fix `cursor -= deleted` shiftait par le total même quand la plupart des items supprimés étaient après le cursor). **M-5** tuple unpack local du wizard schedule `_, _SCHEDULE_WEEKDAYS, _SCHEDULE_MONTHDAYS, _SCHEDULE_CUSTOM = 1, 2, 3, 4` promu en `_Schedule(IntEnum)` module-level avec noms explicites `DAILY`/`WEEKDAYS`/`MONTHDAYS`/`CUSTOM` — IntEnum préserve la sémantique `choice == _Schedule.X` donc wire-équivalent. **M-6** sentinelle `summary_start: int \| None = None` de `_extract_summary_view` remplace le check truthy `summary_start = 0` — gère le edge case unreachable-en-pratique où SEP62 est à la ligne 0. **M-7** nouveau helper `_is_finding_continuation(line)` stoppe le grouping 4-space-indent aux markers de finding (`[ALERT]`/`[WARN]`/`[OK]`/`[INFO]`) et aux délimiteurs de section (`┌`/`└`/`│`/`━`/`╔`/`╠`/`╚`/`║`) — défense contre le grouping over-greedy de contenu indenté ultérieur. **M-8** `from datetime import datetime` remonté au niveau module dans `bob/cron.py` et `bob/tui/cron.py`, 3 imports locaux retirés (aussi retiré 2 `import os` / `from pathlib import Path` locaux redondants dans `_run_install_cron_plain`). +12 tests régression à travers `tests/test_cron.py` (TestScheduleIntEnum, TestDatetimeImportLifted) et `tests/test_manage_logs.py` (TestCursorShiftAfterDelete, TestSummaryStartSentinel, TestIsFindingContinuation). Release single-commit. Contrat JSON préservé. Sortie wire inchangée. **Ferme la campagne deep-audit v0.5.x — branche intégralement auditée (25 modules deep + ~25 spot-checkés, 0 finding critique en suspens).** Prochaine version mineure (v0.6.0) réservée pour #13 (split ssh.py) et #14 (split cron.py). |
| v0.5.7 | 4571 | Passe de hardening ciblée sur TUI curses (`bob/manage_logs.py` 999 LoC + `bob/tui/cron.py` 920 LoC = ~1920 LoC) — bucket explicitement déféré par les audits v0.5.5 / v0.5.6. 11 findings du sub-agent focalisé : 0 critique, 3 important (I-1 `_curses_readline` acceptait les codes keypad curses `KEY_*` via `chr(ch_i)` insérant glyphes Grecs dans les buffers d'entrée TUI — UX-corrompant seulement grâce à validation downstream ; I-2 trois sites `input()` bruts dans `manage_logs.py` ne catchaient pas `EOFError` — Ctrl-D dumpait une traceback Python ; I-3 `apply_cron_schedule` utilisait `os.open(O_TRUNC) + write` brut au lieu de `_atomic_write` — coupure de courant entre truncate et write viderait silencieusement le fichier cron et dropperait l'entrée, asymétrique avec `apply_cron_email` qui utilisait déjà l'écriture atomique), 3 mineurs (M-1 status `deleted_one` flashait mauvais nom de fichier sous échecs unlink sélectifs, M-3 dead-code elif body simplifié, M-4 `from bob.cron import` dupliqué consolidé). +11 tests régression à travers `tests/test_cron.py` (TestApplyCronScheduleAtomic, TestIsPrintableInputChar) et `tests/test_manage_logs.py` (TestEOFErrorOnPromptPath, TestEOFErrorOnMoveConfirm, TestEOFErrorOnDeleteAllConfirm, TestDeletedOneCorrectName). Release single-commit. Contrat JSON préservé. Deltas UX-visibles seulement : sortie Ctrl-D propre (pas de traceback), touches fléchées/fonction n'impriment plus de glyphes Grecs dans les prompts TUI. 5 mineurs cosmétiques (M-2, M-5, M-6, M-7, M-8) explicitement déférés à v0.5.8. Après v0.5.7, campagne deep-audit v0.5.x fermée (25 modules audités + ~25 spot-checkés). |
| v0.5.6 | 4560 | Passe de hardening ciblée sur `bob/checks/logs.py` (662 LoC parser UFW logs) — module explicitement déféré par l'audit v0.5.5 à cause densité regex. 10 findings sub-agent focalisé : 0 critique, 2 important (I-1 regex `_PRIVATE_IP` incohérente avec sysinfo — manquait CGNAT 100.64/10 + IPv6 link-local fe80::/10 + faux positifs sur strings `fc`/`fd` ; I-2 year-rollover droppait silencieusement événements syslog 1s en avance de l'horloge), 8 mineurs (M-1 variante IPv6 `[UFW BLOCK6]` silencieusement ignorée, M-2 regex `_count_available_days` restreinte mois anglais, M-3 ordre paths GeoIP City-avant-Country, M-4 consistance symlink `geoip2_status`, M-5 `_GEO_CACHE` borné 2048 éviction FIFO, M-6 arithmétique binaire `tell()`/`seek()`, M-7 `subprocess.TimeoutExpired` redondant retiré, M-8 `proto.upper()` au parse-time). +15 tests régression dans `tests/test_logs.py` (4 nouvelles classes : `TestPrivateIPDispatch`, `TestParseTimestampYearRollover`, `TestBlockPrefixMatcher`, `TestProtoNormalisation`). Single-module pass, single commit. Contrat JSON préservé. Sortie wire : deltas étroits seulement sur hosts émettant `[UFW BLOCK6]` (maintenant comptés) ou avec syslog locale non-anglais (maintenant `days_available` exact). |
| v0.5.5 | 4545 | Passe de hardening — post-v0.5.4 audit par un sub-agent général-purpose profond. **4 bugs réels** (C-1 bug mode `apply_cron_email` cassant les audits programmés, C-2/C-3 cmds `password_policy` non-fixables par `--fix --apply` à cause de `&&`/flèche Unicode, C-4 drift `EXPLAIN_KEYS` pour `services_state`), **4 security smells** (I-1 `recurrence.json`+`ignore.yml` écrits world-readable au lieu de 0o600, I-2 déductions post-`finalize()` bypassant les caps silencieusement, I-3 `_safe_url` ne re-escapait pas le contexte attribut HTML autorisant XSS dans rapports email, I-4 `_PRIVATE_IPV4_RE` brittle + cassure widening stdlib Python 3.12+), **11 cleanups mineurs** (M-1 dedup regex email, M-2 `_NullReport` → canonique `bob.report.NullReport`, M-3 3 clés locale mortes, M-4 check fail2ban asymétrique `corr.fully_blind`, M-7 extract helper `_has_actionable_findings`, M-8/M-9 commentaires clarifiants, M-10 ancre regex cron plus stricte, M-11 split cmd `&&` `services_state.service_inactive`). +7 tests régression couvrant chaque classe de fix. Commit cosmétique M-6 migre typing `Optional[X]` / `List[X]` sur 18 modules. **Diff net : 23 fichiers code, +312 / -112 = +200 LoC.** Changement wire visible sur hosts sans pwquality : finding password_policy se déplace de "À corriger" à "Améliorations possibles" (nature='action' → 'improvement'). Score global inchangé. |
| v0.5.4 | 4538 | Refactor v0.5.x Phase 5 sur 5 (finale) — **#6 helper `prompt_wizard()`** dans `bob/_tty.py` + 10 sites migrés dans `bob/cron.py` (wizards install + edit) + **#9 sunset `UFW_AUDIT_SHARE`** (`logger.info` → `logger.warning` avec message explicite "REMOVED en v0.6.0") + **#15b mapping `_PREFIX_TO_DOMAIN` explicite** (`fail2ban` → ssh, `virt` → hardening, `docker_audit` → hardening) + **cache APT option C** (nouvelle feature métier : ligne INFO `updates.apt_cache_age` permanente quand aucune mise à jour security/regular en attente et cache sous le seuil obsolète, ferme le gap d'observabilité remonté par le test terrain VM Ubuntu v0.5.3). **Zero delta de tests** — Phase 5 est contract-preserving comme les Phases 2-4. 3 entrées de test retirées de `_CATCH_ALL_BY_DESIGN` dans `tests/test_domain_scores_mapping_complete.py` (reflet de la migration de prefixes #15b), mais aucun test ajouté ou supprimé. Le test scan AST `#15a` continue de pin chaque prefixe de clé émis. **#13 (split ssh.py, 1324 LoC) et #14 (split cron.py, 1223 LoC) déférés à v0.6.0** selon le principe conservative-refactor. Diff net : 12 fichiers code modifiés, +118 / −69 = +49 LoC. Ferme l'audit v0.5.x (13/15 findings shippés + 1 feature métier + 2 déférés avec justification). |
| v0.5.3 | 4538 | Refactor v0.5.x Phase 4 — **#5 table dispatch `_LEVEL_DISPATCH`** dans `display_result` (cascade 4-branches OK/WARN/ALERT/INFO → boucle déclarative pilotée par dataclass `_LevelTraits`) + **#12 split `print_audit_summary`** en 3 helpers module-level (`_summary_header_lines`, `_summary_findings_lines`, `_summary_breakdown_lines`) + `_add_finding_lines` remonté d'inner closure à module-level + **#8 retrait `CheckResult.log_data`** (dict escape hatch → tuple return `check_logs(...) -> (CheckResult, LogReportData | None)` avec dataclass frozen `LogReportData`). **Zero delta de tests** — refactor purement structurel, sortie wire bit-identique à v0.5.2. 3 tests renommés (`test_log_data_*` → `test_report_data_*`) et réécrits pour accès attribut dataclass au lieu d'accès dict-clé ; ~20 sites tests utilisent `result, _ = check_logs(...)` tuple unpack. Side-fix lors de #12 : `report.write_summary(score=score, risk_level=level_str, network_context=ctx_str, ...)` référait des locals devenues dead après l'extraction du header ; remplacées par expressions directes sur `engine.score` / `t(f"scoring.level.{engine.level.value}")` — attrapé par les tests `TestScoreTrend` (8 failures → 0 après fix). Diff net : display.py +23 LoC, logs.py +19 LoC, runner.py 0, scoring.py −1, tests +3 = **+40 LoC total**. |
| v0.5.2 | 4538 | Refactor v0.5.x Phase 3 — **#4 table directive SSH** (8 directives uniformes migrées vers table `_BAD_DIRECTIVES`) + **#3 extension runner._sec** avec callbacks `skip_if=` / `post_display=` (4 blocs inline migrés). **Zero delta de tests** — refactor purement structurel. La dataclass `_BadDirective` + table + helper `_apply_bad_directive()` produit des findings et déductions bit-identiques aux if-blocks impératifs précédents. L'extension `_sec` est keyword-only (call sites existants inaffectés). `test_ssh.py` (122 tests) a passé avant et après la migration. Diff net : ssh.py +56 LoC (table verbose), runner.py −29 LoC. **#13 (split ssh.py) déféré Phase 5** — ssh.py reste à 1324 LoC (cible <1000 non atteinte). |
| v0.5.1 | 4538 | Refactor v0.5.x Phase 2 — gros gain LoC. Nouveaux helpers `CheckResult.warn_with_deduction()` + `.alert_with_deduction()` collapsent 120 sites paired `warn`+`add_deduction` dans 27 fichiers check. **Zéro delta de tests** — chaque appel helper invoque en interne la séquence existante `warn`/`alert` + `add_deduction`, produisant des sorties `Finding` + `Deduction` bit-identiques. Les 4538 tests pinnent la sortie wire (messages findings, raisons déductions, template_vars, préfixes clés, refs CIS) — tous préservés. Chacune des 6 vagues de migration (fichiers 1-site → 2-site → 3-site → 4-6 site → hardening → ssh.py) a passé `pytest tests/` avant de continuer. Diff net : 37 fichiers modifiés, +483/−1002 = −519 lignes. |
| v0.5.0 | 4538 | Refactor v0.5.x Phase 1 (+39 tests) — **+4** dans le nouveau `tests/test_domain_scores_mapping_complete.py` (scan AST de `bob/checks/*.py` pour les préfixes de clés non-mappés, protège le catch-all `_PREFIX_TO_DOMAIN` du drift silencieux). **+35** dans `tests/test_cron.py` couvrant 5 helpers purs jusque-là non testés : `TestValidateCronField` (13), `TestValidateCustomCron` (7), `TestBuildScriptContent` (7), `TestApplyCronSchedule` (3), `TestApplyCronEmail` (5 — incl. parité legacy `NOTIFY_EMAIL=`). **Bug latent corrigé** : `apply_cron_schedule()` référençait `_os.open` (non défini au niveau module) — l'extraction de déduplication v0.4.8 avait raté le renommage ; les nouveaux tests ont remonté le NameError au premier run. Tests dans `test_fail2ban.py` et `test_ntp.py` adaptés pour patcher `is_unit_active` en parallèle de `_run` (refactor #7). |
| v0.4.8 | 4499 | Release de hardening — passe sub-agent code-review n°4 (4 important + 5 mineur + 3 suggestion findings) + audit approfondi pyproject.toml (6 fixes). **−1 test (4500 → 4499) :** suppression de `test_default_method_is_none` dans `test_secure_boot.py` après retrait du champ mort `method: str` de `SecureBootSnapshot`. Les autres retraits de champs morts (`ssh.config_source_files`, `firewall.ipv4_rules_count`/`ipv6_rules_count`, `samba.min_protocol`, `clamav.db_path`/`last_scan_log_path`) ont vu leurs tests associés mis à jour pour retirer les kwargs devenus invalides. Aucun nouveau comportement, nettoyage contract-preserving. |
| v0.4.7 | 4500 | Release de maintenance — audit cross-doc (24 corrections / 8 fichiers) + harmonisation jauges UI + refonte bash completion (fix critique de la complétion de valeurs `--xxx=<TAB>` via convention args positionnels) + automatisation CI de la Release GitHub. Aucun nouveau test ; 3 tests dans `test_breakdown.py::TestBar` adaptés pour stripper les codes ANSI avant comparaison (les barres sont maintenant des strings colorés, plus juste `█░░░░░░░░░` brut). |
| v0.4.6 | 4500 | Correctifs passe terrain v0.4.5 (+11) : `TestParseInstalledKernels` (+5 — filtrage statuts `ii`/`rc`/`pn`/`un`/`iU`, `hi` hold gardé, format legacy+préfixé mixte) · `TestActiveDomainsIncludesOK` (+6 dans test_domain_scores — OK promeut, INFO non, scénario remédiation Debian 13 complet attendu à global=9 au lieu de 8). CI multi-distro ajoutée (purement additive, non comptée comme tests unitaires). |
| v0.4.5 | 4489 | Hardening de l'infrastructure de tests (0 nouveau test, pur refactor de `tests/test_locale_coverage.py`) : scan regex → parsing AST (`ast.walk` + `ast.Call` + `ast.Name`). Élimine les faux positifs sur docstrings, la fragilité multi-lignes des call sites, et les edge cases d'appels d'attribut `obj._t(...)`. Allowlist `_KEY_EXCLUSIONS` supprimée. Mêmes 9 tests, même contrat externe. |
| v0.4.4 | 4489 | Hardening terrain cross-distro (+21) : couverture du bug critique `updates.py` (sémantique `-s dist-upgrade`, détection cache obsolète, cross-check vs `apt list --upgradable`) ; clé AppArmor 0-profil ; skip SMART all-virtuel ; ports DDNS inline ; nouveau `test_locale_coverage.py` en forme regex initiale (attrape la classe de régression `[xxx.yyy]`). |
| v0.4.3 | 4468 | Rattrapage doc + passe hardening post-audit (+16) : régression firewall EXPLAIN_KEYS, couverture dead-attr HardeningSnapshot `--json-full`, `strptime("%b…")` indépendant locale (ssl_certs + logs), faux positif `_is_covered_by_ufw` IP, validateur range cron hors bornes, markdown email non échappé HTML. |
| v0.4.2 | 4452 | Phase 3 distro-ready (discipline packaging) + passe de hardening pré-release — 2 critiques + 5 importants + 4 mineurs corrigés depuis audit agent. +3 tests dans nouveau `test_template_vars_migration.py` |
| v0.4.1 | 4449 | Phase 2 distro-ready (+19) : extraction `bob/tui/cron` (0 nouveau test — couvert par l'existant) · intégration `--offline` (+3 dans `test_webhook.py`) · `test_formatter.py` (14 nouveaux — reconstruction indépendante de la locale + 4 edge cases post-revue) · `test_json_schema.py` (+2 — exposition champ `template_vars`) |
| v0.4.0 | 4430 | Phase 1 distro-ready (+82) : `TestDetectSystemLang` (12) · `TestExplainKeyAliases` + `TestExplainKeyFreezePolicy` (6) · `test_json_schema.py` (17 — incl. strict-set + defense-in-depth contre dérive des constantes) · `test_services_schema.py` (43 — incl. `$defs`, regex port stricte 1–65535, contraintes métier, wrapper plugin-file, `minItems: 1` sur services-list) · 4 intégration locale CLI |
| v0.3.6 | 4348 | Aucun nouveau test — passe code review (`Path.home()` sudo-aware, ULA IPv6, SSH `local`, imports/locales morts) |
| v0.3.5 | 4348 | Aucun nouveau test — refactoring pur (`runner.py` closure `_sec`, `ssh.py` helper `_check_weak_algo`) |
| v0.3.4 | 4348 | Aucun nouveau test — hotfix uniquement (`user_config` NameError sur whitelist SUID) |
| v0.3.3 | 4348 | +7 nouveaux, −6 retirés (TestWasCapped → TestCappedIndices) : `TestCappedIndices` dans test_domain_scores |
| v0.3.2 | 4347 | +21 nouveaux (whitelist utilisateur), −2 retirés (code mort DC-1) : `TestFromSystemUserWhitelist` · `TestGetSuidWhitelist` · `TestGlobMatching` dans test_suid_audit |
| v0.3.1 | 4328 | +6 nouveaux tests : `TestWasCapped` dans test_domain_scores · drapeau `was_capped` · propriétés mises en cache du moteur |
| v0.3.0 | 4322 | +48 nouveaux tests : affichage de `--breakdown` · scénarios de scoring de référence · 16 dans test_breakdown · 32 dans test_golden_scenarios · 1 renommé dans test_min_level |
| v0.2.4 | 4274 | +12 nouveaux tests : UX des noyaux Debian `-unsigned` · sentinelle `deduction_total` à None · 2 dans test_kernel_modules · 10 dans test_compare |
| v0.2.3 | 4262 | +1 nouveau · 4 renommés : NOT_LISTENING en INFO · IoT sans déduction · séparation du libellé « SSH arrêté » |
| v0.2.2 | 4255 | +17 nouveaux tests · 2 mis à jour : `TestStatFallback` · `TestScoringInvariants` · correction des règles orphelines sur port nu · ClamAV 1 pt · `ScoreCap.key` · domaines INFO exclus |
| v0.2.1 | 4238 | **Correctif de programmation défensive** (17 corrections ciblées issues d'un audit de code à deux agents) : plantage de `--manage-logs`, 8 `except Exception` nus resserrés, 5 regex remontées au niveau du module, regex d'e-mail dédoublonnée, `getattr` retiré du score par domaine. Aucun nouveau test, aucun changement de comportement — 4238/4238 passent sans modification. |
| v0.2.0 | 4238 | +32 nouveaux tests · 3 corrigés : refonte du scoring · détection du MTA cron · faux positif noyau `-unsigned` · dominance IoT dans les logs en WARN |
| v0.1.1 | 4206 | +4 tests de régression : sortie au format arbre de fwupd 1.9+ (parseur `├─`/`└─`) — bug trouvé sur Ubuntu 26.04 LTS |
| post-v0.1.0 | 4202 | +2 tests de régression : findings INFO non détectés en surface d'attaque (`ssh.not_installed`, `fail2ban.not_installed`) — bugs trouvés sur Ubuntu 26.04 LTS |
| v0.1.0 | 4200 | Version initiale — 65 fichiers de test ; 39 nouveaux tests dans `test_cis_refs.py` (mapping benchmarks CIS) ; couverture complète des 46 vérifications |

---

### v0.6.1 — 4600/4600 (26-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4600 passed in ~7s
```

**Net : +17 (4583 → 4600).** Première release de durcissement sur v0.6.x. Le sub-agent d'audit a produit 14 findings ; 6 importants + 4 mineurs livrés. Les +17 tests épinglent tous la couverture de régression :

| Classe de test | Nombre | Finding épinglé |
|---|---|---|
| `TestAtomicWritePublicAPI` (test_atomic_v061.py) | 4 | Contrat `atomic_write` — mode préservé, contenu écrasé proprement, atomicité sur échec simulé |
| `TestCronLegacyAliasStillWorks` | 1 | `bob.cron._io._atomic_write is bob._atomic.atomic_write` (rétrocompatibilité des patchs de test) |
| `TestHistoryFileMode` | 2 | I-5 première écriture en 0o600 + mode préservé en append |
| `TestIgnoreAtomic` | 2 | I-6 écriture atomique + échec simulé d'`os.replace` laissant le contenu intact |
| `TestSafeInput` | 3 | I-2 `safe_input()` renvoie "" sur EOF + `prompt_wizard()` renvoie None sur EOF |
| `TestStepBoundedToFieldRange` (test_cron.py) | 5 | I-3 bornes de pas pour minute / heure / limite / zéro / expression complète |

#### Timeline du compteur de tests mise à jour

```
v0.5.0  →  4538 tests
v0.5.5  →  4545 tests  (+7  — régressions hardening)
v0.5.6  →  4560 tests  (+15 — logs.py)
v0.5.7  →  4571 tests  (+11 — TUI curses)
v0.5.8  →  4583 tests  (+12 — cleanup mineurs déférés)
v0.6.0  →  4583 tests  (0   — splits + sunset contract-preserving)
v0.6.1  →  4600 tests  (+17 — atomic-write + EOF + cron step bounds)
```

#### Test terrain

Approche standard de couverture cross-distro. La sortie wire (plain-text + JSON) est bit-identique à v0.6.0 — seule la chaîne d'erreur de `--watch=N` diffère (« entier ≥ 10 » au lieu de « entier positif »). Tous les autres changements sont internes :
- La migration atomic-write est bit-identique aux 5 implémentations préexistantes
- La gestion EOF est bit-identique pour les entrées non-EOF (seul le crash devient une sortie propre)
- I-3 ne rejette que de nouvelles entrées (du type `*/200`) auparavant acceptées mais produisant un cron cassé
- I-4 n'affecte que la sémantique `--fix --apply` sur des chemins comportant des espaces
- I-5 ne change que le mode à la première création (les `history.jsonl` existants ne sont pas touchés)

Testé par un run sudo sur devhost avant livraison pour vérifier que le score de référence v0.5.x (9/10) est préservé.

Les 4600 tests passent en ~7s sur Python 3.12 / Linux Mint 22.3.

---

### v0.6.0 — 4583/4583 (25-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4583 passed in ~7s
```

**Net : 0.** Bump architectural majeur ouvrant la branche v0.6.x. Deux splits package (#13 ssh.py → bob/checks/ssh/, #14 cron.py → bob/cron/) et un sunset (`UFW_AUDIT_SHARE`). Tout structurel — aucun changement de comportement, aucune nouvelle classe de test, aucun test retiré.

Trois updates d'infrastructure test ont été requis pour accommoder le layout package (pas des changements de couverture) :

| Fichier test | Update | Raison |
|---|---|---|
| `tests/test_template_vars_migration.py` | `_check_modules()` → `_module_paths()` walk `iterdir()` + gère à la fois fichiers et répertoires package ; `_module_has_template_vars(path)` fait `rglob("*.py")` pour les packages | L'AST scanner doit recurser dans `bob/checks/ssh/` pour trouver les call sites `template_vars=` des 4 sous-modules |
| `tests/test_domain_scores_mapping_complete.py` | `_CHECKS_DIR.glob("*.py")` → `_CHECKS_DIR.rglob("*.py")` + filtre `__pycache__` | Même besoin de récursion — l'AST scanner doit voir chaque sous-module de check pour les préfixes de clé émis |
| `tests/test_cron.py::TestApplyCronScheduleAtomic` | Target patch shifté de `bob.cron._atomic_write` à `bob.cron._io._atomic_write` | `apply_cron_schedule` vit dans `_io.py` post-split et appelle le `_atomic_write` local directement ; le spy doit être set où le call site lit |

Ces updates sont mécaniques — les assertions et la couverture qu'ils enforcent sont inchangées.

#### Timeline du compteur de tests mis à jour

```
v0.5.0  →  4538 tests  (+39 vs v0.4.8 : domain mapping AST scan + cron coverage)
v0.5.1  →  4538 tests  (sans changement — Phase 2 contract-preserving)
v0.5.2  →  4538 tests  (sans changement — Phase 3 contract-preserving)
v0.5.3  →  4538 tests  (sans changement — Phase 4 contract-preserving)
v0.5.4  →  4538 tests  (sans changement — Phase 5 contract-preserving)
v0.5.5  →  4545 tests  (+7 — régressions hardening post-cycle)
v0.5.6  →  4560 tests  (+15 — régressions hardening ciblé logs.py)
v0.5.7  →  4571 tests  (+11 — régressions hardening ciblé TUI curses)
v0.5.8  →  4583 tests  (+12 — régressions cleanup mineurs déférés v0.5.7)
v0.6.0  →  4583 tests  (0 — splits + sunset sont contract-preserving)
```

**Résumé branche v0.5.x : +45 tests nets à travers 4 releases hardening (v0.5.5 → v0.5.8).** v0.6.0 ouvre v0.6.x sans ajouter de tests parce que c'est une réorganisation structurelle.

#### Test terrain

Approche standard de couverture cross-distro. Sortie wire bit-identique à v0.5.8 (aucun changement de comportement). Deltas visibles à attendre sur les systèmes utilisateurs :
- **Aucun sur les installs standards.** Tous les imports v0.5.x continuent de marcher.
- **Seulement sur les systèmes settant encore `UFW_AUDIT_SHARE`** : l'env var est maintenant silencieusement ignorée. Mettre à jour les installers pour utiliser `BOB_SHARE`.

Tous les 4583 tests passent en ~7s sur Python 3.12 / Linux Mint 22.3.

---

### v0.5.8 — 4583/4583 (25-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4583 passed in ~6s
```

**Net : +12 (4571 → 4583).** Cleanup des 5 mineurs cosmétiques déférés par v0.5.7. Tous les +12 tests pinent la couverture de régression :

| Classe de tests | Nombre | Pin finding |
|---|---|---|
| `TestCursorShiftAfterDelete` | 2 | M-2 — deletion mixte avant/après shift le cursor seulement par le before-count ; deletions toutes-après laissent le cursor inchangé |
| `TestScheduleIntEnum` | 2 | M-5 — valeurs enum matchent les indices menu (1-4) ; parité comparaison IntEnum-vs-int préservée |
| `TestSummaryStartSentinel` | 1 | M-6 — edge case synthétique SEP62-à-index-0 correctement détecté |
| `TestIsFindingContinuation` | 4 | M-7 — accepte body indenté, rejette non-indenté, rejette markers de finding indentés, rejette délimiteurs de section indentés |
| `TestDatetimeImportLifted` | 3 | M-8 — `bob.cron.datetime` et `bob.tui.cron.datetime` exposés au niveau module ; smoke test `build_script_content` stamp toujours la date |

#### Timeline du compteur de tests mis à jour

```
v0.5.0  →  4538 tests  (+39 vs v0.4.8 : domain mapping AST scan + cron coverage)
v0.5.1  →  4538 tests  (sans changement — Phase 2 contract-preserving)
v0.5.2  →  4538 tests  (sans changement — Phase 3 contract-preserving)
v0.5.3  →  4538 tests  (sans changement — Phase 4 contract-preserving)
v0.5.4  →  4538 tests  (sans changement — Phase 5 contract-preserving)
v0.5.5  →  4545 tests  (+7 — régressions hardening post-cycle)
v0.5.6  →  4560 tests  (+15 — régressions hardening ciblé logs.py)
v0.5.7  →  4571 tests  (+11 — régressions hardening ciblé TUI curses)
v0.5.8  →  4583 tests  (+12 — régressions cleanup mineurs déférés v0.5.7)
```

**Croissance nette sur les releases hardening v0.5.x (v0.5.5 → v0.5.8) : +45 tests** sur 4 passes focalisées, alors que les releases refactor structurel (v0.5.0 → v0.5.4) étaient contract-preserving (+39 en v0.5.0 seulement, tous depuis de nouveaux fichiers test pour helpers purs).

#### Test terrain

Approche standard de couverture cross-distro. Sortie wire (plain-text + JSON) inchangée — la migration IntEnum M-5 produit un comportement wizard bit-identique ; le helper M-7 est strictement plus strict que le prédicat précédent mais le cas over-greedy contre lequel il se défend ne surface dans aucune sortie BOB actuelle ; M-6 sentinelle gère un edge case unreachable-en-pratique ; correction cursor M-2 ne change la position d'affichage qu'après multi-sélection deletes mélangeant items avant+après le cursor ; M-8 est un lift structurel pur.

Tous les 4583 tests passent en ~6s sur Python 3.12 / Linux Mint 22.3.

---

### v0.5.7 — 4571/4571 (24-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4571 passed in ~6s
```

**Net : +11 (4560 → 4571).** Passe hardening ciblée sur le TUI curses (`bob/manage_logs.py` + `bob/tui/cron.py`). Les +11 tests sont tous des couvertures de régression pour les fix de cette release :

| Classe de tests | Nombre | Pin finding |
|---|---|---|
| `TestApplyCronScheduleAtomic` | 2 | I-3 — spy sur `_atomic_write` pour vérifier qu'il est appelé ; simule échec pour vérifier que le contenu original du fichier cron survit intact (contrat d'atomicité) |
| `TestIsPrintableInputChar` | 4 | I-1 — ASCII imprimable accepté, Latin-1 imprimable accepté, chars de contrôle rejetés (NUL/TAB/CR/LF/ESC), codes keypad curses `KEY_*` (≥ 256) rejetés sur toute la plage |
| `TestEOFErrorOnPromptPath` | 2 | I-2 — Ctrl-D au prompt de chemin retourne default (avec et sans `allow_cancel`), aucune propagation `EOFError` |
| `TestEOFErrorOnMoveConfirm` | 1 | I-2 — Ctrl-D à confirmation move-logs `[y/N]` annule le move silencieusement ; fichier log PAS déplacé |
| `TestEOFErrorOnDeleteAllConfirm` | 1 | I-2 — Ctrl-D à confirmation delete-all `[y/N]` annule la deletion silencieusement ; fichier log PAS supprimé |
| `TestDeletedOneCorrectName` | 1 | M-1 — sous échecs unlink sélectifs, le nom affiché est le PREMIER fichier effectivement supprimé, pas `pending_delete[0]` (qui peut référer à un index échoué) |

#### Pourquoi pas de tests pour M-3 et M-4

- **M-3** (dead-code elif body simplifié) — `chosen = sel` produit déjà un comportement identique dans toutes les branches que le guard autorise. Pas de changement sémantique, couvert par les tests de navigation menu existants.
- **M-4** (consolidation `from bob.cron import` dupliqué) — pure dé-duplication de la source d'import. Les noms importés restent disponibles ; `python3 -c "from bob.tui.cron import apply_cron_schedule"` continue de fonctionner.

#### Timeline du compteur de tests mis à jour

```
v0.5.0  →  4538 tests  (+39 vs v0.4.8 : domain mapping AST scan + cron coverage)
v0.5.1  →  4538 tests  (sans changement — Phase 2 contract-preserving)
v0.5.2  →  4538 tests  (sans changement — Phase 3 contract-preserving)
v0.5.3  →  4538 tests  (sans changement — Phase 4 contract-preserving)
v0.5.4  →  4538 tests  (sans changement — Phase 5 contract-preserving)
v0.5.5  →  4545 tests  (+7 — régressions hardening post-cycle)
v0.5.6  →  4560 tests  (+15 — régressions hardening ciblé logs.py)
v0.5.7  →  4571 tests  (+11 — régressions hardening ciblé TUI curses)
```

#### Test terrain

Approche standard de couverture cross-distro. La sortie wire (plain-text + JSON) est inchangée — seul l'affichage TUI change (pas de leak de glyphes Grecs sur pression de touche de fonction ; sortie propre sur Ctrl-D). Le changement atomic-write dans `apply_cron_schedule` produit un contenu de fichier cron bit-identique en opération normale ; la différence n'est observable que sous scénarios de crash-durant-écriture (testable dans `tests/`, pas sur VMs terrain).

Tous les 4571 tests passent en ~6s sur Python 3.12 / Linux Mint 22.3.

---

### v0.5.6 — 4560/4560 (24-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4560 passed in ~6s
```

**Net : +15 (4545 → 4560).** Passe hardening single-module sur `bob/checks/logs.py`. Les +15 tests sont tous couverture régression pour les fix de cette release :

| Classe test | Compte | Pin finding |
|---|---|---|
| `TestPrivateIPDispatch` | 8 | I-1 — CGNAT (`100.64.5.1`), IPv6 link-local (`fe80::1`), ULA (`fc00::1`), loopback (`127.0.0.1`, `::1`), private (`10.0.0.1`, `192.168.1.1`), public (`8.8.8.8`), input invalide (`"fcsa"`, string vide) tous classifiés correctement via helper dispatch `_is_private_ip` |
| `TestParseTimestampYearRollover` | 3 | I-2 — entrée current-year passée (pas de rollback), entrée 1s-future (pas de rollback sous tolérance 5 min), vraie entrée Décembre parsée en Janvier (rollback appliqué) |
| `TestBlockPrefixMatcher` | 3 | M-1 — `[UFW BLOCK]` matché, `[UFW BLOCK6]` matché (était silencieusement droppé), `[UFW ALLOW]` rejeté |
| `TestProtoNormalisation` | 1 | M-8 — `proto="tcp"` normalisé à `"TCP"` au parse-time |

#### Pourquoi tous I-1/I-2/M-1/M-8 sont régression-pinned

Ces quatre étaient les seuls fixes avec changements de comportement visible sur code path. Les autres sont soit :
- **Pure délégation** (M-3 reorder path, M-4 consistance symlink, M-7 cleanup except) — couverts par tests existants qui exercent les code paths changés
- **Performance / boundary safety** (M-5 cache bound, M-6 lecture binaire) — aucun changement de comportement pour les inputs test existants ; ne fériait surface que sous fixtures contrived 10000+-IP (hors scope)
- **Ajustement locale-coverage** (M-2 restriction regex) — couvert par `test_count_available_days` indirectement

Les 4 régressions pinned couvrent la surface I-1/I-2/M-1/M-8 où de futurs contributeurs pourraient re-introduire les bugs.

#### Timeline du compteur de tests mis à jour

```
v0.5.0  →  4538 tests  (+39 vs v0.4.8 : scan AST mapping domaines + couverture cron)
v0.5.1  →  4538 tests  (sans changement — Phase 2 contract-preserving)
v0.5.2  →  4538 tests  (sans changement — Phase 3 contract-preserving)
v0.5.3  →  4538 tests  (sans changement — Phase 4 contract-preserving)
v0.5.4  →  4538 tests  (sans changement — Phase 5 contract-preserving)
v0.5.5  →  4545 tests  (+7 — régressions hardening post-cycle)
v0.5.6  →  4560 tests  (+15 — régressions hardening ciblé logs.py)
```

#### Test terrain

Approche couverture cross-distro standard. Delta visible vs v0.5.5 attendu sur :
- Hosts émettant `[UFW BLOCK6]` (ex. Debian backports avec configs `before6.rules` custom) — ces lignes comptent maintenant dans l'agrégation `total`/`top_ips` (précédemment droppées)
- Hosts avec contenu syslog locale mixte — compte `days_available` peut diminuer (précédemment inflated par tokens mois non-anglais)

La plupart des VMs (configs UFW par défaut, locale anglaise) ne voient **aucun changement visible**.

Les 4560 tests passent en ~6s sur Python 3.12 / Linux Mint 22.3.

---

### v0.5.5 — 4545/4545 (24-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4545 passed in ~7s
```

**Net : +7 (4538 → 4545).** Premier delta de tests sur la ligne v0.5.x — la passe de hardening a fait apparaître 4 bugs réels et 4 security smells, chacun pinné par un test régression pour prévenir la ré-introduction. Changements de tests résumés :

| Catégorie | Ajoutés | Supprimés | Renommés | Net |
|---|---|---|---|---|
| Tests régression bugs (C-1, C-2, C-3, C-4) | 4 | 0 | 2 (`test_nature_is_action` → `test_nature_is_improvement`) | +4 |
| Régression sécurité (I-2, I-3) | 10 (9 dans le nouveau `tests/test_report_markdown_safety.py` + 1 dans `test_scoring.py`) | 0 | 0 | +10 |
| Changement comportement (M-4, M-10) | 3 | 1 (`test_no_fire_missing_auditd` retiré — changement sémantique) | 0 | +2 |
| Cleanup code mort (M-2 retrait `_NullReport`, M-3 clés locale mortes) | 1 (`test_enabled_flag_is_false`) | 9 (`TestNullReportIsolation` 5 + `test_any_method_returns_none` + `test_attribute_access_returns_callable` + `test_hint_key_en` + 1 autre) | 0 | −8 |
| **Total** | **18** | **10** | **2** | **+7** |

#### Nouveaux tests régression

**C-1 : `tests/test_cron.py::test_preserves_script_executable_mode`** — pin que `apply_cron_email()` garde le script à `0o755` (cassait à `0o600` et tuait silencieusement les audits programmés).

**C-2 + C-3 : `tests/test_password_policy.py::test_nature_is_improvement`** (× 2 — `TestNoQualityModule` et `TestWeakMinlen`) — renommés de `test_nature_is_action` et assertion inversée. Lock la demotion qui empêche `--fix --apply` d'essayer d'exec des cmds non-exécables.

**C-4 : `tests/test_explain.py::test_services_state_alias_routes_to_canonical`** — pin que `normalize_key("services_state.service_inactive")` résout à `services_state.enabled_inactive` via `EXPLAIN_KEY_ALIASES`.

**I-2 : `tests/test_scoring.py::test_post_finalize_deduction_is_discarded`** — utilise `caplog` pour vérifier à la fois le discard et le message log WARNING. Couvre le guard `_apply_deduction`.

**I-3 : `tests/test_report_markdown_safety.py`** — nouveau fichier avec 9 tests couvrant `_safe_url` :
- URLs plain passent through (http/https)
- Schemes inconnus bloqués (javascript:, data:, file:, vide)
- Escape double-quote (`"` → `&quot;` dans contexte attribut)
- Escape single-quote (`'` → `&#x27;`)
- Escape angle-bracket (`<` → `&lt;`)
- Texte plain html-escape
- Link rendu comme anchor
- Test full pipeline XSS attack-string (assert le href ferme correctement, pas de `"` injecté)

**M-4 : `tests/test_correlation.py::test_fires_with_only_fail2ban_inactive`** + `test_does_not_fire_when_firewall_logging_present` — pin la sémantique élargie de `corr.fully_blind`.

**M-10 : `tests/test_cron.py::test_comment_line_with_root_token_not_modified`** — pin que la regex resserrée skippe les comment lines `# 0 3 * * * root /usr/bin/legacy-bob`.

#### Tests supprimés

`tests/test_watch.py::TestNullReportIsolation` (5 tests) + `TestNullReport::test_any_method_returns_none` + `test_attribute_access_returns_callable` — ces tests testaient le magic `__getattr__` de l'ancien `bob.watch._NullReport`. M-2 le remplace par le `bob.report.NullReport` explicite (Report Protocol de v0.5.0 #10) qui a des méthodes typées `write_section` / `write_finding` / `_writeln` / `close`. Les tests d'accès attribut catch-all ne sont plus applicables.

`tests/test_ignore.py::test_hint_key_en` — testait que `t("ignored.hint", ...)` résout. M-3 a supprimé cette clé locale (orpheline — jamais utilisée par le code production).

`tests/test_correlation.py::test_no_fire_missing_auditd` — pinnait la sémantique pré-M-4 (la règle NE fire PAS quand fail2ban présent mais auditd manquant). M-4 a changé cette sémantique (fire maintenant) donc l'assertion a été inversée via deux nouveaux tests ci-dessus.

#### Timeline du compteur de tests à travers v0.5.x

```
v0.5.0  →  4538 tests  (+39 vs v0.4.8 : scan AST mapping domaines + couverture cron)
v0.5.1  →  4538 tests  (sans changement — Phase 2 contract-preserving)
v0.5.2  →  4538 tests  (sans changement — Phase 3 contract-preserving)
v0.5.3  →  4538 tests  (sans changement — Phase 4 contract-preserving)
v0.5.4  →  4538 tests  (sans changement — Phase 5 contract-preserving)
v0.5.5  →  4545 tests  (+7 — premier delta depuis v0.5.0 ; régressions hardening)
```

Le plateau 4538 à travers les Phases 2-5 confirme que la garantie contract-preservation a tenu durant tout le refactor. v0.5.5 fait grossir la suite parce qu'il fixe des bugs réels — chaque fix obtient un pin.

#### Test terrain

Même approche couverture cross-distro que v0.5.4 — pipx upgrade + `sudo bob -v -d` sur chaque VM (devhost, debian13vm, kali, mint-test, ubuntu-test). Changements visibles attendus vs v0.5.4 :

- **Shift display password_policy** : sur hosts sans `pam_pwquality` installé (devhost, ubuntu-test, autres), le finding se déplace de "À corriger" (bloc action) à "Améliorations possibles" (bloc improvement) dans le summary box. Score global inchangé. Texte verdict change de "Des corrections sont nécessaires" à "Configuration globalement saine".
- **Changement shape cmd `services_state.service_inactive`** : sur hosts avec services monitorés inactifs, le cmd ne chaîne plus `&& sudo journalctl …` (ce qui le rendait non-fixable). La suggestion journalctl se déplace en `note=` pour guidance.
- **Aucun changement visible** sur hosts qui ne déclenchent pas les conditions ci-dessus (debian13vm, kali, mint-test dans leur état actuel).

INFO C cache APT continue de fonctionner comme avant (supprimé quand mises à jour security/regular en attente).

Les 4545 tests passent en ~7s sur Python 3.12 / Linux Mint 22.3.

---

### v0.5.4 — 4538/4538 (22-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4538 passed in ~6s
```

**Net : 0 (aucun nouveau test, aucune suppression).** v0.5.4 ferme l'audit v0.5.x avec la Phase 5 (findings #6 + #9 + #15b + cache APT option C). Les quatre changements sont soit des refactors contract-preserving (#6, #9), soit des raffinements display-only (ligne INFO cache APT C, re-bucketing score #15b). La suite de tests existante pin :

- Toutes les clés de finding (via scan AST `test_locale_coverage.py`)
- Tous les prefixes de clé de domain-score (via scan AST `test_domain_scores_mapping_complete.py`, ajouté en v0.5.0 — #15a)
- Tous les contrats scoring (via `test_scoring.py`, `test_domain_scores.py`, `test_golden_scenarios.py`)

#### Update whitelist `_CATCH_ALL_BY_DESIGN` (conséquence #15b)

`tests/test_domain_scores_mapping_complete.py:_CATCH_ALL_BY_DESIGN` perd 3 entrées que #15b a migrées vers mappings explicites :

| Entrée retirée | Où elle est allée (dans `_PREFIX_TO_DOMAIN`) |
|---|---|
| `fail2ban` | `ssh` |
| `virt` | `hardening` |
| `docker_audit` | `hardening` |

Les entrées restantes (`smtp`, `desktop_apps`, `prerequisites`) reçoivent des justifications rafraîchies — elles ne pointent plus vers "review in v0.5.4" puisque cette review est maintenant faite. Le bloc de commentaire au-dessus de `_CATCH_ALL_BY_DESIGN` mis à jour pour refléter la clôture (plus aucun candidat flaggé pour tightening).

Le test `test_every_emitted_prefix_is_mapped_or_whitelisted` continue d'enforcer que chaque prefixe de clé de finding émis est soit dans `_PREFIX_TO_DOMAIN` soit dans `_CATCH_ALL_BY_DESIGN`. Si un futur contributeur ajoute un check émettant un nouveau prefixe (ex `clamav_signatures.something`) sans le mapper, le test échoue au moment du PR.

#### Cache APT option C — couverture locale

Les 2 nouvelles clés locale (`updates.apt_cache_age` + `updates.apt_cache_age_detail`) sont attrapées par `test_locale_coverage.py` (scan AST introduit en v0.4.5). Le test de couverture locale enforce que chaque littéral `t("foo.bar")` dans le codebase a une entrée correspondante dans `en.json` ET `fr.json`. Les 2 nouvelles entrées passent le check.

#### #6 `prompt_wizard` — aucun nouveau test, compatibilité mock préservée

`prompt_wizard()` dans `bob/_tty.py` appelle `input()` en interne, donc les mocks `builtins.input` existants dans `tests/test_cron.py` continuent de fonctionner sans modification. Les 10 sites migrés dans `bob/cron.py` délèguent chacun à `prompt_wizard` au lieu d'appeler `input()` directement, mais la stack d'appel sous-jacente hit toujours `input()` — donc le test setup comme `patch("builtins.input", side_effect=["yes", "1", ""])` opère de la même façon.

Le helper lui-même (`prompt_wizard`) n'est pas testé unitairement directement. Son comportement est exercé end-to-end via les tests du wizard cron qui mockent déjà `input()`.

#### Test terrain

Approche de couverture cross-distro inchangée depuis les Phases 1-4 — pipx upgrade + `sudo bob -v -d` sur chaque VM. Deux changements observables sont attendus versus v0.5.3 :

1. **Ligne INFO cache APT** dans section MISES À JOUR SYSTÈME quand le host a APT, aucune mise à jour security/regular en attente, et âge du cache sous le seuil obsolète de 7 jours.
2. **Reshuffle score par domaine** sur hosts émettant findings `fail2ban.*` / `virt.*` / `docker_audit.*` — le score global est inchangé.

Sur le host dev `devhost` (Mint 22.3 + Docker installé + libvirt KVM), le reshuffle est observable : `Pare-feu & Services` est passé de 3/10 à 10/10 (`virt.bypass_risk` sorti du catch-all), `Durcissement` est descendu de 6/10 à 5/10 (`virt.bypass_risk` compté là maintenant). Le score global reste à 8/10.

Les 4538 tests passent en ~6s sur Python 3.12 / Linux Mint 22.3.

---

### v0.5.3 — 4538/4538 (22-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4538 passed in ~6s
```

**Net : 0 (aucun nouveau test, aucune suppression).** v0.5.3 est le refactor Phase 4 (audit findings #5 + #12 + #8). Les trois sont structurels — la table `_LEVEL_DISPATCH` produit les mêmes appels `print_ok`/`print_warn`/`print_alert`/`print_info` dans le même ordre que la cascade impérative, les 3 helpers `_summary_*_lines` retournent les mêmes tuples `(content, val)` que les sections inline précédentes, et le tuple return `(CheckResult, LogReportData)` ne change pas la sémantique de l'orchestrateur (`runner.py` unpacke le tuple et passe le report explicitement à `display_log_results`).

#### Tests renommés (#8)

3 tests dans `test_logs.py` directement dépendants du champ `log_data` :

| Avant (v0.5.2) | Après (v0.5.3) | Changement |
|---|---|---|
| `test_log_data_attached` | `test_report_data_attached` | `result.log_data is not None` → `report_data is not None` ; `result.log_data["total"] == 1` → `report_data.total == 1` |
| `test_top_ips_in_log_data` | `test_top_ips_in_report_data` | `result.log_data["top_ips"]` → `report_data.top_ips` |
| `test_service_hits_in_log_data` | `test_service_hits_in_report_data` | `result.log_data["svc_hits"].get(...)` → `report_data.svc_hits.get(...)` |

#### Sites tests `result, _ = check_logs(...)`

~20 sites dans `test_logs.py` (14) et `test_degraded.py` (8) utilisent maintenant l'unpack tuple. Les tests ne consultent que `result.findings` / `result.deductions` (logique de scoring, levels), donc le 2e élément du tuple est ignoré via `_`. Pattern de migration purement mécanique via `replace_all` Edit ; aucun changement de logique de test.

#### Side-fix attrapé par les tests existants

Lors du split de `print_audit_summary` (#12), 8 tests ont fail au premier run avec `NameError: name 'score' is not defined` :

- `TestScoreTrend::test_no_prev_score_no_arrow`
- `TestScoreTrend::test_improved_shows_up_arrow`
- `TestScoreTrend::test_degraded_shows_down_arrow`
- `TestScoreTrend::test_stable_shows_no_annotation`
- `TestScoreTrend::test_improved_by_two`
- `TestScoreTrend::test_degraded_by_three`
- `TestExplainHintAbsent::test_explainable_alongside_non_explainable`
- `TestDuplicateFindings::test_two_identical_findings_produce_two_hints`

Cause : `score`, `level_str`, `ctx_str` étaient calculés au début de la fonction, utilisés dans le header (extrait dans `_summary_header_lines`), puis re-utilisés dans `report.write_summary(...)` à la fin de la fonction. Après l'extraction, les locales n'étaient plus dans la portée.

Fix : remplacer par expressions directes :
```python
report.write_summary(
    score=engine.score,
    risk_level=t(f"scoring.level.{engine.level.value}"),
    network_context=t(f"scoring.context.{network_context}"),
    ...
)
```

Les 8 tests ont passé après ce fix. Bonne illustration de l'intérêt d'avoir une couverture e2e sur les fonctions de display — un refactor "purement cosmétique" peut casser des chemins data via des références implicites.

#### Test terrain

Approche cross-distro identique à v0.5.0/v0.5.1/v0.5.2 — pipx upgrade + `sudo bob -v -d` sur chaque VM. Sortie attendue : bit-identique à v0.5.2 (modulo changements d'état système entre runs).

Les 4538 tests passent en ~6s sur Python 3.12 / Linux Mint 22.3.

---

### v0.5.2 — 4538/4538 (22-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4538 passed in ~6s
```

**Net : 0 (aucun nouveau test, aucune suppression).** v0.5.2 est le refactor Phase 3 (audit findings #4 + #3). Les deux sont structurels — l'approche table-driven `_BAD_DIRECTIVES` pour sshd_config produit des entrées `Finding` et `Deduction` identiques aux if-blocks précédents, et l'extension `_sec` est keyword-only (aucun impact sur les appelants existants).

#### Pourquoi zéro delta de tests

`test_ssh.py` a 122 tests, dont 30+ pinnent le comportement sshd_config. Aucun n'a changé :
- Les tests attestent sur les listes `result.findings` et `result.deductions` (compte, attributs, key matching) — le chemin table-driven produit les mêmes entrées dans le même ordre.
- Les tests utilisent `SSHSnapshot(sshd_config={"x11forwarding": "yes", ...})` pour construire les snapshots — la boucle `for rule in _BAD_DIRECTIVES` lit les mêmes clés dict.
- Les 4 cas impératifs (PermitRootLogin, PasswordAuthentication, MaxAuthTries, LoginGraceTime) sont restés intacts — les tests sur ces directives continuent d'utiliser les mêmes chemins de code.

#### Couverture tests `_BAD_DIRECTIVES`

Les 8 directives migrées ont chacune entre 2 et 6 tests dans `test_ssh.py`. La migration a été validée par :

| Directive | Tests avant migration | Résultat après migration |
|---|---|---|
| `PermitEmptyPasswords` | `test_permit_empty_passwords_yes`, `test_permit_empty_passwords_no_no_finding` | ✓ |
| `X11Forwarding` | `test_x11_forwarding_yes`, `test_x11_forwarding_default_no` | ✓ |
| `IgnoreRhosts` | `test_ignore_rhosts_no` | ✓ |
| `HostbasedAuthentication` | `test_host_based_auth_yes` | ✓ |
| `PermitUserEnvironment` | `test_permit_user_env_yes` | ✓ |
| `StrictModes` | `test_strict_modes_no` | ✓ |
| `AllowTcpForwarding` | `test_allow_tcp_forwarding_yes`, `test_allow_tcp_forwarding_no_ok`, `test_allow_tcp_forwarding_local_ok` | ✓ (y compris le cas `safe_values=("no", "local")`) |
| `PubkeyAuthentication` | `test_pubkey_auth_disabled` | ✓ |

Tous les tests passent sur le chemin table-driven.

La validation `__post_init__` (mutual exclusion de `bad_values` et `safe_values`) est exercée au chargement du module — si un futur contributeur ajoute une entrée `_BadDirective` mal formée, l'import échoue avec un message d'erreur clair.

#### Extension `runner._sec` — aucun impact tests

Les 4 sites migrés vers `skip_if=` / `post_display=` (`samba`, `docker_audit`, `desktop_apps`, `disk`) n'ont pas de tests unitaires directs sur l'orchestration runner (`run_checks` est testé en intégration via le pipeline d'audit complet). Le séparateur keyword-only `*,` avant les nouveaux params garantit que les patterns d'appels positionnels existants continuent de compiler.

#### Test terrain

Même approche cross-distro que v0.5.0/v0.5.1 — pipx upgrade + `sudo bob -v -d` sur chaque VM. Sortie attendue : bit-identique à v0.5.1 (modulo changements d'état système entre runs).

Les 4538 tests passent en ~6s sur Python 3.12 / Linux Mint 22.3.

---

### v0.5.1 — 4538/4538 (21-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4538 passed in ~6s
```

**Net : 0 (aucun nouveau test, aucune suppression).** v0.5.1 est le refactor du gros gain LoC (audit finding #1). La migration est contract-preserving : chacun des 120 sites paired `result.warn(...) + result.add_deduction(...)` collapse en un seul appel `result.warn_with_deduction(...)` (ou `.alert_with_deduction(...)`). Le helper invoque en interne la même séquence `warn`/`alert` + `add_deduction`, produisant des entrées `Finding` et `Deduction` identiques dans `result.findings` et `result.deductions`.

#### Pourquoi zéro delta de tests

Un grep à travers `tests/` a confirmé que tous les tests sur les instances `CheckResult` attestent sur les listes résultantes (`result.findings`, `result.deductions`, accès attribut sur entrées individuelles, comptes par niveau via `result.warn_count`/`result.alert_count`/etc.). **Aucun test** ne patche `CheckResult.warn` ou `CheckResult.add_deduction` pour compter les invocations. Le helper préserve la sortie wire exactement, donc la suite de tests est inaffectée.

#### Discipline de migration — 6 vagues, pytest complet entre chacune

| Vague | Fichiers | Sites | Résultat tests |
|---|---|---|---|
| 1 (fichiers 1-site) | backup, ddns, logs, memory, network_context, smtp, suid_audit | 7 | 4538/4538 |
| 2 (fichiers 2-site) | cron_audit, docker_audit, fail2ban, firmware, ipv6, kernel_modules, ntp, password_policy, ports, secure_boot, systemd_timers, umask, updates, user_accounts | 16 | 4538/4538 |
| 3 (fichiers 3-site) | auditd, file_integrity, kernel_hardening, log_rotation, rootkit | 15 | 4538/4538 |
| 4 (fichiers 4-6 sites) | file_perms, firewall_stack, firewall (pilote), disk, iptables_nftables, clamav, mac_policy, samba | 29 | 4538/4538 |
| 5 (hardening) | hardening | 8 | 4538/4538 |
| 6 (ssh) | ssh | 24 | 4538/4538 |
| **Total** | **27 fichiers** | **120 sites** | **4538/4538** |

13 sites ont été volontairement non migrés (déductions cappées, branching de niveau, points conditionnels, template_vars divergents). Voir `CHANGELOG_FR.md` pour le détail.

#### Le test terrain suit le même pattern que v0.5.0

La release Phase 1 v0.5.0 a été testée terrain sur 5 distros (Linux Mint 22.3 production + mint-test, Debian 13 trixie, Kali Rolling, Ubuntu 26.04 LTS) avec `sudo bob -v -d --french`. Le refactor de v0.5.1 préserve la sortie wire exactement, donc la même couverture cross-distro s'applique. Le test terrain recommandé pour v0.5.1 : installer via `pipx upgrade bodyguard-of-bits` et lancer `sudo bob -v -d` — la sortie d'audit, le score breakdown, et les barres par domaine doivent être bit-identiques à v0.5.0 (modulo les changements d'état système entre runs).

---

### v0.5.0 — 4538/4538 (21-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4538 passed in 7.77s
```

**Net : +39 (aucune suppression, aucun changement de contrat).** v0.5.0 ouvre la branche refactor v0.5.x avec 6 findings d'audit + 1 bug latent remonté par les nouveaux tests. **Le comportement du pipeline d'audit est inchangé** — JSON `schema_version="1"`, les 7 domaines de score, les 116 EXPLAIN_KEYS, les 34 sections filtrables tous préservés.

#### `tests/test_domain_scores_mapping_complete.py` (+4 — nouveau fichier)

Scan AST de `bob/checks/*.py` pour chaque argument `key="X.Y"` littéral des méthodes émettrices (`add_deduction`, `warn`, `alert`, `info`, `ok`). Extrait les préfixes uniques et atteste que chaque préfixe est soit explicite dans `_PREFIX_TO_DOMAIN` soit whitelisté dans `_CATCH_ALL_BY_DESIGN` avec une justification.

| Test | Couverture |
|---|---|
| `test_every_emitted_prefix_is_mapped_or_whitelisted` | Hard-fail sur tout nouveau préfixe non-mappé (la garde anti-drift future) |
| `test_no_stale_catchall_entries` | Warn (pas fail) sur les entrées whitelist sans émetteur actuel |
| `test_no_stale_prefix_to_domain_entries` | Warn sur les entrées `_PREFIX_TO_DOMAIN` non utilisées par les call sites statiques |
| `test_all_entries_have_justifications` | Chaque entrée whitelist doit avoir une raison non-vide |

#### `tests/test_cron.py` — 5 nouvelles classes (+35)

Couverture préalable Phase 5 — cron.py était le pire-testé du codebase (0.60× selon SNAPSHOT).

| Classe | Tests | Ce qu'elle pinne |
|---|---|---|
| `TestValidateCronField` | 13 | Toutes les branches : `*`, `N`, `N-M`, `*/K`, `N-M/K`, listes `,`, out-of-bounds (classe de régression v0.4.3), range inversé, entry vide, garbage |
| `TestValidateCustomCron` | 7 | Discipline 5-fields complète, bornes par field, rejet 4-fields, rejet 6-fields |
| `TestBuildScriptContent` | 7 | Shebang, comportement `shlex.quote()` (email simple + cas avec espace), quoting `LOG_DIR`, invocation `--quiet --detailed`, exports `AUDIT_EMAIL`/`AUDIT_LOG` |
| `TestApplyCronSchedule` | 3 | Replacement de schedule préserve le commentaire email, remontée OSError fichier manquant |
| `TestApplyCronEmail` | 5 | Commentaire email + ligne script `NOTIFY_EMAILS=` + **parité regex legacy `NOTIFY_EMAIL=` (sans S)** + tolérance script manquant + quoting `shlex.quote()` |

#### Bug latent corrigé (découvert par `TestApplyCronSchedule`)

Le nouveau `TestApplyCronSchedule::test_replaces_schedule` a échoué au premier run avec `NameError: name '_os' is not defined` à `bob/cron.py:855`. Cause racine : la déduplication cron v0.4.8 a extrait `apply_cron_schedule()` de `bob/tui/cron.py` vers l'API publique `bob.cron` mais a raté le renommage de `_os.open(...)` en `os.open(...)`. L'alias `_os` est local à trois *autres* fonctions dans `cron.py` (`import os as _os` scopé à la fonction). Au niveau module, seul `os` est importé. Le helper était silencieusement mort depuis le ship v0.4.8 — la TUI curses le câblait mais n'est pas exercée par les tests automatisés, donc le bug ne se manifestait qu'à l'exécution interactive. Fix : 3 références sur 2 lignes.

#### Adaptations de tests (rebond du refactor #7)

| Fichier | Changement | Pourquoi |
|---|---|---|
| `tests/test_fail2ban.py` | `_make_run_stub` ne gère plus `systemctl is-active` (a perdu le paramètre `service_active`) ; chaque test ajoute `patch("bob.checks.fail2ban.is_unit_active", return_value=...)` | La migration vers `is_unit_active()` fait que l'appel systemctl ne passe plus par le `_run` patché ; il passe par `is_unit_active` du namespace de `_run.py` |
| `tests/test_ntp.py` | `_make_run_side_effect` réduit à timedatectl-only ; nouveau helper `_make_is_active_stub` ; chaque test patche `_run` (pour timedatectl) ET `is_unit_active` (pour la détection de service) | Même raison |

Aucune assertion changée sémantiquement — le contrat que ces tests pinnent (champs snapshot NTP/Fail2ban, inférence service-active) est préservé.

Les 4538 tests passent en 7.77s sur Python 3.12 / Linux Mint 22.3 / `devhost`.

---

### v0.4.8 — 4499/4499 (21-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4499 passed in 6.29s
```

**Net : −1 (aucun nouveau test, 1 suppression).** v0.4.8 est une release de hardening de code : une passe sub-agent code-review a identifié 4 important + 5 mineur + 3 suggestion findings, tous traités. Le pyproject.toml a été audité en profondeur et 6 fixes de hardening packaging ont été appliqués. Aucun nouveau comportement, aucun changement de contrat — le pipeline d'audit, le JSON `schema_version="1"`, les 7 domaines de score, les 116 EXPLAIN_KEYS, et les 34 sections filtrables sont tous inchangés.

**Pourquoi −1 test :** `test_default_method_is_none` dans `tests/test_secure_boot.py` assertait qu'un `SecureBootSnapshot` construit sans `method=` est par défaut à `None`. Ce champ s'est révélé être mort — rien ne le lit, la valeur n'est jamais propagée au rapport — donc le champ lui-même a été retiré de la dataclass. Le test qui figeait sa valeur par défaut est devenu vide de sens et a été supprimé avec le champ.

#### Nettoyage de champs morts — kwargs retirés des tests existants

| Fichier | Champ retiré | Tests mis à jour |
|---|---|---|
| `tests/test_firewall.py`, `test_degraded.py`, `test_ufw_logging.py` | `ipv4_rules_count`, `ipv6_rules_count` | Kwargs du constructeur supprimés (~6 sites) |
| `tests/test_samba.py` | `min_protocol=""` | Kwarg du constructeur supprimé (1 site) |
| `tests/test_clamav.py` | `db_path`, `last_scan_log_path` | Kwargs du constructeur supprimés + 1 assertion à la ligne 471 retirée |
| `tests/test_secure_boot.py` | `method=` | Helper `make_snap()` mis à jour + 1 test supprimé (`test_default_method_is_none`) |

Aucun changement sémantique sur les assertions restantes — ces champs n'étaient jamais lus par le code de production, donc les tests qui les figeaient étaient du bruit structurel.

#### Ce qui est couvert (pas de nouveaux tests, mais la suite existante attrape le travail)

| Finding audit | Couverture par tests existants validant le fix |
|---|---|
| I4 — `chown_to_sudo_user()` sur création rapport/log | Smoke test manuel (sudo + utilisateur non-root) ; les `test_logs.py` et `test_report.py` existants exercent les chemins autour |
| M1 — Consistance `_C_LOCALE_ENV` | Déjà couvert par le scanner AST `test_locale_coverage.py` (aucun nouveau site requis) |
| M3 — Refactor `log_rotation._service_active` | Couvert par `test_log_rotation.py` existant |
| M2/S2 — Extraction helpers cron | Couvert par `test_cron.py` existant (~150 tests) + `test_tui_cron.py` |
| S1 — Docstring fenêtre 90 jours `auth_log` | Changement doc uniquement, pas de delta comportemental |
| S3 — Export `SCORE_BAR_WIDTH` | Sites d'import mis à jour, couvert par `test_breakdown.py` + `test_domain_scores.py` existants |
| Hardening pyproject.toml | Validé via `python -m build --wheel` + `twine check dist/*` en CI |

Tous les 4499 tests passent en 6.29s sur le workstation de développement local.

---

### v0.4.7 — 4500/4500 (21-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4500 passed in 5.55s
```

**Net : 0 (aucun nouveau test, aucune suppression).** v0.4.7 est une release de maintenance : audit documentaire, harmonisation cosmétique UI (jauges), refonte de la bash completion, et automatisation CI de la création de Release GitHub. Aucun de ces changements ne modifie le comportement du pipeline d'audit ni le contrat de scoring, donc aucune couverture de test n'a été ajoutée.

3 tests dans `tests/test_breakdown.py::TestBar` ont été adaptés (pas de nouveaux tests, juste des assertions ajustées) pour gérer la nouvelle sortie de barre ANSI-colorée de `bob.output.score_bar()` :

| Test | Avant | Après |
|---|---|---|
| `test_full_score_all_filled` | `assert _bar(10) == "██████████"` (chaîne brute 10 chars) | Strip `re.compile(r"\x1b\[[0-9;]*m")` de `_bar(10)` avant comparaison à `"██████████"` |
| `test_zero_score_all_empty` | `assert _bar(0) == "░░░░░░░░░░"` | Idem : strip ANSI puis compare |
| `test_five_half_filled` | `assert len(bar) == 10` | Strip ANSI puis assert contenu visible (5 `█`, 5 `░`) et longueur |

La chaîne de barre est passée de 10 caractères à ~19 caractères avec les séquences ANSI entourant le contenu visible. Le contenu visible (les caractères `█` / `░` eux-mêmes) est inchangé — seuls les codes de couleur autour ont été ajoutés.

Tous les autres tests passent inchangés, incluant toute la suite de tests `bob/checks/` (~3000 tests), le scoring par domaines, le contrat JSON, la couverture des locales, l'héritage de profils, les scénarios golden scoring, et les tests du parser CLI.

---

### v0.4.6 — 4500/4500 (17-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4500 passed in 5.94s
```

**Net : +11 (aucune suppression).** La passe de tests terrain v0.4.5 a fait remonter deux bugs reproductibles sur 13 audits couvrant 6 systèmes (5 VMs + workstation Linux Mint de production). Les deux corrigés et couverts.

#### `tests/test_kernel_modules.py` — `TestParseInstalledKernels` (+5)

Couverture directe du **Bug 1** (`dpkg-query` ne filtrait pas sur l'état `ii`, listait des noyaux en état `rc` après `apt remove` / `autoremove`) :

| Test | Couverture |
|---|---|
| `test_status_prefixed_ii_kept` | Lignes `ii ` produisent la liste de versions (cas nominal) |
| `test_status_prefixed_rc_excluded` | Ligne `rc ` exclue tandis qu'une ligne sœur `ii ` est gardée (reproduction directe du Bug 1) |
| `test_status_prefixed_excludes_all_non_installed_states` | `ii`/`rc`/`pn`/`un`/`iU` cohabitent ; seul `ii` survit |
| `test_status_prefixed_hi_kept` | Paquets `hi` (apt-mark hold) restent dans la liste |
| `test_mixed_legacy_and_status_prefixed_format` | Rétro-compatibilité — lignes legacy (sans `|`) et nouvelles (`ii |...`) mélangées parsent correctement |

#### `tests/test_domain_scores.py` — `TestActiveDomainsIncludesOK` (+6)

Couverture directe du **Bug 2** (`active_domains_from_engine` excluait les domaines `OK`-only → score baissait après remédiation) :

| Test | Couverture |
|---|---|
| `test_ok_finding_makes_domain_active` | Un finding `OK` promeut un domaine (le fix) |
| `test_warn_finding_makes_domain_active` | Rétro-compat : `WARN` promeut toujours |
| `test_alert_finding_makes_domain_active` | Rétro-compat : `ALERT` promeut toujours |
| `test_info_only_finding_does_not_promote_domain` | Domaines `INFO`-only restent cachés (préservé par design) |
| `test_no_findings_no_active_domains` | Engine vide → set actif vide (garde-fou baseline) |
| `test_remediation_keeps_domain_at_max_score` | Reproduction directe Debian 13 : ssh a WARN (8/10) + updates remédié à OK seulement → global = `(8+10)/2 = 9` au lieu de `8` |

#### CI multi-distro intégration (additif — pas des tests unitaires)

Un nouveau workflow GitHub Actions `.github/workflows/integration.yml` lance BOB dans des conteneurs de Debian 12/13, Ubuntu 22.04/24.04/25.04, Kali Rolling, Fedora 41 sur chaque push/PR vers `main`. Chaque job asserte : code de sortie ≤ 3, pas de sentinelles locale `[xxx.yyy]` dans la sortie, pas de tracebacks Python. Attrape la classe de régression que les tests unitaires ne peuvent pas atteindre (suppositions subprocess spécifiques à la distro, fallback locale, familles non-Debian). 7/7 distros verts à la release v0.4.6.

Validation terrain post-release : 14 audits sur 5 systèmes confirment 7 noyaux `rc` correctement filtrés (3 + 2 + 1 + 0 + 1) et des deltas de score positifs sur les 3 systèmes avec état remédié (Debian 13 +3, Mint test +1, Ubuntu 26.04 LTS +2).

---

### v0.4.5 — 4489/4489 (17-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4489 passed in 5.81s
```

**Net : 0 (refactor pur de `tests/test_locale_coverage.py` — aucun fichier source de `bob/` modifié).**

Le scanner de couverture locale passe de regex-sur-texte-source à parsing AST (`ast.parse` + `ast.walk` + `ast.Call` + `ast.Name` checks). Mêmes 9 tests dans `TestLocaleCoverage` + `TestExplainNamespaceCoverage` + `TestPlaceholderParity`, même contrat externe.

#### Ce qui change à l'intérieur du fichier de test

| Aspect | Avant (regex) | Après (AST) |
|---|---|---|
| Lecture source | `re.finditer` sur le texte du fichier | `ast.parse(...)`, parcours d'arbre |
| Détection d'appel de traduction | Pattern `t\([\'"]([\w.]+)[\'"]` avec negative lookbehind | `ast.Call(func=ast.Name(id in {"t","_t"}))` |
| Extraction du premier argument | Groupe regex | `_literal_key_arg(call)` — vérifie `ast.Constant(str)` |
| Allowlist `_KEY_EXCLUSIONS` | 2 entrées (`samba.open_world`, `log.blocked_attempts` issus de docstring matches) | **Supprimée** — les docstrings sont des constantes string inertes, l'AST ne peut pas les confondre avec des sites d'appel |

#### Ce que ça corrige (vs la forme regex)

- **Matches dans docstrings.** Avec l'AST, les exemples comme `t("samba.open_world")` à l'intérieur d'un docstring de `bob/i18n.py` sont des constantes string-feuilles sans site d'appel — ils ne peuvent pas produire de faux positif.
- **Call sites multilignes.** L'AST est whitespace-indépendant — les appels splittés sur plusieurs lignes (`t(\n    "foo.bar",\n    x=1,\n)`) matchent identiquement.
- **Appels d'attribut.** `obj._t("foo")` résout à `ast.Attribute`, pas `ast.Name` — le type check le rejette proprement sans resserrage ad-hoc de lookbehind.

#### Note performance

Le parsing AST est ~5× plus lent que regex sur ce codebase (300 ms vs 60 ms pour `tests/test_locale_coverage.py`). Négligeable en absolu — la suite complète tourne toujours en ~6 s.

---

### v0.4.4 — 4489/4489 (16-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4489 passed in 5.66s
```

**Net : +21 (aucune suppression).** Hardening terrain cross-distro. Un bug critique + trois fixes de présentation mineurs remontés par tests terrain sur Debian 13, Kali Rolling, Mint test, Ubuntu 26.04 LTS. Les items audit-deferred de v0.4.3 ont aussi atterri (S4 symlink home-bounded, M4 refactor `_parse_ufw_covered_ports`, I2 vague-2 `key=` sur services/virtualization).

#### `tests/test_updates.py` (+9) — couverture du bug critique `updates.py`

`updates.py` reportait "système à jour" sur 100% des VMs Debian-family vierges (Debian 13 avec 59 paquets pending, Kali Rolling avec 868, Mint avec 33, Ubuntu LTS avec 23 dont 21 mises à jour de sécurité). Deux causes racines : `apt-get -s upgrade` est conservatif et back-hold tout ce qui tire un nouveau paquet (typiquement le noyau), et un cache apt obsolète retournait silencieusement 0 paquets.

| Thème de test | Couverture |
|---|---|
| Parsing `-s dist-upgrade` | Remplace `-s upgrade`, parse le nouveau format de ligne (`Inst foo (...)`/`Conf foo (...)`) |
| Détection cache apt obsolète | `Path("/var/cache/apt/pkgcache.bin")` mtime > 7 jours → `result.warn("updates.apt_cache_stale", days=N)` |
| Cross-check vs `apt list --upgradable` | Si `dist-upgrade -s` retourne 0 mais `apt list` retourne > 0 → note d'incohérence |
| Cascade "Surface d'attaque" | Quand l'état updates est `unknown`, la section surface ne dit plus "à jour" ; propage `updates_unknown` à la place |

#### `tests/test_mac_policy.py` (+2) — clé AppArmor 0-profil dédiée

Kali avait AppArmor actif avec 0 enforce + 0 complain profils. v0.4.3 émettait un message contradictoire ("aucun profil en mode enforce (0 en plainte)"). Nouvelle logique 3 cas :

| Cas | Message |
|---|---|
| `enforce > 0` + `complain > 0` | "X enforce, Y complain — passer enforce" (défaut Mint) |
| `enforce > 0` + `complain == 0` | "tous les profils en enforce — bon état" |
| `enforce == 0` + `complain == 0` | Nouveau : "AppArmor activé mais aucun profil chargé — installer apparmor-profiles-extra" |

#### `tests/test_disk.py` (+3) — skip SMART quand tout-virtuel

Sur Kali VM `/dev/vda` (libvirt), v0.4.3 émettait `ℹ /dev/vda — SMART non applicable` puis `✔ Tous les disques ont passé le contrôle SMART`. Deuxième ligne trompeuse — aucun SMART n'a réellement tourné. Fix : si tous les disques sont SMART-non-applicables, skip le résumé OK ; émet un seul INFO "SMART non-applicable — environnement virtualisé/conteneur".

#### `tests/test_ddns.py` (+2) — ports DDNS inline dans WARN

Sur Mint test VM, le WARN DDNS était émis avec la liste des ports en lignes d'action séparées `→ 22/tcp` / `→ 80/tcp`, ressemblant à des commandes de remédiation. Ports maintenant inlinés dans le WARN lui-même : `DDNS actif avec port(s) ouverts sans restriction (22/tcp, 80/tcp) — vérifiez…`.

#### `tests/test_locale_coverage.py` (nouveau, +9) — garde-fou régression locale fallback

Après l'incident sentinelle `[logs.attempts]` de v0.4.3 (clé locale retirée sans mettre à jour ses call sites dans `display.py`), ce fichier scanne tout `bob/**/*.py` pour les appels `t("xxx.yyy")` / `_t("xxx.yyy")` (forme regex initiale, refactor AST en v0.4.5) et asserte que chaque clé existe à la fois dans `en.json` et `fr.json`. Attrape la classe entière de régressions de sentinelle en CI.

Trois classes de test : `TestLocaleCoverage` (existence de clés), `TestExplainNamespaceCoverage` (chaque entrée `EXPLAIN_KEYS` a le quartet complet `title`/`why`/`how`/`cis_ref` dans les deux locales), `TestPlaceholderParity` (chaque placeholder `{var}` en EN match en FR).

#### `tests/test_ssh.py` (+1) — symlink home-bounded (S4 redesign)

Nouveau helper `_is_safe_user_path(path, owner_home)` dans `bob/checks/_run.py` : accepte les symlinks pointant à l'intérieur du home de l'owner, rejette ceux pointant ailleurs. Appliqué dans `ssh.py` (parsing authorized_keys / ssh/config) — préserve les cas d'usage dotfiles-via-git sans perdre la garde contre les attaques symlink. `_is_safe_config_path` conservé pour `/etc/cron.d/`.

---

### v0.4.3 — 4468/4468 (15-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4468 passed in 5.41s
```

**Net : +16 (incl. +4 couverture régression, aucune suppression).** Rattrapage doc + passe de hardening post-audit. Un critique (`--json-full` crash) + cinq importants + huit mineurs + cinq suggestions issus de la code review agent.

#### `tests/test_hardening.py` (+5) — régression dead-attr HardeningSnapshot `--json-full`

`bob --json --json-full` crashait parce que `bob/json_output.py` référençait 5 attributs qui avaient été retirés de `HardeningSnapshot` (`kernel.unprivileged_bpf_disabled`, `kernel.unprivileged_userns_clone`, `fs.protected_fifos`, `fs.protected_regular`, `kernel.modules_disabled`). Les tests exercent maintenant `build_json_data` avec des fixtures `HardeningSnapshot` réalistes sur les deux modes `--json` (court) et `--json --json-full` (étendu).

#### `tests/test_explain.py` (+4) — 4 clés firewall promues dans `EXPLAIN_KEYS`

`prerequisites.ufw_missing`, `firewall.inactive`, `firewall.policy_open`, `firewall.policy_routed_open` ont été promues de "documentées mais non-figées" à entrées canoniques `EXPLAIN_KEYS`. Chacune nécessitait : `title`/`why`/`how`/`cis_ref` complets dans `en.json` + `fr.json`, changement de label de groupe "Firewall Logging" → "Firewall", et un test de régression qui vérifie que `bob --explain firewall.inactive` retourne du contenu (pas "not found").

#### `tests/test_ssl_certs.py` + `tests/test_logs.py` (+2) — `strptime("%b ...")` indépendant locale

`strptime("%b ...")` cassait quand `LANG=fr_FR.UTF-8` mettait la lib C en noms de mois français ("janv", "févr"). `bob/checks/ssl_certs.py` et `bob/checks/logs.py` enveloppent maintenant l'appel avec un context manager `_C_LOCALE_ENV` pour forcer le parsing des mois en anglais quelle que soit la locale hôte.

#### `tests/test_ports.py` (+1) — faux positif IP `_is_covered_by_ufw`

Une règle UFW `from 192.168.1.22 to any` était matchée comme "couvre le port 22" parce que la regex capturait `22` depuis l'IP source. Regex d'extraction de port ancrée maintenant au champ `port/proto` uniquement.

#### `tests/test_cron_audit.py` (+1) — validateur range hors bornes

Des expressions cron comme `60 * * * *` (minute = 60 invalide) étaient acceptées. Validateur rejette maintenant les valeurs hors bornes par champ (`0-59` pour minute, `0-23` pour heure, etc.).

#### `tests/test_email.py` + `tests/test_html_output.py` (+3) — liens markdown non échappés HTML

Le rendu HTML du body email échappait le markdown `[label](url)` en tags `&lt;a&gt;` littéraux. Ordre d'opérations dans `_inline_format()` inversé pour que la conversion markdown-to-HTML se fasse avant l'échappement générique.

#### Autres items de la passe

Attribut `key=` ajouté à ~30 findings dans `docker`/`firewall_stack`/`network_context`/`ports`. 7 clés locales mortes retirées (ex. `samba.dangerous_macro`). Anti-pattern concat i18n résolu dans `ddns` et `logs` (string composée unique au lieu de `t(key1) + " " + t(key2)`). Références CIS ajoutées à 8 findings. CHANGELOG court corrigé pour v0.4.2.

---

### v0.4.2 — 4452/4452 (14-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4452 passed in 5.25s
```

**Net : +3.** Phase 3 distro-ready (discipline packaging) livre des artefacts de packaging — aucun changement code Python à ce niveau. Une passe de hardening pré-release séparée (audit agent) a ajouté de petits fix code (firewall keys, `_C_LOCALE_ENV` sur 3 sites, threading `user_config` dans `watch.py`, liste binaires AppArmor, renommage `BOB_SHARE` avec fallback) et un nouveau fichier de test `test_template_vars_migration.py` (3 tests) qui track visiblement la dette de migration Phase 2.

Validation séparée :

| Artefact | Commande de validation | Résultat |
|---|---|---|
| `man/bob.1` | `groff -man -Tutf8 man/bob.1 >/dev/null && man -l man/bob.1` | ✓ |
| `man/bob.conf.5` | idem | ✓ |
| `man/bob-profile.5` | idem | ✓ |
| `bob/data/schemas/*.json` | `python3 -c "import json; json.load(open(f))"` × 3 | ✓ |
| `debian/control` | revue manuelle, syntaxe correspond à sortie dh-make | ✓ |
| `debian/copyright` | format DEP-5, revue manuelle | ✓ |
| `debian/rules` | exécutable (`chmod +x`), syntaxe Makefile valide | ✓ |
| `debian/apparmor.d/bob` | revue manuelle, chemins cross-checkés contre sites exec `bob/checks/*` | ✓ |
| `packaging/rpm/bob.spec` | revue manuelle, patterns `pyproject-rpm-macros` | ✓ |

Validation complète `dpkg-buildpackage` + `lintian` + `rpmbuild` + `rpmlint` reportée à la première tentative de packaging communautaire (AUR/COPR ou premier upload Debian unstable). Upstream s'engage à corriger tout issue lintian/rpmlint signalée dans les patch releases suivantes.

---

### v0.4.1 — 4449/4449 (14-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4449 passed in 5.07s
```

**Net : +19 (aucune suppression).** Phase 2 distro-ready (découplage architectural) : extraction `bob/tui/`, tests d'intégration `--offline`, représentation findings/deductions indépendante de la locale via `template_vars`, plus une passe de hardening post-revue sur `bob/formatter.py` (4 tests edge-case).

#### `tests/test_formatter.py` (nouveau, +14)

`bob.formatter` — reconstruction de message indépendante de la locale :

| Classe | Tests | Couverture |
|---|---:|---|
| `TestFormatFinding` | 5 | Ordre de résolution : key + template_vars render via i18n, key seul retourne template, sans key fallback message, key inconnue fallback, cas vide |
| `TestFormatDeduction` | 2 | Même ordre de résolution appliqué à `Deduction.key` + `template_vars` → `reason` |
| `TestLocaleRoundtrip` | 1 | Même `(key, template_vars)` donne du texte différent en `fr` vs `en` — le sens du découplage |
| `TestBackwardCompatibility` | 2 | Findings legacy (sans key, sans template_vars) passent inchangés |
| `TestFormatterEdgeCases` (post-revue) | 4 | Empty template_vars sur template avec placeholders retourne raw, partial template_vars raise KeyError, key gagne sur mismatched message, empty message + no key retourne "" |

#### `tests/test_webhook.py` (+3)

Contrat mode `--offline` strict :

| Test | Couverture |
|---|---|
| `test_webhook_with_offline_flag_parses` | Le parser CLI accepte `--offline --webhook=URL` ensemble (non mutuellement exclusifs au parsing) |
| `test_offline_skips_webhook_send` | Mirroir de la branche de décision `__main__.py:277` — échoue si le gate offline est jamais abandonné |
| `test_get_public_ip_offline_skips_urllib` | Monkeypatch de `sysinfo.urllib` avec stub explosif ; lève AssertionError si urlopen est atteint en mode offline |

#### `tests/test_json_schema.py` (+2)

Champ `template_vars` exposé dans la sortie JSON :

| Test | Couverture |
|---|---|
| `test_each_deduction_has_template_vars_field` | Chaque deduction expose `template_vars` dict (vide pour les checks legacy) |
| `test_each_finding_has_template_vars_field` | Chaque finding (mode full) expose `template_vars` dict |

#### `bob/tui/cron.py` (extraction — aucun nouveau test)

`bob/cron_ui.py` (952 lignes) déplacé vers `bob/tui/cron.py` via `git mv`. Les 4430 tests existants exercent déjà le chemin d'import ; la suite complète est restée à 4430/4430 après le déplacement, prouvant que le rename est transparent.

---

### v0.4.0 — 4430/4430 (14-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4430 passed in 5.52s
```

**Net : +82 (aucune suppression).** Contrats Phase 1 distro-ready figés, plus deux passes de hardening post-revue :
- **Passe #1** (+22 tests dans `test_services_schema.py`) : regex port stricte 1–65535, factorisation `$defs`, contraintes métier `if/then`/`anyOf`, wrapper `schema_version` plugin-file.
- **Passe #2** (+3 tests, defense-in-depth) : `services-list.minItems: 1` (rejette les tableaux vides), fixtures à classes réelles remplaçant `MagicMock` dans `test_json_schema.py` (les attributs renommés lèvent `AttributeError` au lieu d'être auto-mockés), `EXPECTED_REQUIRED_KEYS_V1` dupliqué pour détecter la dérive du contrat, compat shim `RefResolver`→`referencing` pour jsonschema 4.18+, asserts via `e.absolute_path` au lieu du matching de message fragile.

#### `tests/test_i18n.py` — `TestDetectSystemLang` (+12)

Détection automatique de locale POSIX (`$LC_ALL` / `$LC_MESSAGES` / `$LANG`) :

| Test | Couverture |
|---|---|
| `test_no_env_returns_default` | Aucune var env définie → `"en"` |
| `test_lang_c_returns_default` | `LANG=C` → `"en"` |
| `test_lang_posix_returns_default` | `LANG=POSIX` → `"en"` |
| `test_lang_c_utf8_returns_default` | `LANG=C.UTF-8` → `"en"` |
| `test_fr_fr_returns_fr` | `LANG=fr_FR.UTF-8` → `"fr"` |
| `test_fr_be_returns_fr` | `LANG=fr_BE` → `"fr"` |
| `test_fr_with_modifier_returns_fr` | `LANG=fr_FR.UTF-8@euro` → `"fr"` |
| `test_en_us_returns_en` | `LANG=en_US.UTF-8` → `"en"` |
| `test_unsupported_lang_falls_back_to_default` | `ja_JP`/`de_DE`/`es_ES`/`zh_CN` → `"en"` |
| `test_lc_all_overrides_lang` | `LC_ALL=fr` prime sur `LANG=en` |
| `test_lc_messages_overrides_lang` | `LC_MESSAGES=fr` prime sur `LANG=en` |
| `test_empty_lc_all_falls_through_to_lang` | `LC_ALL=""` → consulte `LANG` |

#### `tests/test_cli.py` — intégration locale (+4)

| Test | Couverture |
|---|---|
| `test_french_overrides_system_locale` | `--french` gagne sur `LANG=ja_JP` |
| `test_lang_explicit_overrides_system_locale` | `--lang=en` gagne sur `LANG=fr_FR` |
| `test_default_uses_system_locale_when_fr` | Défaut → `fr` quand `LANG=fr_FR.UTF-8` |
| `test_default_uses_en_when_lang_c` | Défaut → `en` quand `LANG=C` |

#### `tests/test_json_schema.py` (nouveau, +17)

Invariants du schéma de sortie JSON — contrat d'API publique :

| Classe | Tests |
|---|---:|
| `TestSchemaVersion` | 2 |
| `TestRequiredKeysAlwaysPresent` | 6 |
| `TestFieldTypes` | 5 |
| `TestStableKeysExposed` | 3 |
| `TestDomainScoresStructure` | 1 |

Vérifie `schema_version="1"`, clés top-level requises, types de champs, champ `key` indépendant de la locale sur chaque finding/deduction.

**Hardening passe #2 :** toutes les injections `MagicMock` dans les fixtures remplacées par les vraies dataclasses BOB (`SystemInfo`, `PortsSnapshot`, `FirewallStackSnapshot`, `NetworkContextSnapshot`, `CheckResult`) — un attribut renommé dans `bob.json_output.build_json_data` lève `AttributeError` au lieu d'être silencieusement auto-mocké. Le test de timestamp utilise désormais `datetime.fromisoformat()` (ISO 8601 strict). Deux nouveaux tests defense-in-depth : `test_short_mode_strict_set` (rejette les clés inattendues qui fuiraient en mode short) et `test_constants_match_expected_set` (attrape la dérive entre les constantes de production et le contrat hard-codé côté test).

#### `tests/test_explain.py` — alias map + freeze (+6)

| Test | Couverture |
|---|---|
| `test_alias_map_is_dict` | `EXPLAIN_KEY_ALIASES` est un dict |
| `test_alias_targets_resolve_to_valid_keys` | Chaque cible d'alias existe dans le set canonique |
| `test_alias_keys_are_not_in_canonical_set` | Les alias ne shadowent pas les vraies clés |
| `test_normalize_key_resolves_aliases` | Alias enregistré est résolu |
| `test_normalize_key_passthrough_when_no_alias` | Clés inconnues passent inchangées |
| `test_core_keys_present_in_canonical_set` | 16 clés "load-bearing" figées doivent rester dans `EXPLAIN_KEYS` |

#### `tests/test_services_schema.py` (nouveau, +43)

JSON Schema formel pour les plugins services (Draft 2020-12), étendu après deux passes de hardening post-revue :

| Classe | Tests | Couverture |
|---|---:|---|
| `TestSchemasAreWellFormed` | 4 | Les schémas passent l'auto-validation Draft 2020-12 ; `services-list` rejette les tableaux vides (passe #2 : `minItems: 1`) |
| `TestBundledServicesMatchSchema` | 3 | `services.json` bundled valide entrée par entrée ; IDs uniques (`Counter` O(n)) |
| `TestValidPluginSamples` | 3 | Plugins valides échantillons (minimal, avec detection, config_key hérité toléré) |
| `TestInvalidPluginSamples` | 10 | Cas de rejet : champ manquant, mauvais risk, mauvais port, port 0/65536, champ inconnu, fixed sans ports, ID avec espaces, string binary vide. Passe #2 : 5 d'entre eux assert désormais via `e.absolute_path` (stable entre versions de jsonschema) au lieu du matching de substring de message. |
| `TestSchemaPythonParity` | 2 | Alignement Schema-valid ↔ Python-valid |
| `TestBusinessConstraints` (nouveau passe #1) | 7 | `auto` requiert `config_files`, service indétectable rejeté, `detection: {}` vide rejeté |
| `TestPluginFileWrapper` (nouveau passe #1) | 6 | Array legacy + wrapped `{schema_version, services}` acceptés ; v2 / extras rejetés. Passe #2 : résolution cross-file `$ref` via le compat shim `_make_resolved_validator` (`referencing` moderne d'abord, fallback `RefResolver` legacy). |
| `TestRegistryAcceptsBothShapes` (nouveau passe #1) | 7 | Parité Python `_extract_plugin_entries` avec le méta-schéma |
| Tests aux bornes | 2 | Port 65535 accepté, 65536 rejeté (regex stricte) |

Une fixture module-scope `service_validator` est partagée entre toutes les classes (passe #2 — remplace 4 duplications par-classe d'un one-liner).

`jsonschema` est une dépendance test-only (utilise `pytest.importorskip`).

#### `tests/test_min_level.py` — affichage du score

`TestScoreTrend::test_stable_shows_equal` renommé `test_stable_shows_no_annotation` et inversé : un score stable affiche désormais exactement `"7/10"` (sans suffixe `= 7`).

#### `tests/conftest.py` (nouveau)

Fixture autouse force `LC_ALL=C`/`LANG=C` pour chaque test, rendant les défauts CLI dépendants de la locale déterministes indépendamment de la locale hôte du dev.

---

### v0.3.6 — 4348/4348 (09-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4348 passed in 5.04s
```

**Aucun nouveau test — passe de code review.** Huit correctifs liés : `Path.home()` → `get_user_home()` dans 7 modules · ULA/link-local IPv6 dans `_is_private_or_loopback` · SSH `AllowTcpForwarding local` accepté · header journalisation UFW masqué quand UFW inactif · regex legacy `NOTIFY_EMAIL` · `_check_weak_algo` déplacé dans la section sub-check · 22 imports inutilisés supprimés (pyflakes propre sauf un `noqa` intentionnel) · 47 clés de locales mortes supprimées.

**Validation terrain :** Audit complet sur devhost (Linux Mint 22.3) terminé avec score 8/10. L'en-tête de section journalisation UFW est désormais masqué quand UFW est inactif ; les link-local IPv6 sont correctement classés privés ; les profils/plugins/baselines sont correctement chargés depuis `/home/devuser/.config/bob/` (et non `/root/.config/bob/`).

---

### v0.3.5 — 4348/4348 (08-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4348 passed in 5.22s
```

**Aucun nouveau test — refactoring pur (`runner.py` closure `_sec` −295 lignes, `ssh.py` helper `_check_weak_algo` −26 lignes)**

---

### v0.3.4 — 4348/4348 (08-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4348 passed in 5.17s
```

**Aucun nouveau test — hotfix uniquement (passage de `user_config` à `run_checks()` — `NameError` sur la whitelist SUID)**

---

### v0.3.3 — 4348/4348 (07-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4348 passed in 5.21s
```

**Bilan : +1 par rapport à v0.3.2 (+7 nouveaux tests capped_indices, −6 tests was_capped supprimés)**

#### `tests/test_domain_scores.py` — `TestCappedIndices` remplace `TestWasCapped` (+7, −6)

`TestWasCapped` testait le flag booléen `deduction.was_capped` (supprimé en v0.3.3). Remplacé par `TestCappedIndices` qui teste la valeur de retour `frozenset[int]` de `compute_domain_scores()`.

| Test | Couverture |
|------|------------|
| `test_no_cap_returns_empty_frozenset` | Aucun cap déclenché → second retour est `frozenset()` |
| `test_single_capped_deduction_returns_index` | Une déduction dépasse le cap → indice `0` dans le frozenset retourné |
| `test_uncapped_deduction_not_in_frozenset` | Déduction dans le cap → indice absent du frozenset |
| `test_multiple_deductions_only_capped_indices` | Deux déductions, une cappée → seul l'indice cappé est retourné |
| `test_frozenset_is_immutable` | L'objet retourné est un `frozenset`, pas un `set` |
| `test_engine_capped_indices_matches_return_value` | `engine.capped_indices` égale le frozenset retourné par `compute_domain_scores()` |
| `test_non_tool_cap_key_never_capped` | Clé sans préfixe tool-cap → jamais dans le frozenset cappé |

---

### v0.3.2 — 4347/4347 (07-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4347 passed in 5.23s
```

**Net : +19 depuis v0.3.1 (+21 nouveaux tests whitelist, −2 tests code mort supprimés)**

**Nouveaux tests (+21) :**

#### `tests/test_suid_audit.py` — `TestFromSystemUserWhitelist` (+8)

| Test | Couverture |
|------|------------|
| `test_whitelisted_suid_emits_info` | Snapshot avec chemins whitelistés → résultat INFO `suid_audit.whitelisted` |
| `test_whitelisted_suid_no_deduction` | Chemins whitelistés → aucune déduction |
| `test_whitelisted_suid_ok_result_when_no_unexpected` | Tout supprimé → `suid_audit.ok` toujours présent |
| `test_whitelisted_suid_warn_result_when_unexpected_remain` | Mix whitelisté + inattendu → les deux résultats présents |
| `test_whitelisted_count_in_info_message` | 2 chemins whitelistés → "2" dans le message INFO |
| `test_no_whitelisted_finding_when_list_empty` | `whitelisted_suid` vide → pas de résultat INFO |
| `test_whitelisted_truncation_at_10` | 11 chemins whitelistés → suffixe "+1 more" |

#### `tests/test_suid_audit.py` — `TestGetSuidWhitelist` (+7)

| Test | Couverture |
|------|------------|
| `test_returns_empty_list_when_key_absent` | Clé absente → `[]` |
| `test_single_pattern` | `kismet_cap_*` → `["kismet_cap_*"]` |
| `test_multiple_patterns_comma_separated` | `a, b, c` → `["a", "b", "c"]` |
| `test_strips_whitespace_around_patterns` | `  foo_*  ,  bar  ` → `["foo_*", "bar"]` |
| `test_empty_value_returns_empty_list` | Valeur chaîne vide → `[]` |
| `test_commas_only_returns_empty_list` | ` , , ` → `[]` |
| `test_persists_and_reloads` | Écrit puis rechargé → même liste |

#### `tests/test_suid_audit.py` — `TestGlobMatching` (+7)

| Test | Couverture |
|------|------------|
| `test_glob_matches_kismet_cap_prefix` | `kismet_cap_*` correspond à 3 chemins Kismet |
| `test_exact_name_match` | Pattern basename exact → chemin correspondant whitelisté |
| `test_non_matching_pattern_leaves_unexpected` | Pattern sans correspondance → chemin reste inattendu |
| `test_empty_patterns_leaves_all_unexpected` | Patterns vides → tous les chemins restent inattendus |
| `test_wildcard_star_matches_all` | Pattern `*` → tout whitelisté |
| `test_partial_glob_mix` | Mix : un correspondant, un non |
| `test_multiple_patterns_any_match_whitelists` | Deux patterns exacts → chacun correspond à sa cible |

**Tests supprimés (−2, DC-1) :**

`tests/test_suid_audit.py` — `TestIsRootOwned` supprimée avec la fonction `_is_root_owned()` (code mort) :
- `test_nonexistent_path_returns_false`
- `test_current_user_file_not_root_owned_when_not_root`

---

### v0.3.1 — 4328/4328 (06-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4328 passed in 4.33s
```

**Nouveaux tests (+6) :**

#### `tests/test_domain_scores.py` — `TestWasCapped` (+6)

| Test | Couverture |
|------|------------|
| `test_uncapped_deduction_not_marked` | Déduction dans le plafond outil → `was_capped` reste `False` |
| `test_fully_absorbed_deduction_marked` | Deuxième déduction après épuisement du plafond → `was_capped = True` |
| `test_partially_absorbed_deduction_marked` | Déduction dépasse partiellement le plafond restant → `was_capped = True` |
| `test_non_tool_cap_key_never_marked` | Clé sans préfixe de plafond outil → `was_capped` toujours `False` |
| `test_cached_domain_scores_on_engine` | Après `apply_domain_score_override()`, `engine.domain_scores` correspond à l'appel direct |
| `test_engine_domain_scores_empty_before_override` | Avant surcharge, `engine.domain_scores` retourne `{}` |

---

### v0.3.0 — 4322/4322 (06-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4322 passed in 4.45s
```

**Nouveaux tests (+48) :**

#### `tests/test_breakdown.py` (nouveau fichier, +16)

| Classe | Test | Couverture |
|--------|------|------------|
| `TestBar` | `test_full_score_all_filled` | Score 10 → tous les blocs remplis |
| `TestBar` | `test_zero_score_all_empty` | Score 0 → tous les blocs vides |
| `TestBar` | `test_five_half_filled` | Score 5 → moitié remplie |
| `TestDisplayBreakdownClean` | `test_no_deductions_message` | Aucune déduction → clé `no_deductions` affichée |
| `TestDisplayBreakdownClean` | `test_section_title_printed` | En-tête de section affiché |
| `TestDisplayBreakdownClean` | `test_final_score_ten_shown` | Score 10 → clé `breakdown.final_score` affichée |
| `TestDisplayBreakdownWithDeductions` | `test_deductions_header_shown` | Déductions présentes → en-tête affiché |
| `TestDisplayBreakdownWithDeductions` | `test_deduction_keys_shown` | Chaque clé de déduction apparaît dans la sortie |
| `TestDisplayBreakdownWithDeductions` | `test_raw_score_shown` | Clé `breakdown.raw_score` affichée |
| `TestDisplayBreakdownWithDeductions` | `test_domain_scores_header_shown` | Domaines actifs → en-tête affiché |
| `TestDisplayBreakdownWithDeductions` | `test_domain_average_shown` | Surcharge globale définie → `breakdown.domain_average` affiché |
| `TestDisplayBreakdownWithDeductions` | `test_final_score_shown` | Clé `breakdown.final_score` affichée |
| `TestDisplayBreakdownToolCap` | `test_tool_cap_message_shown_when_exceeded` | Déductions totales > plafond → ligne info plafond outil affichée |
| `TestDisplayBreakdownToolCap` | `test_no_tool_cap_message_when_within_limit` | Déductions totales ≤ plafond → pas de message plafond outil |
| `TestDisplayBreakdownEngineCap` | `test_engine_cap_message_shown` | `engine.cap_info` défini → `breakdown.engine_cap_applied` affiché |
| `TestDisplayBreakdownEngineCap` | `test_engine_cap_message_not_shown_when_absent` | Pas de plafond → pas de message plafond |

#### `tests/test_golden_scenarios.py` (nouveau fichier, +32)

| Classe | Tests | Couverture |
|--------|-------|------------|
| `TestCleanMachine` | 4 | Score 10/10 ; pas de breakdown ; aucun domaine actif ; findings INFO exclus de l'activation des domaines |
| `TestHardenedServer` | 3 | 2 déductions durcissement → score 8 ; déductions par domaine ; assertions breakdown brut |
| `TestDefaultDesktop` | 3 | 4 déductions sur 3 domaines → score 9 ; déductions exactes par domaine |
| `TestPoorlyConfiguredServer` | 3 | Score brut 3 ; moyenne domaines 8 ; moyenne supérieure au score brut |
| `TestFirewallInactive` | 3 | Plafond moteur appliqué à 3 ; moyenne domaine peut dépasser le brut plafonné ; `cap_info` stocké |
| `TestDebian13Minimal` | 4 | Score brut 2 ; moyenne domaines 6 ; plafond outil rootkit ; 6 déductions durcissement après plafond |
| `TestToolCapInvariants` | 4 | rootkit/clamav/file_integrity plafonnés à 1pt chacun ; outil non-plafonné (ssh) s'accumule normalement |
| `TestScoreStability` | 5 | Indépendance d'ordre ; monotonicité même-domaine ; indépendance des domaines ; score ∈ [0, MAX_SCORE] ; plancher brut à 0 |
| `TestMultiDomainMachine` | 3 | 5 domaines actifs exact (frozenset) ; chaque domaine déduit une fois ; score 9 |

#### `tests/test_min_level.py` (renommé, +0 net)

`test_stable_shows_right_arrow` → `test_stable_shows_equal` — assertion mise à jour de `"→" in val` vers `"= 7" in val`.

---

### v0.2.4 — 4274/4274 (05-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4274 passed in 4.65s
```

**Nouveaux tests (+12) :**

#### `tests/test_kernel_modules.py` (+2)

| Test | Couverture |
|------|------------|
| `test_up_to_date_names_running_kernel_not_unsigned_sibling` | Kernel courant `amd64` avec sibling `-unsigned` trié en `most_recent` → le message OK nomme le kernel courant, pas le sibling non-signé |
| `test_debian_signed_unsigned_pair_uses_obsolete_same_message` | Paire signé/non-signé en tête de la liste → clé `kernels_obsolete_same` sélectionnée (sans paire "courant / récent" dans le texte), pas `kernels_obsolete` |

#### `tests/test_compare.py` — `TestDisplayDelta` (+4)

| Test | Couverture |
|------|------------|
| `test_variable_deductions_increased_shown_without_structural_change` | `deduction_delta > 0`, aucun changement structurel (pas de delta alertes/warns, pas de clés nouvelles/résolues) → message déductions variables affiché |
| `test_variable_deductions_decreased_shown_without_structural_change` | `deduction_delta < 0`, aucun changement structurel → message de diminution des déductions affiché |
| `test_variable_deductions_suppressed_when_warn_delta` | `deduction_delta != 0` mais `warn_delta != 0` → message supprimé (changement structurel explique le mouvement de score) |
| `test_variable_deductions_suppressed_when_new_finding_key` | `deduction_delta != 0` mais `new_finding_keys` non vide → message supprimé |

#### `tests/test_compare.py` — `TestDeductionTracking` (nouvelle classe, +6)

| Test | Couverture |
|------|------------|
| `test_deduction_total_none_in_new_baseline_defaults` | Valeur par défaut de `AuditBaseline().deduction_total` est `None` (pas `0`) |
| `test_load_baseline_returns_none_when_field_absent` | Ancien JSON sans clé `"deduction_total"` → `None` après `load_baseline()` |
| `test_load_baseline_returns_int_when_field_present` | Nouveau JSON avec `"deduction_total": 5` → entier `5` après `load_baseline()` |
| `test_deduction_delta_zero_when_prev_is_old_baseline` | `prev.deduction_total is None` → `compute_delta()` retourne `deduction_delta == 0` |
| `test_deduction_delta_computed_when_both_tracked` | Les deux côtés ont un `deduction_total` entier → delta signé correct calculé |
| `test_deduction_delta_zero_when_unchanged` | Même valeur des deux côtés → `deduction_delta == 0` |

---

### v0.2.3 — 4262/4262 (03-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4262 passed in 4.53s
```

**Nouveaux tests (+1) :**

#### `tests/test_exposure.py` (+1)

| Test | Couverture |
|------|------------|
| `test_not_active_shows_stopped_text` | SSH installé mais service arrêté → tableau de surface d'attaque utilise la clé `exposure.ssh_stopped` ("installé — non démarré"), pas la clé fusionnée `ssh_not_running` |

**Tests mis à jour / renommés (4) :**

| Fichier | Test | Changement |
|---------|------|------------|
| `tests/test_services.py` | `test_not_listening_critical_adds_warn` → `test_not_listening_critical_adds_info` | `NOT_LISTENING` rétrogradé en INFO quelle que soit la sévérité du service |
| `tests/test_services.py` | `test_not_listening_high_adds_warn` → `test_not_listening_high_adds_info` | Idem — asserte aussi l'absence de finding WARN |
| `tests/test_logs.py` | `test_finding_is_warn_level` → `test_finding_is_info_level` | Dominance locale IoT rétrogradée en INFO — asserte `FindingLevel.INFO` |
| `tests/test_logs.py` | `test_score_deduction_one_point` → `test_no_score_deduction` | Dominance locale IoT sans déduction — asserte `len(local_deductions) == 0` |

---

### v0.2.2 — 4255/4255 (02-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4255 passed in 4.42s
```

**Nouveaux tests (+17) :**

#### `tests/test_firewall.py` — `TestOrphanRules` (+3)

| Test | Couverture |
|------|------------|
| `test_bare_port_rule_flagged_when_nothing_listening` | `57621 ALLOW IN` sans TCP ni UDP en écoute → signalé comme orphelin |
| `test_bare_port_rule_not_flagged_when_tcp_listening` | `57621/tcp` dans les ports en écoute → non signalé |
| `test_bare_port_rule_not_flagged_when_udp_listening` | `57621/udp` dans les ports en écoute → non signalé |

#### `tests/test_scoring.py` — `TestScoringInvariants` (+5)

Invariants structurels du moteur de scoring — propriétés devant tenir quel que soit l'input :

| Test | Invariant |
|------|-----------|
| `test_score_floor_is_zero_on_huge_deduction` | Le score ne descend jamais sous 0, même avec 999 points de déduction |
| `test_score_ceiling_is_max_on_no_deductions` | Le score vaut MAX_SCORE sans déductions |
| `test_deductions_are_monotone_decreasing` | Chaque déduction ne peut qu'abaisser ou maintenir le score |
| `test_cap_above_current_score_is_noop` | Un plafond supérieur au score actuel ne le modifie pas |
| `test_score_after_domain_override_in_valid_range` | Après `apply_domain_score_override()`, score ∈ [0, 10] |

#### `tests/test_domain_scores.py` — `TestScoringInvariants` (+7)

Invariants structurels pour le pipeline de scoring par domaine :

| Test | Invariant |
|------|-----------|
| `test_info_only_findings_do_not_activate_domain` | Findings INFO sans déduction n'activent pas le domaine |
| `test_warn_finding_activates_domain` | Un finding WARN active le domaine correspondant |
| `test_alert_finding_activates_domain` | Un finding ALERT active le domaine correspondant |
| `test_deduction_alone_activates_domain` | Une déduction seule (sans finding) active le domaine |
| `test_global_average_bounded_by_active_domain_scores` | Moyenne globale ∈ [min, max] des scores de domaines actifs |
| `test_all_domain_scores_in_valid_range` | Chaque score de domaine toujours dans [0, MAX_SCORE] |
| `test_compute_global_always_in_valid_range` | `compute_global_from_domains` retourne toujours une valeur dans [0, 10] |

#### `tests/test_manage_logs.py` — `TestStatFallback` (+2)

Tests de régression pour le fix race condition `.stat()` de v0.2.1. Un fichier log peut disparaître entre le scan du répertoire et la boucle d'affichage (ex. logrotate en parallèle). Le mock cible uniquement les fichiers `.log` pour ne pas casser `Path.exists()` sur les répertoires (Python 3.12 : `exists()` appelle `self.stat()` en interne).

| Test | Couverture |
|------|------------|
| `TestStatFallback.test_cur_logs_stat_oserror_uses_fallback` | `.stat()` lève `OSError` dans la boucle `cur_logs` → sortie affiche `(0 KB)` et `"?"` sans crash |
| `TestStatFallback.test_extra_logs_stat_oserror_uses_fallback` | `.stat()` lève `OSError` dans la boucle `extra_sections` → même sortie de repli |

**Tests mis à jour (2) :**

| Fichier | Test | Changement |
|---------|------|------------|
| `tests/test_clamav.py` | `test_db_very_outdated_deducts_1` (était `_deducts_2`) | Déduction `clamav.db_very_outdated` réduite de 2pt à 1pt (Fix 3) |
| `tests/test_clamav.py` | `test_worst_case` | Total déductions 4→3 (freshclam:1 + db_very_outdated:1 + scan_very_old:1) |

---

### v0.2.0 — 4238/4238 (01-05-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4238 passed in 4.31s
```

**Nouveaux tests (+32) :**

#### `tests/test_kernel_modules.py` (+6)

| Test | Couverture |
|------|------------|
| `TestKernelRebootPending.test_no_reboot_pending_debian_signed_plus_unsigned_same_version` | `amd64` en cours avec `amd64-unsigned` installé → aucun avertissement de redémarrage |
| `TestKernelRebootPending.test_reboot_still_pending_when_genuinely_newer_debian_kernel` | Une version réellement plus récente déclenche toujours le redémarrage en attente |
| `TestStripUnsigned.test_strips_unsigned_suffix` | Suffixe `-unsigned` retiré |
| `TestStripUnsigned.test_no_change_without_suffix` | Chaîne sans suffixe inchangée |
| `TestStripUnsigned.test_no_change_ubuntu_style` | Noyau au format Ubuntu inchangé |
| `TestStripUnsigned.test_no_change_empty` | Chaîne vide sans danger |

#### `tests/test_cron.py` (+6)

| Test | Couverture |
|------|------------|
| `TestDetectMta.test_no_sendmail_returns_false` | Pas de sendmail → `(False, "")` |
| `TestDetectMta.test_postfix_detected_via_config_file` | `/etc/postfix/main.cf` présent → `(True, "Postfix")` |
| `TestDetectMta.test_exim_detected` | `exim4` dans le PATH → `(True, "Exim")` |
| `TestDetectMta.test_msmtp_detected` | `msmtp` dans le PATH → `(True, "msmtp")` |
| `TestDetectMta.test_ssmtp_detected` | `ssmtp` dans le PATH → `(True, "ssmtp")` |
| `TestDetectMta.test_unknown_mta_returns_empty_name` | sendmail trouvé, fournisseur inconnu → `(True, "")` |

#### `tests/test_scoring.py` (+6)

| Test | Couverture |
|------|------------|
| `TestSetGlobalScore.test_override_replaces_raw_score` | Valeur d'override retournée par `engine.score` |
| `TestSetGlobalScore.test_no_override_by_default` | Score brut utilisé quand aucun override n'est posé |
| `TestSetGlobalScore.test_override_clamps_above_max` | Valeurs > 10 ramenées à 10 |
| `TestSetGlobalScore.test_override_clamps_below_zero` | Valeurs < 0 ramenées à 0 |
| `TestSetGlobalScore.test_level_reflects_overridden_score` | `engine.level` dérivé de l'override |
| `TestSetGlobalScore.test_raw_score_unchanged_after_override` | `engine._raw_score` intact |

#### `tests/test_domain_scores.py` (+14)

**TestToolCaps (7 tests)**

| Test | Couverture |
|------|------------|
| `test_rootkit_two_findings_capped_at_one` | 2 déductions `rootkit.*` → le domaine en reçoit 1 |
| `test_clamav_two_findings_capped_at_one` | 2 déductions `clamav.*` → le domaine en reçoit 1 |
| `test_file_integrity_two_findings_capped_at_one` | 2 déductions `file_integrity.*` → le domaine en reçoit 1 |
| `test_uncapped_prefix_accumulates_fully` | `hardening.*` s'accumule sans plafond |
| `test_caps_do_not_bleed_across_tools` | Le plafond rootkit ne réduit pas l'allocation clamav |
| `test_cap_respects_first_deduction_points` | Une déduction unique de 2 pts contre un plafond de 1 → contribue 1 |
| `test_tool_caps_dict_contains_expected_keys` | `_TOOL_CAPS` contient rootkit, clamav, file_integrity |

**TestComputeGlobalFromDomains (4 tests)**

| Test | Couverture |
|------|------------|
| `test_average_of_two_active_domains` | Moyenne de deux scores de domaine, arrondie |
| `test_no_active_domains_returns_max` | Ensemble actif vide → MAX_SCORE |
| `test_result_clamped_to_max` | Résultat ≤ 10 |
| `test_result_non_negative` | Résultat ≥ 0 |

**TestApplyDomainScoreOverride (3 tests)**

| Test | Couverture |
|------|------------|
| `test_engine_score_changes_after_override` | `engine.score` diffère du brut après override |
| `test_score_in_valid_range` | Override dans [0, 10] |
| `test_debian13_scenario` | 8 déductions, brut = 2, moyenne des domaines ≥ 5 |

#### `tests/test_logs.py` (0 nouveau, 3 corrigés)

**3 tests corrigés dans `tests/test_logs.py` :**

| Test | Avant | Après |
|------|-------|-------|
| `test_check_logs_emits_warn_finding` | vérifiait la présence de la clé INFO | vérifie la présence de la clé WARN |
| `test_finding_is_warn_level` | vérifiait `FindingLevel.INFO` | vérifie `FindingLevel.WARN` |
| `test_score_deduction_one_point` | vérifiait l'absence de déduction | vérifie 1 déduction de 1 pt |

---

### v0.1.1 — 4206/4206 (29-04-2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4206 passed in 4.19s
```

**Nouveaux tests — `tests/test_firmware.py` (+4) :**

Tests de régression pour le bug du format arbre fwupd 1.9+, trouvé sur Ubuntu 26.04 LTS. fwupdmgr a changé son format de sortie — d'une liste plate vers une structure en arbre avec les caractères `├─`, `└─`, `│`. L'ancien parser capturait ces caractères comme noms d'appareils, produisant une sortie corrompue (`│, ├─UEFI CA: (+7)`).

| Test | Couverture |
|------|------------|
| `test_tree_format_extracts_device_names` | Les lignes `├─` et `└─` produisent les bons noms d'appareils |
| `test_tree_format_excludes_container_line` | Le nom du conteneur parent n'est pas capturé |
| `test_tree_format_excludes_tree_connectors` | Les caractères bruts `│`, `├`, `└` n'apparaissent pas comme noms d'appareils |
| `test_tree_format_strips_trailing_colon` | Les noms extraits de `├─Nom:` ne conservent pas les deux-points finaux |

---

### post-v0.1.0 — 4202/4202 (27 avril 2026)

**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4202 passed in 4.38s
```

**Bugs trouvés lors du premier run sur Ubuntu 26.04 LTS (`ubuntu-test`) :**

**Correction — surface d'attaque : `ssh.not_installed` et `fail2ban.not_installed` non détectés :**
Ces deux clés sont émises au niveau `INFO` par leurs vérifications respectives. `compute_exposure()` dans `exposure.py` ne consultait que `bad_keys` (ALERT+WARN), donc aucune des deux n'était jamais détectée — SSH s'affichait comme "clé uniquement, root désactivé" et fail2ban comme "actif", même quand aucun des deux n'était installé.
Correction : ajout de `all_keys = bad_keys | info_keys` ; `ssh.not_installed` et `fail2ban.not_installed` sont désormais vérifiés dans `all_keys`. (commit `3fa43b5`)

**Correction — faux positif SUID : `sudo.ws` signalé sur Ubuntu 26.04 :**
`/usr/bin/sudo.ws` est un binaire légitime livré par le paquet `sudo` sur Ubuntu 26.04 (confirmé par `dpkg -S`). Ajouté à la whitelist `_KNOWN_SUID` dans `suid_audit.py`. (commit `3fa43b5`)

---

### v0.1.0 — 4200/4200 (26 avril 2026)


**Plateforme :** Linux Mint 22.3 — `devhost` — Python 3.12, pytest 8.x

```
pytest tests/ -q
4200 passed in 4.93s
```

#### Fichiers de test (65 au total)

| Fichier | Tests | Domaine |
|------|-------|--------|
| `test_cis_refs.py` | 39 | Mapping CIS benchmark |
| `test_iptables_nftables.py` | 51 | Pile firewall (iptables/nftables) |
| `test_firewall.py` | — | Audit des règles UFW |
| `test_ssh.py` | — | Configuration SSH |
| `test_hardening.py` | — | Sysctl de renforcement kernel |
| `test_kernel_hardening.py` | — | Renforcement kernel étendu |
| `test_kernel_modules.py` | — | Audit des modules kernel |
| `test_services.py` | — | Registre de services + risque |
| `test_services_state.py` | — | Audit de l'état des services |
| `test_docker.py` | — | Contournement UFW Docker |
| `test_docker_audit.py` | — | Renforcement du démon Docker |
| `test_ports.py` | — | Classification des ports |
| `test_exposure.py` | — | Analyse de l'exposition des ports |
| `test_scoring.py` | — | Moteur de scoring |
| `test_domain_scores.py` | — | Scores par domaine |
| `test_explain.py` | — | --explain TUI |
| `test_display_explain_hint.py` | — | Affichage des hints CIS |
| `test_cli.py` | — | Parsing des arguments CLI |
| `test_exit_codes.py` | — | Logique des codes de sortie |
| `test_correlation.py` | — | Corrélation des signaux |
| `test_recurrence.py` | — | Détections récurrentes |
| `test_compare.py` | — | Diff/baseline |
| `test_history.py` | — | Historique des scores |
| `test_ignore.py` | — | Liste d'ignorés |
| `test_fixes.py` | — | --fix / --apply |
| `test_auth_log.py` | — | Analyse des logs d'authentification |
| `test_ufw_logging.py` | — | Niveau de log UFW |
| `test_log_rotation.py` | — | Rotation des logs |
| `test_cron.py` | — | Planification cron |
| `test_cron_audit.py` | — | Sécurité des jobs cron |
| `test_manage_logs.py` | — | TUI de gestion des logs |
| `test_webhook.py` | — | Notifications webhook |
| `test_profiles.py` | — | Profils d'audit |
| `test_registry.py` | — | Registre de services |
| `test_config.py` | — | Stockage de configuration |
| `test_sysinfo.py` | — | Informations système |
| `test_network_context.py` | — | Contexte réseau |
| `test_degraded.py` | — | Mode dégradé (ss/règles/log absents) |
| `test_output.py` | — | Sortie terminal |
| `test_markdown_output.py` | — | Sortie Markdown |
| `test_html_output.py` | — | Sortie HTML |
| `test_csv_output.py` | — | Sortie CSV |
| `test_report.py` | — | Génération de rapports |
| `test_min_level.py` | — | Filtre --min-level |
| `test_watch.py` | — | Mode --watch |
| `test_check_rules.py` | — | Validation des règles |
| `test_file_perms.py` | — | Permissions de fichiers |
| `test_suid_audit.py` | — | Audit SUID/SGID |
| `test_user_accounts.py` | — | Comptes utilisateurs |
| `test_password_policy.py` | — | Politique de mot de passe |
| `test_umask.py` | — | Umask système |
| `test_updates.py` | — | Mises à jour système |
| `test_ntp.py` | — | Synchronisation NTP |
| `test_fail2ban.py` | — | Fail2ban |
| `test_rootkit.py` | — | Scan rootkit |
| `test_auditd.py` | — | Démon audit |
| `test_secure_boot.py` | — | Secure Boot |
| `test_file_integrity.py` | — | Intégrité des fichiers |
| `test_clamav.py` | — | ClamAV |
| `test_mac_policy.py` | — | AppArmor/SELinux |
| `test_backup.py` | — | Détection de sauvegarde |
| `test_disk.py` | — | Santé disque |
| `test_memory.py` | — | Mémoire/swap |
| `test_ssl_certs.py` | — | Expiration des certificats TLS |
| `test_systemd_timers.py` | — | Timers systemd |
| `test_desktop_apps.py` | — | Applications desktop |
| `test_samba.py` | — | Renforcement Samba |
| `test_ddns.py` | — | Détection DDNS |
| `test_firmware.py` | — | Firmware/microcode |
| `test_smtp.py` | — | Exposition SMTP |
| `test_ipv6.py` | — | Cohérence IPv6 |
| `test_virtualization.py` | — | Détection virtualisation |
| `test_email_store_mgmt.py` | — | Gestion stockage email |
| `test_recurrence.py` | — | Suivi de récurrence |
| `tests/helpers.py` | — | Utilitaires de test partagés |

----

**Hôte de test :** Linux Mint 22.3 — `mint-test`
**État de référence** (baseline propre après chaque test) :

```bash
sudo ufw --force reset
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 80
sudo ufw enable
```

----

## Catégorie A — Wildcards open-any

Règles ouvrant tous les ports à toutes les sources — sévérité majeure.

### A1 — Wildcard complet `Anywhere ALLOW IN Anywhere`

```bash
sudo ufw allow from any
```

| Attendu | Résultat |
|----------|----------|
| `✖ [ALERTE]` Règle autorisant toutes connexions entrantes sans restriction port | ✔ v0.1.0.0 |
| Déduction score `-2` | ✔ |
| Correction proposée : `sudo ufw --force delete N` | ✔ |
| Correction appliquée correctement | ✔ |
| **Règle IPv6 aussi détectée et corrigée** (`Anywhere (v6) ALLOW IN Anywhere (v6)`) | ✔ v0.1.0 |

**Cause racine corrigée  :** `ufw status numbered` remplit lignes avec espaces trailing — l'ancre `$` dans regex ne correspondait jamais. Corrigé : `Anywhere$` → `Anywhere\s*$`. (commit `8ccd9b6`)

**Cause racine corrigée  :** Règles wildcard IPv6 (`Anywhere (v6) ALLOW IN Anywhere (v6)`) échappaient à la détection — `open_any_pattern` ne prenait pas en compte le suffixe `(v6)`. Corrigé : motif étendu avec `(?:\s+\(v6\))?` des deux côtés. Règles IPv4 et IPv6 sont maintenant signalées et corrigées indépendamment.

---

### A2 — Wildcard TCP `Anywhere/tcp ALLOW IN Anywhere/tcp`

```bash
sudo ufw allow proto tcp from any to any
```

| Attendu | Résultat |
|----------|----------|
| `✖ [ALERTE]` Règle autorisant toutes connexions entrantes sans restriction port | ✔ v0.1.0.0 |
| Déduction score `-2` | ✔ |
| Correction appliquée correctement | ✔ |
| **Variante IPv6 aussi détectée** (`Anywhere/tcp (v6) ALLOW IN Anywhere/tcp (v6)`) | ✔ v0.1.0 |

**Cause racine corrigée  :** Motif étendu à `Anywhere(?:/\w+)?` des deux côtés pour couvrir variantes `/tcp`, `/udp`. (commit `1dd9ede`)

**v0.1.0 :** Même correction IPv6 que A1 s'applique ici.

---

### A3 — Wildcard UDP `Anywhere/udp ALLOW IN Anywhere/udp`

```bash
sudo ufw allow proto udp from any to any
```

| Attendu | Résultat |
|----------|----------|
| `✖ [ALERTE]` Règle autorisant toutes connexions entrantes sans restriction port | ✔ v0.1.0.0 |
| Déduction score `-2` | ✔ |
| Correction appliquée correctement | ✔ |
| **Variante IPv6 aussi détectée** | ✔ v0.1.0 |

---

### A4 — Les trois wildcards simultanément

```bash
sudo ufw allow from any
sudo ufw allow proto tcp from any to any
sudo ufw allow proto udp from any to any
```

| Attendu | Résultat |
|----------|----------|
| 3 résultats `✖ [ALERTE]` distincts (IPv4 uniquement) | ✔ v0.1.0.0 |
| **6 résultats `✖ [ALERTE]` distincts (IPv4 + IPv6)** | ✔ v0.1.0 |
| Score : 0/10 (plafonné), Niveau risque : CRITIQUE | ✔ |
| 6 corrections proposées et appliquées en ordre index inverse | ✔ v0.1.0 |

---

### A5 — Faux positif : règle source restreinte

```bash
sudo ufw allow from 192.168.1.0/24
```

| Attendu | Résultat |
|----------|----------|
| `✔ [OK]` Aucune règle 'allow from any' sans restriction de port détectée | ✔ v0.1.0 |
| Règle source-restreinte NON signalée comme open-any | ✔ |

> `ufw status numbered` montre `Anywhere ALLOW IN 192.168.1.0/24` — destination est `Anywhere` mais source est restreinte. Le motif requiert correctement que LES DEUX côtés soient `Anywhere` pour déclencher.

---

## Catégorie B — Règles dupliquées

### B1 — Duplication exacte

```bash
sudo ufw allow 80/tcp
sudo ufw allow 80/tcp   # UFW dit: "Skipping adding existing rule"
```

| Attendu | Résultat |
|----------|----------|
| UFW nativement prévient vrais doublons exacts | ✔ confirmé |
| Non testable via CLI — requirerait manipulation directe fichiers | noté |

> **Note :** Doublons exacts peuvent seulement résulter édition directe `/etc/ufw/` ou outils externes (Ansible, scripts). CLI UFW les prévient.

---

### B2 — Même règle, commentaires différents

```bash
sudo ufw allow 80/tcp comment "test2"
# 80 (pas proto) déjà présent dans baseline
```

| Attendu | Résultat |
|----------|----------|
| `✖ [ALERTE]` Règle UFW dupliquée détectée : `80/tcp ALLOW IN Anywhere` | ✔ v0.1.0.0 |
| Commentaire supprimé avant comparaison — `# test2` ignoré | ✔ |
| `80/tcp` redondant supprimé, `80` gardé | ✔ |

**Cause racine corrigée :** Comparaison utilise maintenant texte stripé-commentaires, normalisé-espaces. (commit `b7a285a`)

---

### B3 — Duplication sémantique : `PORT/proto` redondant quand `PORT` existe

```bash
sudo ufw allow 80/tcp comment "test2"
# 80 (pas proto) déjà présent → 80/tcp est redondant
```

| Attendu | Résultat |
|----------|----------|
| `✖ [ALERTE]` Règle UFW dupliquée détectée : `80/tcp ALLOW IN Anywhere` | ✔ v0.1.0.0 |
| Déduction score `-1` | ✔ |
| Correction supprime la règle protocol-spécifique, garde la plus large | ✔ |

**Cause racine corrigée :** Détection deux-passes — première passe collecte toutes règles sans-protocole, deuxième passe vérifie si `PORT/proto` est subset d'existant `PORT`. (commit `b7a285a`)

---

### B4 — Duplication sémantique : variante UDP

```bash
sudo ufw allow 53/udp
sudo ufw allow 53
```

| Attendu | Résultat |
|----------|----------|
| `✖ [ALERTE]` `53/udp` détecté comme redondant | ✔ unit test |

> Validé via unit test uniquement (port DNS — pas dans registry services, pas risque pratique sur VM).

---

### B5 — Pas faux positif : `PORT/tcp` + `PORT/udp` sans `PORT`

```bash
sudo ufw allow 80/tcp
sudo ufw allow 80/udp
# Pas règle nulle "80"
```

| Attendu | Résultat |
|----------|----------|
| `✔ [OK]` Pas règles UFW dupliquées détectées | ✔ v0.1.0.0 |
| `80/tcp` et `80/udp` sont complémentaires — pas signalés | ✔ |

> Aussi noter : quand baseline a `80` (nu), ajouter `80/tcp` + `80/udp` correctement signale TOUTES DEUX comme doublons sémantiques de `80`. Vérifié en direct.

---

## Catégorie C — Services critiques exposés

### C1 — SSH exposé (état de la baseline)

SSH est toujours présent dans l'état de référence (`ufw allow 22/tcp`). Ce scénario documente le comportement attendu pour un service critique avec une règle UFW ALLOW non restreinte.

```bash
# État de la baseline — SSH déjà exposé
sudo bob
```

| Attendu | Résultat |
|---------|----------|
| `✖ [ALERTE]` Port 22/tcp — ouvert à internet — aucune restriction source dans UFW | ✔ v0.1.0.0 |
| Contexte risque CRITIQUE affiché | ✔ v0.1.0.0 |
| Déduction score `-2` (contexte NAT/local) | ✔ v0.1.0.0 |
| Panorama : SSH `⚠` (OPEN_WORLD) | ✔ v0.1.0.0 |
| DDNS `→ 22/tcp` | ✔ v0.1.0.0 |
| **Remédiation :** restriction source → passe en OPEN_LOCAL (WARN non ALERTE, sans déduction) | ✔ v0.1.0.0 |

> **Note :** `openssh-server` doit être installé et actif (`sudo apt install openssh-server && sudo systemctl enable --now ssh`). Si inactif/désactivé, le service est en INFO uniquement sans vérification d'exposition des ports.


---

### C3 — Redis exposé sur toutes les interfaces (service installé et actif)

```bash
sudo ufw allow 6379
# Redis configuré pour écouter sur 0.0.0.0 (pas la configuration par défaut)
```

| Attendu | Résultat |
|----------|----------|
| `✖ [ALERTE]` Port 6379/tcp — ouvert à internet (Action requise) | ✔ v0.1.0.0 |
| Contexte risque CRITIQUE affiché | ✔ |
| Déduction score `-2` (contexte NAT) | ✔ |
| Panorama : Redis `✖` → `⚠` | ✔ |
| Vérification croisée DDNS : `→ 6379/tcp` | ✔ v0.1.0.0 (`6379/udp` filtré — pas de listener UDP) |

**Cause racine corrigée (obs 1) :** Services CRITIQUE/ÉLEVÉS avec exposition `OPEN_WORLD` lèvent maintenant `alert()` au lieu `warn()`, les déplaçant à « Action requise ». (commit `e01b24b`)

---

### C3b — Redis loopback uniquement — correction faux positif 

Configuration Redis par défaut : écoute sur `127.0.0.1` uniquement, mais une règle UFW permissive existe.

```bash
sudo ufw allow 6379
# Redis par défaut : bind 127.0.0.1 (loopback uniquement)
```

| Attendu | Résultat |
|----------|----------|
| `ℹ [INFO]` Port 6379/tcp — lié uniquement sur localhost — la règle UFW n'a aucun effet sur l'accès externe | ✔ v0.1.0.0 |
| Pas d'ALERTE, pas de déduction de score | ✔ |
| Panorama : Redis `✔` (règle existe, exposition = LOOPBACK) | ✔ |
| DDNS : `6379/tcp` absent de la liste exposée (loopback uniquement) | ✔ |
| DDNS : `6379/udp` absent de la liste exposée (pas de listener UDP) | ✔ |

**Cause racine corrigée  :** `_classify_exposure()` se basait uniquement sur UFW et ne vérifiait pas les bindings réels des sockets. Correction : `PortsSnapshot` est collecté avant le CHECK 3 ; les ports dont tous les bindings `ss` sont en loopback reçoivent `Exposure.LOOPBACK` (INFO, sans déduction). `_find_open_ports()` dans `ddns.py` reçoit également les ensembles `loopback_ports` et `active_ports`. (commits `2bfc85b`, `64311be`)

---

### C2 — MySQL exposé (service non installé)

```bash
sudo ufw allow 3306
```

| Attendu | Résultat |
|----------|----------|
| Pas d'alerte service (MySQL non installé) | ✔ v0.1.0.0 |
| Port 3306 ouvert dans UFW mais non-correspondant à aucun service installé | confirmé |
| DDNS : `3306/tcp` et `3306/udp` absents de la liste exposée (aucun listener actif) | ✔ v0.1.0.0 |

> **Comportement mis à jour  :** `_find_open_ports()` effectue maintenant une vérification croisée avec les listeners non-loopback réels (ensemble `active_ports` depuis `ss`). Les règles UFW orphelines (port ouvert, aucun service actif) sont exclues de la liste d'exposition DDNS. `3306/tcp` et `3306/udp` n'apparaissent plus dans les résultats DDNS quand MySQL n'est pas installé.

---

### C4 — Nginx exposé (service à risque moyen, installé et actif)

```bash
sudo apt install nginx
sudo ufw allow 80
sudo bob
```

| Attendu | Résultat |
|---------|----------|
| `⚠ [AVERTISSEMENT]` Port 80/tcp — ouvert à internet — aucune restriction source dans UFW | ✔ v0.1.0.0 |
| Contexte risque MOYEN affiché | ✔ v0.1.0.0 |
| Déduction score `-1` | ✔ v0.1.0.0 |
| Panorama : Nginx `⚠` | ✔ v0.1.0.0 |
| Résultat dans *Améliorations possibles* (et non *Action requise*) | ✔ v0.1.0.0 |

> Les services à risque moyen utilisent `warn()` et non `alert()` — distinction par rapport aux services critiques comme SSH ou Redis.

---

### C5 — Samba exposé (service critique, installé et actif)

```bash
sudo apt install samba
sudo ufw allow 445
sudo ufw allow 139
sudo bob
```

| Attendu | Résultat |
|---------|----------|
| `✖ [ALERTE]` Port 445/tcp — ouvert à internet — aucune restriction source dans UFW | ✔ v0.1.0.0 |
| `✖ [ALERTE]` Port 139/tcp — ouvert à internet | ✔ v0.1.0.0 |
| Contexte risque CRITIQUE affiché (vecteur ransomware, EternalBlue) | ✔ v0.1.0.0 |
| Déduction `-2` × 2 ports (−4 total) | ✔ v0.1.0.0 |
| Panorama : Samba `⚠` (OPEN_WORLD) | ✔ v0.1.0.0 |
| Les deux ports dans le bloc *Action requise* | ✔ v0.1.0.0 |
| DDNS `→ 445/tcp`, `→ 139/tcp` | ✔ v0.1.0.0 |

> **Nettoyage :** `sudo apt remove --purge samba && sudo ufw delete allow 445 && sudo ufw delete allow 139`

---

### C6 — Ports ouverts dans UFW, services non installés (services multiples)

Pour chaque entrée ci-dessous : ouvrir le port dans UFW sans service correspondant installé. Comportement attendu : **aucune alerte service**, le port peut apparaître comme règle UFW orpheline.

```bash
sudo ufw allow <PORT>
sudo bob
```

| Service | Port | Comportement attendu | Résultat |
|---------|------|---------------------|----------|
| Serveur VNC | 5900/tcp | Pas d'alerte service — VNC non détecté | ✔ v0.1.0.0 |
| Serveur FTP | 21/tcp | Pas d'alerte service — FTP non détecté | ✔ v0.1.0.0 |
| PostgreSQL | 5432/tcp | Pas d'alerte service — PostgreSQL non détecté | ✔ v0.1.0.0 |
| Mosquitto (MQTT) | 1883/tcp | `ℹ [INFO]` 1883/tcp loopback — règle UFW sans effet ; 8883/tcp non en écoute — aucun message ; Panorama ✔ | ✔ v0.1.0.0 ² |
| WireGuard | 51820/udp | `ℹ [INFO]` WireGuard installé mais arrêté/désactivé — pas de vérification d'exposition (retour anticipé INACTIVE) | ✔ v0.1.0.0 ¹ |
| Gitea | 3000/tcp | Pas d'alerte service — Gitea non détecté | ✔ v0.1.0.0 |
| Jellyfin | 8096/tcp | Pas d'alerte service — Jellyfin non détecté | ✔ v0.1.0.0 |
| Home Assistant | 8123/tcp | Pas d'alerte service — HASS non détecté | ✔ v0.1.0.0 |
| Cockpit | 9090/tcp | Pas d'alerte service — Cockpit non détecté | ✔ v0.1.0.0 |

> Pour tous les cas ci-dessus : le port n'a pas de listener actif — aucune ALERTE dans ANALYSE DES SERVICES RÉSEAU.
> Vérification croisée DDNS : aucun de ces ports ne doit apparaître dans la liste exposée DDNS (aucun listener actif — correction v0.1.0).

> ¹ WireGuard était déjà installé (mais inactif) sur la VM de test. Le chemin « non installé » reste non testé — comportement confirmé : service INACTIVE avec une règle UFW ouverte → INFO uniquement, pas d'ALERTE, pas de déduction.

> ² Mosquitto était installé et ACTIF sur la VM de test (ne correspond pas au scénario C6 « non installé »). Le test a révélé un bug : les ports du registre non en écoute (8883/tcp) déclenchaient incorrectement `Exposure.NO_RULE` → panorama ✖. Corrigé en beta (commit `67743ca`) : `Exposure.NOT_LISTENING` pour les ports du registre non en écoute → panorama ✔.

> **Déjà validé :** MySQL / MariaDB (3306) → C2

---

### C7 — CUPS exposé (service à faible risque, souvent pré-installé sur desktop Linux)

CUPS (serveur d'impression) écoute sur `127.0.0.1:631` par défaut. Ce test vérifie le comportement quand CUPS est actif et une règle UFW existe.

```bash
# CUPS est souvent pré-installé sur Linux Mint
sudo ufw allow 631
sudo bob
```

| Attendu | Résultat |
|---------|----------|
| `ℹ [INFO]` Port 631/tcp — lié uniquement sur localhost — la règle UFW n'a aucun effet | ✔ v0.1.0.0 |
| Pas d'ALERTE, pas de déduction de score (binding loopback) | ✔ v0.1.0.0 |
| Panorama : CUPS `✔` (règle existe, loopback → INFO) | ✔ v0.1.0.0 |

> Si CUPS écoute sur `0.0.0.0` : `⚠ [AVERTISSEMENT]` Port 631/tcp — ouvert à internet (risque faible, nature=improvement).

---

## Catégorie D — Cohérence IPv6

### D1 — Règles IPv4 présentes, aucun équivalent IPv6 (avertissement attendu)

```bash
# Depuis la baseline : 22/tcp et 80 sont présents, aucune règle (v6)
sudo ufw status numbered
```

> **Note :** Certaines distributions (ou VMs avec `IPV6=no` dans `/etc/default/ufw`) n'ajoutent pas de règles IPv6. Si toutes les règles sont déjà couplées (IPv4 + IPv6), utiliser `sudo ufw --force reset` et re-ajouter uniquement les règles IPv4.

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp   # Ne pas laisser UFW créer des règles (v6) — requiert IPV6=no
sudo ufw enable
```

| Attendu | Résultat |
|----------|----------|
| `⚠ [AVERTISSEMENT]` Règles IPv6 manquantes — seules des règles IPv4 présentes | ✔ v0.1.0 live (VM IPV6=no) |
| Déduction score `-1` | ✔ v0.1.0 live |
| Test direct | ✔ v0.1.0 |

---

### D2 — Règles IPv4 et IPv6 toutes deux présentes (pas d'avertissement)

```bash
# Baseline avec IPV6=yes (défaut) : 22/tcp et 22/tcp (v6) présents
sudo bob
```

| Attendu | Résultat |
|----------|----------|
| `✔ [OK]` Règles IPv4 et IPv6 toutes deux présentes | ✔ v0.1.0 live (IPV6=yes, test A1) |
| Aucune déduction | ✔ v0.1.0 live |
| Test direct | ✔ v0.1.0 |

---

## Catégorie E — Ports loopback uniquement 

### C8 — SSH restreint au LAN (chemin OPEN_LOCAL)

```bash
sudo ufw delete allow 22/tcp
sudo ufw allow from 192.168.1.0/24 to any port 22 proto tcp
sudo bob
```

| Attendu | Résultat |
|---------|----------|
| `⚠ [AVERTISSEMENT]` Port 22/tcp — restreint au réseau local par règle UFW | ✔ v0.1.0 |
| Pas de déduction score (OPEN_LOCAL ≠ OPEN_WORLD) | ✔ v0.1.0 |
| Panorama : SSH `✔` (restriction LAN = config correcte) | ✔ v0.1.0 |
| DDNS : `ℹ` Port 22/tcp restreint au réseau local (pas d'ALERTE) | ✔ v0.1.0 |
| Contexte risque CRITIQUE toujours affiché | ✔ v0.1.0 |

> **Nettoyage :** `sudo ufw delete allow from 192.168.1.0/24 to any port 22 proto tcp && sudo ufw allow 22/tcp`

---



### E1 — Port écoutant sur localhost uniquement, sans règle UFW — INFO pas ALERTE

```bash
# Tout processus lié exclusivement à 127.0.0.1 sans règle UFW
# Redis par défaut : bind 127.0.0.1 — aucune règle UFW nécessaire
sudo bob
```

| Attendu | Résultat |
|----------|----------|
| `ℹ [INFO]` Port 6379/tcp — lié uniquement à localhost — aucune règle UFW requise (couvert par refus par défaut) | ✔ v0.1.0.0 |
| Pas d'ALERTE, pas de déduction de score | ✔ v0.1.0.0 |
| Panorama Redis ✔ | ✔ v0.1.0.0 |
| Message utilise la clé locale `services.exposure.loopback_no_rule` (ajoutée avec le fix `Exposure.LOOPBACK_NO_RULE`) | ✔ v0.1.0.0 |

> **Note :** Le message attendu initialement référençait `ports.uncovered_local`. En pratique, Redis sur loopback sans règle UFW est traité par le chemin services (`Exposure.LOOPBACK_NO_RULE`), pas le chemin ports. La clé `ports.uncovered_local` s'applique aux ports de processus non couverts par le registre de services.

---

## Observations supplémentaires

### Obs — Avahi affiche ✖ au panorama malgré message INFO (v0.1.0)

Avahi écoute sur `0.0.0.0:5353/udp` (multicast mDNS). Aucune règle UFW pour 5353 → `Exposure.NO_RULE` → panorama ✖. Le check service émet correctement `ℹ [INFO]` "couvert par la politique deny par défaut", mais le symbole panorama est déterminé par la valeur enum `NO_RULE` indépendamment de la sévérité INFO.

**Cause racine :** `NO_RULE` sur un port non-loopback, non exposé publiquement (multicast/LAN uniquement en pratique) est traité identiquement à `NO_RULE` sur un port réellement exposé. Un fix futur pourrait introduire `Exposure.NO_RULE_MULTICAST` ou un mécanisme plus large pour distinguer les `NO_RULE` à portée locale des `NO_RULE` réellement exposés.

**Impact :** cosmétique uniquement — pas de fausse ALERTE, pas de déduction de score.

---



### Obs — DDNS ne détecte pas règles sans-protocole (corrigé)

Avec `80 ALLOW IN Anywhere` (pas `/tcp`), la vérification croisée DDNS n'affichait précédemment rien pour le port 80.

**Cause racine corrigée :** `_find_open_ports()` gère maintenant les règles ports nus — ajoute `PORT/tcp` et `PORT/udp` à la liste des ports ouverts. (commit `e01b24b`)

**Validé (v0.1.0) :** Règle nue `80 ALLOW` avec Nginx écoutant sur `0.0.0.0:80` → DDNS liste correctement `→ 80/tcp` uniquement (`80/udp` filtré — aucun listener UDP sur le port 80).

---

### Obs — Faux positifs DDNS : ports système et règles orphelines 

```bash
sudo ufw allow 53
sudo ufw allow 3306
sudo ufw allow 6379
# Redis sur 127.0.0.1 uniquement, MySQL non installé
```

| Attendu | Résultat |
|----------|----------|
| DDNS : `53/tcp`, `53/udp` absents (filtre ports système) | ✔ v0.1.0.0 |
| DDNS : `3306/tcp`, `3306/udp` absents (aucun listener actif) | ✔ v0.1.0.0 |
| DDNS : `6379/tcp`, `6379/udp` absents (loopback uniquement / pas de listener UDP) | ✔ v0.1.0.0 |

**Cause racine corrigée  :** Ajout de la constante `_DDNS_SYSTEM_PORTS` (53, 67, 68, 546, 547, 5353) et vérification croisée `active_ports` dans `_find_open_ports()`. Seuls les ports avec un listener non-loopback réel dans la sortie `ss` sont inclus dans la liste d'exposition DDNS. (commit `64311be`)

---

### Obs — UFW permet règles wildcard après règles spécifiques sans erreur

```
Anywhere/tcp    ALLOW IN    Anywhere/tcp
22/tcp          ALLOW IN    Anywhere
```

UFW n'avertit pas que `Anywhere/tcp` rend `22/tcp` redondant. bob correctement signale le wildcard.

---

## Note B1 — doublons exacts via manipulation fichiers

Pour tester doublons exacts que CLI UFW prévient, règles peuvent être injectées directement :

```bash
sudo cp /etc/ufw/user.rules /etc/ufw/user.rules.bak
# Manuellement dupliquer ligne règle dans user.rules
sudo ufw reload
sudo bob
# Nettoyage :
sudo cp /etc/ufw/user.rules.bak /etc/ufw/user.rules
sudo ufw reload
```

Pas encore testé — priorité pratique basse car CLI UFW le prévient.

---

© 2026 Cédric Clauzel
