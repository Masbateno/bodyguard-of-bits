*[Read in English](DISTRO_MATRIX.md)*

# BOB — Matrice des particularités des distributions

Un catalogue, mesuré sur le terrain, des particularités des distributions qui
comptent pour les vérifications de BOB : système d'init, emplacement des fichiers
de configuration, gestionnaire de paquets, pare-feu, cadre MAC, outil d'élévation
de privilèges, chemin du chargeur d'amorçage, et d'autres — avec, pour chaque
ligne, **si BOB la gère aujourd'hui** et un renvoi vers la lacune quand ce n'est
pas le cas.

Il sert à ne pas redécouvrir la même particularité sur la machine suivante, et à
concevoir les vérifications multi-distributions délibérément, plutôt que Debian
par défaut.

## Provenance

Tout ce qui figure ici est **mesuré sur de vraies machines**, pas déduit. Les
lignes ci-dessous viennent de huit vrais hôtes testés sur le terrain (plus des VM
d'appoint) :

| Distribution | Version | Arch. / libc | Python | Init |
|--------|---------|-------------|--------|------|
| Debian | 13 (trixie) | x86-64 / glibc | 3.13.5 | systemd |
| Ubuntu Server | 26.04 LTS | x86-64 / glibc | 3.14.4 | systemd |
| Linux Mint | 22.3 (base Ubuntu noble) | x86-64 / glibc | 3.12.3 | systemd |
| Fedora | 44 Server | x86-64 / glibc | 3.14.3 | systemd |
| openSUSE Leap | 16.0 | x86-64 / glibc | 3.13.14 | systemd |
| Kali | Rolling | x86-64 / glibc | 3.13.12 | systemd |
| Alpine | 3.24 | x86-64 / **musl** | 3.14.7 | **OpenRC** / busybox-init |
| Raspberry Pi OS | trixie (Pi Zero W) | **armv6l** / glibc | 3.13.5 | systemd |

Ce qui n'a pas encore été vu sur du vrai matériel (Arch, *BSD) est signalé comme
non vérifié plutôt que deviné.

## Légende de couverture

- **✓** — BOB le gère correctement, **vérifié sur au moins une vraie machine**.
- **✓ (0.21.3)** — lacune comblée dans le code en 0.21.3, **gardée et testée par
  mutation**, puis **revérifiée sur le terrain, sur du vrai matériel**, le
  26 septembre 2026 (les sept ; la machine et l'oracle rejoué sont dans *Lacunes
  et leur résolution*).
- **⚠** — problème partiel ou cosmétique (verdict généralement juste, formulation
  ou cas limite à côté).
- **✗** — vraie lacune ; BOB se trompe ou ne voit rien ici. Chaque ✗/⚠ nomme le
  constat.

**Deux règles de tenue de ce fichier** (il existe pour empêcher la dérive même
de la documentation que 0.21.1 a corrigée, il se tient donc à la même exigence) :

1. Un **✓** doit avoir été vérifié sur au moins une vraie machine, ou être
   marqué explicitement comme non vérifié / testé seulement. Une ligne trouvée en
   lisant le code et pas encore vue sur une machine le dit.
2. Une particularité **non rencontrée** n'est jamais déduite parce qu'elle est
   « connue » pour une distribution. Les lignes des distributions non testées
   (Arch, *BSD) le disent.

**Convention ou état observé.** Une cellule « distribution → mécanisme » (par
exemple *Fedora → firewalld*) est la *convention* de la distribution ; une
propriété d'exécution (par exemple *firewalld actif*) est une *propriété de
l'hôte mesuré*. Les deux diffèrent : une Fedora peut livrer firewalld et l'avoir
arrêté, et une Kali peut avoir nftables/iptables disponibles sans aucun pare-feu
réellement actif. Là où la distinction compte, elle est signalée.

**État.** Les sections 1 à 10 ont été vérifiées avec BOB 0.21.3 et sont amendées
là où une version ultérieure a changé une ligne (l'amendement nomme sa version) ;
les sections de passes terrain qui suivent *Lacunes et leur résolution* consignent
0.22.0 → 0.25.0. Un ✓ ne vaut que pour la version qu'il nomme.

---

## 1. Init / gestionnaire de services

| Distribution | Gestionnaire | Commande d'état d'un service | `systemd-analyze` |
|--------|---------|-----------------------|-------------------|
| Debian, Ubuntu, Mint, Fedora, openSUSE, Kali, Pi OS | systemd | `systemctl is-active/is-enabled` | disponible |
| Alpine | **OpenRC** (busybox-init en PID 1) | `rc-service <svc> status`, `rc-status` | **absent** |

**État dans BOB :**
- **✓** La bannière nomme le gestionnaire (systemd / OpenRC …) ; sous OpenRC, les
  vérifications d'état par `systemd-analyze` et `systemctl` se dégradent
  honnêtement (« non disponible → ignoré ») au lieu de lire un service comme
  arrêté.
- **✓ (0.21.3)** Les commandes de correction dynamiques connaissaient déjà OpenRC
  par `service_restart_cmd()` ; les textes statiques d'explication et de détail
  SSH qui écrivaient en dur `systemctl restart ssh` nomment aussi désormais la
  forme `rc-service`. *Correction : les 27 indications statiques étendues
  (EN+FR) ; la garde `test_v0213_openrc_fix_wording.py` interdit toute chaîne
  `systemctl restart ssh` sans mention de `rc-service`.*
  **Preuve/oracle :** sur Alpine, `bob --explain ssh.permit_root_login` ne doit pas
  afficher un redémarrage propre à systemd.
  **Règle de conception :** la remédiation du cycle de vie des services fait
  abstraction du système d'init ; ne jamais émettre `systemctl` sans condition.

## 2. Emplacement de la configuration — `/etc` ou `/usr/etc`

La plupart des distributions gardent la configuration modifiable dans `/etc`.
**openSUSE Leap 16** livre les valeurs par défaut de l'éditeur sous
`/usr/etc/<fichier>`, avec `/etc/<fichier>` comme surcharge *facultative* (la
convention de configuration éditeur de systemd : `/etc` l'emporte quand il
existe, sinon `/usr/etc`).

| Fichier | Famille Debian / Fedora / Kali / Alpine / Pi | openSUSE Leap 16 |
|------|---------------------------------------------|------------------|
| `sshd_config` | `/etc/ssh/sshd_config` | **`/usr/etc/ssh/sshd_config`** (absent de `/etc`) |
| `login.defs` | `/etc/login.defs` | **`/usr/etc/login.defs`** |
| `sudoers` | `/etc/sudoers` | **`/usr/etc/sudoers`** (mode 444 ; `@includedir /etc/sudoers.d` **et** `/usr/etc/sudoers.d`) |

**État dans BOB :** avant 0.21.3, BOB ne lisait que les chemins `/etc` ; sur
openSUSE donc :
- **sshd_config** — `/etc/ssh/sshd_config` est absent : BOB ne suivait jamais
  l'`Include /etc/ssh/sshd_config.d/*.conf` déclaré dans le fichier de `/usr/etc`
  et **rapportait les valeurs compilées d'OpenSSH pour chaque constat SSH tiré de
  la configuration** ; un vrai `PermitRootLogin yes` était masqué en « ✔ root
  login restricted ». *(MOYENNE-HAUTE — c'était la lacune la plus grave ; les clés
  d'hôte, lues par un glob séparé, ont toujours été réelles.)*
- **login.defs** — rapportait la valeur par défaut `PASS_MAX_DAYS 99999`
  (juste ici par coïncidence ; aurait mal rapporté une politique `/usr/etc` plus
  stricte). *(BASSE.)*
- **sudoers** — fichier principal non lu, mais `/etc/sudoers.d` **était** lu (un
  `NOPASSWD:ALL` y est repéré) ; seules les règles écrites directement dans
  `/usr/etc/sudoers[.d]` échappaient. *(BASSE.)*

- **✓ (0.21.3)** BOB résout désormais `/etc/<f>` d'abord, puis se rabat sur
  `/usr/etc/<f>` (`sshd_config`, `login.defs`, `sudoers` + les deux dossiers
  `sudoers.d`). Gardes `test_v0213_sshd_config_usr_etc_fallback.py`,
  `test_v0213_usr_etc_login_defs_sudoers.py` ; mutations
  `ssh/usr-etc-sshd-config-not-read`, `password_policy/login-defs-usr-etc-not-read`,
  `file_perms/sudoers-usr-etc-vendor-not-read`.
  **Preuve/oracle (vérifiée sur le terrain le 26 septembre 2026 sur openSUSE
  Leap 16) :** un `PermitRootLogin yes` forgé (`sshd -T` = yes) → ALERT ; un
  `NOPASSWD` sous `/usr/etc/sudoers.d` → repéré.
  **Règle de conception :** pour une configuration qu'une distribution peut livrer
  sous `/usr/etc`, résoudre `/etc/<f>` puis `/usr/etc/<f>` (précédence de la
  configuration éditeur de systemd) ; préférer la vue *effective* du service
  (`sshd -T`) quand c'est possible.
- **✓** Là où `/etc/ssh/sshd_config` existe (toutes les autres distributions),
  l'analyseur a toujours été juste — un `PermitRootLogin yes` forgé sur Alpine est
  détecté comme ALERT. C'est ce qui a isolé le défaut à l'emplacement `/usr/etc`.

## 3. Gestionnaire de paquets et mises à jour

| Distribution | Gestionnaire | Canal de sécurité | Requête de mises à jour de BOB |
|--------|---------|------------------|-------------------|
| Debian, Ubuntu, Mint, Pi OS | apt | suite `*-security` (debian-/noble-/jammy-security) | `apt-get -s dist-upgrade` (repli `apt list --upgradable`), classement par suite |
| Kali | apt (**rolling**) | **aucun** (pas de suite `-security`) | mises à jour en attente comptées, « pas de canal de sécurité pour classer » |
| Fedora | dnf | oui | `dnf updateinfo --security` + `check-update` |
| openSUSE | zypper | oui | `zypper list-patches --category security` + `list-updates` |
| Alpine | **apk** | **aucun** | `apk version -l '<'` (tout ce qui attend = ordinaire) |
| Arch *(non vérifié)* | pacman | **aucun** | `pacman -Qu` (tout ce qui attend = ordinaire) |

**État dans BOB :**
- **✓** Les **quatre gestionnaires testés sur le terrain** (apt / dnf / zypper /
  apk) sont gérés et vérifiés sur de vraies machines ; **pacman est implémenté mais
  non vérifié** (Arch n'a jamais été testée sur le terrain — voir la règle de
  provenance). Le cas « pas de canal de sécurité » (Kali/Alpine, et pacman par
  construction) est explicite — BOB ne lit pas « 0 mise à jour de sécurité en
  attente » comme « sûr ».
- **✓** Correspondance des paquets de microcode par gestionnaire : apt
  `amd64-microcode`, dnf `amd-ucode-firmware`, **zypper `ucode-amd` /
  `ucode-intel`** (ajouté en v0.20.4), apk/pacman standard.

## 4. Pare-feu

La colonne donne la *convention* de la distribution (frontal par défaut) ; l'état
*observé* sur l'hôte testé est dans la dernière colonne quand il diffère.

| Distribution | Frontal par défaut | Prise en charge par BOB | Observé sur l'hôte testé |
|--------|-------------------|-------------|-------------------------|
| Ubuntu, Mint, Debian, Pi OS | ufw / nftables | **✓** ufw actif↔inactif, prise en compte de la v6 | ufw inactif |
| Fedora, openSUSE | firewalld | **✓** crédité par zone (v0.20.2) ; règles riches et redirections de ports affichées (v0.20.4) ; jugé par les zones des interfaces, les politiques, les sources et la famille d'adresses depuis 0.24.3 (voir les passes terrain 0.24.2 / 0.24.3) | firewalld actif |
| Kali | nftables (pas d'ufw) | **✓** couche nft/iptables sous-jacente examinée | aucun pare-feu actif |
| Alpine | **aucun par défaut** (awall disponible) | **✓** « pas de pare-feu / non protégé » honnête, plafonné comme un UFW inactif depuis 0.26.0 ; **✓** awall nommé comme frontal avec ses politiques activées, et « installé, aucune politique activée » dit comme tel (0.26.0, voir la passe terrain Alpine 0.26.0) | pas de pare-feu ; awall mesuré actif puis au repos |

**État dans BOB :**
- **✓ (0.21.3)** Un firewalld **installé mais arrêté** affichait « firewalld: not
  installed » dans la bannière — `firewall-cmd --version` a besoin du démon
  (firewalld 2.1.2 sort en erreur quand il est arrêté), la sonde de version
  revenait donc vide. La présence est désormais détectée par le binaire client
  (`shutil.which`) et la bannière lit **« installed (inactive) »** quand la version
  est inobtenable mais que le binaire est là. Garde
  `test_v0213_firewalld_banner_presence.py`, mutation
  `sysinfo/firewalld-stopped-reads-not-installed`. *(Le verdict de score —
  ALERT/non protégé — a toujours été juste ; la ligne de présence de la bannière
  était la partie fausse trouvée alors. 0.25.1 a trouvé fausse aussi la
  formulation de l'alerte elle-même — point suivant.)*
  **Preuve/oracle (vérifiée sur le terrain le 26 septembre 2026 sur openSUSE
  Leap 16 et Fedora 44) :** `systemctl stop firewalld` → la bannière lit
  « installed (inactive) », pas « not installed ».
- **✓ (0.25.1)** Le même firewalld arrêté, dans l'alerte elle-même : le message
  disait « neither UFW nor firewalld is installed », la correction commençait par
  `zypper install firewalld`, et le constat nftables disait de charger
  `/etc/nftables.conf`, qu'openSUSE Leap 16 n'a pas. L'alerte dit maintenant que
  firewalld est installé mais ne tourne pas, et les deux constats portent la
  commande firewalld sans l'étape d'installation ; clé, niveau et score
  inchangés (8 avant et après sur l'hôte de test). Garde
  `test_v0251_firewalld_stopped.py`, mutations `firewalld-stopped/*` (3).

## 5. Cadre MAC (LSM)

| Distribution | MAC | Remarques |
|--------|-----|-------|
| Debian, Ubuntu, Mint, Kali | AppArmor | Kali livre **0 profil** (cadre actif, rien d'appliqué) |
| Fedora | SELinux | enforcing par défaut |
| **openSUSE Leap 16** | **SELinux** | enforcing (Leap 16 est passée d'AppArmor à SELinux, mais le noyau a toujours AppArmor **compilé mais éteint**) |
| Alpine | **aucun** par défaut | AppArmor compilé mais pas activé (absent de `CONFIG_LSM`) ; pas d'espace utilisateur SELinux. `apparmor=1 security=apparmor` l'allume ; le service OpenRC `apparmor` charge les profils |
| Pi OS | AppArmor **compilé, éteint au démarrage** | demande `apparmor=1 security=apparmor` sur la ligne de commande du noyau |

**État dans BOB :**
- **✓** AppArmor enforcing / complain / 0 profil (lu dans le securityfs du noyau,
  pas par `aa-status` qui sort en code 2), SELinux enforcing, et « pas de MAC »
  sont tous lus correctement.
- **✓ (0.21.3)** Ordre des branches de `mac_policy` : sur un **noyau à la SUSE
  (AppArmor compilé et éteint) où SELinux est le vrai MAC**, un SELinux
  **Permissive** (ou Disabled) tombait d'abord dans la branche
  `apparmor_off_in_kernel` et proposait `apparmor=1` au lieu de `setenforce 1`.
  Les branches AppArmor éteint / inactif s'effacent désormais quand SELinux est le
  MAC installé, et un SELinux permissif ou désactivé atteint son propre verdict.
  Garde `test_v0213_mac_policy_selinux_precedence.py`, mutation
  `mac_policy/apparmor-off-steals-selinux-permissive`. *(MOYENNE. SELinux
  enforcing court-circuite en tête, seul le cas non enforcing a donc changé ;
  l'avertissement AppArmor éteint, identique sur Alpine, reste **juste** — Alpine
  n'a vraiment ni MAC ni SELinux.)*
  **Preuve/oracle (vérifiée sur le terrain le 26 septembre 2026 sur openSUSE
  Leap 16 et Fedora 44) :** `setenforce 0` → le verdict SELinux permissif
  (`setenforce 1`), pas « activer AppArmor ».
  **Règle de conception :** quand une distribution livre SELinux comme MAC, un
  AppArmor compilé et éteint est voulu, ce n'est pas un constat ; l'état de
  SELinux fait le verdict.
- **✓ (0.25.1)** AppArmor actif dans le noyau, fichiers de profils dans
  `/etc/apparmor.d`, aucun chargé parce que le service `apparmor` ne tourne pas :
  BOB demandait les paquets de profils (déjà installés) et ne nommait aucun paquet
  apk. Il compte désormais les fichiers de profils et, quand le service n'est pas
  actif, affiche la commande qui le démarre (`rc-update add apparmor boot &&
  rc-service apparmor start` sous OpenRC, `systemctl enable --now apparmor` sous
  systemd) ; sans aucun fichier de profil, il demande toujours les paquets, et
  nomme `apparmor-profiles` pour apk. Garde
  `test_v0251_apparmor_profiles_not_loaded.py`, mutations
  `mac_policy/unloaded-profiles-read-as-missing` et
  `packages/apk-apparmor-profiles-unknown`. Vérifié sur le terrain sur Alpine 3.24
  (plus bas).

## 6. Élévation de privilèges — sudo ou doas

| Distribution | Outil | Configuration | Droit sans mot de passe |
|--------|------|--------|--------------------|
| Debian, Ubuntu, Mint, Fedora, openSUSE, Kali, Pi OS | sudo | `/etc/sudoers`, `/etc/sudoers.d/` | `NOPASSWD:ALL` |
| **Alpine** (à la BSD) | **doas** | **`/etc/doas.conf`** | **`permit nopass`** |

**État dans BOB :**
- **✓** sudo : `/etc/sudoers` + `/etc/sudoers.d`, `NOPASSWD:ALL` et droits latents
  donnés à un groupe vide signalés.
- **✓ (0.21.3)** **doas est désormais audité.** `/etc/doas.conf` est analysé : un
  `permit nopass` sans clause `cmd` est un root sans mot de passe et sans
  restriction (WARN −2, l'équivalent de `NOPASSWD:ALL`), un droit limité par `cmd`
  est INFO, un `deny` ne donne jamais rien, et un fichier FIFO ou refusé se lit
  comme illisible (jamais un blocage). `--explain file_perms.doas_nopass_all`
  dédié. Garde `test_v0213_doas_audit.py`, mutation
  `file_perms/doas-nopass-not-flagged`.
  **Preuve/oracle (vérifiée sur le terrain le 26 septembre 2026 sur Alpine 3.24) :**
  un `permit nopass baduser as root` forgé dans `/etc/doas.conf` → WARN.
  **Règle de conception :** la détection de l'élévation de privilèges fait
  abstraction de l'outil (sudo *et* doas), ne suppose jamais sudo.
- **✓ (0.25.0)** Les commandes affichées utilisent `doas` là où il n'y a pas de
  `sudo` (17 commandes sur 17 sur Alpine 3.24 ; `bob/_privilege.py`, appliqué dans
  `CheckResult.add_finding`). L'arbre de travail 0.25.1 applique le même mot aux
  textes de `--explain` (gardé ; pas encore testé sur le terrain).
- **✓ (0.25.1, vérifié sur le terrain sur Alpine 3.24 le 17 octobre 2026)** BOB ne
  trouvait le dossier personnel de l'utilisateur appelant que par le `SUDO_USER`
  de sudo : lancé par `doas`, ses réglages, sa liste d'exclusions, sa référence et
  son historique allaient dans `/root/.config/bob`, et `--install-completion`
  sautait le lien `/usr/local/bin/bob`. Il lit désormais aussi `DOAS_USER`, que
  posent le doas d'OpenBSD et OpenDoas (`sysinfo.invoking_user_name` ; garde
  `test_v0251_doas_invoking_user.py`, mutation `sysinfo/doas-user-ignored`).
  **Preuve/oracle (rejouée sur Alpine 3.24) :** `doas env` porte
  `DOAS_USER=<opérateur>` et `HOME=/root` ; `doas ~/.local/bin/bob --ignore
  ssh.password_auth` → la clé arrive dans le `~/.config/bob/ignore.yml` de
  l'opérateur (qui en est propriétaire), pas dans celui de root ;
  `doas ~/.local/bin/bob --install-completion` → `/usr/local/bin/bob` créé ; un
  audit complet par doas écrit l'historique, la référence et la récurrence dans le
  `~/.config/bob` de l'opérateur et nomme l'opérateur dans la bannière, tandis que
  les fichiers de root restent intacts.
- **✓ (0.21.3)** Référence SUID : `doas` (le remplaçant SUID standard de sudo) et
  `/bin/bbsuid` (busybox-suid) sont désormais dans l'ensemble des SUID connus
  sûrs, et ne sont plus signalés « inattendus » sur Alpine. Garde
  `test_v0213_suid_doas_bbsuid.py`, mutation `suid/doas-flagged-unexpected`.
  *(BASSE.)*

## 7. Chargeur d'amorçage / GRUB

| Distribution | Chemin de grub.cfg | Remarques |
|--------|---------------|-------|
| Debian, Ubuntu, Mint, Kali, Alpine | `/boot/grub/grub.cfg` | |
| Fedora, openSUSE | `/boot/grub2/grub.cfg` | la famille RPM utilise `grub2` |
| Raspberry Pi | *(aucun)* | chargeur Broadcom — pas de GRUB |

**État dans BOB :** **✓** `/boot/grub` et `/boot/grub2` sont trouvés tous les
deux ; l'absence de GRUB sur le Pi ne donne pas de faux avertissement (le
chargeur est dans le micrologiciel).

## 8. Logo de la distribution dans la bannière (emoji)

🔴 Debian · 🟠 Ubuntu · 🌿 Linux Mint · 🔵 Fedora · 🦎 openSUSE · 🐉 Kali ·
🗻 Alpine · 🍓 Raspberry Pi · 🐧 tout ce qui n'est pas reconnu. Chacun est un seul
point de code East-Asian-Wide, pour que le cadre de la bannière reste aligné.

## 9. Autres particularités mesurées

- **Alpine est livrée minimale :** pas de `bash`, pas de `python3` par défaut
  (`apk add` des deux). BOB lui-même est du Python pur (0 dépendance hors
  bibliothèque standard), il n'a donc besoin que de `python3` ; les bancs de test
  qui supposent `#!/bin/bash` échouent en silence.
- **kexec :** Alpine le verrouille par défaut (`kexec_load_disabled=1`) ; la
  plupart des autres non — INFO, pas un verdict.
- **Raspberry Pi :** cloud-init ou l'outil d'écriture d'image peuvent laisser des
  identifiants de provisionnement sur la partition de démarrage ; le démon ssh
  peut apparaître comme `sshd-session`. L'ARM `armv6l` (Pi Zero) est vraiment
  lent — voir la note de performance plus bas.
- **`/etc/os-release`** est partout l'identifiant fiable de la distribution ; le
  nom d'hôte ne l'est pas (une machine réinstallée ou clonée garde un nom hérité —
  plusieurs machines de test lisaient `debiantest` quel que soit le système
  réellement installé).
- **Debian démarre un pare-feu dès l'installation :** `apt-get install firewalld`
  sur Debian 13 (firewalld 2.3.1) l'active et le démarre dans la même
  transaction — mesuré le 24 octobre 2026, `systemctl is-active firewalld` lisait
  `active` au retour de l'installation. Un retour arrière armé *après*
  l'installation arrive trop tard. L'armer d'abord (`systemd-run --on-active=…
  /bin/sh -c "nft flush ruleset; systemctl stop firewalld; nft flush ruleset"`, le
  noyau rouvert avant l'arrêt de l'outil, l'outil jamais redémarré). La zone par
  défaut `public` a gardé SSH cette fois-là ; un hôte dont la zone par défaut ne le
  garde pas aurait été coupé.
- **Un hôte dont UFW est à `IPV6=no` ne peut pas sonder en IPv6 :** ufw-init laisse
  la chaîne OUTPUT IPv6 à DROP, et les sondes IPv6 de l'hôte de développement
  Mint vers un pair expirent quoi que le pair autorise (mesuré le 24 octobre 2026 :
  le port 22, ouvert sur le pair, a expiré). Sonder depuis l'hôte mesuré lui-même,
  par un espace de noms réseau sur une paire veth — firewalld met une interface à
  laquelle il n'a pas de zone dans la zone par défaut, et les paquets de l'espace
  de noms rencontrent donc le même filtrage que ceux du réseau local.

## 10. Note de performance (pas une particularité de distribution, mais elle mord les tests terrain)

Un BOB lent, c'est presque toujours une **famine extérieure de CPU ou de disque,
pas BOB** : un serveur chargé (mesuré : Wekan/mongod sur une machine à 4 cœurs,
charge 6–8) fait durer 80 à 120 s un audit normal d'environ 10 s. Un **vrai blocage
n'a pas de fin** ; une lenteur se termine. Quand une exécution semble figée,
réfuter le blocage par : (1) la charge d'`uptime` comparée à `nproc`, (2) un audit
propre sous un délai généreux, (3) des sondes FIFO par vérification avec un délai
bien au-dessus de la durée d'une seule vérification — ne jamais conclure à un
« blocage » d'après le délai d'un audit entier sur un hôte occupé.

## Lacunes et leur résolution

Ce ne sont pas huit défauts indépendants. Ils tombent dans quelques classes, et
les deux plus graves partagent une même cause — *BOB connaissait le contrôle de
sécurité mais pas le mécanisme que la distribution utilise vraiment* :

```
Résolution du mécanisme selon la distribution   Référence selon la distribution
├── emplacement de la config SSH (/usr/etc)      └── SUID attendus (doas/bbsuid)
├── outil d'élévation de privilèges (doas)
├── emplacement des fichiers (login.defs/sudoers)    Pure formulation
└── remédiation du gestionnaire de services      └── indications pare-feu / systemctl génériques
```

**Résolues en 0.21.3** (toutes gardées et testées par mutation, et — au
26 septembre 2026 — **toutes revérifiées sur le terrain, sur du vrai matériel** ;
aucune lacune n'est seulement testée). La colonne **Terrain** nomme la machine et
l'oracle rejoué.

| # | Lacune | Grav. | § | Revérifiée sur le terrain | Garde / mutation |
|---|-----|------|---|-------------------|------------------|
| 1 | Audit SSH aveugle sur `/usr/etc` (rapportait les valeurs par défaut d'OpenSSH) | MOYENNE-HAUTE | §2 | **✓ openSUSE Leap 16** (`PermitRootLogin yes` forgé, sshd -T=yes → ALERT) ; non-régression `/etc` ✓ Alpine+Pi | `test_v0213_sshd_config_usr_etc_fallback` · `ssh/usr-etc-sshd-config-not-read` |
| 2 | `/etc/doas.conf` non audité (doas sans mot de passe invisible) | MOYENNE | §6 | **✓ Alpine 3.24** (`permit nopass` forgé → WARN ; polarités complet/limité/deny/persist + FIFO + hostile) | `test_v0213_doas_audit` · `file_perms/doas-nopass-not-flagged` |
| 3 | `mac_policy` mal ordonné entre SELinux permissif et AppArmor éteint | MOYENNE | §5 | **✓ openSUSE Leap 16** (`setenforce 0` → « SELinux permissive → setenforce 1 », pas AppArmor) ; côté sans SELinux ✓ Pi | `test_v0213_mac_policy_selinux_precedence` · `mac_policy/apparmor-off-steals-selinux-permissive` |
| 4 | `login.defs` / `sudoers` de `/usr/etc` non lus | BASSE | §2 | **✓ openSUSE Leap 16** (valeur de `/usr/etc/login.defs` lue — le constat 99999 disparaît à 42 ; NOPASSWD de `/usr/etc/sudoers.d` repéré) | `test_v0213_usr_etc_login_defs_sudoers` · 2 mutations |
| 5 | firewalld « not installed » quand il est seulement arrêté | BASSE | §4 | **✓ openSUSE Leap 16** (`systemctl stop firewalld` → bannière « installed (inactive) ») | `test_v0213_firewalld_banner_presence` · `sysinfo/firewalld-stopped-reads-not-installed` |
| 6 | doas / bbsuid signalés « SUID inattendu » | BASSE | §6 | **✓ Alpine 3.24** (« All SUID known-safe (2 SUID) ») | `test_v0213_suid_doas_bbsuid` · `suid/doas-flagged-unexpected` |
| 7 | formulation des corrections : `systemctl` ou `rc-service` d'OpenRC | BASSE | §1 | **✓ Alpine 3.24** (`--explain` affiche rc-service) | `test_v0213_openrc_fix_wording` · `locale/ssh-restart-hint-systemd-only` |

*Passe terrain Alpine 3.24 (0.21.3, 26 septembre 2026) : référence propre (0.21.3,
OpenRC, 0 sentinelle). Analyseur doas vérifié sur les quatre cas — `permit nopass`
complet → WARN −2, limité par `cmd` → INFO, `deny` et `permit persist` → ignorés ;
son nouveau chemin de lecture résiste aux FIFO (mkfifo `/etc/doas.conf` → pas de
blocage) et se ferme sur un lien symbolique pendant. SUID : « All SUID known-safe
(2 SUID) ». Indication rc-service présente. firewalld absent lit toujours « not
installed » (pas de faux « installed (inactive) »). sshd en FIFO sans blocage et un
`PermitRootLogin yes` forgé → ALERT confirment que la restructuration de la sonde
ssh n'a pas fait régresser la détection dans `/etc`. **Audit A/B 0.21.2 ↔ 0.21.3
(normalisé) : la seule différence de fond est la correction SUID voulue (2
inattendus → connus sûrs, Durcissement système 6→7) ; tout le reste est le compteur
de déduplication décalé du constat retiré — aucune régression non voulue.***

*Passe terrain Raspberry Pi OS (0.21.3, 26 septembre 2026, Pi Zero W armv6l) : un
hôte à la Debian sans **aucune** des conditions corrigées (pas de doas, pas de
`/usr/etc`, pas de SELinux, pas de firewalld) — le banc de non-régression le plus
propre. Un A/B JSON 0.21.2 ↔ 0.21.3 est **identique** : même score global (6),
mêmes scores par domaine, même ensemble de clés de constats (∅ ajouté, ∅ retiré).
Régressions confirmées sur ARM : `sshd_config` en FIFO sans blocage ;
`PermitRootLogin yes` forgé → ALERT (restructuration de la sonde ssh intacte) ;
`mac_policy` émet toujours `apparmor_off_in_kernel` (la garde
`not selinux_installed` n'a pas cassé un hôte sans SELinux) ; analyseur doas
portable (`permit nopass` forgé → WARN aussi sur ARM/Debian). 0.21.3 ne change donc
rien sur un hôte sans les conditions corrigées — prouvé sur deux vrais hôtes
(Alpine + Pi).*

*Passe terrain openSUSE Leap 16 (0.21.3, 26 septembre 2026, réelle, SELinux
enforcing + firewalld actif, `/etc/ssh/sshd_config` absent → `/usr/etc`) : les
quatre lacunes openSUSE revérifiées sur le matériel. **N° 1** — `PermitRootLogin
yes` forgé (fichier d'appoint, sshd -T=yes) → ✖ ALERT (0.21.2 lisait les valeurs
par défaut d'OpenSSH et le manquait). **N° 3** — `setenforce 0` → « SELinux is in
permissive mode → setenforce 1 », pas le faux « activer AppArmor » ; `setenforce 1`
rétabli. **N° 4** — `PASS_MAX_DAYS 42` ajouté à `/usr/etc/login.defs` → le constat
« not enforced (99999) » disparaît (BOB lit la valeur de l'éditeur, pas la valeur
par défaut d'un `/etc` absent) ; un NOPASSWD:ALL dans `/usr/etc/sudoers.d` →
repéré. **N° 5** — `systemctl stop firewalld` → bannière « firewalld: installed
(inactive) » ; redémarré. Machine entièrement rétablie (Enforcing, firewalld actif,
tous les forgeages retirés). **Avec cela, les sept corrections de 0.21.3 sont
vérifiées sur le terrain, sur du vrai matériel (Alpine + Pi + openSUSE) — il ne
reste aucune ligne seulement testée.***

*Passe terrain Linux Mint 22.3 (0.21.3, 26 septembre 2026, réelle, base Ubuntu
noble) : un deuxième banc de non-régression à la Debian, et un contexte nouveau —
**AppArmor actif avec des profils appliqués** (25 enforce, 6 complain), où la
correction de `mac_policy` ne doit *pas* changer le verdict (branche 3, non touchée
par la garde `not selinux_installed`). Confirmé : `mac_policy` lit « AppArmor
enforcing — 25 enforce, 6 complain », inchangé. A/B JSON 0.21.2 ↔ 0.21.3
(`--profile server`) **identique** (score 5, mêmes domaines, mêmes clés de
constats). Régressions et portabilité toutes au vert : firewalld absent → « not
installed » ; sshd en FIFO sans blocage ; `PermitRootLogin yes` forgé → ALERT ;
analyseur doas portable (`permit nopass` forgé → WARN) ; NOPASSWD de
`/etc/sudoers.d` repéré ; SUID tous connus sûrs (18 SUID). Non-régression désormais
prouvée sur trois vrais hôtes à la Debian (Pi + Mint + l'A/B d'Alpine). Matrice
complète de la ligne de commande propre sur la Mint (codes de sortie de
`--version`/`--help`/`--explain` valide et invalide/`--check`/`--min-level`/
`--target`/`--badflag`/`--profile bogus`/`--lang zz` ; 0 traceback), et le nouveau
`--explain file_perms.doas_nopass_all` rend titre/pourquoi/comment/CIS dans les
deux langues, apparaît dans `--explain list`, et le JSON reste valide.*

*Passe terrain Ubuntu Server 26.04 (0.21.3, 26 septembre 2026, réelle, très
chargée — php/node/Wekan, charge 6–9 sur 4 cœurs) : un troisième banc de
non-régression à la Debian et une épreuve de **discipline de performance**. A/B
JSON 0.21.2 ↔ 0.21.3 (`--profile server`) **identique** (score 6, mêmes domaines,
mêmes clés de constats). La machine chargée a fait durer **195 s** la sonde sshd en
FIFO — elle s'est quand même terminée (pas de blocage) ; avec un délai naïf de
40 s, elle se serait lue comme un faux BLOCAGE (la leçon : ne jamais conclure à un
blocage d'après le délai d'une vérification entière sur un hôte affamé). Matrice de
la ligne de commande propre ; polarités (PermitRootLogin/shadow/sudoers.d/doas)
toutes déclenchées ; SUID tous connus sûrs (15) ; firewalld absent → « not
installed » ; les mises à jour classent le canal apt `-security` (« 5 security
pending ») ; AppArmor 214 enforce inchangé. `--fix --apply` dit à juste titre **« No
automatic fix available »** pour le `chmod /etc/shadow` sensible (l'affiche pour
une exécution à la main) — il refuse plutôt que de mentir (comportement de
v0.16.4). Samba : la première revérification a été bloquée par un état dpkg
interrompu préexistant (unattended-upgrades reprenait sans cesse le verrou) ; après
masquage des minuteurs apt, `dpkg --configure -a` puis l'installation ont réussi,
et les oracles sont passés — `server min protocol = NT1` forgé → ✖ ALERT
(EternalBlue), `smb.conf` en FIFO sans blocage (12 s). Minuteurs apt démasqués
ensuite ; état dpkg laissé réparé. Non-régression désormais prouvée sur **quatre
vrais hôtes** (Pi + Mint + Ubuntu + l'A/B d'Alpine).*

*Passe terrain Fedora 44 Server (0.21.3, 26 septembre 2026, réelle, SELinux
enforcing + firewalld actif + dnf/rpm — une famille de distributions qui n'était
pas exercée autrement) : A/B JSON 0.21.2 ↔ 0.21.3 (`--profile server`)
**identique** (score 7, mêmes domaines, mêmes clés de constats — SELinux enforce +
firewalld actif, aucune condition corrigée ne se déclenche). **N° 3 sur SELinux
natif** (pas d'AppArmor compilé, donc un chemin propre) : enforcing → OK ;
`setenforce 0` → « SELinux permissive → setenforce 1 » (pas le faux conseil
AppArmor). **N° 5 sur firewalld natif** : actif → crédité (zone FedoraServer) ;
`systemctl stop firewalld` → bannière « installed (inactive) ». Mécanismes : GRUB
`/boot/grub2` 0600, canal dnf `-security` (« 363 security pending »). Matrice de la
ligne de commande propre ; polarités (PermitRootLogin/shadow/sudoers.d/doas) toutes
déclenchées ; sshd en FIFO sans blocage ; samba par **dnf** → ALERT SMB1 +
`smb.conf` en FIFO sans blocage. `--fix` refuse honnêtement le `chmod /etc/shadow`
sensible. *(Observation préexistante sur la machine, identique en 0.21.2 par A/B :
21 « SUID inattendus » venus des assistants kismet/glusterfs installés — un vrai
WARN, pas une régression.)* Non-régression prouvée sur **cinq vrais hôtes** (Pi +
Mint + Ubuntu + Fedora + l'A/B d'Alpine) ; 0.21.3 est désormais vérifiée sur le
terrain sur Alpine, Pi, openSUSE, Mint, Ubuntu et Fedora.*

### Passes terrain 0.22.0 — les cinq nouvelles vérifications de couverture

0.22.0 a ajouté cinq vérifications additives : **liste noire des modules du
noyau** (INFO, CIS §3.4), **nœuds `/dev` privilégiés** (INFO), **application de la
signature des modules** (INFO, rangée dans la vérification kexec/lockdown),
**binaires set-id modifiables par tous ou par le groupe** (ALERT), et **intégrité
du PATH de root** (WARN, d'après `ENV_SUPATH` de `login.defs` / `secure_path` de
sudoers). Trois sont seulement INFO ; les deux qui retirent des points ne se
déclenchent que sur les conditions forgées ci-dessous. Vérifiées sur le terrain sur
deux vrais hôtes (A/B propres tous les deux) :

*Passe terrain Ubuntu Server 26.04 (0.22.0, 27 septembre 2026, réelle, chargée —
Wekan/microk8s) : A/B JSON 0.21.3 ↔ 0.22.0 (`--profile server`) **identique** —
score 6, mêmes scores par domaine, même ensemble de clés WARN/ALERT (les nouvelles
vérifications n'émettent qu'INFO/OK sur cet hôte, aucune condition de
déclenchement). Les quatre nouvelles vérifications forgeables ont fait l'aller-retour :
**root_path** — `ENV_SUPATH` pointé vers un dossier modifiable par tous → WARN
`root_path.dangerous` (qui nomme la source `login.defs ENV_SUPATH`), rétabli → OK
(ce qui valide la conception par *source configurée* : BOB lit le fichier, pas
l'`os.environ` ambiant) ; **module_blacklist** — `blacklist dccp` → candidats
11→10, rétabli → 11 ; **dev_privileged** — `chmod o+w /dev/sda` → INFO accessible à
tous, rétabli à 660 → OK ; **suid_audit.writable_suid** — un binaire set-id en
`chmod 6777` → ✖ ALERT. Hostile : `/etc/modprobe.d/*.conf` en FIFO → pas de
blocage. module-sig lit « unsigned modules accepted » (INFO). Deux observations
honnêtes, ni l'une ni l'autre un défaut : `--fix --apply` **affiche** le
`chmod go-w` d'un SUID modifiable mais ne l'applique pas lui-même — **voulu** : un
binaire set-id root modifiable par tous est un *symptôme* de compromission
(quelque chose l'a rendu modifiable ; les horodatages sont des preuves), BOB montre
donc la commande pour que l'opérateur la lance *après* avoir enquêté, au lieu de
basculer le bit en silence et d'effacer la cause. Il ne prétend jamais avoir
réussi. Et sous famine de CPU, le `find` SUID (15 s) a expiré une fois → « scan
skipped » honnête, pas un blocage (l'audit complet s'est toujours terminé, environ
1 min 48).*

*Passe terrain Fedora 44 Server (0.22.0, 27 septembre 2026, réelle, SELinux
enforcing + firewalld actif + dnf/rpm) : A/B JSON 0.21.3 ↔ 0.22.0
(`--profile server`) **identique** — score 7, mêmes domaines, mêmes clés
WARN/ALERT. Les mêmes quatre allers-retours de polarité tous au vert (root_path par
`ENV_SUPATH`, module_blacklist `blacklist sctp` 11→10, dev_privileged `/dev/sda`,
SUID modifiable → ALERT). **Précédence de SELinux reconfirmée sur SELinux natif**
(la correction de `mac_policy` de 0.21.3) : enforcing → OK, `setenforce 0` → INFO
« SELinux permissive » + WARN « No MAC policy actively enforcing » — **pas** un faux
verdict « AppArmor » — `setenforce 1` rétabli. firewalld crédité (zone
FedoraServer) ; GRUB `/boot/grub2` 0600 ; `modprobe.d` en FIFO sans blocage ;
module-sig « unsigned accepted » (INFO). Le `find` SUID s'est terminé ici (moins
chargé) — ALERT de SUID modifiable confirmée en direct. Machine rétablie
(Enforcing, mise en veille démasquée).*

### Passe terrain 0.23.0 — intégrité des paquets et prérequis pare-feu conscient de nft

*Passe terrain Raspberry Pi OS (0.23.0 en cours, 2 octobre 2026, Pi Zero W
armv6l, Raspbian trixie, pas d'ufw / pas de firewalld / nft vide / pas de MAC) :
épreuve totale de la 0.23.0 en cours (`--exhaustive` + `package_integrity`, et le
prérequis pare-feu débarrassé d'UFW) en A/B contre la 0.22.1 publiée. **0
régression.** A/B (`--profile server`, corrigé pour comparer `deductions` + les
compteurs, pas un tableau `findings` qui n'existe pas) : **identique** — score 6,
mêmes scores par domaine, mêmes clés de déduction, mêmes compteurs
d'alertes/avertissements/infos. Le changement B ne touche pas le score ; la
différence de texte est exactement la reformulation voulue du prérequis pare-feu +
le remous ponctuel d'historique dû au renommage de la clé, et rien d'autre (le
reste — compteurs de récurrence `↩ N×`, nombre de connexions SSH en direct, swap, un
transitoire de systemd-analyze lié à la charge — est la dérive entre deux
exécutions successives, pas le code).*

***Pare-feu conscient de nft (B) — les deux polarités validées sur un vrai ARM :***
un jeu de règles nftables protecteur forgé (politique drop + accept établi/lo/ssh)
→ `ℹ [INFO] No managed firewall front-end (UFW/firewalld), but the netfilter layer
is filtering inbound traffic` (**pas** de fausse ALERT « pas de pare-feu ») ; le jeu
de règles vide → `✖ [ALERT] No active firewall — neither UFW nor firewalld is
installed, and the netfilter layer is not filtering inbound traffic`, explication
`prerequisites.firewall_missing`. La correction conforme à la doctrine (ne pas crier
« pas de pare-feu » quand nftables filtre) tient dans les deux sens. Chien de garde +
jeu de règles qui se rétablit seul ; SSH a survécu à la politique drop.

***package_integrity :*** debsums absent → `ℹ [INFO] Package integrity was not
verified — debsums is not installed` (honnête, inconnu ≠ propre). Avec debsums
installé, la vérification **expire à chaque exécution** sur ce matériel — voir la
nouvelle ligne « Encore ouvert ». Le chemin d'expiration lui-même est juste : groupe
tué, « result not established » honnête, pas de blocage, pas de plantage. Ligne de
commande : `--explain prerequisites.firewall_missing` rend titre/pourquoi/comment
EN + FR ; l'ancienne clé d'explication `prerequisites.ufw_missing` a disparu (code
3) ; `package_integrity.*` n'a pas d'explication (INFO seulement, code 3) ;
`--exhaustive` est dans `--help` et la complétion bash. Machine entièrement rétablie
(nft vidé, base64 restauré depuis la sauvegarde, debsums retiré, `/root/st`
nettoyé).*

*Passe terrain Linux Mint 22.3 (0.23.0 en cours, 2 octobre 2026, vraie mint-test,
x86_64 4 cœurs, Py 3.12.3, **ufw installé mais inactif**, AppArmor activé, locale
française) : A/B 0.23.0 ↔ 0.22.1 (`--profile server`, en comparant `deductions` +
les compteurs) **identique** — score 6, mêmes domaines, mêmes clés de déduction,
mêmes compteurs d'alertes/avertissements/infos ; différence de texte = seulement
l'horodatage de l'« audit précédent ». La non-régression attendue : avec ufw
**installé**, `check_firewall` n'atteint jamais la branche B (le signal netfilter
n'est même pas sondé), B n'a donc aucun effet ici — ce qui prouve qu'il ne touche
pas le chemin ufw courant. `package_integrity` s'affiche correctement en
**français** (« INTÉGRITÉ DES PAQUETS » / « Intégrité des paquets non vérifiée —
debsums n'est pas installé »), 0 sentinelle. `debsums -c` = **511 s** sur cette
installation de bureau complète (21 fichiers réellement modifiés). Machine rétablie
(base64 depuis la sauvegarde, debsums retiré, `/root/st` nettoyé).*

*Passe terrain Ubuntu Server 26.04.1 LTS (0.23.0 en cours, 2 octobre 2026, vraie
ubuntuserver-test, x86_64 4 cœurs, **Python 3.14.4**, ufw installé mais inactif,
AppArmor activé, tout juste démarrée → charge 7–12) : A/B 0.23.0 ↔ 0.22.1
(`deductions` + compteurs) propre — score 6, mêmes domaines, mêmes clés de
déduction, mêmes compteurs d'alertes/avertissements ; la seule différence est
`info_count` 62 contre 63, remontée jusqu'à la ligne en direct « established TCP
connection(s) » (53 contre 52) — dérive réseau, pas le code. Bannière 🟠 Ubuntu, 0
traceback. **B est sans effet ici aussi** (ufw installé → la branche B n'est jamais
atteinte, le signal netfilter même pas sondé) — confirmé sur une deuxième base
Ubuntu **et sous Python 3.14.4**. Sous vraie famine de CPU (charge 7–12 due à la
tempête du démarrage), les audits se sont quand même terminés en environ 5 min —
lenteur, pas blocage (la leçon « la famine n'est pas un blocage » tient).
**`package_integrity` sous famine :** `debsums -c` a pris **639 s**, et l'audit
`--exhaustive` **s'est terminé sous la garde anti-blocage de 1800 s sans fausse
expiration** — la validation décisive que 1800 s est une garde anti-blocage, pas un
plafond de lenteur. Deux observations de terrain, pas des défauts : (1) un
`apt-get install debsums` antérieur **a échoué sur le verrou dpkg tenu par
`unattended-upgrades`** pendant la tempête du démarrage, et BOB a rapporté à juste
titre « debsums not installed » (honnête — il ne l'était vraiment pas) ; (2) sur
une Ubuntu 26.04 d'origine, **`debsums` rapporte environ 115 fichiers de
`rust-coreutils` comme modifiés** — uutils livre un binaire multi-appel unique avec
115 liens physiques dont l'empreinte enregistrée ne correspond pas, et BOB affiche
une INFO agrégée « 115 packaged file(s) differ » (filtrée des fichiers de
configuration, échantillon plafonné). Fidèle à `debsums`, INFO seulement (rapporté,
pas noté), mais nettement bruyant sur 26.04 — l'opérateur le lit comme l'artefact
d'empaquetage qu'il est. L'aller-retour de falsification sur les coreutils GNU est
montré proprement sur la Mint à la place (un binaire multi-appel uutils ne peut pas
être falsifié nom par nom — chaque nom est le même inode). Machine rétablie
(`rust-coreutils` réinstallé pour défaire l'écriture de test, debsums retiré,
`/root/st` nettoyé).*

*Passe terrain Fedora Server 44 (0.23.0 en cours, 2 octobre 2026, réelle, x86_64
4 cœurs, **Python 3.14.3**, **SELinux enforcing**, **firewalld actif**, coreutils
GNU, rpm 6.0.1) : A/B 0.23.0 ↔ 0.22.1 **identique** — score 7, mêmes domaines,
mêmes clés de déduction, mêmes compteurs d'alertes/avertissements/infos ; différence
de texte = seulement un ordre non déterministe des ports en écoute (5355/tcp↔udp) et
l'horodatage de l'audit précédent. Bannière 🔵 Fedora, firewalld crédité (zone
FedoraServer : cockpit, dhcpv6-client, ssh), 0 traceback. **B est sans effet ici
aussi** — firewalld actif, `check_firewall` revient donc sur la branche qui crédite
firewalld avant le code netfilter de B ; troisième mécanisme confirmé après ufw ×2,
et sous **Python 3.14.3**. **`package_integrity` par `rpm -Va` — le vérificateur
complémentaire, aller-retour complet sur du vrai matériel :** `rpm -Va` = 496 s /
20 lignes ; l'audit propre rapporte **2** fichiers
(`/usr/share/texlive/.../language.dat`, `.def` — ordinaires, empreinte modifiée) et
**filtre** correctement les lignes de configuration (`c`
`/etc/texlive/.../updmap.cfg`) et fantômes (`g` `fmtutil.cnf`) de rpm — le filtrage
du drapeau `c` prouvé sur une vraie sortie rpm, pas seulement sous podman ;
falsifier `/usr/bin/base64` → **3** (base64 ajouté, en premier) ; restaurer →
retour à **2**. Se termine largement sous la garde anti-blocage de 1800 s. Avec
l'aller-retour debsums de la Mint, **les deux vérificateurs de paquets sont
désormais validés de bout en bout sur du vrai matériel.** Machine rétablie (base64
depuis la sauvegarde — les coreutils GNU sont de vrais fichiers, pas de piège
multi-appel uutils — `/root/st` nettoyé).*

*Passe terrain Kali Rolling (0.23.0 en cours, 2 octobre 2026, vraie kali-test,
x86_64, **Python 3.14.7**, pas d'ufw, jeu de règles nft vide, firewalld inactif,
AppArmor activé) : le changement B se déclenche **naturellement** ici
(contrairement au Pi, où le côté nft protecteur a dû être forgé) — un vrai hôte
nft seul sans jeu de règles filtrant. A/B 0.23.0 ↔ 0.22.1 : JSON **identique**
(score 6, mêmes clés de déduction / compteurs — `firewall_missing` est une ALERT
qui ne retire pas de points, le renommage ne bouge donc pas le score), et la
différence de texte est **exactement** le changement B voulu et rien d'autre :
ALERT `UFW is not installed` → `No active firewall — neither UFW nor firewalld is
installed, and the netfilter layer is not filtering inbound traffic`, remédiation
`sudo apt install -y ufw` → `… && sudo ufw enable`, clé d'explication
`ufw_missing` → `firewall_missing`, plus le remous ponctuel d'historique du
renommage. Bannière 🐉, 0 traceback, `package_integrity` → « not verified »
honnête (debsums absent). Reconfirme B sur x86 et le Python le plus récent
(3.14.7). Machine nettoyée.*

*Passe terrain Debian 13 (trixie) (0.23.0 en cours, 3 octobre 2026, vraie
debian-test, x86_64, Python 3.13.5, minimale — 369 paquets, pas d'ufw, nft vide,
firewalld inactif, AppArmor activé, coreutils GNU) : A/B 0.23.0 ↔ 0.22.1
**identique** (score 7, mêmes clés de déduction / compteurs), différence de texte =
**exactement** le renommage B (`UFW is not installed` → `No active firewall …`,
remédiation `… && sudo ufw enable`, explication `ufw_missing` → `firewall_missing`,
remous ponctuel d'historique) et rien d'autre. Bannière 🔴 Debian, 0 traceback.
**B se déclenche naturellement** ici aussi (troisième hôte à déclenchement naturel
après le Pi et Kali). **`package_integrity` — l'aller-retour debsums le plus propre
de la campagne :** après configuration des sources et installation de debsums,
`debsums -c` = 48 s / 0 modifié (installation minimale, vraiment propre), et l'audit
montre le **verdict OK/propre** — `✔ No packaged file differs from the manager's
recorded digest (debsums verified)` — le seul hôte où ce chemin se voit (la Mint
avait 21 vraies modifications, Fedora 2, Ubuntu 115 uutils) ; falsifier
`/usr/bin/base64` → exactement **1** fichier diffère (pas de bruit de fond) ;
`truncate -s -2` → retour à OK. Un aller-retour complet **OK → 1 → OK**. Sixième
vraie machine, 0 régression.*

### Passe terrain 0.24.0 — les nouvelles vérifications de couverture, sur huit vraies machines

*Épreuve totale de la 0.24.0 en cours (4 octobre 2026) sur chaque vraie machine :
référence, A/B contre la 0.23.0 publiée (`deductions` + compteurs + différence de
texte), matrice de la ligne de commande, les deux polarités de chaque nouvelle
vérification, entrées hostiles (FIFO / lien symbolique pendant / dossier) sur
chaque nouveau chemin de lecture, un aller-retour `--fix` et un contrôle
d'intégrité. Quatorze défauts ont été trouvés et corrigés avant la publication ; la
différence A/B sur chaque hôte est faite des nouvelles vérifications plus, là où il
s'applique, `su_unrestricted` (root avec un mot de passe utilisable).*

| Hôte | Défauts trouvés → corrigés | Faits de distribution mesurés |
|------|-----------------------|-----------------------------|
| Mint 22.3 (ufw inactif) | 4 — formulation de l'adresse liée derrière un pare-feu en refus par défaut ; `--check` muet sur une section lente ; `login.defs` présent mais illisible passé sous silence ; contrat du snapshot paresseux | `openvpn.service` est un parapluie `/bin/true` ; `fs.protected_fifos=1`, `regular=2` |
| Ubuntu Server 26.04 (snaps) | 1 — le `snap-confine` de snapd porte 10 capacités permises au lieu du SUID | apparmor restreint les espaces de noms utilisateur non privilégiés ; charge 6–9 au démarrage due aux snaps (famine, pas BOB) |
| Raspberry Pi Zero W (ARMv6) | 1 — pas de `/sys/devices/system/cpu/vulnerabilities` sur ARMv6 : désormais « non rapporté », pas une limite de visibilité | pas de Yama (`kernel.yama.ptrace_scope` absent, comme en 0.23.0) ; 160 à 357 s par audit |
| Kali Rolling | 0 | — |
| Fedora 44 (SELinux enforcing, firewalld) | 2 — assistants sssd / `suexec` d'httpd / capacités de KDE ; `pam_unix` md5 dans `system-auth` masqué par `password-auth` | crypto-policies `DEFAULT` (vrais allers-retours `LEGACY` / `DEFAULT:SHA1`) ; 0 refus AVC ; `rpm -Va` 606 s |
| openSUSE Leap 16 (SELinux, firewalld) | 3 — `/usr/etc/zypp/zypp.conf` de l'éditeur non lu ; `/etc/login.defs` illisible masqué par la copie de l'éditeur ; une branche « illisible » niée | `login.defs` et PAM de su seulement sous `/usr/etc` / `/usr/lib/pam.d` ; `hostname` est celui de BusyBox (pas de `-I`) |
| Alpine 3.24 (BusyBox, apk 3) | 3 — le su de BusyBox ignore PAM (faux OK possible) ; « inconnu » pour le hachage et apk plafonnait chaque score Alpine ; un apk bloqué interrogé environ 40 fois (623 s → 13 s) | linux-pam installé mais su/passwd sont `/bin/bbsuid` ; apk 3.0.8 lit `/etc/apk/config` (`allow-untrusted` nu ; `--allow-untrusted` ignoré) ; `fs.protected_fifos/regular=0` (pas de systemd) ; pas de `ss` |
| Debian 13 | 0 | `dhcpcd` lie 68/udp à l'adresse louée (désormais interne au système) |

**Encore ouvert :**

| Lacune | Grav. | § | Remarque |
|-----|------|---|------|
| ~~frontal awall non reconnu~~ | — | §4 | **Résolu en 0.26.0** (voir la passe terrain Alpine 0.26.0) : nommé dans la bannière et la section pare-feu ; ses propres règles INPUT/FORWARD ne coûtent plus de points comme « contournant UFW ». |
| le délai de `package_integrity` est une garde anti-blocage, pas un plafond de lenteur | décision | §10 | `debsums -c` / `rpm -Va` recalculent l'empreinte de **chaque** fichier empaqueté — O(fichiers installés) — une installation complète prend donc légitimement des minutes : mesuré **556 s** (Pi Zero W) et **511 s** (bureau Mint 22.3, x86 4 cœurs). Une coupure à 60 s puis 300 s de temps réel détruisait ces analyses valides (« result not established » honnête, groupe tué, jamais un faux « propre » — mais aucun résultat). Le vrai rôle du délai est d'arrêter un processus *bloqué*, pas de plafonner un processus lent qui avance, et la vérification est facultative (`--exhaustive`) : c'est donc une **garde anti-blocage** généreuse : `_VERIFY_TIMEOUT` porté de 60 à **1800 s** (30 min) en 0.23.0 — toute vraie analyse finit largement en dessous (Pi 556 s, Mint 511 s), un vrai blocage reste borné, et l'opérateur peut faire Ctrl-C. Analyseur validé sur de vraies sorties (podman Debian/Fedora/Arch) **et par l'aller-retour complet de falsification sur du vrai matériel** (Mint, 1800 s : une analyse propre se termine et liste 21 fichiers hors configuration réellement modifiés ; falsifier `/usr/bin/base64` fait passer à 22, base64 en premier). |
| ~~le `find` SUID saute sous famine de CPU~~ | — | §10 | **Résolu en 0.22.1** : `_FIND_TIMEOUT` porté de 15 à 30 s. |


### Passe terrain 0.24.1 — posture du pare-feu, remédiation SSH, faux constats

*A/B de la 0.24.1 en cours contre la 0.24.0 publiée (4 octobre 2026) sur quatre
vraies machines, chaque correction mesurée dans les deux polarités, chaque état
forgé rétabli. Sur un hôte sans la condition visée, les deux versions sont
identiques (score, constats, déductions) à part les chaînes de commande du `--fix`
SSH.*

| Hôte | Mesuré | Résultat |
|------|----------|--------|
| Debian 13 | DROP par nftables seul ; UFW installé et inactif + DROP nft ; X11Forwarding dans un fichier d'appoint ; fichier principal finissant par un bloc `Match` ; inetutils-inetd avec un `inetd.conf` vide | 0.24.0 « No active firewall » + HIGH → 0.24.1 « active (nftables/iptables) — default deny », LOW ; UFW inactif + nft **score 8 → 9** (le faux `firewall.inactive` −3 a disparu) ; le correctif SSH de 0.24.0 était sans effet derrière le fichier d'appoint, et ajouter `StrictModes` à l'intérieur du `Match` faisait refuser `sshd -t` → 0.24.1 : insertion dans le fichier d'appoint / en tête de fichier appliquée, idempotente, constats disparus ; inetd `Result=exec-condition` → INFO `condition_unmet` (polarité inverse : une ligne telnet → inetd tourne, :23 rapporté). **Un défaut préexistant trouvé** : un hôte sans UFW se voyait dire « UFW IPv6 configuration matches kernel » — corrigé (§5 du journal des versions) |
| Linux Mint 22.3 | le montage squashfuse d'un utilisateur (le mécanisme des AppImage) sous `--exhaustive` | 0.24.0 `world_writable.partial` → 0.24.1 propre ; sans le montage, propres tous les deux, FUSE était donc la seule cause. **L'analyseur a d'abord manqué la vraie ligne** (`/usr/bin/find: '…': Permission denied`, argv0 absolu) — vu ici, corrigé, testé sur la ligne telle quelle |
| Fedora 44 (SELinux enforcing, firewalld) | cible de zone `default` / `DROP` / `ACCEPT` dans `firewall-cmd --list-all` ; `50-redhat.conf` livre `X11Forwarding yes` | 0.24.0 « ✖ default policy is ALLOW — no filtering » → 0.24.1 « ✔ active (firewalld) — reject » ; DROP → deny, ACCEPT → ALLOW (vrai) ; correctif SSH par fichier d'appoint appliqué, contexte de fichier `etc_t`, **0 AVC** |
| Alpine 3.24 (BusyBox) | correctifs SSH par fichier d'appoint et dans le fichier principal avec le sed de BusyBox ; pas de `ss` | **Un défaut préexistant trouvé (depuis 0.19.0)** : le sed de BusyBox refuse `/regex/I` — chaque correctif SSH par fichier d'appoint et les correctifs Samba échouaient dès la première étape ; corrigé par des classes lettre par lettre, rejoué OK (`sshd -t && rc-service sshd restart`) ; IPv6 « config_ok (UFW) » sans UFW ni `ss` → `ipv6.listeners_unknown` |

**Encore ouvert :**

| Lacune | Grav. | § | Remarque |
|-----|------|---|------|
| ~~cible de zone firewalld `ACCEPT` (trusted)~~ | — | §4 | **Résolu en 0.24.2** : ALERT −3 `firewall.firewalld_policy_open`, validé sur le terrain sur Fedora 44 (plus bas). |


### Passe terrain 0.24.2 — firewalld ACCEPT, UFW IPV6=no

*A/B de la 0.24.2 en cours contre la 0.24.1 publiée (8 octobre 2026) sur deux
vraies machines, chaque correction dans les deux polarités, chaque état forgé
rétabli.*

| Hôte | Mesuré | Résultat |
|------|----------|--------|
| Fedora 44 (SELinux enforcing, firewalld) | cible de la zone par défaut `default` / `DROP` / `ACCEPT` ; le correctif proposé appliqué pour `trusted` et pour FedoraServer passée à ACCEPT **sans** ssh (retour arrière automatique armé, puis annulé) | `default`/`DROP` : identique (score 7) ; `ACCEPT` : 7 → **6**, ALERT −3 `firewall.firewalld_policy_open`. `trusted` → `--set-default-zone=public` ; zone nommée → ssh ajouté avant `--set-target=default` ; une nouvelle connexion SSH réussit les deux fois, le constat a disparu, une deuxième exécution sort en 0. **Deux fausses lignes IPv6 trouvées** : « filtered by firewalld » sous ACCEPT, et « UFW IPv6 configuration matches kernel » sans paquet ufw — corrigées. Changer la zone par défaut a emmené `enp3s0` avec elle (NetworkManager ne lie aucune zone) |
| Linux Mint 22.3 (ufw 0.36.2) | UFW actif + IPV6=no, lien local seulement (adresses globales vidées, RA coupé) ; un voisin en lien local dans un espace de noms réseau joint par une paire veth | UFW actif : politique INPUT IPv6 DROP, sshd sur `[::]:22` injoignable ; UFW inactif (témoin) : ACCEPT, sshd répond. Source : `/lib/ufw/ufw-init-functions` pose DROP sur INPUT/FORWARD/OUTPUT quand IPV6=no. **La formulation en lien local de 0.24.1 et le WARN −2 `ipv6.ufw_disabled_listeners_present` étaient faux tous les deux** — désormais INFO `ipv6.ufw_v6_off_blocked`. Un test entre deux machines n'était pas valable (le propre DROP IPV6=no de l'autre machine cassait la découverte des voisins) |

**Encore ouvert :**

| Lacune | Grav. | § | Remarque |
|-----|------|---|------|
| ~~firewalld jugé par sa seule zone **par défaut**~~ | — | §4 | **Résolu en 0.24.3** : les zones qui tiennent les interfaces, les politiques vers l'hôte et les zones de sources sont jugées, par famille d'adresses (plus bas). |


### Passe terrain 0.24.3 — firewalld par interface, politique, source et famille ; règles des chaînes IPv6

*A/B de la 0.24.3 en cours contre la 0.24.2 publiée (9 octobre 2026) sur deux
vraies machines. Chaque état firewalld forgé était armé d'un retour arrière
automatique ; chaque alerte était suivie de sa propre correction, appliquée
exactement telle qu'affichée, puis `systemctl restart firewalld`, une sonde depuis
un autre hôte du réseau local et un nouvel audit.*

| Hôte | Mesuré | Résultat |
|------|----------|--------|
| Fedora 44 (SELinux enforcing, firewalld 2.4.0) | enp3s0 dans `trusted` / dans `nm-shared` ; zone par défaut `trusted` avec enp3s0 dans `public` ; politiques ANY → HOST à −100 / +100 (ACCEPT, DROP, CONTINUE, avec et sans leur propre règle fourre-tout) ; règles riches fourre-tout avec `log`, `audit`, `limit`, `family="ipv4"` ; zone et politique portant deux causes à la fois ; `trusted` liée à `/32`, `/1`, `0.0.0.0/0` aux priorités d'entrée −100 / 0 / +100 ; deux zones qui acceptent, tenant chacune un `/1` | faux OK de 0.24.2 (enp3s0 dans `trusted`, `0.0.0.0/0`, la paire de `/1` sur une ou deux zones, règles d'acceptation fourre-tout, politiques qui acceptent) → 0.24.3 ALERT −3 ; fausse alerte de 0.24.2 (`trusted` par défaut sans aucune interface, zone ACCEPT surchargée par une politique DROP ou un rejet fourre-tout, `0.0.0.0/0` classé après l'interface) → 0.24.3 rien. Chaque correction a fermé 8080 et gardé SSH après le redémarrage, y compris un SSH joignable seulement par la politique. firewalld refuse une règle riche sans élément et sans priorité non nulle (`INVALID_RULE`). Sources étroites → INFO sans déduction |
| Linux Mint 22.3 (ufw 0.36.2) | UFW actif + IPV6=no, lien local seulement, voisin dans un espace de noms réseau ; chaîne IPv6 à la forme d'ufw-init, + ACCEPT tcp/22 dans INPUT, + INPUT et OUTPUT, + ICMPv6 dans les deux sens | `[::]:22` joignable seulement dans le dernier cas, où 0.24.2 disait « bloqué » ; 0.24.3 ne dit « bloqué » que pour la forme d'ufw-init, et sinon la nouvelle INFO `ipv6.ufw_v6_off_rules_unresolved`, rejoué avec le code final sur les quatre lignes |

**Encore ouvert :**

| Lacune | Grav. | § | Remarque |
|-----|------|---|------|
| formes de source IPv6 (`::/1` + `8000::/1`) | faible | §1 | Couvert par les gardes seulement : l'hôte qui sondait n'avait pas d'adresse IPv6 globale. |
| ~~exposition répartie entre des zones par des sources plus étroites qui ne s'additionnent pas~~ | — | §1 | **Résolu en 0.26.0** (voir la passe terrain firewalld 0.26.0) : une INFO additionne ce que les zones atteignent ensemble, en part de l'espace de la famille et de ses adresses publiques ; non noté. |


### Passe terrain 0.24.4 — vérifications de services confrontées à la réponse du service, corrections appliquées telles qu'affichées

*Une campagne terrain (du 9 au 12 octobre 2026) : chaque vérification de service
comparée à ce que le service lui-même rapporte, chaque correction affichée par BOB
appliquée exactement telle qu'affichée puis réauditée, avec redémarrage là où la
persistance était l'affirmation. Chaque changement d'un pare-feu distant était
d'abord armé d'un retour arrière automatique, et l'accès vérifié entre les cas.*

| Hôte | Mesuré | Résultat |
|------|----------|--------|
| Raspberry Pi Zero W (Raspbian 13 trixie, armv6l) | `ufw enable` par SSH ; prison fail2ban sur `/var/log/auth.log` sans rsyslog, ou par `Journal matches:` ; correctif sysctl face à un `99-zlocal.conf` ultérieur, redémarré ; auditd `-w /etc/`, `-F path=` (b32), `-e 2` puis redémarrage | ufw : l'enable nu a coupé le port 22, la nouvelle commande qui autorise d'abord l'a gardé ; une prison sur un fichier que rien n'écrivait comptait 0 échec → WARN, le correctif par le journal les a comptés ; sysctl a tenu après redémarrage dans le fichier gagnant ; couverture auditd lue comme le journal d'audit la montrait, l'état verrouillé dit |
| Linux Mint 22.3 (ufw 0.36.2, iptables-nft, rsyslog) | sshd sur 22+2222 et `ssh.socket` sur 22+2222 ; ufw `IPV6=no` avec un voisin en lien local dans un espace de noms réseau ; `/etc/sysctl.conf` qui surcharge ; `iptables -P INPUT DROP` brut et la forme nft ; une seconde chaîne input nftables (inet / ip6 / ip, qui accepte tout) ; une restriction SSH pour un voisin ; fail2ban sous rsyslog — fichier non écrit, copie périmée, rsyslog réaiguillé et redémarré, échecs d'un type envoyés ailleurs ; BOB lancé en utilisateur | l'autorisation d'abord a gardé chaque port de sshd, y compris ceux activés par socket ; l'IPv6 allumé d'abord a gardé le voisin ; le DROP brut a figé la session (ancienne forme) et la forme nft nommait une table manquante → des accept ajoutés dans la vraie chaîne du point d'accroche ont gardé SSH et la restriction du voisin ; politique lue par famille IPv4 ; fail2ban OK seulement avec le dernier message de sshd et des échecs de chaque type dans le fichier depuis le démarrage de rsyslog ; écoutes sans nom → pas de commande |
| Fedora 44 Server (SELinux enforcing, firewalld) | clamd@scan d'après le correctif affiché ; correctif timesyncd ; valeur sysctl en direct contre `50-default.conf` | clamd@scan demandait d'abord sa socket et sa base, puis actif ; socket 0666 sous un dossier 0710 refusait `nobody` ; INFO « revient au démarrage » sur `protected_hardlinks` |
| Alpine 3.24 (OpenRC, BusyBox, musl) | auditd verrouillé (`enabled 2`) et en marche ; le correctif auditd sous OpenRC ; règles d'audit négatives (lecture seule, never, b32, sans perm) comparées au journal d'audit ; ntpd de BusyBox | auditd verrouillé lu en marche ; le correctif rc-update/rc-service appliqué, auditd démarré, le constat effacé ; BOB concordait avec le journal d'audit sur six formes de règles ; ntpd vu, synchronisation dite invérifiable |
| VM Fedora 43 (firewalld 2.3.2, NetworkManager, auditd) | interface liée à `block`, firewalld absent / arrêté, le correctif affiché, redémarrage, fenêtre de démarrage sous sondes authentifiées ; auditd b64/b32 avec un écrivain i386 statique, filtres `success=`/`auid`/`exe`, `-S` à côté de `perm`, `-e 2` avec auditd tué ; chaîne nft brute avec une restriction SSH et avec une règle qui accepte tout | ssh dans chaque zone active (block a gardé SSH, au redémarrage aussi), environ 1 s de nouvelles connexions refusées pendant le démarrage de firewalld, session ouverte gardée ; la couverture d'audit demande les deux ABI et aucun filtre qui restreint (BOB = journal d'audit sur chaque jeu) ; `pid 0` avec `enabled 2` lu comme arrêté ; les accept ajoutés ont gardé la restriction ; pas de correctif derrière un accept-tout |
| Conteneurs (Debian 13, Ubuntu 24.04, Arch, openSUSE Tumbleweed, Alpine 3.22/edge, Fedora 44) | unité clamd et socket empaquetée de chaque famille ; `SHUTDOWN` non privilégié ; `LocalSocketGroup` + `660` ; rechargement de syslog-ng 4.8.1 | unité nommée par famille ; SHUTDOWN a arrêté clamd tel qu'empaqueté (Alpine, Debian) → INFO ; socket de groupe 660 refusée à l'utilisateur, servie au groupe ; syslog-ng réaiguille au rechargement sans redémarrer |

**Encore ouvert :**

| Lacune | Grav. | § | Remarque |
|-----|------|---|------|
| les règles nftables ne sont pas évaluées une à une | faible | §1 | BOB lit les politiques des chaînes de base (famille, accept-tout) ; `input_ok` dit que la joignabilité n'est pas établie. |
| l'aiguillage de fail2ban est échantillonné, pas prouvé | faible | §3 | Dernier message de sshd et dernier échec de chaque type vus depuis le démarrage de rsyslog. Sans journal (OpenRC), depuis 0.26.0 : le propre compte d'échecs de la prison la crédite, et une prison dont le fichier n'a pas la ligne de la dernière session SSH alors qu'un autre fichier de journal l'a est dite aveugle (voir la passe terrain Alpine 0.26.0) ; un aiguillage syslog-ng ou busybox ne peut pas être daté, un fichier qui tient cette ligne n'est donc pas pris pour une preuve. |
| ~~socket ClamAV ouverte à chaque utilisateur local~~ | — | §5 | **Résolu en 0.25.0** : WARN −1 (c'était INFO). |
| ~~`sudo` ou le `doas` d'Alpine~~ | — | — | **Résolu en 0.25.0** : `doas` là où il n'y a pas de `sudo` (17 commandes sur 17 sur Alpine). |


### Passe terrain 0.25.0 — un nœud Kubernetes, le chiffrement au-delà de `/`, des corrections telles qu'affichées

*Mesuré avant la publication de 0.25.0 (16 octobre 2026) sur Fedora 44, Linux
Mint 22.3, Alpine 3.24 et Ubuntu Server 26.04 (MicroK8s 1.35), avec des VM
Fedora 43 et Alpine 3.22 et des conteneurs Debian 13 / Fedora 43 pour ce que ces
hôtes ne pouvaient pas mettre en scène ; chaque correction appliquée telle
qu'affichée puis réauditée. Chiffres tels que publiés dans l'entrée 0.25.0 du
journal des versions (`CHANGELOG_FULL.md`).*

| Hôte | Mesuré | Résultat |
|------|----------|--------|
| Alpine 3.24 (OpenRC, doas) | chaque commande affichée sur un hôte avec `doas` et sans `sudo` ; remappage des espaces de noms utilisateur de Docker (Docker 29.8.2) ; correctif CUPS | 17 commandes sur 17 utilisent `doas` ; le correctif de remappage avait arrêté Docker (pas de `useradd`) → crée désormais `/etc/docker`, l'utilisateur dockremap et sa propre plage d'identifiants, et redémarre Docker par OpenRC ; CUPS n'écoute plus que sur localhost après le nouveau correctif |
| VM Alpine 3.22 | remappage Docker | dockerd arrêté sans `/etc/subuid` pendant qu'OpenRC disait « started » (l'ancien correctif) |
| Fedora 44 Server (firewalld) | allumer firewalld pendant que des connexions SSH arrivent, interface dans une zone NetworkManager sans ssh ; sshd sur 22 et 2222 ; correctif CUPS | 10 nouvelles connexions sur 118 refusées pendant le démarrage de firewalld → ssh désormais écrit d'abord dans la configuration permanente ; la chaîne à deux ports se termine, 0 refus sur 115 ; CUPS n'écoute plus que sur localhost |
| Fedora 43 (VM ; conteneur là où le journal des versions le dit) | la chaîne firewalld à deux ports de 0.24.4 ; une chaîne INPUT iptables-legacy à politique DROP dont la première règle accepte tout ; racine LUKS sur LVM ; pods CRI-O | 29 nouvelles connexions SSH sur 34 refusées jusqu'au retour arrière (`--add-service` + `--add-port` en un seul appel refusé) → appels séparés ; le port 8080 répondait derrière la chaîne « DROP » → −3 ; chiffrement de la racine et des données voisines résolu ; pods lus par `crictl` |
| Linux Mint 22.3 | remappage Docker (Docker 29.1.3) ; correctif CUPS | l'ancien correctif donnait à dockremap la plage d'un autre utilisateur → une plage après la plus haute ; CUPS n'écoute plus que sur localhost |
| Ubuntu Server 26.04 + MicroK8s 1.35 | le kubelet interrogé anonymement depuis l'hôte sur 10250 / 10255, par verbe HTTP ; remappage Docker (commande finale) | commandes autorisées avec lectures refusées → ALERT −3 ; commandes autorisées par le seul `get` → ALERT −3 ; lectures seulement → WARN −1 ; tout refusé → INFO (joignabilité depuis le réseau non testée) ; remappage actif, le constat disparu |
| Debian 13, Fedora 43, Alpine | `cupsctl --no-remote-any` avec un `Listen 0.0.0.0:631` écrit à la main | sort en 0 et ne change rien (la raison du nouveau correctif CUPS) |

**Encore ouvert :**

| Lacune | Grav. | § | Remarque |
|-----|------|---|------|
| les règles nftables ne sont pas évaluées une à une | faible | §1 | Inchangé depuis 0.24.4, sauf la première règle accept-tout d'une chaîne DROP (lue plus haut). |
| ~~fichiers par utilisateur sous `doas`~~ | — | §6 | **Résolu dans l'arbre de travail 0.25.1** (`DOAS_USER`), vérifié sur le terrain sur Alpine 3.24 (voir la passe terrain 0.25.1). |


### Banc 0.26.0 — pas de pare-feu, et règles INPUT ACCEPT brutes

*Aucune machine de l'hôte multiboot n'était allumée ; mesuré à la place dans un
espace de noms réseau sur la machine de développement (espace de noms
utilisateur, root associé) : un espace de noms serveur faisant tourner le vrai
ufw 0.36 d'après les modèles du paquet (refus par défaut en entrée), deux écoutes
sur 8097 et 8099, sondées depuis un second espace de noms par une paire veth.
18 octobre 2026.*

| Règle brute mise en tête d'INPUT, ufw actif | 8097 | 8099 | `iptables -L INPUT -n` montre | 0.25.1 retirait | 0.26.0 |
|---|---|---|---|---|---|
| aucune | refusé | refusé | — | — | — |
| `-p tcp --dport 8099 -j ACCEPT` | refusé | **ouvert** | `ACCEPT … tcp dpt:8099` | −2 | WARN −2 |
| `-m mark --mark 0x20000/0x20000 -j ACCEPT` | refusé | refusé | `ACCEPT … mark match …` | −2 | INFO |
| `-i lo -j ACCEPT` | — | — | `ACCEPT 0 -- 0.0.0.0/0 0.0.0.0/0`, comme un accept-tout | −2 | non rapporté |
| la règle de marque, et `-t mangle -A PREROUTING -p tcp --dport 8099 -j MARK --set-xmark 0x20000/0x20000` (19 octobre) | refusé | **ouvert** | `ACCEPT … mark match …` | −2 | WARN −2 (le premier arbre 0.26.0 : INFO) — une règle de marque admet quand une règle raw, mangle ou nat, ou une règle INPUT au-dessus d'elle, pose sa marque |
| la règle de marque, et le même MARK dans raw PREROUTING / nat PREROUTING / mangle INPUT / filter INPUT au-dessus d'elle / filter INPUT en dessous (19 octobre, iptables 1.8.10 nf_tables — chaque règle acceptée) | refusé | ouvert / ouvert / ouvert / ouvert / **fermé** | — | — | WARN −2 pour les quatre premiers, INFO pour le dernier |
| la règle de marque, et un MARK dans mangle OUTPUT + POSTROUTING / dans une chaîne utilisateur appelée depuis mangle PREROUTING / la même chaîne appelée depuis OUTPUT seulement / CONNMARK `--set-xmark` + `--restore-mark` dans mangle PREROUTING (19 octobre) | refusé | fermé / **ouvert** / fermé / **ouvert** | — | — | INFO / WARN −2 / INFO / WARN −2 — seuls comptent ceux qui posent la marque sur le chemin d'entrée |
| la règle de marque, et CONNMARK `--set-xmark` seul / avec une restauration dont les masques manquent les bits / restauré avant d'être posé / posé puis restauré (19 octobre) | refusé | fermé / fermé / fermé / **ouvert** | — | — | INFO / INFO / INFO / WARN −2 — la marque de la connexion n'atteint le paquet que par une restauration qui la suit |
| la règle de marque, et un MARK dans une chaîne utilisateur de filter appelée depuis INPUT au-dessus d'elle / la même, imbriquée une chaîne plus bas / appelée en dessous (20 octobre) | refusé | **ouvert** / **ouvert** / fermé | — | — | WARN −2 / WARN −2 / INFO (avant la correction : INFO pour les trois) — les sauts de filter INPUT sont suivis |
| pas d'UFW, INPUT DROP et la règle de marque, chaque cas dans un espace de noms neuf (Linux 7.0), iptables 1.8.10, iptables-nft et iptables-legacy : un MARK dans raw / mangle / nat PREROUTING, sans puis avec un accept `ESTABLISHED,RELATED` (20 octobre) | — | raw, mangle : **ouvert** dans les deux cas ; nat : fermé sans, **ouvert** avec — nat ne voit que le premier paquet d'une connexion, et aucun tant que conntrack n'est pas utilisé | — | — | avec `iptables` en moteur legacy et UFW pris pour actif : WARN −2 pour raw et nat |

Avec les trois règles en place, la collecte de BOB lancée dans cet espace de noms a
lu les lignes `-S` ; le module de 0.25.1 sur le même jeu de règles retirait −6,
0.26.0 −2. Avec ufw coupé, 0.26.0 n'en rapporte aucune : la chaîne INPUT est alors
le jeu de règles de l'hôte, jugé par la section iptables/nftables (sur k3s, la
règle de marque de kube-router y coûtait 2 en plus des 3 de cette section).

Pas d'UFW du tout (le binaire ufw masqué dans un espace de noms de montage, le vrai
iptables de l'espace de noms, politique ACCEPT) : 0.25.1 affichait une section
*UFW RULES ANALYSIS* avec « No duplicate UFW rules detected », et une section
*UFW LOG ANALYSIS* qui lisait le propre journal ufw de l'hôte
(`logs.local_dominance`) ; *Pare-feu & Réseau* 6/10. 0.26.0 n'affiche ni l'une ni
l'autre section et plafonne le domaine à 3/10.

Pas de pare-feu du tout : l'audit openSUSE Leap 16 de la passe 0.25.1 (firewalld
arrêté, un jeu de règles nftables qui ne filtre rien) notait *Pare-feu & Réseau*
7/10, l'audit Ubuntu Server avec UFW installé et coupé 3/10. 0.26.0 plafonne aussi
le premier à 3 — rejoué sur l'hôte, plus bas.

### Passe terrain 0.26.0 — zones ACCEPT liées à des sources, sur openSUSE

*openSUSE Leap 16.0, firewalld 2.1.2, 18 octobre 2026 : zones `bobA` (source
0.0.0.0/2) et `bobB` (64.0.0.0/3), cible ACCEPT, sources d'exécution ; les deux
zones supprimées ensuite.*

| | 0.25.1 | 0.26.0 |
|---|---|---|
| constats | une INFO par zone, rien de plus | les deux mêmes INFO, plus « The sources bound to firewalld zones bobA, bobB, each of which accepts every packet from its sources, together cover 37.5% of the IPv4 address space (42.6% of its public addresses) » — en français avec une virgule décimale (formulation telle que publiée ; mesuré avec la première formulation, mêmes chiffres) |
| score | inchangé | inchangé (décidé : BOB ne peut pas juger si ces sources méritent la confiance) |

Deux zones qui couvrent ensemble toute une famille gardent l'ALERT existante ; une
zone seule garde sa propre INFO.

### Passe terrain 0.26.0 — le moteur de pare-feu de Docker, sur openSUSE

*openSUSE Leap 16.0, firewalld actif (zone `public` : dhcpv6-client, ssh), Docker
29.4.0 de la distribution (installé pour la passe, retiré ensuite avec ses 15
paquets et la politique `docker-forwarding` qu'il a écrite ; hôte redémarré). Un
conteneur publiant 8099, un autre ouvrant des connexions sortantes, sondés depuis le
réseau local. Chaque moteur mesuré depuis un état propre : après une exécution avec
le moteur iptables, la propre politique `FORWARD` DROP de Docker restait en place et
faisait paraître filtré le moteur nftables — les lignes nftables ci-dessous viennent
d'un démarrage neuf.*

| `daemon.json` | moteur dans `docker info` | 8099 depuis le réseau local | DOCKER-USER | sortie du conteneur | 0.26.0 dit |
|---|---|---|---|---|---|
| (fichier livré) | `iptables+firewalld` | répond | oui | fonctionne | contournement par iptables ; option 2 avec DOCKER-USER |
| `"firewall-backend": "nftables"` | `nftables+firewalld` | répond | **non** | fonctionne | contournement par **nftables** ; option 2 avec vos propres règles nftables |
| le même + `"iptables": false` | `nftables+firewalld` | refusé | non | pas de NAT | iptables désactivé, règles IPv4 non écrites (une table `ip6 docker-bridges` restait) ; la ligne du port dit que la zone le gouverne |

Avant 0.26.0, BOB disait « via iptables » et proposait DOCKER-USER sous le moteur
nftables, gardait « the zone does not filter it » pour le port avec
`"iptables": false`, et disait « UFW rules apply normally » sur cet hôte firewalld.
Avec le moteur nftables, Docker refusait de démarrer tant que `net.ipv4.ip_forward`
valait 0 (il ne le pose lui-même qu'avec le moteur iptables). openSUSE livre un
`/etc/docker/daemon.json` (options de journalisation, `selinux-enabled`) : le
correctif des espaces de noms utilisateur, qui n'écrit le fichier que là où il n'en
existe aucun, n'y fait rien, comme son détail le dit déjà.

### Passe terrain 0.26.0 — un firewalld arrêté et un firewalld muet, sur openSUSE

*openSUSE Leap 16.0, firewalld 2.1.2, réelle, 18 octobre 2026 ; 0.25.1 et l'arbre
0.26.0 sur le même état de l'hôte. firewalld de nouveau actif et activé ensuite,
rien laissé dans `/etc/firewalld/zones`.*

| État de l'hôte | 0.25.1 | 0.26.0 |
|---|---|---|
| firewalld actif | score 8, *Pare-feu & Réseau* 10/10, lignes OK de `firewall_rules` | 8, 10/10, pas de section `firewall_rules` |
| firewalld arrêté | 7, 7/10, « No active firewall — neither UFW nor firewalld is installed », risque HIGH | 6, **3/10**, « … firewalld is installed but not running », la note de plafond, risque HIGH ; pas de sections UFW |
| firewalld actif, `firewall-cmd` qui échoue sans sortie (un enrobage en tête du `PATH`) | 6, 6/10, « No active firewall », plancher HIGH — sur un hôte que firewalld filtrait | 7 comme borne haute, INFO `firewall.firewalld_unreadable`, risque MEDIUM, pas de plancher |
| le même, `firewall-cmd` bloqué | comme ci-dessus | comme ci-dessus ; les deux audits finissent après le délai (93 s pour les deux) |

La reprise a trouvé deux défauts dans le premier arbre 0.26.0, corrigés tous les
deux avant ce tableau : firewalld 2.1.2 affiche le « not running » de `--state` sur
**stderr**, stdout vide, code 252 — lu comme « illisible », un firewalld arrêté
perdait son alerte et son plafond (10/10) ; et la ligne de plafond du détail disait
« neither UFW nor firewalld is installed » sous l'alerte « installed but not
running ».

### Passe terrain 0.26.0 — règles INPUT ACCEPT brutes, sur Ubuntu Server

*Ubuntu Server 26.04.1, ufw 0.36 installé, réelle, 18 octobre 2026. Trois règles
brutes mises en tête d'INPUT : `--dport 8099 -j ACCEPT`, `-i lo -j ACCEPT`, une
règle `-m mark --mark 0x20000/0x20000 -j ACCEPT` telle que kube-router l'écrit ;
écoutes sur 8097 et 8099 ; sondées depuis le réseau local. 0.25.1 et l'arbre 0.26.0
lancés sur le même état de l'hôte ; tout retiré ensuite, les lourds services snap
mis en pause pendant la passe puis redémarrés.*

| UFW | 8099 / 8097 depuis le réseau local | 0.25.1 | 0.26.0 |
|---|---|---|---|
| inactif | — | *Pare-feu & Réseau* 1/10, `iptables_bypass` −6 (les trois règles, `-i lo` compris), *UFW RULES ANALYSIS* affichée | 3/10 (le plafond d'UFW inactif), pas d'`iptables_bypass`, pas de section des règles UFW ; le journal UFW vide est une INFO |
| actif (refus par défaut) | **8099 ouvert**, 8097 filtré, SSH en place | 4/10, −6 | 8/10, −2 pour la seule règle `--dport` ; la règle de marque INFO ; `-i lo` non rapporté |

### Banc 0.26.0 — une chaîne à politique accept qui finit par tout rejeter

*Espace de noms réseau sur la machine de développement (espace de noms
utilisateur, root associé), une écoute sur 8097 et 8099 sondée depuis un second
espace de noms par une paire veth, `ufw` masqué. 19 octobre 2026.*

| Jeu de règles (8097 accepté, puis) | 8099 | 0.25.1 | 0.26.0 avant la correction | 0.26.0 |
|---|---|---|---|---|
| nft `policy accept`, dernière règle `reject` | refusé | « no active firewall », −3 | le même, plafonné à 3/10 | filtre (`firewall.netfilter_active`), pas de déduction |
| iptables-nft `-P INPUT ACCEPT`, dernière `-j REJECT` | refusé | le même | le même | comme nft ; la règle `-i lo`, affichée `iifname "lo" counter … accept`, n'est plus lue comme manquante (−1) |

Un `reject` avec une condition (`ip protocol tcp … reject with tcp reset`) laisse le
reste à la politique ; une règle accept-tout au-dessus du reject l'emporte.

### Passe terrain 0.26.0 — Docker à côté de firewalld, StrictForwardPorts, sur Debian

*Debian 13.7, firewalld 2.3.1 et docker.io 26.1.5 installés pour la passe (73
paquets avec tcpdump, purgés ensuite), un conteneur busybox publiant 8099, sondé
depuis 192.168.1.10 ; nftrace et tcpdump sur l'hôte. 19 octobre 2026.*

| `StrictForwardPorts` | 8099 depuis le réseau local | ce que firewalld a fait | BOB |
|---|---|---|---|
| `no` (par défaut) | ouvert | `filter_FORWARD` : `ct status dnat accept` | ALERT, le port contourne le pare-feu de l'hôte (−1 local) |
| `yes` | **rejeté** (`No route to host`) | `filter_FORWARD_dnat` : `reject with icmpx admin-prohibited` | le premier arbre 0.26.0 : la même ALERT ; désormais INFO, pas de contournement, pas de déduction |

Une première tentative, avant purge et réinstallation, a vu 8099 expirer avec `no`,
à travers des redémarrages et avec une politique `docker-forwarding` ajoutée à la
main (le SYN atteignait le conteneur, les réponses sortaient par docker0) ; elle n'a
pas pu être reproduite sur l'installation neuve et reste inexpliquée. Docker 26.1.5
n'a créé aucune politique `docker-forwarding` (Docker 29.4.0 sur openSUSE l'avait
fait).

Le réglage tel que chargé, pas tel qu'écrit (firewalld 2.3.1 seul, 44 paquets,
purgés ensuite) : démarré avec `no`, la chaîne forward tenait `ct status dnat
accept` ; le fichier passé à `yes` sans rechargement, la chaîne acceptait toujours ;
après `firewall-cmd --reload`, `ct status dnat jump filter_FORWARD_dnat` ; remis à
`no` sans redémarrage, la chaîne sautait toujours. BOB lit désormais la chaîne
chargée.

### Passe terrain 0.26.0 — zones de sources firewalld imbriquées les unes dans les autres, sur Debian

*Debian 13.7, firewalld 2.3.1 installé pour la passe (deux fois) et purgé ensuite
avec les 47 paquets qu'il avait amenés (15 d'entre eux gardés par `autoremove`
comme recommandés par des paquets installés, purgés par leur nom), réelle,
19 octobre 2026. Sources d'exécution seulement ; une écoute sur 8099 ; sondée
depuis 192.168.1.10. Zones bobA (0.0.0.0/1) et bobB (128.0.0.0/1), cible ACCEPT ;
une zone DROP qui garde ssh, liée à 192.168.1.10/32.*

| Zone DROP | 8099 depuis 192.168.1.10 | 0.26.0 avant la correction | 0.26.0 |
|---|---|---|---|
| aucune | ouvert | ALERT −3, « every client » | le même |
| `aaacarve` (triée en premier) | **jeté**, SSH en place | ALERT −3, « every client … every port is open » | ALERT −3, « every public address … except for 192.168.1.10/32 (aaacarve) » |
| `zzzcarve` (triée en dernier) | ouvert | ALERT −3 | ALERT −3, « every client » |
| `zzzcarve`, ingress-priority −10 | **jeté** | — | (comme `aaacarve`) |
| `aaacarve`, ingress-priority +10 | ouvert | — | (comme `zzzcarve`) |
| `aaacarve` sur 8.8.8.0/24 | ouvert depuis .10 | INFO « > 99.9% of the IPv4 address space (> 99.9% of its public addresses) » ; *Pare-feu & Réseau* 7/10 → 10/10, score global 8 → 9 | ALERT −3, « take > 99.9% of the public addresses … nearly all of the internet, except for 8.8.8.0/24 (aaacarve) » — décidé après la revue (au moins 99 % des adresses publiques) ; la même configuration dans la garde, non rejouée sur l'hôte |
| `trusted` sur 0.0.0.0/0 seul | ouvert | ALERT −3 | le même |
| `trusted` sur 0.0.0.0/0 + `aaacarve` | **jeté** | ALERT −3, « every client … goes through it » | ALERT −3, « … except for 192.168.1.10/32 (aaacarve) » |
| `trusted` sur 0.0.0.0/0 + `zzzcarve` | ouvert | ALERT −3 | ALERT −3, « every client » |

La même chose avec la politique à la priorité +10 (firewalld installé une
cinquième fois) : 8099 **jeté**, pas d'ALERT. Une zone de mon /32 à ACCEPT avec
`rule priority="-20" service name="ssh" accept` et `rule priority="-10"
family="ipv4" reject` : 8099 **refusé**, SSH en place ; le premier arbre 0.26.0
rapportait la zone ouverte par IPv6, elle est désormais jugée sur la famille de ses
sources.

bobA (0.0.0.0/1) et bobB (128.0.0.0/1) à ACCEPT, et une politique `bobpol` ANY →
HOST, priorité −10, cible DROP, ssh autorisé (19 octobre, firewalld installé une
quatrième fois) : 8099 **jeté**, SSH en place ; BOB : pas d'ALERT, *Pare-feu &
Réseau* 10/10. Politique retirée : 8099 ouvert.

Une zone à cible ACCEPT liée à 192.168.1.10/32 avec `rule family="ipv4" port
port="8099" protocol="tcp" reject` (19 octobre, firewalld installé une troisième
fois) : 8099 **refusé**, 8097 ouvert ; BOB disait « every port is open to those
addresses », et fait désormais suivre cette INFO de
`firewall.firewalld_open_zone_refuses_some`, liée dans `qualified_by` (terminal et
`--json-full` vérifiés sur l'hôte).

Entre zones de sources : la plus basse `ingress-priority` d'abord, puis le nom de
la zone ; la première source qui correspond l'emporte, pas la plus étroite.
`--set-ingress-priority` ne fonctionne que dans la configuration permanente
(refusé à l'exécution). Trouvés en chemin : la table des adresses publiques IPv6,
fausse depuis le premier arbre 0.26.0, et une part affichée « 100% » alors qu'il
manquait un peu pour faire le tout.

### Passe terrain 0.26.0 — Alpine : cron dans la crontab de root, awall, fail2ban sans journal

*Alpine 3.24 (OpenRC, BusyBox v1.37.0, Python 3.14.7), réelle, 18 octobre 2026.
0.25.1 et l'arbre 0.26.0 lancés sur le même état de l'hôte. awall 1.12, fail2ban
1.1 et syslog-ng 4 installés par apk pour la passe et retirés ensuite (iptables,
tiré par awall, est parti avec, comme avant la passe).*

| Mesuré | 0.25.1 | 0.26.0 |
|---|---|---|
| `--install-cron` (crond de BusyBox, pas de `/etc/cron.d`) | refusé avant la première question | un bloc entre `# BEGIN BOB cron bob-NAME` / `# END …` dans `/etc/crontabs/root`, puis `root` dans `cron.update` (sans cela crond n'a pas relu le fichier en trois minutes) ; crond a lancé la tâche à la minute prévue et le rapport a été écrit ; un changement d'horaire n'a réécrit que le bloc ; la suppression a laissé la crontab identique octet pour octet à ce qu'elle était |
| awall, une politique activée (refus en entrée, ssh gardé) | « no active front-end (UFW/firewalld) » ; *Pare-feu & Réseau* 2/10 : −2 × 3 règles INPUT et −1 × 2 règles FORWARD écrites par awall, toutes « contournant UFW » | awall et sa politique nommés dans la bannière et la section pare-feu ; 10/10 |
| awall installé, aucune politique activée, chaînes ouvertes | « neither UFW nor firewalld installed », `apk add ufw` affiché | « awall is installed but no policy is enabled » ; pas de commande ; plafonné à 3/10 |
| la prison empaquetée de fail2ban (`/var/log/messages`), syslogd de busybox, deux connexions refusées : `Total failed: 2` | « whether a syslog daemon writes it could not be established » — il en tournait un | prison SSH créditée sur son propre compte, suivie d'une INFO qui dit qu'elle repose sur ce compte (un aiguillage changé depuis ne se verrait pas) |
| le même, avant tout échec (`Total failed: 0`) | même ligne | « a syslog daemon runs, but with no systemd journal to compare against and no failure counted … not verified » |
| syslog-ng avec le propre `syslog-ng.conf` d'Alpine (auth vers `/var/log/auth.log`), une connexion refusée : `Total failed: 0` — la prison est aveugle | « not verified » | la ligne `Accepted` de la dernière session SSH est dans `/var/log/auth.log`, pas dans `/var/log/messages` : dit, avec une surcharge de `logpath` ; lancé tel qu'écrit (en root, `doas` retiré — doas sans terminal refuse), la prison a compté l'échec suivant et l'audit l'a créditée |

La réserve du fichier échantillonné (l'OK de 0.24.4) a été rejouée sur Debian 13.7
(réelle, 19 octobre 2026 ; rsyslog et fail2ban installés pour la passe et purgés
ensuite) : une prison sur `/var/log/auth.log`, deux connexions refusées,
`Total failed: 2`. 0.25.1 affichait l'OK seul ; 0.26.0 l'affiche suivi de l'INFO,
et `--json-full` donne à l'OK `qualified_by: ["fail2ban.ssh_jail_sampled_caveat"]`.
Score inchangé (8/10, pas un plafond).

awall `required` (19 octobre, dans un conteneur Alpine 3.24.2) : avec `web` qui
importe `base`, `awall enable web` laissait `awall list` afficher `base required` et
`web enabled` ; BOB ne nommait que `web`, et nomme désormais `web, base (required)`.

Mesuré en chemin : syslog-ng 4 se nomme `syslog-ng-main` dans `/proc/<pid>/comm` ;
un fail2ban redémarré n'a pas compté les échecs déjà présents dans son fichier, dans
la fenêtre `findtime` ; arrêter le `syslog` d'OpenRC arrête `crond`
(`need logger`), qui ne revient pas quand un journaliseur redémarre.

### Passe terrain 0.26.1 — un audit de l'hôte Mint, et sa reprise

*Linux Mint 22.3 (noyau 7.0, ufw 0.36.2 avec `IPV6=no`, Python 3.12), réelle.
0.26.0 l'a audité le 20 octobre 2026 (`--exhaustive`, puis une exécution normale) ;
l'arbre 0.26.1 l'a rejoué en root le 22 octobre 2026. Rien d'installé pour la
passe. Une correction issue de l'audit était sur l'hôte, pas dans BOB : un fichier
d'appoint sudoers de test laissé depuis juin, qui donnait `python3` sans mot de
passe, a été retiré par son propriétaire.*

| Mesuré | 0.26.0 | 0.26.1 |
|---|---|---|
| ip6tables INPUT `-P DROP`, `-j evpn.INPUT` (ExpressVPN), `-j LIBVIRT_INP` (libvirt), `-i lo -j ACCEPT`, les deux chaînes vides ; sshd sur `[::]:22`, lien local seulement | « BOB cannot show whether the local network reaches them » ; l'OK des ports disait chaque interface filtrée par UFW | entrée IPv6 fermée, les chaînes nommées, seule l'entrée jugée ; l'OK des ports dit fermé « by the host's rules » pour IPv6 |
| `/var/log/ufw.log` 3 jours, `ufw.log.1` les 7 d'avant (quelque 10 000 blocages les 7 derniers jours) | « 3 day(s) of logs available », « 1764 blocked attempt(s) over 7 day(s) » | « N day(s) in /var/log/ufw.log; rotated files are not read », le verdict sur les jours couverts (5 à la reprise) |
| un boîtier TV, 192.168.1.50 : de l'UDP unicast vers 413 (20 octobre) et 567 (22 octobre) ports hauts distincts, aucun vers 5353/1900 | « likely IoT discovery traffic (mDNS/SSDP/UPnP), not an attack » | le protocole et le nombre de ports ; « BOB does not identify this traffic » |
| `~/.config/bob/history.jsonl` root:root 0600, 56 Ko | `bob --history` : « No score history found » | « exists but cannot be read … owned by root, mode 0600 » ; après un `sudo bob`, devuser:devuser et lu |
| `--exhaustive` après une exécution normale, puis une exécution normale | « This run could read less of the host », « 6 new info notice(s) », puis « 4 info notice(s) resolved » | « not run the same way (… now, not recorded before) » : sections et compteurs exhaustifs laissés de côté |
| `/` et `/home` en ext4 simple, swap simple | la racine nommée, `/home` non | `/home` et le swap nommés dans le détail, même −1 |

### Banc 0.26.1 — INPUT IPv6 et les chaînes vers lesquelles il saute

*Espace de noms réseau avec une sonde IPv6 (ULA) depuis un espace de noms pair, une
écoute sur [::]:8099, ip6tables 1.8.10 (nf_tables), Linux 7.0, 22 octobre 2026.
INPUT à politique DROP avec `-j evpn.INPUT`, `-j LIBVIRT_INP`, `-i lo -j ACCEPT`
(la forme de la Mint), puis chaque variante ci-dessous.*

| La chaîne utilisateur / INPUT tient | [::]:8099 | BOB (pas d'adresse globale) |
|---|---|---|
| rien (la forme de la Mint) | fermé | bloqué |
| ACCEPT ICMPv6 et 8099/tcp | **ouvert** | réserve son verdict |
| LOG, puis ACCEPT ICMPv6 et 8099 | **ouvert** | réserve son verdict |
| RETURN, puis INPUT qui accepte ICMPv6 et 8099 après le saut | **ouvert** | réserve son verdict |
| LOG et RETURN seulement | fermé | bloqué |
| un RETURN dans INPUT même, puis INPUT qui accepte ICMPv6 et 8099 | fermé (la politique s'applique) | réserve son verdict — trop prudent |
| ACCEPT ICMPv6 seulement | fermé | réserve son verdict — un ACCEPT |
| DROP | fermé | bloqué |

Le vrai ufw 0.36.2 à `IPV6=no` dans le même banc d'espaces de noms a laissé
exactement `-P INPUT DROP`, `-P FORWARD DROP`, `-P OUTPUT DROP`,
`-A INPUT -i lo -j ACCEPT`, `-A OUTPUT -o lo -j ACCEPT` : la seule table pour
laquelle BOB dit « IPv6 is unusable on this host ».

### Passe terrain 0.33.0 — une clé d'hôte DSA, servie ou non

*Linux Mint 22.3 (OpenSSH 9.6p1) et Ubuntu Server 26.04.1 (OpenSSH 10.2p1),
réelles, 11 novembre 2026, une clé DSA jetable de 1024 bits et un fichier
d'appoint, un retour arrière armé avant ; oracle `ssh-keyscan -t dsa` contre le
sshd en marche ; tout retiré après.*

| Configuration de sshd | OpenSSH 9.6 | OpenSSH 10.2 |
|---|---|---|
| clé au chemin par défaut, aucune ligne | non servie | non servie |
| `HostKeyAlgorithms +ssh-dss` seulement | non servie | `sshd -t` refuse `+ssh-dss` |
| une ligne `HostKey` la nomme, algorithmes par défaut | non servie | non servie |
| une ligne `HostKey` et `HostKeyAlgorithms +ssh-dss` | **servie** | `sshd -t` refuse `+ssh-dss` |

Sur la Mint : clé sur le disque seulement, 0.32.0 `ssh.host_key_dsa` WARN −1,
0.33.0 `ssh.host_key_dsa_unused` INFO 0 ; clé servie, WARN −1 sous les deux. Le
correctif ne régénère plus la clé d'hôte ed25519 existante.

### Passe terrain 0.33.0 — règles FORWARD pesées face au mécanisme qui tourne

*Ubuntu Server 26.04.1, réelle, 11 novembre 2026, UFW 0.36.2 activé avec un retour
arrière armé avant, MicroK8s 1.35.6, docker.io 29.1.3 et wireguard-tools
installés pour le banc et purgés après ; `--check=firewall_drivers --profile
server`.*

| Cas | 0.32.0 | 0.33.0 |
|---|---|---|
| MicroK8s en marche, plus `-i bobwg0` (interface inexistante) | 0 | −1 |
| MicroK8s en marche, ses deux propres règles | 0 | 0 |
| MicroK8s arrêté (ses deux règles laissées), Docker en marche | 0 | −2 |
| le même, plus `-i docker0`, Docker en marche | 0 | −2 (`docker0` excusée) |
| WireGuard actif, une passerelle `-i bobwg0 -o enp3s0`, MicroK8s arrêté | 0 | −2 (la passerelle excusée) |

Le banc a mesuré la première version de la règle ; la règle publiée a été resserrée
après la revue (une interface existante que BOB ne sait pas attribuer reste
excusée ; chaque interface jugée pour elle-même) et vérifiée dans le code contre
ces cinq cas avec les interfaces de l'hôte du banc, mêmes résultats — non rejouée
sur l'hôte. Les noms des greffons Kubernetes et le `virbr` de libvirt n'ont pas été
mesurés.

### Passe terrain 0.33.0 — règles nft propres à IPv6 et verdict de port IPv4

*Installation de test Linux Mint 22.3 (nftables 1.0.9), réelle, 11 novembre 2026,
un espace de noms réseau éphémère, des écoutes sur 8099 en IPv4 et IPv6, une vraie
connexion comme oracle.*

| Chaîne input `inet` | Oracle IPv4 | 0.32.0 IPv4 | 0.33.0 IPv4 |
|---|---|---|---|
| policy accept, `meta nfproto ipv6 tcp dport 8099 drop` | ouvert | UNKNOWN | ACCEPT par défaut |
| policy drop, `meta nfproto ipv6 tcp dport 8099 accept` | fermé | UNKNOWN | DROP par défaut |
| policy drop, `ip6 saddr fd77::/64 tcp dport 8099 accept` | fermé | UNKNOWN | DROP par défaut |
| policy drop, `meta nfproto ipv4 tcp dport 8099 accept` | ouvert | UNKNOWN | ACCEPT par règle |
| policy accept, `icmpv6 type echo-request drop` | ouvert | UNKNOWN | ACCEPT par défaut |

Les verdicts IPv6 n'ont pas changé (la règle `icmpv6` sans port laisse toujours
IPv6 inconnu).

### Passe terrain 0.33.0 — Docker et Podman sur un même hôte, et Podman sans root

*Fedora 44, réelle, 11 novembre 2026, Podman 5.8.1, moby-engine installé pour le
banc et retiré après, un utilisateur jetable avec un conteneur sans root (retiré
après), un retour arrière du pare-feu armé avant ; oracle `podman ps` en root et en
tant que cet utilisateur, et `docker ps` ; `--check=docker_hardening`.*

| Cas | 0.32.0 | 0.33.0 |
|---|---|---|
| Podman seul : un conteneur root privilégié, un sans root | privilégié −1, sans root non mentionné | privilégié −1, `rootless_unexamined` (un plafond) |
| + Docker en marche (un conteneur) | le conteneur Podman privilégié non vu, 0 | les deux moteurs interrogés, privilégié −1 |
| Docker arrêté (`docker` et `docker.socket`), Podman comme ci-dessus | « No running containers — nothing to audit » | `runtime_unreachable` docker, privilégié −1 |

BOB n'a rien lancé en tant qu'utilisateur jetable : le conteneur sans root a été vu
par son processus `conmon` dans `/proc`.

### Passe terrain 0.33.0 — l'instantané Timeshift le plus récent et les touches d'un terminal sans mode keypad

*Linux Mint 22.3 : le bureau quotidien en lecture seule sans root, et l'installation
de test (root, un `timeshift.json` et deux dossiers d'instantanés datés écrits pour
le banc et retirés après), réelles, 11 novembre 2026.*

- Timeshift, planification hebdomadaire : l'instantané le plus récent du bureau
  avait trois jours, actif sous les deux versions ; le plus récent de
  l'installation de test 66 jours, « Backup solution active: timeshift » sous
  0.32.0, installé avec son âge sous 0.33.0.
- `--manage-logs` dans un pseudo-terminal (TERM=xterm, rendu par pyte), trois
  rapports : `ESC [ D` dans l'aperçu, 0.32.0 « Confirm deletion below », 0.33.0 le
  rapport plus ancien (2/3, puis 3/3) ; `ESC [ C` et la forme keypad `ESC O D`
  déplacent ; Esc seul revient à la liste. Aucun rapport supprimé.

### Passe terrain 0.32.0 — certificats Kubernetes vérifiés avant toute requête

*MicroK8s 1.35.6 sur Ubuntu Server 26.04.1 (9 et 11 novembre 2026), k3s
v1.37.2+k3s1 et kubeadm 1.37.2 avec containerd 2.4.2 sur Fedora 44 (10 et
11 novembre 2026), vrais nœuds, retirés après.*

| Distribution | kubelet 10250 vérifié par | serveur d'API vérifié par | 127.0.0.1 dans le certificat |
|---|---|---|---|
| MicroK8s | `certs/ca.crt` | `certs/ca.crt` (16443) | kubelet non, API oui |
| k3s (serveur) | `server/tls/server-ca.crt` | `server-ca.crt` (6443) | oui, oui |
| kubeadm | `/var/lib/kubelet/pki/kubelet.crt` (autosigné) | `pki/ca.crt` (non sondé par BOB) | non, non |

0.32.0 sur chaque nœud en marche : certificats vérifiés, les sondes anonymes
envoyées (réponses 401), constats comme sous 0.31.4. Un faux `k3s-server` servant
son propre certificat autosigné sur 10250 : `kubernetes.kubelet_tls_mismatch`, non
interrogé (0.30.0 avait lu cette mise en place comme « the kubelet requires
authentication »). kubeadm sur Fedora demandait `failSwapOn: false` (le swap zram
revient après `swapoff -a`).

### Passe terrain 0.32.0 — le routage lu tel qu'il tourne, et FORWARD à côté d'un UFW actif

*Ubuntu Server 26.04.1, réelle, 11 novembre 2026, docker.io 29.1.3 et
wireguard-tools installés pour le banc et purgés après, MicroK8s arrêté pendant
celui-ci ; UFW 0.36.2 activé avec un retour arrière du pare-feu armé avant, rétabli
après.*

| État | 0.31.4 | 0.32.0 |
|---|---|---|
| Docker en marche | routage vu | routage vu |
| Docker arrêté (docker0, ses 15 règles, /var/lib/docker restent) | routage vu | ne route pas : `ip_forward_enabled` WARN −1 |
| WireGuard configuré, pas d'interface | routage vu | ne route pas |
| interface WireGuard active (`DEVTYPE=wireguard` ; un `tun` n'en a pas) | routage vu | routage vu |
| UFW actif, MicroK8s arrêté (ses deux règles ACCEPT du réseau des pods laissées dans FORWARD), rien d'autre ne route | −3 | −3 |
| le même, Docker installé et arrêté | 0 | `iptables_forward_bypass` ×2 + `ip_forward_enabled`, −3 |

Docker 29 n'écrit que des sauts (`DOCKER-USER`, `DOCKER-FORWARD`) dans FORWARD,
aucun ACCEPT. Tant que quelque chose route, chaque ACCEPT de FORWARD est excusé,
quel que soit son auteur (inchangé).

### Passe terrain 0.32.0 — un port qu'une règle admet sans rien qui écoute

*Ubuntu Server 26.04.1 (snap Nextcloud 35.0.2), réelle, 11 novembre 2026, UFW
activé avec un retour arrière armé avant, rétabli après.*

`ufw allow 443/tcp` sans rien sur 443 : `services.exposed.nextcloud` ALERT −2 sous
0.31.4, `services.exposure.not_listening` INFO sous 0.32.0 ; le port 80, sur lequel
Apache écoutait, ALERT −2 sous les deux.

### Passe terrain 0.32.0 — les tables IPv6 legacy à côté de nftables

*Ubuntu Server 26.04.1, réelle, 11 novembre 2026, un espace de noms réseau
éphémère, des écoutes sur 8098/8099 en IPv4 et IPv6.*

| Tables IPv6 legacy | Oracle (8099, IPv6) | 0.31.4 | 0.32.0 |
|---|---|---|---|
| chargées, vides | ouvert | ACCEPT | ACCEPT |
| filter INPUT jette 8099 | fermé | ACCEPT | DROP |
| filter INPUT politique DROP | fermé | ACCEPT | DROP |
| raw PREROUTING jette 8099 | fermé | ACCEPT | DROP |
| nft jette 8099, legacy l'accepte | fermé | DROP | DROP |
| chargées, `ip6tables-legacy` illisible | fermé | ACCEPT | UNKNOWN |

`iptables-legacy` et `ip6tables-legacy` sont un seul binaire
(`xtables-legacy-multi`) : cacher l'un cache l'autre.

### Passe terrain 0.32.0 — une clé d'hôte RSA de moins de 2048 bits, servie ou non

*Linux Mint 22.3 (OpenSSH 9.6p1) et Ubuntu Server 26.04.1 (OpenSSH 10.2p1),
réelles, 11 novembre 2026, un retour arrière qui restaure la clé d'origine armé
avant ; oracle `ssh-keyscan -t rsa` contre le sshd en marche.*

| Configuration de sshd, clé RSA de 1024 bits | Servie | 0.31.4 | 0.32.0 |
|---|---|---|---|
| aucune ligne `HostKey` | oui | INFO | `ssh.host_key_rsa_weak` WARN −1 |
| lignes `HostKey` sans la clé RSA | non | INFO | INFO `_unused` |
| `HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256` | non | INFO | INFO `_unused` |
| `HostKeyAlgorithms -rsa-sha2-*` | non | INFO | INFO `_unused` |
| lignes `HostKey` qui nomment la clé RSA | oui | INFO | WARN −1 |

La commande de correction lancée sans terminal s'arrête au « Overwrite (y/n)? » de
`ssh-keygen` ; avec la réponse `y`, elle écrit une clé de 4096 bits. Elle contient
`&&`, `--fix` ne la lance donc jamais sans surveillance.

### Passe terrain 0.32.0 — quatre textes tenus à ce qui a été mesuré, et l'aperçu des journaux

*Installation de test Linux Mint 22.3 (clamav-daemon et debsums installés pour le
banc), le bureau Mint en lecture seule sans root (Timeshift), Fedora 44 (samba
4.24.0, firewalld), réelles, 11 novembre 2026.*

- ClamAV : le `LocalSocketMode 666` du paquet donne `srw-rw-rw- clamav:clamav`,
  dossier `drwxr-xr-x` ; 0.32.0 les affiche dans le constat.
- Timeshift (mode rsync) : `timeshift.json` excluait le dossier personnel,
  `/var/lib/libvirt/**` et `/root/**` pendant que la section des sauvegardes lisait
  « active » ; 0.32.0 les liste. Mode BTRFS, lu dans la source de Timeshift
  seulement : la liste n'est pas appliquée.
- debsums sur un vrai hôte : 21 fichiers de paquets diffèrent (le
  `distribution.ini` de Firefox, des icônes) ; la limite des empreintes locales se
  trouve désormais aussi sous ce constat.
- NetBIOS sur Fedora : avec `nmb` lancé par son unité, l'entrée de registre de
  0.31.4 gère déjà 137/138 ; avec `nmbd` démarré en dehors, 0.31.4 affichait la
  formulation UFW, 0.32.0 celle de firewalld.
- `--manage-logs` ←/→ dans un vrai terminal par `ssh -tt` : les séquences du mode
  keypad (`\eOD`, `\eOC`) fonctionnent ; la forme du mode normal (`\e[D`) est lue
  comme Esc puis une lettre, dans chaque écran de BOB, avant et après 0.32.0.

### Passe terrain 0.31.4 — le démon NetBIOS de Samba, et les unités `smb` / `nmb` de Fedora

*Ubuntu Server 26.04.1 (samba 4.23.6), réelle, 9 novembre 2026, retour arrière du
pare-feu armé avant l'activation d'UFW, tout rétabli après ; Fedora 44 (samba
4.24.0, firewalld, le service `samba` ajouté à la zone par défaut à l'exécution et
retiré après), réelle, 10 novembre 2026, 0.31.3 et 0.31.4 côte à côte.*

| Hôte, état | 0.31.3 | 0.31.4 |
|---|---|---|
| Ubuntu, `disable netbios = yes` (systemd saute nmbd) | — | `services.state.condition_unmet` (INFO) |
| Ubuntu, nmbd en marche, UFW `Samba` autorisé depuis 192.168.1.0/24 | 137/138 non pesés | `services.exposure.open_local` pour les deux, aucun point |
| Ubuntu, `Samba` autorisé aussi depuis partout | 137/138 non pesés | `services.exposed.samba_netbios` WARN −1 chacun ; l'ALERT −2 de Samba pour 445 et 139 inchangée |
| Fedora, `smb` arrêté et désactivé, `nmb` en marche | Samba lu en marche | Samba installé et arrêté (INFO) ; nmbd sur 137/138 (firewalld, INFO) ; score inchangé |
| Fedora, les deux arrêtés | Samba INFO | le même, nmbd INFO à côté |
| Fedora, `smb` en marche, `nmb` arrêté | Samba OK | Samba OK |
| Fedora, `smb` activé et arrêté, `nmb` en marche | Samba OK | `services.state.inactive_enabled` WARN −1 (10 → 9) |

Sous firewalld, la section des services ne pèse aucun port, dans aucune des deux
versions. Avec nmbd en marche, la section des ports ne liste plus 137/138 : ils
appartiennent à un service du registre en marche.

### Passe terrain 0.31.4 — Timeshift lu d'après sa planification et ses instantanés

*Linux Mint 22.3 (timeshift 25.12.4), lue sans root, réelle, 9 novembre 2026 ;
Ubuntu Server 26.04.1 avec Timeshift installé pour la passe (un périphérique loop
de 400 Mo comme support de sauvegarde) et purgé après, réelle, 10 novembre 2026.*

| État | 0.31.3 | 0.31.4 |
|---|---|---|
| Mint : planification hebdomadaire, support monté, 2 instantanés | actif | actif, « 2 snapshot(s) …, the newest … » |
| Ubuntu : pas de timeshift.json | installé seulement | installé seulement |
| toutes les planifications coupées, support non monté | actif | installé seulement, non lu : non monté |
| support monté, jamais écrit | actif | installé seulement, aucun instantané |
| planification quotidienne, support non monté (aussi après `timeshift --create`, qui le démonte) | actif | actif, non lu : non monté |
| planification quotidienne, support monté, un instantané | actif | actif, « 1 snapshot(s) … » |
| planification quotidienne, support monté, dossier des instantanés vidé | actif | installé seulement, aucun instantané |

### Passe terrain 0.31.4 — la commande de vérification de libvirt

*Fedora 44, libvirt 12.0 (réseau `default` actif), réelle, 10 novembre 2026 ; le
moteur de pare-feu passé à iptables dans /etc/libvirt/network.conf pour la
deuxième ligne et rétabli après.*

| Moteur de pare-feu de libvirt | `iptables -L FORWARD \| grep virbr0` (0.31.3) | `… -v --line-numbers` (explication de 0.31.3) | `iptables -S \| grep -w virbr0` | `nft list ruleset \| grep -w virbr0` |
|---|---|---|---|---|
| nftables (tel que livré) | 0 | 0 | 0 | 38 |
| iptables (par iptables-nft 1.8.11) | 0 | 0 | 13 | 47 |

0.31.4 affiche les deux dernières ; lancée telle qu'affichée, elle a trouvé 38
lignes. Aucune VM ne tournait (`virbr0` éteinte) : les règles viennent avec le
réseau ; aucun trafic n'a été mesuré. `<forward mode='none'/>` (le réseau isolé de
l'explication) a été accepté par `virsh net-define`.

### Passe terrain 0.31.4 — send_redirects dans des espaces de noms réseau

*Ubuntu Server 26.04.1 (Linux 7.0), réelle, 9 novembre 2026 : un segment avec un
hôte, l'hôte testé comme passerelle et une seconde passerelle, cinq pings par
cas.*

| forwarding | send_redirects | le paquet sort par | redirections | pings |
|---|---|---|---|---|
| coupé | 0 ou 1 | l'une ou l'autre interface | 0 | 0/5 |
| actif | 0 | la même / une autre interface | 0 / 0 | 5/5 / 5/5 |
| actif | 1 | l'interface par laquelle il est entré | 4 | 5/5 |
| actif | 1 | une autre interface (un NAT) | 0 | 5/5 |

La valeur `forwarding` propre à l'interface décide (conf/all 0, l'interface 1 : 4
redirections ; conf/all 1, l'interface 0 : rien de transféré). BOB a alors nommé
les interfaces calico, la liaison montante et `default` sur le nœud MicroK8s, et
dit « No interface forwards » dans un espace de noms où le forwarding était coupé.

### Passe terrain 0.31.3 — un serveur k3s sur Kali, à côté de Docker

*Kali Rolling (noyau 6.19.14, systemd 260, Docker et son containerd en marche, le
`secure_path` de sudo sans `/usr/local/bin`), réelle, 8 novembre 2026. k3s
v1.37.2+k3s1, le binaire officiel (sha256 vérifié contre la liste de la
publication), lancé comme une unité systemd telle que l'installeur l'écrit, et à la
main ; `--disable traefik,metrics-server,local-storage,servicelb`. Le disque était
plein à 95 % : les seuils d'éviction du kubelet ont été abaissés à 1 % pour la
passe.*

| Mesuré | 0.31.2 | 0.31.3 |
|---|---|---|
| réglages d'origine, un pod privilégié dans `default` | « 0 pod(s) outside kube-system … no container with every Linux capability » (OK) : `k3s` n'est pas dans le PATH de sudo, et `/usr/bin/ctr` lisait le containerd de Docker ; le serveur d'API non lu | le pod rapporté, WARN −1 ; le serveur d'API lu : Node,RBAC, la lecture anonyme refusée (401), cluster-admin lié à `system:masters` seulement (OK) |
| `kube-apiserver-arg: authorization-mode=AlwaysAllow` (dans `config.yaml.d`) | non lu | ALERT −2 ; l'entrée retirée et k3s redémarré → Node,RBAC, l'alerte disparue |
| `anonymous-auth=true`, l'utilisateur anonyme autorisé à lister les espaces de noms, cluster-admin lié à `system:authenticated` | non lu | WARN −1 (200) et ALERT −3 ; l'entrée retirée, k3s redémarré, la liaison supprimée → 401, OK |
| k3s démarré à la main (sa sortie absente du journal) | non lu | non lu (dit, le score est un plafond) ; ses pods lus |
| le fichier d'arguments d'un MicroK8s installé et arrêté laissé à côté de k3s (`AlwaysAllow`, `--secure-port=16443`, pas de processus `kubelite`) | ALERT −2 « authorization-mode is AlwaysAllow » pour un serveur d'API qui ne tourne pas — mesuré aussi sur Ubuntu Server 26.04 le 6 novembre 2026, MicroK8s 1.35.6 arrêté | le fichier non lu ; le serveur d'API de k3s lu : Node,RBAC, 401, OK — confirmé sur cette Ubuntu Server le 8 novembre 2026, MicroK8s arrêté (pas de `kubelite`) et k3s sous systemd |

Mesuré en chemin : k3s efface sa ligne de commande (`/proc/<pid>/cmdline` lit
`k3s server` quels que soient ses options ou ce que pose `config.yaml`) ;
`--advertise-port` dans la ligne de démarrage du serveur d'API n'est pas le port
sur lequel k3s écoute (7000 annoncé, 6443 écouté) ; sous AlwaysAllow, le serveur
d'API coupe l'authentification anonyme (« AnonymousAuth is not allowed with the
AlwaysAllow authorizer. Resetting AnonymousAuth to false. »), une lecture anonyme
répond donc 401 quoi que dise `--anonymous-auth` ; changer `https-listen-port`
après un premier démarrage laisse les propres kubeconfigs de k3s sur l'ancien port
interne, et k3s sort.

### Passe terrain 0.31.3 — FORWARD à DROP sur un nœud MicroK8s

*Ubuntu Server 26.04.1 (4 CPU, 3 Go, ufw inactif, les snaps applicatifs de l'hôte
arrêtés pour la passe), réelle, 8 novembre 2026. MicroK8s 1.35.6 (calico, ses
règles dans les tables iptables legacy ; la commande `iptables` est celle de
nf_tables). Les tests ont tourné dans l'espace de noms réseau d'un pod de test
(`nsenter`) ; les quatre tables ont été sauvegardées et un retour arrière armé
avant tout changement.*

| Politique FORWARD | pod → DNS d'un pod | pod → service DNS | pod → service d'API | pod → internet | BOB |
|---|---|---|---|---|---|
| ACCEPT (nft et legacy), telle que trouvée | répond | répond | répond | répond | WARN −1, `sudo iptables -P FORWARD DROP` |
| DROP dans la table nft (la commande de BOB, telle qu'affichée) | répond | répond | répond | répond | OK « DROP (recommended) » |
| DROP dans la table legacy aussi | répond | répond | répond | répond | OK |
| le même, 60 s plus tard | répond | répond | répond | répond | — |

La réponse que la passe 0.31.0 n'avait pas pu donner (le réseau des pods du nœud
était cassé avant tout changement) : le conseil de BOB ne coupe pas les pods d'un
nœud MicroK8s, comme il ne coupait pas ceux d'un nœud k3s (0.25.1). Restaurer une
copie des tables prise avant qu'un pod existe a coupé ce pod — la copie n'avait pas
les chaînes que calico avait ajoutées pour lui ; un pod créé ensuite a répondu tout
de suite. `kubectl exec` échouait sur ce nœud : le certificat du kubelet nommait
toujours l'adresse qu'il avait avant le changement de routeur.

### Passe terrain 0.31.3 — règles UFW sur les interfaces des pods, et corrections appliquées telles qu'affichées, sur un nœud MicroK8s

*Ubuntu Server 26.04.1 (MicroK8s 1.35.6, calico), réelle, 8 novembre 2026.
Chaque correction affichée par BOB a été lancée telle qu'affichée, puis l'outil du
service et BOB interrogés de nouveau ; l'état a été rétabli ensuite. UFW a été
activé pour la passe avec un retour arrière armé d'abord ; les ports ont été sondés
depuis un autre hôte du réseau local, en IPv4.*

| Section | Constat | Correction telle qu'affichée | Après |
|---|---|---|---|
| auditd | aucune règle chargée, −1 | le fichier de règles + `augenrules --load` | `auditctl -l` : 5 règles ; constat disparu |
| sysctl | `send_redirects` actif, −1 (et log_martians, suid_dumpable, swappiness, INFO) | `sysctl -w` + `99-hardening.conf` | `sysctl` confirme ; l'interface d'un nouveau pod est arrivée à 0 |
| fail2ban | service arrêté, −1 | `systemctl enable --now fail2ban` | actif, prison sshd ; constat disparu |
| fail2ban | aucune prison active, −1 | une vérification, pas une correction (`fail2ban-client status sshd`), et un texte : activer la prison sshd dans jail.local | la modification seule laissait 0 prison ; `fail2ban-client reload` l'a démarrée — le texte dit désormais de recharger |

| UFW en refus par défaut, règles telles que MicroK8s les documente (`allow in on cali+`, `allow in on vxlan.calico`) et `allow 22/tcp` | 0.31.2 | 0.31.3 | depuis le réseau local |
|---|---|---|---|
| 22 (SSH) | ALERT −2 | ALERT −2 | répond |
| 445, 139 (Samba), 80 (Nextcloud) | ALERT −2 chacun, « UFW rule allows from any address (Anywhere) » | couvert par le refus par défaut | refusé |
| 443 (Nextcloud, sans écoute) | ALERT −2 | sans écoute | — |
| sections des ports et d'IPv6 | « a UFW rule that names no port admits it » | couvert par le refus par défaut | refusé |

Les interfaces `cali*` de calico ne tiennent que des adresses de lien local et
`vxlan.calico` un /32 ; l'interface du réseau local tient le /24, un /64 et les deux
routes par défaut.

### Passe terrain 0.31.3 — libvirt compté tant que son réseau route

*Ubuntu Server 26.04.1, libvirt 12.0.0 installé pour la passe et purgé ensuite,
MicroK8s arrêté pour que libvirt soit le seul candidat au routage ; réelle,
9 novembre 2026.*

| État de libvirt | /run/libvirt/network | 0.31.2 | 0.31.3 |
|---|---|---|---|
| réseau `default` actif (`<forward mode='nat'>`, virbr0) | `default.xml` | ip_forward 1 : OK, démon de routage | le même |
| `default` détruit, libvirt installé, ip_forward toujours à 1 | pas de `default.xml` (un `default.pid` reste) | OK, démon de routage | `firewall_drivers.ip_forward_enabled` WARN −1 |
| un réseau isolé (pas de `<forward>`) | `bobiso.xml` | — | ne route pas |
| chaque démon libvirt arrêté, `default` actif | `default.xml`, virbr0 et dnsmasq toujours là | — | route : le réseau survit à ses démons |
| `virt.bypass_risk` (« libvirt/KVM detected — virbr0 bridge interface may insert iptables rules », WARN, sans points), libvirt installé, `default` détruit | pas de `default.xml` | dit | non dit (dit tant que `default` est actif, dans les deux versions) |

La correction de BOB pour la deuxième ligne, appliquée telle qu'affichée
(`sysctl -w net.ipv4.ip_forward=0` et `99-hardening.conf`), a effacé le constat ;
redémarrer le réseau a remis ip_forward à 1 de lui-même, et BOB l'a de nouveau lu
comme routant. Sur cet hôte, le pare-feu était inactif : son plafond de score a
absorbé le −1.

### Passe terrain 0.25.1 — doas sur Alpine

*Alpine 3.24 (OpenRC, BusyBox, doas, Python 3.14.7), réelle, 17 octobre 2026.
L'arbre de travail 0.25.1 copié vers un compte d'opérateur dédié, doté d'une règle
doas `permit nopass` temporaire (retirée ensuite).*

| Mesuré | Résultat |
|---|---|
| `doas env` | `DOAS_USER` nomme l'opérateur ; `HOME=/root`, `USER=root` |
| `--ignore`, `--install-completion`, un audit complet — tous par doas | tout ce qui est propre à l'utilisateur arrive dans le `~/.config/bob` de l'opérateur, qui en est propriétaire ; le lien `/usr/local/bin/bob` est créé ; la bannière nomme l'opérateur ; les propres fichiers BOB de root inchangés |
| `--explain ssh.password_auth`, un audit verbeux par doas | chaque commande affichée lit `doas` ; plus aucun mot de commande `sudo` dans la sortie (texte des constats compris, une fois que 0.25.1 lui a appliqué le mot de l'hôte) |
| lancer BOB sans doas | « This script must be run as root: doas bob » |
| `--install-cron` | **Alpine n'a pas de `/etc/cron.d`** (le crond de BusyBox lit `/etc/crontabs/`) : l'assistant posait toutes les questions, écrivait `/usr/local/bin/bob-NAME`, puis échouait sur le fichier cron et laissait le script. 0.25.1 refuse avant la première question, dit comment planifier un audit avec la crontab de root, et retire le script si une écriture cron échoue malgré tout |

### Passe terrain 0.25.1 — AppArmor sous OpenRC sur Alpine

*Le même hôte Alpine 3.24, 17 octobre 2026. Ligne de commande du noyau et niveaux
d'exécution rétablis ensuite ; les paquets `apparmor` et `apparmor-profiles`
laissés installés.*

| Étape | Mesuré |
|---|---|
| démarrage d'origine | `/sys/kernel/security/lsm` sans `apparmor` ; BOB : AppArmor éteint dans le noyau, ajouter `apparmor=1 security=apparmor` |
| ce conseil appliqué (GRUB, redémarrage) | AppArmor actif dans le noyau, 145 fichiers de profils dans `/etc/apparmor.d`, **0 chargé**, service arrêté. 0.25.0 demandait d'installer les paquets de profils (installés) et ne connaissait pas le nom apk ; 0.25.1 dit que les fichiers sont là et non chargés, et affiche `doas rc-update add apparmor boot && doas rc-service apparmor start` |
| cette commande appliquée telle qu'affichée | 161 profils chargés ; BOB : « AppArmor enforcing — 78 profile(s) enforce, 5 complain » |
| redémarrage | le verdict tient (service dans le niveau d'exécution `boot`) |

La correction contient `&&`, `--fix --apply` la liste donc comme étape manuelle au
lieu de la lancer ; c'est la règle existante pour les opérateurs du shell.

### Passe terrain 0.25.1 — firewalld démarré depuis l'arrêt, sur openSUSE

*openSUSE Leap 16.0 (firewalld 2.1.2, moteur nftables, NetworkManager 1.52,
SELinux enforcing, Python 3.13.14), réelle, 17 octobre 2026. firewalld arrêté et
désactivé, la connexion filaire mise dans une zone NetworkManager `bobzone` qui ne
liste rien (pas de ssh) ; un retour arrière armé avant chaque exécution ; des
connexions SSH ouvertes tous les quarts de seconde depuis le réseau local pendant
la commande. Zones, connexion et état du service d'origine rétablis ensuite.*

| Exécution | Commande | Nouvelles connexions SSH refusées | Après |
|---|---|---|---|
| 1–3 | telle qu'affichée par 0.25.0 (étape d'installation comprise) | 0 / 66, 0 / 75, 0 / 75 | firewalld actif, `bobzone` tient ssh dans la configuration d'exécution et permanente ; nouvel audit : « firewalld is the active firewall » |
| 4 | telle qu'affichée par 0.25.1 (sans étape d'installation) | 0 / 75 | idem |

firewalld a démarré 58 s après la commande à l'exécution 1 (le premier appel
`zypper` de la session), 16 s aux exécutions 2 et 3, 8 s à l'exécution 4 sans
l'étape d'installation ; la chaîne entière s'est terminée 8 s après le démarrage
chaque fois. Rien ne filtre avant le démarrage, SSH reste donc joignable pendant la
partie hors ligne. La boucle donne aussi ssh à la zone `docker` (elle est active,
avec `docker0`) ; sa cible est ACCEPT, rien n'y change donc.

### Passe terrain 0.25.1 — Docker à côté de firewalld, sur Fedora

*Fedora 44 Server (firewalld, l'interface filaire dans la zone `FedoraServer` qui
autorise cockpit, dhcpv6-client et ssh ; SELinux enforcing ; Python 3.14.3),
réelle, 17 octobre 2026. Docker 29.8.2 installé depuis le `moby-engine` de Fedora
pour la passe (moteur de pare-feu `iptables+firewalld`), retiré ensuite avec sa
zone, sa politique, son utilisateur et ses plages ; `runc` reste, requis par
`containers-common-extra`.*

| Mesuré | Résultat |
|---|---|
| un conteneur publiant 8099 ; un service de l'hôte sur 8097 ; les deux sondés depuis le réseau local | 8099 a répondu, 8097 a refusé : la zone ne filtre pas un port publié. BOB disait que Docker « may bypass UFW rules » (pas d'ufw sur l'hôte), annonçait « three options » et en listait deux, recommandait « explicit UFW rules », marquait le port « bypasses UFW », et la section des ports disait 8099 (docker-proxy) « governed by the firewalld zone ». 0.25.1 nomme le pare-feu de l'hôte, liste deux options, la seconde étant de publier sur 127.0.0.1 un port qui doit rester sur l'hôte et de filtrer dans DOCKER-USER qui atteint les autres, et dit qu'un port de docker-proxy n'est pas filtré par la zone ; clés, niveaux et points inchangés |
| un conteneur publiant sur `127.0.0.1:8096` | a répondu sur l'hôte, refusé depuis le réseau local (l'option 2 tient) |
| deux conteneurs en marche, aucun port publié | BOB disait « No running Docker containers detected » alors que sa section de durcissement Docker en comptait 2. L'OK se déclenche quand aucun port n'est publié ; il le dit désormais |
| le correctif `userns-remap`, appliqué tel qu'affiché | `useradd -r -U` a créé dockremap (uid 388) ; sa plage `589824:65536` commence après le `524288:65536` de devuser ; Docker redémarré avec `userns` ; le root d'un conteneur correspond à l'uid 589824 de l'hôte sous SELinux enforcing ; nouvel audit : « userns-remap enabled ». Les conteneurs et images existants ne sont plus listés (racine Docker `/var/lib/docker/589824.589824`), comme le détail le prévient |

### Passe terrain 0.25.1 — la chaîne DOCKER-USER de Docker, sur Ubuntu Server

*Ubuntu Server 26.04.1, Docker 29.1.3 (`docker.io`), réelle, 17 octobre 2026 ; un
conteneur publiant 8099 et un autre ouvrant des connexions sortantes ; la source de
confiance posée sur une adresse qui n'est pas l'hôte qui sonde. Retiré ensuite avec
les sept paquets qu'il avait tirés.*

| Règles dans `DOCKER-USER` | 8099 depuis un hôte du réseau local non approuvé | DNS et HTTP sortants des conteneurs |
|---|---|---|
| aucune | répond | fonctionnent |
| `-s <approuvé> -j ACCEPT`, puis `-A … -j DROP` (l'ancien exemple de `--explain`) | refusé | **coupés** |
| `-i enp3s0 ! -s <approuvé> -j DROP` | refusé | **coupés** |
| `-m conntrack --ctstate RELATED,ESTABLISHED -j RETURN` avant la règle précédente | refusé (l'hôte approuvé reçoit 200) | fonctionnent |
| `firewall-backend: nftables` (après retrait des restes du moteur iptables) | — | aucune chaîne `DOCKER-USER` IPv4 n'est créée |

Passer à `firewall-backend: nftables` laissait en place le saut `FORWARD -j DOCKER-USER` et la chaîne du moteur iptables, et une règle mise là filtrait toujours le port publié ; la ligne ci-dessus a été mesurée une fois ces restes retirés. Les règles ont été appliquées dans l'ordre où l'explication les affiche (`-I … DROP`, puis `-I … RETURN`), et `iptables -S DOCKER-USER` listait RETURN en premier. IPv6, et un hôte qui transfère d'autres réseaux par la même interface, n'ont pas été mesurés.

### Passe terrain 0.25.1 — un nœud k3s sur Ubuntu Server

*Ubuntu Server 26.04.1 (4 CPU, 3 Go, ufw installé et inactif, MicroK8s installé et
désactivé), réelle, 17 octobre 2026. k3s v1.36.5+k3s1 (containerd 2.3.4-k3s1,
politiques réseau de kube-router) installé avec le script officiel pour la passe et
retiré avec `k3s-uninstall.sh` ; trois pods dans `default` : un privilégié, un qui
monte `/etc`, un non root. Aucun changement de code n'en est sorti.*

| Mesuré | Résultat |
|---|---|
| pods lus par `ctr` (k3s fait de `ctr`, `crictl` et `kubectl` des liens vers son propre binaire) | le pod privilégié et le montage de `/etc` rapportés, −1 chacun ; le pod non root non rapporté |
| le kubelet interrogé anonymement depuis l'hôte (défaut de k3s) | 401 → « kubelet refuses anonymous requests » (OK) |
| `kubelet-arg: anonymous-auth=true, authorization-mode=AlwaysAllow` | `GET /pods` 200, `POST /run` pour un pod absent 404 → ALERT « kubelet authorises anonymous commands » ; retour à 401 et OK après l'annulation |
| `sudo iptables -P FORWARD DROP` (le correctif de `forward_accept`), appliqué tel qu'affiché | DNS par l'IP du service, pod à pod, pod vers internet et pod vers le service d'API répondent tous toujours : k3s accepte le trafic de ses pods dans ses propres chaînes FORWARD |
| `sudo ufw allow 22/tcp && sudo ufw enable` (le correctif de `firewall.inactive`), appliqué tel qu'affiché | SSH gardé, les quatre sondes de pods répondent, 6443 ne répond plus depuis le réseau local (refus par défaut en entrée) ; rétabli par `ufw disable` |
| un audit complet pendant que les snaps de l'hôte (Rocket.Chat, Nextcloud, Wekan, Prometheus) et les premiers téléchargements d'images de k3s tournaient | 20 min 47 s à une charge moyenne allant jusqu'à 64, le kubelet non sondé et les pods non lus, rapportés tous deux comme non évalués ; 59 s une fois ces snaps arrêtés |

**Encore ouvert :**

| Lacune | Grav. | § | Remarque |
|-----|------|---|------|
| ~~`--install-cron` / `--manage-cron` sur le crond de BusyBox (`/etc/crontabs/`)~~ | — | §1 | **Résolu en 0.26.0** (voir la passe terrain Alpine 0.26.0) : une tâche est un bloc marqué de la crontab de root. |
| ~~`firewall_drivers.iptables_bypass` retire 2 pour chaque règle INPUT dont la cible est ACCEPT, quoi qu'elle filtre~~ | — | §4 | **Résolu en 0.26.0** (voir le banc 0.26.0 plus haut) : rapporté seulement tant qu'UFW est actif, lu avec `iptables -S`, retiré seulement pour une règle qui peut laisser entrer une nouvelle connexion. |
| ~~lignes OK formulées pour UFW sur des hôtes sans UFW (`firewall_rules.no_duplicates`, `firewall_rules.no_open_any`, `logs.*` « UFW log source », « No UFW BLOCK events »)~~ | — | §4 | **Résolu en 0.26.0** (voir le banc 0.26.0 plus haut) : règles UFW analysées seulement tant qu'UFW est actif, journaux UFW seulement là où UFW est installé. |

---
© 2026 Cédric Clauzel
