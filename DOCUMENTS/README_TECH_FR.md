<p align="center">
  <img src="https://raw.githubusercontent.com/Masbateno/bodyguard-of-bits/main/assets/logo_bob.png" alt="BOB — Bodyguard Of Bits" width="180">
</p>

*[Read in English](README_TECH.md)* · *[Vue d'ensemble](../README_FR.md)*

# BOB — Bodyguard Of Bits

![License](https://img.shields.io/badge/license-MIT-green)
![Release](https://img.shields.io/badge/version-0.59.0-brightgreen)
![PyPI](https://img.shields.io/pypi/v/bodyguard-of-bits?label=pypi&color=blue)
![Downloads](https://img.shields.io/pypi/dm/bodyguard-of-bits?label=downloads&color=blue)
![CI](https://github.com/Masbateno/bodyguard-of-bits/actions/workflows/tests.yml/badge.svg)
![Integration](https://github.com/Masbateno/bodyguard-of-bits/actions/workflows/integration.yml/badge.svg)
![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)
![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu%20%7C%20Mint%20%7C%20Kali%20%7C%20Fedora%20%7C%20openSUSE%20%7C%20Alpine%20%7C%20Raspberry%20Pi-informational)
![Python](https://img.shields.io/pypi/pyversions/bodyguard-of-bits)

BOB est un auditeur de durcissement Linux pour les admins système et power users. Il exécute 57 sections de vérification sur 6 domaines de score, mappe les résultats aux benchmarks CIS quand applicable, et fournit des explications claires avec des commandes de correction prêtes à l'emploi.

---

## Fonctionnalités

### Audit principal

- **Bannière ASCII** avec informations système — distro, hôte, noyau, versions des outils de pare-feu (UFW, firewalld, iptables, nftables), système d'init, utilisateur, date
- **Vérification du statut du pare-feu** — UFW, firewalld (zone par défaut et sa cible) ou jeu de règles nftables/iptables brut en refus par défaut : actif/inactif, politique par défaut entrante ; une zone par défaut firewalld dont la cible est ACCEPT est une ALERT −3, comme la politique ALLOW par défaut d'UFW (v0.24.2) ; l'absence de tout pare-feu actif plafonne *Pare-feu & Réseau* à 3/10, comme un UFW inactif (0.26.0), tandis qu'un firewalld que `firewall-cmd` ne peut pas interroger est signalé comme non établi, ni alerté ni plafonné ; sur Alpine, awall est nommé comme front-end avec ses politiques activées (bannière et section pare-feu), et « awall installé, aucune politique activée » est dit tel quel, sans `ufw` à installer à côté (0.26.0)
- **Analyse des règles UFW** — règles en doublon, `allow from any` sans restriction de port, cohérence IPv6 ; seulement quand UFW est actif (0.26.0 : avant, un hôte sans UFW lisait « Aucune règle UFW en doublon détectée »)
- **Score contextuel** — détection du contexte réseau (IP publique directe ou client DDNS actif vs NAT) ; pénalités plus lourdes sur les machines exposées sur internet — IP publique ou DDNS (un port ouvert non couvert passe de 1 à 2 points ; un service à risque élevé ou critique exposé de 2 à 3) ; pare-feu inactif plafonne le domaine Pare-feu et réseau à 3/10 — le score global est une moyenne pondérée des domaines, et le niveau de risque reçoit un plancher (formulation corrigée en v0.38.0 : mesuré, un hôte à UFW inactif notait 7/10 sous `--check=updates`) ; derrière un NAT, la ligne de surface d'attaque est un ℹ neutre, plus une coche verte : l'hôte ne porte pas d'adresse publique, et les redirections, la DMZ, l'UPnP et l'IPv6 du routeur ne sont pas vérifiés depuis lui (v0.38.0)
- **Score de sécurité** 0–10 avec son niveau, affiché *Écart au durcissement* depuis la v0.42.0 (champ `risk` des sorties JSON et CSV) : FAIBLE / MOYEN / ÉLEVÉ / CRITIQUE ; constats répartis en *Action requise* / *Améliorations possibles* / *Configuration normale*
- **Profils d'audit** — `server` (défaut), `desktop`, `workstation`, `container` ; profil actif affiché dans la boîte de synthèse. **v0.8.1 BREAKING** : `workstation` n'est plus un alias de `desktop` et livre ses propres overrides business-tier (backup / auditd / mac_policy restent à WARN alors que desktop les relâche à INFO)
- **Cartographie CIS inline** — chaque constat affiche son code CIS `[CIS:X.Y.Z]` dans la boîte de synthèse ; référence complète en mode `--verbose` — depuis la v0.42.0, le benchmark de l'hôte quand une citation existe pour lui (lu dans `/etc/os-release` : Linux Mint 22 → CIS Ubuntu 24.04), la référence principale sinon ; 242 entrées (92 CIS formels, 136 best-practice, 7 Docker, 7 Kubernetes)
- **6 en-têtes de groupes thématiques** — sortie organisée en : PARE-FEU & RÉSEAU / EXPOSITION & SERVICES / CONTRÔLE D'ACCÈS / DURCISSEMENT SYSTÈME / SANTÉ & RÉSILIENCE / OUTILS DE DÉTECTION
- **`--target N`** — objectif de score (1–10) ; affiché dans la boîte de synthèse ; retourne le code de sortie 4 si score < cible, **et depuis la v0.16.2 dès que quelque chose n'a pas pu être lu** — un score que rien n'a vérifié ne peut pas satisfaire un portail (intégration CI). La v0.16.0 disait « dès que le score est une borne supérieure » ; cela ne couvrait plus le cas où l'aveuglement retire un domaine de notation entier, l'exécution la moins fiable de toutes.

### Réseau & pare-feu

- **39 services réseau connus** détectés avec analyse d'exposition UFW et contexte de risque à deux axes (exposition + menace) pour les services critiques et élevés ; services CRITICAL/HIGH installés mais inactifs émettent ⚠ + bloc de contexte de risque ; le bloc d'un service qui ne tourne pas le dit sur sa ligne de niveau, à l'écran et dans le rapport (v0.38.0)
- **Panorama des services** — tableau compact des 39 services après l'audit : SERVICE / STATUT / PORT(S) / PORTÉE ; depuis la v0.35.0, PORTÉE nomme en un mot la portée la plus large que la section services a conclue pour les ports du service (tous, non filtré, admis, non établi, réseau local, un hôte, cet hôte, refusé, sans écoute ; « non examiné » pour un service installé sans portée enregistrée — non examiné par la section, port en écoute ou aucun port déclaré —, « — » pour un service non installé, et rien d'autre) — c'était une ✔ pour toute exposition brute sauf l'ouverture à tous, y compris un port qu'aucun pare-feu ne filtrait ; services non installés affichés en grisé. Les états viennent de systemd ou — depuis la v0.18.0 — d'OpenRC sur les machines qui n'en ont pas (Alpine, Gentoo, Devuan) : les codes de retour de `rc-service status` sont lus et l'existence est établie par `/etc/init.d/<nom>`, si bien qu'une sonde qui n'a pas pu tourner n'est jamais lue comme un démon arrêté. Un service **activé mais arrêté** est signalé et compté comme son miroir, *en marche mais non activé*
- **Audit iptables/nftables** — quand UFW est inactif : détecte le backend actif (iptables vs nftables) ; vérifie les politiques par défaut INPUT et FORWARD, la règle loopback et la règle ESTABLISHED/RELATED : une chaîne INPUT qui accepte tout — par sa politique, ou (v0.25.0) par une première règle qui accepte tout derrière une politique DROP — → ALERT −3 pts, sans commande (la règle à garder relève de l'opérateur) ; un jeu de règles nftables qui ne filtre aucun trafic entrant, ou aucun backend de pare-feu → WARN −3 pts ; politique FORWARD ACCEPT, absence de règle loopback ou de règle ESTABLISHED/RELATED → WARN −1 pt chacune. Depuis la v0.31.0, le verdict par port suit une NAT de destination jusqu'au port qu'elle atteint (les formes qu'il ne sait pas suivre gardent la lecture prudente ; le chemin transféré et le backend ne sont pas pesés port par port) et pèse les tables legacy IPv4 filter, raw, mangle et security à côté de nftables ; depuis la v0.32.0, les tables legacy IPv6 entrent aussi dans le verdict IPv6 par port (affiché dans la section des ports, non noté). Un jeu de règles que BOB n'a pu lire qu'en partie est dit non établi — INFO, le score en plafond — et non comme un pare-feu absent (v0.30.0). Depuis la v0.34.0, une règle ICMP ou ICMPv6 qui nomme un type de message ne laisse plus inconnu le verdict d'un port (types de découverte de voisins mis à part) ; un port IPv6 accepté sous une politique drop qui n'admet aucune découverte de voisins est non établi plutôt qu'ouvert (qu'il soit joint dépend de l'état des voisins) ; et les redirections NAT IPv6 entrent dans le verdict IPv6 des ports (un `dnat` vers une autre adresse n'est pas suivi : non établi)
- **Docker** — détection du contournement iptables et liste des ports exposés par les containers en cours d'exécution
- **Durcissement des conteneurs** (`docker_hardening`) — conteneurs en marche de chaque moteur que root peut interroger, Docker et podman (depuis la v0.33.0 chacun, sans doublon, et plus Docker seul quand les deux sont présents) : un conteneur privilégié → WARN −1 pt ; le socket d'un moteur monté dans un conteneur → WARN −1 pt ; conteneurs lancés en root, mode réseau de l'hôte, userns-remap non configuré (Docker) → INFO. Un moteur qui ne répond pas, et les conteneurs podman sans root (vus dans /proc, par utilisateur ; rien n'est lancé au nom de cet utilisateur), sont dits et non examinés — INFO, le score en plafond (v0.33.0). Depuis la v0.34.0, les comptes du groupe `docker` (sa liste de membres et les comptes dont c'est le groupe principal) → WARN −2 pts tant qu'un socket Docker système (`/run/docker.sock`, `/var/run/docker.sock`) appartenant au groupe et inscriptible par lui a un processus à l'écoute (le drapeau `__SO_ACCEPTCON` dans `/proc/net/unix`) — la documentation de Docker dit que ce groupe donne des privilèges de niveau root ; fichier du socket resté sans écoute → INFO ; état du socket illisible → INFO, le score en plafond. Depuis la v0.35.0, le −2 demande un processus root parmi les détenteurs du socket à l'écoute (`/proc/*/fd`) — il en détient le descripteur, ce qui ne prouve pas qu'il serve les connexions : un écouteur tenu par root et par un autre compte compte, choix prudent, non mesuré ; un écouteur non root → INFO ; le groupe `lxd` est lu de même face au socket de LXD (`/var/snap/lxd/common/lxd/unix.socket`, `/var/lib/lxd/unix.socket`) → WARN −2 pts — la documentation de LXD qualifie cet accès de complet ; le groupe docker déjà compté, le groupe lxd est dit sans second −2 (le même pouvoir compte une fois par hôte, décidé par le moteur de score après le profil et `--ignore` : un groupe docker écarté laisse le groupe lxd compté) ; les comptes système de l'un ou l'autre groupe (uid sous 1000, shell sans connexion) sont comptés et nommés à part. Depuis la v0.35.0 aussi, un dockerd que seul `docker.socket` de systemd démarrerait n'est pas interrogé (l'interroger le démarrait, mesuré) → INFO, le score plafonné tant que des conteneurs Docker tournent, comptés par leurs shims containerd ; un dockerd sans root, et les conteneurs que containerd fait tourner en root hors Docker et Kubernetes → INFO, le score plafonné. Depuis la v0.36.0, chaque conteneur sans root — de podman (son `conmon`, celui d'une session `podman exec` n'étant plus compté comme un conteneur de plus) et d'un dockerd sans root (son shim) — est examiné d'après le `config.json` OCI que garde son moteur, lu en root par `/proc/<pid>/cwd` (Docker : le bundle vit dans l'espace de montage de rootlesskit) ou `/proc/<pid>/root` (podman, `-b`), ouvert sans suivre un lien en dernière position et gardé seulement s'il est un fichier régulier du compte du conteneur, sous 1 Mio ; rien n'est lancé au nom de l'utilisateur. Ses formes plus larges sont nommées — privilégié, `CAP_SYS_ADMIN`, réseau de l'hôte (celui de rootlesskit pour Docker, celui de l'hôte pour podman), espace PID de l'hôte, chemins de l'hôte montés — INFO, sans point (mesuré sur les deux moteurs : chaque forme essayée est restée dans les droits de son utilisateur), et le score n'est plus plafonné pour eux — la levée du plafond repose sur le moteur lui-même (shim, conmon) qui tourne sous le compte de l'utilisateur, ce que BOB vérifie et qui borne chaque processus du conteneur aux droits de ce compte, pas sur l'interprétation de chaque champ OCI ; celui dont la configuration ne peut être lue reste non examiné. Un conteneur Docker sans root est nommé (v0.37.0) depuis le `<data-root>/containers/<id>/config.v2.json` de son dockerd — racine des données par `--data-root`, le `daemon.json` de l'utilisateur, `$XDG_DATA_HOME/docker` ou `~/.local/share/docker`, chacun mesuré — lu comme la configuration OCI (fichier régulier de l'utilisateur, pas de lien final, ≤ 1 Mio), gardé seulement si son ID est celui du shim et son nom un nom que Docker pourrait donner ; sinon l'ID court. Un dockerd système arrêté (aucun `dockerd` root, rien n'écoute sur son socket) sans shim root restant n'est pas interrogé → INFO, sans plafond (v0.36.0 ; il se lisait comme un moteur qui ne répond pas). Incus est lu comme LXD (v0.36.0) : le groupe `incus-admin` face à `/var/lib/incus/unix.socket` → WARN −2 pts — la documentation d'Incus qualifie l'accès local de complet — compté une fois avec les groupes docker et lxd ; le groupe `incus` (`/var/lib/incus/unix.socket.user`, un projet propre à chaque membre) → INFO, non compté. Limites : les ACL et un dockerd à l'écoute en TCP ne sont pas lus ; la correction (`gpasswd -d`, membres de la liste du groupe seulement) n'est jamais lancée sans surveillance par `--fix` ; le fichier de configuration d'un conteneur sans root est examiné avant que root ne l'ouvre (v0.38.0) : `O_PATH`, puis seul un fichier régulier de l'utilisateur, ≤ 1 Mio, est rouvert par `/proc/self/fd` et vérifié comme le même inode — 0.36.0-0.37.0 l'ouvraient d'abord, et le chemin passe par l'espace de montage de l'utilisateur : un compte ordinaire qui y montait un nœud de périphérique faisait ouvrir ce périphérique à BOB root (mesuré sur Linux Mint 22.3, espaces de noms utilisateur non privilégiés permis). Limite : un compte ordinaire peut faire passer un processus pour le shim d'un conteneur sans root — il ne peut qu'ajouter une ligne à son propre nom, jamais en masquer une
- **Routage à côté d'UFW** (`firewall_drivers`) — à côté d'un UFW actif : une règle ACCEPT dans INPUT laissée par un autre outil → WARN −2 pts (une règle qui n'atteint que la boucle locale est ignorée ; une qui n'admet que le trafic établi, ou une marque de paquet qu'aucun nouveau paquet ne peut porter → INFO) ; nftables en parallèle → WARN −1 pt ; une règle ACCEPT dans FORWARD → WARN −1 pt chacune, sauf si un mécanisme de routage tourne — un `dockerd` qui tourne en root (v0.35.0 : un dockerd sans root ne route rien par l'hôte, mesuré), une interface WireGuard (v0.32.0 : plus quand ils sont seulement installés ou configurés), un réseau libvirt qui route (v0.31.3), un nœud Kubernetes, LXD ou Incus en marche avec un pont à lui (v0.36.0 : Incus met les deux réglages de transfert à 1 pour son pont NAT, mesuré ; la règle repose sur le démon et son pont, quelle que soit la valeur NAT du pont — BOB ne vérifie pas que du trafic y est routé) — et alors, depuis la v0.33.0, toujours −1 pour une règle qui nomme une interface qui n'existe pas et qu'aucun mécanisme en marche ne possède (une autre interface de la même règle ne l'excuse pas), ou qui porte le commentaire de MicroK8s alors que MicroK8s ne tourne pas ; une règle qui ne nomme que des interfaces existantes que BOB ne sait pas attribuer reste excusée ; et, avec ou sans UFW, `ip_forward` activé sans mécanisme de routage → WARN −1 pt. Quand WireGuard est le seul mécanisme de routage détecté et que le noyau n'a transféré aucun datagramme IPv4 depuis le démarrage (`Ip: ForwDatagrams`), une INFO le dit, sans point ni commande (v0.34.0 ; le compte vaut pour tout l'hôte et, dans un espace de noms réseau, part de sa création). Depuis la v0.36.0, le transfert IPv6 est lu aussi — `net.ipv6.conf.all.forwarding`, le réglage qui route (mesuré : ceux par interface seuls ne routent pas) — et jugé comme celui d'IPv4 : excusé par un mécanisme en marche, dit sans point pour un client WireGuard inactif (`Ip6OutForwDatagrams`), sinon WARN −1 pt (INFO sous les profils desktop et workstation, comme pour IPv4) ; un hôte qui transfère les deux familles sans mécanisme perd un point pour chacune — deux mécanismes de transfert, deux trafics routés différents
- **Virtualisation** — détecte les hyperviseurs actifs (libvirt/KVM, VirtualBox, VMware, LXD/LXC, Incus — depuis la v0.36.0, et un pont LXD resté sans son démon ne nomme plus LXD) et les paquets Snap réseau susceptibles de créer des interfaces bridge et de contourner UFW. Depuis la v0.31.3, libvirt est signalé tant qu'un de ses réseaux est en NAT ou routé — les modes pour lesquels libvirt écrit des règles de pare-feu — lu dans ses fichiers d'état (voir `firewall_drivers`), et non parce que `virsh`, `libvirtd` ou une interface `virbr*` existe. Depuis la v0.35.0, ce que les propres règles de libvirt admettent vers les VM est lu — `LIBVIRT_FWI` (iptables) ou la chaîne `guest_input` de `table ip libvirt_network` (nftables) ; depuis la v0.36.0 les deux, par pont (mesuré sur Debian 13 : une `LIBVIRT_FWI` vide restée dans iptables après un passage à nftables masquait les règles — un pont nommé par les deux backends n'est ouvert que si les deux admettent les nouvelles connexions) : un réseau dont l'acceptation exige un trafic établi ou lié (NAT) → INFO ; un réseau qui admet de nouvelles connexions (routé) → WARN, sans point, en nommant son pont et son sous-réseau ; règles non lues → INFO
- **Ports en écoute** — passe unique unifiée ; ports système signalés une fois ; ports UDP au-dessus de 32767 (attribués par le noyau, d'ordinaire des sockets clientes) non jugés mais nommés, avec leur détenteur, depuis la v0.42.0 — ils étaient écartés sans un mot jusque-là ; NetBIOS géré avec avertissement contextuel
- **Détection DDNS / exposition externe** — détecte les clients DDNS actifs (ddclient, inadyn, No-IP, DuckDNS) ; extrait le domaine configuré ; croise avec les règles UFW ALLOW sans restriction pour identifier les ports exposés sur internet
- **Classification d'exposition** par service : `ouvert sur internet` / `réseau local uniquement` (ou `le seul hôte X` quand la règle désigne une seule adresse — v0.24.1) / `bloqué par UFW` / `pas de règle` ; sur un hôte firewalld ou nftables/iptables brut, le port est attribué à ce filtre, pas à une règle UFW manquante. Depuis la v0.31.0, les règles UFW sont lues comme UFW les applique — règles ne nommant aucun port, première règle qui correspond, chaque règle pour sa propre source et sa famille, la politique entrante par défaut pour ce que les règles laissent. Depuis la v0.31.3, une autorisation limitée à une interface (`allow in on cali+`) ne compte que si un client du réseau peut arriver par cette interface — une interface qui porte une adresse sur un réseau (pas link-local, un préfixe plus court que /32 ou /128) ou une route vers un réseau (route par défaut, ou toute route plus courte que /32 ou /128), lues avec `ip` — une estimation, pas une analyse de joignabilité ; les sections services, ports et IPv6 la lisent toutes ainsi (mesuré sur un nœud MicroK8s avec les règles que MicroK8s documente : Samba et Nextcloud se lisaient « ouvert sur internet », ALERT −2 chacun, alors que seul SSH répondait depuis le LAN). Des interfaces illisibles gardent toutes les règles. Une classification, pas une reconstruction d'UFW : un refus limité à une interface et les contraintes de destination ne sont pas modélisés, donc elle peut surestimer une exposition, jamais la sous-estimer. Depuis la v0.32.0, un port sur lequel rien n'écoute est « pas en écoute » (INFO) quand les ports en écoute ont pu être lus, qu'une règle l'admette ou qu'aucune ne le nomme (une règle qui le refuse le laisse bloqué) ; quand ils n'ont pas pu l'être, la règle décide, comme avant. Un écouteur lié à 127.0.0.1 avec `route_localnet` activé ou illisible est non établi — INFO, le score en plafond (v0.30.0)
- **Cohérence IPv6** — détecte les ports IPv6 actifs sans règle UFW v6 correspondante ; IPv6 désactivé globalement mais ports en écoute présents ; adresses link-local/ULA uniquement → INFO (toujours dites joignables depuis le LAN, sans filtrage par UFW — v0.24.1) ; sur un hôte sans UFW, les ports sont attribués au filtre qui les régit, sans rien affirmer des familles d'adresses que couvre un jeu de règles brut (v0.24.1) ; avec UFW réglé sur IPV6=no, BOB lit la politique IPv6 INPUT — UFW bloque alors tout l'IPv6, et les ports sont rapportés bloqués, non exposés (v0.24.2) ; sous firewalld, la cible de la zone par défaut décide pour IPv6 comme pour IPv4 (v0.24.2) ; les sockets double pile (`*:port`) comptent comme écouteurs IPv6, et sous la politique deny ou reject par défaut d'UFW un écouteur sans règle à lui est couvert sauf si une règle ne nommant aucun port l'admet (v0.31.0) ; un port qui a une règle à lui se lit toujours couvert, même quand cette règle ne refuse que certaines sources — sauf sous la politique allow par défaut d'UFW, où un tel port qu'aucune règle n'admet depuis n'importe quelle adresse est pesé comme non couvert (v0.31.2) ; sur un hôte nftables/iptables brut avec des écouteurs IPv6, les familles IPv6 sont lues (v0.27.0) : IPv6 accepté par défaut avec une adresse globale → WARN −2 pts, refusé par défaut → INFO, refusé en partie → non établi, INFO ; derrière une NAT IPv4 avec une adresse IPv6 publique, un écouteur IPv6 que les règles de l'hôte laissent joignable ou ne pèsent pas met le score en plafond, car le filtre IPv6 du routeur décide et ne se lit pas depuis l'hôte (v0.31.1) ; IPv6 coupé dans UFW, le compte des services IPv6 injoignables inclut les services internes que BOB ne conseille jamais d'ouvrir (avahi…) (v0.38.0)
- **Contrôle niveau de journalisation UFW** — `off` → ALERT −2 pts (aucune visibilité sur le trafic bloqué) ; `low`/`medium` → OK ; `high`/`full` → INFO
- **Regroupement exposition des ports** — regroupe les services en écoute exposés par portée d'interface et niveau de risque ; démons OS connus sur ports système classifiés séparément des apps utilisateur
- **Service d'impression CUPS** — signale un démon CUPS en écoute au-delà de localhost (`Listen`/`Port` sur une adresse non-loopback) → WARN −1 pt ; la correction retire exactement les lignes `Listen`/`Port` que BOB a lues, garde un `Listen localhost:<port>` et redémarre CUPS avec le système d'init de l'hôte (v0.25.0 — `cupsctl --no-remote-any` sortait en 0 sans rien changer sur un `Listen` écrit à la main) ; `Browsing On` (annonce d'imprimante réseau) → INFO ; localhost- ou socket-only lit OK ; pas de `cupsd.conf` → non audité (v0.21.0)

### Durcissement système

- **Sysctls réseau & système de fichiers** — rp_filter, redirections ICMP (IPv4 acceptées/envoyées, IPv6 acceptées), routage par la source, SYN cookies et `fs.protected_hardlinks`/`symlinks`/`fifos`/`regular` → WARN −1 pt chacun s'ils sont affaiblis (rp_filter et send_redirects ramenés à INFO par les profils desktop/workstation) ; log_martians et écho ICMP broadcast → INFO. Les mises à jour automatiques relèvent de l'audit des mises à jour, AppArmor/SELinux de l'audit de politique MAC. Depuis la v0.31.0, les réglages de redirection, de routage par la source et log_martians sont lus par interface et sur conf/default, comme le noyau les combine avec conf/all ; les correctifs de redirection règlent chaque interface nommée et rendent persistants conf/all et conf/default ; depuis la v0.32.0, `send_redirects` est INFO, sans point, quand aucune des interfaces où il est actif ne transfère (le noyau n'envoie alors aucune redirection)
- **Audit de sécurité SSH** — analyse complète de `sshd_config` (12 directives à règle de valeur — X11Forwarding et AllowTcpForwarding non signalés sous `DisableForwarding yes`, qui les annule (v0.34.0 ; `sshd -T` les affiche encore à yes) ; AllowTcpForwarding absent de sshd_config — valeur par défaut d'OpenSSH, yes — dit en INFO sans point, écrit `yes` WARN −1 (v0.36.0) — plus les listes d'accès AllowUsers/AllowGroups/DenyUsers/DenyGroups et les Ciphers/MACs/KEX faibles) ; audit des clés privées (type, taille, passphrase) ; clés d'hôte : une clé DSA (v0.33.0) ou une clé RSA de moins de 2048 bits (v0.32.0) que sshd sert d'après le sshd_config en vigueur → WARN −1 pt, une clé qu'il ne sert pas → INFO, et avec un sshd_config illisible → INFO, le score en plafond ; inspection `authorized_keys` ; vérification côté client `~/.ssh/config` ; comptage `known_hosts` ; suggestions d'installation adaptées à la distro; drop-ins `Include`s analysés dans l'ordre. Blocs `Match` (v0.37.0, mesurés avec `sshd -T -C`) : lus jusqu'au `Match` suivant ou la fin de leur fichier ; `Match all` est un bloc que toutes les sessions vérifient, pas un retour aux réglages globaux — sa valeur l'emporte sur la valeur globale où qu'elle soit, et la valeur d'un bloc placé après pour cette clé n'est jamais appliquée (sshd garde celle du premier bloc qui correspond), elle est donc pesée comme le réglage en vigueur, sans commande globale, qui ne changerait rien ; les réglages de chaque bloc posés sur les réglages globaux et pesés au même barème, une clé affaiblie coûtant une fois quels que soient les blocs qui la rouvrent, le message nommant le bloc (sans commande : la modification est dans ce bloc) ; `PermitRootLogin` ne compte que dans un bloc dont les critères peuvent correspondre à root (critères `User`/`Group` lus avec la négation, groupes réels du compte) ; un bloc qui ne vise aucun compte → INFO ; un `Include` dans un bloc est suivi (v0.38.0) : ce qu'il apporte appartient à ce bloc, la première valeur l'emportant à travers la frontière du fichier, un `Match` dans le fichier inclus exigeant les deux critères, le même fichier inclus dans deux blocs appartenant aux deux (mesuré avec `sshd -T -C`) ; un fichier inclus illisible garde le score en plafond ; un réglage qu'un bloc placé avant prend à coup sûr en premier — chaque mot-clé du bloc précédent présent dans le suivant avec une liste incluse dans la sienne (adresses par plage, utilisateurs, groupes, hôtes et ports par motif), aucune négation dans le bloc précédent — est écarté et dit (`ssh.match_block_shadowed`, v0.38.0, 13 configurations mesurées) ; tout autre recouvrement est encore compté, une erreur dans le sens d'une déduction de trop — depuis la v0.41.0 avec, à côté, ce que dit `sshd -T -C` : BOB demande à sshd ce qu'il applique aux connexions que le bloc prend (ses entrées, les bornes de ses plages d'adresses, ce que le bloc antérieur laisse de côté) et montre celle où la valeur du bloc s'applique (`ssh.match_block_probe_applies`), ou dit qu'aucune de celles essayées ne la reçoit, ce qui ne prouve rien (`ssh.match_block_probe_unproven`) ; la réponse de sshd ne retire jamais la déduction — un cas mesuré (`Address 192.0.2.0/24,!192.0.2.5` puis `192.0.2.0/25`) ne reçoit la valeur du second bloc que depuis 192.0.2.5. **La remédiation vise le fichier que sshd lit en premier** (11 directives) : `/etc/ssh/sshd_config.d/00-bob-hardening.conf` quand `sshd_config` inclut ce répertoire (il passe avant le `50-cloud-init.conf` de cloud-init, et sshd garde la première valeur lue), sinon le *haut* de `sshd_config` — jamais en fin de fichier, où un bloc `Match` final la capturerait. Toute affectation antérieure de la directive est d'abord supprimée (toute casse, espace ou `=`), si bien qu'un correctif est idempotent ; `sshd -t` doit accepter le résultat avant le redémarrage (`systemctl` avec le nom d'unité de la distribution, `rc-service` sous OpenRC) ; les commandes tournent aussi bien sous `sed` GNU que BusyBox (v0.24.1, mesuré sur Debian, Fedora en SELinux enforcing et Alpine)
- **Fichiers sensibles & sudoers** — audit des permissions de `/etc/passwd`, `/etc/shadow`, `/etc/gshadow`, `/etc/group`, `/etc/sudoers` ; permissions des clés hôtes SSH ; détection de `NOPASSWD:ALL` dans sudoers et sudoers.d, et des règles doas `permit nopass` (v0.21.3) → WARN −2 pts ; depuis la v0.27.0, une règle sans mot de passe limitée à une commande qui est root de toute façon — un shell, un interpréteur, `find` ou `tar`, un éditeur, un pager, une commande aux arguments laissés libres, une commande qui écrit un fichier protégé, ou un binaire qu'un autre compte peut modifier — → WARN −2 pts, compté une seule fois à côté d'un `NOPASSWD:ALL` (depuis la v0.35.0, décidé par le moteur de score après le profil et `--ignore` : un `NOPASSWD:ALL` écarté laisse ces règles comptées) ; les `Defaults` sont lus dans leur portée (v0.28.0), alias, motifs de commande, netgroups et noms d'hôte résolus (v0.29.0–v0.30.0), et une portée que BOB ne sait pas résoudre laisse la règle indécise, INFO, le score en plafond
- **Audit SUID/SGID** — binaires SUID et SGID appartenant à root hors de l'ensemble attendu (liste blanche dans `config.conf`) → WARN −1 pt. Depuis la v0.18.0, chacun est aussi **attribué à son paquet** (`dpkg -S`, `rpm -qf`, `pacman -Qo`, `apk info --who-owns`) : un binaire SUID root qu'**aucun paquet ne fournit** est un constat à part entière → ALERT −2 pts — la forme que prend une élévation de privilèges laissée derrière soi. Une requête qui répond sur elle-même plutôt que sur le fichier (base verrouillée, gestionnaire absent) ne produit aucun constat, et ne devient donc jamais une accusation
- **Audit des mises à jour système** (cross-distro depuis v0.19.0) — paquets de sécurité en attente (−2 pts fixe) via le gestionnaire de paquets de l'hôte : `apt-get -s dist-upgrade`, `dnf updateinfo --security` ou `zypper list-patches --category security` ; `pacman`/`apk` n'ont pas de canal sécurité, tout paquet en attente est un INFO régulier. Absence de `unattended-upgrades` combinée à des mises à jour de sécurité en attente (−1 pt composé, apt seul) ; mises à jour régulières → INFO uniquement ; la commande de remédiation est par gestionnaire ; l'automatisation du gestionnaire de mises à jour de Linux Mint compte comme mises à jour automatiques (v0.38.0) : son témoin `/var/lib/linuxmint/mintupdate-automatic-upgrades-enabled` et le lien de son timer sous `timers.target.wants/`, les deux (ce qu'écrit `mintupdate-automation upgrade enable`, mesuré) → OK, sans point ; un seul des deux ne compte pas
- **Audit umask système** — lit le umask depuis `/etc/login.defs`, PAM, `/etc/profile`, RC shells et processus courant ; un umask `002` (écriture groupe) → WARN −1 pt ; un umask `000` (écriture pour tous) → ALERT −2 pts ; des définitions contradictoires entre sources → INFO
- **Secure Boot** — état UEFI via `mokutil --sb-state` / `efivars` / `bootctl` ; désactivé → INFO sur tous les profils livrés (sur server par conception — VM, cloud, noyaux personnalisés ; desktop et workstation ramènent le WARN du contrôle à INFO depuis la v0.8.1 — pilotes NVIDIA, dual boot, noyaux personnalisés) ; Setup Mode (aucune Platform Key enrôlée : n'importe quel chargeur démarre) → WARN −1 pt en profil server, INFO en desktop/workstation ; pas d'UEFI ou état inconnu → INFO
- **Audit firmware & microcode** — `fwupdmgr` firmware device en attente ; paquet microcode CPU (Intel/AMD) ; WARN −1 pt si absent ou obsolète ; un fwupd en erreur ou qui ne répond pas laisse le score en plafond, pas « aucune mise à jour en attente » (v0.31.0)
- **Bootloader GRUB** — audit des permissions de `grub.cfg` : lisible par le monde/groupe → WARN −1 pt, escaladé dans le libellé si un hash `password_pbkdf2` est présent (un secret crackable hors-ligne exposé) ou si le fichier est inscriptible ; pas de mot de passe superutilisateur GRUB → INFO ; aucune config GRUB du tout (un boot non-GRUB comme un Raspberry Pi) → INFO, jamais un faux constat (v0.21.0, CIS 1.4.1)
- **Durcissement des montages** — options effectives `nodev`/`nosuid`/`noexec` sur `/tmp`, `/var/tmp`, `/dev/shm` lues depuis `/proc/self/mounts` : un montage séparé sans `nodev`/`nosuid` → WARN −1 pt ; sans seulement `noexec` → INFO ; une zone scratch qui n'est *pas* son propre montage est INFO, jamais pénalisée — le piège CIS « doit être une partition séparée » est délibérément évité (v0.21.0, CIS 1.1) ; `/proc` sans `hidepid` → INFO, jamais scoré (v0.24.0)
- **Chiffrement du disque (LUKS)** — indique si le système de fichiers racine est sur un périphérique LUKS/dm-crypt, en parcourant la pile device-mapper pour reconnaître LVM-sur-LUKS, pas seulement un montage crypt nu ; filtré par profil et jamais binaire : une racine non chiffrée → WARN −1 pt sur desktop/workstation (portable, physiquement exposé), INFO sur un serveur (déverrouillage distant requis, modèle de menace baie verrouillée), non-applicable dans un conteneur, inconnu quand le périphérique racine n'est pas résolu ; BOB n'active jamais le chiffrement — opération destructive à sens unique (v0.21.0). Depuis la v0.25.0, la racine étant chiffrée, les autres systèmes de fichiers locaux sur un périphérique bloc et le swap sur disque sont résolus de la même manière (zram, `/boot`, la partition EFI, les snaps, les images ISO et les supports amovibles sont ignorés) : des données ou du swap en clair → `disk_encryption.data_unencrypted`, WARN −1 pt sur desktop/workstation, INFO sur un serveur ; un volume loop, RAID ou ZFS est signalé comme indécidable, jamais compté comme chiffré
- **Verrouillage de compte PAM** — signale l'absence de `pam_faillock` (ou l'ancien `pam_tally2`) dans la pile auth : WARN −1 pt sur un serveur, INFO sur desktop/workstation (où le verrouillage massif de comptes est lui-même un levier de DoS) ; complémentaire de fail2ban (couche réseau) — faillock couvre les logins locaux, su et sudo ; une pile PAM illisible/absente lit inconnu, pas propre ; BOB n'auto-édite jamais PAM (v0.21.0, CIS 5.3.2)
- **Autorisation polkit** — un fichier `.rules`/`.pkla` polkit (ou son répertoire `rules.d`) inscriptible par un non-root est un chemin d'escalade de privilèges direct, puisque polkit évalue ses règles en tant que root → WARN −1 pt avec un correctif `chown`/`chmod` ; un `.pkla` legacy accordant `ResultAny=yes` → INFO ; le JavaScript des règles n'est délibérément pas parsé pour des `YES` trop larges (une machine à faux positifs) (v0.21.0)
- **Core dumps** — `kernel.core_pattern`, `Storage=` de systemd-coredump, et les limites `hard core 0` ; indique si les crash dumps pourraient persister la mémoire d'un processus privilégié (écrits sur disque / pipés vers un handler comme apport / gérés par systemd-coredump) ou sont désactivés ; INFO seulement, sans déduction (v0.21.0)
- **kexec / lockdown noyau** — lit `kernel.kexec_load_disabled` et `/sys/kernel/security/lockdown` : kexec verrouillé, ou lockdown en `integrity`/`confidentiality`, → OK ; sinon → INFO ; une interface absente sur un noyau compilé sans elle lit inconnu ; INFO seulement (v0.21.0)
- **Durcissement noyau** — ASLR, `kernel.yama.ptrace_scope` et `fs.suid_dumpable` → WARN −1 pt chacun s'ils sont affaiblis ; `kptr_restrict`, `dmesg_restrict` → INFO ; eBPF non privilégié, `perf_event_paranoid` et espaces de noms utilisateur → INFO seulement, rapportés comme un état, jamais comme un correctif (v0.24.0)
- **Politique MAC (AppArmor / SELinux)** — pas de MAC, AppArmor désactivé dans le noyau, inactif ou sans profils, SELinux désactivé, rien en enforce → WARN −1 pt ; profils en mode plainte → INFO. L'INFO du profil desktop pour AppArmor sans profils ou sans aucun en enforce vient de `desktop.conf` depuis la v0.35.0 (c'était un aiguillage sur le nom du profil) : un profil personnalisé qui étend desktop en hérite
- **Modules noyau** — modules de système de fichiers ou réseau à risque chargés → WARN −1 pt ; le pilote de stockage USB (usb_storage) a son propre constat depuis la v0.31.1 → WARN −1 pt sur un serveur, INFO sur un desktop ou une workstation ; nettoyage des noyaux installés selon une rétention adaptée au profil ; **blacklist des modules** (v0.22.0, INFO) — modules rarement utiles ni chargés ni empêchés de charger par modprobe.d (CIS 3.4) ; un redémarrage en attente → INFO : le noyau qui tourne n'est pas le plus récent installé (dpkg ; rpm depuis la v0.35.0 — depuis la v0.36.0 tout paquet qui fournit `kernel`, par le répertoire de modules qu'il installe, dont le nom est `uname -r` : le `kernel-default` d'openSUSE aussi ; depuis la v0.37.0 aussi par `/boot/vmlinuz-<version>`, où openSUSE Leap 15.6 range l'image), ou `/run/reboot-required` existe, avec les paquets qu'il liste (v0.35.0 ; son absence n'est pas lue comme « aucun redémarrage nécessaire »)
- **Comptes utilisateurs** — un UID 0 autre que root → ALERT (jusqu'à −3 pts) ; mots de passe vides → ALERT (jusqu'à −2 pts) ; comptes expirés → INFO. v0.24.0 : restriction de `su` (pam_wheel, mode du fichier `su`, `su` BusyBox qui ignore PAM) → WARN −1 pt, scoré seulement si root a un mot de passe utilisable ; homes interactifs modifiables par tous (`o+w`) ou appartenant à un autre compte → WARN −1 pt ; `.netrc` accessible au groupe ou aux autres → WARN −1 pt ; `.rhosts`/`.shosts`/`.forward` hérités et UID ou noms en double → INFO
- **Politique de mots de passe** — pas de `pam_pwquality`/`pam_cracklib`, ou un `minlen` faible → WARN −1 pt (INFO sous les profils desktop/workstation) ; vieillissement des mots de passe → INFO ; un algorithme de hachage faible (MD5/DES/bigcrypt) dans `login.defs` ou une pile `pam_unix` → WARN −1 pt (v0.24.0) ; le `passwd` BusyBox, qui ne lit ni l'un ni l'autre, est signalé comme intégré
- **PATH de root** (v0.22.0) — PATH configuré de root (`ENV_SUPATH`, `secure_path` de sudoers) : un composant modifiable par tous → WARN −2 pts (v0.27.0) ; un composant vide, `.` ou relatif → WARN −1 pt ; sans eux, un composant modifiable par un groupe autre que celui de root → INFO
- **Nœuds `/dev` privilégiés** (v0.22.0) — accès « tous » sur `/dev/mem`, `/dev/kmem`, `/dev/port` ou les périphériques bloc bruts, par stat seulement → INFO
- **Capabilities de fichiers** (v0.24.0) — `security.capability` lu directement sur les racines du scan SUID : une capability équivalente à root sur un binaire hors des droits mesurés sur de vraies distributions → WARN −1 pt ; toute autre capability → INFO. Sur un hôte RPM (v0.25.0), la base de paquets décide (un seul `rpm -qf` pour tous les fichiers) : un fichier qu'aucun paquet ne possède, ou qui porte plus que ce que son paquet livre, n'est pas un droit connu, quel que soit son nom, et le détail dit lequel
- **Sécurité CPU** (v0.24.0) — le verdict du noyau dans `/sys/devices/system/cpu/vulnerabilities` : « Vulnerable » → WARN −1 pt ; mitigée mais exposée par SMT, « Unknown », options de démarrage qui désactivent une mitigation et IOMMU inactif (x86) → INFO ; un noyau qui ne rapporte rien (ARMv6) → INFO, pas un aveuglement
- **Authenticité des paquets** (v0.24.0) — options écrites qui désactivent l'authentification des paquets (apt `trusted=yes`/`AllowUnauthenticated`, dnf/zypper `gpgcheck=0`, pacman `SigLevel Never`/`Optional`, apk `allow-untrusted`) → WARN −1 pt, formulé par gestionnaire (apt authentifie son index signé, pas chaque `.deb`)
- **Politique crypto** (v0.24.0) — la politique crypto-policies *appliquée* : `LEGACY` → WARN −1 pt ; module affaiblissant, politique datée ou inconnue, configurée ≠ appliquée → INFO ; pas de crypto-policies sur l'hôte → INFO
- **Parcours `--exhaustive`** — **intégrité des paquets** (v0.23.0 : `rpm -Va` / `debsums -c` / `apk audit` / `pacman -Qkk` ; depuis la v0.42.0, `dpkg --verify` quand debsums n'est pas installé — les mêmes 21 fichiers différents mesurés sur Linux Mint 22.3 avec l'un ou l'autre ; les fichiers de paquet que le vérificateur ne compare pas sont comptés et nommés, en INFO — sur Debian ceux sans empreinte enregistrée depuis la v0.43.0, sur les hôtes rpm depuis la v0.45.0 ceux sans empreinte ou exclus par leur paquet (`%verify(not md5)` : 3 fichiers dans un conteneur Fedora 44, aucun dans un conteneur Leap 16.0 ; sur de vrais hôtes 1288 sur Fedora 44 et 1312 sur Leap 16.0, presque tous des modules de la politique SELinux) ; depuis la v0.46.0, un fichier de documentation, de licence ou readme modifié est listé comme les autres sur les hôtes rpm, comme le fait debsums) et **fichiers modifiables par tous & sans propriétaire** (v0.24.0 : un `find` sur tout le système de fichiers, les chemins latents derrière un répertoire non traversable signalés à part) ; tous deux INFO seulement, bornés, et un parcours inachevé n'est jamais « propre »
- **Expiration certificats TLS/SSL** — analyse Let's Encrypt, `/etc/ssl/private`, directives nginx/apache2/postfix ; expiré → ALERT −2 pts ; ≤7 j → ALERT −2 pts ; ≤30 j → WARN −1 pt ; total plafonné à −4 pts ; liens symboliques cassés gérés
- **Sécurité timers systemd** — curl/wget pipé vers un shell dans ExecStart → WARN −2 pts ; scripts world-writable dans ExecStart → WARN −1 pt ; timers root créés par l'utilisateur sans `User=` → INFO
- **Durcissement des services (`systemd-analyze security`)** — remonte le score d'exposition systemd des services en cours (NoNewPrivileges, ProtectSystem, capability bounding, namespacing…) ; résumé INFO uniquement (compte par prédicat + services en cours les moins durcis + pointeur `systemd-analyze security <unit>`), **aucune déduction** — une exposition élevée par défaut est l'état normal d'un hôte Linux, pas une mauvaise configuration choisie (v0.13.0) ; depuis la v0.35.0, chaque service en cours classé UNSAFE ou EXPOSED est nommé, pas seulement les cinq moins durcis
- **Posture de sécurité du conteneur** — quand BOB tourne *dans* un conteneur, lit l'isolation du conteneur depuis les interfaces noyau (jeu de capabilities → détection privilégié / CAP_SYS_ADMIN, mode seccomp, mapping user namespace, rootfs en écriture) ; la section entière est supprimée hors conteneur. INFO uniquement en v0.13.0 ; le fast-follow qu'elle annonçait a atterri en **v0.15.4**, validé contre quatre conteneurs podman réels : privileged −3, CAP_SYS_ADMIN −2, seccomp désactivé −1. Les défauts du runtime (racine inscriptible, root sans espace de noms utilisateur) restent INFO — un choix opérateur est pénalisé, un défaut éditeur ne l'est pas (v0.13.0, dents v0.15.4)
- **Nœud Kubernetes** (v0.25.0) — s'exécute là où tourne un kubelet (`kubelet` en amont, `kubelite` de MicroK8s, k3s) et audite le nœud, sans identifiants de cluster. Les conteneurs sont lus par `ctr` (`microk8s.ctr` tant que MicroK8s tourne — depuis la v0.31.3, un processus `kubelite` ; sur un serveur k3s en cours, depuis la v0.31.3, le `ctr` placé à côté du binaire qu'il exécute, sur le socket de k3s — `k3s` lui-même est hors du PATH de sudo sur Kali, mesuré ; sinon `k3s ctr`, `ctr`), sinon par `crictl` (CRI-O) : toutes les capacités Linux dans l'ensemble englobant d'un conteneur, dans un pod hors de `kube-system` → WARN −1 pt ; un montage hostPath sensible (`/`, `/etc`, `/root`, `/var/lib/kubelet`, le socket d'un runtime de conteneurs) hors de `kube-system` → WARN −1 pt ; un pod dans l'espace de noms réseau, PID ou IPC de l'hôte → INFO ; les pods de `kube-system` qui ont ces droits sont listés, non déduits (INFO). Le kubelet est interrogé depuis l'hôte lui-même sur 127.0.0.1, sans identifiants : `GET /pods` 401 → OK, 403 → INFO ; `POST /run` (create) et `GET /exec` (get) pour un namespace et un nom de pod en majuscules, qui ne peuvent désigner aucun pod valide — l'une ou l'autre autorisée → ALERT −3 pts, que les lectures soient permises ou non ; spécifications des pods lisibles et aucun point d'accès de commande montré autorisé → WARN −1 pt ; un 405 (endpoints de débogage désactivés) ou un 5xx n'est pas une autorisation ; le port en lecture seule 10255 qui répond → WARN −1 pt. La joignabilité depuis le réseau n'est pas testée. Depuis la v0.31.0, une sonde ne part qu'après que BOB a vérifié, dans /proc, chaque processus qui détient le socket — un nom de kubelet ou de serveur d'API reconnu et les quatre champs UID à 0, lus depuis les espaces de noms initiaux avec `CAP_SYS_PTRACE` ; sinon pas de sonde, et le score est un plafond. Depuis la v0.32.0, aucune requête HTTPS ne part avant que le certificat soit vérifié (le port en lecture seule 10255 est en HTTP clair et reste interrogé) : ceux du kubelet et du serveur d'API sont contrôlés pendant la négociation TLS avec l'autorité de la distribution (`certs/ca.crt` de MicroK8s, `server/tls/server-ca.crt` de k3s, depuis v0.37.0 `agent/server-ca.crt` d'un agent k3s, le `kubelet.crt` propre d'un kubelet kubeadm) — la chaîne, pas le nom du serveur ; une autorité inconnue ou illisible, ou qui ne signe pas le certificat présenté, → aucune requête HTTPS, INFO, et le score est un plafond. Depuis la v0.28.0, le serveur d'API est pesé là où BOB lit ses arguments — le fichier d'arguments de MicroK8s (depuis la v0.31.3, seulement tant que MicroK8s tourne : le fichier d'un MicroK8s installé et arrêté avait levé AlwaysAllow à côté d'un k3s en cours, mesuré), et depuis la v0.31.3 un serveur k3s sous systemd, dans la ligne `Running kube-apiserver` qu'il a écrite dans le journal (son port dans `/etc/rancher/k3s/k3s.yaml`) : `--authorization-mode=AlwaysAllow` → ALERT −2 pts ; une liste anonyme des namespaces répondue en 2xx → WARN −1 pt ; sous RBAC, `cluster-admin` lié à `system:authenticated`, `system:unauthenticated`, `system:serviceaccounts` ou `system:anonymous` → ALERT −3 pts ; un serveur d'API non lu (un serveur k3s lancé à la main, kubeadm) est dit (INFO) et le score est un plafond ; depuis v0.37.0, celui d'un agent k3s est nommé sur le nœud où il tourne (le `ServerURL` que k3s garde dans `agent/etc/k3s-agent-load-balancer.json` ; INFO, un plafond). Mesuré sur MicroK8s et k3s
- **Unités socket systemd** — signale les unités `.socket` encore actives alors que leur service associé a disparu (masqué / introuvable) ou en état failed — une socket en écoute sans consommateur fonctionnel, typiquement le résidu d'un paquet supprimé/renommé ; marque celles liées à une adresse non-loopback. Les internes systemd à trigger vide ne sont jamais flaguées. **v0.15.4** : une orpheline liée à une adresse non-loopback déduit −1 — le port répond puis fait échouer la connexion ; la même panne sur loopback reste INFO (v0.13.1, dents v0.15.4)
- **Contexte cloud (côté hôte)** — uniquement sur une instance cloud (détection conservatrice : un fournisseur identifié via SMBIOS/DMI, ou cloud-init corroboré par une route de métadonnées on-link — un simple cloud-init installé sur une VM Proxmox/VMware/homelab n'est *pas* considéré comme du cloud) : remonte l'exposition cloud visible depuis l'hôte — service de métadonnées joignable on-link (rappel IMDSv2), user-data persistée lisible par tous — strictement côté hôte, aucune API/identifiant cloud. **v0.15.4** : le user-data lisible par tous déduit −2 (cloud-init l'écrit en 0600, donc tout autre mode est un choix). L'accessibilité de l'IMDS reste INFO : savoir si IMDSv2 est imposé est une propriété des metadata options de l'instance et ne se lit pas depuis l'hôte (v0.13.1, dents v0.15.4)

### Détection & surveillance

- **Logs UFW** — seulement là où UFW est installé (0.26.0) ; UFW inactif, un journal vide est une INFO, pas un OK ; parse `/var/log/ufw.log` et, depuis la v0.27.0, ses fichiers tournés jusqu'à couvrir la période, ou le journal systemd quand il n'y a pas de fichier, sur une période configurable (`--log-days=N`, défaut 7 jours) ; total des tentatives bloquées, top IPs sources avec géolocalisation, top ports ciblés, tentatives sur ports de services installés. Tentatives bloquées répétées (plus de 10 d'une même source sur un même port en 60 s) → WARN −1 pt pour chaque source publique et chaque port en TCP ; une source privée, ou l'UDP, → INFO. Depuis la v0.27.0, balayages de ports (une source sur 10 ports distincts en une minute, ou 25 en dix) → WARN −1 pt pour une source publique, sans second point quand cette source est déjà comptée pour des tentatives répétées ; une source privée → INFO. Un paquet bloqué n'a jamais atteint de service : BOB rapporte la mesure, pas une attaque par force brute ; le rapport détaillé dit le critère dans le titre de la section et dans sa ligne « aucune », lus dans les constantes du détecteur (v0.38.0)
- **Analyse auth.log SSH** — parse `/var/log/auth.log` ; détection brute-force (≥50 tentatives échouées sur toute la période analysée, toutes sources confondues → WARN, sans déduction) ; dernières connexions réussies ; top sources d'échec
- **Géolocalisation IP** — IPs sources enrichies avec pays et opérateur via GeoIP2 (optionnel, `python3-geoip2` + base GeoLite2) ; plages privées identifiées comme réseau local ; résultats mis en cache par session
- **Dominance source locale IoT** — détecte quand une seule IP privée représente ≥ 70 % du trafic UFW bloqué sur ≥ 50 entrées de log (INFO, sans déduction — le plus souvent du bruit mDNS/SSDP/UPnP bénin) ; typique des appareils IoT qui scannent le LAN
- **Synchronisation NTP** — systemd-timesyncd, chronyd ou ntpd ; WARN −1 pt si désactivé ou non synchronisé
- **Prévention d'intrusion Fail2ban** — installation, état du service, jails actifs, présence d'un jail SSH ; WARN −1 pt si inactif ou aucun jail ; une jail SSH sur fichier n'est créditée que sur une preuve que les messages de sshd atteignent son fichier — sur un hôte sans journal systemd (OpenRC), le compteur `Total failed` de la jail elle-même, et une jail dont le fichier n'a pas la ligne de la dernière session SSH alors qu'un autre fichier journal l'a est dite aveugle, avec une surcharge `logpath` (0.26.0, mesuré sur Alpine avec syslog-ng) ; un OK posé sur une preuve partielle — ce compteur, ou le fichier échantillonné de la 0.24.4 — est suivi d'une INFO qui dit sur quoi il repose, et la porte dans `qualified_by` (0.26.0 : la raison était dans le détail de l'OK, que le terminal n'affiche jamais) ; depuis la v0.34.0, les bannissements par jail active — en cours et depuis le démarrage de fail2ban, sans les adresses — en INFO
- **Scan rootkit & intégrité** — détection rkhunter/chkrootkit ; WARN −1 pt pour base obsolète (≥7 jours), scan absent ou trop ancien (>30 jours)
- **Linux Audit Framework (auditd)** — installation, état du service, règles chargées, couverture de `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` ; WARN −1 pt chacun pour service inactif, aucune règle, fichiers non couverts (profils server et workstation ; INFO en desktop ; ignoré dans un conteneur — jusqu'à v0.33.0 workstation recevait INFO pour les deux derniers, contre son propre fichier de profil)
- **Intégrité des fichiers (AIDE/Tripwire)** — installation, existence de la base, récence du dernier check ; WARN −1 pt si base absente ou check absent/trop ancien (>30 jours)
- **Sauvegarde** — un outil de sauvegarde connu installé avec un artefact de configuration ou une unité en marche → OK ; installé seulement → INFO ; aucun → WARN −1 pt, INFO sous le profil desktop, qui l'assouplit dans son fichier (ignoré dans un conteneur). Jusqu'à v0.33.0 le WARN n'allait qu'au profil server : workstation, dont le fichier le garde, et tout profil personnel recevaient INFO. Timeshift compte comme actif quand une planification est activée et, quand son répertoire d'instantanés peut être listé, qu'il contient un instantané (v0.31.4) dont le plus récent n'a pas plus de deux fois la plus longue période activée (v0.33.0 : plus vieux, Timeshift ne compte que comme installé, et l'âge est dit) ; le nombre d'instantanés, le plus récent et les chemins exclus de tout instantané (v0.32.0, hors mode BTRFS, où Timeshift ne les applique pas) sont rapportés en INFO, sans point ; chaque ligne Timeshift s'ouvre sur son mode, rsync ou BTRFS (v0.35.0) ; en mode BTRFS les instantanés, des sous-volumes que rien ne monte entre deux passages de Timeshift, sont listés en lecture seule par `btrfs subvolume list -a` sur un montage du périphérique de sauvegarde (v0.37.0 ; avant, non lus, et une planification seule comptait Timeshift comme actif)
- **Audit sécurité Samba** — SMB1 (ALERT −2 pts) ; mots de passe nuls (ALERT −3 pts) ; signature serveur désactivée (WARN −1 pt) ; partages accessibles en écriture/lecture par l'invité ; domaine `samba` dédié. smb.conf est lu comme samba le lit (v0.28.0) ; depuis la v0.36.0, un synonyme règle le paramètre qu'il remplace et la dernière affectation gagne quelle que soit son orthographe (`min protocol`, `protocol`, `directory`, `public`, `writeable`/`writable`/`write ok` inversés sur `read only` — mesuré avec testparm), et un partage déclaré après `[global]` prend les `guest ok` et `read only` qui y sont écrits
- **Audit antivirus ClamAV** — installation, fraîcheur de la base virus via mtime (WARN/ALERT selon ancienneté), statut démon, date du dernier scan lue dans les chemins de journaux standard ; le socket local de clamd accessible à tout utilisateur local (chacun peut envoyer SHUTDOWN) → WARN −1 pt, sans commande — les clients qui gardent l'accès relèvent de l'opérateur (v0.25.0) ; quand la configuration qui déclare le socket refuse SHUTDOWN (`EnableShutdownCommand false` ou `no`, ClamAV 1.5 — le paquet d'Ubuntu 24.04 écrit false ; mesuré : le SHUTDOWN d'un utilisateur non privilégié a reçu COMMAND UNAVAILABLE), INFO sans point (v0.37.0) ; la dernière analyse est la dernière trouvée dans les journaux que BOB lit, et le texte le dit (v0.38.0)
- **Exposition SMTP locale** — détecte les MTA (Postfix, Exim, Sendmail) en écoute sur toutes les interfaces vs localhost uniquement ; WARN −1 pt si exposition publique
- **Moteur de corrélation de signaux** — 6 règles de risque composé (root+sans-fail2ban, auth-password+brute-force, root+password, NOPASSWD+SUID, maj-sécurité-en-attente+sans-fail2ban, logging-off+sans-fail2ban+sans-auditd) ; évalué post-audit sur les constats ALERT+WARN actifs. Des scénarios que BOB reconnaît, pas une analyse des chemins d'attaque : une combinaison qu'aucune règle ne nomme n'est pas signalée
- **Suivi des constats récurrents** — compteur d'apparitions consécutives par clé ALERT/WARN ; stocké dans `~/.config/bob/recurrence.json` ; affiché sous un constat comme `↩ N×` : présent dans N audits d'affilée, celui-ci compris (le compte repart de zéro quand le constat disparaît d'un audit)
- **Détection d'applications de bureau** — applis GUI connues (Steam, Discord, Zoom, Signal, Slack, Telegram, Chromium, Firefox, Thunderbird, Wireshark…) en cours d'exécution ; constats INFO, sans déduction

### Sortie & UX

- **Interface bilingue** — détection automatique depuis `$LC_ALL`/`$LC_MESSAGES`/`$LANG` (POSIX) ; retombe sur l'anglais quand la locale est `C`/`POSIX` ou non supportée. Forcer avec `--french` / `--english` (ou `--lang=fr` / `--lang=en`)
- **Gestion de la couleur** — auto-détectée depuis la v0.14.0 : l'ANSI n'est émis que si stdout est un terminal, donc rediriger vers un fichier ou un pipe est propre sans aucune option. `--no-color` (ou `NO_COLOR=1`) la force à off ; `FORCE_COLOR=1` la force à on pour `less -R` ou un log volontairement coloré
- **Mode fix** — section interactive après le résumé ; chaque correction automatisable demande une confirmation `[y/N]` ; `--fix` seul affiche un aperçu sans exécuter ; `--fix --apply --yes` les confirme toutes et liste à la fin les commandes appliquées (à l'écran) ; depuis la v0.46.0, il dit d'abord ce qui est perdu — personne ne relit chaque commande avant qu'elle parte —, le risque, comment l'éviter et ce que `-y` ne contourne pas, et le journal des correctifs inscrit chaque commande comme lancée sans confirmation. **Seule une commande que BOB peut exécuter sans surveillance est comptée comme automatique** : `cmd_type="fix"` (un diagnostic comme `smartctl -a` n'est pas une remédiation), aucun opérateur shell, aucun éditeur interactif. Tout le reste apparaît sous son propre titre, commande affichée mais non exécutée — le compteur au-dessus de l'invite est une promesse tenable, depuis la v0.17.1. Les commandes d'installation portent `-y`, car un correctif qui s'arrête pour poser une question ne peut pas être appliqué par un mode dont tout l'objet est de ne pas en poser. Depuis la v0.18.0, les durcissements sysctl sont appliqués **par le code de BOB, pas par un shell** : la valeur est posée, persistée avec exactement une ligne par clé, puis **relue** avant que BOB n'affirme quoi que ce soit — la commande affichée reste la même pour qui veut la coller. Deux applications sans surveillance sont refusées d'office parce qu'elles peuvent vous faire perdre une machine distante — une politique de pare-feu de refus par défaut (`iptables -P INPUT DROP` et ses variantes `ip6tables`, `-nft`, `-legacy` et `nft … policy drop`) — et un correctif qui ouvre un accès (`ufw allow`) passe toujours avant celui qui en retire (`ufw enable`) ; après un `ufw enable` rendu 0, BOB demande `ufw status` avec le `sudo -n` du correctif (v0.38.0) : toujours inactif → non appliqué, non relu → résultat inconnu — mesuré sur Linux Mint 22.3, `ufw enable` sans `--force` sous SSH affichait « Aborted », rendait 0 et restait inactif
- **`--explain KEY`** — explication structurée par constat (POURQUOI / COMMENT CORRIGER / référence CIS) ; 242 clés sur 62 préfixes ; 124 d'entre elles rendent une section par profil — 73 avec une prose écrite pour lui, les autres avec une note dérivée du fichier de profil — et 118 s'appliquent identiquement à tous les profils ; TUI interactif ; sans droit root ; la vue par clé ajoute un bloc **Aussi référencé dans** listant le numéro du même contrôle dans chaque autre benchmark qui le couvre ; `--explain list` et le wizard groupent toutes les clés en arborescence de dossiers à trois niveaux — distribution CIS (CIS Ubuntu, CIS Debian, CIS Docker, CIS Red Hat, Bonne pratique) → version de benchmark (Ubuntu 22.04/24.04, Debian 12/13) → section de type — et chaque famille CIS affiche un lien vers sa page de benchmark CIS en ligne
- **Scores par domaine** — sous-scores 0–10, un par groupe affiché (Pare-feu & Réseau / Exposition & Services / Contrôle d'accès / Durcissement système / Santé & Résilience / Outils de détection) ; score global = moyenne des scores de domaine actifs (un domaine devient actif dès qu'un check émet `OK`, `WARN` ou `ALERT` — les domaines `INFO`-only sont exclus de la moyenne et affichés avec leur raison à la place d'un score : « signalé, non noté » depuis la v0.25.0, « aucune action requise » avant ; `OK` a été ajouté au set actif en v0.4.6 pour corriger une inversion de score après remédiation) ; plafonds par outil pour éviter la double pénalité (rootkit, ClamAV, intégrité fichiers plafonnés à 1 pt de déduction chacun) ; barre █/░ après l'audit ; inclus dans JSON et webhook
- **Webhooks** — `--webhook URL` envoie le résultat en JSON ; formats générique et Slack (auto-détecté) ; `--webhook-format=auto|generic|slack`
- **Export HTML `--html`** — fichier HTML autosuffisant (sans JS, sans ressources externes) ; cercle de score coloré ; badges ALERT/WARN/INFO/OK ; tableau déductions ; protection XSS
- **`--format=FORMAT`** — flag unifié : `json | json-full | csv | markdown | html` ; anciens flags conservés comme aliases. Depuis la v0.18.0, la dernière colonne du CSV est `key`, l'identifiant stable du constat — le même que portent `--explain`, `--ignore` et le JSON ; les quinze colonnes précédentes gardent leur position
- **`--check LIST` / `--skip LIST`** — n'exécuter que les checks nommés (`--check=ssh,firewall`) ou les exclure (`--skip=clamav,rootkit`) ; mutuellement exclusifs ; `--check=list` affiche les 67 noms de sections — les 57 sections filtrables, plus les 10 toujours actives qu'il liste aussi
- **`--output-dir PATH`** — surcharger le répertoire de sauvegarde pour l'exécution courante, sans le confiner à votre répertoire personnel (lancé avec `sudo`, le rapport y est écrit et vous est remis, comme demandé) ; sans persistance
- **Rapport comparatif** — baseline enregistrée après chaque audit (`~/.config/bob/last_baseline.json`) ; au prochain lancement : delta de score, variations alertes/avertissements, ports apparus/fermés, services démarrés/arrêtés ; clés ALERT+WARN nouvelles et résolues suivies séparément. Un fichier qui n'est pas une baseline BOB (sans `timestamp` ni `score`) est refusé nommément au lieu d'être comparé comme une baseline à zéro
- **Historique des scores** — `--history` affiche les N derniers scores en sparkline (▁▂▃▄▅▆▇█) avec dates ; rotation automatique à 1000 entrées. Une ligne dont BOB ne sait lire ni le score ni l'horodatage est ignorée, jamais réparée en un chiffre qu'il n'a pas mesuré. Depuis la v0.30.0, chaque score garde la marque que le terminal lui a donnée — `≤` pour un plafond, `~` pour un intervalle — et une ligne écrite avant la 0.30.0, qui ne l'enregistrait pas, affiche `?` ; aucune flèche de tendance n'est tracée à côté d'un tel score ni par rapport à lui, ni pour un audit partiel (`--check`/`--skip`, depuis la v0.28.0)
- **Liste d'exceptions** — `--ignore KEY` ajoute une clé dans `ignore.yml` ; `--show-ignored` lance l'audit et affiche en gris les constats supprimés à côté de la sortie normale (ce n'est pas une commande de listing) ; les constats correspondants sont masqués sans être scorés
- **Mode `--diff`** — lance l'audit silencieusement et affiche uniquement le delta (score, alertes, avertissements, INFO)
- **`--breakdown` / `-B`** — lance l'audit silencieusement et affiche le chemin complet de calcul du score : toutes les déductions (clé · domaine · points · contexte), plafonds par outil, plafond moteur, score brut, scores par domaine avec barres de progression, surcharge de moyenne, score final coloré
- **API Plugin** — déposer un fichier Python dans `~/.config/bob/checks.d/` pour ajouter une vérification personnalisée ; fail-safe (les exceptions n'interrompent jamais l'audit) ; séquences ANSI nettoyées

### Automatisation

- **Rapport détaillé** — fichier log horodaté avec en-tête ASCII art, informations système, constats et recommandations ; créé avec `-d` ; nom : `bob_YYYYMMDD_HHMMSS.log`. Chaque constat porte son explication, sa commande (`→` correctif, `?` vérification) et sa clé — sans condition, et aussi sous `-q`, car une archive ne se relance pas avec `-v`
- **`--manage-logs`** — interface interactive pour lister, prévisualiser et supprimer les rapports ; prévisualisation scrollable avec bascule résumé/complet, et ←/→ vers le rapport plus ancien/récent sans la quitter (0.32.0). S'ouvre sur un sélecteur de dossiers (📁) listant chaque répertoire de logs suivi — l'actuel et les précédents, conservés jusqu'à ce que vous en oubliiez un explicitement, pour qu'un changement de répertoire ne perde jamais de vue les anciens rapports ; choisissez un dossier pour parcourir ses rapports. Depuis la 0.39.0, l'aperçu montre au-dessus du rapport, à part, ses notes (datées, auteur enregistré à travers sudo, modifications gardées, retirées ou purgées — un journal à root, écrit par `sudo bob`, dont les empreintes chaînées montrent une modification faite hors de BOB ; qui permet de détecter certaines altérations sans les empêcher), la comparaison avec le rapport précédent du même hôte (comme la dit `--diff`) et l'historique de cet hôte (comme le dessine `--history`), à partir d'un fichier d'état écrit à côté de chaque rapport `-d` ; `#` numérote les lignes. Depuis la 0.40.0, elle s'ouvre sur deux choix — les rapports d'audit, et le journal de `--fix --apply` (chaque commande lancée, son opérateur, son constat, la commande exacte et son résultat ; notes ajoutées, jamais modifiées ; chaîné, `chattr +a`, une ligne témoin dans le journal système relue — une falsification est montrée avec ce que le journal système a enregistré ; `bob --fix-journal` en texte, sortie 0/2/4 ; [FIX_JOURNAL_FR.md](FIX_JOURNAL_FR.md)) — et `b` montre le calcul du score d'un rapport comme `--breakdown` l'a affiché. Détails : [AUTOMATION_FR.md](AUTOMATION_FR.md#visualiseur-de-rapport)
- **`--install-cron`** — ouvre la liste de `--manage-cron` sur un nouvel audit depuis la v0.44.0 (`n` y en crée un autre) — wizard de planification : nom du cron, type de planning (quotidien / jours spécifiques / expression cron personnalisée), heure et email optionnel, puis fixation du profil, de la langue et des sondes sortantes de l'audit (v0.16.1 — un cron s'exécute en root : sans cela il lirait le profil enregistré de root et le `$LANG` nu de cron) ; détection automatique du MTA (Postfix, Exim, msmtp, ssmtp) — avertit si aucun `sendmail` trouvé ; aperçu en langage naturel ; ligne de commande résultante affichée avant écriture ; TUI curses avec repli texte ; crons nommés dans `/etc/cron.d/bob-{nom}`, ou — BusyBox crond, sans `/etc/cron.d` — un bloc repéré de `/etc/crontabs/root` (0.26.0) ; **0.53.0** sur un hôte géré par systemd, un minuteur et un service systemd durcis à la place (`/etc/systemd/system/bob-audit-{nom}.{timer,service}`), cron gardé — et dit — pour un horaire qu'`OnCalendar` ne sait pas dire exactement
- **`--manage-cron`** — TUI en boucle : lister, en créer un avec `n` (v0.44.0 : `--install-cron` y est fondu), modifier planning/email, supprimer des crons ; carnet d'adresses email accessible depuis le menu, même sans cron installé ; **0.53.0** chaque tâche marquée `[cron]` ou `[minuteur systemd]` sur un hôte systemd, et une tâche cron passée en minuteur durci sur demande (option 3 de son menu), sa ligne cron retirée en dernier

---

## Services détectés

| Service                          | Port par défaut      | Risque   | Contexte                                                                           |
|----------------------------------|----------------------|----------|------------------------------------------------------------------------------------|
| SSH Server                       | 22/tcp               | Critique | Très ciblé par les scans automatisés ; accès shell complet si compromis            |
| VNC Server                       | 5900/tcp             | Critique | Souvent sans chiffrement, auth faible ; équivalent à un accès physique             |
| Samba (partage fichiers Windows) | 445/tcp, 139/tcp     | Critique | Conçu pour LAN uniquement ; vecteur ransomware (EternalBlue/WannaCry) si exposé    |
| FTP Server                       | 21/tcp               | Critique | Protocole non chiffré ; credentials et fichiers transmis en clair                  |
| MySQL / MariaDB                  | 3306/tcp             | Critique | Auth par mot de passe, historique CVE ; exfiltration complète si exposé            |
| PostgreSQL                       | 5432/tcp             | Critique | Auth configurable ; RCE possible via pg_execute_server_program                     |
| Redis                            | 6379/tcp             | Critique | Pas d'auth par défaut historiquement ; RCE documenté et exploité activement        |
| Cockpit (admin web)              | 9090/tcp             | Élevé    | Interface d'admin système ; contrôle complet si compromis                          |
| WireGuard VPN                    | 51820/udp            | Élevé    | Exposition internet intentionnelle ; accès réseau interne complet si clés volées   |
| Home Assistant                   | 8123/tcp             | Élevé    | Contrôle équipements physiques (serrures, alarmes) ; accès réseau local            |
| Nextcloud                        | 80/tcp, 443/tcp      | Élevé    | Serveur de fichiers personnel ; accès fichiers/contacts/calendriers si compromis   |
| Mosquitto (MQTT)                 | 1883/tcp, 8883/tcp   | Élevé    | Pas d'auth par défaut ; contrôle équipements IoT si exposé                         |
| Apache Web Server                | 80/tcp, 443/tcp      | Moyen    | Exposition web standard ; risque selon le contenu hébergé                          |
| Nginx Web Server                 | 80/tcp, 443/tcp      | Moyen    | Exposition web standard ; risque selon le contenu hébergé                          |
| Jellyfin                         | 8096/tcp             | Moyen    | Accès bibliothèque média ; pas de données système critiques                        |
| Plex Media Server                | 32400/tcp            | Moyen    | Accès bibliothèque média ; pas de données système critiques                        |
| Samba NetBIOS (nmbd)             | 137/udp, 138/udp     | Moyen    | Service de noms, aucun accès aux fichiers ; répond à qui le joint                  |
| Transmission (UI web)            | 9091/tcp             | Moyen    | Contrôle téléchargements ; accès fichiers limité au répertoire torrent             |
| qBittorrent (UI web)             | 8080/tcp             | Moyen    | Contrôle téléchargements ; accès fichiers limité au répertoire torrent             |
| Gitea                            | 3000/tcp             | Moyen    | Forge Git ; désactiver l'inscription publique si non nécessaire                    |
| Avahi (découverte réseau local)  | 5353/udp             | Faible   | mDNS LAN uniquement ; pas d'accès aux données, découverte seulement                |
| CUPS (impression réseau)         | 631/tcp              | Faible   | Écoute sur localhost par défaut ; risque négligeable si non exposé                 |
| Syncthing                        | 8384/tcp, 22000/tcp  | Moyen    | UI web sur localhost par défaut ; port de sync potentiellement exposé              |
| Telnet Server                    | 23/tcp               | Critique | Protocole en clair ; credentials et trafic visibles sur le réseau                  |
| RDP / xRDP                       | 3389/tcp             | Critique | Bureau à distance ; ciblé par brute-force et exploits de type BlueKeep             |
| MongoDB                          | 27017/tcp            | Critique | Pas d'auth par défaut (versions anciennes) ; accès DB complet si exposé            |
| Elasticsearch                    | 9200/tcp             | Critique | Pas d'auth par défaut ; API REST expose l'intégralité des index                    |
| Memcached                        | 11211/tcp+udp        | Critique | Pas d'auth ; utilisé dans les attaques d'amplification DDoS si exposé              |
| SMTP / Postfix                   | 25/tcp               | Élevé    | Risque open relay ; source de spam ou pivot si mal configuré                       |
| NFS Server                       | 2049/tcp+udp         | Élevé    | Conçu pour LAN ; accès filesystem complet si exposé sans auth                      |
| Jenkins                          | 8080/tcp             | Élevé    | Console CI/CD ; risque RCE via script console ; admin souvent sans auth            |
| OpenVPN                          | 1194/udp             | Moyen    | Exposition internet intentionnelle ; accès réseau interne complet si clés volées   |
| Squid Proxy                      | 3128/tcp             | Moyen    | Risque open proxy si non restreint ; peut exposer des services internes            |
| Vaultwarden (gestionnaire de mots de passe) | 8000/tcp, 3012/tcp | Élevé | Détient tous les identifiants de l'hôte ; l'exposer transforme une brèche en toutes  |
| Authelia (proxy SSO/auth)        | 9091/tcp             | Élevé    | Protège tous les services derrière lui ; un contournement ici les contourne tous    |
| Caddy Web Server                 | 80/tcp, 443/tcp      | Moyen    | Public par conception ; TLS automatique, mais toute erreur de vhost est exposée     |
| AdGuard Home (puits DNS)         | 53/udp, 53/tcp, 3000/tcp | Moyen | Risque de résolveur DNS ouvert si exposé ; l'UI d'admin sur 3000 est une exposition distincte |
| Ollama (LLM local)               | 11434/tcp            | Moyen    | API sans authentification par défaut ; l'exposer donne accès aux modèles et prompts |
| Tailscale VPN                    | 41641/udp            | Faible   | Maillage WireGuard ; le port est le transport chiffré, pas une surface d'administration |

> **ℹ Note sur la couverture des services :** La détection et la classification des services suivants ont été validées par des tests réels : SSH, Samba, Avahi, CUPS, Redis, WireGuard, Docker, Mosquitto, Syncthing, Nginx. Les autres services sont implémentés mais pas encore validés par un protocole de test formel. Si vous utilisez l'un de ces services et observez un comportement incorrect, merci d'ouvrir une issue sur GitHub.

---

## Prérequis

- Linux — le badge de plateformes couvre huit noms, sur trois natures de preuve différentes :
  - **utilisé au quotidien** : Linux Mint 22.3, Debian 13.4.0
  - **matériel réel** (stress-testé au fil des cycles v0.20.x–v0.22.x) : Ubuntu Server 26.04, Fedora 44, openSUSE Leap 16, Alpine 3.24 (OpenRC, sans systemd — ce contre quoi le support OpenRC a été écrit), Kali Rolling — plus les deux hôtes quotidiens ci-dessus ; voir la table des tiers de support dans le README principal
  - **validé en CI** (conteneurs, à chaque push sur `main` ou `unstable` et à chaque pull request vers `main`) : Debian 12/13, Ubuntu 22.04/24.04/26.04, Kali Rolling, Fedora 44, openSUSE Leap 16, Alpine 3.24 · Debian Bookworm arm64 (émulé). Les releases précédentes ont aussi été auditées à la main sur des VM jetables (Fedora 43, openSUSE Leap 15.6, Alpine 3.22, v0.17.1/v0.18.0) — depuis abandonnées, ces familles sont désormais sur matériel réel ci-dessus
  - **Raspberry Pi** : audité sur du vrai matériel pour la première fois en v0.18.1 — un Pi Zero W (ARMv6, 426 Mo) sous Raspbian 13 trixie. Un audit complet y prend 71 à 108 s. La passe a montré la détection de force brute SSH aveugle sous OpenSSH ≥ 9.8 et le contrôle de la partition de démarrage cherchant le mauvais fichier de provisionnement ; les deux sont corrigés et rejoués sur la carte. C'est une carte et une version d'OS, pas une matrice
- Python 3.10+
- `ss` recommandé (paquet `iproute2`) — disponible par défaut sur les systèmes modernes
- `python3-geoip2` + base GeoLite2 recommandés pour la géolocalisation IP (optionnel) : `sudo apt install python3-geoip2 geoip-database`
- `docker` CLI pour l'analyse Docker (optionnel)

---

## Installation

### Prérequis

- Linux — le badge de plateformes couvre huit noms, sur trois natures de preuve différentes :
  - **utilisé au quotidien** : Linux Mint 22.3, Debian 13.4.0
  - **matériel réel** (stress-testé au fil des cycles v0.20.x–v0.22.x) : Ubuntu Server 26.04, Fedora 44, openSUSE Leap 16, Alpine 3.24 (OpenRC, sans systemd — ce contre quoi le support OpenRC a été écrit), Kali Rolling — plus les deux hôtes quotidiens ci-dessus ; voir la table des tiers de support dans le README principal
  - **validé en CI** (conteneurs, à chaque push sur `main` ou `unstable` et à chaque pull request vers `main`) : Debian 12/13, Ubuntu 22.04/24.04/26.04, Kali Rolling, Fedora 44, openSUSE Leap 16, Alpine 3.24 · Debian Bookworm arm64 (émulé). Les releases précédentes ont aussi été auditées à la main sur des VM jetables (Fedora 43, openSUSE Leap 15.6, Alpine 3.22, v0.17.1/v0.18.0) — depuis abandonnées, ces familles sont désormais sur matériel réel ci-dessus
  - **Raspberry Pi** : audité sur du vrai matériel pour la première fois en v0.18.1 — un Pi Zero W (ARMv6, 426 Mo) sous Raspbian 13 trixie. Un audit complet y prend 71 à 108 s. La passe a montré la détection de force brute SSH aveugle sous OpenSSH ≥ 9.8 et le contrôle de la partition de démarrage cherchant le mauvais fichier de provisionnement ; les deux sont corrigés et rejoués sur la carte. C'est une carte et une version d'OS, pas une matrice
- pipx *(installateur d'applications Python isolées)* :

```bash
sudo apt install pipx && pipx ensurepath
```

> Ouvrir un nouveau terminal après `pipx ensurepath` pour activer le PATH.

### Installer

```bash
pipx install bodyguard-of-bits
```

### Activer sudo + autocomplétion bash

pipx installe le binaire dans `~/.local/bin/`, absent du PATH restreint de sudo.
`--install-completion` installe le script d'autocomplétion bash et propose le lien symbolique `/usr/local/bin/bob` → votre `~/.local/bin/bob` : depuis la 0.54.0, BOB montre la commande et la lance par votre propre sudo ou doas une fois confirmée (root ne le fait plus), et ne remplace jamais un `/usr/local/bin/bob` qui est un programme :

```bash
sudo ~/.local/bin/bob --install-completion
source /etc/bash_completion.d/bob
```

Après cette étape, `sudo bob` fonctionne normalement et `bob --<TAB>` complète les options.

---

## Désinstallation

```bash
pipx uninstall bodyguard-of-bits
```

---

## Utilisation

```bash
# Audit standard
sudo bob

# Audit en français
sudo bob --french

# Mode verbeux — détails techniques et tableau des ports
sudo bob -v

# Mode détaillé — génère un fichier rapport complet
sudo bob -d

# Mode fix — prévisualise les corrections disponibles (à blanc, rien n'est exécuté)
sudo bob -f

# Mode fix — applique toutes les corrections sans confirmation (--apply est requis)
sudo bob -f --apply -y

# Sortie sans couleur (utile pour les pipes et la redirection)
sudo bob -n > audit.txt

# Analyser les logs sur 14 jours au lieu de 7
sudo bob --log-days=14

# Supprimer la configuration enregistrée (avec confirmation)
sudo bob -r

# Mode silencieux — aucune sortie, utilisez le code de retour
sudo bob -q; echo $?   # 0=propre, 1=avertissements, 2=alertes, 3=erreur

# Désactiver la résolution d'IP publique (machine isolée ou sans accès HTTP sortant)
sudo bob --offline
sudo bob -o

# Afficher la version (sans sudo)
bob -V

# Afficher l'aide (sans sudo)
bob -h

# Gérer les rapports sauvegardés interactivement
sudo bob --manage-logs

# Configurer un audit automatique (wizard de planification)
sudo bob --install-cron

# Lister, modifier ou supprimer les crons installés
sudo bob --manage-cron

# Installer l'autocomplétion bash et créer le lien symbolique sudo PATH (une seule fois après pipx install)
sudo bob --install-completion
```

> Les notifications email nécessitent un transport de courrier compatible sendmail fonctionnel — BOB reconnaît Postfix, Exim, msmtp et ssmtp. Voir [AUTOMATION_FR.md](AUTOMATION_FR.md) pour une configuration Postfix pas à pas (installation, relais SMTP, réécriture expéditeur, test).

Les options se combinent :

```bash
sudo bob --french -v -d -f
```

---

## Configuration enregistrée

`~/.config/bob/config.conf` (mode `0600`) contient le profil d'audit, l'URL et le format du webhook, la liste blanche SUID et les répertoires de journaux choisis via `--manage-logs`. Rien d'autre n'y est stocké (les autres fichiers d'état de BOB sont à côté : `last_baseline.json`, `history.jsonl`, `ignore.yml`, `recurrence.json`, et `emails` — le carnet d'adresses des notifications cron) ; **les ports des services ne sont pas enregistrés et ne l'ont jamais été** — BOB lit à chaque audit les fichiers de configuration des services eux-mêmes (`sshd_config`, `nginx.conf`, `smb.conf`, …) et retombe sur le port usuel quand aucune directive n'est trouvée. Des versions antérieures de cette page décrivaient une invite proposant de mémoriser un port non standard ; cette invite n'existe pas dans le code.

Pour supprimer la configuration enregistrée et repartir des valeurs par défaut (avec confirmation) :

```bash
sudo bob -r
```

---

## Plugins de check — `~/.config/bob/checks.d/*.py`

BOB supporte des checks d'audit personnalisés écrits en Python. Posez un fichier `*.py` dans `~/.config/bob/checks.d/` et BOB le picke au run suivant. Chaque plugin est exécuté dans un **sous-processus sandboxé** (introduit en v0.7.0 T3) — RLIMIT_AS 256 MiB, un timeout wall-clock de 5 s, RLIMIT_CPU 10 s, allowlist d'import restreinte, écritures filesystem refusées, lectures bloquées sur chemins sensibles (`/etc/shadow`, `~/.ssh/id_*`, `/dev/mem`, …). Un plugin défaillant **ne peut pas** interrompre l'audit, et toute sortie est ANSI-sanitisée.

> **Note threat model :** le sandboxing Python in-process est de la défense en profondeur, pas une frontière de sécurité dure (consensus PEP 416). BOB ne livre encore aucun profil MAC (le `debian/apparmor.d/bob` que cette note citait jusqu'à la 0.52.0 n'était installé par rien ; voir SECURITY_FR.md) ; depuis la 0.44.0, un greffon tourne sous le compte appelant, pas en root. Voir SECURITY_FR.md → section "Plugin checks".

### Contrat

Chaque fichier plugin doit exposer une fonction :

```python
def run_check(t=None) -> CheckResult:
    ...
```

`t` est le callable i18n bound (rarement nécessaire dans un plugin — écrivez vos messages directement en français ou anglais). La valeur de retour est un `bob.scoring.CheckResult`. Optionnellement, définissez un `CHECK_NAME` au niveau module pour surcharger le titre de section dans le rapport.

### Exemple minimal fonctionnel

Sauvegardez ceci en `~/.config/bob/checks.d/motd_check.py` :

```python
"""Vérifie que /etc/motd contient une bannière."""
from pathlib import Path
from bob.scoring import CheckResult

CHECK_NAME = "VÉRIFICATION BANNIÈRE MOTD"

def run_check(t=None) -> CheckResult:
    result = CheckResult()
    motd = Path("/etc/motd")
    if motd.exists() and motd.read_text().strip():
        result.ok(message="Bannière MOTD personnalisée présente")
    else:
        result.info(
            message="Aucune bannière MOTD configurée",
            key="custom.motd_empty",
        )
    return result
```

### Méthodes de résultat

`CheckResult` expose les mêmes méthodes d'émission que les checks built-in :

- `result.ok(message=...)` — coche verte, pas d'impact score
- `result.info(message=..., key=...)` — notice neutre, pas de déduction
- `result.warn(message=..., key=..., nature=...)` — avertissement jaune, sans déduction
- `result.alert(message=..., key=..., nature=...)` — alerte rouge, sans déduction
- `result.warn_with_deduction(key, message=..., points=...)` / `result.alert_with_deduction(key, message=..., points=...)` — avertissement ou alerte qui retire `points` du score ; `warn` et `alert` ne prennent pas d'argument `points`

Utilisez `key=` pour que votre constat puisse être silencé avec `bob --ignore custom.ma_cle` si besoin. Choisissez des chaînes `key` sous un préfixe `custom.*` pour éviter les collisions avec les clés built-in (l'invariant `KNOWN_PREFIXES` de `tests/test_explain_naming_convention.py` rejette les préfixes inconnus pour les EXPLAIN_KEYS built-in mais pas pour la sortie plugin).

### Ce que les plugins NE peuvent PAS faire

Dans le sandbox enfant :

- Pas de subprocess (`subprocess.run`, `os.popen`, `os.exec*` — tous strippés ou refusés).
- Pas d'écriture filesystem (`open(... 'w')`, `os.write`, `Path.write_*`, les méthodes write de `pathlib.Path` sont monkey-patchées).
- Pas de lecture sur `/etc/shadow`, `~/.ssh/id_*`, `/dev/mem`, `/proc/kcore`, et chemins sensibles similaires.
- Pas d'`__import__` de modules arbitraires — uniquement une allowlist (bob.scoring, pathlib, json, etc.).
- Pas d'I/O réseau.

Si un plugin tente l'une des opérations ci-dessus, il raise dans le sandbox enfant, le parent enregistre un constat WARN sous l'une des dix-neuf clés `plugin.sandbox.*` (`error`, `rejected`, `crashed`, `timeout`, `syntax_error`, `unreadable`, `bad_payload`, `bad_return`, `no_result`, `missing_run_check`, `runner_error`, `serialize_failed`, `privilege_drop_failed`, `not_run_link`, `not_run_not_regular`, `not_run_replaced`, `not_run_outside_home`, `not_run_unopened`, `too_big`) — un `--ignore plugin.sandbox.error` en masque une, pas les échecs de plugin en général, et l'audit continue intact.

**Depuis la v0.45.0, `sudo bob` se dédouble : root n'exécute plus l'audit.** Avec un compte derrière sudo ou doas, le parent reste root et garde la collecte et quelques opérations vérifiées (le journal des correctifs, le journal d'équipe, la lecture des règles sudo ou doas d'un membre, un correctif sysctl pour un compte dont les règles donnent tout) ; pour une collecte, il exécute, par nom, une collecte d'une liste fermée (les clichés `from_system` et les quelques lectures système mesurées hors d'eux — `bob/_collector.py`) ; l'enfant devient ce compte et fait tout le reste : analyse, score, écrans, rapports, historique, réseau. L'enfant n'envoie à root qu'un nom et des arguments simples contrôlés ; les clichés ne vont que de root vers l'enfant. Pendant qu'il sert l'enfant, l'entrée de root est `/dev/null` : aucun processus root ne lit le terminal que tient l'enfant (mesuré sous un vrai sudo sur Fedora 44 : avant cela, les collectes de root en héritaient). `--fix --apply` tourne dans l'enfant : chaque commande par le sudo de la personne (`sudo -v` une fois au premier plan, puis `sudo -n` dans un groupe de processus à part — une nouvelle session perd le ticket de sudo, mesuré ; avec doas, chaque commande au premier plan, pour que doas puisse demander le mot de passe — qu'il le redemande dépend de ses règles ; sur Alpine 3.24, `doas -n` était refusé après un doas réussi, et une commande qui dépasse son délai ne peut pas être arrêtée par BOB), le journal des correctifs écrit par root à la demande, chaque champ contrôlé, l'auteur établi par root ; un correctif sysctl fait par BOB seulement pour un compte dont les règles sudo donnent tout. Mesuré sur la vraie Fedora 44 : même score, même code de sortie et mêmes constats qu'en 0.44.0, en audit normal et `--exhaustive`. Sans compte derrière root (connexion root, cron), rien ne se dédouble.

**Depuis la v0.46.0, les écrans se dédoublent aussi** (B-055 étape 4). `--team`, `--manage-team`, `--journals`, `--team-journal`, `--install-cron` / `--manage-cron`, `--manage-logs`, `--manage-config` et `--bob-tui` tournent sous le compte derrière sudo ou doas ; root leur sert des opérations de la même liste fermée. La question d'un écran (le périmètre de l'équipe, une confirmation) est posée par root et soumise à la personne par l'enfant, dans son écran — sur stderr s'il n'y en a pas ; les réponses sont rejouées à root, qui n'écrit rien avant la dernière. Ce que root écrit, il l'écrit à partir d'une intention qu'il vérifie : une commande d'équipe ; une tâche programmée par sa clé (root construit lui-même les chemins, le script et le dossier des rapports) ; une note sur un rapport trouvé dans un dossier déclaré ; une copie retrouvée par son nom ; un rechargement seulement après une écriture dans la même session, avec la commande de root. L'enfant est la personne : root prend ses demandes dans cette liste, jamais ses affirmations pour des mesures — un code de sortie qu'il rapporte est inscrit comme rapporté. Le texte d'un fichier système édité depuis `--manage-config` est la seule exception : root ne l'accepte que pour une édition commencée chez lui, une fois. Ce que la personne fait en son nom — ses rapports, son carnet d'adresses, son propre `~/.bashrc` — l'enfant le fait, et root écrit sa trace après l'avoir vérifiée. Mesuré par des scénarios au clavier sur une vraie Alpine (doas), une Linux Mint (sudo, Python 3.12) et une Fedora 44 (sudo, SELinux en mode enforcing), avec un compte d'aucun groupe d'administration : mêmes écrans, fichiers, propriétaires, modes, contextes SELinux et lignes de journal qu'en 0.45.1. `--install-completion` (son fichier de complétion ; depuis la 0.54.0, le lien `/usr/local/bin/bob` est fait par le compte, par son propre sudo ou doas), `--log-max-size` et `--reset-baseline` tournent encore en root (SECURITY_FR.md).

**Depuis la v0.53.0, un audit programmé se dédouble aussi** (B-055 étape 5). Le script qu'écrit `--install-cron` marque le lancement `BOB_SCHEDULED=1` ; un audit ainsi marqué, lancé en root sans compte derrière lui, se dédouble avec pour enfant le compte système `bob-audit` (`bob/audit_account.py`) : son propre groupe, jamais celui de l'équipe, un shell qui refuse la connexion, `/var/lib/bob/audit` 0700 à lui. Avant de lire le moindre réglage, l'enfant pointe vers son propre dossier les chemins que ses modules avaient calculés à l'import depuis le dossier de root (`audit_account.rehome` ; une garde trouve tout chemin oublié). Il envoie lui-même son rapport (`bob/cron/_mail.py`), une fois son code de sortie connu. Un compte qui ne convient pas laisse l'audit en root, qui dit pourquoi sur stderr et dans le rapport. `--install-cron` propose la création du compte (`bob/cron/_account.py`) ; root ne dit à l'enfant que lesquels de ses propres `config.conf` et `ignore.yml` existent, jamais leur contenu (`audit_account.root_settings`). Mesuré de bout en bout dans un conteneur Debian 13 : mêmes constats, score et alertes en JSON que l'audit en root du même hôte, les fichiers de `/var/lib/bob/audit` appartenant au compte, `sendmail` lancé sous le compte une fois par adresse. L'enfant ne reçoit que les collectes (`_collector.collections()`, `split(identity, served)`) : trouvé en concevant le résumé d'équipe, les écritures des écrans lui étaient servies aussi, et `team.gate()` laisse passer une session sans login ; mesuré, un audit programmé ne demande aucune autre opération. Le résumé quotidien de l'équipe (`bob/team_mail.py`) est préparé par root, puis remis à sendmail par `bob-audit`, dont root ne sert à la séparation que `team_mail.reported` (portée `team_summary`) : accepté pour un courriel du plan de root, une fois, son issue et sa raison dans des listes fermées, écrit avec `reported: bob-audit` ; un courriel jamais rapporté est écrit `unreported`. Mesuré sous Debian 13 : `sendmail` lancé sous `bob-audit`, la ligne du journal écrite par root. Les courriels immédiats restent à root.

**Depuis la v0.53.0, un audit programmé est un minuteur systemd durci** (B-055 étape 5, bloc B ; `bob/cron/_timer.py`). Sur un hôte géré par systemd, `_io.install_job` écrit `bob-audit-<slug>.service` (`Type=oneshot`, `ExecStart=` le même `/usr/local/bin/bob-<slug>`, `SuccessExitStatus=1 2`, les lignes de `_timer.HARDENING`) et `bob-audit-<slug>.timer` (un en-tête `# BOB timer` portant le nom, les adresses et l'horaire que liste `--manage-cron`, `OnCalendar=`, pas de `Persistent=`), puis `daemon-reload`, `enable --now` et `is-enabled`, chaque `systemctl` disposant de 120 s (un `daemon-reload` a pris plus de 30 s sur une Ubuntu Server chargée, mesuré) ; un échec retire les deux unités et le script. `_timer.oncalendar` traduit les cinq champs de l'assistant, ou rend None là où la sémantique de cron diffère (un jour du mois et un jour de la semaine restreints : le « ou » de cron, le « et » de systemd ; un jour de la semaine à pas ; tout ce qui est mal formé) — ces tâches restent en cron, `kept: untranslatable`. Une tâche déjà en cron ne passe en minuteur que sur demande : `_io.to_timer(key)`, l'opération de root `cron.to_timer` (portée `cron`), le minuteur écrit, activé et relu avant que parte la ligne cron, et repris (`_timer.withdraw`) quand la ligne cron ne peut pas partir — les deux dits actifs si cela échoue aussi ; tracé `cron_to_timer` dans le journal cron. Le durcissement garde quatorze capacités, chacune mesurée nécessaire sur une vraie Mint 22.3, Fedora 44 ou Ubuntu Server 26.04 (l'ensemble vérifié aussi sur de vraies Debian 13 et Leap 16) en la retirant et en comparant le JSON de l'audit à celui d'une unité nue lancée juste avant et juste après (les mesures et ce que chaque capacité permet de lire : `DOCUMENTS/AUTOMATION_FR.md`) ; `PrivateTmp`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome` et `ProtectKernelModules` cassaient l'audit ou le courriel et sont laissés de côté. `systemd-analyze security` : 5,0 MEDIUM (unité nue 9,4 UNSAFE). L'unité du résumé d'équipe (`team_mail._timer_text`) prend les mêmes lignes, plus `TEAM_CAPS`. `systemd_hardening` laisse de côté l'unité dans laquelle tourne l'audit (`_own_unit`, d'après `/proc/self/cgroup`) et le dit (`systemd_hardening.own_unit`). Les tests n'atteignent jamais le systemd de l'hôte : `tests/conftest.py` dirige `UNIT_DIR` vers un dossier temporaire et fait échouer le test qui appellerait `_systemctl`.

**Depuis la v0.44.0, un greffon ne tourne pas en root.** Quand BOB tourne en root, l'enfant du bac à sable abandonne root avant de lire le greffon : il devient le compte derrière `sudo` ou `doas`, sinon le propriétaire du fichier du greffon (lu sur le descripteur même qui sert ensuite à lire la source). Un greffon de root, appartenant à root, garde root. Si le changement de compte échoue, le greffon n'est pas exécuté et `plugin.sandbox.privilege_drop_failed` dit pourquoi. Mesuré sur une machine de test : un greffon pris dans le dossier de l'utilisateur appelant rapportait son propre identifiant 0 en 0.43.0, et celui de cet utilisateur en 0.44.0. **Il n'est pas non plus ouvert à travers un lien :** root ne suit jamais un lien symbolique pour lire un greffon. Un greffon qui est un lien, ou qui aboutit hors du dossier personnel de l'utilisateur appelant (par un dossier lié), est écarté ; l'enfant l'ouvre sans suivre le dernier élément du chemin, n'accepte qu'un fichier ordinaire, que celui que le parent a résolu, et qu'à l'intérieur du dossier personnel de l'appelant — sinon le greffon n'est pas exécuté et `plugin.sandbox.not_run_*` dit pourquoi. Parent et enfant regardent le fichier avant de l'ouvrir : un descripteur `O_PATH` d'abord, les contrôles sur lui, puis le même fichier rouvert en lecture par `/proc/self/fd` — un greffon échangé après les contrôles pour un lien, une FIFO ou un périphérique n'est jamais ouvert par root. Installer un greffon comme un fichier, pas comme un lien.

---

## Exemple de sortie

Exemple (tronqué pour la lisibilité) :

```
╔══════════════════════════════════════════════════════════════════════════════╗
║                         ██████╗   ██████╗  ██████╗                          ║
║                         ██╔══██╗ ██╔═══██╗ ██╔══██╗                         ║
║                         ██████╔╝ ██║   ██║ ██████╔╝                         ║
║                         ██╔══██╗ ██║   ██║ ██╔══██╗                         ║
║                         ██████╔╝ ╚██████╔╝ ██████╔╝                         ║
║                         ╚═════╝   ╚═════╝  ╚═════╝                          ║
║                                                                              ║
║                           — Bodyguard Of Bits —                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  BOB 0.59.0  │  Auditeur de durcissement Linux                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  System        : Ubuntu 24.04 LTS                                            ║
║  Host          : my-machine                                                  ║
║  UFW           : 0.36.2                                                      ║
║  User          : alice                                                       ║
║  Date          : 17/05/2026 10:00                                            ║
╚══════════════════════════════════════════════════════════════════════════════╝

┌──────────────────────────────────────────────────────────────────────────────┐
│  STATUT DU PARE-FEU                                                          │
└──────────────────────────────────────────────────────────────────────────────┘

✔ [OK] UFW est installé
✔ [OK] Le pare-feu UFW est actif
✔ [OK] Politique par défaut : connexions entrantes bloquées (recommandé)

┌──────────────────────────────────────────────────────────────────────────────┐
│  ANALYSE DES RÈGLES UFW                                                      │
└──────────────────────────────────────────────────────────────────────────────┘

✔ [OK] Aucune règle UFW en doublon détectée
✔ [OK] Aucune règle 'allow from any' sans restriction de port détectée
✔ [OK] Configuration IPv6 cohérente avec les règles UFW

┌──────────────────────────────────────────────────────────────────────────────┐
│  ANALYSE DES SERVICES RÉSEAU                                                 │
└──────────────────────────────────────────────────────────────────────────────┘

  ▶ SSH Server
    ┄ Contexte de risque — CRITIQUE
    Exposition        : Très ciblé par les scans automatisés et les attaques brute-force
    Menace potentielle : Accès shell complet à la machine, élévation de privilèges

✖ [ALERTE] Port 22/tcp — ouvert sur internet — aucune restriction source dans UFW

  ▶ Nginx Web Server
✔ [OK] Service actif et démarré automatiquement au démarrage
⚠ [ATTENTION] Port 80/tcp — ouvert sur internet — aucune restriction source dans UFW

  ▶ Redis
    ┄ Contexte de risque — CRITIQUE
    Exposition        : Sans authentification par défaut historiquement, très souvent mal configuré
    Menace potentielle : Accès en lecture/écriture à toutes les données, exécution de code à distance (RCE)

✔ [OK] Service actif et démarré automatiquement au démarrage
ℹ [INFO] Port 6379/tcp — couvert par la politique de refus par défaut (pas de règle UFW explicite nécessaire)

┌──────────────────────────────────────────────────────────────────────────────┐
│  PANORAMA DES SERVICES                                                       │
└──────────────────────────────────────────────────────────────────────────────┘

  SERVICE                           STATUT         PORT(S)               UFW
  ────────────────────────────────  ─────────────  ────────────────────  ───
  SSH Server                        ACTIF          22/tcp                ✖
  Nginx Web Server                  ACTIF          80/tcp, 443/tcp       ⚠
  Redis                             ACTIF          6379/tcp              ✖
  ...

┌──────────────────────────────────────────────────────────────────────────────┐
│  ANALYSE DES PORTS EN ÉCOUTE                                                 │
└──────────────────────────────────────────────────────────────────────────────┘

ℹ [INFO] Port système interne — aucun risque : 53/udp (DNS)
ℹ [INFO] Port 25/tcp — lié uniquement à localhost — pas d'exposition externe
✔ [OK] Tous les ports en écoute sur 0.0.0.0 sont couverts par une règle UFW

┌──────────────────────────────────────────────────────────────────────────────┐
│  ANALYSE DES LOGS UFW                                                        │
└──────────────────────────────────────────────────────────────────────────────┘

  Période analysée : 7 jour(s) — 7 jour(s) de logs disponibles

✔ [OK] Aucune source publique n'a déclenché de constat et aucun motif d'attaque reconnu n'a été trouvé dans les événements analysés — 47 tentative(s) bloquée(s) avec port de destination sur 7 jour(s)
ℹ [INFO] Top IPs sources : 203.0.113.42 (US, Virginia) — 18 tentative(s)
ℹ [INFO] Top ports ciblés : 22/tcp — 31 tentative(s)

╔══════════════════════════════════════════════════════════════════════════════╗
║  Score de sécurité : 6/10                                                    ║
║  Écart au durcissement : ✖ MOYEN                                             ║
║  Contexte réseau : 🌐 Exposé sur internet                                    ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  ✖ Action requise                                                            ║
║    ✖  Port 22/tcp — ouvert sur internet — aucune restriction…                ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  ⚠ Améliorations possibles                                                   ║
║    ⚠  Port 80/tcp — ouvert sur internet — aucune restriction…                ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Décomposition du score                                                      ║
║    -2  SSH Server 22/tcp exposé sur internet                                 ║
║    -1  Nginx Web Server 80/tcp exposé sur internet                           ║
║    -1  SSH Server 22/tcp exposé sur internet                                 ║
╚══════════════════════════════════════════════════════════════════════════════╝

  Corrections nécessaires. Traitez en priorité les éléments marqués "Action requise".
```

---

## Fichiers de rapport

Avec `-d`, un rapport horodaté est créé dans un répertoire configurable (demandé au premier lancement, sauvegardé dans `config.conf`) :

```
bob_20260517_100000.log
```

Le rapport s'ouvre avec un en-tête ASCII art sur 62 caractères et contient : informations système, tous les constats horodatés, liste complète des ports en écoute, analyse détaillée des logs (top IPs avec géolocalisation, top ports, bruteforce, tentatives sur les ports de services installés), contexte de risque pour les services critiques et élevés, résumé du score.

---

## Référence des options

| Option                  | Description                                                        |
|-------------------------|--------------------------------------------------------------------|
| *(sans option)*         | Audit standard                                                     |
| `-v`, `--verbose`       | Afficher les détails techniques (tableau des ports, exposition)    |
| `-d`, `--detailed`      | Générer un fichier rapport complet                                 |
| `-q`, `--quiet`         | Supprimer toute sortie — utiliser le code de retour                |
| `-f`, `--fix`           | Prévisualiser les corrections disponibles (à blanc — rien n'est exécuté) |
| `-y`, `--yes`           | Appliquer toutes les corrections sans demander — personne ne relit chaque commande ; dit avant la première, et inscrit au journal des correctifs (nécessite `--fix --apply`) |
| `-r`, `--reconfigure`   | Supprimer la configuration enregistrée puis sortir (avec confirm.) |
| `-n`, `--no-color`      | Forcer la couleur à off (elle est auto-détectée depuis le TTY)     |
| `--format=FORMAT`       | Flag unifié : `json \| json-full \| csv \| markdown \| html`      |
| `--json`                | Exporter le résumé en JSON (alias `--format=json`)                 |
| `--json-full`           | Exporter l'audit complet en JSON (alias `--format=json-full`)      |
| `-e`, `--explain=KEY`   | Afficher l'explication d'une clé de constat (`--explain list` liste tout) |
| `-B`, `--breakdown`     | Audit silencieux — afficher le chemin complet de calcul du score (déductions, plafonds, domaines, score final) |
| `-D`, `--diff`          | Audit silencieux — afficher uniquement le delta de la baseline      |
| `-w`, `--webhook=URL`   | Envoyer le résultat d'audit en JSON à l'URL après chaque audit     |
| `--webhook-format=FMT`  | Format webhook : `auto` (défaut), `generic` ou `slack`            |
| `--log-days=N`          | Analyser les logs sur N jours (défaut : 7)                         |
| `-o`, `--offline`       | Désactiver la résolution d'IP publique et l'appel webhook (aucun appel HTTP) |
| `--exhaustive`          | Lance aussi les checks lents de couverture complète exclus du run par défaut : intégrité des paquets, fichiers modifiables par tous et sans propriétaire |
| `-m`, `--manage-logs`   | Interface interactive pour lister, prévisualiser et supprimer les rapports |
| `-c`, `--install-cron`  | Configurer un audit planifié (assistant cron : quotidien, jours choisis ou expression cron) ; depuis la v0.44.0 ouvre `--manage-cron` sur un nouvel audit |
| `--install-completion`  | Installer l'autocomplétion bash et créer le lien symbolique sudo PATH |
| `-p`, `--profile=NOM`   | Profil d'audit : `server` (défaut), `desktop`, `workstation`, `container` |
| `--check=LISTE`         | N'exécuter que ces checks (séparés par des virgules) ; `--check=list` affiche tous les noms |
| `--skip=LISTE`          | Ignorer ces checks (séparés par des virgules ; exclusif avec `--check`) |
| `--target=N`            | Cible de score (1–10) : écart, succès ou plafond ; sortie 4 si non atteinte — ou si le score n'a pas pu être vérifié |
| `--min-level=NIVEAU`    | N'afficher que les constats au niveau `warn` ou `alert` et au-dessus (le contexte d'exécution est inchangé) |
| `--apply`               | Exécuter les corrections interactivement (nécessite `--fix`)       |
| `--output=FORMAT`       | Alias de `--format` (à ne pas confondre avec `--output-dir`)       |
| `--output-dir=CHEMIN`   | Enregistrer le rapport détaillé dans CHEMIN (prime sur la config enregistrée) |
| `--html`                | Alias long de `--format=html`                                      |
| `--watch[=N]`           | Relancer l'audit toutes les N secondes (défaut 60) — Ctrl+C pour quitter |
| `--history`             | Afficher la sparkline d'historique de score et la table récente, puis sortir |
| `--fix-journal`         | Afficher le journal de `--fix --apply` et s'il a été modifié hors de BOB, puis sortir (0 intact, 2 falsifié, 4 non démontré) |
| `--team [ACTION]`       | Périmètres d'équipe (0.43.0) : voir la déclaration et son périmètre ; `init`, `grant COMPTE ATTR`, `revoke COMPTE ATTR`, `remove COMPTE`, `group NOM` (0.46.0 : le groupe de l'équipe sous un autre nom que `bob`) (root). Une action hors du périmètre déclaré est redemandée (`-y` n'y répond pas) et inscrite au journal d'équipe ; rien n'est empêché ; sans déclaration, rien ne change |
| `--team-journal`        | Afficher le journal d'équipe (actions hors d'un périmètre déclaré, actions non attribuées, changements de la déclaration), puis sortir (0 intact, 2 rompu, 4 illisible) |
| `--journals [ACTION]`   | Ce que BOB enregistre, quel que soit l'auteur (0.43.0) : journaux `team`, `cron` (audits planifiés, carnet d'adresses), `admin` (configuration, rapports supprimés, changements de ce qui est enregistré) ; `on`/`off CAT` (root) pour `cron`, `carnet`, `config`, `rapports` — le journal d'équipe et ces changements sont toujours écrits ; `show NOM` en affiche un (code 0/2/4) ; `max-size TAILLE` (root, 0.44.0) : le plafond de chaque journal, 8M par défaut, de 64K à 16M — au-delà archivé (`<nom>.0001`) et enchaîné, jamais coupé |
| `--manage-team`         | L'équipe sur un écran plein, comme `--manage-logs` (0.43.0) : les membres et leurs attributs en cases à cocher, ce qui est enregistré — ce que font `--team` et `--journals` (les journaux se lisent dans `--manage-logs`), avec les mêmes contrôles, questions et traces ; un menu numéroté sans terminal ; **0.45.0** les blocs-notes de l'équipe (`/var/lib/bob/notepads`, droits par des ACL POSIX que BOB pose après confirmation ; édition par sudo, l'éditeur sous le compte appelant) ; **0.50.0** `+` crée un compte (B-064 : `useradd -m`, ou `adduser -D` de busybox ; un mot de passe que `passwd` demande dans le terminal, une clé SSH — le champ du mot de passe à `*` —, ou aucun ; chaque commande montrée, lancée par le sudo ou doas du compte appelant, le compte relu, le journal d'équipe écrit par root) et la ligne 🔐 ouvre le **bloc-notes secret** (B-047 : une façade sur `pass` — un magasin, `/var/lib/bob/secret`, ouvert par des ACL aux détenteurs de l'attribut `secret` ; les entrées chiffrées pour la clé gpg déclarée de chaque détenteur, `--team key` ; le fichier des destinataires signé par un maître ; pass lancé dans le terminal sous le compte appelant, jamais en root, avec `vim -i NONE -n` ou `nano -I` seulement ; le journal d'équipe reçoit l'action, jamais un secret) |
| `--bob-tui`             | Le menu de tous les assistants (0.44.0) : `--manage-team`, `--manage-cron`, `--manage-logs`, `--manage-config`, `--explain` (dans cet ordre, F2 à F6, depuis 0.45.0 — en 0.44.0 F2 était `--manage-logs`, F4 `--manage-team`), et depuis la 0.49.0 une sixième entrée sur F7 qui lance un audit (son profil, ses sections, `--exhaustive` et sa langue choisis ; la commande exacte montrée et confirmée, `sudo bob -d …` par le sudo ou le doas du compte appelant ; l'audit sur le terminal comme en ligne de commande ; le rapport qu'il a écrit ouvert dans l'aperçu de `--manage-logs` ; ses correctifs choisis et appliqués par `--fix --apply --fix-only=`, chaque commande demandée, une commande en étapes `&&` une étape après l'autre ; ses lectures lancées avec `x` par le sudo ou le doas du compte appelant ; ce qui est hors de son action automatique dit pourquoi), par les flèches et Entrée, un chiffre, ou F2-F8 ; `t` y montre (0.49.0) toutes les touches de tous les écrans, sous leur assistant. Depuis la première page d'un assistant, F2-F8 en ouvrent un autre, Ctrl+G ce menu, et Échap y revient ; `q` y quitte BOB. S'ouvre sans root ; sur l'écran qui dit qu'un assistant demande root, `r` (0.45.0) relance tout le menu par sudo ou doas sur celui-ci, le menu tournant sous le compte appelant depuis la 0.46.0 (`sudo bob --bob-tui=ÉCRAN`, montré en entier ; sudo demande le mot de passe). depuis la 0.51.0 une septième entrée sur F8, `--manage-services`. `--bob-tui=ÉCRAN` (team, cron, logs, config, explain, audit, services) ouvre sur un assistant. **0.52.0** (B-085) : sous le logo, le menu à gauche et un récapitulatif de l'hôte à droite (système et logiciels, matériel, réseau, sécurité), lu sous le compte appelant, ce qui ne se lit pas dit « non lu » avec la raison, la note du dernier audit datée (dite quand `--check`/`--skip` l'a limité ou qu'il vient d'un autre hôte) ; Tab passe d'une colonne à l'autre, `r` le relit (lu une fois par session, un écran de chargement nommant chaque étape) ; trop étroit pour deux colonnes, le récapitulatif passe sous le menu (`bob/host_summary.py`). |
| `--manage-config`       | **0.45.0** (B-048) les fichiers de configuration de SSH, Bash, APT et Samba, serveur et client — SSH (`sshd_config` et ses `Include`, `ssh_config` et ses `Include`, les hôtes connus, votre `~/.ssh/config`, `authorized_keys`, `known_hosts` ; les clés listées — une clé publique montrée, pas modifiée ; une clé privée jamais ouverte), Bash (vos fichiers de démarrage `~/.bashrc`, `~/.bash_profile`, `~/.profile`…, modifiés en votre nom ; ceux du système `bash.bashrc`, `/etc/profile`, `profile.d`), APT (sources `.list` et deb822 `.sources`, préférences, `apt.conf.d`), Samba (`smb.conf` et ses `include`) — sur un écran plein (F5) : les lignes de chaque fichier avec les constats de BOB en face de celles qu'ils concernent ; `e` modifie dans votre éditeur sur une copie, l'outil la vérifie (`sshd -t`, `ssh -G`, chaque ligne d'un fichier de clés par `ssh-keygen -l` — qui sort en 0 sur une ligne qu'il saute —, `bash -n` et `sh -n`, `apt-get … indextargets`, `apt-cache policy`, `apt-config` par `APT_CONFIG`, `testparm` et ses avertissements) et rien de refusé n'est écrit — vérifié voulant dire que l'outil accepte le fichier (sa syntaxe, ce qu'il lit), pas que le service se comportera ensuite comme souhaité ; le fichier relu avant l'écriture (une modification faite dans l'instant entre cette lecture et l'écriture n'est pas vue) ; propriétaire, droits, contexte SELinux et ACL gardés ; copies (5 par fichier par défaut, `off`, les plus anciennes retirées, chacune tracée) vues, comparées, restaurées ; le rechargement proposé, jamais lancé sans `y` ; `d` supprime un drop-in — une source apt de `sources.list.d` (`.list`/`.sources`, depuis la vue des fichiers ou les entrées de sources) ou un drop-in ssh de `sshd_config.d`/`ssh_config.d` (`.conf`) — jamais un fichier principal (`sources.list`, `sshd_config`, `ssh_config`), qui reste modifiable, une copie restaurable gardée d'abord ; `p` un autre fichier principal pour SSH ou Samba, que l'audit lit alors aussi — et l'écran dit quand le service lui-même en lit un autre (le `-f` de son unité systemd, `$SSHD_OPTS` de son fichier d'environnement compris, ou l'option de fichier de configuration de smbd). Les fichiers sont regroupés : pour SSH le serveur, le client, les vôtres, qui peut se connecter, les clés à part. Attributs d'équipe `edit:ssh`, `edit:bashrc`, `edit:sources`, `edit:samba` ; traces au journal admin, catégorie `fichiers`. Sans terminal, les fichiers sont seulement listés. **Depuis 0.47.0** (B-069) l'entrée SSH ouvre un menu : 1 les fichiers, comme plus haut ; 2 **vos clés** (`~/.ssh`) : type, taille, empreinte SHA256 (de la `.pub`, ou de la partie en clair d'une clé privée OpenSSH — une `.pub` qui n'est pas celle de sa clé est dite), commentaire, phrase de passe ou non, dates des fichiers (statx, dites comme celles des fichiers : une clé n'en porte aucune), où chacune est nommée ici, d'après ce qui est lu (un `IdentityFile` de votre `~/.ssh/config` et de ses `Include`, un des noms par défaut de ssh, chargée dans l'agent, et à part, dans les `authorized_keys` de ce compte ; une ligne que BOB ne résout pas, `%h` par exemple, est dite non comparée), et, quand BOB l'a créée, ce que dit son registre — quand, par qui, sur quelle machine, pour quoi (`~/.config/bob/ssh_keys.json` : un fichier du compte, pas une preuve) ; jamais mesuré, et dit : les serveurs où une clé est installée, sa dernière utilisation ; `n` crée une clé (Ed25519 recommandé, RSA 4096, ECDSA ; `-sk` seulement quand un périphérique FIDO est vu), son nom jamais par-dessus un fichier existant, son commentaire dit public, puis `ssh-keygen` se lance sur le terminal après la ligne de pause de BOB et demande lui-même la phrase de passe — jamais `-N` ; sur la fiche d'une clé, `c` son commentaire (`ssh-keygen -c`), `p` sa phrase de passe (`ssh-keygen -p`) — tous deux réécrivent la clé sur place (mesuré), donc ses fichiers sont copiés d'abord dans `~/.ssh/retired/<jour>/`, la copie retirée une fois la clé relue entière et dite sinon ; une ancienne clé PEM est réécrite au format d'OpenSSH, demandé d'abord — `a` l'agent (`ssh-add -t` 1 h, 8 h ou sans limite ; `-d`), `d` la retire dans `~/.ssh/retired/<jour>/`, rien de supprimé, rien de révoqué ; dans la liste des clés, `d` supprime les clés marquées (multi-sélection) de `~/.ssh`, une copie restaurable de la clé privée et de son `.pub` gardée d'abord dans `~/.ssh/retired/<jour>/`, rien de révoqué — distinct du `d` de la fiche, qui ne fait que réformer (déplacer) les fichiers — chaque commande montrée en entier (une question trop longue pour l'écran refusée, jamais coupée), confirmée, la clé relue ensuite ; 3 **les clés autorisées sur ce compte** (`~/.ssh/authorized_keys`, ligne par ligne, options lues, celles entre guillemets comprises) : `n` ajoute une clé (une fois), `d` retire une ligne après sa propre confirmation et une seconde, toujours, chaque changement vérifié par `ssh-keygen -l` d'abord, l'ancien texte gardé en copie, et refusé si le fichier a changé entre-temps ou a des liens physiques ; 4 **les clés de l'hôte** (`/etc/ssh/ssh_host_*`) : `d` supprime une clé hôte — son fichier privé, `.pub` et `-cert.pub` ensemble, une copie restaurable de chacun gardée d'abord, rien de révoqué — ce qui change l'identité SSH de l'hôte (les clients qui la connaissaient avertissent jusqu'à la mise à jour de leur `known_hosts`). Les choix 2 et 3 se font sous le compte appelant, sans root ; supprimer une clé hôte (choix 4) est servi par root, sous plein sudo ou doas comme les autres écritures système ; le choix 1 est l'écran des fichiers comme en 0.46.0, où root n'installe un fichier système que pour une modification qu'il a commencée. Mesuré sur une vraie Alpine 3.24 (OpenSSH 10.3) et une Fedora 44 (OpenSSH 10.2, SELinux en mode enforcing : `~/.ssh` et `authorized_keys` étiquetés `ssh_home_t`). **Depuis 0.48.0** (B-070) 5 **les directives** : une base de 71 directives SSH (46 de `sshd_config`, 25 de `ssh_config` ; 9 d'entre elles depuis 0.53.0, B-081 : celles qui ouvrent un accès ou fixent une destination), la fiche de chacune en deux parties jamais mêlées — la connaissance générale tirée des pages de manuel d'OpenSSH (ce qu'elle fait, pourquoi s'en servir, ses dangers, ses valeurs, si ses lignes s'ajoutent ou si la première l'emporte), puis ce qui est mesuré sur cet hôte à l'ouverture de la fiche, sous le compte appelant : la version installée (`sshd -V`, `ssh -V`), la valeur par défaut de cette version (`sshd -T -f /dev/null` avec une clé d'hôte jetable dans un dossier privé retiré ensuite — sans elle, un compte autre que root est refusé —, `ssh -G -F /dev/null kb.invalid`, un nom d'hôte qui ne peut pas exister), la valeur que sshd applique (`sshd -T` sur le fichier principal ; sous `sudo bob`, mesurée par root sur le fichier principal de sa propre liste — l'enfant n'envoie aucun chemin —, pour qu'un fichier inclus que seul root lit, `50-cloud-init.conf` 0600 sur les images cloud d'Ubuntu, soit compté ; un refus dit dans les mots de sshd — OpenSSH 9.6 refuse tant que `/run/sshd` n'existe pas —, puis la valeur par défaut relevée pour la même version, dite relevée), les lignes qui la fixent dans l'ordre où sshd (ssh) les lit, chacune dite gagnante, sans effet (et quelle ligne vient avant), cumulée, dans son bloc ou `Match all`, une valeur appliquée par sshd différente des lignes lues dite, une valeur par défaut qui diffère entre les 11 distributions relevées le 5 décembre 2026 dite, les constats de BOB et la référence CIS de l'hôte ; dans la vue d'un fichier, `i` et un numéro de ligne ouvrent la fiche de cette ligne, avec si `sshd -t` (`ssh -G`) accepte cette ligne seule, ses mots s'il la refuse — jamais pour une ligne `Match`, `Host` ou `Include` (`Match exec` lancerait sa commande). Une directive hors de la base garde sa partie mesurée, ses lignes listées sans verdict. **Depuis 0.48.0** (B-071) `a` dans la vue d'un fichier de sshd ou de ssh : **la modification assistée**. Pour `sshd_config` et ses fichiers inclus, un formulaire par groupes (qui peut se connecter, comment, redirections, limites, où sshd écoute, journal) : chaque champ montre ce que dit ce fichier, ce que sshd applique (`sshd -T`) et le défaut de cette version, mesurés à l'ouverture du formulaire (ce qui n'a pas pu être mesuré dit au-dessus des champs, le champ affichant `—`), `i` la fiche de sa directive ; Entrée change une valeur (vérifiée à la frappe : ses valeurs, un nombre, une durée, un port ; jamais un `#`, un guillemet ou un saut de ligne), `d` retire la ligne du champ du fichier. Le texte est généré en gardant chaque ligne que le formulaire ne connaît pas — commentaires, `Include`, blocs `Match` (en lecture seule), autres directives : une valeur change sur sa propre ligne, une directive nouvelle va avant le premier `Match` du fichier (à la fin, après une ligne vide, s'il n'y en a pas). Les listes cryptographiques ne sont pas proposées (une liste écrite fige les défauts d'OpenSSH). `w` montre la différence, ce qui l'emportera (calculé d'après les lignes lues : un fichier inclus lu avant, qui bat le changement, est dit) et ce qui pourrait couper l'accès : plus aucune connexion par mot de passe, keyboard-interactive ou clé (GSSAPI et l'authentification par hôte ne sont pas comptés), `AllowUsers`/`AllowGroups` qui laissent dehors le compte qui agit ou `DenyUsers`/`DenyGroups` qui le prennent, clés seulement alors que ce compte n'a aucune clé — refusé ; clés seulement alors que d'autres comptes n'en ont pas (root compte les clés de chaque compte, sans jamais les rendre) ou dont les clés n'ont pas pu être lues, `PermitRootLogin no` pour une session root, un port ou une adresse changés — chacun demandé à part. L'écriture suit le chemin de la modification (root relit le fichier et n'écrit rien s'il a changé depuis que le formulaire l'a lu, `sshd -t`, une copie, le journal admin). Le rechargement de sshd arme d'abord un **retour arrière minuté** (comme pour tout fichier de sshd écrit depuis `--manage-config` : `e`, une copie restaurée — décidé avec l'utilisateur le 5 décembre 2026) — un minuteur systemd à part (`systemd-run` avec `OnStartupSec=` : une échéance fixe sur l'horloge de systemd — un minuteur relatif `OnActiveSec=` était relancé par chaque `daemon-reload`, mesuré sur Ubuntu 26.04 où snapd en lance), un processus de sa propre session sans systemd (mesuré sous OpenRC), pour qu'une connexion coupée ne l'arrête pas — : sauf si le changement est gardé depuis une nouvelle connexion (`y`), l'ancien texte revient après 120 s (`t` à l'accueil : de 30 à 600 s), seulement dans le fichier que BOB a écrit (même périphérique et même inode, un lien suivi, ses propres propriétaire, mode, contexte SELinux et ACL) et seulement tant que son texte est encore celui de BOB — lu, puis remplacé : un changement fait dans l'instant entre les deux n'est pas vu —, et sshd est rechargé ; `n` le rend tout de suite. Le rechargement refusé, le fichier reste écrit, sshd n'est pas rechargé et aucun retour arrière n'est armé — l'écran le dit. Un retour arrière qui ne peut pas être armé (`systemd-run` refusé, un disque plein) : BOB tente de rendre l'ancien texte aussitôt, sshd non rechargé ; si cela échoue aussi, l'écran dit que le nouveau texte reste ; si le fichier a changé entre-temps, qu'il est laissé tel quel ; dans les deux cas, ce que contient le fichier prendra effet au prochain rechargement ou redémarrage, sans retour arrière (décidé avec l'utilisateur après la revue externe, le 5 décembre 2026). L'écran « garder » dit qu'un redémarrage pendant le délai annule le retour arrière. Un sshd lancé par son socket lit le fichier à la connexion suivante : le retour arrière est armé sans rechargement ; tant qu'il ne tourne pas, `/run/sshd` n'existe pas et `sshd -t` refuse tout texte — le refus dit pourquoi, BOB ne crée pas le dossier. Un retour arrière qui se réveille plus de 40 minutes après avoir été armé (un hôte mis en veille) n'agit pas, et le dit au journal ; un hôte qui redémarre pendant le délai perd le minuteur, l'état restant dans `/var/lib/bob/rollback`. Pour un fichier de ssh (`~/.ssh/config`, `/etc/ssh/ssh_config`), ses blocs `Host` : un formulaire par bloc (motifs, `HostName`, `User`, `Port`, `IdentityFile`, `IdentitiesOnly`), un nouveau bloc placé avant le premier `Host *` ou `Match` (sinon à la fin). Mesuré sur une vraie Ubuntu 26.04 (systemd 259, OpenSSH 10.2, sshd lancé par `ssh.socket`, par sudo) une Linux Mint 22.3 (systemd 255 : l'échéance inchangée par trois `daemon-reload` forcés, l'ancien texte revenu à l'heure) et une Alpine 3.24 (OpenRC, OpenSSH 10.3, par doas) : la session entière tuée pendant le délai, l'ancien texte revenu à l'heure affichée et sshd rechargé ; `y`, `n`, le formulaire assisté ; sous `sudo bob`, un fichier inclus 0600 root compté dans ce que sshd applique. **Depuis la 0.50.0** (B-077, B-078, B-079) Bash, APT et Samba ouvrent aussi un menu, leurs fichiers d'abord. **Bash** : 21 réglages, chacun à côté de ce que bash applique pour le compte appelant — un shell de connexion et un shell de terminal lancés avec un environnement vidé, la trace de bash lui-même (`-x`, un `PS4` qui nomme fichier et ligne) disant quelle ligne a posé une valeur quand elle montre une commande que BOB lit comme la posant (une affectation, `export`/`declare`, `unset`, `shopt`, `set -o`, `umask`, `ulimit` ; sinon l'origine est dite non attribuée ; en root, bash ignore ce `PS4` : les valeurs mesurées, les lignes non, c'est dit) ; la modification assistée écrit votre `~/.bashrc` ou le fichier de BOB `/etc/profile.d/bob.sh` (à root, 0644, créé à sa première écriture), une valeur changée sur la dernière ligne qui la pose quand elle est seule et que rien après ne la repose, sinon ajoutée à la fin ; `PATH` et `PROMPT_COMMAND` montrés, jamais écrits ; juste après l'écriture, un nouveau shell de connexion et un nouveau shell de terminal sont lancés, et un qui ne démarre plus (une erreur, ou dix secondes sans réponse) rend aussitôt l'ancien texte. **APT** : 30 réglages d'`apt.conf` à côté d'`apt-config dump`, écrits dans le fichier de BOB `/etc/apt/apt.conf.d/99bob` (un fichier lu après qui repose la valeur dit d'abord) ; les sources, chaque entrée dite lue ou non par apt (`apt-get indextargets`), activée ou désactivée, une option qui coupe sa vérification de signature retirée, son trousseau `signed-by` choisi dans `/etc/apt/keyrings` et `/usr/share/keyrings` ; les épinglages dans l'ordre d'apt (un épinglage qui nomme des paquets l'emporte sur tout épinglage `Package: *`, où qu'il soit lu ; entre épinglages `Package: *`, le premier qui correspond à un index lui donne sa priorité, une version prenant la plus haute de ses index ; entre épinglages qui nomment un paquet, le premier qui correspond — mesuré, apt 2.8.4 et 3.0.4), ceux de BOB dans `/etc/apt/preferences.d/00bob` ; après une écriture apt relit sa configuration, ses sources et ses préférences, l'ancien texte rendu aussitôt quand ce qu'il lisait ne se lit plus. **Samba** : 28 paramètres de `[global]` et des partages à côté de `testparm -s -v` (lancé sous le compte appelant : un fichier que ce compte ne peut pas lire fait refuser testparm — c'est dit, non mesuré ; mesuré, testparm 4.19.5), écrits sur place dans `smb.conf`, un partage créé ou retiré ; testparm sur une copie montre ce que Samba appliquera autrement, recharge les fichiers après l'écriture (l'ancien texte rendu s'il ne les charge plus), puis le rechargement de smbd est proposé. Dans chaque panneau, une valeur d'un ensemble fermé, la ligne qu'ouvre `i` ou `a` et les clés à autoriser (`~/.ssh` et celles de l'agent, `ssh-add -L`) se choisissent dans une liste, jamais ne se tapent ; Échap sur un panneau ou un formulaire ouvert depuis les lignes d'un fichier revient à cette liste, le fichier relu. **0.51.0** : **CUPS** — `cupsd.conf` et `cups-files.conf`, 11 directives chacune à côté de la ligne qui la donne (le niveau supérieur seul, la dernière ligne l'emportant ; `Listen` et `Port` ligne par ligne), le texte vérifié par `cupsd -t` sur une copie, puis le redémarrage proposé (`cups.service` ne sait pas se recharger). **Le noyau** — 22 réglages (sysctl) chacun à côté de sa valeur dans `/proc/sys` et des fichiers appliqués au démarrage dans l'ordre de systemd-sysctl ; 11 modules à côté de leur état (chargé, intégré, tenu à l'écart) ; une modification assistée des fichiers de BOB, `/etc/sysctl.d/99-hardening.conf` (vérifié par BOB, puis chaque fichier sysctl appliqué à nouveau par `sysctl`, une fois proposé et confirmé, et les valeurs mesurées à nouveau) et `/etc/modprobe.d/bob-blacklist.conf` (vérifié par `modprobe -C`) ; les noyaux installés, un ancien retiré par le gestionnaire de paquets — jamais celui en marche, aucun tant que le plus récent installé n'a pas démarré, avec apt simulé d'abord (`apt-get -s purge`, sans root) et refusé s'il emportait un autre paquet. **GRUB** — `/etc/default/grub`, et `/etc/default/grub.d` là où `grub-mkconfig` le lit ; 9 réglages et 11 paramètres de durcissement de la ligne de commande du noyau à côté de `/proc/cmdline` ; une valeur posée par le shell ou dans un bloc montrée telle qu'écrite, jamais exécutée, et laissée à `e` ; un superutilisateur et son mot de passe (tapé deux fois, jamais affiché, son empreinte faite par `grub-mkpasswd-pbkdf2`) dans le script de BOB `/etc/grub.d/01_bob_password` (à root seul, 0700), les scripts dont les entrées demanderont alors le mot de passe à chaque démarrage nommés d'abord (mesuré : ceux de Debian ne marquent aucune entrée sans restriction) ; un fichier de réglages vérifié par `sh -n`, un script aussi par `grub-script-check` ; grub.cfg refait (`update-grub`, ou `grub-mkconfig -o` sur le grub.cfg que lit l'audit) seulement une fois proposé et confirmé. |
| `--manage-services`     | **0.51.0** (B-076) les services que connaît systemd, sur un écran entier (F8), lus sans root. Par défaut ceux qui sont installés : un fichier d'unité qui appartient à un paquet autre que celui de systemd (`dpkg-query -S`, `rpm -qf` ou `pacman -Qo`), ou à aucun (posé à la main) ; `v` passe à la vue suivante, nommée sur son libellé — les services qu'on active, désactive ou masque et tout ce qui tourne ou a échoué, puis toutes les unités. `*` ajoute le service sous le curseur à la sélection du compte appelant ou l'en retire (★ dans chaque vue ; gardée dans `~/.config/bob/services.conf`, première vue quand elle n'est pas vide ; un service que systemd ne connaît pas ici dit absent). La fiche d'un service commence par ce que systemd en dit, comme `systemctl status`, puis son paquet et ce que l'audit en sait, puis un bouton par verbe (démarrer, arrêter, redémarrer, recharger, activer ou désactiver au démarrage ; un bouton qui ne peut agir grisé, avec la raison ; le masquage jamais proposé) ; les mêmes touches agissent sur le service sous le curseur dans chaque vue. Chaque commande montrée en entier, demandée (`y`), lancée par le sudo ou le doas du compte appelant sur le terminal ; son effet relu auprès de systemd (un code 0 ne prouve rien) et écrit par root dans le journal d'administration (catégorie `services`). Avant d'arrêter ssh ou le réseau, un minuteur (`systemd-run`, hors de la session) redémarre le service après le délai de retour arrière de `--manage-config`, sauf si l'arrêt est gardé ; un pare-feu, un gestionnaire d'affichage, journald, D-Bus ou logind : ce qui peut suivre dit sur une page à part, puis `x` et `y`. Attribut d'équipe `services`. **0.52.0** (B-084) : F8 ouvre un menu, systemd ou OpenRC, chacun dit gérer cet hôte ou non ; les scripts d'OpenRC prennent les mêmes écrans, lus sans root (`rc-status`, `rc-update show -v`, `rc-service NOM describe` ; installé = un paquet autre que celui d'OpenRC, demandé à `apk info`) ; `b` active dans `default`, désactiver retire le script de chaque runlevel où il est, un script de `sysinit` ou `boot` averti à part ; avant d'arrêter ssh ou le réseau, un filet est armé (`start-stop-daemon`, un shell de sa propre session qui attend puis démarre le service), garder l'arrêt termine son groupe de processus une fois son jeton trouvé dans sa ligne de commande ; un filet qui ne peut être armé n'arrête rien, un arrêt qui échoue laisse le minuteur ou le filet armé, dit. Un écran de chargement nomme chaque étape pendant la lecture de la liste (B-083). Mesuré sur Alpine. Sans terminal, les services installés sont seulement listés. |
| `--log-max-size=SIZE`   | Un seuil de rétention du dossier des rapports (0.43.0 ; pas une limite stricte) : `50M`, `500K`, `2G`, des octets ou `off` (défaut). Après chaque nouveau rapport, les plus anciens partent d'abord ; jamais le plus récent ni un rapport annoté ; chaque suppression au journal d'administration ; le réglage avertit qu'un seuil trop bas limite la preuve conservée. Aussi `p` dans la liste des dossiers de `--manage-logs` |
| `--ignore=CLÉ`          | Ajouter une clé de constat à la liste d'exclusion et sortir        |
| `--unignore=CLÉ`        | Retirer une clé de constat de la liste d'exclusion et sortir       |
| `--show-ignored`        | Afficher en gris les constats supprimés à côté de la sortie normale |
| `--reset-baseline`      | Supprimer la baseline d'audit enregistrée et sortir                |
| `--test-email`          | Envoyer un vrai message de test par le transport mail du cron et sortir |
| `--test-webhook`        | Envoyer une charge de test au webhook configuré et sortir (sans audit) |
| `-C`, `--manage-cron`   | Interface interactive pour lister, créer (`n`, v0.44.0), éditer ou supprimer les tâches cron installées |
| `--lang=CODE`           | Langue de l'interface : `en`, `fr` (défaut : détectée depuis `$LANG`) |
| `--no-colour`           | Alias orthographique de `--no-color`                               |
| `--french`              | Passer l'interface en français                                     |
| `--english`             | Passer l'interface en anglais (symétrie avec `--french`, v0.12.1)  |
| `-V`, `--version`       | Afficher la version et quitter (sans sudo)                         |
| `-h`, `--help`          | Afficher l'aide et quitter (sans sudo)                             |

---

## Fichiers

| Fichier                                  | Description                                                              |
|------------------------------------------|--------------------------------------------------------------------------|
| `~/.local/bin/bob`                 | Point d'entrée pipx                                                      |
| `/usr/local/bin/bob`               | Lien symbolique pour l'accès sudo (créé par `--install-completion`)      |
| `/etc/bash_completion.d/bob`       | Autocomplétion bash (créée par `--install-completion`)                   |
| `/usr/local/bin/bob-<nom>`         | Script wrapper par tâche installée, `<nom>` étant le nom de tâche choisi à l'installation (créé par `--install-cron`). `bob-nightly` est le nom fixe d'avant la v0.12, toujours reconnu à la lecture des tâches existantes. |
| `/etc/cron.d/bob-{nom}`            | Entrée cron nommée (créée par `--install-cron`)                          |
| `/etc/systemd/system/bob-audit-{nom}.timer`, `.service` | L'audit programmé en minuteur systemd durci, sur un hôte géré par systemd (0.53.0) |
| `~/.config/bob/config.conf`        | Configuration utilisateur (profil, webhook, répertoire logs ; 600)       |
| `~/.config/bob/services.d/*.json`  | Répertoire de plugins — définitions de services personnalisés (voir note) |
| `bob_YYYYMMDD_HHMMSS.log`          | Rapport détaillé (créé avec `-d`, dans le répertoire configuré)          |

> **Répertoire de plugins et `sudo` :** depuis v0.3.6 BOB résout `~/.config/bob/` vers le home
> de l'utilisateur invoquant (via `SUDO_USER`, ou `DOAS_USER` depuis la 0.25.1), donc les plugins déposés dans `/home/<vous>/.config/bob/services.d/`
> sont correctement chargés sous `sudo bob`. Les fichiers écrits par BOB sous sudo sont automatiquement chownés vers l'utilisateur.
>
> **Forme des fichiers plugins :** chaque fichier `*.json` est un tableau JSON d'objets service, ou la forme enveloppée `{"schema_version": 1, "services": [...]}`.
> Le contrat est publié comme `bob/data/schemas/service.schema.json` (une entrée, JSON Schema Draft 2020-12),
> `services-list.schema.json` (le tableau brut) et `plugin-file.schema.json` (un fichier plugin, sous l'une ou l'autre forme). Voir "Schéma de plugin de service" ci-dessous.
>
> **Futur paquet `.deb` :** le répertoire système `/etc/bob/services.d/` sera ajouté comme chemin
> de chargement additionnel (sans supprimer celui per-user) pour la convention Debian standard.

### Schéma de plugin de service

Le contrat par entrée est `bob/data/schemas/service.schema.json` (Draft 2020-12, livré avec le paquet). La suite de tests y valide le `services.json` livré (`jsonschema` est une dépendance de test uniquement) ; à l'exécution, BOB contrôle les plugins utilisateur en Python, comme listé ci-dessous. Les deux suivent la même forme par entrée :

```json
{
  "id":         "myservice",
  "label":      "My Service",
  "packages":   ["mypackage"],
  "services":   ["myservice"],
  "ports":      ["8080/tcp"],
  "risk":       "medium",
  "detection": {
    "binary":       ["/usr/local/bin/myapp"],
    "snap":         ["myapp-snap"],
    "config_files": ["/etc/myapp/config.yml"]
  }
}
```

**Champs obligatoires :** `id`, `label`, `packages`, `services`, `ports`, `risk`. **Optionnel :** `detection`. `risk` ∈ `{"low", "medium", "high", "critical"}`. `config_key` vaut `"fixed"`, `"ask"`, `"auto"`, ou un identifier Python. **Plage de port 1–65535** (stricte).

**Contrôlé par BOB à l'exécution.** Une entrée qui échoue est ignorée, le reste du fichier se charge quand même ; la raison est journalisée, et seul `BOB_DEBUG=1` l'affiche — un audit normal ne dit rien d'une entrée ignorée :

- les champs requis, `risk`, le format et la plage des ports ;
- au moins un port, ou une entrée `detection.config_files` d'où les lire — n'en déclarer aucun est refusé : ses ports ne pourraient jamais être déterminés ;
- un `id` unique parmi les services livrés et tous les plugins (un doublon est ignoré).

**Contrôlé par le schéma seulement** (validation externe — BOB ne les rejette pas à l'exécution) :

- un service doit être détectable : au moins un parmi `packages`, `services`, ou `detection.{binary|snap}` non vide ;
- un bloc `detection: {}` vide est refusé (il n'apporte aucun signal).

`config_key` est retiré en v0.15.4. Il reste accepté pour que les `~/.config/bob/services.d/*.json` existants continuent de valider, mais il est ignoré.

**Forme du fichier plugin.** Un fichier plugin utilisateur sous `~/.config/bob/services.d/*.json` peut utiliser l'une des deux formes équivalentes :

1. **Tableau brut** (legacy / défaut actuel) — un tableau JSON nu d'objets service.
2. **Objet wrappé** (forward-compat) — `{"schema_version": 1, "services": [ ... ]}`. Le wrapper existe pour que les futures migrations de schéma puissent être gatées explicitement via `schema_version`. Seul `schema_version: 1` est accepté aujourd'hui ; les champs réservés comme `metadata`, `disabled` sont marqués pour les versions futures.

Voir `bob/data/schemas/plugin-file.schema.json` pour le méta-schéma du wrapper. Valider en externe avec n'importe quel outil JSON Schema 2020-12 (e.g. `check-jsonschema`, `ajv`).

**Scope du schéma.** Le schéma valide la structure et la forme syntaxique. Il **n'applique pas** : l'unicité cross-service de `id` (check runtime) et l'obligation qu'un service déclare soit un port, soit un fichier de configuration d'où le lire (check runtime). Un document conforme au schéma peut quand même être rejeté au chargement si ces invariants runtime sont violés — la source de vérité canonique reste `bob.registry.Service.from_dict()`.

---

## Variables d'environnement

Toutes sont opt-in ; aucune n'est requise pour un fonctionnement normal.

| Variable | Effet |
|---|---|
| `NO_COLOR` | Toute valeur non vide force la couleur à off, comme `--no-color`. Une valeur vide est ignorée ([no-color.org](https://no-color.org)). |
| `FORCE_COLOR` | Toute valeur non vide force la couleur à **on** même si stdout n'est pas un terminal — pour `bob \| less -R`, ou pour capturer volontairement un log coloré. Ajoutée en v0.14.0 avec l'auto-détection TTY. |
| `BOB_DEBUG` | Diagnostic : affiche la traceback Python complète sur une sortie `EXIT_ERROR`, et installe un vrai handler de logging pour rendre visibles les enregistrements internes `logger.debug` / `logger.warning` (notamment la trace d'échec par subprocess de `_run()`). |
| `BOB_SHARE` | Force le chemin du dossier de données du package (`bob/data/`). Pour les packageurs distro qui livrent les données hors de l'arbre Python. |
| `SSH_AUTH_SOCK` | Lue, jamais posée : l'agent que le tableau des clés de `--manage-config` interroge (`ssh-add -l`) et où il charge les clés (depuis 0.47.0). Absente — `sudo` l'efface par défaut —, le tableau dit que l'agent n'a pas été interrogé. |
| `VISUAL` | Lue, jamais posée : l'éditeur du bloc-notes secret (`--manage-team`, depuis 0.50.0), avant `EDITOR`. |
| `EDITOR` | Lue, jamais posée : l'éditeur du bloc-notes secret quand `VISUAL` est absente ; sans l'une ni l'autre, l'`editor` du système. Seuls vim et nano sont lancés (`vim -i NONE -n`, `nano -I`, mesurés pour ne garder aucun historique) ; un autre est refusé, avec la raison. `sudo` efface les deux par défaut : c'est alors l'`editor` du système qui est lu. |
| `BOB_WEBHOOK_ALLOW_INSECURE` | Mettre à `1` pour autoriser une URL de webhook en `http://` simple. Les webhooks sont en HTTPS uniquement depuis la v0.7.1, car la charge utile transporte les constats de l'hôte ; sans cette variable, une URL `http://` est refusée avec le motif. Également documentée dans la frontière de confiance de SECURITY_FR.md |

Précédence de la couleur, première correspondance gagnante : `--no-color` → `NO_COLOR` → `FORCE_COLOR` → `stdout.isatty()`.

---

## Codes de retour

> **API publique stable** — ces codes font partie du contrat de BOB. Ils ne changeront pas au sein d'une version majeure (pas de suppression, pas de glissement sémantique). De nouveaux codes pourront être ajoutés en fin de liste si nécessaire.

En mode `--quiet`, le code de retour indique le résultat de l'audit :

| Code | Constante | Signification |
|------|-----------|---------------|
| `0`  | `EXIT_OK`            | Audit propre — aucune alerte, aucun avertissement |
| `1`  | `EXIT_WARNINGS`      | Avertissements détectés (améliorations suggérées) |
| `2`  | `EXIT_ALERTS`        | Alertes détectées — action requise |
| `3`  | `EXIT_ERROR`         | Erreur technique (parsing CLI, IO, interne) |
| `4`  | `EXIT_TARGET_MISSED` | `--target N` spécifié et score < N, **ou quelque chose n'a pas pu être lu** (v0.16.2, élargi depuis « borne supérieure ») : un check n'a pas pu lire son entrée, donc « au moins N » n'a jamais été établi. Un portail échoue fermé. |
| `130`| *(convention signal)* | Interrompu par Ctrl-C. Depuis la v0.14.1, `main()` attrape `KeyboardInterrupt` et affiche une ligne localisée au lieu d'un traceback Python. Ce n'est pas une constante de `bob.__main__` — c'est le `128 + SIGINT` du shell. |

Les constantes sont exposées dans `bob.__main__` pour un usage programmatique :

```python
from bob.__main__ import EXIT_OK, EXIT_WARNINGS, EXIT_ALERTS, EXIT_ERROR, EXIT_TARGET_MISSED
```

Exemple cron — audit quotidien à 6h, mail en cas de problème :

```bash
0 6 * * * sudo bob --quiet -d || echo "bob exit $? on $(hostname)" | mail -s "UFW Alert" admin@example.com
```

---

## Schéma de sortie JSON

> **API publique stable** — la structure produite par `--json` / `--json-full` (ou `--format=json`) fait partie du contrat de BOB. Règles de rétrocompatibilité :
>
> - Les clés top-level ne disparaissent jamais, ne sont jamais renommées, ne changent jamais de sémantique au sein d'une même version majeure de `schema_version`.
> - De nouvelles clés top-level PEUVENT être ajoutées dans n'importe quelle release ; les clients doivent ignorer les clés inconnues.
> - Les dicts imbriqués suivent la même règle (ajouts OK, suppressions/renommages = breaking).
> - Les changements breaking incrémentent `schema_version` à un nouveau majeur (`"2"`, `"3"`…).

### Versions du schéma

Le schéma **v3** est la seule version émise par `bob.json_output.build_json_data()` :

| Version | Statut | Sélection |
|---|---|---|
| **v3** | **Défaut et unique schéma depuis v0.12.0** | `--json` / `--json-full` |
| v2 | Schéma v0.7.0 — **retiré en v0.12.0** (renommage des compteurs F9) | (plus disponible) |
| v1 | Schéma legacy v0.6.x — **retiré en v0.9.0** | (plus disponible) |

v1 (et son flag opt-in `--json-v1`) a été retiré en v0.9.0 ; **v2 a été retiré en v0.12.0** quand F9 a renommé les compteurs entiers `alerts`→`alert_count` et `warnings`→`warning_count` par symétrie avec `info_count` — un renommage breaking, donc le majeur passe de v2 à v3 plutôt que de muter v2 en place. Les consommateurs figés sur v2 doivent se re-figer sur v3 et renommer ces deux clés :

```bash
sudo bob --json | jq '.schema_version'   # → "3"
```

### v3 — Clés top-level (toujours présentes)

| Clé | Type | Description |
|---|---|---|
| `schema_version` | string | `"3"` |
| `version` | string | Version de BOB qui produit la sortie |
| `host` | string | Nom d'hôte (`uname -n`) |
| `timestamp_utc` | string | Timestamp UTC ISO 8601 (renommé depuis `timestamp` en v1) |
| `score` | int (0–10) | Score de sécurité global |
| `score_max` | int | Toujours `10` |
| `risk` | string | Niveau de risque **effectif** (inclut l'escalation posture) : `"low"`, `"medium"`, `"high"`, `"critical"` |
| `network_context` | object | `{ "context": "local" \| "public" \| "ddns" }` en mode court (`"ddns"` est une promotion de `"local"` appliquée quand le DDNS est actif avec un port ouvert non restreint, pour que l'exposition soit scorée au poids public) ; étendu avec `interfaces`, `connections_count`, `top_remote_ips` en `--json-full` |
| `public_ip` | string | IP publique (vide derrière NAT) |
| `alert_count` | int | Nombre de constats ALERT (renommé depuis `alerts` en v0.12.0) |
| `warning_count` | int | Nombre de constats WARN (renommé depuis `warnings` en v0.12.0) |
| `info_count` | int | Nombre de constats INFO (nouveau en v2) |
| `profile` | string | Le profil d'audit qui a produit ce résultat (`server` / `desktop` / `workstation` / `container`). Nouveau en v0.14.1, additif dans v3. Depuis la v0.14.0 le profil change les sévérités des constats, `warning_count` et donc le code de sortie : deux payloads du même hôte peuvent légitimement diverger, et c'est ce champ qui l'explique. |
| `duration_seconds` | float \| null | Durée de l'audit en secondes, arrondie à la milliseconde. Mesurée depuis le démarrage des checks — pas depuis l'entrée du processus, donc hors analyse des arguments et vérification root — avec une horloge monotone, si bien qu'un ajustement d'horloge en cours d'exécution ne peut pas la rendre négative. `null` quand l'exécution ne s'est pas chronométrée. Nouveau en v0.17.1, additif dans v3. |
| `degraded_sections` | array | Noms des sections dont le check a levé une exception et qui ont été dégradées sur place au lieu d'interrompre l'audit (nouveau en v0.14.1, additif dans v3). Vide sur une exécution saine. Chacune apparaît aussi comme un constat INFO `<section>.unavailable`. Permet de distinguer « score 9, toutes sections évaluées » de « score 9, deux sections jamais exécutées ». |
| `score_is_upper_bound` | bool | **Nouveau en v0.16.0, restreint en v0.16.2.** Vrai quand le score ne peut être que *trop haut* : un check n'a pas pu lire son entrée, donc les déductions qu'il n'a pas faites sont inconnues, pas nulles. Masquer `/etc/ssh/sshd_config` retire quatre déductions et fait passer le score de 7 à **8** — vers le haut, sur un hôte dont BOB voit moins. Depuis la v0.16.2, ce champ est **faux** quand l'aveuglement a retiré un domaine entier de la moyenne (`unscored_domains` non vide) : le dénominateur a changé, donc le score peut aussi descendre — masquer `/etc/passwd` le fait passer de 7 à 6, et appeler 6 un plafond affirmerait une borne en dessous de la vraie valeur. **La porte se lit sur `score_is_uncertain`, pas sur ce champ** : celui-là est vrai dès que quoi que ce soit n'a pas pu être lu, dans un sens comme dans l'autre. `score` reste un entier pour ne casser aucun consommateur. |
| `target` | int \| null | La valeur `--target N` de cette exécution, ou `null` si `--target` n'a pas été utilisé. |
| `target_met` | bool \| null | Si la cible est atteinte. `null` sans `--target`. Faux aussi quand le score n'a pas pu être vérifié — la porte lit `score_is_uncertain`, pas le score seul : une exécution non vérifiable échoue fermée. |
| `scope` | objet | Ce que `--check` et `--skip` ont retiré de l'exécution (v0.52.0). `check` et `skip` : les filtres tels que donnés, triés — des préfixes, donc `kernel` vaut `kernel_hardening` et `kernel_modules`, et un filtre peut ne rien désigner. `sections_left_out` : les sections qu'ils ont retirées, par leur nom, triées. `partial` : vrai quand cette liste n'est pas vide (`--skip=ports` désigne une section toujours lue et ne retire rien). Les choix du profil ne sont pas des filtres (`domain_scores` les donne). La note d'une exécution limitée ne fait la moyenne que des domaines lus ; `--target` refuse `--check` et `--skip`. |
| `scheduled_run` | objet ou null | Sous quel compte un audit programmé a tourné (v0.54.0, additif dans la v3). `null` quand l'exécution n'est pas programmée — ou que BOB ne peut pas le savoir : un script écrit avant la 0.53.0 ne porte pas `BOB_SCHEDULED=1`. `{"ran_as": "bob-audit"}` quand il a tourné sous ce compte ; `{"ran_as": "root", "why": …}` quand il est resté root, `why` valant `absent`, `root` (le compte a l'uid 0), `own_group`, `team_group`, `shell`, `home` ou `home_state` (voir `DOCUMENTS/AUTOMATION_FR.md`). |
| `score_low` | int | Borne basse de l'intervalle où se trouve le vrai score, compte tenu de ce qui n'a pas pu être lu. Égale `score` si rien n'était aveugle. |
| `score_high` | int | Borne haute de cet intervalle. `score_low == score_high == score` sur une exécution entièrement lisible : le consommateur peut utiliser la paire sans condition. |
| `unscored_domains` | array | Domaines retirés de la moyenne du score parce que leur entrée était illisible. Non vide signifie que le dénominateur a changé : le score a bougé dans une direction imprévisible au lieu d'être seulement un plafond — c'est ce qui rend `score_is_upper_bound` faux alors que `score_is_uncertain` reste vrai. |
| `unverified` | array | **Nouveau en v0.16.0.** Les clés de constat signifiant qu'une section n'a pas pu être entièrement lue (`ssh.config_unreadable`, `suid_audit.ok_partial`, …). Vide sur un audit pleinement privilégié. Alerter sur `score_is_upper_bound` plutôt que compter cette liste : une seule section illisible suffit à faire du score un plafond. |
| `deductions` | array | Déductions de score (filtrées : `points > 0`) |
| `domain_scores` | object | Sous-scores par domaine |
| `posture_escalation` | object | Contexte de l'ajustement du niveau de risque par la posture (nouveau en v2) |

### v3 — Structure `posture_escalation` (nouvelle)

```json
{
  "applied":     false,
  "reason_key":  null,
  "score_level": "low"
}
```

| Champ | Type | Description |
|---|---|---|
| `applied` | bool | `true` quand le `risk` affiché a été remonté par un trigger posture |
| `reason_key` | string \| null | Clé i18n quand appliqué, ex. `"scoring.posture.firewall_inactive"` |
| `score_level` | string | Le niveau de risque calculé à partir du seul score, avant escalation posture |

Triggers (1er match wins) :

1. `firewall_inactive` → plancher `high`
2. `iptables_input_accept` → plancher `high`
3. `firewall_domain_score ≤ 3` → plancher `medium`

La Phase 1 (commit `e3d998f`) a introduit le concept posture en interne ; v2 le surface dans le JSON pour que les consommateurs distinguent « risque faible parce que clean » de « risque faible dominé par de bons domaines non-pare-feu ».

### v3 — Structure `deductions[]`

```json
{
  "reason": "Journalisation UFW désactivée",
  "points": 2,
  "key":    "firewall.logging_off",
  "template_vars": {}
}
```

Le champ `key` est une **clé i18n stable en notation pointée** (`<prefix>.<finding_id>`) — c'est sur ce champ qu'il faut matcher (et non sur `reason` localisée) pour une logique cliente stable entre locales. Voir l'audit EXPLAIN_KEYS ci-dessous pour la convention.

### v3 — Structure `domain_scores`

```json
{
  "firewall_network":  { "score": 10, "label": "Firewall & Network",  "deductions": 0, "active": true,  "reason": null },
  "exposure_services": { "score": 10, "label": "Exposure & Services",  "deductions": 0, "active": false, "reason": "not_installed" },
  "access_control":    { "score": 10, "label": "Access Control",       "deductions": 0, "active": true,  "reason": null },
  "system_hardening":  { "score": 9,  "label": "System Hardening",     "deductions": 1, "active": true,  "reason": null },
  "health_resilience": { "score": 10, "label": "Health & Resilience",  "deductions": 0, "active": false, "reason": "info_only" },
  "detection":         { "score": 10, "label": "Detection Tools",     "deductions": 0, "active": false, "reason": "not_installed" }
}
```

Les clés de domaines sont stables : `firewall_network`, `exposure_services`, `access_control`, `system_hardening`, `health_resilience`, `detection` (6 au total — définies dans `bob.domain_scores.DOMAINS`). **BREAKING en v0.20.0** : les domaines de score ont été réalignés 1:1 sur les six groupes affichés ; les sept clés précédentes (`ssh`, `samba`, `file_perms`, `updates`, `hardening`, `disk`, `firewall`) ont disparu. Chaque entrée a `score` (int 0–10), `label` (nom d'affichage anglais), `deductions` (int — total des points déduits dans ce domaine, nouveau en v2), et **`active` / `reason` (nouveau en v0.12.1)**.

`active` (bool) vaut `true` quand le domaine a produit un constat actionnable (OK/WARN/ALERT) — **seuls les domaines actifs sont moyennés dans le `score` global**. Quand `active` vaut `false`, `reason` (string) explique pourquoi le domaine est affiché mais non scoré :

| `reason` | Signification |
|---|---|
| `info_only` | Les checks ont tourné et n'ont produit que des remarques : elles sont signalées et, par conception, non notées — ce qui ne veut pas dire qu'il n'y a rien à faire (affiché « signalé, non noté » depuis la v0.25.0). |
| `profile_skipped` | Le profil d'audit actif saute toutes les sections de ce domaine (ex. `disk` en profil `container`). |
| `filtered` | Exclu par un filtre `--check` / `--skip` sur ce run. |
| `not_installed` | Les checks ont tourné et trouvé le composant absent. |
| `unreadable` | BOB n'a pas pu lire l'entrée des checks qui alimentent ce domaine (v0.16.2) ; le domaine est exclu de la moyenne. |

Pour un domaine actif, `reason` vaut `null`. Cela permet à un consommateur de **reproduire le headline** : `score = round(moyenne(score des domaines actifs))`, plafonné à 9 dès qu'il y a une déduction (règle F1 "10 = audit sans défaut" — voir v0.12.0).

### v3 — Clés additionnelles en mode complet (`--json-full`)

| Clé | Type | Description |
|---|---|---|
| `findings` | array | Tous les constats avec `{ key, level, message, detail, nature, cmd, note, template_vars, qualified_by }`. `detail` est présent depuis la v0.8.1 et manquait à cette liste. **`qualified_by`** (nouveau en v0.15.5, additif) porte les clés des constats du même audit qui qualifient celui-ci — par exemple `ssh.config_newer_than_service`, qui indique que les constats SSH décrivent le fichier de configuration et non le service en cours. Un consommateur qui ne lit que `key` ne peut pas distinguer un constat qualifié d'un constat qui ne l'est pas ; normalement vide. |
| `services` | array | Services réseau installés avec `{ name, installed, active, risk, ports }`. **`ports` est un objet indexé par numéro de port**, pas une liste : `{ "22": { "exposure": "open_world" } }`. |
| `open_ports` | array | Ports en écoute sur `0.0.0.0` avec `{ port, address, process }` (filtré) |
| `open_ports_all` | array | Tous les ports en écoute, y compris bound localhost (nouveau en v2) |
| `firewall_drivers` | object | Détection bypass UFW : docker, libvirt, nftables, ip_forward, etc. `libvirt_present` vaut true tant qu'un réseau libvirt route par l'hôte — un réseau dont le fichier d'état sous /run/libvirt/network nomme un forward NAT, route ou open et dont le pont existe (depuis la v0.31.3 ; il valait true dès que libvirt était installé). `docker_present` vaut true tant qu'un `dockerd` tourne en root (depuis la v0.35.0 ; depuis la v0.32.0, c'était tout processus `dockerd`), `wireguard_present` tant qu'une interface WireGuard existe (depuis la v0.32.0 ; ils valaient true dès que Docker ou WireGuard était installé ou configuré). Nommé `firewall_stack` avant la v0.9.0 ; un consommateur lisant encore l'ancien nom prend un `KeyError`. |
| `deductions_raw` | array | Toutes les déductions, y compris les caps synthétiques à 0 points (nouveau en v2) |
| `hardening` | object | Flags sysctl/AppArmor (uniquement quand collectés) |
| `ipv6` | object | Cohérence pile IPv6 (uniquement quand collectée) |

En mode complet, `network_context` porte additionnellement `interfaces` / `connections_count` / `top_remote_ips` — une **extension additive** de l'objet, pas un swap de type.

### Schémas retirés (v1, v2) — ce qui change vs le v3 actuel

v1 (v0.6.x, opt-in `--json-v1`) a été retiré en v0.9.0 ; v2 (v0.7.0) a été retiré en v0.12.0. Différences notables vs le layout **v3** actuel :

| Champ | v1 | v2 | v3 (actuel) |
|---|---|---|---|
| `schema_version` | `"1"` | `"2"` | `"3"` |
| `timestamp` | présent | renommé `timestamp_utc` | `timestamp_utc` |
| `alerts` / `warnings` | présents (compteurs int) | présents (compteurs int) | renommés `alert_count` / `warning_count` |
| `info_count` | absent | présent | présent |
| `network_context` | string en mode court ; dict en complet | toujours dict | toujours dict |
| `posture_escalation` | absent | présent | présent |
| `deductions_raw` / `open_ports_all` | absent | présent (complet) | présent (complet) |
| `domain_scores[d]` | `{ score, label }` | `{ score, label, deductions }` | `{ score, label, deductions, active, reason }` |

### Guide de migration (→ v3)

Pour la plupart des consommateurs la migration est mécanique :

| Si ton ancien code lit… | …en v3 utilise |
|---|---|
| `data["alerts"]` (compteur int v1/v2) | `data["alert_count"]` |
| `data["warnings"]` (compteur int v1/v2) | `data["warning_count"]` |
| `data["timestamp"]` (v1) | `data["timestamp_utc"]` |
| `data["network_context"]` (string v1) | `data["network_context"]["context"]` |
| `data["domain_scores"]["ssh"]["score"]` | inchangé |
| (autre) | inchangé — v3 est additif au-delà des renommages ci-dessus |

Fige-toi explicitement sur le majeur actuel :

```bash
sudo bob --json | jq 'if .schema_version == "3"
  then { alerts: .alert_count, warnings: .warning_count, score }
  else error("schema_version \(.schema_version) non supporté — attendu 3")
  end'
```

### Exemple de matching stable (indépendant de la locale)

```bash
# Cibler un constat précis par sa clé, indépendamment de la locale et de la version schema
sudo bob --json | jq '.deductions[] | select(.key == "firewall.logging_off")'
```

Les `findings[*].key` et `deductions[*].key` font partie du jeu de clés `--explain` — elles ne changeront pas sans incrément majeur du schéma.

### Audit EXPLAIN_KEYS

En v0.37.0, le set de clés `--explain` contient **242 clés** réparties sur **62 préfixes**. La convention de nommage canonique est appliquée par `tests/test_explain_naming_convention.py` :

- **Pattern :** `<prefix>.<finding_id>` (un seul point, snake_case)
- **Exceptions :** `file_perms.<path>.<finding_id>` (segments de chemin intermédiaires) et `services.{exposure,state}.<finding_id>` (taxonomie à deux niveaux), toutes deux résolues par `bob.explain.normalize_key`
- **Pas de retrait :** une fois publiée, une clé reste callable pendant la durée de vie du `schema_version` majeur
- **Aliases :** les renommages de clés passent par `EXPLAIN_KEY_ALIASES` pour la rétrocompatibilité
- **Ajouts :** de nouvelles clés peuvent être ajoutées dans n'importe quel minor
- **Garde de couverture :** tout constat WARN/ALERT émis par `bob/checks/*.py` doit avoir une entrée `EXPLAIN_KEYS` ou figurer dans `tests/test_explain_coverage.py::_KNOWN_GAPS` (actuellement vide — le drift batch v0.8.0 a comblé 51 entrées manquantes)

Vocabulaire des préfixes (62 préfixes, alphabétique) : `auditd, auth_log, backup, clamav, cloud_context, container_security, cpu_security, cron, crypto_policy, cups, ddns, disk, disk_encryption, docker, docker_hardening, fail2ban, faillock, file_capabilities, file_integrity, file_perms, firewall, firewall_drivers, firewall_iptables, firewall_rules, firmware, grub, hardening, ipv6, kernel_hardening, kernel_modules, kubernetes, log_rotation, logs, mac_policy, memory, mount_hardening, network_context, ntp, package_authenticity, password_policy, plugin, polkit, ports, prerequisites, raspberry_pi, risk, root_path, rootkit, samba, secure_boot, services, services_health, smtp, socket_units, ssh, ssl_certs, suid_audit, systemd_timers, umask, updates, user_accounts, virt`.

Ajouter un nouveau préfixe dans une release future fait échouer `TestExplainPrefixDiscipline::test_key_prefix_is_known` jusqu'à ce que le mainteneur update explicitement `KNOWN_PREFIXES` — surfaçant l'ajout comme décision délibérée en code review.

Historique de référence : audit v0.7.0 = 117 clés / 30 préfixes / 100 % de conformité de nommage. Le lot de dérive v0.8.0 a ajouté 51 entrées explain pour des constats WARN/ALERT jusque-là non couverts, introduisant 15 nouveaux préfixes (`backup, ddns, docker, fail2ban, firewall_stack, iptables_nft, log_rotation, logs, mac_policy, network_context, ntp, ports, rootkit, services, smtp`).

---

## Politique de support Python

> **Ce qui est vrai aujourd'hui** (remesuré le 17 octobre 2026). Les règles écrites en v0.7.0 sont gardées ci-dessous telles quelles, avec ce qui a été fait et ce qui ne l'a pas été depuis.

`pyproject.toml` exige Python **≥ 3.10**, et la CI lance toute la suite sur **3.10, 3.11, 3.12, 3.13 et 3.14** (`tests.yml` ; `publish.yml` refait la même matrice avant une release). Les linters tournent en 3.12.

| Python | Statut |
|---|---|
| 3.14 | ✅ supporté, en CI (ajouté en v0.7.0) |
| 3.13 | ✅ supporté, en CI |
| 3.12 | ✅ supporté, en CI (fait aussi tourner les linters) |
| 3.11 | ✅ supporté, en CI |
| 3.10 | ⚠ **déprécié** (annoncé en 0.25.1), en CI — fin de vie upstream le 1er octobre 2026 (PEP 619 ; 3.10.22 a été la dernière version) ; **supporté jusqu'au 1er avril 2027** |
| 3.9  | ❌ abandonné en v0.2.3 |

Le texte de la v0.7.0 disait que BOB supporte « les versions **N et N-2** ». Ce n'est pas le cas : N étant 3.14, N-2 vaut 3.12, et BOB supporte cinq versions. Ce qu'il fait réellement, c'est tester chaque version de CPython à partir de 3.10.

L'échelle de dépréciation de Python 3.10 écrite en v0.7.0 :
- **Étape 1** — 3.10 et 3.14 en CI : ✓ faite en v0.7.0.
- **Étape 2** — annoncer la dépréciation de 3.10 dans le changelog et la bannière `--help`, à la release minor suivante : **pas faite** — aucune release depuis la v0.7.0 ne l'a annoncée.
- **Étape 3** — après la fin de vie upstream, à la release minor qui suit l'annonce : retirer 3.10 de la CI et relever `requires-python`. Pas atteinte, puisque l'étape 2 n'a jamais eu lieu.

**La règle depuis la 0.25.1.** Une version de Python reste supportée **6 mois après sa fin de vie upstream officielle**. La dépréciation est annoncée dès la première release qui suit cette fin de vie — dans le changelog, dans `--help` et, quand BOB tourne sous cette version, par une ligne INFO au début de l'audit — et elle n'est abandonnée (matrice CI et `requires-python`) que par une release étiquetée **BREAKING** — selon la règle SemVer du projet, un saut de minor tant que BOB est en 0.x, un major à partir de 1.0 — la première après ces 6 mois ; une release patch ou une minor ordinaire n'abandonne jamais une version de Python. Les versions concernées et leurs dates sont dans `bob/_python_support.py`.

**Pour Python 3.10 :** fin de vie le 1er octobre 2026, annoncée en 0.25.1 (étape 2 de l'ancienne échelle), supportée jusqu'au **1er avril 2027**, abandonnée par la première release BREAKING après cette date. Ubuntu 22.04 LTS livre 3.10 comme Python système (celui qu'utilise `pipx`), avec un support standard jusqu'en mai 2027, et `ubuntu:22.04` figure dans la matrice CI des distributions de BOB : sur cette version, BOB après l'abandon demandera un autre Python (22.04 empaquette aussi 3.11).

## Packaging (depuis v0.4.2)

Le dépôt livre tout ce qu'il faut à un mainteneur distro pour packager BOB :

- **`man/bob.1`, `man/bob.conf.5`, `man/bob-profile.5`** — pages de manuel.
- **`SECURITY.md`** — threat model + politique de disclosure de vulnérabilités.
- **`debian/`** — paquet source Debian, un seul paquet binaire `bob` (depuis la 0.53.0 ; `debhelper-compat (= 13)`, `pybuild-plugin-pyproject`). La CI le construit sur Debian 13 à chaque push — sa phase de test lance la suite —, le passe à lintian (aucune erreur), l'installe et lance un audit depuis lui. De la 0.6.0 à la 0.52.0, il ne produisait aucun paquet, et rien ne le construisait pour le voir.
- **Aucun profil MAC pour l'instant.** Jusqu'à la 0.52.0, `debian/apparmor.d/bob` était décrit ici comme un profil livré : rien ne l'installait, et il décrivait la 0.4.2. Il est retiré en 0.53.0 ; un profil est prévu pour les audits programmés (B-055, étape 5).
- **`packaging/rpm/bob.spec`** — spec RPM Fedora / RHEL bâti sur `pyproject-rpm-macros`. Ciblé Fedora COPR pour la distribution initiale.

Contributions packaging bienvenues — voir `SECURITY.md` pour le processus de disclosure si vous trouvez un problème sécurité dans le packaging lui-même.

---

## Précision importante

BOB est un outil d'audit et de diagnostic, pas un bouclier de sécurité. Il analyse votre configuration et vous signale les problèmes — mais il ne les corrige pas automatiquement sans votre accord, et il ne peut pas tout détecter. Certains logiciels comme Docker peuvent contourner UFW en manipulant directement iptables : bob détecte ce cas spécifique et vous le signale, mais il existe d'autres vecteurs similaires qui sortent du périmètre actuel du projet. En résumé : bob vous aide à voir plus clair, il ne se substitue pas à une bonne hygiène de sécurité générale.

---

## Licence

MIT License — © 2026 Cédric Clauzel. Voir `LICENSE` pour les détails.

---

## Auteur

Cédric Clauzel

---

© 2026 Cédric Clauzel
