*[Read in English](CONVENTIONS.md)*

# BOB — Conventions

Comment ce projet fait les choses, en un seul endroit : ce que veut dire une
couleur, ce que veut dire un symbole, et les motifs de code qu'un check doit
suivre. Pour le *pourquoi* qu'ils servent — ce que BOB affirme et comment c'est
prouvé — voir [`DOCTRINE.md`](DOCTRINE_FR.md).

Tout ce qui suit était vrai à l'écriture, et l'essentiel est désormais vérifié.
La distinction compte : ce projet a deux fois trouvé une convention vivant dans
trois modules qui se trouvaient d'accord — la charte curses a partagé son cyan
entre la ligne de curseur et le bandeau pendant neuf versions, faute de quoi que
ce soit qui les compare. Une règle vérifiable mécaniquement porte le nom de sa
garde ; une règle qui ne l'est pas le dit.

---

## 1. Couleur — sortie terminal

Quinze séquences ANSI sont définies dans `bob/output.py` (`_Colours`) : `reset`
et quatorze couleurs et graisses. La table donne le sens de celles qui en
portent un ; elle fait autorité, et aucun module ne fabrique lui-même une
séquence d'échappement.

| Couleur | Signifie |
|---|---|
| vert | un constat OK, un score qui monte |
| jaune | un avertissement, un score qui baisse, une cible invérifiable |
| rouge | une alerte |
| cyan | une information, un marqueur de récurrence |
| `dim` | détail secondaire : codes CIS, indications, la prose autour d'une commande |
| **`violet_bold`** | **de la matière à reproduire à l'identique** — une commande à lancer, ou une directive à écrire |
| `orange` | un en-tête `[ profil ]` dans `--explain` |
| `blue_bold` | la bordure d'une boîte de synthèse |
| `bold` | un titre de boîte, un en-tête de section |
| `yellow_bold` | un titre dans l'écran des correctifs |

**Le violet est celui qui porte une information, pas une humeur.** Il marque ce
qui doit être reproduit à l'identique — *ne paraphrase pas, recopie* — que ce
soit une commande à lancer ou une ligne à écrire dans un fichier de
configuration. Un drapeau *cité* dans une phrase n'est ni l'un ni l'autre :
« l'exécution a été restreinte par `--check` / `--skip` » décrit ce qui s'est
passé et n'offre rien à recopier. Colorer chaque `--drapeau` de la locale ferait
cesser au violet de signaler quoi que ce soit.

**Pourquoi ce n'est pas « une commande exécutable ».** C'était le premier
libellé, et `server signing = mandatory` dans un bloc `HOW TO FIX` n'est pas une
commande. Restreindre le violet aux commandes n'est ni fiable ni utile. Pas
fiable : 37 de ces lignes sont `sudo nano <fichier>  →  <directive>` — une
commande et une directive sur une ligne, qu'aucune couleur par ligne ne peut
séparer — et classer le reste a demandé une regex de soixante binaires laissant
encore 16 % non triés. Une règle qui exige une telle liste est une heuristique,
et elle dérive au premier check utilisant un binaire que personne n'a listé. Pas
utile : du point de vue de l'opérateur, les deux disent la même chose, et la
prose au-dessus indique déjà s'il faut lancer ou écrire — *« Edit
/etc/samba/smb.conf → In the `[global]` section set: »*.

Un coût assumé : quelques lignes associent une commande à sa sortie attendue
(`ls -la <chemin>  →  -rw------- owner owner`), donc la sortie attendue est
violette elle aussi. Cela reste de la matière à comparer littéralement.

**Une mention n'est pas l'endroit canonique où recopier.** *« Run `sudo
fwupdmgr update` to apply pending firmware updates »* est une phrase, et la même
commande se trouve une ligne plus loin comme `cmd` du constat, où elle est
violette. Colorer les deux rendrait la couleur ambiante. Le violet marque le
seul endroit où recopier — le début d'une ligne, ou ce qui suit le `→` / `ℹ` /
`?` qui l'introduit.

Une commande insérée dans une phrase passe par `output.command()`, et la phrase
elle-même est un gabarit de locale avec un `{cmd}` — jamais une chaîne où la
commande est fondue, qu'on ne peut colorer sans colorer la prose.

**Demander si la couleur est active a une seule réponse.** `_c` contient des
chaînes vides quand la couleur est éteinte, donc `f"{_c.red}…{_c.reset}"` est
déjà correct dans les deux états. Ne consultez pas `_no_color` — c'était la
seconde façon de poser la même question, et `print_help` l'utilisait quand tout
le reste utilisait la première.

*Gardé :* toute couleur déclarée est consommée · une indication de commande est
un gabarit · `output.command` peint en violet · `print_dim` rétablit son gris
après une couleur qu'il contient.

---

## 2. Couleur — écrans curses

Dix-huit paires, définies une seule fois dans `bob/tui/_palette.py`. **N'appelez pas
`init_pair` hors de ce module** — une garde le rejette, et elle existe parce que
trois écrans ont un jour initialisé la même charte chacun de leur côté en étant
d'accord, ce qui est ainsi que la ligne de curseur et le bandeau ont partagé un
fond sans que personne le voie.

| Paire | Rôle |
|---|---|
| `SELECTION` | la ligne sous le curseur — noir sur orange |
| `ACCENT` | en-têtes de groupe, invites |
| `NORMAL` | lignes ordinaires |
| `NOTICE` | par écran : rouge pour une liste d'avertissements, cyan pour l'en-tête de détail d'`--explain` |
| `BANNER` | le bandeau de titre — blanc sur cyan |
| `PROFILE` | un en-tête `[ profil ]` |
| `FOOTER` | le bandeau de touches du bas — blanc sur orange |
| `CONTEXT` | la ligne au-dessus, pour les invites et messages — blanc sur noir |
| `VERBATIM` | de la matière à reproduire à l'identique — violet, comme en sortie texte |
| `CONTEXT_PROMPT` | la ligne de contexte portant une invite ou une question — jaune sur noir |
| `CONTEXT_OK` | la ligne de contexte disant qu'une action a pris effet (`✔`) — vert sur noir |
| `CONTEXT_ERROR` | la ligne de contexte disant qu'une action a été refusée ou a échoué (`✖`) — rouge sur noir |
| `CONTEXT_INFO` | la ligne de contexte qui informe seulement (`ℹ`, une action annulée) — cyan sur noir |
| `KEYCAP` | la pastille d'une touche dans le bandeau du bas — noir sur blanc (v0.40.0) |
| `ACCOUNT` | un nom de compte, dans tous les assistants — cyan, gras (v0.43.0) |
| `POSITIVE` | le terme d'un journal pour ce qui ajoute ou active — vert, gras (v0.43.0) |
| `NEGATIVE` | le terme d'un journal pour ce qui retire, désactive ou alerte — rouge, gras (v0.43.0) |
| `TOOL` | le nom d'un paquet, d'un outil ou d'une distribution (`pass`, `ufw`, Debian…), ou une version mesurée (OpenSSH_9.6p1…), dans une ligne jaune ou la prose d'`--explain` et des bases de connaissances — bleu, gras ; le DodgerBlue 256 couleurs quand le terminal l'a (v0.50.0) |

**La ligne de contexte dit ce que signifie un message** (v0.39.0, décidé avec
l'utilisateur). Sa couleur est celle de la sortie texte pour le même sens — vert
réussi, rouge refusé, cyan information — et une invite prend le jaune
d'`ACCENT`, la couleur curses des invites. Pas de jaune pour un refus : en curses
le jaune est une invite, et un refus en jaune se lirait comme une question. Un
message porte son sens dans son premier symbole, construit avec
`_chrome.done()` / `refused()` / `info()`, et la barre du bas en déduit la
couleur ; une invite est déclarée (`tone=_chrome.PROMPT`). **Rien ne s'écrit sur
la ligne du bandeau des touches** que le bandeau : un message ou une
confirmation va sur la ligne de contexte au-dessus. Trouvé en le faisant : le
carnet d'adresses de `--manage-cron`, sa liste d'adresses et sa liste de tâches,
et deux confirmations de `--manage-logs`, remplaçaient encore le bandeau.
*Gardé :* la couleur de chaque symbole · la paire de chaque couleur · chaque
message construit avec son symbole · aucune écriture sur la ligne du bandeau ·
les invites dans la couleur des invites.

**Un contexte plus long que l'écran n'est large passe à la ligne, jamais coupé**
(v0.47.0, trouvé avec B-069) : il tenait sur une ligne, coupée au bord de
l'écran — la commande d'une confirmation plus écrite en entier, « toute autre
touche annule » perdu, les derniers mots d'un message disparus. Ses premières
lignes passent sur les dernières du corps, le temps de cet affichage, six au
plus ; un message au-delà de six finit par « … ». **Une question jamais** :
celle qui ne tient pas entière (plus de six lignes, ou un écran trop bas) est
refusée — rien de fait, l'écran le dit, une touche continue —, car un « y »
doit confirmer ce qui a été lu. La fiche d'une clé passe à la ligne de même.
*Gardé :* une longue confirmation lue en entier sur un écran de 60 colonnes ;
une trop longue refusée sur 32.

**Un message dans le corps d'un écran dit aussi ce qu'il signifie** (v0.44.0,
demandé par l'user le 27 novembre 2026, « ici comme ailleurs »). Chaque
paragraphe ou ligne qui informe prend la couleur de la sortie texte pour son
sens — vert réussi ou une protection en place (`✔`), jaune un avertissement ou
une protection absente (`⚠`), rouge refusé (`✖`), cyan information (`ℹ`) — et
chaque commande qu'il nomme est violette, dans la ligne
(`_names.verbatim_in`, `_names.tone(…, "verbatim")`). Une ligne construite avec
son symbole en tire sa couleur (`bob/tui/fixlog.glyph_kind`) ; une ligne sans
symbole déclare sa nature (`ok`, `warn`, `alert`, `info`). Une commande marquée
coupée par un retour à la ligne reste violette sur les deux lignes
(`carry_marks`). Trouvé en le faisant : le message qui clôt un nouvel audit
planifié et les protections du journal des correctifs de `--manage-logs`
s'affichaient en blanc uni. *Gardé :* le message de clôture, les protections
du journal et son verdict vide, les deux surfaces.

**L'aide d'un écran de choix est une information aussi** (v0.55.0, B-104, vu
par l'utilisateur le 18 décembre 2026) : les lignes sous la liste d'un écran de
choix (le profil de F7, les étapes « profil » et « langue » de `--manage-cron`)
s'affichaient en blanc uni ; elles informent, donc cyan — pas jaune, qui est un
avertissement ou une question. L'écran de choix commun les dessine : une seule
règle couvre tout écran qui lui donne une aide. Renvoyées à la ligne, jamais
coupées : sur 80 colonnes la fin d'une phrase se perdait (l'aide de l'étape
« profil » de cron, 85 colonnes en anglais, 102 en français) ; elles s'arrêtent
au-dessus de la ligne de contexte, sans jamais couvrir les touches. *Gardé :*
chaque ligne de l'aide en cyan, sans attribut sans couleurs, la question et les
options non ; chaque aide lue en entier sur 80 colonnes, dans les deux langues ;
sur un écran court, l'aide arrêtée au-dessus de la ligne de contexte ; le choix
du profil de F7 parcouru en entier ; toute aide donnée à un écran de choix dans
`bob/` listée, son texte lu comme une information — une nouvelle échoue tant
qu'elle n'a pas été lue.

**Le nom d'un paquet ou d'un outil est bleu** (v0.50.0, décidé avec
l'utilisateur le 11 décembre 2026, sur le « pass n'est pas installé » du
bloc-notes secret) : marqué par `_names.tool`, dessiné dans le bleu de `TOOL`,
en gras, dans une ligne de n'importe quelle couleur — la ligne garde la sienne
(un avertissement reste jaune et gras). Pas violet : le violet, c'est ce qui
se tape tel quel, et la commande d'installation à côté du nom le prend déjà.
Sans couleurs, le nom d'un outil est en gras, et souligné en plus sur une
ligne déjà grasse. Un mot mis en valeur (`_names.strong` : le groupe de
l'équipe) est en gras dans la couleur de sa ligne, souligné en plus sur une
ligne grasse, pour la même raison.

Où va le bleu (l'utilisateur, le même jour : « la coloration bleue doit
apparaître avec les textes jaunes », puis, sur la base de connaissances SSH,
« OpenSSH_9.6p1 Ubuntu-3ubuntu13.20 devrait être bleu et sshd -V violet »,
« dans les clés explain aussi », et le bleu dans leur prose aussi) : dans une
**ligne jaune** — un avertissement — sur une page sans menu, et dans la
**prose d'`--explain` et des bases de connaissances** (SSH, Bash, APT, Samba,
CUPS, le noyau, GRUB : lignes blanches, jaunes et rouges). Pas leurs intertitres, ni l'en-tête
d'`--explain` — sa clé, son titre, sa ligne CIS et ses référentiels (« il y a
des fuites dans les en-têtes ») —, ni une ligne d'information (cyan sur fond
gris), ni une ligne verte (« pareil pour les lignes vertes ») ni les notes de pied d'`--explain` (ⓘ, orange) : celles-ci gardent leurs
commandes en violet et rien en bleu (l'utilisateur, le même soir : « ne garder
que les commandes en violet »). Une version
mesurée est bleue aussi (celle d'OpenSSH, dans la base SSH). Jamais dans les
entrées d'un menu (sur un menu, une couleur dit l'état d'une entrée : les
chaînes des journaux) ; les lignes jaunes propres à un menu sont marquées par
leur écran (celui du bloc-notes secret). Jamais dans une commande : une
commande est **violette en entier**, outils compris. Jamais dans ce que
contient un fichier (le texte d'un bloc-notes, la copie d'un fichier de
configuration : genre `raw` ; une ligne de fichier que BOB marque de la
couleur de son verdict, un diff de revue, une comparaison avec une copie : le
texte du fichier gardé tel quel, `_names.as_is`), ni dans un rapport d'audit,
qui ne porte aucune couleur. Les noms viennent d'une liste fermée, casse
comprise (`_names.TOOL_NAMES`, et `DISTRO_NAMES` : le nom d'une distribution
est bleu aussi, « Debian/Ubuntu » compris, et `NET_NAMES` : les protocoles
et termes de réseau que nomment les textes, IPv4, IPv6, LAN, SSH, TCP, PAM… —
« IPv4 et IPv6, LAN etc !? », le même bleu) ; les mots que la prose emploie
autrement en restent exclus (`pass`, `aide`, `su`, `at`, `ping`, `find`…), de
même que le nom d'une page de manuel (« bash(1) »), les chaînes et cibles d'un
pare-feu (INPUT, ACCEPT…) et un intertitre en capitales. Un outil appartient à une
commande, donc n'est pas bleu, quand une option le suit ou que `sudo`/`doas`
le lance, de même que `sudo` qui lance quelque chose ; un chemin, un fichier
ou un nom d'unité restent tels quels.

**Une commande écrite dans une phrase est violette** (l'utilisateur : « une
commande doit être entièrement violette »), dans toute ligne sauf le texte
d'un fichier et une ligne déjà violette en entier : une commande de la liste
fermée `_names.COMMANDS` (celles qu'écrivent les bases de connaissances :
`sshd -V`, `sshd -T -f /dev/null`, `bash --login -i`, `testparm -s -v`,
`apt-config dump`…), un littéral entre accents graves (ses accents graves hors
de la couleur) et, après deux-points, une commande qui commence par `sudo` ou
`doas`, jusqu'à la fin de la ligne ou à la parenthèse qui la commente
(« vérifier : sudo aa-status »). Une commande coupée sur deux lignes est
violette sur les deux. Une commande écrite dans la phrase sans aucun de ces
signes (« puis ufw reload », « ls -ld <répertoire> ») n'est pas reconnue comme
telle. *Gardé :* la paire créée (bleue, celle des 256 couleurs quand elle
existe), `pass` dessiné en bleu sur son avertissement gras, avec et sans
couleurs · lignes jaunes en bleu, les autres lignes d'un écran ordinaire non ·
entrées de menu, ligne de commande, texte d'un fichier (brut, marqué d'un
verdict, diff, comparaison) et rapport sans bleu ni violet · prose
d'`--explain` en bleu, ses lignes à reproduire violettes en entier, son
en-tête sans couleur · prose des
panneaux de connaissances en bleu, leurs intertitres non, chaque panneau
branché · version SSH en bleu et `sshd -V` en violet · les commandes trouvées,
les littéraux, `sudo` après deux-points et le commentaire qui le suit, une
commande coupée par le retour à la ligne · la détection, les distributions,
les protocoles, les mots exclus, le nom d'une page de manuel.

**Chaque touche a sa pastille** (v0.40.0, décidé avec l'utilisateur, 20 novembre
2026 : sur la ligne orange uniforme, on distinguait mal les touches). Dans le
bandeau du bas, chaque touche — `⏎`, `Échap`, `d`, `1-4` — est dessinée noir sur
blanc (`KEYCAP`), avec l'espace de chaque côté ; son libellé reste blanc sur
orange. Les trois touches de navigation (`↑↓ jk`, `PgUp/PgDn`, `g/G`) ont chacune
leur pastille, serrée sur la touche, une espace orange entre elles : une seule
pastille sur tout le groupe se lisait comme un bloc blanc (l'utilisateur). Sans couleurs, la pastille est en
vidéo normale sur la vidéo inversée du bandeau. Le texte du bandeau est celui
qu'il a toujours été : aucune largeur ne bouge, aucune ligne ne se replie
autrement (`_keys.footer_layout` donne à chaque ligne ses pastilles). *Gardé :*
les pastilles couvrent chaque touche et rien d'autre · elles sont dessinées dans
leur couleur, et à part sans couleurs · le texte est inchangé sur chaque écran.

**Toute confirmation se demande d'une seule façon** (v0.39.0, décidé avec
l'utilisateur, 19 novembre 2026). Une action qui supprime, écrase, retire, purge
ou déplace quelque chose demande d'abord, sur la ligne de contexte, dans le
jaune des invites, le bandeau des touches laissé dessous : la question, puis
`Appuyez sur y pour confirmer, sur toute autre touche pour annuler.` Elle se
construit avec `_chrome.confirm_text()` ou se pose avec `_chrome.ask_confirm()` ;
une question n'écrit jamais sa propre consigne, qui vit dans une seule clé,
`tui.confirm_suffix`. `y` confirme ; toute autre touche, Échap compris, annule,
et une annulation le dit (`ℹ`). Ce sur quoi porte l'action est lu avant toute
autre question : un numéro sans entrée est refusé tout de suite, pas après la
saisie d'un motif. En mode texte (sans terminal), la même question finit par
`[y/N]`, Entrée valant non. Appliquer un nouveau planning dans `--manage-cron`,
qui ne supprime rien, garde `y` ou Entrée. Trouvé en le faisant : le carnet
d'adresses de `--manage-cron` supprimait sans rien demander, sa liste de tâches
demandait sans dire comment répondre, `--install-cron` attendait `y` ou Échap
avant d'écraser une tâche et ignorait toute autre touche, et la liste des
rapports en mode texte supprimait par numéro sans rien demander. *Gardé :* la
formulation · `y` confirme, toute autre touche annule · aucune question ne porte
sa propre consigne · chaque assistant demande par la confirmation commune · le
carnet d'adresses et la liste en mode texte demandent.

**Un écran accepte exactement les touches qu'il annonce** (v0.39.0, décidé avec
l'utilisateur, 19 novembre 2026). Le bandeau liste toutes les touches auxquelles
l'écran répond, et l'écran ne répond à aucune autre : une touche qu'il n'annonce
pas ne fait rien — ni déplacement, ni marque, ni redessin, ni sortie. La 0.16.3 a
fait marcher chaque touche annoncée ; c'est l'autre moitié. Une touche qui n'agit
que dans certains états n'est annoncée que dans ces états : `u` dès que quelque
chose est marqué ; `n` sur un rapport qui a des notes ; Entrée et `m` quittent le
bandeau de la liste des tâches tant que des tâches sont marquées. Un menu numéroté
annonce ses chiffres avec son propre intervalle (`1-4 par numéro`,
`_keys.pick(n)`). Un champ de texte dessine son propre bandeau — Entrée, Échap, et
Tab là où il complète un chemin ; la frappe et Retour arrière sont le champ
lui-même. Le bandeau d'une confirmation est `y`, sa question disant que toute
autre touche annule. La casse ne fait pas une autre touche : `Q` est `q`. Ce
qu'un écran annonce et ce qu'il accepte viennent d'un seul tuple d'actions
(`_keys.accepted()`). Trouvé en le faisant : la confirmation du planning prenait
Entrée pour oui et toute autre touche pour non, son bandeau disant `y` et Échap ;
l'éditeur de tâche annonçait Entrée et Échap et prenait les flèches, `jk`,
PgUp/PgDn, `g`/`G` et deux chiffres (un chiffre n'agissait que si le curseur était
déjà sur son entrée) ; chaque menu numéroté prenait ses chiffres sans les
annoncer ; le carnet d'adresses prenait `u` sans l'annoncer ; un champ de texte de
`--manage-logs` et les confirmations gardaient le bandeau de l'écran, dont aucune
touche ne faisait alors ce qu'elle disait. *Gardé :* en boîte noire, écran par
écran — le bandeau dessiné est celui des actions de l'écran, et toute touche hors
de celles-ci laisse l'écran inchangé.

**Le libellé d'une touche nomme ce sur quoi elle agit** (v0.49.0, B-075,
demandé par l'user le 5 décembre 2026). « a ajouter » dans le journal de
`--fix --apply` en disait trop peu : on lit « a ajouter une note ». Chaque
libellé a été revu dans un tableau, mesuré en 80 colonnes dans les deux langues,
accepté par l'user avant tout changement ; quatre bandeaux ont pris une ligne de
plus (les notes et l'aperçu en français, les copies et les blocs-notes en
anglais). `n` et `d`, qui servent sur de nombreux écrans, sont libellés écran
par écran (`_keys.labelled(DELETE, "job")` : la touche, son glyphe et son action
inchangés, son libellé `tui.keys.delete_job`) — `n nouvelle tâche`, `d retirer
le membre`, `d oublier le dossier` sur les dossiers de `--manage-logs`, où
« supprimer » disait le contraire de ce que fait la touche (le dossier est
oublié, ses fichiers gardés). *Gardé :* aucun écran n'annonce un `n` ou un `d`
nu ; chaque libellé qu'un écran annonce existe dans les deux langues.

**Une liste de numéros se lit d'une seule façon** (v0.39.0, décidé avec
l'utilisateur, 19 novembre 2026 ; `bob/selection.py`). Partout où BOB demande des
entrées par numéro — notes, rapports, tâches cron, adresses — il lit `all`, un
numéro, un intervalle `a-b`, ou plusieurs de ces formes séparées par des
virgules ; espaces et casse sont indifférents. Un numéro donné seul — isolé ou
dans une liste comme `1,7` — doit être une entrée : sinon toute la sélection est refusée, et le numéro est dit. Un
intervalle prend toutes les entrées qui existent entre ses bornes, trous
compris, et n'est refusé que s'il n'en contient aucune. Une sélection ne choisit
jamais rien du tout. Trouvé en le faisant : quatre lecteurs avaient quatre
règles — les notes refusaient un intervalle à trou (« 2-4 » sur les notes 1, 2 et
4 disait « pas de note 3 », trouvé par l'utilisateur), la liste des rapports en
mode texte abandonnait sans un mot un numéro inconnu, la liste des tâches en mode
texte refusait un intervalle dépassant la fin et tout mélange de formes, le
carnet d'adresses en mode texte plafonnait un intervalle à mille numéros (et
supprimait sans rien demander). *Gardé :* les formes · un numéro qui n'est pas
une entrée · un intervalle à trous et au-delà de la fin · un intervalle vide ·
les listes en mode texte.

**Les noms de comptes et les termes d'action ont leur couleur** (v0.43.0,
demandé par l'user les 22 et 23 novembre 2026, pour la lecture). Partout où un
écran montre un compte — l'équipe, les comptes à ajouter, l'auteur d'une ligne
de journal ou d'une note, l'opérateur de `--fix --apply` — le nom est en cyan
(`ACCOUNT`). Dans les journaux (`team`, `cron`, `admin`), le terme qui dit ce
qui a été fait prend la couleur de son effet :

| Couleur | Termes |
|---|---|
| vert (`POSITIVE`) | ce qui ajoute ou active — `init`, `grant`, un audit planifié créé, une adresse ajoutée, une catégorie `on`, `unignore` |
| rouge (`NEGATIVE`) | ce qui retire, désactive ou alerte — `revoke`, `remove`, un audit planifié supprimé, une adresse retirée, un rapport supprimé, une catégorie `off`, `ignore`, `reset_baseline`, une déclaration ou un réglage modifiés hors de BOB, une action faite hors d'un périmètre déclaré |
| jaune (`ACCENT`) | le reste — l'horaire ou les adresses d'un audit planifié modifiés, `reconfigure`, les essais de courriel et de webhook, `install_completion`, une tentative abandonnée, une action non attribuée |

Dans la liste du journal de `--fix --apply`, le statut de chaque commande prend
les mêmes couleurs (appliquée en vert, échec en rouge, le reste en jaune) et la
commande elle-même est en violet (`VERBATIM`), comme dans son détail. Une ligne
de journal se lit « action — détails » : l'action est toujours là où l'œil
commence. Tout événement qui porte un détail l'écrit après « — » : les têtes
sont complétées jusqu'à la plus longue, et un événement sans tiret posait ses
propres colonnes — « Journaux › team » décalait ses déclarations par rapport à
ses tentatives et à ses blocs-notes (v0.50.0, trouvé par l'user : « Dans les
journaux de --manage-logs, controle l'allignenment des colones »). Une valeur
portée par une ligne (l'empreinte d'une clé dans une déclaration) n'a pas de
tiret. *Gardé :* les journaux team et admin dessinés avec tous leurs
événements, et le texte de chaque événement, en et fr. Le texte porte des marques autour d'un nom ou d'un terme
(`bob/_names.py` : SO pour un nom, DC1/DC2/DC3 pour un ton, DC4 pour une commande, SI pour fermer) ;
une seule fonction les dessine, `bob/tui/fixlog.put_marked`, que tout écran
dessinant une telle ligne appelle — l'aperçu d'un rapport dessinait jadis ses
lignes lui-même et affichait `^Nalice^O` (trouvé par l'user). Toute sortie texte
— `--fix-journal`, `--journals show`, `--team-journal`, un menu numéroté, un
tube — retire les marques. La ligne sous le curseur garde la couleur unique de
la sélection. *Gardé :* le terme de chaque ton · la paire de chaque ton ·
l'auteur d'une note dans l'aperçu · aucune marque dans une sortie texte.

**Seul Échap revient ; une action reste sur son écran** (v0.43.0, demandé par
l'user le 22 novembre 2026). Une touche qui agit — Entrée qui applique les
cases cochées, `d` qui retire, `n` qui ajoute — laisse l'écran en place, relu
depuis ce qui est désormais déclaré, son résultat sur la ligne de contexte.
Sortir appartient à Échap seul (et à `q` sur un écran d'accueil, qu'annonce
`LANDING_EXIT`). La seule exception, depuis la v0.44.0 : Échap sur un écran
d'accueil ne revient pas en arrière — il n'y a rien avant lui —, il ouvre le
menu de tous les assistants (plus bas). Trouvé en le faisant : Entrée sur « Ce qui est enregistré » de
`--manage-team` appliquait, puis revenait à l'écran précédent. *Gardé :*
l'image qui suit Entrée est le même écran, ses cases relues.

**Une liste marque comme toutes les listes** (la liste des rapports de
`--manage-logs`, v0.32.0 ; `--manage-team`, v0.43.0). Les entrées sont
numérotées ; Espace en marque une, `a` les marque toutes ; dès qu'une est
marquée, `u` retire les marques et le bandeau le dit ; un ✔ devant le numéro,
en plus de la couleur, montre la marque. `d` agit sur les entrées marquées —
sans marque, il demande lesquelles, lues comme toute sélection (`2`, `1,3`,
`2-4`, `all`) — et confirme en les nommant. Entrée sur une liste de choix prend
les marquées, sinon celle sous le curseur.

**Ce que BOB peut lister se choisit dans une liste, jamais ne se tape**
(v0.50.0, demandé par l'utilisateur le 11 décembre 2026 : « il ne serait pas
possible d'afficher la liste des clés disponibles et permettre de sélectionner
dans cette liste ? », puis « il faudrait généraliser ce comportement partout
pour chaque situation équivalente » ; `bob/tui/pick.py`). La clé à autoriser
sur un compte (le `~/.ssh` du compte, puis celles de son agent, `ssh-add -L` ;
plusieurs à la fois, une confirmation qui les nomme), la clé d'un nouveau
compte, une valeur d'un ensemble fermé dans les formulaires assistés (SSH,
Bash, APT, Samba : oui/non, un choix que le manuel liste, l'actuelle dite), la
ligne qu'ouvre `i` ou `a` (les lignes qui disent quelque chose : ni vides ni
commentaires) et le trousseau `signed-by` d'APT (les dossiers que
sources.list(5) recommande). Là où une valeur hors de la liste reste possible,
la dernière ligne le dit (« Coller une ligne de clé publique… », « Un autre
chemin… ») ; un ensemble fermé n'en a pas, son formulaire refuserait toute
autre valeur. Une ligne qui ne peut pas être prise (une clé déjà autorisée) est
dans la couleur d'information et le curseur la saute ; ce qui n'a pas été lu
(un agent non interrogé, un dossier refusé) est dit sous la liste. La saisie
reste pour ce qui n'a pas de liste : un nom, un nombre, une heure, un chemin à
soi. *Gardé :* les touches de la liste, une ligne sautée, la dernière ligne, la
valeur actuelle, le défilement d'une longue liste, chaque endroit branché, les
clés proposées et les états de l'agent tels que mesurés (OpenSSH 9.6), les
dossiers des trousseaux.

**Échap sur ce qu'une liste a ouvert revient à cette liste** (v0.50.0,
demandé par l'utilisateur le 11 décembre 2026 : « il faudrait pouvoir revenir
en arrière avec echap et sélectionner une autre entrée … sans avoir à invoquer
l'option i à chaque fois », puis « il faut généraliser ce comportement partout
où c'est pertinent » ; `pick.browse`). Le panneau qu'ouvre `i` (SSH, Bash,
Samba, APT, CUPS, le noyau, GRUB) et le formulaire qu'ouvre `a` (sources APT, Samba) : Échap ramène
la liste des lignes, son curseur sur la ligne ouverte, ce que le panneau ou le
formulaire a dit affiché dessous ; Échap sur la liste revient au fichier.
Après `a`, le fichier est relu avant que la liste soit dessinée : la ligne qui
vient d'être écrite est proposée, et un fichier disparu ou refusé depuis est
dit, sa liste non montrée. Les autres listes des assistants faisaient déjà
ainsi (une action reste sur son écran). *Gardé :* le retour, le curseur, le
statut, la relecture et son échec.

**Partout où Espace marque une ligne, le ✔ est affiché, jamais la couleur
seule** (v0.49.0, demandé par l'utilisateur le 5 décembre 2026). Une ligne
marquée d'une liste : ` ✔` devant son numéro, la ligne dans le rouge des marques
(`marked_attr`). Une case cochée : `[✔]`, la ligne dans le vert de ce qui
allume. Sans couleur, la marque est soulignée, la case en gras — le ✔ est là
dans tous les cas. Trouvé en le faisant : quatre façons coexistaient (`[x]`,
`✓` sans couleur, `✓` coloré, `✔`). L'écran des droits d'un bloc-notes n'en
fait pas partie : Espace y fait tourner trois droits écrits en toutes lettres.
*Gardé :* plus aucun `✓` dans BOB ; chaque écran qui marque donne à sa ligne
le type marqué ou coché.

**Au retour, la sélection reste sur l'entrée quittée** (v0.43.0, demandé par
l'user le 23 novembre 2026). Échap depuis un écran ouvert depuis une liste
ramène à cette liste, le curseur sur l'entrée ouverte — par son nom quand la
liste peut changer entre-temps (un membre ajouté ou retiré), au même rang si
l'entrée a disparu. Vérifié écran par écran : l'accueil et la liste de
l'équipe de `--manage-team`, l'accueil et la liste des dossiers de
`--manage-logs` ne le faisaient pas (corrigés) ; la liste des rapports, les
journaux, les sélecteurs de `--explain` et les listes de `--manage-cron` le
faisaient. *Gardé :* les quatre corrigés.

**F2 à F8 ouvrent un autre assistant ; Ctrl+G un sélecteur** (v0.44.0, demandé
par l'user le 23 novembre 2026). F2 `--manage-team`, F3 `--manage-cron`, F4
`--manage-logs`, F5 `--manage-config`, F6 `--explain`, F7 l'audit lancé depuis
BOB (0.49.0, F2 à F6 inchangées), F8 `--manage-services` (0.51.0) — l'ordre du menu, les
touches le suivent (0.45.0, décidé par l'user le 29 novembre 2026 ; en 0.44.0 F2
était `--manage-logs` et F4 `--manage-team`), depuis l'écran d'accueil de chacun d'eux —
**et de là seulement** (l'user, le 27 novembre 2026, le même jour : ni depuis
les écrans sous un écran d'accueil, ni depuis une saisie en cours). Basculer
remplace l'assistant. Les touches sont annoncées sur les écrans d'accueil
(« F2-F8 ^G écrans », portées par `LANDING_EXIT` seul dans `bob/tui/_keys.py`)
et n'agissent que là où elles sont annoncées. Un assistant
que la session ne peut pas ouvrir (`--manage-logs` et `--manage-cron` exigent
root, comme leurs commandes ; les rapports avant un premier audit) est dit sur
un écran à part, et Échap ramène à l'assistant où la touche a été pressée.
Mesuré par l'user : les cinq touches arrivent jusqu'à curses dans un terminal
local, en `ssh -t`, dans tmux, et dans tmux puis ssh ; F7 mesurée dans tmux
(0.49.0), F8 dans tmux (0.51.0). *Gardé :* les touches,
l'annonce sur les seuls écrans d'accueil, l'aiguilleur (`bob/tui/switch.py`),
le menu touche par touche, les écrans sous un écran d'accueil et les deux
saisies de texte, où elles ne font rien.

**`bob --bob-tui`, le menu de tous les assistants ; Échap sur un écran d'accueil
l'ouvre** (v0.44.0, demandé par l'user le 27 novembre 2026 — une exception à
« Échap remonte d'une étape », décidée en connaissance de cause et écrite ici).
Le menu liste les sept assistants avec leurs touches : les flèches et Entrée,
un chiffre, ou F2-F8 en ouvrent un ; l'assistant qu'on vient de quitter est
marqué et sélectionné. `t` y montre (v0.49.0, demandé par l'user le 5 décembre
2026) toutes les touches de tous les écrans, sous leur assistant — lues dans les
mêmes tuples que les bandeaux, donc le tableau et un bandeau ne peuvent pas se
contredire (*gardé :* les touches d'un écran laissées hors du tableau font
échouer un balayage). Certains préfèrent les touches de fonction, d'autres les
flèches, Entrée et Échap seulement : avec ce menu, les deux circulent librement
entre tous les assistants. Ctrl+G l'ouvre de partout ; **Échap sur l'écran
d'accueil de n'importe quel assistant l'ouvre aussi, quelle que soit la façon
dont l'assistant a été ouvert** (directement par sa commande, ou depuis le
menu). `q` sur un écran d'accueil quitte toujours BOB, et `q` dans le menu aussi ;
là, Échap ne fait rien (il ne ferait que répéter `q`). Sous un écran d'accueil, Échap remonte d'une étape comme
toujours. Le menu s'ouvre sans root ; les rapports et les audits programmés le
demandent toujours, dit sur un écran à part. **Sur cet écran, `r` relance tout
le menu en root** (v0.45.0, B-058, demandé par l'user le 28 novembre 2026 —
**une exception à « dit, jamais exécuté », décidée en connaissance de cause et
écrite ici**) : BOB suspend son écran et lance `sudo bob --bob-tui=ÉCRAN` (ou
doas) dans le terminal, commande écrite en entier sur l'écran avant qu'on appuie
sur la touche, ouverte sur l'assistant demandé. `bob` est nommé, pas le chemin de
la copie en cours (root lance ce que son propre PATH trouve ; la copie du compte
appelant pourrait être modifiée par ce compte). sudo demande le mot de passe ;
BOB ne lit ni ne transmet rien. Quitter ce menu ferme aussi le premier (un seul
`q`) ; une commande qui se termine autrement est dite sur le même écran, avec son
code et la dernière ligne qu'elle a écrite. Ni sudo ni doas sur l'hôte, ou déjà
root : la touche n'est pas proposée.
**`--manage-team` et `--manage-config` prennent `r` aussi** (v0.46.0, signalé
par l'user le 4 décembre 2026 : l'adresse d'un maître refusée faute de root, et
rien ne proposait `r`) : ouvert sans root, chacun annonce `r relancer avec root`
sur chacun de ses écrans qui annonce `h` et où `r` ne veut rien dire d'autre (il
restaure une copie dans `--manage-config` : là, il garde ce sens), et un refus
faute de root finit par « r relance le menu par sudo ». La même commande,
ouverte sur le même assistant (`sudo bob --bob-tui=team|config`), la même fin :
quitter ce menu ferme celui-ci ; une commande qui se termine autrement est dite
sur la ligne d'état. Ni sur une confirmation, ni pendant la saisie d'une ligne.
Depuis B-060 (v0.46.0, décidé avec l'user le 4 décembre 2026), `r` demande
d'abord, la commande écrite en entier dans la question — sur l'écran de B-058
aussi : une commande que BOB propose ne part qu'après une confirmation.

**Le groupe de l'équipe : BOB lance ses commandes** (v0.46.0, B-060, décidé par
l'user le 4 décembre 2026 — **une deuxième exception à « comptes et sudoers
dits, jamais exécutés », décidée en connaissance de cause et écrite ici**). Là
où l'écart entre la déclaration et le groupe est montré, `x` ouvre les commandes
telles qu'elles partiront, puis demande une fois pour toutes et une fois de plus
pour chacune qui retire un compte ; elles passent par le propre sudo ou doas de
la personne, jamais par un droit que BOB donnerait ; le groupe est relu ensuite,
et chaque commande inscrite au journal d'équipe par root. La création d'un
compte (`useradd`) reste dite : son mot de passe n'est pas décidé (B-064).

**L'écran d'audit lance ce qu'il montre** (v0.49.0, B-060, décidé par l'user le
5 décembre 2026). Sur les correctifs du dernier rapport (F7), une lecture — une
commande qui ne change rien (`stat`, `getcap`, `smartctl`…) — se lance avec
`x` : ses étapes montrées, `y`, puis sur le terminal par le sudo ou le doas de
la personne, arrêtée à la première qui échoue, rien de journalisé. Un
changement fait d'étapes jointes par `&&` passe par `--fix --apply
--fix-only`, une étape après l'autre, chacune demandée et journalisée, jamais
sous `-y`. Une commande est toujours une liste d'arguments, jamais donnée à un
shell (`fixes.plan`) : celle qui demande un shell (un autre opérateur, une
accolade, `$`, `~`, un motif), un éditeur, ou qui peut couper l'accès à l'hôte
(le pare-feu, un groupe retiré) n'est pas lancée, et la raison est dite à côté.
*Gardé :* chaque raison, l'ordre des étapes, l'arrêt au premier échec, le sudo
ou le doas, rien sous `-y`.

**Les blocs-notes de l'équipe : BOB pose lui-même leurs ACL** (v0.45.0, B-052,
décidé par l'user le 27 novembre 2026 — **une exception à « comptes et sudoers
dits, jamais exécutés », décidée en connaissance de cause et écrite ici**). Ce
sont les fichiers de BOB (`/var/lib/bob/notepads`), et une ACL se défait comme
elle se pose : BOB montre ce qu'il va faire (l'équivalent `setfacl`), demande, la
pose, la relit, et l'écrit au journal d'équipe. Le noyau applique les droits ;
BOB ne décide jamais qui lit quoi. L'édition passe par sudo (le journal est à
root) mais l'éditeur et la réécriture tournent sous le compte appelant, jamais en
root. Les comptes et les sudoers restent dits, jamais exécutés — sauf pour le groupe de l'équipe (ci-dessus, B-060). *Gardé :* Échap lève le menu sur
les écrans d'accueil seulement, annoncé « Esc menu BOB » ; le menu touche par
touche ; la liste cron (qui lit ses touches brutes) ; l'option, et son repli
texte sans terminal.

**`h`, l'aide de l'écran où on la demande** (v0.45.0, B-059, demandé par
l'user le 29 novembre 2026). Chaque écran d'assistant, d'accueil ou en
dessous, annonce `h aide` : un écran de texte, dans les deux langues, qui dit
à quoi sert cet écran, ce que fait chacune de ses touches, et le contexte qui
manque à un nouveau venu (l'exemple de l'user : l'attribut d'équipe `note`
concerne les notes sur les rapports d'audit, pas les blocs-notes — son libellé
le dit aussi). Échap revient à l'écran tel qu'il était. L'historique des
rapports d'un hôte, sur `h` jusque-là, passe sur `i`. Pas d'aide dans un champ
en cours de saisie ni sur une question o/n : chaque touche imprimable y est
tapée. Une aide ne nomme que les touches de son écran. *Gardé :* chaque tuple de
touches des assistants la porte (les exceptions nommées) ; aucun écran ne lie
`h` à autre chose ; chaque sujet qu'un écran nomme a son texte dans les deux
langues, et aucun texte ne reste sans son écran ; `h` puis Échap sur les
journaux, touche par touche.

**Le résumé quotidien des maîtres : BOB écrit et démarre son propre minuteur**
(v0.45.0, B-045, décidé avec l'user le 22 novembre 2026 — **une exception à
« dit, jamais exécuté », décidée en connaissance de cause et écrite ici**). Un
résumé quotidien demande quelque chose qui tourne chaque jour : BOB écrit
`bob-team-mail.service` et `.timer` (`Persistent=true`) et lance `systemctl
daemon-reload` et `enable --now` sur ce seul minuteur — ses propres fichiers,
comme `--manage-cron` écrit ses propres tâches ; sans systemd,
`/etc/cron.d/bob_team_mail` (pas `bob-*` : `--manage-cron` les liste comme des
audits) ou un bloc de la crontab de root. Retiré de la même façon quand aucun
résumé n'est dû. *Gardé :* les fichiers et les deux appels à `systemctl` ; le
repli cron ; le retrait ; aucun test ne touche au systemd de l'hôte ni n'envoie
de courriel (tests/conftest.py fait échouer un test qui essaie).

**L'action d'un maître seul : refusée, pas demandée** (v0.45.0, B-049, décidé
avec l'user le 29 novembre 2026). Nommer, retirer un maître ou transmettre le
rôle, et les courriels des maîtres, sont refusés à tout autre qu'un maître —
pas demandés comme une action hors périmètre — et le refus est écrit au journal
d'équipe : « seul un maître nomme un maître » est une règle, pas un périmètre.
root qui modifie `team.conf` à la main le peut toujours, et c'est vu. *Gardé :*
refusé et écrit, pour chacune.

**Une ligne vide sous le bandeau d'en-tête** (v0.43.0, demandé par l'user le
23 novembre 2026). Sur chaque écran, la ligne 0 est le bandeau et la ligne 1
reste vide — que l'on fasse défiler ou non ; le contenu commence à `BODY_TOP`
(`bob/tui/_chrome.py`), et la hauteur du contenu vaut
`h - BODY_TOP - chrome_height(...)`. Un écran n'ajoute pas de ligne vide à lui
en tête. Trouvé en le faisant : les journaux, le journal de `--fix --apply`,
`--explain`, l'aperçu d'un rapport et la liste des dossiers dessinaient juste
sous le bandeau ; d'autres avaient leur propre ligne vide en tête, qui
disparaissait au défilement. *Gardé :* le dessin commun (défilé aussi),
l'aperçu, les listes de `--explain`, `--manage-team`.

**Les colonnes s'alignent** (v0.43.0, demandé par l'user le 23 novembre 2026).
Dans toute liste que BOB affiche ou dessine — un journal, l'équipe, ce qui est
enregistré, le carnet d'adresses, les audits planifiés —, un champ qui suit un
champ de longueur variable commence dans une seule colonne : le champ d'avant
est complété jusqu'au plus long de la liste affichée (ou jusqu'à une largeur
fixe quand la liste est dessinée morceau par morceau), mesuré sur le texte
visible — jamais sur les marques de couleur — et le complément reste hors de
la couleur. Une ligne trop longue pour l'écran reprend sous sa dernière colonne
— après son dernier groupe d'au moins deux espaces —, jamais sous le début de
la ligne. Une ligne de journal complète son action (la partie avant « — »)
jusqu'à la plus longue action du journal, son auteur jusqu'au plus long
auteur. Trouvé en le faisant : dans le journal d'équipe, comptes et attributs
suivaient la longueur du mot d'avant ; dans le journal cron, les détails
suivaient la longueur de l'action ; le « NON enregistré » français dépassait
la colonne fixe de `--journals`. *Gardé :* les journaux team, cron et admin,
`--team`, `--journals`, le carnet d'adresses. **Une valeur plus longue que sa
colonne ne pousse jamais les colonnes suivantes** (v0.44.0, demandé par l'user
le 27 novembre 2026, comme comportement par défaut de tout le projet) : elle
prend une ligne à elle — repliée, jamais coupée — et les champs suivants
commencent dans leurs colonnes à la ligne d'en dessous ; une ligne qui ne tient
plus une fois complétée jusqu'à une colonne met la suite à la ligne suivante,
dans sa colonne si elle y tient, sinon sous la colonne d'avant. Trouvé en le
faisant : le champ de nom de 20 colonnes de `--manage-cron` (doublé à 40, qui
cède sous 80 colonnes, jusqu'à 20, pour que l'horaire garde 36 colonnes), qu'un
nom plus long débordait, et une tâche complétée au-delà de l'écran qui
retombait sur une ligne non complétée. *Gardé :* la liste des audits planifiés.

**Dans une ligne aussi, sur chaque écran et chaque sortie** (v0.50.0, demandé
par l'user le 10 décembre 2026, sur la modification assistée de
`sshd_config`, puis « il faut que la logique s'applique partout »). Une ligne
de champs — `ce fichier : … · appliquée : … · défaut : …` — aligne chaque champ
sur le même champ des autres lignes : la tête (numéro et nom) complétée
jusqu'à la plus longue de la liste, chaque libellé et chaque valeur jusqu'à la
plus longue de sa colonne. Une valeur de plus de 24 colonnes n'élargit pas sa
colonne pour toute la liste : elle est écrite entière, et ce qui la suit
commence à la ligne suivante, dans sa colonne (la règle ci-dessus). Une
colonne qu'aucune ligne ne remplit est omise, jamais dessinée comme un trou.
Un seul module met les lignes en colonnes, `bob/_columns.py` (`lay_out` et
`laid` pour les lignes de champs à libellé, `table` pour une liste dessinée à
raison d'une ligne par entrée), hors de `bob.tui` pour que les sorties texte
s'en servent aussi. Une largeur fixe (`:<14`, `ljust(16)`) est un défaut : un
nom plus long ou un libellé français la déborde. **Une valeur prend la couleur
du verdict de l'audit sur elle** : vert, la vérification a tourné, a lu ses
fichiers et n'a rien levé sur le réglage ; jaune, un WARN ; rouge, un ALERT
(`config_files.verdict`, avec les tons de `bob/_names.py`). Pas de couleur
dans ces cas :
- la vérification n'a pas tourné, ou n'a pas lu ses fichiers (`UNREAD_KEYS`) ;
- elle ne fait qu'informer (INFO) ;
- la valeur est « — » (rien de réglé) ;
- la valeur est une valeur par défaut (rien de mesuré) ;
- c'est la valeur du fichier, mais pas la valeur appliquée ;
- l'audit ne juge pas la valeur montrée. C'est le cas de Bash (la vérification
  du umask lit `login.defs` et PAM, pas le shell que lance le formulaire) et
  d'un bloc Host de client SSH (l'audit lit le fichier global).

Un paramètre de partage Samba ne prend que les constats qui nomment ce
partage. Trouvé en le faisant :
- le libellé français de la phrase de passe débordait les 14 colonnes des
  fiches de clé ;
- une clé de 42 caractères débordait les 40 colonnes de `bob --explain list` ;
- une adresse IPv6 débordait les 20 colonnes de la section des journaux ;
- la liste des copies coupait le compte à 12 caractères et le dessinait sans
  sa couleur ;
- l'outil de repli partagé coupait chemins et commandes à leurs traits d'union
  (`20auto-` / `upgrades`) ;
- les tests des écrans Samba lançaient la vérification Samba de l'hôte.

*Gardé :* la mise en colonnes, le débordement, la colonne vide, le complément
hors de la couleur, les issues du verdict, les constats propres à un partage,
les trois cases de la ligne SSH, l'outil de repli, la fiche de clé en
français, `bob --explain list`.

**Les deux surfaces s'accordent sur le sens.** L'orange marque ce qui est sous
l'attention (ligne de curseur, bandeau de touches) ; le violet marque ce qui
doit être reproduit à l'identique, des deux côtés. `VERBATIM` a été ajoutée en
v0.16.4 parce que la convention s'arrêtait à la frontière curses sans raison
énoncée : les mêmes lignes qui étaient violettes dans `bob --explain` se
lisaient comme de la prose ordinaire dans l'assistant.

Dans un bloc `HOW TO FIX`, c'est l'indentation qui marque la matière, de façon
constante sur toutes les clés (locale anglaise, 16 octobre 2026 : 903 lignes
indentées contre 636 étapes numérotées, le reste étant notes et prose). Peindre un bloc entier en violet a été essayé et a vidé la
couleur de son sens : les deux tiers d'un bloc sont de la prose.

L'orange comme le violet se replient sur l'approximation la plus proche en 8
couleurs plutôt que de disparaître, et chaque paire dégrade en attribut
(`A_REVERSE`, `A_BOLD`, `A_UNDERLINE`) sur un terminal sans couleur du tout.

*Gardé :* aucun `init_pair` hors de `_palette.py` · la ligne de curseur et le
bandeau ne partagent jamais un fond · une ligne marquée est rouge sur tous les
écrans.

---

## 3. Symboles

| Symbole | Signifie |
|---|---|
| `✔` | un résultat OK, un correctif appliqué |
| `✖` | une alerte, un refus, un correctif non appliqué |
| `⚠` | un avertissement |
| `ℹ` | une information — et, devant une commande, qu'elle ne fait que *diagnostiquer* |
| `→` | devant une commande, qu'elle *change l'état* |
| `•` | un élément d'une liste que l'opérateur doit traiter lui-même |

`→` et `ℹ` devant une commande sont la moitié visible de `cmd_type` : `fix`
dessine `→`, `check` dessine `ℹ`. Ce champ décide aussi si `--fix --apply` a le
droit d'exécuter la commande, donc le symbole et le comportement viennent d'un
seul endroit.

---

## 4. Boîtes et filets

Deux styles, une règle :

* **double `╔═╗`** — une boîte de synthèse : un résultat de haut niveau.
  `print_titled_box`, `print_summary_box`, l'en-tête de l'écran des correctifs.
* **simple `┌─┐`** — un en-tête de section : la structure d'une exécution.
  `print_section`.

Les modules qui *analysent* des rapports enregistrés reconnaissent les deux, ce
qui n'est pas un choix de style.

---

## 5. Texte atteignant un terminal

`Finding.__post_init__` retire les séquences ANSI et les caractères de contrôle
de `message`, `detail`, `note` et `cmd`. **N'assainissez pas vous-même le texte
d'un constat** — c'est le goulot, et c'est pourquoi un nom de processus lu dans
`ss` ne peut pas porter une séquence d'échappement jusqu'à la sortie d'un audit
lancé en root.

Une donnée qui atteint le terminal *hors* d'un `Finding` — un nom d'hôte, un
domaine, un nom de conteneur — passe par `output.sanitize()` au point où elle est
lue. Il y a plusieurs endroits de ce genre et ce sont les fragiles : un nouveau
ajouté sans l'appel serait un vecteur d'échappement que rien ne verrait.

---

## 6. Largeur

La sortie d'aide est plafonnée à 100 colonnes **visibles**. Les séquences
d'échappement occupent zéro colonne et doivent être retirées avant la mesure —
`\x1b[1m…\x1b[0m` fait huit caractères que `len()` compte et qu'un terminal ne
montre pas.

---

## 7. Conventions de code

### Pattern snapshot / check

Chaque module de vérification suit strictement ce pattern :

```python
@dataclass
class XxxSnapshot:
    # Données brutes collectées du système
    field_a: str
    field_b: int

    @classmethod
    def from_system(cls) -> "XxxSnapshot":
        # Appels subprocess ici — UNIQUEMENT ici
        data = _run("command", "arg")
        return cls(field_a=data, field_b=0)


def check_xxx(snapshot: XxxSnapshot, t=None) -> CheckResult:
    # Logique pure — JAMAIS d'appels subprocess ici
    _t = t if t is not None else _identity_t
    result = CheckResult()
    # ...
    return result
```

**Règle absolue :** `check_xxx()` ne fait jamais appel à subprocess. Toute la collecte est dans `from_system()`.

**Depuis la v0.14.1 — trois règles qui découlent de la barrière d'isolation :**

1. **Enregistrer le collecteur, pas le snapshot.** `runner._sec` prend
   `XxxSnapshot.from_system` (un callable), jamais `XxxSnapshot.from_system()`
   (un objet déjà construit). Le collecteur est invoqué *à l'intérieur* de la
   barrière : une panne à cet endroit dégrade la section au lieu d'interrompre
   l'audit — et une section exclue par `--check` / `--skip` / le profil ne coûte
   rien. Passer un snapshot pré-construit déplace silencieusement la collecte
   hors de la barrière ; `tests/test_v0141_robustness.py` fait échouer le build
   si un site d'appel le fait. (`hardening_snapshot` et `ipv6_snapshot` sont
   les exceptions — tous deux sont renvoyés dans `ChecksResult` pour
   `--json-full`, donc collectés d'emblée, dans la barrière `_core` plutôt que
   dans celle de `_sec`.)

2. **Lire les fichiers via `bob._atomic.read_text_capped()`**, pas `read_text()`.
   Il refuse tout ce qui n'est pas un fichier régulier (périphérique, FIFO,
   répertoire) et borne la lecture, et il déclare `errors="replace"` pour qu'un
   octet non-UTF-8 dans un fichier système dégrade au lieu de lever. Un
   `read_text()` nu dans un bloc `except OSError` est rejeté par un garde AST
   qui balaie tout le paquet.

3. **Ne pas assainir soi-même le texte des constats.** `Finding.__post_init__()`
   retire les séquences ANSI et les caractères de contrôle de `message` /
   `detail` / `note` (et de `cmd`, en préservant les sauts de ligne), au point
   unique par lequel passe chaque constat. Interpole directement les valeurs
   venues du système.

Un check qui lève n'est plus fatal, mais il n'est pas gratuit pour autant : la
section est rapportée comme un constat INFO `<section>.unavailable` et listée
dans le `degraded_sections` du JSON. Dégrader proprement dans le check reste
préférable à s'en remettre à la barrière.

### CheckResult

```python
result = CheckResult()

result.ok(message=_t("clé"))                          # ✔ constat
result.warn(message=_t("clé"), nature="improvement")  # ⚠ constat
result.alert(message=_t("clé"), nature="action",      # ✖ constat
             cmd="sudo ufw ...")
result.info(message=_t("clé"))                        # ℹ constat

result.add_deduction(
    reason=_t("clé"),
    points=2,
    context="local",   # ou "public"
    key="xxx.something",
)

# forme habituelle depuis la v0.5.x : le constat et sa déduction en un appel
result.warn_with_deduction(key="xxx.something", message=_t("xxx.something"), points=1)
```

`warn()` et `alert()` ne prennent pas de `points` ; une déduction porte toujours une `key`.

### Natures des constats

| Nature | Signification | Bloc résumé |
|---|---|---|
| `"action"` | Correction requise | *Action requise* |
| `"improvement"` | Amélioration possible | *Améliorations possibles* |
| `"structural"` | Configuration normale mais notable | Pas de bloc à elle — affichée dans sa section |
| `None` | Informatif pur | Non affiché dans le résumé |

### Fonction de traduction

Toujours passer `t` en paramètre avec fallback identity :

```python
def check_xxx(snapshot, t=None) -> CheckResult:
    _t = t if t is not None else _identity_t
```

Cela permet de tester sans initialiser i18n :

```python
result = check_firewall(make_status())          # clés brutes dans les messages
result = check_firewall(make_status(), t=my_t)  # traduction personnalisée
```

### Subprocess

Toujours par les aides partagées de `bob/checks/_run.py` — `_run()` pour la
sortie, `run_result()` quand le code de retour compte — que chaque module de
vérification importe :

```python
from bob.checks._run import _run, _C_LOCALE_ENV

out = _run("ufw", "status", timeout=10)   # pas de shell, un délai, "" sur tout échec
```

Ne jamais appeler `subprocess` directement depuis un check, ni laisser une
exception subprocess remonter.

### Tests

Chaque module de vérification est couvert par des tests — dans
`tests/test_<module>.py` pour la plupart, et pour les autres dans le fichier
nommé d'après la version qui a ajouté le check (`tests/test_v0170_raspberry_pi.py`,
`tests/test_v0210_polkit.py`, `tests/test_v0250_kubernetes_node.py`, …). Les
tests de checks :

- Ne font aucun appel système
- Construisent les snapshots directement
- Testent la logique pure dans `check_xxx()`
- Testent les helpers de parsing séparément

Structure type :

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

## 8. Versionnage

Les versions sont en **SemVer** `MAJEUR.MINEUR.CORRECTIF`, **sans préfixe `v`** —
dans le code, les tags git, et tout ce que BOB affiche. La version canonique vit
dans `bob/__init__.py` (`__version__`) et `pyproject.toml` ; PyPI et SemVer
l'appellent `0.21.0`, donc le banner, `--version`, l'en-tête du rapport/markdown,
le webhook et la barre de titre TUI affichent `0.21.0`, jamais `v0.21.0`. Les
versions d'outils tiers (ufw, firewalld) sont affichées pareil — nues.

Une release est un tag git nommé d'après la version **sans préfixe** (`0.21.0`,
pas `v0.21.0`) ; le workflow de publication se déclenche dessus. La forme legacy
`v*` n'est gardée dans le trigger que pour que la dernière release taguée en v
(`v0.20.5`) publie encore — tout tag à partir de v0.21.0 est sans `v`.
`tests/test_v0210_semver_no_v_prefix.py` épingle les surfaces d'affichage et
`tests/test_doc_version_consistency.py` les badges.

**Branches.** `main` ne porte que des versions publiées ; le travail en cours
entre deux versions vit sur `unstable`. Une version s'assemble sur `unstable`,
arrive sur `main` sans commit de fusion, et se tague sur `main` — le workflow de
publication refuse un tag dont le commit n'a jamais tourné au vert sur `main`.
Détails dans [CI_FR.md](CI_FR.md#branches).

**Le texte de `--version` est-il un contrat stable ?** Non. La *chaîne* de version
est une surface d'affichage, pas une partie du contrat de compatibilité de BOB.
Elle a changé exactement une fois — le `v` a été retiré en 0.21.0 — et est
désormais figée sur le cœur SemVer nu. Le contrat CLI stable, c'est : les codes de
sortie, le schéma JSON (`schema_version` et ses clés), les noms d'options et les
clés de constat — ceux-là ne changent pas sans incrément MAJEUR/MINEUR et note de
changelog. L'abandon d'une version de Python supportée est aussi BREAKING : il n'a lieu que
dans une release étiquetée BREAKING, au moins 6 mois après la fin de vie upstream de
cette version (voir README_TECH, *Politique de support Python*). Un script qui parsait `bob --version` en codant en dur le `v` (ou
`sed 's/^v//'`) doit lire la forme nue à partir de 0.21.0 ; un script qui a besoin
d'une version stable machine doit lire `--format json` (`schema_version`) plutôt
que de gratter la sortie humaine. C'est explicité pour que le dé-`v` soit une
décision ponctuelle et documentée, pas un précédent ouvert pour tripatouiller le
texte de version.

---

## 9. Localisation, explain, et les registres qu'un check touche

Le pattern Snapshot/check (§7) est la moitié d'un nouveau check. L'autre moitié, c'est
le câbler dans chaque registre qui doit s'accorder avec lui. En oublier un fait
échouer une garde ; oublier le compteur fait échouer
`test_v0170_doc_counters_sweep` / `test_v0211_live_count_claims`.

### Clés locale (`bob/locales/{en,fr}.json`)

Chaque chaîne visible par l'opérateur est une clé, et les deux fichiers ont un
**ensemble de clés strictement égal** (`test_i18n.py`) — ajouter une clé à l'un,
l'ajouter à l'autre, ou la garde de parité échoue. Un check nommé `xxx` touche
typiquement trois endroits dans chaque fichier :

- le bloc **header de section** (`"xxx": "TITRE DE SECTION"`),
- le bloc **description de section** (une ligne sous le header),
- un bloc **messages** (`"xxx": { "finding_key": "…", … }`), dont les clés sont les
  suffixes `.key` que le check émet (`xxx.something`).

Un constat WARN/ALERT demande aussi une entrée **explain** (ci-dessous). Le total de
clés est documenté dans SNAPSHOT et épinglé au live — le mettre à jour quand on ajoute des
clés.

Interpoler avec des placeholders `{name}`, jamais des f-strings dans le JSON. Ne pas
mettre une commande spécifique à une distribution (`apt install …`) dans un
*message* : le champ `cmd` du constat porte la commande spécifique à l'hôte, et
`test_v0170_distro_paths.py` rejette un gestionnaire de paquets nommé dans la prose
d'un message (les blocs explain qui nomment la famille sont exemptés).

**Les libellés de services restent en anglais à dessein.** Les 38 libellés
de `services.json` (`Samba (Windows file sharing)`, …) ne sont pas traduits — une
exception délibérée et documentée, pas une dérive.

### Clés `--explain`

Chaque clé de constat WARN ou ALERT doit avoir une entrée `--explain` correspondante
(`test_explain_coverage.py`), avec `title` / `why` / `how` dans les **deux** locales.
Un check INFO-only n'a **pas** besoin d'explain (c'est pourquoi `module_blacklist`,
`dev_privileged` et `package_integrity` n'en ont pas). Les clés explain suivent la
convention de nommage `prefix.name` épinglée par `test_explain_naming_convention.py`
(préfixes connus + comptes). L'ensemble explain est câblé dans `bob/explain.py`
(`_EXPLAIN_GROUPS`), les blocs explain des locales, et `bob/data/bob.bash-completion`
(`_EXPLAIN_KEYS`).

### Références CIS (`bob/data/cis_refs.json`)

Une clé de constat peut porter une référence CIS/benchmark. Les numéros sont
**générés depuis ComplianceAsCode par le nom de la règle**, jamais tapés à la main
(voir DOCTRINE principe 21) ; le breakdown par benchmark est épinglé par
`test_v0163_readme_tech_claims.py`.

### Clés de visibilité (`bob/visibility.py`)

Un constat qui signifie « ceci n'a pas pu être vérifié » (`xxx.unreadable`,
`xxx.unknown`, `xxx.tool_missing`, `xxx.timed_out`) appartient à l'ensemble de
visibilité, pour que le compte « N non vérifiés » soit honnête (DOCTRINE principe 2).
Une section qui *lève* est dégradée en `xxx.unavailable` par la barrière de faute
automatiquement — celle-là n'est pas listée par son nom.

### Mapping de domaine (`bob/domain_scores.py`)

Le préfixe de chaque section mappe vers l'un des **6 domaines de score** via
`_PREFIX_TO_DOMAIN`, et le mapping doit correspondre au **groupe d'affichage** de la
section (`test_v0200`). Un nouveau check ajoute une entrée.

### Enregistrement et complétion

La section est enregistrée dans `runner.py` (`_SECTIONS`, avec son flag `always_on`)
et dispatchée via `_sec` (§7). Ajouter son nom à `bob/data/bob.bash-completion`
(`_SECTIONS`). Une section exclue du run par défaut (comme `package_integrity` sous
`--exhaustive`) reste une section enregistrée et filtrable — elle est gatée à son site
d'appel, pas omise du registre.

### Garde + mutation + compteurs

Enfin : une garde (`tests/test_vXXXX_<check>.py`), sa mutation dans
`tests/mutations.py` (DOCTRINE principe 13), et les compteurs documentés mis à jour
(sections, check modules, `_PREFIX_TO_DOMAIN`, total locale, explain/CIS si touchés,
compte de fichiers tests dans SNAPSHOT). Le sweep donne les valeurs live exactes ; un
nombre coïncident à côté d'un nom non surveillé va dans le `_COINCIDENCES` du sweep.

## 10. Glossaire

Les mots que ce projet emploie pour les parties d'un audit, chacun avec le code
qui le définit. Ils ne sont pas interchangeables : « section » et « check » en
particulier se disent souvent l'un pour l'autre, et une phrase qui les mélange
se trompe en général sur l'un des deux.

| Terme | Sens | Où il vit |
|---|---|---|
| **module de check** | Un fichier sous `bob/checks/` qui collecte un sujet et le juge (le compteur de SNAPSHOT). Un module peut servir plusieurs sections. | `bob/checks/*.py`, `bob/checks/ssh/` |
| **snapshot** | Ce qu'un module a lu sur l'hôte, collecté par `from_system()`, qui ne lève jamais d'exception. Les tests le construisent à la main. | dataclasses `XxxSnapshot` |
| **check** | La fonction pure `check_xxx(snapshot, t)` qui transforme un snapshot en `CheckResult`. Elle ne lit rien sur l'hôte. | fonctions `check_*` |
| **section** | Une étape nommée d'un audit, avec son propre titre à l'écran ; ce que `--check` et `--skip` sélectionnent. Le runner applique le `CheckResult` de chaque section sous ce nom. | `emit_section()`, `engine.apply(…, section=…)` dans `bob/runner.py` |
| **constat** (finding) | Une ligne d'un `CheckResult` : un niveau (OK / INFO / WARN / ALERT), une clé, un message, et au besoin un détail, une commande et une déduction. | `Finding`, `FindingLevel` dans `bob/scoring.py` |
| **clé** | L'identifiant pointé d'un constat, `<préfixe>.<nom>` (`ssh.password_auth`). C'est ce qu'indexent `--explain`, `ignore.yml`, la table CIS et la table des domaines. | chaque argument `key=` |
| **déduction** | Les points qu'un constat retire au score de son domaine. Une INFO n'en porte jamais. | `warn_with_deduction`, `alert_with_deduction`, `add_deduction` |
| **plafond** (cap) | Une borne haute qu'un constat impose au score de son domaine (un UFW inactif, ou l'absence de tout pare-feu actif, maintient *Pare-feu & Réseau* à 3/10) ; le score global est la moyenne des domaines, il n'est donc pas plafonné lui-même. | `CheckResult.set_cap` |
| **clé de visibilité** | Une clé qui dit qu'une section n'a pas pu être lue. Sa présence fait du score un plafond (`≤ N/10`) — inconnu n'est pas propre. | `VISIBILITY_KEYS` dans `bob/visibility.py` |
| **domaine** | L'un des six périmètres scorés — pare-feu & réseau, exposition & services, contrôle d'accès, durcissement système, santé & résilience, outils de détection — chacun noté de 0 à 10 ; une clé y appartient par son préfixe. | `DOMAINS`, `_PREFIX_TO_DOMAIN` dans `bob/domain_scores.py` |
| **groupe** | Le titre à l'écran qui rassemble les sections d'un domaine. Depuis v0.20.0, groupes et domaines sont les mêmes six. | `emit_group()` dans `bob/runner.py` |

---

© 2026 Cédric Clauzel
