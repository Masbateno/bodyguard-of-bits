*[Read in English](BACKLOG.md)* · *[Journal des modifications](CHANGELOG_FR.md)*

# BOB — Backlog

Ce qui est prévu ou en attente, trié par gravité. Chaque ligne est un point du backlog du mainteneur ; son identifiant ne change jamais (les numéros absents sont des points déjà traités : voir le [journal des modifications](CHANGELOG_FR.md)). **Prévu** donne la version visée, ou `pending` quand aucune n'est fixée.

Dernière mise à jour : 22 décembre 2026.

## Gravité

| Gravité | Ce que ça veut dire |
|---|---|
| 🔴 HAUTE | BOB peut donner un score faux : des points retirés ou accordés à tort. |
| 🟠 MOYENNE | BOB peut affirmer une chose fausse ou trop rassurante, sans point en jeu. |
| 🟡 BASSE | Texte imprécis, présentation, robustesse : le verdict reste juste. |
| 🔵 LIMITE | Ce que BOB ne lit pas, et le dit (le score devient un plafond). |
| ⚪ EXTERNE | Attend quelqu'un d'autre. |
| 🟢 ÉVOLUTION | Demandée ou à décider : pas un défaut du verdict actuel. |
| ⚫ LONG TERME | Utile, sans échéance. |

## Points ouverts

| Gravité | ID | Description | Prévu |
|---|---|---|---|
| 🟡 BASSE | B-026 | Test de la CI qui échoue exprès quand une image arrive en fin de support (prochaine échéance : 1er mai 2027). | pending |
| 🟡 BASSE | B-120 | Supprimer une clé d'hôte SSH : si un unlink échoue en milieu de groupe, l'état peut rester partiel (récupérable via la copie gardée d'abord) et l'éviction d'une ancienne copie n'est pas journalisée sur ce chemin d'échec. | pending |
| 🟡 BASSE | B-121 | Des clés de locale composées à l'exécution (ex. `ssh_keys_ui.allowed_<état>`) ne sont pas vérifiées feuille par feuille ; la parité stricte et les préfixes dynamiques couvrent le cas courant. | pending |
| 🟡 BASSE | B-122 | La lecture du plus ancien enregistrement journald passe par un sous-processus sans délai maximal (blocage théorique). | pending |
| 🟡 BASSE | B-123 | Un test d'écran demande une touche de plus sous un interpréteur Python local récent ; vert en intégration continue. | pending |
| ⚪ EXTERNE | B-016 | Attendre CIS Fedora (brouillon) et le niveau 2 d'Ubuntu 26.04 chez ComplianceAsCode. | pending |
| ⚫ LONG TERME | B-018 | Passer d'autres modèles de Raspberry Pi sur du vrai matériel. | pending |

Aucun point en 🔴 HAUTE, 🟠 MOYENNE ni 🔵 LIMITE aujourd'hui.

---

© 2026 Cédric Clauzel
