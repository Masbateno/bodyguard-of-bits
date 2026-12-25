*[Read in English](BACKLOG.md)* · *[Journal des modifications](CHANGELOG_FR.md)*

# BOB — Backlog

Ce qui est prévu ou en attente, trié par gravité. Chaque ligne est un point du backlog du mainteneur ; son identifiant ne change jamais (les numéros absents sont des points déjà traités : voir le [journal des modifications](CHANGELOG_FR.md)). **Prévu** donne la version visée, ou `pending` quand aucune n'est fixée.

Dernière mise à jour : 25 décembre 2026.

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
| ⚪ EXTERNE | B-016 | Attendre CIS Fedora (brouillon) et le niveau 2 d'Ubuntu 26.04 chez ComplianceAsCode. | pending |
| 🟢 ÉVOLUTION | B-126 | Ajouter nftables et ufw comme outils gérés de `--manage-config` (base de connaissances + édition assistée, fichiers et règles ajout/suppression), avec rollback armé AVANT toute application au ruleset vivant et confirmation d'accès — le filet du durcissement pare-feu sans risque de verrouillage. | CADRÉ en détail avec l'user (23 décembre 2026, les deux KB verrouillées ↓) ; lot 0 FAIT, lot 1 FAIT (formulaire de règles inclus), lot 2 FAIT (ufw surface commandes seules) ; restent lot 3 (apply live unifié nftables+ufw, risque ÉLEVÉ) + lot 4 (finitions). fstab **différé** (même session). |
| 🟢 ÉVOLUTION | B-127 | Étendre la récupération de l'original de [[B-125]] au cache paquet rpm (dnf/libdnf5/zypper) via un extracteur `.rpm`, l'équivalent côté rpm du palier « `.deb` encore en cache apt ». | NON retenu pour l'instant (décidé avec l'user, 23 décembre 2026 ; sorti de B-125 au « on tague » 0.59.0, 25 décembre 2026) — gain faible × coût non nul : |
| ⚫ LONG TERME | B-018 | Passer d'autres modèles de Raspberry Pi sur du vrai matériel. | pending |

Aucun point en 🔴 HAUTE, 🟠 MOYENNE ni 🔵 LIMITE aujourd'hui.

---

© 2026 Cédric Clauzel
