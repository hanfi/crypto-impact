# Wiki — crypto-impact

**À quoi ça sert ?** Quand un algorithme ou une hypothèse cryptographique est affaibli,
`crypto-impact` indique où regarder dans le code et les dépendances Python. Le rapport
oriente la revue : il ne prouve ni une vulnérabilité en production ni l’absence de risque.

- [Scanner un projet Python](#scanner-un-projet-python)
- [Trier les résultats](#trier-les-résultats)
- [Contribuer](#contribuer)

## Scanner un projet Python

Depuis le dépôt `crypto-impact`, remplace `/chemin/vers/projet` par le projet à analyser.
Les sorties restent dans `out/`, hors du projet scanné et ignorées par Git dans ce dépôt.

```bash
uv sync --locked
mkdir -p out
PROJET=/chemin/vers/projet
uv run crypto-impact scan "$PROJET" --deps "$PROJET/.venv" -o out/inventaire.json
uv run crypto-impact impact SCN-SHA1-DEPRECATED out/inventaire.json \
  -o out/impact-sha1.md --agent-prompt-out out/revue-sha1.md
```

`--deps` lit un environnement **déjà installé** : indique son chemin réel, ou retire
l’option si tu veux analyser seulement les sources du projet. Par défaut, `scan` utilise
le détecteur intégré et n’exécute pas le code analysé. `crypto-impact scenarios` liste les
scénarios disponibles. Pour une autre annonce, consulte le [format des avis](advisory-format.md).
Le moteur évalue des avis **algorithmiques**, pas des CVE selon la version d’un paquet.

## Trier les résultats

| Ce que tu vois | Ce que tu vérifies |
|---|---|
| `affected` | L’actif correspond aux critères de l’avis. Vérifie son rôle : un SHA-1 utilisé pour un cache n’a pas le même impact qu’un SHA-1 utilisé pour une signature. |
| `possibly-affected` ou `unclassified` | Cherche le paramètre, l’algorithme ou la configuration manquante. Une valeur de repli n’est pas nécessairement celle utilisée en production. |
| `hybrid-partially-affected` | Un composant est concerné. Vérifie la composition et la politique de migration avant de conclure sur l’ensemble. |
| `python-env:…` et un import dans le projet | Le premier chemin pointe dans l’environnement installé ; le second aide à retrouver comment le paquet est importé. Ni l’un ni l’autre ne prouve que l’opération s’exécute. |

Lis aussi la section **Coverage** : fichiers ignorés, langages non couverts ou erreurs de
scan changent ce que tu peux conclure. Même si aucune lacune n’est signalée, l’inventaire
n’est pas exhaustif.

Pour une revue assistée, ouvre le projet scanné dans ton agent de coding et donne-lui le
prompt avec un accès en lecture seule au bon venv. Il lui demande de citer les preuves,
de classer les constats en **corriger**, **vérifier** ou **ne pas prioriser**, et de proposer
les changements sans les appliquer. `impact` ne lance pas d’agent et ne transmet rien ;
relis le prompt avant de le partager, car il peut contenir des chemins et versions internes.

## Contribuer

Le parcours des données : **[collecte](../src/crypto_impact/collector.py)** →
**[enveloppe et inventaire CycloneDX](scan-envelope.md)** →
**[évaluation de l’avis](../src/crypto_impact/impact.py)** →
**[rapports](../src/crypto_impact/report.py)**. La [taxonomie](taxonomy.md) explique le lien
entre primitives, hypothèses et compositions hybrides.

- **Ajouter une API crypto** : partir du [catalogue](../src/crypto_impact/data/detector-catalog.yaml)
  et des [tests du détecteur](../tests/test_detector.py). Tester aussi un paramètre dynamique
  lorsqu’il ne peut pas être résolu statiquement.
- **Vérifier un changement de bout en bout** : utiliser les [tests de la chaîne Python](../tests/test_python_pipeline.py)
  et lancer `uv run pytest` et `uv run ruff check`.
- **Connaître les limites mesurées** : lire le [dernier lot de validation Python](python-holdout-4.md)
  et le [plan du projet](../PLAN.md).
