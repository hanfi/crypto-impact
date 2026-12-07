# Wiki — Comment fonctionne crypto-impact

`crypto-impact` sépare deux questions : **quelles primitives le projet semble-t-il utiliser ?**
et **lesquelles correspondent à un avis donné ?** La première produit un inventaire réutilisable.
La seconde produit des constats à vérifier, pas un verdict sur la sécurité du service déployé.

```text
Sources du projet + venv facultatif → scan → inventaire CycloneDX dans une enveloppe JSON
Inventaire + avis ou scénario      → impact → rapport + prompt de revue facultatif
```

## 1. Le scan repère les usages dans le code

Le [détecteur Python](../src/crypto_impact/detector.py#L324) lit l’arbre syntaxique des fichiers,
sans les importer ni les exécuter. Il résout les alias d’import dans leur portée, puis compare
les appels et certaines références au [catalogue d’API crypto](../src/crypto_impact/data/detector-catalog.yaml).
Par exemple, après `import hashlib as h`, il reconnaît `h.sha1(...)` comme un appel à SHA-1.
Il conserve le fichier, la ligne et les paramètres qu’il sait lire. Si un paramètre dépend
de la configuration à l’exécution, il reste **non résolu**, même si le code indique un repli.

Avec `--deps`, le scanner lit les métadonnées et les sources d’un **venv déjà installé**.
Il part des imports du projet et suit les dépendances transitives. Si le projet importe `A`
et que `A` importe `B`, une primitive détectée dans `B` est attribuée à `B` et à sa version
installée. `--dep 'B'` filtre les constats de dépendances sans couper le passage par `A`.

Un chemin `python-env:…` pointe vers la preuve dans le paquet installé ; une ligne d’import
dans le projet aide à retrouver comment le paquet y arrive. Le scanner distingue aussi
les modules atteints par les imports statiques de ceux qui sont simplement présents dans
le paquet. **Un module atteint ne signifie pas que la fonction crypto est appelée.**

## 2. L’inventaire sépare les preuves de l’avis

Le détecteur regroupe les observations comparables (algorithme, paramètres, provenance, etc.)
en **actifs cryptographiques** et conserve leurs emplacements. Un actif peut donc représenter
plusieurs lignes de code. Le **CBOM** est cet inventaire au format CycloneDX. `detect` écrit
le CBOM seul ; `scan` l’inclut dans une [enveloppe](scan-envelope.md) avec la révision Git
si disponible, l’état des scanners, les lacunes de couverture et les règles `CODEOWNERS`
si elles existent. `scan` n’utilise que le détecteur intégré par défaut ; les scanners
externes sont optionnels et ne sont pas isolés par un bac à sable.

Une fois l’inventaire enregistré, **un nouvel avis n’exige pas un nouveau scan** tant que
le code et les dépendances analysés n’ont pas changé. `impact` accepte aussi des CBOM
CycloneDX 1.6 ou 1.7 et des certificats X.509 en entrée.

## 3. Le moteur d’impact compare les actifs à l’avis

À l’import, le moteur normalise les actifs et les relie à leurs hypothèses via la
[taxonomie](taxonomy.md) : par exemple, RSA repose sur la difficulté de la factorisation (`IFP`).
L’[avis YAML](advisory-format.md) précise quoi chercher : un algorithme, une famille, une courbe,
une taille de clé, etc. Le [moteur](../src/crypto_impact/impact.py#L221) applique aussi les
exclusions et la politique des hybrides. Par défaut, pour un hybride dont un seul composant
suffit à protéger l’ensemble, affaiblir un seul composant donne un **impact partiel**.

Exemple : l’avis `SCN-SHA1-DEPRECATED` cherche la famille SHA-1. Avec ces sources :

```python
import hashlib as h


def cache_key(data):
    return h.sha1(data).hexdigest()


def digest(opts):
    return h.new(opts.get("alg", "sha1"))
```

- **`affected`** pour `cache_key` : SHA-1 correspond à l’avis. Le rôle de cache, établi
  à la lecture du code, n’a pas la même priorité qu’une signature.
- **`unclassified`** pour `digest` : l’algorithme réel est inconnu. `sha1` est conservé
  comme valeur de repli, pas compté comme un usage de SHA-1 confirmé.
- **`possibly-affected`** dans un autre cas : le moteur connaît RSA, mais ne peut pas
  trancher un avis « moins de 3072 bits » si la taille n’a pas été résolue.

Le rapport Markdown, JSON ou SARIF expose aussi la **couverture**. Des tests ignorés,
un langage non pris en charge ou un scanner en échec limitent les conclusions. L’absence
de lacune signalée n’est pas une garantie d’exhaustivité. `impact` ne fait pas de mise
en correspondance entre des CVE et des versions de paquets.

## 4. La revue décide quoi corriger

`--agent-prompt-out` écrit un second fichier local avec l’avis, les constats et les preuves.
Il distingue notamment les lignes dans une dépendance et les références d’import dans le
projet. Il ne lance aucun agent ni appel réseau. Si tu donnes le prompt à un agent autorisé
à lire le dépôt et le bon venv, la revue doit expliquer **ce qui est utilisé, dans quelles
conditions et avec quelle preuve**, puis recommander de corriger, vérifier ou ne pas prioriser.
Le prompt demande de proposer les modifications et les tests sans les appliquer. Les
permissions de lecture seule sont à régler dans l’agent ; le prompt ne les impose pas.

## Essayer et contribuer

Depuis le dépôt `crypto-impact`, avec un autre projet Python et son venv existant :

```bash
uv sync --locked
mkdir -p out
PROJET=/chemin/vers/projet
uv run crypto-impact scan "$PROJET" --deps "$PROJET/.venv" -o out/inventaire.json
uv run crypto-impact impact SCN-SHA1-DEPRECATED out/inventaire.json \
  -o out/impact-sha1.md --agent-prompt-out out/revue-sha1.md
```

Retire `--deps` si tu veux seulement scanner le code du projet. Garde les sorties hors du
projet scanné et de Git : elles peuvent contenir des chemins et des versions internes.

Pour ajouter une règle, pars du [catalogue](../src/crypto_impact/data/detector-catalog.yaml)
et des [tests du détecteur](../tests/test_detector.py). Les [tests de bout en bout](../tests/test_python_pipeline.py)
vérifient le trajet de la détection au rapport. Le [lot de validation Python](python-holdout-4.md)
montre sur des dépôts publics ce que le scanner retrouve et ce qu’il manque encore.
