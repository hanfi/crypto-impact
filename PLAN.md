# Plan de développement — `crypto-impact` (nom provisoire)

> Outil de **rayon d'impact cryptographique** : « si tel algorithme ou telle famille mathématique tombe demain, qu'est-ce qui est touché, qui doit agir, et en combien de temps peut-on basculer ? »

---

## 1. Cadrage

### Objectif
Aider une application ou une organisation à **préparer et piloter** sa migration cryptographique (dont PQC), en s'appuyant sur les inventaires existants plutôt qu'en les refaisant.

### Utilisateurs cibles
| Profil | Ce qu'il attend |
|---|---|
| RSSI / responsable sécurité | Exposition par scénario, priorités, avancement |
| Équipes techniques (dev, ops, PKI) | Liste d'actions concrètes, avec preuves et localisation |
| Direction / achats | Calendrier, dépendances fournisseurs, coûts à prévoir |

### Non-objectifs (à tenir)
- Pas de nouveau scanner de code : on **importe** les CBOM (CBOMkit, sonar-cryptography…).
- Pas de « score quantum-safe » ni de certification.
- Pas de détection des faiblesses annoncées (non publiées).
- Aucune action en écriture sur les systèmes analysés (lecture seule).

### Principes non négociables
1. **Lecture seule** sur toutes les sources.
2. **Jamais de clé** : on ne collecte que des métadonnées (algorithme, taille, émetteur, usage, dates).
3. **Chaque fait a une preuve** (source, emplacement, date de collecte) et un **niveau de confiance**.
4. **L'inconnu est explicite** : un système non inspecté apparaît comme « non inspecté », jamais comme « sain ».
5. **Politique versionnée** : la liste des algorithmes acceptés/tolérés/à retirer est un fichier daté, sourcé, modifiable sans toucher au code.
6. **Les données de l'outil sont sensibles** (carte d'attaque) : stockage local chiffrable, pas d'envoi externe par défaut.

---

## 2. Architecture

```
 ┌──────────────┐   ┌──────────────┐   ┌───────────────┐
 │  Collecteurs │──▶│ Normalisation│──▶│  Graphe (DB)  │
 │ CBOM, certs, │   │  → modèle    │   │ actifs, liens,│
 │ TLS, SSH,    │   │   commun     │   │ preuves       │
 │ cloud, IdP,  │   └──────────────┘   └───────┬───────┘
 │ référentiel  │                              │
 │ systèmes     │                              ▼
 └──────────────┘   ┌──────────────┐   ┌───────────────┐   ┌────────────┐
                    │  Politique   │──▶│ Moteur de     │──▶│ Rapports   │
                    │ (YAML daté)  │   │ scénarios +   │   │ JSON, MD,  │
                    └──────────────┘   │ priorisation  │   │ HTML, CBOM │
                    ┌──────────────┐   └───────────────┘   └────────────┘
                    │ Scénarios    │──────────▲
                    │ (YAML)       │
                    └──────────────┘
```

### Modèle de déploiement : collecteur local + plateforme de suivi

```
 Poste admin / CI (identifiants de l'utilisateur)        Plateforme de suivi
 ┌────────────────────────────────────────┐   push    ┌──────────────────────────┐
 │ crypto-impact scan                     │ ───────▶  │ API d'ingestion          │
 │  dépôts, endpoints, GCP (ADC local)    │  HTTPS    │ inventaire + historique  │
 │  → CBOM 1.7 + enveloppe de scan        │  jeton    │ ré-évaluation à chaque   │
 │  → rapport local (mode hors ligne)     │  d'envoi  │ nouvelle annonce         │
 └────────────────────────────────────────┘           │ suivi des corrections    │
                                                      └──────────────────────────┘
```

- **Aucun identifiant git ou cloud ne quitte l'environnement de l'utilisateur** : le collecteur utilise ceux déjà présents (clé SSH, `gh`/`glab`, ADC `gcloud`, secrets de CI).
- **Jeton d'envoi limité** : propre à un périmètre, il permet seulement d'envoyer des résultats, pas de les lire.
- **Ré-évaluation sans nouveau scan** : quand une annonce est publiée, la plateforme la compare au dernier inventaire reçu. Pas besoin de relancer les scanners.
- **Fraîcheur suivie** : chaque source porte la date de sa dernière analyse ; alerte si elle est trop ancienne.
- **Données envoyées minimales** : métadonnées uniquement, jamais de clé ; option pour exclure les extraits de code et masquer les noms d'hôtes.
- **Plateforme auto-hébergeable** (open source) ; une version hébergée éventuelle viendra plus tard.
- Le collecteur reste **utilisable seul** (rapport local), ce qui permet un usage sans plateforme.

### Choix techniques (vérifiés le 5 déc. 2026, voir section 10)
| Sujet | Choix | Raison |
|---|---|---|
| Langage | Python ≥ 3.12 (testé en 3.13) | Décidé |
| Licence du projet | Apache-2.0 | Même licence que l'écosystème CBOMkit / cdxgen |
| CLI | Typer (MIT) | Simple, typé |
| Modèle | Pydantic v2 (MIT) | Validation stricte des entrées importées |
| Stockage | SQLite (tables nœuds/arêtes + requêtes récursives) | Local, zéro infra |
| Lecture / écriture CBOM | **Modèles Pydantic maison** + validation par les schémas JSON officiels CycloneDX 1.6 et 1.7 (`jsonschema`, MIT) | `cyclonedx-python-lib` ne couvre pas les champs crypto 1.7 (`algorithmFamily`, `ellipticCurve`, `tlsGroups`…) |
| Normalisation des noms | Registre officiel `cryptography-defs.json` de CycloneDX + table OID maison | Noms d'algorithmes standardisés ; OID nécessaires pour SLH-DSA |
| Certificats | `cryptography` (Apache-2.0/BSD) + repli sur l'OID | Lit ML-DSA et ML-KEM ; **pas encore SLH-DSA** (v51.0.1) |
| Scanners de code (externes) | cdxgen `--include-crypto`, cbomkit-theia, sonar-cryptography via CBOMkit | Lancés comme programmes séparés ; on importe leur CBOM |
| Sondage TLS | `sslyze` **en processus séparé** (sortie JSON) | Détecte les groupes hybrides ; **licence AGPL-3.0** et impose `cryptography<51` |
| Sondage SSH | `ssh-audit` (MIT) | Phase 2 |
| Rapports | Jinja2 → Markdown / HTML ; JSON ; SARIF ; export CBOM | Lisible humain + exploitable machine et par GitHub/GitLab |
| Tests | pytest + jeu de test généré avec OpenSSL 4.1 (certificats RSA, EC, Ed25519, ML-DSA, SLH-DSA ; serveur TLS hybride) | Reproductible, sans réseau |

---

## 3. Modèle de données

### Nœuds
| Type | Champs principaux |
|---|---|
| `CryptoAsset` | type (`algorithm`, `certificate`, `key-metadata`, `protocol-config`), algorithme, paramètres (taille, courbe, jeu de paramètres), OID, dates de validité |
| `Algorithm` | nom normalisé, primitive (signature, KEM/échange, chiffrement, hachage, MAC), **famille d'hypothèses**, niveau classique, niveau NIST PQ |
| `Usage` | finalité : `confidentiality`, `authentication`, `signature-code`, `signature-firmware`, `pki-root`, `token` |
| `Component` | bibliothèque, service, binaire, endpoint, appliance |
| `System` | application ou service métier, criticité, durée de confidentialité des données (années), exposition (interne/externe) |
| `Owner` | équipe / personne responsable |
| `Vendor` | fournisseur, feuille de route PQC (statut, date, source) |
| `Evidence` | source (collecteur + version), emplacement (fichier:ligne, host:port, ARN…), horodatage, extrait, confiance (`confirmé`, `probable`, `déclaré`) |

### Arêtes
`Component —uses→ CryptoAsset —implements→ Algorithm —relies_on→ Family`
`CryptoAsset —serves→ Usage`
`Component —part_of→ System —owned_by→ Owner`
`Component —provided_by→ Vendor`
`tout —evidenced_by→ Evidence`

### Familles d'hypothèses (taxonomie initiale)
| Code | Famille | Exemples |
|---|---|---|
| `IFP` | Factorisation | RSA |
| `DLP-FF` | Log discret (corps finis) | DH, DSA |
| `ECDLP` | Log discret (courbes elliptiques) | ECDH, ECDSA, Ed25519, X25519 |
| `LAT-STRUCT` | Réseaux structurés (Module-LWE/SIS) | ML-KEM, ML-DSA |
| `LAT-UNSTRUCT` | Réseaux non structurés | FrodoKEM |
| `HASH` | Fonctions de hachage | SLH-DSA, LMS, XMSS |
| `CODE` | Codes correcteurs | HQC, Classic McEliece |
| `SYM` | Symétrique | AES, ChaCha20 |
| `HYBRID(a,b)` | Combinaison | X25519+ML-KEM-768 → tombe seulement si **a et b** tombent |

> Le traitement des hybrides est un point clé : un mode hybride n'est affecté que si **toutes** ses familles le sont.

### Correspondance CycloneDX
Import/export via `cryptoProperties` (`assetType`, `algorithmProperties.primitive`, `parameterSetIdentifier`, `curve`, `nistQuantumSecurityLevel`, `certificateProperties`, `protocolProperties.cipherSuites`, `oid`). La famille d'hypothèses, l'usage, le propriétaire et le système sont des **extensions** (propriétés CycloneDX `properties` avec un espace de noms dédié). Mapping exact à valider contre la spec 1.6/1.7 en phase 0.

---

## 4. Politique et scénarios

### Politique (exemple)
```yaml
version: 2026-12-05
sources:
  - "NIST FIPS 203/204/205"
  - "CNSA 2.0 FAQ (NSA)"
rules:
  - match: { family: IFP }
    status: retire
    deadline: 2030-12-31
  - match: { algorithm: SHA-1, usage: signature-* }
    status: forbidden
  - match: { family: LAT-STRUCT }
    status: accepted
    note: "Préférer l'hybride pendant la transition"
```

### Annonce / scénario
Une annonce réelle et un scénario d'exercice utilisent **le même format** (spécification : `docs/advisory-format.md`). Deux types :
- `algorithmic` : une famille, un algorithme ou un jeu de paramètres est affaibli ;
- `implementation` : une version de bibliothèque est vulnérable (phase 4).

Scénarios livrés par défaut : `classical-pk-break`, `ecdlp-break`, `structured-lattice-weakened`, `sha1-deprecated`.

### Priorisation (critères explicites, pondérations modifiables)
| Critère | Valeurs |
|---|---|
| Affecté par le scénario | oui / non / inconnu |
| Usage | signature racine/firmware > signature code/token > confidentialité > autre |
| Durée de confidentialité des données | années (rétroactivité) |
| Exposition | externe > partenaire > interne |
| Difficulté de bascule | config / mise à jour / refonte / matériel / dépend d'un fournisseur |
| Criticité du système | 1–4 |

Le rapport affiche **le détail des critères** pour chaque action, jamais un score seul.

---

## 5. Phases

Hypothèse : 1 à 2 développeurs. Durées indicatives.

**Principe :** l'utilisateur fournit des sources (dépôts, endpoints, projets GCP) ; quand une faiblesse est annoncée, il la décrit dans un **fichier d'annonce** et l'outil indique **où intervenir et qui doit le faire**.

### Phase 0 — Fondations
- Squelette du projet, CI (lint, tests), licence Apache-2.0.
- Schémas CycloneDX 1.6 / 1.7 embarqués + validation.
- **Taxonomie** : familles d'hypothèses ; correspondance `algorithmFamily` CycloneDX, OID, groupes TLS et schémas de signature TLS → famille (y compris cas ambigus et hybrides).
- **Format d'annonce v0** (YAML + schéma JSON) et exemples.
- **Format d'enveloppe de scan v0** : métadonnées (périmètre, sources, versions des scanners, couverture, date) autour du CBOM, pour l'envoi vers la plateforme.
- Jeu de test : certificats générés (RSA, RSA-PSS, EC, Ed25519, Ed448, ML-DSA, SLH-DSA), CBOM d'exemple 1.6 et 1.7.
- CLI : `validate-advisory`, `validate-cbom`, `classify`.

**Fin de phase :** tests verts en CI ; chaque certificat et chaque CBOM du jeu de test est classé dans la bonne famille.

**Statut (5 déc. 2026) : terminée en local.** 145 tests verts sous Python 3.12, 3.13 et 3.14 ; lint et formatage propres ; workflow CI écrit, pas encore exécuté sur GitHub (dépôt non publié). Livrables :
- `src/crypto_impact/` : expressions (`expr.py`), taxonomie (`taxonomy.py` + `data/taxonomy.yaml` : 8 familles, 104 familles CycloneDX, 76 OID), import CBOM (`cbom.py`), import de certificats (`certs.py`), annonces (`advisory.py`), enveloppe (`envelope.py`), CLI (`cli.py`) ;
- 4 scénarios fournis, schémas JSON dans `schemas/`, documentation dans `docs/` ;
- jeu de test : 13 certificats (dont ML-DSA, SLH-DSA), 5 exemples CycloneDX officiels, 1 CBOM d'application, annonces valides et invalides, enveloppe d'exemple.

Constats en chemin : les exemples CBOM officiels contiennent deux OID incohérents et une référence cassée, tous détectés ; `cryptography` ne lit pas encore les clés SLH-DSA, d'où la classification par OID.

### Phase 1 — Collecteur local : dépôts (MVP)
- S'exécute sur le poste d'un admin ou en CI, avec les accès git déjà présents.
- Entrée : liste de dépôts GitHub / GitLab ou chemins locaux ; clone superficiel en lecture seule.
- Lancement des scanners externes : cdxgen `--include-crypto`, cbomkit-theia `dir` ; sonar-cryptography en option.
- Import et fusion des CBOM 1.6 / 1.7 ; dédoublonnage entre scanners.
- Propriétaires depuis `CODEOWNERS`.
- Stockage SQLite (graphe) ; comparaison annonce ↔ inventaire (hybrides inclus).
- Rapports : Markdown, JSON, **SARIF** (affichage natif GitHub / GitLab) ; zone « non inspecté » (langages non couverts, erreurs de scan).
- Différence entre deux analyses.

**Fin de phase :** sur 3–5 dépôts publics de langages différents, une annonce « ECDSA affaibli » produit la liste correcte des fichiers et lignes, avec propriétaires.

### Phase 2 — Plateforme de suivi
- API d'ingestion (enveloppe de scan + CBOM), jetons d'envoi par périmètre, envois idempotents.
- Stockage de l'inventaire et de son historique (PostgreSQL).
- Publication d'annonces → ré-évaluation automatique sur le dernier inventaire de chaque périmètre.
- Suivi des constats : ouvert → en cours → corrigé (confirmé par un scan suivant) / risque accepté.
- Interface minimale : vue par annonce, par périmètre, par propriétaire ; fraîcheur des sources.
- Commande `crypto-impact push` dans le collecteur.

**Fin de phase :** un scan poussé depuis la CI, puis une nouvelle annonce publiée, fait apparaître les constats sans nouveau scan ; un correctif poussé ensuite les ferme.

### Phase 3 — Collecteur local : endpoints
- Entrée : liste explicite d'URL / `hôte:port` (liste blanche obligatoire, débit limité).
- TLS via `sslyze` en processus séparé : versions, suites, groupes (dont hybrides), schémas de signature, chaîne de certificats.
- SSH via `ssh-audit`.
- Même comparaison avec les annonces ; rapport HTML.

**Fin de phase :** jeu de test local (serveurs OpenSSL classique, hybride, PQC) correctement classé.

### Phase 4 — Collecteur local : GCP
- Utilise les identifiants déjà présents sur le poste ou en CI (ADC `gcloud`, fédération d'identité en CI) ; rien n'est transmis à la plateforme.
- Sources à confirmer : certificats (Certificate Manager, certificats SSL des load balancers), clés Cloud KMS (algorithme), politiques SSL des load balancers.
- Propriétaires depuis les labels.

**Fin de phase :** sur un projet GCP de test, les ressources touchées par une annonce sont listées avec leur identifiant.

### Phase 5 — Failles d'implémentation et intégration continue
- Annonces de type `implementation` : comparaison avec le SBOM (versions de bibliothèques), import OSV / GHSA.
- GitHub Action et modèle GitLab CI : analyse à chaque build, échec si une règle `forbidden` est introduite.
- Détection des couplages rigides et **assistant de migration** (proposition de pull request, jamais fusionnée automatiquement).

### Phase 6 — Banc de validation (optionnel)
- Environnement de test hybride/PQC (OpenSSL 3.5, Open Quantum Safe) : compatibilité client/serveur, taille des certificats et jetons, latence de poignée de main, limites des intermédiaires (proxy, WAF).
- Résultats rattachés au graphe (« bascule testée : oui/non »).

---

## 6. Qualité et sécurité

- **Tests** : unitaires (normalisation, politique, scénarios, hybrides), bout en bout sur le corpus, tests de non-régression des rapports.
- **Faux positifs / négatifs** : mesurés sur le corpus à chaque version ; tout résultat porte son niveau de confiance.
- **Sécurité de l'outil** : aucune clé stockée ; base locale chiffrable ; liste d'hôtes autorisés obligatoire pour tout sondage réseau ; journaux sans secrets ; dépendances épinglées et SBOM de l'outil lui-même.
- **Documentation** : guide de démarrage, format des fichiers politique/scénario/référentiel, limites connues.

---

## 7. Risques

| Risque | Parade |
|---|---|
| Inventaire incomplet → fausse assurance | Zone « non inspecté » obligatoire dans chaque rapport ; couverture affichée |
| Référentiel systèmes/propriétaires absent chez le client | Import CSV simple ; inférence par tags cloud ; saisie progressive |
| Taxonomie des familles contestée ou évolutive | Taxonomie en fichier versionné, pas dans le code |
| Concurrence d'outils commerciaux | Rester sur la couche impact/priorisation et l'ouverture (formats standards) |
| Sondage réseau perçu comme intrusif | Lecture seule, liste blanche, débit limité, mode « import de résultats » sans sondage |

---

## 8. Indicateurs de réussite

- Temps pour répondre à « qu'est-ce qui est touché si X tombe ? » : de plusieurs semaines → **moins d'une heure** sur un périmètre inventorié.
- Part des actifs avec propriétaire identifié.
- Part du périmètre inspecté (couverture).
- Nombre d'actions de migration terminées entre deux collectes.
- Retour d'au moins un responsable sécurité pilote à la fin des phases 2 et 3.

---

## 9. Décisions

| Sujet | Décision |
|---|---|
| Objectif | Projet open source |
| Cible de la première version | Applications (dépôts de code) |
| Ressources | Développement par Claude |
| Langage | Python |
| Licence | Apache-2.0 (proposé) |
| Premier fournisseur cloud | GCP (proposé par l'utilisateur) |
| Pilote | À définir |

---

## 10. Vérifications techniques (5 déc. 2026)

| Point vérifié | Résultat | Conséquence |
|---|---|---|
| Spécification CycloneDX | 1.7 est la dernière version (oct. 2025). Elle ajoute `algorithmFamily` (≈100 valeurs), `ellipticCurve`, `tlsGroups`, `tlsSignatureSchemes`, empreintes et dates de certificat | Accepter 1.6 et 1.7 en entrée ; exporter en 1.7 |
| `algorithmFamily` | Désigne une famille d'**algorithmes** (RSASSA-PSS, ML-DSA…), pas une famille d'**hypothèses mathématiques** | La taxonomie d'hypothèses reste une extension : table `algorithmFamily → hypothèse` |
| `cyclonedx-python-lib` 11.14 | Sérialise en 1.7, mais ses modèles crypto ne gèrent que les champs 1.6 | Modèles maison ; contribution possible en amont |
| `cryptography` 51.0.1 | Lit les certificats ML-DSA et les clés ML-KEM ; échoue sur les clés SLH-DSA | Repli sur l'OID de signature |
| sonar-cryptography | Java (JCA, BouncyCastle), Python (pyca), Go ; C# en cours. **Nécessite un serveur SonarQube.** Sortie CBOM 1.6 | Ne pas en faire la seule source ; passer par CBOMkit ou le rendre optionnel |
| cbomkit-theia | Go, Apache-2.0. Analyse dossiers et images : certificats, clés, secrets, `java.security`, configuration OpenSSL. Sortie CBOM 1.6 | Complète l'analyse de code (configuration, images) |
| cdxgen `--include-crypto` | Apache-2.0, CLI autonome. Code, certificats, keystores, secrets TLS Kubernetes | Couverture de langages plus large que sonar-cryptography |
| CBOMkit | Service (interface, API, base) : analyse de dépôts Git, conformité via OPA/Rego, GitHub Action. **Pas** de lien vers systèmes/propriétaires, ni de scénarios ou de priorisation | Confirme l'espace libre pour notre couche |
| sslyze 7.0 | AGPL-3.0 ; `--supported_groups` détecte `X25519MLKEM768` (testé en local) ; impose `cryptography<51` | Lancer en processus séparé |
| OpenSSL local 4.1 | ML-KEM, ML-DSA, SLH-DSA, groupes hybrides (`X25519MLKEM768`, `SecP256r1MLKEM768`…) | Tout le jeu de test se génère en local |
| Projets similaires | QuantumSeal (Rust, MIT, ~50 étoiles) ; ECDAT, CRYPTONEX, QScout (récents, ~0 étoile). Inventaire + priorisation, sans requête par scénario | Pas de concurrent installé sur l'angle « rayon d'impact » |
