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
- Pas de scanner de code généraliste : le détecteur intégré se limite à un **catalogue d'API crypto** (appels résolus par les imports, lecture seule, jamais de build) ; les CBOM des autres outils (cdxgen, CBOMkit, sonar-cryptography…) restent importés et fusionnés.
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

**Statut (5 déc. 2026) : terminée.** 145 tests verts sous Python 3.12, 3.13 et 3.14, en local et en CI GitHub (run 47567492337) ; lint et formatage propres. Livrables :
- `src/crypto_impact/` : expressions (`expr.py`), taxonomie (`taxonomy.py` + `data/taxonomy.yaml` : 8 familles, 104 familles CycloneDX, 76 OID), import CBOM (`cbom.py`), import de certificats (`certs.py`), annonces (`advisory.py`), enveloppe (`envelope.py`), CLI (`cli.py`) ;
- 4 scénarios fournis, schémas JSON dans `schemas/`, documentation dans `docs/` ;
- jeu de test : 13 certificats (dont ML-DSA, SLH-DSA), 5 exemples CycloneDX officiels, 1 CBOM d'application, annonces valides et invalides, enveloppe d'exemple.

Constats en chemin : les exemples CBOM officiels contiennent deux OID incohérents et une référence cassée, tous détectés ; `cryptography` ne lit pas encore les clés SLH-DSA, d'où la classification par OID.

### Phase 1 — Collecteur local : dépôts (MVP)
- S'exécute sur le poste d'un admin ou en CI, avec les accès git déjà présents.
- Entrée : liste de dépôts GitHub / GitLab ou chemins locaux ; clone superficiel en lecture seule.
- Détecteur intégré (appels d'API crypto dans le code, Python / Go / Java) ; scanners externes : cdxgen `--include-crypto`, cbomkit-theia `dir` (clés, certificats) ; sonar-cryptography en option.
- Import et fusion des CBOM 1.6 / 1.7 ; dédoublonnage entre scanners.
- Propriétaires depuis `CODEOWNERS`.
- Stockage SQLite (graphe) ; comparaison annonce ↔ inventaire (hybrides inclus).
- Rapports : Markdown, JSON, **SARIF** (affichage natif GitHub / GitLab) ; zone « non inspecté » (langages non couverts, erreurs de scan).
- Différence entre deux analyses.

**Fin de phase :** sur 3–5 dépôts publics de langages différents, une annonce « ECDSA affaibli » produit la liste correcte des fichiers et lignes, avec propriétaires.

**Statut (6 déc. 2026) : en cours.** 228 tests verts. Fait :
- **détecteur intégré** (`detector.py`, catalogue `data/detector-catalog.yaml`, commande `crypto-impact detect`, scanner `detector` du collecteur) : Python par `ast`, Go et Java par tree-sitter (grammaires en wheels, aucun outil externe) ; appels résolus par les imports (alias, `from … import`, imports Java `*`), arguments lus s'ils sont littéraux ou constantes du fichier ; un paramètre non résolu (taille de clé, courbe, nom JCA) est signalé comme tel, l'actif est gardé ; références sans appel (`digestmod=hashlib.sha256`, `crypto.SHA256`, `x509.ECDSAWithSHA256`) ; fichiers de test ignorés par défaut ; langages non lus (JS/TS, C#, Rust…) comptés en « non inspecté » ; sortie CBOM 1.7 classée par la propriété `crypto-impact:algorithm` ;
- **Python approfondi** (6 déc.) :
  - catalogue : types de clés (`isinstance(k, rsa.RSAPublicKey)`, annotations), clés chargées depuis des fichiers (algorithme non visible, donc « non classé »), PyNaCl, python-ecdsa, python-rsa, pyOpenSSL, bcrypt, passlib (`CryptContext(schemes=[…])`), PyJWT, python-jose, josepy, paramiko, PyCryptodome complété (`Cryptodome` est un alias de `Crypto`) ;
  - noms JOSE par table (`"ES256"` → ECDSA P-256) et listes (`algorithms=["RS256", "HS256"]`, une détection par entrée) ;
  - valeurs : constantes de fonction (une seule affectation), de classe (`self.KEY_SIZE`), de module ; une variable locale masque la constante de même nom ; valeur réglée à l'exécution affichée avec son défaut sans être tenue pour sûre (`def f(key_size=2048)`, `opts.get("hash_type", "md5")`, `getattr(hashlib, …)`) ;
  - fournisseurs déclarés dans le catalogue (`cryptography`, PyNaCl, PyCryptodome…) : avec `--deps`, leur code n'est pas relu, leur version est listée ; les autres bibliothèques (PyJWT, paramiko…) sont relues et leur API est aussi détectée chez l'appelant ;
- **dépendances** (`--deps`, `dependencies.py`) : lecture d'un environnement Python que l'utilisateur a installé lui-même (venv ou `site-packages`), sans rien installer ni exécuter ; paquets atteints depuis les imports du projet, directement ou par d'autres paquets (`--dep` pour restreindre) ; bibliothèque standard, bibliothèques modélisées par le catalogue (`cryptography`…) et copie installée du projet non relues ; chaque constat porte le paquet, sa version, la chaîne d'arrivée (`pydantic > email-validator > dnspython`) et les lignes d'import du projet (propriétaires CODEOWNERS) ; **atteint ou non** : graphe des modules (imports relatifs compris, `__init__` des paquets parents) depuis les imports du projet, le code présent dans un paquet mais qu'aucun import statique n'atteint est rapporté « ailleurs dans le paquet » ; section « By dependency » du rapport ; SARIF limité aux lignes d'import. Essai réel : sigstore-python, 22 dépendances lues en 3,5 s ; PyJWT et securesystemslib atteints, le DNSSEC de dnspython (tiré par email-validator) « ailleurs ». Limites : atteint = module chargé, pas fonction appelée ; imports dynamiques non suivis. Maven, Gradle et Go reconnus et refusés en attendant (voir `AMELIORATIONS.md`) ;
- `crypto-impact scan` (`collector.py`) : clone superficiel (sans hooks, sans sous-modules, URL avec identifiants refusée) ou dossier local ; cdxgen et cbomkit-theia lancés en processus séparés, hors de l'arborescence analysée, cdxgen avec `--no-install-deps` ; sorties validées contre le schéma CycloneDX ; fusion avec références préfixées par scanner ; clés et extraits de code retirés ; chemins rendus relatifs ; scanner absent, en échec ou hors délai → « non inspecté » ;
- `CODEOWNERS` (`owners.py`, syntaxe GitHub/GitLab, la dernière règle gagne), règles transmises dans l'enveloppe (champ `codeowners`) ;
- `crypto-impact impact` (`impact.py`, `report.py`) : annonce ou scénario × enveloppes / CBOM / certificats ; hybrides, `one_of`, exclusions, taille de clé, courbes (alias P-256 = secp256r1), groupes TLS ; rapports Markdown, JSON, SARIF ; `--fail-on` pour la CI ; actifs non classés dans une section à part, jamais « sains ».

**Durcissement Python (7 déc. 2026)** : les alias d'import respectent les portées lexicales ;
les défauts d'exécution restent des indices distincts des valeurs résolues après l'aller-retour
CBOM ; `--dep` filtre les constats sans couper les chaînes d'imports transitives. Le chemin
statique observé ne prouve ni le chargement du module ni l'appel d'une fonction. `scan` utilise
le détecteur intégré par défaut ; les scanners externes doivent être sélectionnés explicitement.
`impact` refuse les avis d'implémentation non pris en charge et les avis retirés. La couverture
est visible dans les trois formats et `--require-coverage` renvoie 4 si elle est incomplète
ou inconnue, indépendamment de `--fail-on`.

Essai de régression sur le même checkout sigstore-python (`c98a5c4`) et son venv existant :
le scénario de rupture des clés publiques classiques donne 45 constats groupés `affected`,
dont 8 dans le projet, 25 dans des modules atteints statiquement et 12 ailleurs dans dnspython.
Avec `--dep pyjwt`, les 8 constats du projet et les 13 de PyJWT restent. Aucune attribution
CODEOWNERS : le fichier de ce checkout ne contient pas de règle avec motif et propriétaire.
Ce n'est ni un nouveau lot indépendant ni une mesure de couverture réelle à l'exécution.

**Quatrième lot Python indépendant (7 déc. 2026)** : [protocole, référence et résultats](docs/python-holdout-4.md).
Sur 20 fichiers de cinq dépôts neufs, le détecteur localise 39 des 55 emplacements annotés
contre 3 pour Sonar Cryptography 1.6.1. Quatre concordances du détecteur identifient le type ou
le chargement d'une clé plutôt que l'opération attendue. Le venv rend visibles Paramiko
sous Fabric et dnspython sous FastAPI via email-validator, sans prouver leur usage à
l'exécution. Le triage SHA-1 local confirme que les sites sont repérables, mais il faut
encore distinguer leurs rôles et tester l'attribution avec une équipe propriétaire.

Reste : qualifier les preuves Python par opération et améliorer le triage et la provenance.
SQLite, différence entre deux analyses et plusieurs dépôts par commande sont différés.

**Constat bloquant pour le critère de fin de phase** (essai sur golang-jwt, node-jsonwebtoken, java-jwt, pyjwt avec cdxgen 12.9.3 et cbomkit-theia) : aucun des deux scanners, dans cette configuration, ne détecte l'**usage d'algorithmes dans le code source**. Ils trouvent les fichiers de clés et de certificats, et des secrets (jetons JWT de test). Le code ECDSA de ces bibliothèques n'apparaît pas. cdxgen a besoin du moteur `atom` (JDK requis) pour analyser le code JS/Java ; sonar-cryptography demande un serveur SonarQube. **Levé par le détecteur intégré** (section 9), mesures ci-dessous.

Comparaison sur des applications réelles (vérité terrain : fichiers hors tests appelant directement une API crypto, repérés par motifs ; voir `AMELIORATIONS.md`) :
| Application | Langage | Fichiers crypto | sonar-cryptography 1.6.1 | Détecteur intégré |
|---|---|---|---|---|
| smallstep/certificates | Go | 14 | 13 (92 %), 23 s | **14 (100 %)**, 0,4 s |
| signalapp/Signal-Server | Java, sans build | 24 | 22 (91 %), 220 s | **24 (100 %)**, 0,6 s |
| certbot/certbot | Python | 8 | 1 (12 %), 17 s | **8 (100 %)**, 0,4 s |
| mitmproxy/mitmproxy | Python | 6 | 0, 23 s | **6 (100 %)**, 0,6 s |
| projet de référence | Java / Python / Go | 5 / 5 / 4 | 5 / 5 / 2 | 5 / 5 / 4 |

**Contre-essai sur 8 dépôts jamais vus** (6 déc. 2026, catalogue non retouché entre les deux essais). Deux vérités terrain : A, mêmes motifs d'appel qu'au-dessus ; B, **indépendante du catalogue**, fichiers qui importent un module crypto porteur d'algorithme (BouncyCastle, PyNaCl, `x/crypto/*` compris). Tests, exemples, docs et dépendances embarquées exclus.
| Dépôt | Langage | sonar-cryptography A · B | cdxgen + theia A · B | Détecteur A · B | Durée sonar / détecteur |
|---|---|---|---|---|---|
| FiloSottile/age | Go | 3/5 · 3/13 | 0 · 0 | **5/5 · 8/13** | 12 s / 0,6 s |
| cloudflare/cfssl | Go | 15/22 · 15/35 | 0 · 0 | **21/22 · 26/35** | 15 s / 0,6 s |
| go-acme/lego | Go | 15/21 · 15/26 | 0 · 0 | **21/21 · 21/26** | 35 s / 1,4 s |
| paramiko | Python | 3/8 · 3/15 | 0 · 0 | **7/8 · 13/15** | 11 s / 0,5 s |
| sigstore-python | Python | 1/8 · 1/15 | 0 · 0 | **8/8 · 10/15** | 11 s / 0,4 s |
| Netflix/lemur | Python | 1/8 · 3/14 | 0 · 0 | **6/8 · 9/14** | 16 s / 0,6 s |
| spring-security | Java | 23/32 · 23/54 | 1/32 · 1/54 | **32/32 · 32/54** | 699 s / 2,1 s |
| apache/tomcat | Java | **échec** (débordement de pile de l'analyseur Java, même avec `-Xss64m`) | 0 · 0 | **7/7 · 7/12** | — / 2,9 s |

- sonar-cryptography ne trouve **aucun fichier** que le détecteur manque, sur aucun dépôt.
- Manques réels en A : 1 (`paramiko/ed25519key.py`, PyNaCl). Les 3 autres sont des faux positifs des motifs (classe `Cipher` d'un modèle de base de données, commentaires).
- Manques en B (58 fichiers), examinés un par un : la plupart ne choisissent aucun algorithme (`hmac.Equal`, `MessageDigest.isEqual`, `serialization.Encoding`, `cryptobyte`, constantes OCSP) ; ensuite le code qui manipule des clés d'un type donné sans les créer (`case *rsa.PrivateKey:`, `isinstance(k, rsa.RSAPublicKey)`, `RSAPublicKey` passé à Nimbus JOSE) ; enfin des trous du catalogue : BouncyCastle (6 fichiers de spring-security), PyNaCl, `hmac.HMAC`, `x/crypto/ssh`, `ocsp.CreateResponse`. Liste dans `AMELIORATIONS.md`.
- Précision : 40 détections tirées au hasard, 40 justes (dont 6 vérifications ou listes d'algorithmes acceptés, pertinentes pour l'impact).
- Règle pour la suite : un ajout au catalogue fait d'après ces dépôts se mesure sur un **troisième** lot jamais vu.

**Troisième lot, Python seul** (6 déc. 2026), mesuré avec le catalogue enrichi d'après le deuxième lot, avant toute retouche :
| Dépôt | Fichiers B | sonar-cryptography A · B | Détecteur A · B | Durée sonar / détecteur |
|---|---|---|---|---|
| pallets/itsdangerous | 1 | aucun actif (« No cryptography assets were detected ») | **1/1 · 1/1** | 7 s / 0,5 s |
| magic-wormhole | 5 | 1/3 · 1/5 | **3/3 · 5/5** | 13 s / 0,6 s |
| keylime | 24 | 1/20 · 1/24 | **14/20 · 18/24** | 17 s / 1,5 s |
| django | 11 | aucun actif | **3/3 · 11/11** | 46 s / 4,7 s |
| ansible | 18 | 1/15 · 1/18 | **13/15 · 17/18** | 38 s / 4,0 s |
| saltstack/salt | 47 | 5/35 · 5/47 | **34/35 · 37/47** | 67 s / 13 s |

- Les manques en A (10) sont tous des faux positifs des motifs (module `algorithms` de keylime, dictionnaire `algorithms.get` de salt, chaîne de commande shell d'ansible) : 100 % des vrais appels directs trouvés.
- Manques réels en B : `getattr(hashlib, opts.get("hash_type", "md5"))`, algorithme lu dans la configuration (7 fichiers de salt, 1 de keylime). Ajouté ensuite (algorithme « réglé à l'exécution », défaut affiché) : salt 47/47, ansible 18/18, keylime 19/24, ces chiffres-là n'étant plus indépendants. Ce qui reste ne choisit aucun algorithme (`serialization.Encoding`, `hmac.compare_digest`, imports de types).
- sonar-cryptography ne trouve aucun fichier que le détecteur manque.

Fichiers signalés hors de la vérité terrain (4) : tous vérifiés, de vrais usages manqués par les motifs (`rsa.generate_private_key` sur plusieurs lignes, constantes `x509.SHA256WithRSA`…). Limite de la mesure : la vérité terrain et le catalogue partent des mêmes API, le 100 % mesure la couverture de ces API, pas celle de bibliothèques absentes du catalogue (BouncyCastle, pycryptodome partiel, JS/TS non lu). Le détecteur ne suit pas les valeurs entre fonctions : `key_size=<paramètre>` donne « RSA, taille non résolue » (évalué « possiblement touché » quand l'annonce dépend de la taille).

Essai cdxgen 12.9.3 + atom 2.5.6 (JRE Temurin 25, avec `-t` par langage) sur les mêmes dépôts :
| Dépôt | Analyseur | Résultat |
|---|---|---|
| pyjwt (`-t python`) | atom | aucun actif crypto (16 s) |
| node-jsonwebtoken (`-t js`) | atom | aucun actif crypto (« slices empty or lack appropriate tags ») |
| golang-jwt (`-t go`) | golem | 28 « matériaux » qui sont des noms d'identifiants (`ErrInvalidKey`, `tokenHeader`…), 1 algorithme : inexploitable |
| java-jwt (`-t java`) | atom | aucun ; Java exige un build |

**Danger constaté :** avec un Java disponible et `-t java`, cdxgen a lancé `./gradlew` du dépôt analysé (exécution de code du projet) malgré `--no-install-deps`, téléchargé Gradle dans `~/.gradle` et créé `.gradle/` dans le dépôt. Parade en place : le collecteur lance cdxgen avec `CDXGEN_ALLOWED_COMMANDS=git` (liste blanche de cdxgen : toute autre commande est bloquée). Vérifié : plus de build, rien d'écrit. Test de non-régression ajouté.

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
| Détection dans le code source (phase 1) | **Détecteur intégré** (`detector.py` + catalogue YAML ; Python, Go, Java), selon la règle convenue le 5 déc. : au moins aussi bon que sonar-cryptography en Go et Java, nettement meilleur en Python (mesures en phase 1). cdxgen et cbomkit-theia gardés pour les fichiers de clés et certificats ; sonar-cryptography reste un complément optionnel (`AMELIORATIONS.md`). cdxgen + atom écarté (aucun résultat utile) |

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
