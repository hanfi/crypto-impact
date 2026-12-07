# Améliorations futures

Idées étudiées mais pas retenues pour l'instant, avec ce qui a été vérifié. À reprendre
quand le besoin se présentera.

---

## sonar-cryptography comme scanner supplémentaire

*Étudié le 5 déc. 2026. Sources : [README de sonar-cryptography](https://github.com/cbomkit/sonar-cryptography),
documentation SonarQube Server (analyse Java, analyse multi-langage).*

### Intérêt
- Probablement plus précis que cdxgen + atom sur les langages et bibliothèques qu'il couvre.
- Multi-langage sans configuration : SonarQube attribue chaque fichier à un langage selon son
  extension, en une seule analyse.
- Portable : serveur SonarQube et SonarScanner tournent en Docker (macOS, Windows, Linux) et
  comme service dans un job CI.

### Couverture
| Langage | Bibliothèques reconnues |
|---|---|
| Java | JCA, BouncyCastle (API légère) |
| Python | **pyca/cryptography uniquement** (pas `hashlib`, pas pycryptodome) |
| Go | bibliothèque standard `crypto` (sauf `crypto/x509`), `golang.org/x/crypto` partiel (`hkdf`, `pbkdf2`, `sha3`) |
| C# | `System.Security.Cryptography`, en développement, « pas encore pour la production » |

Pas de JavaScript / TypeScript.

### Contraintes
- **Serveur SonarQube obligatoire** (9.9 LTS ou plus récent ; l'édition n'est pas précisée).
  Démarrage de plusieurs minutes et mémoire importante : coûteux sur un poste admin, et à
  chaque exécution en CI.
- **Java : code compilé obligatoire** (`sonar.java.binaries`) dès qu'il y a plus d'un fichier
  `.java`, sinon l'analyse échoue. Il faut lancer le build du projet, ce qui va contre la
  lecture seule (téléchargement de dépendances).
- **Écrit dans le dossier analysé** : `cbom.json` (nom réglable par `sonar.cryptoScanner.cbom`)
  et les fichiers de travail du scanner. Analyser une copie temporaire.
- Jeton SonarQube et création de projet à gérer.

### Intégration envisagée
- Scanner optionnel `sonar-cryptography` dans `collector.py`, à côté de cdxgen et
  cbomkit-theia : serveur fourni par l'utilisateur (URL + jeton dans l'environnement) ou
  conteneurs lancés et arrêtés par le collecteur.
- Analyse d'une copie de l'arborescence ; CBOM 1.6 importé et fusionné comme les autres.
- Java : n'analyser que si des classes compilées sont déjà présentes (CI après build), sinon
  « non inspecté » avec la raison.

### Essai du 5 déc. 2026
Plugin 1.6.1 (dernière release avec JAR ; la 1.7.0 n'en publie pas ; SHA-256 vérifié),
SonarQube Community 26.12 en Docker, SonarScanner CLI 8.5 **natif** avec un JRE Temurin 25
(l'image Docker du scanner n'existe qu'en x86 : en émulation sur Mac ARM, l'analyseur Go
échoue, « Go executable returned non-zero exit value: 2 »). Mise en place : changer le mot de
passe admin, créer un jeton d'analyse, créer pour chaque langage un profil qualité qui active
`<langage>-crypto:Inventory` et le rendre par défaut.

**Projet de référence multi-langage** (appels directs, constantes en dur), une seule analyse
de 9 s, langages détectés sans configuration :
| Langage | Résultat |
|---|---|
| Java | 5/5 : EC, ECDSA, RSA, RSA-OAEP (+ MGF1), SHA-1, avec fichier et ligne |
| Python (pyca) | 5/5 : clé EC P-256, ECDSA, RSA-2048, X25519, AES-256-GCM |
| Go | ECDSA P-256 et SHA-256 trouvés ; `rsa.GenerateKey` et `sha1.Sum` manqués |

**Bibliothèques JWT réelles** (hors fichiers de test) :
| Dépôt | Trouvé | Manqué |
|---|---|---|
| golang-jwt | HMAC (`hmac.go`) | ECDSA, RSA, RSA-PSS, Ed25519 |
| pyjwt | RSA (`jwt/algorithms.py`) | ECDSA, Ed25519, HMAC (`hashlib`/`hmac` non couverts) |
| java-jwt | rien (« No cryptography assets were detected ») | tout ; sans classes compilées, et algorithmes passés en paramètre |

Lecture : le scanner trouve les points où un algorithme est **choisi** (`getInstance("…")`,
`GenerateKey`) ; il ne voit pas le code qui reçoit l'algorithme ou la clé en paramètre, typique
des bibliothèques. Les dépôts d'essai (bibliothèques JWT) sont le cas le plus défavorable ; à
refaire sur des **applications**.

Écrit hors du dépôt analysé si `SONAR_USER_HOME` est redirigé (sinon `~/.sonar`) ; le scanner
écrit `cbom.json` et `.scannerwork/` dans le dossier analysé : travailler sur une copie. Les
chemins du CBOM sont absolus (à rendre relatifs).

**Applications réelles** (scanner natif ; vérité terrain = fichiers hors tests appelant
directement une API crypto, repérés par motifs : `getInstance(...)`, `ecdsa.GenerateKey`,
`rsa.generate_private_key`, `hashlib.*`...) :
| Application | Langage | Fichiers crypto | Retrouvés | Durée |
|---|---|---|---|---|
| smallstep/certificates `0626075` | Go | 14 | **13 (92 %)** | 23 s |
| signalapp/Signal-Server `413b150` | Java, **sans build** | 24 | **22 (91 %)** | 220 s |
| certbot/certbot `2054463` | Python | 8 | 1 (12 %) | 17 s |
| mitmproxy/mitmproxy `96f268e` | Python | 6 | 0 | 23 s |

Cause du faible score Python, vérifiée sur un fichier d'essai : `key_size=2048` et
`key_size=CONSTANTE_DU_MODULE` sont détectés, **`key_size=<paramètre>` ne l'est pas**, ni la
signature de certificat (`builder.sign(..., hashes.SHA256())`). `hashlib` et `hmac` ne sont pas
couverts. Java sans classes compilées reste très bon sur une application (91 %).

### Comparaison avec le détecteur intégré (6 déc. 2026)
Même vérité terrain, même machine. Le détecteur intégré (`detector.py`) a été retenu
(PLAN.md, section 9) :
| Application | sonar-cryptography | Détecteur intégré |
|---|---|---|
| smallstep/certificates (Go) | 13/14, 23 s | 14/14, 0,4 s |
| Signal-Server (Java, sans build) | 22/24, 220 s | 24/24, 0,6 s |
| certbot (Python) | 1/8, 17 s | 8/8, 0,4 s |
| mitmproxy (Python) | 0/6, 23 s | 6/6, 0,6 s |

Ce que sonar-cryptography apporterait encore, en complément :
- **suivi des valeurs** entre fonctions et objets (Java surtout) : il relie un
  `KeyPairGenerator.initialize(2048)` à son `getInstance("RSA")`, ce que le détecteur ne fait
  pas (il voit l'algorithme, pas la taille fixée plus loin) ;
- **BouncyCastle** (API légère), absent du catalogue du détecteur ;
- C# (en développement chez eux).

### Prochaine étape si on le reprend
- Java : mesurer le gain avec des classes compilées (cas d'une CI après build).
- Dans `collector.py` : scanner optionnel, serveur fourni par l'utilisateur ou lancé en
  conteneur par la phase de préparation.

---

## Dépendances : Go, Maven, Gradle (`--deps`)
Python est lu (venv). Pour les autres, sans jamais lancer le build :
- **Go** (le plus simple) : `go.mod` donne les versions exactes, dépendances indirectes
  comprises ; les sources sont dans le cache des modules (`$GOMODCACHE`, par défaut
  `~/go/pkg/mod/<module>@<version>/`), donc même détecteur que pour le code du projet.
- **Maven** : `~/.m2/repository/<groupe>/<artefact>/<version>/` contient des **JAR**
  (bytecode). Lecture des `.class` en Python pur : la table des constantes donne les appels
  (`java/security/Signature.getInstance`) et les chaînes (`"SHA256withRSA"`),
  `LineNumberTable` et `SourceFile` donnent fichier et ligne. Dépendances du projet :
  `pom.xml` puis pom des dépendances (présents dans le cache), propriétés et parents à
  résoudre.
- **Gradle** : `~/.gradle/caches/modules-2/files-2.1/<groupe>/<artefact>/<version>/…` ;
  `build.gradle(.kts)` est du code, non lisible de façon fiable sans l'exécuter. Prendre la
  liste des dépendances d'un SBOM CycloneDX (purl) produit par le build ou par cdxgen.
- Les caches contiennent les dépendances de **tous** les projets du poste : ne lire que
  celles du projet analysé.
- Bibliothèques « fournisseurs » (`cryptography`, PyNaCl, BouncyCastle) : les lister comme
  telles (version installée), leurs appelants étant ce qui compte pour l'impact.
- Graphe d'appels : aujourd'hui « contient » (paquet atteint), pas « appelé » ; réduire le
  bruit (ex. dnspython, tiré par email-validator pour des requêtes MX, contient du DNSSEC).

---

## Détecteur : trous relevés au contre-essai du 6 déc. 2026
Python : faits le 6 déc. (PyNaCl, `hmac.HMAC`, PyJWT et JOSE, types de clés), validés sur un
troisième lot (PLAN.md). Restent, à mesurer sur un lot de dépôts **jamais vu** :
- BouncyCastle API légère (`AESEngine`, `GCMBlockCipher`, `PKCS5S2ParametersGenerator`,
  `Argon2BytesGenerator`, `SCrypt`, signataires) : 6 fichiers de spring-security.
- `golang.org/x/crypto/ssh` (`FingerprintSHA256`, clés et signataires) ;
  `x/crypto/ocsp.CreateResponse` / `CreateRequest` (algorithme non visible, comme X.509).
- JOSE Java : Nimbus (`RSASSASigner`, `ECDSASigner`, `MACSigner`).
- Types de clés en Go (`case *rsa.PrivateKey:`) et en Java (`RSAPublicKey`).

## Python : suites possibles
- Valeurs entre fonctions : `f(2048)` qui appelle `rsa.generate_private_key(…, size)` (suivre
  les appels dans le même fichier, puis dans le projet).
- `hashlib.algorithms_available` parcouru (ansible) : signaler « tous les algorithmes ».
- Méthodes sur un objet dont le type est connu localement :
  `k = crypto.PKey(); k.generate_key(crypto.TYPE_RSA, 2048)` (pyOpenSSL), `builder.sign(key,
  hashes.SHA256())` (la clé).
- `--deps` : appels réels plutôt que modules chargés (graphe d'appels), imports dynamiques
  (`importlib.import_module`, points d'entrée), lecture des `.pyi` / extensions compilées.
- Prochain lot de validation Python, jamais vu, pour mesurer les ajouts du 6 déc. faits
  d'après le troisième lot (`getattr`).

## Détecteur intégré : suites possibles
- **JS/TS** : grammaires tree-sitter disponibles en wheels ; catalogue Node `crypto`
  (`createSign`, `generateKeyPairSync('rsa', {modulusLength})`, `createHash`), WebCrypto
  (`subtle.generateKey({name: 'ECDSA', namedCurve})`), `jose`, `jsonwebtoken`.
- **Suivi local des valeurs** : variable affectée une fois dans la même fonction
  (`kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(2048)`), paramètres par
  défaut (`def f(key_size=2048)`).
- **Types** : `*rsa.PrivateKey`, `ec.EllipticCurvePrivateKey` dans les signatures et les
  `switch` de type montrent le code qui manipule des clés, même sans appel de création.
- **BouncyCastle**, C#, Rust (`ring`, `rustls`, RustCrypto), Kotlin (même catalogue que Java).
- Catalogue extensible par l'utilisateur (`--catalog fichier.yaml` fusionné avec celui livré).
