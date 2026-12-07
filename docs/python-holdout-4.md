# Quatrième lot de validation Python — 7 décembre 2026

**Verdict :** le détecteur donne une carte utile des primitives et de leur provenance, notamment dans les dépendances. Ce n'est pas encore une liste fiable de migrations à assigner ni un contrôle bloquant à activer par défaut. Il localise mieux que Sonar Cryptography sur cet échantillon, mais des opérations et des paramètres disparaissent derrière les appels sur des objets ou les fonctions auxiliaires.

## Protocole

- Cinq dépôts publics non utilisés dans les trois lots précédents. Catalogue et code copiés avant l'annotation, vérifiés identiques à la fin. Catalogue `2026-12-06`, SHA-256 `84b76aa08b49fe51333458c4cfde1f0a3dfdfd1140751fba11809f584798d430`. Empreinte SHA-256 du manifeste trié des sources et schémas du snapshot : `edc494a42c4bd86919688fdee040c332dda870cee5e920adee2145908bad7da1`.
- [Référence annotée à la lecture du code](python-holdout-4-reference.tsv), établie sans consulter le catalogue ni les sorties. SHA-256 `a4ec11b19f51cf6ea81738daefb21115f0f49d76545d7e935c3b4728c9b51b14`. L'annotation a été faite avec assistance IA ; ce n'est pas une double revue humaine. Les fichiers ont été choisis pour leurs rôles contrastés, pas tirés au hasard.
- Un emplacement = chemin relatif + ligne de début de l'expression. Plusieurs signaux sur une même ligne comptent une fois. Comptent les opérations, sélecteurs explicites, certains appels auxiliaires dont le rôle est établi à la lecture et les registres liant un algorithme à une implémentation. Ne comptent pas séparément les annotations, chargements/conversions de clés, recherches de taille de digest, comparaisons sans choix d'algorithme et mises à jour/finalisations d'un contexte déjà compté, sauf appel qui matérialise l'opération via un auxiliaire. Les identifiants de protocole qui ne choisissent pas eux-mêmes une primitive ne sont pas scorés. Les hachages non sécuritaires comptent dans l'inventaire, mais leur rôle est distingué dans la référence. `-` marque un fichier sans emplacement attendu.
- Note brute : intersection des emplacements annotés et des `evidence.occurrences` du CBOM (`location`, `line`), sans retenir le nom déclaré. Puis lecture des concordances pour distinguer **bonne ligne**, **bonne opération** et **paramètres résolus**. Tous les chiffres se limitent aux fichiers annotés ; ce ne sont ni un rappel par dépôt entier, ni une précision sur les vulnérabilités, ni une mesure à l'exécution.
- `crypto-impact` 0.0.1 sous CPython 3.14.10 ; Sonar Cryptography 1.6.1, profil `crypto-inventory`, SonarScanner 8.5.0.16571 sur SonarQube local 26.12.0.136340. Sonar a analysé les copies des 20 fichiers de projet annotés seulement ; le détecteur intégré a produit les mêmes tuples `(nom, chemin, ligne)` sur ces copies que dans ces fichiers au sein des checkouts complets. Les cinq analyses Sonar ont réussi ; quatre indiquent explicitement qu'aucun actif crypto n'a été produit. cdxgen et CBOMkit Theia n'ont pas été relancés. Aucun build, installation de dépendances ou exécution du code analysé ; checkouts restés propres.

## Résultats sur les sources des projets

| Dépôt public | Tag / commit analysé | Fichiers | Référence | Détecteur : localisés / émis | Sonar : localisés / émis |
|---|---|---:|---:|---:|---:|
| [Yubico/python-fido2](https://github.com/Yubico/python-fido2/tree/18cdb62fce476c3f3b864dee924c21e314aadc6a) | `2.0.0` / `18cdb62fce47` | 3 | 48 | 33 / 42 | 3 / 3 |
| [pallets/werkzeug](https://github.com/pallets/werkzeug/tree/6389612fd1ee1bd93579eed5026e8fd471d04abd) | `3.1.3` / `6389612fd1ee` | 3 | 4 | 3 / 3 | 0 / 0 |
| [psf/black](https://github.com/psf/black/tree/8a737e727ac5ab2f1d4cf5876720ed276dc8dc4b) | `25.1.0` / `8a737e727ac5` | 4 | 3 | 3 / 3 | 0 / 0 |
| [fastapi/fastapi](https://github.com/fastapi/fastapi/tree/628c34e0cae200564d191c95d7edea78c88c4b5e) | `0.115.12` / `628c34e0cae2` | 7 | 0 | 0 / 0 | 0 / 0 |
| [fabric/fabric](https://github.com/fabric/fabric/tree/58db222d403577b352b1d02d4edc5e4f8e8109a0) | `3.2.2` / `58db222d4035` | 3 | 0 | 0 / 0 | 0 / 0 |
| **Total** | | **20** | **55** | **39 / 48** | **3 / 3** |

Le rappel brut de localisation est **39/55 (71 %)** pour le détecteur, contre **3/55 (5 %)** pour Sonar dans cette configuration. Neuf lignes émises en plus sont des références/types de clés dans python-fido2 : utiles pour un inventaire, hors cible de cette mesure des opérations et sélecteurs. Black confirme que des hachages de cache sont de vrais usages d'algorithme sans constituer pour autant un constat de sécurité. FastAPI et Fabric sont des contrôles négatifs pour les *fichiers sélectionnés* seulement.

- **Une localisation ne prouve pas le rôle.** Les trois résultats Sonar visent `RSAPublicNumbers`, déclaré comme génération alors que le code reconstruit une clé publique dans un chemin de vérification. Le détecteur intégré signale aussi seulement la clé RSA sur ces lignes ; sur la ligne Ed25519, il signale le chargement de la clé et non `.verify`. En retirant ces quatre concordances de rôle, il reste **35/55 lignes avec au moins un signal pertinent pour l'opération ou le sélecteur**, sans exiger tous les paramètres.
- **Variantes et paramètres incomplets.** Dans FIDO2 PIN/UV, le CBOM donne AES sans CBC, HKDF sans relier SHA-256 ni les longueurs de sortie de 32 octets, et ECDH sans la courbe au même site. Il retrouve les primitives des fonctions utilitaires mais pas leur emploi dans les appelants. Dans Werkzeug, scrypt et PBKDF2 sont repérés ; le CBOM ne restitue ni les paramètres de repli de scrypt ni le fait que le digest PBKDF2 est configurable avec SHA-256 comme repli. Ne pas traiter ces valeurs absentes comme des valeurs fixes.

## Sous le projet : environnement Python préexistant

Même environnement déjà installé que pour le pilote sigstore ; **environnement d'essai, pas un lockfile des dépôts**. Lu comme données, jamais exécuté. Versions ayant joué un rôle dans les deux cas : Paramiko `5.1.0`, Invoke `3.0.3`, bcrypt `5.1.0`, cryptography `51.0.1`, PyNaCl `1.6.2`, Pydantic `2.14.4`, email-validator `2.4.0`, dnspython `2.9.2`.

- **Fabric → Paramiko.** Aucun actif sans venv ; 26 actifs groupés avec `--deps`, tous de Paramiko. Fabric importe directement Paramiko, notamment dans `fabric/connection.py:10` (`SSHClient`), puis lui délègue la connexion à la ligne 665. Dans les deux modules de Paramiko annotés séparément, **8/10 emplacements** retrouvés au sens brut. `rsakey.py:188` conserve correctement la taille RSA non résolue ; `hostkeys.py:300` émet HMAC et SHA-1 séparément, pas l'usage composé HMAC-SHA-1. Les opérations RSA `.sign()` et `.verify()` sur le récepteur ne sont pas localisées. Le reste de Paramiko n'a pas été annoté ; pas de score Sonar sur le venv.
- **FastAPI → email-validator → dnspython.** Vérification ciblée avec `--dep dnspython` : le filtre conserve la chaîne même si l'intermédiaire n'est pas dans les résultats. `fastapi/openapi/models.py:18` importe facultativement email-validator ; `email_validator/validate_email.py:204` importe le module de délivrabilité sous condition, qui importe `dns.resolver` (`deliverability.py:7`). Dans dnspython, le SHA-1 de `dns/tsig.py:167` est marqué dans un module atteint statiquement, celui de `dns/dnssec.py:224` (et `751/753`) dans un module non atteint statiquement. Même distinction en limitant la racine au paquet `fastapi/` pour écarter les exemples. Cela ne prouve aucun appel DNSSEC ou TSIG. Le rapport mêle les imports des exemples et du paquet dans le scan complet et, même sur le paquet seul, met en avant des imports de Pydantic avant l'import direct d'email-validator : c'est une liste d'indices, pas un chemin causal par constat.

## Essai de triage : retrait de SHA-1

| Exemple et preuve | Décision qu'une personne peut prendre après lecture du code |
|---|---|
| [FIDO2 `cose.py:340`](https://github.com/Yubico/python-fido2/blob/18cdb62fce476c3f3b864dee924c21e314aadc6a/fido2/cose.py#L338-L346) : vérification `RS1` ; [TPM `tpm.py:82`](https://github.com/Yubico/python-fido2/blob/18cdb62fce476c3f3b864dee924c21e314aadc6a/fido2/attestation/tpm.py#L73-L88) : choix de digest pour le nom TPM. | Deux décisions de compatibilité distinctes. Faire vérifier aux mainteneurs le support de `RS1` et les politiques d'attestation TPM avant de modifier chacune ; le rapport les groupe en un actif `affected`, sans dire à quel rôle correspond chaque site. |
| [Werkzeug `http.py:981`](https://github.com/pallets/werkzeug/blob/6389612fd1ee1bd93579eed5026e8fd471d04abd/src/werkzeug/http.py#L978-L981) : ETag ; autres lignes SHA-1 dans `debug/` pour le PIN et son cookie. | Séparer une exigence de retrait de SHA-1 d'une migration d'un mécanisme de sécurité. Un ETag n'est pas une signature ; ne pas lui appliquer la même urgence. |
| Paramiko `hostkeys.py:300` : HMAC-SHA-1 du nom d'hôte pour `known_hosts`, pas une signature SSH. | Vérifier les options et la compatibilité côté dépendance et format OpenSSH. La collision sur SHA-1 ne suffit pas à qualifier le même impact sur HMAC. Le conseil générique « utiliser SHA-256 » ne constitue pas une correction directement applicable. |

**Ce que le rapport permet :** ouvrir un emplacement, identifier le dépôt et, avec le venv, retrouver le paquet et sa version. **Ce qu'il ne permet pas sans relire le code :** distinguer fiablement les fonctions de chaque occurrence, décider de la priorité et attribuer une correction. Aucun des cinq checkouts ne contient de règle CODEOWNERS exploitable. L'attribution n'a donc pas été validée sur le terrain. Triage effectué ici sur sources publiques ; aucune équipe n'a été sollicitée ni aucun ticket ouvert. Avec les deux garde-fous CI activés, le rapport FIDO2 a été écrit puis a renvoyé `4` (couverture incomplète), et le paquet FastAPI seul a renvoyé `3` (constats, sans lacune déclarée sur ce périmètre). Aucun des deux codes ne prouve que toutes les opérations sont détectées.

## Rejouer

Depuis le projet, utiliser les commits du tableau, des checkouts dédiés et un répertoire de sorties à part. Pour la comparaison, sélectionner exactement les fichiers distincts de la référence (hors `paramiko`) et copier leur arborescence dans un dossier séparé avant de lancer le scanner Sonar connecté à son serveur local. Comparer aux chemins de la référence en retirant le préfixe de ce dossier des chemins Sonar ; ignorer les doublons `(chemin, ligne)`. L'absence de CBOM n'est un zéro que si les logs confirment une analyse réussie et aucun actif. Pour la mesure Paramiko, retirer le préfixe `python-env:` et filtrer sur les deux modules de la référence. Ne pas compter les lignes d'import du rapport d'impact comme des occurrences crypto.

```bash
uv run crypto-impact scan "$SRC/python-fido2" -o "$OUT/python-fido2.json"
uv run crypto-impact impact SCN-SHA1-DEPRECATED "$OUT/python-fido2.json" -o "$OUT/fido2.md"
uv run crypto-impact scan "$SRC/fabric" --deps "$ENV" -o "$OUT/fabric-deps.json"
uv run crypto-impact scan "$SRC/fastapi" --deps "$ENV" --dep dnspython -o "$OUT/fastapi-dns.json"
```

Le protocole ne demande pas de recréer l'environnement dans les dépôts scannés. Les fichiers installés choisis pour la vérification complémentaire peuvent être relus dans un venv fourni séparément ; les versions ci-dessus définissent le cas, pas la couverture d'un déploiement réel.

## Priorité recommandée

1. **Séparer présence, sélection et opération dans les preuves.** Conserver le rôle et les paramètres par occurrence jusqu'à la sortie : p. ex. « SHA-1 pour vérification de signature », « HMAC pour un format de fichier », « SHA-1 pour ETag », « clé seulement chargée ». Préserver en particulier les valeurs inconnues et les valeurs de repli. Fournir un chemin d'import court et pertinent pour chaque constat de dépendance et distinguer les exemples du paquet de production.
2. **Résoudre un périmètre Python étroit**, d'abord les appels locaux et récepteurs à type clair, puis les paramètres structurés de compositions fréquentes (ECDSA, AES/mode, HKDF). Réutiliser ce lot comme régression, pas comme nouvelle validation indépendante après retouche.
3. **Tester avec une équipe propriétaire** sur un dépôt ayant des règles d'attribution utilisables. Vérifier que les personnes peuvent classer et assigner des cas sans refaire l'inventaire. Garder le résultat informatif en CI dans l'intervalle.
