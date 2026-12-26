# CryptoBox

Outil de cryptographie classique développé en binôme pour le module BSD (M2).
Tout est codé à la main en Python, **sans bibliothèque de cryptographie** et sans
dépendance externe (bibliothèque standard uniquement). Seules les empreintes SHA-256
du TP 3 utilisent `hashlib`, comme l'énoncé le demande. Le programme du TP 4, à part dans
`challenges/tp4/`, utilise OpenCV pour comparer les images.

**Auteurs (binôme 01)** : Lemtai Bahaeddine, Fekarcha Aymen

| Séance | Module | Fonctions |
|---|---|---|
| TP 1 | César | chiffrer, déchiffrer, force brute sur les 25 clés |
| TP 1 | Substitution | chiffrer, déchiffrer avec une clé de 26 lettres |
| TP 1 | Transposition par colonnes | chiffrer, déchiffrer avec un mot-clé |
| TP 1 | Multi-couches | enchaîner les chiffrements, casser une clé César inconnue |
| TP 2 | Vigenère | chiffrer, déchiffrer (ponctuation conservée) |
| TP 2 | Casseur de Vigenère | retrouver la clé, longueur connue ou inconnue |
| TP 3 | RSA jouet | fabriquer les clés, chiffrer, déchiffrer, casser une clé publique |
| TP 3 | SHA-256 | empreinte d'un texte, d'un fichier, comparaison, mot de passe |
| TP 4 | [Enquête : empreintes digitales](challenges/tp4/README.md) | comparer une trace à 49 suspects, déchiffrer le message avec la clé du coupable |

## Sommaire

- [TP 4 · L'interro a fuité : scores, piège et empreinte annotée](challenges/tp4/README.md)
- [Lancer l'outil](#lancer-loutil)
- [TP 3 · RSA jouet](#tp-3--rsa-jouet)
- [TP 3 · Empreintes SHA-256](#tp-3--empreintes-sha-256)
- [TP 2 · Vigenère](#tp-2--vigenère) · [Casseur de Vigenère](#tp-2--casseur-de-vigenère)
- [TP 1 · César, substitution, transposition, multi-couches](#tp-1--césar-substitution-transposition-multi-couches)
- [Score de lisibilité](#score-de-lisibilité)
- [Tests](#tests) · [Structure du code](#structure-du-code) · [Challenges](#challenges)

## Lancer l'outil

Python 3.9 ou plus récent. Rien à installer :

```bash
git clone https://github.com/Bahae9/BSD-Project.git
cd BSD-Project
python3 -m cryptobox            # menu interactif
python3 -m cryptobox --help     # ligne de commande
```

### Menu interactif

`python3 -m cryptobox` sans argument ouvre un menu : on choisit l'opération, puis on
saisit les données demandées. Pour un long texte, on tape `@chemin/du/fichier.txt` au
lieu du texte.

![Menu interactif : chiffrement RSA d'un mot](docs/img/menu.png)

### Ligne de commande

Chaque module a sa sous-commande : `caesar`, `sub`, `trans`, `vig`, `chain`, `rsa`, `hash`.
Le texte se donne en argument, dans un fichier (`-f fichier.txt`) ou sur l'entrée
standard (`echo BONJOUR | python3 -m cryptobox caesar encrypt -k 3`).

```bash
python3 -m cryptobox rsa keys -p 5 -q 11 -e 3           # fabriquer les clés
python3 -m cryptobox rsa encrypt -n 55 -e 3 BSD         # 1 2 27
python3 -m cryptobox rsa decrypt -n 55 -d 27 1 2 27     # BSD
python3 -m cryptobox rsa crack -n 30301 -e 17 <nombres> # casser une clé publique
python3 -m cryptobox hash text "abc"                    # empreinte d'un texte
python3 -m cryptobox hash file contrat.txt              # empreinte d'un fichier
python3 -m cryptobox hash compare v1.txt v2.txt         # identiques ou modifiés ?
python3 -m cryptobox hash crack <empreinte>             # mot de passe de 4 lettres
```

---

## TP 3 · RSA jouet

### Principe

Contrairement à tous les chiffrements précédents, RSA utilise **deux clés différentes** :
une clé publique `(n, e)` pour chiffrer, que tout le monde peut connaître, et une clé
privée `(n, d)` pour déchiffrer, que l'on garde secrète.

```
fabrication     n = p × q        phi = (p - 1) × (q - 1)        d tel que (e × d) mod phi = 1
chiffrement     c = m^e mod n
déchiffrement   m = c^d mod n
```

La sécurité tient à une seule chose : `n` est public, mais retrouver `p` et `q` à partir
de `n` est très long si les nombres sont grands. Ici ils sont minuscules (RSA « jouet »),
donc la clé se casse en quelques millisecondes — c'est tout l'objet du second challenge.

### Conventions pour les mots

- A = 0, B = 1, ..., Z = 25.
- Chaque lettre est chiffrée seule : un mot de 8 lettres donne 8 nombres.
- Il faut **n > 25**, sinon deux lettres différentes donneraient le même nombre.

### Comment c'est codé ([`cryptobox/rsa.py`](cryptobox/rsa.py))

Tout est écrit à la main, sans bibliothèque RSA et **sans puissance modulaire toute
faite** (pas de `pow(m, e, n)`).

**La puissance modulaire** est une simple boucle. On applique le `mod n` à *chaque* tour :
les nombres manipulés restent donc toujours plus petits que `n`, et on n'a jamais besoin
de calculer `m^e` en entier (qui serait un nombre gigantesque).

```python
def puissance_mod(m, e, n):
    r = 1
    for _ in range(e):
        r = (r * m) % n
    return r
```

**La vérification de e** suit l'énoncé : aucun nombre de 2 à e ne doit diviser à la fois
e et phi (sinon il n'existe pas de d).

```python
def is_valid_e(e, phi):
    return not any(e % i == 0 and phi % i == 0 for i in range(2, e + 1))
```

**La recherche de d** essaie 1, 2, 3... jusqu'à tomber sur `(e × d) mod phi = 1` :

```python
def find_d(e, phi):
    for d in range(1, phi + 1):
        if (e * d) % phi == 1:
            return d
```

**La factorisation** (pour casser une clé publique) essaie les diviseurs 2, 3, 4... On
s'arrête dès que `p × p` dépasse `n` : au-delà, le plus petit diviseur aurait déjà été
trouvé.

```python
def factor(n):
    p = 2
    while p * p <= n:
        if n % p == 0:
            return p, n // p
        p += 1
```

**Les mots** sont traités lettre par lettre : `encrypt_word` transforme chaque lettre en
son numéro (A = 0...) puis appelle `puissance_mod`. `decrypt_word` fait l'inverse, et
refuse un résultat supérieur à 25 : cela signifie que la clé est fausse, ce qui donne une
vérification automatique du déchiffrement.

![RSA : fabrication des clés, chiffrement, déchiffrement](docs/img/rsa.png)

### Casser une clé publique

Avec la seule clé publique `(n, e)`, l'outil retrouve `p` et `q` par essais successifs,
recalcule `phi` puis `d`, et déchiffre. Il affiche chaque étape :

![Casse d'une clé publique RSA](docs/img/rsa_crack.png)

### Limites de ce RSA jouet

C'est une version pédagogique, volontairement non sécurisée :

- **n est minuscule** : il se factorise instantanément. Un vrai RSA utilise des nombres
  premiers de plusieurs centaines de chiffres.
- **Chaque lettre est chiffrée séparément**, donc la même lettre donne toujours le même
  nombre : on retrouve la structure du mot (dans `22750 4827 ... 4827 ...`, les deux
  `4827` sont la même lettre) et une analyse de fréquences suffirait. Un vrai RSA chiffre
  un bloc entier avec un remplissage (*padding*) aléatoire.
- **La puissance modulaire est naïve** : e multiplications. Les vraies implémentations
  utilisent l'exponentiation rapide (en élevant au carré), en `log(e)` étapes.

---

## TP 3 · Empreintes SHA-256

### Principe

Une empreinte (*hash*) est une signature de 64 caractères hexadécimaux calculée à partir
d'un contenu. Le même contenu donne toujours la même empreinte, et changer un seul
caractère la change entièrement. On ne peut pas revenir de l'empreinte au contenu : c'est
ce qui sert à vérifier qu'un fichier n'a pas été modifié, ou à stocker un mot de passe
sans stocker le mot de passe lui-même.

### Comment c'est codé ([`cryptobox/hashing.py`](cryptobox/hashing.py))

Ici l'énoncé demande d'utiliser la bibliothèque standard, donc `hashlib` :

- `hash_text(texte)` : `hashlib.sha256(texte.encode("utf-8")).hexdigest()`.
- `hash_file(chemin)` : le fichier est lu **par morceaux de 64 Ko** et chaque morceau est
  passé à `digest.update(...)`. Un gros fichier n'est donc jamais chargé entièrement en
  mémoire, et le résultat est identique à celui obtenu d'un seul coup.
- `compare_files(a, b)` : calcule les deux empreintes et les compare. Identiques = fichiers
  identiques ; différentes = l'un des deux a été modifié.

![SHA-256 : texte, fichier, comparaison](docs/img/sha256.png)

### Retrouver un mot de passe (force brute)

Une empreinte ne se « déchiffre » pas. La seule méthode est d'essayer tous les mots
possibles et de comparer leurs empreintes à l'empreinte cherchée. `find_password` génère
`AAAA`, `AAAB`, ... `ZZZZ` avec `itertools.product` et s'arrête dès qu'une empreinte
correspond.

```python
for tried, letters in enumerate(product(alphabet, repeat=length), start=1):
    candidate = "".join(letters)
    if hash_text(candidate) == digest:
        return Search(candidate, tried, total)
```

Cela ne marche que parce que l'espace de recherche est minuscule : 26⁴ = 456 976 mots,
essayés en moins d'une seconde. Avec 8 caractères mélangeant majuscules, minuscules,
chiffres et symboles, il y en aurait plus de 6 × 10¹⁵, et la même approche prendrait des
années. C'est exactement pour cette raison qu'un mot de passe doit être long et varié, et
qu'un vrai système n'utilise pas SHA-256 seul pour stocker des mots de passe (il y ajoute
un sel et une fonction lente comme bcrypt ou Argon2).

![Recherche d'un mot de passe de 4 lettres](docs/img/password.png)

---

## TP 2 · Vigenère

### Principe

Vigenère est un César dont le décalage change à chaque lettre : la clé est un mot, et
chaque lettre de clé K (A = 0, B = 1, ..., Z = 25) donne un décalage.

```
chiffrement     C = (M + K) mod 26
déchiffrement   M = (C - K) mod 26
```

### Conventions

- Tout en majuscules, accents retirés : `Clé à l'école` devient `CLE A L'ECOLE`.
- Espaces, chiffres et ponctuation sont recopiés tels quels.
- La clé n'avance que sur les lettres : sur un espace, une virgule ou un chiffre, on ne
  consomme pas de lettre de clé.

```
texte   A T T A Q U E   A   L ' A U B E
clé     C L E C L E C   L   E   C L E C     <- la clé saute l'espace et l'apostrophe
chiffré C E X C B Y G   L   P ' C F F G
```

### Comment c'est codé ([`cryptobox/vigenere.py`](cryptobox/vigenere.py))

Le texte passe d'abord par `strip_accents` ([`text.py`](cryptobox/text.py)) : passage en
majuscules, puis décomposition Unicode NFD (`É` devient `E` + accent) et suppression
des accents. Ensuite une seule boucle parcourt le texte. Un compteur `position` indique
la lettre de clé à utiliser et **n'avance que lorsqu'on traite une lettre** :

```python
for ch in strip_accents(text):
    if is_letter(ch):
        shift = letter_index(key[position % len(key)])
        result.append(index_letter(letter_index(ch) + direction * shift))
        position += 1
    else:
        result.append(ch)  # espace, chiffre, ponctuation : recopié tel quel
```

`direction` vaut `+1` pour chiffrer et `-1` pour déchiffrer : les deux opérations
partagent le même code. `index_letter` applique le `mod 26`.

![Vigenère : exemples de l'énoncé](docs/img/vigenere.png)

## TP 2 · Casseur de Vigenère

### Principe

Avec une clé de longueur L, les lettres 1, 1+L, 1+2L... sont toutes chiffrées par la
**même** lettre de clé. Si on les regroupe en colonnes, chaque colonne est un simple
César. Or en français la lettre la plus fréquente est le **E** (environ 15 % des lettres) :
dans chaque colonne, la lettre la plus fréquente est donc un E chiffré, et l'écart entre
cette lettre et E donne la lettre de clé.

### Algorithme (longueur L connue)

1. Garder seulement les lettres du texte chiffré (espaces, ponctuation et retours à la
   ligne ne comptent pas).
2. Découper en L colonnes : lettres 1, 1+L, 1+2L... dans la colonne 1, lettres 2, 2+L...
   dans la colonne 2, etc.
3. Dans chaque colonne, trouver la lettre la plus fréquente : c'est un E chiffré.
4. Décalage = cette lettre − E (si c'est négatif, on ajoute 26). La lettre de clé est la
   lettre de rang décalage (A = 0, B = 1...).
5. Assembler les L lettres : c'est la clé. On vérifie en déchiffrant avec le module
   Vigenère : le texte doit être lisible.

### Comment c'est codé ([`cryptobox/vigenere_crack.py`](cryptobox/vigenere_crack.py))

Chaque étape correspond à une fonction :

| Étape | Fonction | Ce qu'elle fait |
|---|---|---|
| 1 | `normalize(text)` | ne garde que les lettres A-Z |
| 2 | `split_columns(letters, L)` | `letters[i::L]` pour i = 0 à L−1 (une tranche Python avec un pas de L) |
| 3 | `most_frequent(column)` | compte chaque lettre dans un dictionnaire, renvoie la plus fréquente |
| 4 | `analyze_column(...)` | `shift = (lettre - E) % 26`, lettre de clé = `index_letter(shift)` |
| 5 | `find_key(text, L)` | assemble la clé et déchiffre le texte avec `vigenere.decrypt` |

```python
def analyze_column(number, column):
    top_letter, top_count = most_frequent(column)
    shift = (letter_index(top_letter) - letter_index("E")) % 26   # le % 26 ajoute 26 si négatif
    return Column(number, len(column), top_letter, top_count, shift, index_letter(shift))
```

L'outil affiche le détail de chaque colonne, ce qui permet de suivre l'algorithme :

![Casseur avec une clé de longueur 6](docs/img/casseur.png)

### Longueur inconnue

`guess_length` essaie L = 2 à 10. Pour chaque L, il retrouve une clé avec `find_key`,
déchiffre le texte et lui donne un **score de lisibilité** (voir
[plus bas](#score-de-lisibilité)). La bonne longueur est **la plus petite qui donne un
texte lisible** : les multiples de la bonne longueur donnent aussi un texte lisible, avec
la clé répétée (`ROUGE` puis `ROUGEROUGE` pour L = 10). Un texte est jugé lisible si son
score est à moins de 0,25 du meilleur score obtenu.

Le tableau affiche aussi l'**indice de coïncidence** (IC) moyen des colonnes, une seconde
preuve indépendante : c'est la probabilité que deux lettres tirées au hasard dans une
colonne soient identiques. Il vaut environ 0,078 pour du français et 0,038 pour des
lettres au hasard. Avec la bonne longueur (ou un multiple), chaque colonne est un simple
César et garde l'IC du français ; avec une mauvaise longueur, les décalages se mélangent
et l'IC chute.

![Casseur sans la longueur de clé](docs/img/bonus.png)

### Limites

Le casseur suppose que le E est la lettre la plus fréquente de chaque colonne. C'est vrai
pour un texte français assez long (plusieurs centaines de lettres par colonne), mais pas
forcément pour un texte court : l'outil affiche un avertissement si une colonne fait moins
de 50 lettres.

---

## TP 1 · César, substitution, transposition, multi-couches

### Conventions

- Lettres majuscules A à Z uniquement, sans espaces ni accents (le texte est normalisé
  automatiquement : `"Rendez-vous à midi !"` devient `RENDEZVOUSAMIDI`).
- **César** : `C = (M + k) mod 26`. La force brute teste les 25 clés k = 1 à 25 et signale
  le texte le plus lisible.
- **Substitution** : la clé est un alphabet de 26 lettres (chaque lettre une seule fois).
  A est remplacé par la 1re lettre de la clé, B par la 2e, etc. Pour déchiffrer, on
  construit la table inverse.
- **Transposition** : le message est écrit en lignes sous le mot-clé, la dernière ligne
  est complétée par des `X`. Les colonnes sont lues de haut en bas dans l'ordre
  alphabétique des lettres du mot-clé (lettre répétée : de gauche à droite). Au
  déchiffrement, les `X` de bourrage restent en fin de message.

```
P O R T E      ordre de lecture : E(1) O(2) P(3) R(4) T(5)
---------
R E N D E      E : ESI   O : EVM   P : RZA   R : NOI   T : DUD
Z V O U S
A M I D I      -> ESIEVMRZANOIDUD
```

### Utilisation

```bash
python3 -m cryptobox caesar encrypt -k 3 BONJOUR          # ERQMRXU
python3 -m cryptobox caesar decrypt -k 3 ERQMRXU          # BONJOUR
python3 -m cryptobox caesar brute ERQMRXU                 # les 25 clés, la plus lisible est signalée

python3 -m cryptobox sub encrypt -k QWERTYUIOPASDFGHJKLZXCVBNM ATTAQUE    # QZZQJXT
python3 -m cryptobox sub decrypt -k QWERTYUIOPASDFGHJKLZXCVBNM QZZQJXT    # ATTAQUE

python3 -m cryptobox trans encrypt -k PORTE RENDEZVOUSAMIDI    # ESIEVMRZANOIDUD
python3 -m cryptobox trans decrypt -k PORTE ESIEVMRZANOIDUD    # RENDEZVOUSAMIDI
```

### Multi-couches

Les couches sont séparées par des virgules et données **dans l'ordre du chiffrement** :
`caesar:<k>`, `sub:<clé de 26 lettres>`, `trans:<mot-clé>`, `vig:<clé>`. Pour déchiffrer,
l'outil les retire dans l'ordre inverse (la dernière appliquée est la première retirée).

```bash
python3 -m cryptobox chain encrypt -l "trans:PORTE,caesar:7,sub:QWERTYUIOPASDFGHJKLZXCVBNM" RENDEZVOUSAMIDI
python3 -m cryptobox chain decrypt -l "trans:PORTE,caesar:7,sub:QWERTYUIOPASDFGHJKLZXCVBNM" <chiffré>
```

Si la clé César est inconnue, on écrit `caesar:?` et on utilise `crack` : pour chacune
des 25 clés, l'outil retire **toutes** les couches (y compris celles qui suivent César)
et classe les résultats par lisibilité.

---

## Score de lisibilité

Pour repérer automatiquement le texte lisible parmi plusieurs candidats (force brute
César, choix de la longueur Vigenère), CryptoBox utilise un modèle de **bigrammes**
(paires de lettres) appris sur un texte français de référence (Déclaration des droits
de l'homme de 1789, [`cryptobox/corpus_fr.py`](cryptobox/corpus_fr.py)). Un texte
lisible enchaîne des paires fréquentes (`ON`, `NT`, `ES`, `QU`...), un texte au hasard
contient des paires rares (`HN`, `QZ`...). Le score est la log-probabilité moyenne par
paire de lettres ([`analysis.py`](cryptobox/analysis.py)) : plus il est haut, plus le
texte ressemble à du français (environ −2,5 pour du français, −3,5 à −4 pour du charabia).

## Tests

```bash
python3 -m unittest -v
```

69 tests : exemples de tous les énoncés, allers-retours chiffrement/déchiffrement avec
des clés aléatoires, conventions Vigenère (accents, ponctuation, la clé qui saute les
espaces), casseur sur plusieurs textes français, RSA (puissance modulaire comparée à
`(m ** e) % n`, validation des clés, alphabet complet), SHA-256 (vecteurs de l'énoncé,
gros fichier lu par morceaux, comparaison) et les challenges des trois TP.

## Structure du code

```
cryptobox/
  text.py             normalisation (A-Z seul, ou majuscules sans accents)
  caesar.py           César + force brute
  substitution.py     substitution (clé de 26 lettres)
  transposition.py    transposition par colonnes
  vigenere.py         Vigenère (TP 2, partie A)
  vigenere_crack.py   casseur de Vigenère (TP 2, partie B)
  rsa.py              RSA jouet (TP 3, partie A)
  hashing.py          empreintes SHA-256 (TP 3, partie B)
  layers.py           multi-couches et cassage de la clé César
  analysis.py         score de lisibilité (bigrammes)
  corpus_fr.py        texte français de référence
  cli.py              ligne de commande et menu interactif
tests/                tests unitaires (unittest)
challenges/           données chiffrées des TP 2 et 3
challenges/tp4/       enquête du TP 4 (programme, README, empreinte annotée)
docs/img/             captures d'écran
docs/exemples/        textes chiffrés de démonstration (ceux des captures)
```

## Challenges

Les flags ne sont pas écrits ici : chaque commande ci-dessous les affiche.

### TP 1 (binôme 01)

Message `YQEBCKBWPQ`, chiffré dans l'ordre transposition (`PORTE`) → César (clé
inconnue) → substitution (`ICBEUOVJPFNRQGDYHATWXKZMSL`).

```bash
python3 -m cryptobox chain crack -l "trans:PORTE,caesar:?,sub:ICBEUOVJPFNRQGDYHATWXKZMSL" YQEBCKBWPQ
```

Substitution retirée → `PMDCBVCTIM` ; César avec k = 15 → `AXONMGNETX` ; transposition
retirée → un mot de 8 lettres suivi de `XX` (le bourrage). Seule la clé 15 donne un texte
lisible.

### TP 2 (groupe 1)

| Question | Commande | Résultat |
|---|---|---|
| Flag Vigenère | `python3 -m cryptobox vig decrypt -k HUUJDNLHRZ -f challenges/tp2/flag_vigenere.txt` | code de 8 lettres |
| Flag casseur (L = 6) | `python3 -m cryptobox vig crack -L 6 -f challenges/tp2/casseur.txt` | clé de 6 lettres |
| Bonus (L inconnue) | `python3 -m cryptobox vig crack -f challenges/tp2/bonus.txt` | L = 5, clé de 5 lettres |

Le texte du casseur commence par « LE DESERT N'EST PAS VIDE, CONTRAIREMENT A CE QUE
PENSENT CEUX QUI NE L'ONT JAMAIS TRAVERSE », celui du bonus par « PENDANT DES SIECLES,
LES ARMEES ONT CONFIE LEURS ORDRES A DES MESSAGERS ».

### TP 3 (groupe 1)

| Question | Commande | Résultat |
|---|---|---|
| Flag RSA (clé privée n = 2257, d = 1571) | `python3 -m cryptobox rsa decrypt -n 2257 -d 1571 -f challenges/tp3/rsa_prive.txt` | mot de 8 lettres |
| Flag casse RSA (clé publique n = 30301, e = 17) | `python3 -m cryptobox rsa crack -n 30301 -e 17 -f challenges/tp3/rsa_public.txt` | mot de 8 lettres |
| Bonus · mot de passe | `python3 -m cryptobox hash crack -f challenges/tp3/empreinte.txt` | mot de 4 lettres |

Pour la casse : `30301 = 157 × 193`, donc `phi = 156 × 192 = 29952` et `d = 15857`
(car `17 × 15857 mod 29952 = 1`).

Vérification des deux flags RSA : en les rechiffrant avec les clés publiques
correspondantes, on retrouve exactement les messages chiffrés de l'énoncé (c'est un des
tests de [`tests/test_rsa.py`](tests/test_rsa.py)).
