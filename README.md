# CryptoBox

Outil de cryptographie classique développé en binôme pour le module BSD (M2).
Tout est codé à la main en Python, **sans bibliothèque de cryptographie** et sans
dépendance externe (bibliothèque standard uniquement).

**Auteurs (binôme 01)** : Lemtai Bahaeddine, Fekarcha Aymen

**Brique 1 (TP 1)**

| Chiffrement | Fonctions |
|---|---|
| César | chiffrer, déchiffrer, force brute sur les 25 clés |
| Substitution | chiffrer, déchiffrer avec une clé de 26 lettres |
| Transposition par colonnes | chiffrer, déchiffrer avec un mot-clé |
| Multi-couches | enchaîner les trois, retirer les couches, casser une clé César inconnue |

## Installation

Python 3.9 ou plus récent. Rien à installer :

```bash
git clone https://github.com/Bahae9/BSD-Project.git
cd BSD-Project
python3 -m cryptobox            # menu interactif
python3 -m cryptobox --help     # ligne de commande
```

## Utilisation

### Menu interactif

`python3 -m cryptobox` sans argument ouvre un menu : on choisit l'opération,
puis on saisit le texte et la clé.

### Ligne de commande

```bash
# César : C = (M + k) mod 26
python3 -m cryptobox caesar encrypt -k 3 BONJOUR          # ERQMRXU
python3 -m cryptobox caesar decrypt -k 3 ERQMRXU          # BONJOUR
python3 -m cryptobox caesar brute ERQMRXU                 # les 25 clés, la plus lisible est signalée

# Substitution : A -> 1re lettre de la clé, B -> 2e, etc.
python3 -m cryptobox sub encrypt -k QWERTYUIOPASDFGHJKLZXCVBNM ATTAQUE    # QZZQJXT
python3 -m cryptobox sub decrypt -k QWERTYUIOPASDFGHJKLZXCVBNM QZZQJXT    # ATTAQUE

# Transposition par colonnes
python3 -m cryptobox trans encrypt -k PORTE RENDEZVOUSAMIDI    # ESIEVMRZANOIDUD
python3 -m cryptobox trans decrypt -k PORTE ESIEVMRZANOIDUD    # RENDEZVOUSAMIDI
```

Le texte peut contenir minuscules, espaces, ponctuation et accents : il est
normalisé automatiquement (`"Rendez-vous à midi !"` devient `RENDEZVOUSAMIDI`).
S'il est omis, il est lu sur l'entrée standard (`echo BONJOUR | python3 -m cryptobox caesar encrypt -k 3`).

### Multi-couches

Les couches sont séparées par des virgules et données **dans l'ordre du chiffrement** :
`caesar:<k>`, `sub:<clé de 26 lettres>`, `trans:<mot-clé>`. Pour déchiffrer,
l'outil les retire dans l'ordre inverse (la dernière appliquée est la première retirée).

```bash
python3 -m cryptobox chain encrypt -l "trans:PORTE,caesar:7,sub:QWERTYUIOPASDFGHJKLZXCVBNM" RENDEZVOUSAMIDI
python3 -m cryptobox chain decrypt -l "trans:PORTE,caesar:7,sub:QWERTYUIOPASDFGHJKLZXCVBNM" <chiffré>
```

Si la clé César est inconnue, on écrit `caesar:?` et on utilise `crack` : pour
chacune des 25 clés, l'outil retire **toutes** les couches (y compris celles qui
suivent César) et classe les résultats par lisibilité.

## Conventions

- Lettres majuscules A à Z uniquement, sans espaces ni accents.
- **César** : `C = (M + k) mod 26`.
- **Substitution** : la clé est un alphabet de 26 lettres (chaque lettre une seule fois).
- **Transposition** : le message est écrit en lignes sous le mot-clé, la dernière
  ligne est complétée par des `X`. Les colonnes sont lues de haut en bas dans
  l'ordre alphabétique des lettres du mot-clé (lettre répétée : de gauche à droite).
  Au déchiffrement, les `X` de bourrage restent en fin de message.

```
P O R T E      ordre de lecture : E(1) O(2) P(3) R(4) T(5)
---------
R E N D E      E : ESI   O : EVM   P : RZA   R : NOI   T : DUD
Z V O U S
A M I D I      -> ESIEVMRZANOIDUD
```

## Score de lisibilité

Pour signaler le candidat le plus probable d'une force brute, CryptoBox utilise un
modèle de **bigrammes** (paires de lettres) appris sur un texte français de référence
(Déclaration des droits de l'homme de 1789, [`cryptobox/corpus_fr.py`](cryptobox/corpus_fr.py)).
Un texte lisible enchaîne des paires fréquentes (`ON`, `NT`, `ES`, `QU`...), un texte
au hasard contient des paires rares (`HN`, `QZ`...). Le score est la log-probabilité
moyenne par paire : plus il est haut, plus le texte ressemble à du français.
Les 25 candidats restent toujours affichés pour vérification à l'œil.

## Tests

```bash
python3 -m unittest -v
```

Les tests couvrent les trois exemples de l'énoncé, des allers-retours
chiffrement/déchiffrement sur des textes et clés aléatoires, la validation des clés,
le multi-couches et le challenge du TP 1.

## Structure

```
cryptobox/
  text.py           normalisation A-Z
  caesar.py         César + force brute
  substitution.py   substitution (clé de 26 lettres)
  transposition.py  transposition par colonnes
  layers.py         multi-couches et cassage de la clé César
  analysis.py       score de lisibilité (bigrammes)
  corpus_fr.py      texte français de référence
  cli.py            ligne de commande et menu interactif
tests/              tests unitaires (unittest)
```

## Challenge TP 1 (binôme 01)

Message intercepté : `YQEBCKBWPQ`, chiffré dans l'ordre
transposition (`PORTE`) → César (clé inconnue) → substitution (`ICBEUOVJPFNRQGDYHATWXKZMSL`).

```bash
python3 -m cryptobox chain crack -l "trans:PORTE,caesar:?,sub:ICBEUOVJPFNRQGDYHATWXKZMSL" YQEBCKBWPQ
```

```
  k  texte                          score
 ...
 14  NPOUBHOFYY                      -3.37
 15  MONTAGNEXX                      -2.90  <- le plus lisible
 16  LNMSZFMDWW                      -4.52
 ...
Meilleur candidat : k = 15 -> MONTAGNEXX
```

Étapes : substitution retirée → `PMDCBVCTIM` ; César avec k = 15 → `AXONMGNETX` ;
transposition retirée → `MONTAGNEXX` (les deux `X` sont le bourrage).
Seule la clé 15 donne un texte lisible.

**Flag : `BSD{MONTAGNE}`**
