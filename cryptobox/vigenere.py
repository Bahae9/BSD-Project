"""Chiffre de Vigenère : César avec un décalage différent pour chaque lettre.

La lettre de clé K (A = 0, B = 1, ..., Z = 25) donne le décalage :
    chiffrement   C = (M + K) mod 26
    déchiffrement M = (C - K) mod 26

Conventions (TP 2) :
  - tout en majuscules, accents retirés : « Clé à l'école » -> « CLE A L'ECOLE » ;
  - espaces, chiffres et ponctuation sont recopiés tels quels ;
  - la clé n'avance que sur les lettres.

Exemple, clé CLE :
    A T T A Q U E   A   L ' A U B E
    C L E C L E C   L   E   C L E C      (la clé saute l'espace et l'apostrophe)
    C E X C B Y G   L   P ' C F F G
"""

from .text import index_letter, is_letter, letter_index, normalize, strip_accents


def validate_key(key: str) -> str:
    """La clé est un mot : on n'en garde que les lettres A-Z."""
    key = normalize(key)
    if not key:
        raise ValueError("la clé Vigenère doit contenir au moins une lettre")
    return key


def _shift(text: str, key: str, direction: int) -> str:
    key = validate_key(key)
    result = []
    position = 0  # position dans la clé : n'avance que sur les lettres
    for ch in strip_accents(text):
        if is_letter(ch):
            shift = letter_index(key[position % len(key)])
            result.append(index_letter(letter_index(ch) + direction * shift))
            position += 1
        else:
            result.append(ch)  # espace, chiffre, ponctuation : recopié tel quel
    return "".join(result)


def encrypt(text: str, key: str) -> str:
    return _shift(text, key, +1)


def decrypt(text: str, key: str) -> str:
    return _shift(text, key, -1)
