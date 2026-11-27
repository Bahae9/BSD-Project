"""Substitution monoalphabétique avec une clé de 26 lettres.

A est remplacé par la 1re lettre de la clé, B par la 2e, etc.
"""

from .text import ALPHABET, letter_index, normalize


def validate_key(key: str) -> str:
    """Vérifie que la clé est une permutation de l'alphabet (26 lettres, chacune une seule fois)."""
    key = normalize(key)
    if len(key) != 26:
        raise ValueError(f"la clé doit contenir 26 lettres (reçu : {len(key)})")
    missing = sorted(set(ALPHABET) - set(key))
    if missing:
        raise ValueError(
            "la clé doit contenir chaque lettre une seule fois "
            f"(lettres absentes : {''.join(missing)})"
        )
    return key


def encrypt(text: str, key: str) -> str:
    """Remplace chaque lettre M par key[position de M]."""
    key = validate_key(key)
    return "".join(key[letter_index(m)] for m in normalize(text))


def decrypt(text: str, key: str) -> str:
    """Opération inverse : on retrouve la position de C dans la clé."""
    key = validate_key(key)
    inverse = {cipher_letter: ALPHABET[i] for i, cipher_letter in enumerate(key)}
    return "".join(inverse[c] for c in normalize(text))
