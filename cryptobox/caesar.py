"""Chiffre de César : C = (M + k) mod 26."""

from .text import index_letter, letter_index, normalize


def encrypt(text: str, key: int) -> str:
    """Chiffre : chaque lettre M devient C = (M + k) mod 26."""
    return "".join(index_letter(letter_index(m) + key) for m in normalize(text))


def decrypt(text: str, key: int) -> str:
    """Déchiffre : M = (C - k) mod 26."""
    return "".join(index_letter(letter_index(c) - key) for c in normalize(text))


def brute_force(text: str) -> list[tuple[int, str]]:
    """Teste les 25 clés possibles (k = 1 à 25) et renvoie [(k, texte déchiffré), ...]."""
    return [(key, decrypt(text, key)) for key in range(1, 26)]
