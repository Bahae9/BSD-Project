"""Empreintes SHA-256 (TP 3, partie B).

Ici, contrairement au reste de CryptoBox, on utilise la bibliothèque standard
(`hashlib`) : l'énoncé le demande explicitement.

Une empreinte (hash) est une « signature » de 64 caractères hexadécimaux
calculée à partir d'un contenu. Le même contenu donne toujours la même
empreinte, et le moindre changement (un seul caractère) la change entièrement.
On ne peut pas revenir du hash au contenu : pour retrouver un mot de passe, il
faut essayer tous les mots possibles et comparer les empreintes.
"""

import hashlib
from dataclasses import dataclass
from itertools import product

from .text import ALPHABET

# Taille des morceaux lus dans un fichier : inutile de le charger en entier en mémoire
CHUNK_SIZE = 65536

HASH_LENGTH = 64  # une empreinte SHA-256 fait 64 caractères hexadécimaux


@dataclass(frozen=True)
class Comparison:
    """Résultat de la comparaison de deux fichiers."""

    first: str          # chemin du premier fichier
    second: str         # chemin du second
    first_hash: str
    second_hash: str

    @property
    def identical(self) -> bool:
        return self.first_hash == self.second_hash


@dataclass(frozen=True)
class Search:
    """Résultat d'une recherche de mot de passe par force brute."""

    password: str | None   # None si aucun mot ne correspond
    tried: int             # nombre de mots essayés
    total: int             # nombre de mots possibles

    @property
    def found(self) -> bool:
        return self.password is not None


def hash_text(text: str) -> str:
    """Empreinte SHA-256 d'un texte (encodé en UTF-8).

    >>> hash_text("abc")[:16]
    'ba7816bf8f01cfea'
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_file(path: str) -> str:
    """Empreinte SHA-256 d'un fichier, lu par morceaux."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def compare_files(first: str, second: str) -> Comparison:
    """Compare deux fichiers : identiques ou modifiés ?"""
    return Comparison(first, second, hash_file(first), hash_file(second))


def validate_hash(digest: str) -> str:
    """Vérifie qu'une empreinte a bien la forme attendue (64 caractères hexadécimaux)."""
    digest = digest.strip().lower()
    if len(digest) != HASH_LENGTH or any(ch not in "0123456789abcdef" for ch in digest):
        raise ValueError(
            f"« {digest} » n'est pas une empreinte SHA-256 "
            f"({HASH_LENGTH} caractères hexadécimaux attendus)"
        )
    return digest


def find_password(digest: str, length: int = 4, alphabet: str = ALPHABET) -> Search:
    """Essaie tous les mots (AAAA, AAAB... ZZZZ) jusqu'à retrouver l'empreinte.

    C'est une attaque par force brute : elle ne marche que parce que l'espace de
    recherche est minuscule (26^4 = 456 976 mots de 4 lettres majuscules).
    """
    digest = validate_hash(digest)
    if length < 1:
        raise ValueError("la longueur doit être au moins 1")
    total = len(alphabet) ** length
    for tried, letters in enumerate(product(alphabet, repeat=length), start=1):
        candidate = "".join(letters)
        if hash_text(candidate) == digest:
            return Search(candidate, tried, total)
    return Search(None, total, total)
