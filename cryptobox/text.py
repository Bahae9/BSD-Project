"""Normalisation du texte selon les conventions du projet.

Convention : lettres majuscules A à Z uniquement, sans espaces ni accents.
"""

import unicodedata

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Ligatures qui ne se décomposent pas avec unicodedata
_LIGATURES = {"Œ": "OE", "Æ": "AE"}


def strip_accents(text: str) -> str:
    """Majuscules et accents retirés, sans toucher au reste (convention Vigenère, TP 2).

    >>> strip_accents("Clé à l'école")
    "CLE A L'ECOLE"
    """
    text = text.upper()
    for ligature, replacement in _LIGATURES.items():
        text = text.replace(ligature, replacement)
    # NFD sépare la lettre de son accent ("É" -> "E" + accent), puis on retire les accents
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def normalize(text: str) -> str:
    """Met le texte au format A-Z : majuscules, accents retirés, tout le reste supprimé.

    >>> normalize("Rendez-vous à midi !")
    'RENDEZVOUSAMIDI'
    """
    return "".join(ch for ch in strip_accents(text) if is_letter(ch))


def is_letter(ch: str) -> bool:
    return "A" <= ch <= "Z"


def letter_index(letter: str) -> int:
    """Position d'une lettre dans l'alphabet : A=0, B=1, ..., Z=25."""
    return ord(letter) - ord("A")


def index_letter(index: int) -> str:
    """Lettre correspondant à une position (modulo 26)."""
    return ALPHABET[index % 26]
