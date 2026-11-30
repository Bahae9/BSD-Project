"""Casseur de Vigenère (TP 2, partie B).

Idée : avec une clé de longueur L, les lettres 1, 1+L, 1+2L... sont toutes
décalées par la même lettre de clé. Chaque colonne est donc un simple César.
En français, la lettre la plus fréquente est E : dans chaque colonne, la lettre
la plus fréquente est (très probablement) un E chiffré.

Algorithme, longueur L connue :
  1. garder seulement les lettres du texte chiffré ;
  2. découper en L colonnes : lettres 1, 1+L, 1+2L... dans la colonne 1, etc. ;
  3. dans chaque colonne, trouver la lettre la plus fréquente : c'est un E chiffré ;
  4. décalage = cette lettre - E (mod 26), la lettre de clé est celle de rang décalage ;
  5. assembler les L lettres : c'est la clé, puis déchiffrer pour vérifier.

Longueur inconnue : on essaie L = 2 à 10 et on garde la plus petite longueur
qui donne un texte lisible (les multiples de la bonne longueur donnent aussi un
texte lisible, avec la clé répétée : IQLIB -> IQLIBIQLIB).
"""

from dataclasses import dataclass

from . import vigenere
from .analysis import french_score
from .text import ALPHABET, index_letter, letter_index, normalize

MIN_LENGTH, MAX_LENGTH = 2, 10

# Un texte est jugé lisible si son score est proche du meilleur score obtenu
SCORE_TOLERANCE = 0.25
# En dessous de ce score, même le meilleur candidat n'est pas du français
READABLE_SCORE = -3.0


@dataclass(frozen=True)
class Column:
    number: int        # numéro de colonne (à partir de 1)
    size: int          # nombre de lettres dans la colonne
    top_letter: str    # lettre la plus fréquente = E chiffré
    top_count: int     # nombre d'apparitions de cette lettre
    shift: int         # top_letter - E (mod 26)
    key_letter: str    # lettre de rang shift


@dataclass(frozen=True)
class KeyGuess:
    length: int
    key: str
    columns: list[Column]
    plaintext: str      # texte déchiffré avec cette clé (mise en forme conservée)
    score: float        # lisibilité (analysis.french_score), plus haut = mieux
    coincidence: float  # indice de coïncidence moyen des colonnes

    @property
    def readable(self) -> bool:
        return self.score >= READABLE_SCORE


def split_columns(letters: str, length: int) -> list[str]:
    """Colonne i = lettres i, i+L, i+2L... (indices à partir de 0)."""
    return [letters[i::length] for i in range(length)]


def letter_counts(column: str) -> dict[str, int]:
    counts = {letter: 0 for letter in ALPHABET}
    for letter in column:
        counts[letter] += 1
    return counts


def most_frequent(column: str) -> tuple[str, int]:
    """Lettre la plus fréquente (en cas d'égalité, la première dans l'alphabet)."""
    counts = letter_counts(column)
    best = max(ALPHABET, key=lambda letter: counts[letter])
    return best, counts[best]


def index_of_coincidence(column: str) -> float:
    """Probabilité que deux lettres prises au hasard soient identiques.

    ~0,078 pour du français, ~0,038 pour des lettres au hasard : une colonne
    chiffrée par une seule lettre de clé garde l'indice du français.
    """
    n = len(column)
    if n < 2:
        return 0.0
    return sum(c * (c - 1) for c in letter_counts(column).values()) / (n * (n - 1))


def analyze_column(number: int, column: str) -> Column:
    top_letter, top_count = most_frequent(column)
    shift = (letter_index(top_letter) - letter_index("E")) % 26
    return Column(number, len(column), top_letter, top_count, shift, index_letter(shift))


def find_key(text: str, length: int) -> KeyGuess:
    """Retrouve la clé de longueur connue (étapes 1 à 5)."""
    letters = normalize(text)
    if length < 1:
        raise ValueError("la longueur de clé doit être au moins 1")
    if len(letters) < length:
        raise ValueError(f"texte trop court ({len(letters)} lettres) pour une clé de {length} lettres")
    columns = [analyze_column(i + 1, col) for i, col in enumerate(split_columns(letters, length))]
    key = "".join(col.key_letter for col in columns)
    plaintext = vigenere.decrypt(text, key)
    coincidence = sum(index_of_coincidence(c) for c in split_columns(letters, length)) / length
    return KeyGuess(length, key, columns, plaintext, french_score(plaintext), coincidence)


def guess_length(text: str, min_length: int = MIN_LENGTH,
                 max_length: int = MAX_LENGTH) -> tuple[KeyGuess, list[KeyGuess]]:
    """Essaie chaque longueur et garde la plus petite qui donne un texte lisible.

    Renvoie (meilleure proposition, toutes les propositions).
    """
    if not 1 <= min_length <= max_length:
        raise ValueError("intervalle de longueurs invalide")
    guesses = [find_key(text, length) for length in range(min_length, max_length + 1)
               if length <= len(normalize(text))]
    if not guesses:
        raise ValueError("texte trop court")
    best_score = max(g.score for g in guesses)
    readable = [g for g in guesses if g.score >= best_score - SCORE_TOLERANCE]
    return readable[0], guesses  # guesses est trié par longueur croissante
