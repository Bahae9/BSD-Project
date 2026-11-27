"""Score de « lisibilité » d'un texte, pour classer les candidats d'une force brute.

Modèle de bigrammes : on apprend sur un texte français de référence la
probabilité qu'une lettre b suive une lettre a (P(b | a)). Un texte lisible
enchaîne des paires fréquentes (ON, NT, ES, QU...) ; un texte au hasard
contient des paires rares (HN, QZ, WK...).

Le score est la log-probabilité moyenne par paire de lettres (plus haut = mieux).
Sur un texte très court, ce n'est qu'une aide : il faut toujours relire les candidats.
"""

import math

from .corpus_fr import CORPUS
from .text import ALPHABET, normalize

# Lissage : une paire jamais vue dans le corpus n'a pas une probabilité nulle
_SMOOTHING = 0.5


def _train(corpus: str) -> dict[str, float]:
    text = normalize(corpus)
    pair_counts = {a + b: 0 for a in ALPHABET for b in ALPHABET}
    first_counts = {a: 0 for a in ALPHABET}
    for a, b in zip(text, text[1:]):
        pair_counts[a + b] += 1
        first_counts[a] += 1
    return {
        pair: math.log((count + _SMOOTHING) / (first_counts[pair[0]] + 26 * _SMOOTHING))
        for pair, count in pair_counts.items()
    }


_LOG_BIGRAMS = _train(CORPUS)


def french_score(text: str, ignore_padding: bool = True) -> float:
    """Log-probabilité moyenne par paire de lettres sous le modèle « français ».

    Avec ignore_padding, les X de bourrage en fin de texte (transposition)
    ne sont pas comptés.
    """
    text = normalize(text)
    if ignore_padding:
        text = text.rstrip("X") or text
    if len(text) < 2:
        return float("-inf")
    pairs = [a + b for a, b in zip(text, text[1:])]
    return sum(_LOG_BIGRAMS[pair] for pair in pairs) / len(pairs)
