"""Transposition par colonnes avec un mot-clé.

Chiffrement :
  1. on écrit le message en lignes sous le mot-clé
     (la dernière ligne est complétée par des X) ;
  2. on numérote les colonnes dans l'ordre alphabétique des lettres du mot-clé
     (en cas de lettre répétée, de gauche à droite) ;
  3. on lit chaque colonne de haut en bas, dans cet ordre.

Exemple avec le mot-clé PORTE et RENDEZVOUSAMIDI :

    P O R T E        ordre : E=1 O=2 P=3 R=4 T=5
    3 2 4 5 1
    ---------
    R E N D E        E : ESI   O : EVM   P : RZA   R : NOI   T : DUD
    Z V O U S
    A M I D I        -> ESIEVMRZANOIDUD
"""

from .text import normalize

PADDING = "X"


def column_order(keyword: str) -> list[int]:
    """Indices des colonnes dans l'ordre de lecture.

    >>> column_order("PORTE")
    [4, 1, 0, 2, 3]
    """
    keyword = normalize(keyword)
    if not keyword:
        raise ValueError("le mot-clé doit contenir au moins une lettre")
    return sorted(range(len(keyword)), key=lambda i: (keyword[i], i))


def encrypt(text: str, keyword: str) -> str:
    order = column_order(keyword)
    width = len(order)
    text = normalize(text)
    text += PADDING * (-len(text) % width)  # compléter la dernière ligne
    rows = [text[i:i + width] for i in range(0, len(text), width)]
    return "".join(row[col] for col in order for row in rows)


def decrypt(text: str, keyword: str) -> str:
    """Opération inverse. Les X de bourrage restent à la fin du texte clair."""
    order = column_order(keyword)
    width = len(order)
    text = normalize(text)
    if len(text) % width:
        raise ValueError(
            f"la longueur du texte ({len(text)}) doit être un multiple "
            f"de la longueur du mot-clé ({width})"
        )
    height = len(text) // width
    # Le chiffré est la concaténation des colonnes dans l'ordre de lecture :
    # on redécoupe en colonnes et on remet chacune à sa place.
    columns = [""] * width
    for rank, col in enumerate(order):
        columns[col] = text[rank * height:(rank + 1) * height]
    return "".join(columns[col][row] for row in range(height) for col in range(width))
