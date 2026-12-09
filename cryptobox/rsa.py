"""RSA jouet (TP 3, partie A), codé à la main.

Pas de bibliothèque RSA, et pas de puissance modulaire toute faite : la fonction
`puissance_mod` est écrite avec une simple boucle (pas de pow(m, e, n)).

Fabrication des clés à partir de p, q et e :
    n   = p × q
    phi = (p - 1) × (q - 1)
    d   = le premier nombre tel que (e × d) mod phi = 1

Chiffrement d'un nombre m :  c = m^e mod n
Déchiffrement d'un nombre c : m = c^d mod n

Conventions pour les mots : A = 0, B = 1, ..., Z = 25, chaque lettre est
chiffrée seule (un mot de 8 lettres donne 8 nombres), et il faut n > 25 pour
que chaque lettre tienne dans un nombre plus petit que n.
"""

from dataclasses import dataclass

from .text import index_letter, letter_index, normalize

# n doit être strictement plus grand que la plus grande lettre (Z = 25)
MIN_N = 26


@dataclass(frozen=True)
class KeyPair:
    """Les deux clés et tout ce qui a servi à les fabriquer."""

    p: int
    q: int
    e: int
    n: int
    phi: int
    d: int

    @property
    def public(self) -> tuple[int, int]:
        """Clé publique (n, e) : sert à chiffrer."""
        return self.n, self.e

    @property
    def private(self) -> tuple[int, int]:
        """Clé privée (n, d) : sert à déchiffrer."""
        return self.n, self.d


# --------------------------------------------------------------------------- outils

def puissance_mod(m: int, e: int, n: int) -> int:
    """m^e mod n, calculé à la main : r = 1, puis e fois r = (r × m) mod n.

    On applique le « mod n » à chaque tour : les nombres restent petits, et on
    n'a jamais besoin de calculer m^e en entier.

    >>> puissance_mod(9, 3, 55)
    14
    """
    if e < 0:
        raise ValueError("l'exposant doit être positif ou nul")
    if n < 1:
        raise ValueError("le modulo doit être au moins 1")
    r = 1
    for _ in range(e):
        r = (r * m) % n
    return r


def is_prime(number: int) -> bool:
    """Teste si un nombre est premier (essai des diviseurs 2, 3, 4...)."""
    if number < 2:
        return False
    divisor = 2
    while divisor * divisor <= number:
        if number % divisor == 0:
            return False
        divisor += 1
    return True


def is_valid_e(e: int, phi: int) -> bool:
    """Vérifie e : aucun nombre de 2 à e ne doit diviser à la fois e et phi."""
    return not any(e % i == 0 and phi % i == 0 for i in range(2, e + 1))


def find_d(e: int, phi: int) -> int:
    """Cherche d en essayant 1, 2, 3... jusqu'à ce que (e × d) mod phi = 1."""
    for d in range(1, phi + 1):
        if (e * d) % phi == 1:
            return d
    raise ValueError(f"aucun d trouvé pour e = {e} et phi = {phi}")


def factor(n: int) -> tuple[int, int]:
    """Retrouve p et q en essayant les diviseurs de n : 2, 3, 4...

    On s'arrête dès que p × p dépasse n : au-delà, le plus petit diviseur
    aurait déjà été trouvé.
    """
    p = 2
    while p * p <= n:
        if n % p == 0:
            return p, n // p
        p += 1
    raise ValueError(f"n = {n} est premier : il n'est pas le produit de deux nombres")


# --------------------------------------------------------------------------- clés

def make_keys(p: int, q: int, e: int) -> KeyPair:
    """Fabrique les clés à partir de p, q et e."""
    for name, value in (("p", p), ("q", q)):
        if not is_prime(value):
            raise ValueError(f"{name} = {value} n'est pas un nombre premier")
    if p == q:
        raise ValueError("p et q doivent être différents")
    n, phi = p * q, (p - 1) * (q - 1)
    if n < MIN_N:
        raise ValueError(f"n = {n} est trop petit : il faut n > 25 pour chiffrer les lettres")
    if not 1 < e < phi:
        raise ValueError(f"e = {e} doit être compris entre 2 et phi - 1 (phi = {phi})")
    if not is_valid_e(e, phi):
        raise ValueError(f"e = {e} ne convient pas : il a un diviseur commun avec phi = {phi}")
    return KeyPair(p, q, e, n, phi, find_d(e, phi))


def break_public_key(n: int, e: int) -> KeyPair:
    """Casse une clé publique : retrouve p et q, puis phi et d."""
    p, q = factor(n)
    return make_keys(p, q, e)


# --------------------------------------------------------------------------- nombres

def encrypt_number(m: int, n: int, e: int) -> int:
    """c = m^e mod n."""
    if not 0 <= m < n:
        raise ValueError(f"le nombre {m} doit être compris entre 0 et n - 1 (n = {n})")
    return puissance_mod(m, e, n)


def decrypt_number(c: int, n: int, d: int) -> int:
    """m = c^d mod n."""
    if not 0 <= c < n:
        raise ValueError(f"le nombre {c} doit être compris entre 0 et n - 1 (n = {n})")
    return puissance_mod(c, d, n)


# --------------------------------------------------------------------------- mots

def encrypt_word(word: str, n: int, e: int) -> list[int]:
    """Chiffre un mot lettre par lettre : A = 0, B = 1, ..., Z = 25."""
    if n < MIN_N:
        raise ValueError(f"n = {n} est trop petit : il faut n > 25 pour chiffrer les lettres")
    word = normalize(word)
    if not word:
        raise ValueError("le mot ne contient aucune lettre A-Z")
    return [puissance_mod(letter_index(letter), e, n) for letter in word]


def decrypt_word(numbers: list[int], n: int, d: int) -> str:
    """Déchiffre une suite de nombres et retrouve le mot."""
    if not numbers:
        raise ValueError("aucun nombre à déchiffrer")
    letters = []
    for c in numbers:
        m = decrypt_number(c, n, d)
        if m > 25:
            raise ValueError(
                f"le nombre {c} donne {m}, qui n'est pas une lettre (A = 0 ... Z = 25) : "
                "la clé est sans doute fausse"
            )
        letters.append(index_letter(m))
    return "".join(letters)
