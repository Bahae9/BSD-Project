"""Chiffrement en plusieurs couches et cassage d'une clé César inconnue.

Une couche s'écrit « nom:clé », par exemple :
    caesar:3   sub:QWERTYUIOPASDFGHJKLZXCVBNM   trans:PORTE   vig:CLE
et « caesar:? » désigne une clé César inconnue, à retrouver par force brute.

Les couches sont toujours données dans l'ordre du CHIFFREMENT.
Pour déchiffrer, on les retire dans l'ordre inverse : la dernière couche
appliquée est la première retirée.
"""

from dataclasses import dataclass
from typing import Optional, Union

from . import caesar, substitution, transposition, vigenere
from .analysis import french_score
from .text import normalize

UNKNOWN = "?"

_CIPHERS = {
    "caesar": caesar,
    "substitution": substitution,
    "transposition": transposition,
    "vigenere": vigenere,
}

_ALIASES = {
    "vigenere": "vigenere", "vigenère": "vigenere", "vig": "vigenere", "v": "vigenere",
    "caesar": "caesar", "cesar": "caesar", "césar": "caesar", "c": "caesar",
    "substitution": "substitution", "sub": "substitution", "s": "substitution",
    "transposition": "transposition", "trans": "transposition", "t": "transposition",
}


@dataclass(frozen=True)
class Layer:
    cipher: str                   # "caesar", "substitution" ou "transposition"
    key: Optional[Union[int, str]]  # None = clé inconnue (César uniquement)

    def __str__(self) -> str:
        return f"{self.cipher}:{UNKNOWN if self.key is None else self.key}"

    def encrypt(self, text: str) -> str:
        self._require_key()
        return _CIPHERS[self.cipher].encrypt(text, self.key)

    def decrypt(self, text: str) -> str:
        self._require_key()
        return _CIPHERS[self.cipher].decrypt(text, self.key)

    def _require_key(self) -> None:
        if self.key is None:
            raise ValueError(f"la couche {self} a une clé inconnue : utilisez « crack »")


@dataclass(frozen=True)
class Candidate:
    key: int          # clé César testée
    plaintext: str    # texte obtenu après avoir retiré toutes les couches
    score: float      # french_score du texte (plus haut = plus lisible)


def parse_layer(spec: str) -> Layer:
    """Transforme « nom:clé » en Layer (et valide la clé tout de suite)."""
    name, sep, key = spec.partition(":")
    cipher = _ALIASES.get(name.strip().lower())
    if cipher is None or not sep:
        raise ValueError(
            f"couche invalide « {spec} » : attendu caesar:<k>, sub:<clé>, trans:<mot-clé> ou vig:<clé>"
        )
    key = key.strip()
    if key == UNKNOWN:
        if cipher != "caesar":
            raise ValueError("seule la clé César peut être inconnue (« caesar:? »)")
        return Layer(cipher, None)
    if cipher == "caesar":
        try:
            return Layer(cipher, int(key))
        except ValueError:
            raise ValueError(f"clé César invalide « {key} » : un entier est attendu") from None
    if cipher == "substitution":
        return Layer(cipher, substitution.validate_key(key))
    if cipher == "vigenere":
        return Layer(cipher, vigenere.validate_key(key))
    transposition.column_order(key)  # lève une erreur si le mot-clé est vide
    return Layer(cipher, normalize(key))


def parse_layers(specs: list[str]) -> list[Layer]:
    if not specs:
        raise ValueError("indiquez au moins une couche")
    return [parse_layer(spec) for spec in specs]


def encrypt_chain(text: str, layers: list[Layer]) -> str:
    """Applique les couches dans l'ordre donné."""
    for layer in layers:
        text = layer.encrypt(text)
    return text


def decrypt_chain(text: str, layers: list[Layer]) -> str:
    """Retire les couches dans l'ordre inverse du chiffrement."""
    for layer in reversed(layers):
        text = layer.decrypt(text)
    return text


def crack(text: str, layers: list[Layer]) -> list[Candidate]:
    """Force brute sur la couche César inconnue (« caesar:? »).

    Pour chacune des 25 clés, on retire TOUTES les couches (y compris celles
    qui suivent César dans le déchiffrement), puis on note la lisibilité du
    résultat. Les candidats sont renvoyés du plus lisible au moins lisible.
    """
    unknown = [i for i, layer in enumerate(layers) if layer.key is None]
    if len(unknown) != 1:
        raise ValueError("il faut exactement une couche « caesar:? » à casser")
    position = unknown[0]

    candidates = []
    for key in range(1, 26):
        trial = list(layers)
        trial[position] = Layer("caesar", key)
        plaintext = decrypt_chain(text, trial)
        candidates.append(Candidate(key, plaintext, french_score(plaintext)))
    return sorted(candidates, key=lambda c: c.score, reverse=True)
