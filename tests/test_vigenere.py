"""Tests du TP 2 : module Vigenère, casseur, et challenge du groupe 1."""

import random
import unittest
from pathlib import Path

from cryptobox import vigenere
from cryptobox.corpus_fr import CORPUS
from cryptobox.text import ALPHABET, strip_accents
from cryptobox.vigenere_crack import find_key, guess_length, most_frequent, split_columns

CHALLENGES = Path(__file__).resolve().parent.parent / "challenges" / "tp2"


def read_challenge(name: str) -> str:
    return (CHALLENGES / name).read_text(encoding="utf-8")


def minimal_period(key: str) -> str:
    """ABAB -> AB : le casseur renvoie toujours la plus petite clé équivalente."""
    for p in range(1, len(key) + 1):
        if len(key) % p == 0 and key[:p] * (len(key) // p) == key:
            return key[:p]
    return key


class TestVigenere(unittest.TestCase):
    def test_enonce(self):
        self.assertEqual(vigenere.encrypt("ATTAQUE A L'AUBE", "CLE"), "CEXCBYG L P'CFFG")
        self.assertEqual(vigenere.encrypt("LA CLE, 14H", "TP"), "EP VAX, 14W")
        self.assertEqual(vigenere.decrypt("CEXCBYG L P'CFFG", "CLE"), "ATTAQUE A L'AUBE")
        self.assertEqual(vigenere.decrypt("EP VAX, 14W", "TP"), "LA CLE, 14H")

    def test_uppercase_and_accents(self):
        self.assertEqual(strip_accents("Clé à l'école"), "CLE A L'ECOLE")
        self.assertEqual(vigenere.encrypt("attaque à l'aube", "cle"), "CEXCBYG L P'CFFG")

    def test_key_only_advances_on_letters(self):
        # sans la convention, l'espace consommerait le B de la clé
        self.assertEqual(vigenere.encrypt("A B", "AB"), "A C")
        self.assertEqual(vigenere.encrypt("A, 1 2 ! B", "AB"), "A, 1 2 ! C")

    def test_layout_is_kept(self):
        text = "LIGNE 1,\nLIGNE 2 : FIN.\n"
        encrypted = vigenere.encrypt(text, "CLE")
        self.assertEqual([len(line) for line in encrypted.split("\n")],
                         [len(line) for line in text.split("\n")])
        self.assertEqual(vigenere.decrypt(encrypted, "CLE"), text)

    def test_key_a_is_identity(self):
        self.assertEqual(vigenere.encrypt("BONJOUR", "A"), "BONJOUR")

    def test_invalid_key(self):
        with self.assertRaises(ValueError):
            vigenere.encrypt("TEXTE", "123")

    def test_roundtrip(self):
        rng = random.Random(4)
        for _ in range(100):
            key = "".join(rng.choice(ALPHABET) for _ in range(rng.randint(1, 12)))
            text = "".join(rng.choice(ALPHABET + " ,.'0123456789") for _ in range(60))
            self.assertEqual(vigenere.decrypt(vigenere.encrypt(text, key), key), text)


class TestBreaker(unittest.TestCase):
    def test_split_columns(self):
        self.assertEqual(split_columns("ABCDEFG", 3), ["ADG", "BE", "CF"])

    def test_most_frequent(self):
        self.assertEqual(most_frequent("ABRACADABRA"), ("A", 5))
        self.assertEqual(most_frequent("BA"), ("A", 1))  # égalité : ordre alphabétique

    def test_works_on_any_long_french_text(self):
        """Clés aléatoires de 2 à 10 lettres sur plusieurs textes français."""
        texts = [
            CORPUS,
            vigenere.decrypt(read_challenge("casseur.txt"), "LGPCSX"),
            vigenere.decrypt(read_challenge("bonus.txt"), "IQLIB"),
        ]
        rng = random.Random(5)
        for text in texts:
            for length in range(2, 11):
                key = "".join(rng.choice(ALPHABET) for _ in range(length))
                ciphertext = vigenere.encrypt(text, key)
                with self.subTest(key=key, text=text[:20]):
                    self.assertEqual(find_key(ciphertext, length).key, key)
                    guess, _ = guess_length(ciphertext)
                    self.assertEqual(guess.key, minimal_period(key))


class TestChallengeTP2(unittest.TestCase):
    def test_step1_flag_vigenere(self):
        decrypted = vigenere.decrypt(read_challenge("flag_vigenere.txt"), "HUUJDNLHRZ")
        self.assertEqual(decrypted.strip(), "POBTVCJK")

    def test_step2_breaker_known_length(self):
        guess = find_key(read_challenge("casseur.txt"), 6)
        self.assertEqual(guess.key, "LGPCSX")
        self.assertTrue(guess.plaintext.startswith("LE DESERT N'EST PAS VIDE"))

    def test_bonus_unknown_length(self):
        guess, guesses = guess_length(read_challenge("bonus.txt"))
        self.assertEqual([g.length for g in guesses], list(range(2, 11)))
        self.assertEqual((guess.length, guess.key), (5, "IQLIB"))
        self.assertTrue(guess.plaintext.startswith("PENDANT DES SIECLES"))


if __name__ == "__main__":
    unittest.main()
