"""Tests des trois chiffrements : exemples de l'énoncé + propriétés générales."""

import random
import unittest

from cryptobox import caesar, substitution, transposition
from cryptobox.text import ALPHABET, normalize


def random_text(rng: random.Random, length: int) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(length))


class TestNormalize(unittest.TestCase):
    def test_uppercase_no_spaces_no_accents(self):
        self.assertEqual(normalize("Rendez-vous à midi !"), "RENDEZVOUSAMIDI")
        self.assertEqual(normalize("Élève, cœur, ça"), "ELEVECOEURCA")


class TestCaesar(unittest.TestCase):
    def test_enonce(self):
        self.assertEqual(caesar.encrypt("BONJOUR", 3), "ERQMRXU")
        self.assertEqual(caesar.decrypt("ERQMRXU", 3), "BONJOUR")

    def test_wraps_around(self):
        self.assertEqual(caesar.encrypt("XYZ", 3), "ABC")
        self.assertEqual(caesar.encrypt("ABC", 29), "DEF")   # 29 = 3 mod 26
        self.assertEqual(caesar.encrypt("DEF", -3), "ABC")

    def test_brute_force_tests_25_keys(self):
        results = caesar.brute_force("ERQMRXU")
        self.assertEqual([k for k, _ in results], list(range(1, 26)))
        self.assertIn((3, "BONJOUR"), results)

    def test_roundtrip(self):
        rng = random.Random(1)
        for _ in range(100):
            text, key = random_text(rng, 30), rng.randint(0, 100)
            self.assertEqual(caesar.decrypt(caesar.encrypt(text, key), key), text)


class TestSubstitution(unittest.TestCase):
    KEY = "QWERTYUIOPASDFGHJKLZXCVBNM"

    def test_enonce(self):
        self.assertEqual(substitution.encrypt("ATTAQUE", self.KEY), "QZZQJXT")
        self.assertEqual(substitution.decrypt("QZZQJXT", self.KEY), "ATTAQUE")

    def test_identity_key(self):
        self.assertEqual(substitution.encrypt("HELLO", ALPHABET), "HELLO")

    def test_invalid_keys(self):
        with self.assertRaises(ValueError):
            substitution.encrypt("A", "ABC")                       # trop courte
        with self.assertRaises(ValueError):
            substitution.encrypt("A", "A" * 26)                    # lettres répétées

    def test_roundtrip(self):
        rng = random.Random(2)
        for _ in range(100):
            key = "".join(rng.sample(ALPHABET, 26))
            text = random_text(rng, 30)
            self.assertEqual(substitution.decrypt(substitution.encrypt(text, key), key), text)


class TestTransposition(unittest.TestCase):
    def test_enonce(self):
        self.assertEqual(transposition.encrypt("RENDEZVOUSAMIDI", "PORTE"), "ESIEVMRZANOIDUD")
        self.assertEqual(transposition.decrypt("ESIEVMRZANOIDUD", "PORTE"), "RENDEZVOUSAMIDI")

    def test_column_order(self):
        self.assertEqual(transposition.column_order("PORTE"), [4, 1, 0, 2, 3])
        # lettre répétée : de gauche à droite
        self.assertEqual(transposition.column_order("ABA"), [0, 2, 1])

    def test_padding_with_x(self):
        # ATTAQUE sous CLE : C L E / A T T / A Q U / E X X -> ordre C(0) E(2) L(1)
        self.assertEqual(transposition.encrypt("ATTAQUE", "CLE"), "AAETUXTQX")
        self.assertEqual(transposition.decrypt("AAETUXTQX", "CLE"), "ATTAQUEXX")

    def test_decrypt_rejects_bad_length(self):
        with self.assertRaises(ValueError):
            transposition.decrypt("ABCD", "PORTE")

    def test_roundtrip(self):
        rng = random.Random(3)
        for _ in range(100):
            keyword = random_text(rng, rng.randint(1, 10))
            text = random_text(rng, rng.randint(1, 40))
            decrypted = transposition.decrypt(transposition.encrypt(text, keyword), keyword)
            self.assertEqual(decrypted.rstrip("X"), text.rstrip("X"))
            self.assertTrue(decrypted.startswith(text))


if __name__ == "__main__":
    unittest.main()
