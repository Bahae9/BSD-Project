"""Tests du TP 3, partie A : RSA jouet et challenges du groupe 1."""

import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from cryptobox import rsa
from cryptobox.cli import main
from cryptobox.text import ALPHABET

CHALLENGES = Path(__file__).resolve().parent.parent / "challenges" / "tp3"

# (p, q, e) de quelques clés de test, dont celles des deux challenges
KEY_SETS = [(5, 11, 3), (61, 53, 17), (37, 61, 11), (157, 193, 17)]


def read_numbers(name: str) -> list[int]:
    return [int(part) for part in (CHALLENGES / name).read_text().split()]


class TestPuissanceMod(unittest.TestCase):
    def test_enonce(self):
        self.assertEqual(rsa.puissance_mod(9, 3, 55), 14)
        self.assertEqual(rsa.puissance_mod(14, 27, 55), 9)

    def test_matches_plain_exponentiation(self):
        """m^e mod n, calculé par la boucle, doit valoir (m ** e) % n."""
        for m in range(0, 12):
            for e in range(0, 8):
                for n in (55, 3233, 2257):
                    with self.subTest(m=m, e=e, n=n):
                        self.assertEqual(rsa.puissance_mod(m, e, n), (m ** e) % n)

    def test_exponent_zero_gives_one(self):
        self.assertEqual(rsa.puissance_mod(7, 0, 55), 1)

    def test_rejects_negative_exponent(self):
        with self.assertRaises(ValueError):
            rsa.puissance_mod(2, -1, 55)


class TestKeys(unittest.TestCase):
    def test_enonce_small(self):
        key = rsa.make_keys(5, 11, 3)
        self.assertEqual((key.n, key.phi, key.d), (55, 40, 27))
        self.assertEqual((key.public, key.private), ((55, 3), (55, 27)))

    def test_enonce_classic(self):
        key = rsa.make_keys(61, 53, 17)
        self.assertEqual((key.n, key.d), (3233, 2753))

    def test_is_prime(self):
        self.assertEqual([n for n in range(2, 30) if rsa.is_prime(n)],
                         [2, 3, 5, 7, 11, 13, 17, 19, 23, 29])
        self.assertFalse(rsa.is_prime(1))

    def test_valid_e(self):
        self.assertTrue(rsa.is_valid_e(3, 40))
        self.assertFalse(rsa.is_valid_e(5, 40))   # 5 divise 5 et 40
        self.assertFalse(rsa.is_valid_e(4, 40))   # 2 divise 4 et 40

    def test_find_d(self):
        self.assertEqual(rsa.find_d(3, 40), 27)
        self.assertEqual(rsa.find_d(17, 3120), 2753)

    def test_factor(self):
        self.assertEqual(rsa.factor(55), (5, 11))
        self.assertEqual(rsa.factor(30301), (157, 193))
        with self.assertRaises(ValueError):
            rsa.factor(37)  # nombre premier

    def test_invalid_keys(self):
        for p, q, e, reason in [
            (4, 11, 3, "p n'est pas premier"),
            (5, 10, 3, "q n'est pas premier"),
            (5, 5, 3, "p et q identiques"),
            (3, 5, 3, "n = 15, trop petit pour les lettres"),
            (5, 11, 5, "e a un diviseur commun avec phi"),
            (5, 11, 1, "e trop petit"),
        ]:
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                rsa.make_keys(p, q, e)


class TestNumbersAndWords(unittest.TestCase):
    def test_enonce(self):
        self.assertEqual(rsa.encrypt_number(9, 55, 3), 14)
        self.assertEqual(rsa.decrypt_number(14, 55, 27), 9)
        self.assertEqual(rsa.encrypt_word("BSD", 55, 3), [1, 2, 27])
        self.assertEqual(rsa.encrypt_number(65, 3233, 17), 2790)

    def test_one_number_per_letter(self):
        self.assertEqual(len(rsa.encrypt_word("MONTAGNE", 55, 3)), 8)

    def test_roundtrip_whole_alphabet(self):
        for p, q, e in KEY_SETS:
            key = rsa.make_keys(p, q, e)
            with self.subTest(key=(p, q, e)):
                numbers = rsa.encrypt_word(ALPHABET, key.n, key.e)
                self.assertEqual(rsa.decrypt_word(numbers, key.n, key.d), ALPHABET)

    def test_word_is_normalized(self):
        self.assertEqual(rsa.encrypt_word("B s D !", 55, 3), [1, 2, 27])

    def test_rejects_number_outside_range(self):
        with self.assertRaises(ValueError):
            rsa.encrypt_number(60, 55, 3)

    def test_wrong_key_is_detected(self):
        """Une mauvaise clé donne un nombre > 25, qui n'est pas une lettre."""
        with self.assertRaises(ValueError):
            rsa.decrypt_word([1026], 2257, 99)

    def test_n_too_small_for_letters(self):
        with self.assertRaises(ValueError):
            rsa.encrypt_word("A", 15, 3)


class TestChallengeTP3(unittest.TestCase):
    def test_flag_rsa_private_key(self):
        numbers = read_numbers("rsa_prive.txt")
        self.assertEqual(len(numbers), 8)
        self.assertEqual(rsa.decrypt_word(numbers, 2257, 1571), "LKLETNGE")

    def test_flag_rsa_broken_public_key(self):
        key = rsa.break_public_key(30301, 17)
        self.assertEqual((key.p, key.q, key.phi, key.d), (157, 193, 29952, 15857))
        self.assertEqual(rsa.decrypt_word(read_numbers("rsa_public.txt"), key.n, key.d),
                         "YZXGZPLH")

    def test_flags_re_encrypt_to_the_ciphertexts(self):
        """Preuve que les clés sont les bonnes : on retrouve les messages chiffrés."""
        self.assertEqual(rsa.encrypt_word("LKLETNGE", 2257, 11), read_numbers("rsa_prive.txt"))
        self.assertEqual(rsa.encrypt_word("YZXGZPLH", 30301, 17), read_numbers("rsa_public.txt"))

    def test_cli(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["rsa", "decrypt", "-n", "2257", "-d", "1571",
                                   "-f", str(CHALLENGES / "rsa_prive.txt")]), 0)
            self.assertEqual(main(["rsa", "crack", "-n", "30301", "-e", "17",
                                   "-f", str(CHALLENGES / "rsa_public.txt")]), 0)
        self.assertIn("LKLETNGE", out.getvalue())
        self.assertIn("YZXGZPLH", out.getvalue())


if __name__ == "__main__":
    unittest.main()
