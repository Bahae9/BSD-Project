"""Tests du chiffrement multi-couches et du challenge du TP 1."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cryptobox.cli import main
from cryptobox.layers import Layer, crack, decrypt_chain, encrypt_chain, parse_layer, parse_layers

SUB_KEY = "ICBEUOVJPFNRQGDYHATWXKZMSL"
CHALLENGE = "YQEBCKBWPQ"
# Ordre de chiffrement du binôme 01 : transposition, puis César, puis substitution
CHALLENGE_LAYERS = ["trans:PORTE", "caesar:?", f"sub:{SUB_KEY}"]


class TestParse(unittest.TestCase):
    def test_aliases_and_keys(self):
        self.assertEqual(parse_layer("caesar:3"), Layer("caesar", 3))
        self.assertEqual(parse_layer("César:3"), Layer("caesar", 3))
        self.assertEqual(parse_layer("caesar:?"), Layer("caesar", None))
        self.assertEqual(parse_layer("trans:porte"), Layer("transposition", "PORTE"))
        self.assertEqual(parse_layer(f"sub:{SUB_KEY}"), Layer("substitution", SUB_KEY))

    def test_invalid(self):
        for spec in ("vigenere:ABC", "caesar", "caesar:abc", "sub:ABC", "sub:?", "trans:123"):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                parse_layer(spec)


class TestChain(unittest.TestCase):
    def test_layers_removed_in_reverse_order(self):
        layers = parse_layers(["trans:PORTE", "caesar:7", f"sub:{SUB_KEY}"])
        plaintext = "RENDEZVOUSAMIDI"
        ciphertext = encrypt_chain(plaintext, layers)
        self.assertNotEqual(ciphertext, plaintext)
        self.assertEqual(decrypt_chain(ciphertext, layers), plaintext)

    def test_unknown_key_cannot_be_used_directly(self):
        with self.assertRaises(ValueError):
            decrypt_chain(CHALLENGE, parse_layers(CHALLENGE_LAYERS))

    def test_crack_finds_key_when_caesar_is_not_last_removed(self):
        layers = parse_layers(["trans:PORTE", "caesar:11", f"sub:{SUB_KEY}"])
        ciphertext = encrypt_chain("ATTAQUEAUBOISDEVINCENNES", layers)
        best = crack(ciphertext, parse_layers(["trans:PORTE", "caesar:?", f"sub:{SUB_KEY}"]))[0]
        self.assertEqual(best.key, 11)
        self.assertEqual(best.plaintext, "ATTAQUEAUBOISDEVINCENNESX")  # + 1 X de bourrage


class TestChallengeTP1(unittest.TestCase):
    def test_crack_challenge(self):
        candidates = crack(CHALLENGE, parse_layers(CHALLENGE_LAYERS))
        self.assertEqual(len(candidates), 25)
        best = candidates[0]
        self.assertEqual(best.key, 15)
        self.assertEqual(best.plaintext, "MONTAGNEXX")
        self.assertEqual(f"BSD{{{best.plaintext[:8]}}}", "BSD{MONTAGNE}")

    def test_cli(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(["chain", "crack", "-l", ",".join(CHALLENGE_LAYERS), CHALLENGE]), 0)
            self.assertEqual(main(["sub", "decrypt", "-k", "ABC", "X"]), 1)  # clé invalide
        self.assertIn("k = 15 -> MONTAGNEXX", out.getvalue())
        self.assertIn("26 lettres", err.getvalue())


if __name__ == "__main__":
    unittest.main()
