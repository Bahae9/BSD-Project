"""Tests du TP 3, partie B : empreintes SHA-256 et recherche de mot de passe."""

import tempfile
import unittest
from pathlib import Path

from cryptobox import hashing

CHALLENGES = Path(__file__).resolve().parent.parent / "challenges" / "tp3"

ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
BSD = "49d9777da612e1f4e9269fa9f93ea324a66f9dcc7722ad812de124ef3f266d93"


class TestHashText(unittest.TestCase):
    def test_enonce(self):
        self.assertEqual(hashing.hash_text("abc"), ABC)
        self.assertEqual(hashing.hash_text(""), EMPTY)
        self.assertEqual(hashing.hash_text("BSD"), BSD)

    def test_same_text_same_hash(self):
        self.assertEqual(hashing.hash_text("BSD"), hashing.hash_text("BSD"))

    def test_one_character_changes_everything(self):
        first, second = hashing.hash_text("BSD"), hashing.hash_text("BSE")
        self.assertNotEqual(first, second)
        shared = sum(a == b for a, b in zip(first, second))
        self.assertLess(shared, 20)  # sur 64 caractères, presque rien en commun


class TestHashFile(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name)

    def write(self, name: str, content: str) -> str:
        path = self.path / name
        path.write_text(content, encoding="utf-8")
        return str(path)

    def test_file_hash_matches_text_hash(self):
        self.assertEqual(hashing.hash_file(self.write("abc.txt", "abc")), ABC)

    def test_empty_file(self):
        self.assertEqual(hashing.hash_file(self.write("vide.txt", "")), EMPTY)

    def test_large_file_read_in_chunks(self):
        content = "ligne de contrat\n" * 20000  # plus grand que CHUNK_SIZE
        self.assertEqual(hashing.hash_file(self.write("gros.txt", content)),
                         hashing.hash_text(content))

    def test_compare_identical_files(self):
        comparison = hashing.compare_files(self.write("a.txt", "contrat v1"),
                                           self.write("b.txt", "contrat v1"))
        self.assertTrue(comparison.identical)
        self.assertEqual(comparison.first_hash, comparison.second_hash)

    def test_compare_modified_files(self):
        comparison = hashing.compare_files(self.write("a.txt", "contrat v1"),
                                           self.write("c.txt", "contrat v2"))
        self.assertFalse(comparison.identical)

    def test_missing_file(self):
        with self.assertRaises(OSError):
            hashing.hash_file(str(self.path / "absent.txt"))


class TestFindPassword(unittest.TestCase):
    def test_validate_hash(self):
        self.assertEqual(hashing.validate_hash(f"  {ABC.upper()}  "), ABC)
        for bad in ("abc", "", "z" * 64, ABC[:-1]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                hashing.validate_hash(bad)

    def test_finds_short_password(self):
        search = hashing.find_password(hashing.hash_text("AB"), length=2)
        self.assertEqual(search.password, "AB")
        self.assertTrue(search.found)
        self.assertEqual(search.total, 26 ** 2)
        self.assertEqual(search.tried, 2)  # AA puis AB

    def test_not_found(self):
        search = hashing.find_password(hashing.hash_text("ZZ"), length=1)
        self.assertIsNone(search.password)
        self.assertFalse(search.found)
        self.assertEqual(search.tried, 26)

    def test_bonus_challenge(self):
        digest = (CHALLENGES / "empreinte.txt").read_text().strip()
        search = hashing.find_password(digest, length=4)
        self.assertEqual(search.password, "RIRO")
        self.assertEqual(hashing.hash_text("RIRO"), digest)


if __name__ == "__main__":
    unittest.main()
