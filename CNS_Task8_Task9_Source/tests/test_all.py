import string
import unittest

import numpy as np

from src import ciphers as c, cryptanalysis as ca, stego
from src.imaging import phantom

EDGE = {
    "empty": "",
    "one_char": "A",
    "patient_id": "Patient ID: MRN-2026-004571, DOB 09/11/1984",
    "punctuation": string.punctuation + " \t\n",
    "len_mod3_0": "ABCDEF",
    "len_mod3_1": "ABCDEFG",
    "len_mod3_2": "ABCDEFGH",
    "unicode": "Temp 38.5 °C – नमस्ते – தமிழ்",
    "trailing_bytes": "data\x01\x02\x03",
}


class RoundTrip(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa = c.rsa_new_keypair()
        cls.aes = c.aes_new_key()

    def test_all_schemes_on_edge_cases(self):
        for name, m in EDGE.items():
            with self.subTest(name):
                self.assertEqual(c.caesar_decrypt(c.caesar_encrypt(m, 3), 3), m)
                self.assertEqual(c.vigenere_decrypt(c.vigenere_encrypt(m, "LEMON"), "LEMON"), m)
                self.assertEqual(c.hill_decrypt(c.hill_encrypt(m)), m)
                self.assertEqual(c.aes_decrypt(c.aes_encrypt(m, self.aes), self.aes), m)
                self.assertEqual(c.hybrid_decrypt(c.hybrid_encrypt(m, self.rsa.public_key()), self.rsa), m)

    def test_known_answers(self):
        self.assertEqual(c.caesar_encrypt("Hello, World!", 3), "Khoor, Zruog!")
        self.assertEqual(c.vigenere_encrypt("ATTACKATDAWN", "LEMON"), "LXFOPVEFRNHR")

    def test_hill_rejects_singular_key(self):
        with self.assertRaises(ValueError):
            c.hill_encrypt("x", [[2, 0, 0], [0, 1, 0], [0, 0, 1]])

    def test_aes_detects_tampering(self):
        blob = bytearray(c.aes_encrypt("report", self.aes))
        blob[-1] ^= 1
        with self.assertRaises(Exception):
            c.aes_decrypt(bytes(blob), self.aes)


class Attacks(unittest.TestCase):
    TEXT = ("The patient was admitted with a persistent cough and mild fever. The chest scan shows a small "
            "nodule in the lower left lobe. Follow up imaging is recommended after three months to confirm "
            "that the finding is stable and no further treatment is needed at this time. ") * 4

    def test_break_caesar(self):
        self.assertEqual(ca.break_caesar(c.caesar_encrypt(self.TEXT, 11))[0], 11)

    def test_break_vigenere(self):
        self.assertEqual(ca.break_vigenere(c.vigenere_encrypt(self.TEXT, "LEMON"))[0], "LEMON")

    def test_break_hill(self):
        self.assertEqual(ca.break_hill_known_plaintext(self.TEXT.encode(), c.hill_encrypt(self.TEXT)), c.HILL_KEY)


class Stego(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img, cls.body = phantom()

    def test_round_trip(self):
        for name, m in EDGE.items():
            with self.subTest(name):
                self.assertEqual(stego.extract(stego.embed(self.img, m, "pw"), "pw"), m)

    def test_full_capacity_and_overflow(self):
        cap = stego.capacity_bytes(self.img)
        m = "x" * cap
        self.assertEqual(stego.extract(stego.embed(self.img, m, "pw"), "pw"), m)
        with self.assertRaises(ValueError):
            stego.embed(self.img, m + "x", "pw")

    def test_wrong_password(self):
        s = stego.embed(self.img, "secret", "pw")
        with self.assertRaises(Exception):
            stego.extract(s, "other")

    def test_protected_region_untouched(self):
        mask = ~self.body
        s = stego.embed(self.img, "secret " * 100, "pw", mask)
        self.assertTrue(np.array_equal(s[self.body], self.img[self.body]))
        self.assertEqual(stego.extract(s, "pw", mask), "secret " * 100)


if __name__ == "__main__":
    unittest.main()
