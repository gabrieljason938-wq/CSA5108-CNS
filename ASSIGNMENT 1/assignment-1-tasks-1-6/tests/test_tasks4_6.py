import unittest

from src import analysis as an, hill
from src.classical import (caesar, mono, vigenere, column_order, columnar_encrypt,
                           columnar_decrypt)
from src.demo_tasks4_6 import NOTE, MSG, MONO_KEY


class Tests(unittest.TestCase):
    def test_roundtrips(self):
        order = column_order("DOCTOR")
        self.assertEqual(caesar(caesar(MSG, 3), 3, True), MSG)
        self.assertEqual(mono(mono(MSG, MONO_KEY), MONO_KEY, True), MSG)
        self.assertEqual(vigenere(vigenere(MSG, "HEALTH"), "HEALTH", True), MSG)
        self.assertEqual(columnar_decrypt(columnar_encrypt(MSG, order), order), MSG)

    def test_hill_inverse(self):
        self.assertEqual(hill.inverse([[3, 3], [2, 5]], 26), [[15, 17], [20, 9]])
        with self.assertRaises(ValueError):
            hill.inverse([[1, 2, 3], [0, 1, 4], [5, 6, 1]], 36)

    def test_attacks(self):
        self.assertEqual(an.break_caesar(caesar(NOTE, 11)), 11)
        self.assertEqual(an.break_vigenere(vigenere(NOTE, "HEALTH")), "HEALTH")


if __name__ == "__main__":
    unittest.main()
