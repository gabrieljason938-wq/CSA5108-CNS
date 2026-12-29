import unittest

from src import blp, ciphers, risk


class Tests(unittest.TestCase):
    def test_risk_order(self):
        self.assertEqual(risk.ranked()[0].name, "Modification of prescriptions")
        self.assertEqual(risk.ranked()[-1].name, "Traffic analysis")

    def test_roundtrip(self):
        msg = "PT-20481 AMOX 500MG"
        self.assertEqual(ciphers.vigenere(ciphers.vigenere(msg, "KEY"), "KEY", True), msg)

    def test_tamper_without_key(self):
        msg = "DOSE 100MG"
        forged = ciphers.tamper(ciphers.vigenere(msg, "KEY"), 5, "1", "9")
        self.assertEqual(ciphers.vigenere(forged, "KEY", True), "DOSE 900MG")

    def test_blp(self):
        self.assertFalse(blp.decide("Nurse", "read", "CardioDiagnosis")[0])
        self.assertFalse(blp.decide("Cardiologist", "append", "BillingFile")[0])
        self.assertTrue(blp.decide("Billing", "append", "DischargeSummary")[0])

    def test_break_glass_needs_reason(self):
        log = []
        self.assertFalse(blp.break_glass("Nurse", "AllergyRecord", " ", log))
        self.assertEqual(log, [])


if __name__ == "__main__":
    unittest.main()
