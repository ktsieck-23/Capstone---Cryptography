import unittest
from chaos_cipher import ChaosCipher, known_plaintext_attack
from logistic_map import LogisticMap

HEADER = b"FROM:kreider TO:lapke SUBJECT:status|"


class ChaosCipherTests(unittest.TestCase):
    def test_cipher_round_trip(self):
        m = b"hello chaos"
        self.assertEqual(ChaosCipher(0.3141592653589793).process(ChaosCipher(0.3141592653589793).process(m)), m)

    def test_known_plaintext_breaks_whole_conversation(self):
        for x0 in (0.3141592653589793, 0.1234567, 0.8765, 0.42):
            enc = ChaosCipher(x0)
            msgs = [HEADER + b"first message body", b"SECRET: the vault code is 4471", b"another private note"]
            cts = [enc.process(m) for m in msgs]
            out, x1 = known_plaintext_attack(cts, HEADER)
            self.assertEqual(out, msgs)
            # The recovered state may differ from the true seed by an ulp or so:
            # in floating point, neighbouring states can collapse onto the same
            # orbit. The attacker only needs a state with the same keystream.
            self.assertAlmostEqual(x1, LogisticMap(x0, 4.0, 100).values(1)[0], delta=1e-15)

    def test_header_must_be_long_enough_gracefully(self):
        enc = ChaosCipher(0.3)
        ct = enc.process(HEADER + b"x")
        out, _ = known_plaintext_attack([ct], HEADER)
        self.assertIsNotNone(out)


if __name__ == "__main__":
    unittest.main()
