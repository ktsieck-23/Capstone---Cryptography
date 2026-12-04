import hashlib, math, unittest
import numpy as np
from sanity import (monobit_p, runs_p, byte_chi2_p, serial_corr_p, battery, passed,
                    avalanche, to_bits, ALPHA)
from chaos_layer import keystream


def deterministic_stream(n: int) -> bytes:
    """A reproducible stand-in for 'good randomness' (SHA-256 in counter mode)."""
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(b"sanity-test" + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:n]


class KnownAnswerTests(unittest.TestCase):
    def test_nist_frequency_example(self):          # NIST SP 800-22, section 2.1.8
        self.assertAlmostEqual(monobit_p(np.array([1, 0, 1, 1, 0, 1, 0, 1, 0, 1])), 0.527089, places=6)

    def test_nist_runs_example(self):               # NIST SP 800-22, section 2.3.8
        self.assertAlmostEqual(runs_p(np.array([1, 0, 0, 1, 1, 0, 1, 0, 1, 1])), 0.147232, places=6)

    def test_chi_square_median_is_near_one_half(self):
        data = bytes(range(256)) * 16                # perfectly uniform bytes
        self.assertGreater(byte_chi2_p(data), 0.9)


class BatteryDetectsBadGeneratorsTests(unittest.TestCase):
    N = 4096

    def test_constant_stream_fails(self):
        self.assertFalse(passed(battery(bytes(self.N))))

    def test_alternating_bits_fail(self):
        r = battery(b"\xaa" * self.N)
        self.assertLess(r["runs"], ALPHA)

    def test_short_repeating_pattern_fails(self):
        self.assertFalse(passed(battery(bytes(range(16)) * (self.N // 16))))

    def test_biased_stream_fails(self):
        rng = np.random.default_rng(1)
        biased = np.packbits((rng.random(self.N * 8) < 0.56).astype(np.uint8)).tobytes()
        self.assertLess(battery(biased)["monobit"], ALPHA)

    def test_reference_good_stream_passes(self):
        self.assertTrue(passed(battery(deterministic_stream(self.N)), alpha=0.001))


class NewKeystreamSanityTests(unittest.TestCase):
    def test_passes_across_many_independent_keys(self):
        """NIST-style: with alpha=0.01, about 1 in 100 sequences fails each test by
        chance. Over 30 keys, more than 3 failures of any one test would be a real defect."""
        failures = {}
        for i in range(30):
            key = hashlib.sha256(b"sanity-key" + bytes([i])).digest()
            for name, p in battery(keystream(key, 1, 2048)).items():
                failures[name] = failures.get(name, 0) + (p < ALPHA)
        self.assertTrue(all(v <= 3 for v in failures.values()), failures)

    def test_avalanche_on_key_and_counter(self):
        key = bytes(range(32))
        a_key = avalanche(lambda k: keystream(k, 1, 64), key, 64)
        a_ctr = avalanche(lambda c: keystream(key, int.from_bytes(c, "big"), 64), (999).to_bytes(8, "big"), 64)
        self.assertTrue(0.45 < a_key < 0.55, a_key)
        self.assertTrue(0.45 < a_ctr < 0.55, a_ctr)


if __name__ == "__main__":
    unittest.main()
