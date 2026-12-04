import hashlib, itertools, unittest
import numpy as np
from ldpc import LDPCCode, build_code
from ldpc_layer import LDPCLayer
from ecc_layer import ECCError
from soft_channel import transmit, soft_llr, hard_llr
import ldpc_experiment


class LDPCCodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = build_code()

    def test_construction_is_deterministic_across_machines(self):
        fp = hashlib.sha256(repr(LDPCCode().chk_adj).encode()).hexdigest()[:24]
        self.assertEqual(fp, "88ca9f741b5c5a0807b304ed")     # known answer: same code everywhere

    def test_dimensions_and_rate(self):
        c = self.code
        self.assertEqual((c.n, c.k), (512, 256))
        self.assertEqual(c.rate, 0.5)
        self.assertEqual(set(np.bincount(c.edge_var)), {3})   # every bit is in exactly 3 checks

    def test_no_four_cycles(self):
        seen = {}
        for vs in self.code.chk_adj:
            for pair in itertools.combinations(sorted(vs), 2):
                seen[pair] = seen.get(pair, 0) + 1
        self.assertEqual([p for p, n in seen.items() if n > 1], [])

    def test_every_encoded_word_satisfies_all_parity_checks(self):
        rng = np.random.default_rng(1)
        U = rng.integers(0, 2, (30, self.code.k))
        C = self.code.encode(U)
        self.assertTrue(self.code.syndrome_ok(C).all())
        self.assertTrue((self.code.extract(C) == U).all())

    def test_wrong_block_size_rejected(self):
        with self.assertRaises(ValueError):
            self.code.encode(np.zeros(10))

    def test_noiseless_word_needs_no_iterations(self):
        U = np.random.default_rng(2).integers(0, 2, self.code.k)
        bits, conv, it = self.code.decode(hard_llr(1.0 - 2.0 * self.code.encode(U)))
        self.assertTrue(conv)
        self.assertEqual(it, 0)
        self.assertTrue((self.code.extract(bits) == U).all())

    def test_corrects_scattered_hard_errors(self):
        rng = np.random.default_rng(3)
        for _ in range(20):
            U = rng.integers(0, 2, self.code.k)
            y = 1.0 - 2.0 * self.code.encode(U)
            y[rng.choice(self.code.n, 8, replace=False)] *= -1       # 8 flipped bits
            bits, conv, _ = self.code.decode(hard_llr(y))
            self.assertTrue(conv)
            self.assertTrue((self.code.extract(bits) == U).all())

    def test_soft_decoding_beats_hard_decoding_on_the_same_noise(self):
        rng = np.random.default_rng(4)
        B = 100
        U = rng.integers(0, 2, (B, self.code.k), dtype=np.uint8)
        C = self.code.encode(U)
        y, s = transmit(C.reshape(-1), 3.0, self.code.rate, rng)
        soft, _, _ = self.code.decode(soft_llr(y, s).reshape(B, -1))
        hard, _, _ = self.code.decode(hard_llr(y).reshape(B, -1))
        fer = lambda r: float((self.code.extract(r) != U).any(axis=1).mean())
        self.assertLessEqual(fer(soft), 0.02)
        self.assertGreaterEqual(fer(hard), 0.20)

    def test_failure_to_converge_is_reported_not_hidden(self):
        rng = np.random.default_rng(5)
        U = rng.integers(0, 2, (20, self.code.k), dtype=np.uint8)
        y, s = transmit(self.code.encode(U).reshape(-1), -3.0, self.code.rate, rng)   # hopeless channel
        _, conv, _ = self.code.decode(soft_llr(y, s).reshape(20, -1))
        self.assertLess(conv.mean(), 0.5)

    def test_soft_helps_only_when_confidence_is_accurate(self):
        r = ldpc_experiment.run_fade(ebn0=4.0, length=60, factor=4.0, blocks=60, seed=9)
        self.assertLessEqual(r["ldpc_soft_fer"], 0.05)            # knows which stretch is bad
        self.assertGreater(r["ldpc_hard_fer"], 0.30)              # trusts the damaged bits
        self.assertGreater(r["ldpc_soft_blind_fer"], r["ldpc_soft_fer"])   # wrong confidence hurts


class LDPCLayerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.layer = LDPCLayer()

    def clean_llr(self, bits):
        return 10.0 * (1.0 - 2.0 * bits.astype(np.float64))

    def test_frame_round_trip_for_many_lengths(self):
        for n in (0, 1, 5, 31, 32, 33, 100, 300):
            frame = bytes((i * 37) % 256 for i in range(n))
            got, st = self.layer.decode_frame(self.clean_llr(self.layer.encode_frame(frame)))
            self.assertEqual(got, frame)
            self.assertTrue(st["all_converged"])

    def test_frame_survives_a_noisy_soft_channel(self):
        rng = np.random.default_rng(6)
        for _ in range(5):
            frame = bytes(rng.integers(0, 256, 100, dtype=np.uint8))
            bits = self.layer.encode_frame(frame)
            y, s = transmit(bits, 3.5, self.layer.code.rate, rng)
            got, st = self.layer.decode_frame(soft_llr(y, s))
            self.assertEqual(got, frame)
            self.assertGreater(st["corrected_bits"], 0)

    def test_wrong_symbol_count_rejected(self):
        with self.assertRaises(ECCError):
            self.layer.decode_frame(np.ones(100))
        with self.assertRaises(ECCError):
            self.layer.decode_frame(np.ones(0))

    def test_length_field_inconsistent_with_block_count_rejected(self):
        long_bits = self.layer.encode_frame(bytes(200))            # several blocks
        n = self.layer.code.n
        with self.assertRaises(ECCError):
            self.layer.decode_frame(self.clean_llr(long_bits[:n]))   # claims 200 bytes, only 1 block


if __name__ == "__main__":
    unittest.main()
