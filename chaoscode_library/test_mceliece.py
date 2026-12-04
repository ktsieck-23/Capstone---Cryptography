import math
import unittest

import numpy as np

import gf2
import mceliece as mc
import mceliece_attacks as atk
from ldpc import build_code




class GF2Tests(unittest.TestCase):
    def setUp(self):
        self.rng = np.random.default_rng(1)

    def test_inverse_times_matrix_is_identity(self):
        M, Minv = gf2.random_invertible(20, self.rng)
        self.assertTrue((((M.astype(int) @ Minv.astype(int)) & 1) == np.eye(20)).all())

    def test_singular_matrix_has_no_inverse(self):
        M = np.zeros((4, 4), dtype=np.uint8)
        M[0] = M[1] = [1, 0, 1, 1]
        self.assertIsNone(gf2.inverse(M))

    def test_nullspace_is_orthogonal_and_has_the_right_size(self):
        for _ in range(10):
            G = self.rng.integers(0, 2, (9, 24), dtype=np.uint8)
            H = gf2.nullspace(G)
            self.assertFalse(((G.astype(int) @ H.T.astype(int)) & 1).any())
            self.assertEqual(H.shape[0], 24 - gf2.rank(G))

    def test_solve_left_finds_the_message(self):
        G = self.rng.integers(0, 2, (10, 30), dtype=np.uint8)
        m = self.rng.integers(0, 2, 10, dtype=np.uint8)
        x = (m.astype(int) @ G.astype(int)) & 1
        s = gf2.solve_left(G, x)
        self.assertTrue((((s.astype(int) @ G.astype(int)) & 1) == x).all())

    def test_solve_left_reports_none_for_a_vector_outside_the_code(self):
        G = self.rng.integers(0, 2, (10, 30), dtype=np.uint8)
        H = gf2.nullspace(G)
        # a unit vector that violates at least one parity check is provably not a codeword
        outside = next(np.eye(30, dtype=np.uint8)[j] for j in range(30) if ((H.astype(int) @ np.eye(30, dtype=int)[j]) & 1).any())
        self.assertIsNone(gf2.solve_left(G, outside))

    def test_rref_is_fast_on_column_major_input(self):
        """Regression: fancy-indexed matrices are column-major and made row ops 15x slower."""
        A = np.asfortranarray(self.rng.integers(0, 2, (64, 128), dtype=np.uint8))
        R, piv = gf2.rref(A, self.rng.permutation(128))
        self.assertTrue(R.flags["C_CONTIGUOUS"])
        self.assertEqual(len(piv), gf2.rank(A))


class McElieceBasicsTests(unittest.TestCase):
    def test_hamming_round_trip(self):
        rng = np.random.default_rng(2)
        pub, priv = mc.keygen(mc.HammingSecretCode(), rng)
        for _ in range(100):
            m = rng.integers(0, 2, 11, dtype=np.uint8)
            self.assertTrue((mc.decrypt(priv, mc.encrypt(pub, m, rng)) == m).all())

    def test_ldpc_round_trip_with_a_session_key(self):
        rng = np.random.default_rng(3)
        secret = mc.LDPCSecretCode(t=12)
        pub, priv = mc.keygen(secret, rng)
        for _ in range(10):
            key = bytes(rng.integers(0, 256, 32, dtype=np.uint8))
            c = mc.encrypt(pub, mc.bytes_to_bits(key), rng)
            self.assertEqual(mc.bits_to_bytes(mc.decrypt(priv, c)), key)

    def test_ciphertext_contains_exactly_t_errors(self):
        rng = np.random.default_rng(4)
        pub, priv = mc.keygen(mc.LDPCSecretCode(t=9), rng)
        m = rng.integers(0, 2, 256, dtype=np.uint8)
        c = mc.encrypt(pub, m, rng)
        clean = (m.astype(int) @ pub.G.astype(int)) & 1
        self.assertEqual(int((c ^ clean).sum()), 9)

    def test_the_wrong_private_key_cannot_decrypt(self):
        rng = np.random.default_rng(5)
        pub, _ = mc.keygen(mc.LDPCSecretCode(t=10), rng)
        _, other = mc.keygen(mc.LDPCSecretCode(t=10), rng)
        m = rng.integers(0, 2, 256, dtype=np.uint8)
        got = mc.decrypt(other, mc.encrypt(pub, m, rng))
        self.assertTrue(got is None or not (got == m).all())

    def test_keygen_is_reproducible_from_a_seed_and_public_key_has_the_expected_size(self):
        a, _ = mc.keygen(mc.HammingSecretCode(), np.random.default_rng(9))
        b, _ = mc.keygen(mc.HammingSecretCode(), np.random.default_rng(9))
        self.assertTrue((a.G == b.G).all())
        pub, _ = mc.keygen(mc.LDPCSecretCode(t=10), np.random.default_rng(9))
        self.assertEqual(pub.size_bytes, 256 * 512 // 8)

    def test_textbook_scheme_is_malleable(self):
        """Adding a row of the public key to a ciphertext flips a chosen plaintext bit,
        with no key. This is why real schemes add a chosen-ciphertext conversion."""
        rng = np.random.default_rng(6)
        pub, priv = mc.keygen(mc.LDPCSecretCode(t=10), rng)
        m = rng.integers(0, 2, 256, dtype=np.uint8)
        c = mc.encrypt(pub, m, rng)
        tampered = c ^ pub.G[17]
        expect = m.copy()
        expect[17] ^= 1
        self.assertTrue((mc.decrypt(priv, tampered) == expect).all())


class CostModelTests(unittest.TestCase):
    def test_probability_matches_simulation(self):
        n, k, t, p = 30, 15, 4, 1
        rng = np.random.default_rng(7)
        hits = 0
        trials = 40000
        for _ in range(trials):
            I = rng.choice(n, k, replace=False)
            err = rng.choice(n, t, replace=False)
            hits += len(set(I) & set(err)) <= p
        self.assertAlmostEqual(hits / trials, atk.lb_probability(n, k, t, p), delta=0.01)

    def test_hamming_has_a_one_in_four_chance_per_guess(self):
        self.assertAlmostEqual(atk.lb_probability(15, 11, 1, 0), 4 / 15, places=9)

    def test_cost_grows_exponentially_with_t_and_shrinks_with_p(self):
        costs = [atk.lb_iterations(512, 256, t, 2) for t in (8, 16, 24, 32)]
        self.assertTrue(all(b > 10 * a for a, b in zip(costs, costs[1:])))
        self.assertLess(atk.lb_iterations(512, 256, 16, 2), atk.lb_iterations(512, 256, 16, 0))

    def test_log_form_agrees_and_survives_real_world_sizes(self):
        self.assertAlmostEqual(atk.log2_lb_iterations(512, 256, 12, 2), math.log2(atk.lb_iterations(512, 256, 12, 2)), places=6)
        self.assertGreater(atk.log2_lb_iterations(3488, 2720, 64, 2), 100)     # Classic McEliece size


class ISDAttackTests(unittest.TestCase):
    def test_breaks_hamming_instantly(self):
        rng = np.random.default_rng(10)
        pub, _ = mc.keygen(mc.HammingSecretCode(), rng)
        for _ in range(20):
            m = rng.integers(0, 2, 11, dtype=np.uint8)
            r = atk.isd_attack(pub.G, mc.encrypt(pub, m, rng), pub.t, rng=rng)
            self.assertTrue(r["success"] and (r["m"] == m).all())

    def test_breaks_small_ldpc_mceliece(self):
        rng = np.random.default_rng(11)
        pub, _ = mc.keygen(mc.LDPCSecretCode(t=6), rng)
        for _ in range(3):
            m = rng.integers(0, 2, 256, dtype=np.uint8)
            r = atk.isd_attack(pub.G, mc.encrypt(pub, m, rng), 6, rng=rng, time_limit=30)
            self.assertTrue(r["success"] and (r["m"] == m).all())

    def test_gives_up_honestly_when_the_work_is_too_large(self):
        rng = np.random.default_rng(12)
        pub, _ = mc.keygen(mc.LDPCSecretCode(t=28), rng)
        m = rng.integers(0, 2, 256, dtype=np.uint8)
        r = atk.isd_attack(pub.G, mc.encrypt(pub, m, rng), 28, rng=rng, time_limit=1.0)
        self.assertFalse(r["success"])
        self.assertGreater(r["iterations"], 0)

    def test_recovered_error_has_exactly_t_ones(self):
        rng = np.random.default_rng(13)
        pub, _ = mc.keygen(mc.LDPCSecretCode(t=5), rng)
        m = rng.integers(0, 2, 256, dtype=np.uint8)
        r = atk.isd_attack(pub.G, mc.encrypt(pub, m, rng), 5, rng=rng)
        self.assertEqual(int(r["e"].sum()), 5)


class StructuralAttackTests(unittest.TestCase):
    def test_recovers_the_secret_parity_checks_from_the_public_key(self):
        rng = np.random.default_rng(14)
        pub, priv = mc.keygen(mc.LDPCSecretCode(t=10), rng)
        m = rng.integers(0, 2, 256, dtype=np.uint8)
        r = atk.structural_attack(pub.G, mc.encrypt(pub, m, rng), 10, iterations=40, rng=rng)
        self.assertGreaterEqual(atk.check_recall(r["checks"], priv), 0.95)
        self.assertTrue(r["success"] and (r["m"] == m).all())

    def test_cost_does_not_depend_on_t_so_it_beats_generic_attack_at_high_t(self):
        """t = 28 would need millions of generic iterations; the structural attack does not care."""
        rng = np.random.default_rng(15)
        pub, _ = mc.keygen(mc.LDPCSecretCode(t=28), rng)
        m = rng.integers(0, 2, 256, dtype=np.uint8)
        r = atk.structural_attack(pub.G, mc.encrypt(pub, m, rng), 28, iterations=40, rng=rng)
        self.assertTrue(r["success"] and (r["m"] == m).all())
        self.assertGreater(atk.lb_iterations(512, 256, 28, 2), 1e6)

    def test_denser_parity_checks_resist_the_same_budget(self):
        rng = np.random.default_rng(16)
        pub, priv = mc.keygen(mc.LDPCSecretCode(dv=7, t=10), rng)
        m = rng.integers(0, 2, 256, dtype=np.uint8)
        r = atk.structural_attack(pub.G, mc.encrypt(pub, m, rng), 10, w_max=15, iterations=15, rng=rng)
        self.assertFalse(r["success"])
        self.assertLess(atk.check_recall(r["checks"], priv), 0.6)

    def test_recall_helper_reports_zero_for_nonsense(self):
        rng = np.random.default_rng(17)
        _, priv = mc.keygen(mc.LDPCSecretCode(t=10), rng)
        self.assertEqual(atk.check_recall([[1, 2, 3]], priv), 0.0)


class ResendAttackTests(unittest.TestCase):
    def test_same_message_twice_is_recovered_without_decoding(self):
        rng = np.random.default_rng(18)
        pub, _ = mc.keygen(mc.LDPCSecretCode(t=12), rng)
        for _ in range(8):
            m = rng.integers(0, 2, 256, dtype=np.uint8)
            c1, c2 = mc.encrypt(pub, m, rng), mc.encrypt(pub, m, rng)
            r = atk.resend_attack(pub.G, c1, c2, 12, rng=rng)
            self.assertTrue(r["success"] and (r["m"] == m).all())
            self.assertLessEqual(r["suspect_positions"], 24)

    def test_two_different_messages_leak_nothing(self):
        rng = np.random.default_rng(19)
        pub, _ = mc.keygen(mc.LDPCSecretCode(t=12), rng)
        m1, m2 = (rng.integers(0, 2, 256, dtype=np.uint8) for _ in range(2))
        r = atk.resend_attack(pub.G, mc.encrypt(pub, m1, rng), mc.encrypt(pub, m2, rng), 12, rng=rng, tries=5)
        self.assertFalse(r["success"])


if __name__ == "__main__":
    unittest.main()
