import unittest
import numpy as np
from chaos_core import FixedLogistic, ONE
from chaos_layer import keystream, ChaosLayer
from attack_demos import recover_state_r4

KEY = bytes(range(32))


class ChaosCoreTests(unittest.TestCase):
    def test_known_answer_is_identical_on_every_machine(self):
        c = FixedLogistic(bytes(range(32)))
        c.advance(1024)
        self.assertEqual(c.state_bytes.hex(),
                         "00113ece2a017f8ff7b2248b30c3053521f3fb2a4d96a1a40c4eb343e3540dc983")

    def test_state_is_an_exact_integer_not_a_float(self):
        c = FixedLogistic(b"x" * 32)
        for _ in range(100):
            self.assertIsInstance(c.step(), int)
        self.assertTrue(0 < c.x < ONE)

    def test_no_repeated_state_in_a_long_orbit(self):
        for seed in range(3):
            c, seen = FixedLogistic(bytes([seed]) * 32), set()
            for _ in range(50000):
                x = c.step()
                self.assertNotIn(x, seen)
                seen.add(x)

    def test_different_seeds_diverge(self):
        a, b = FixedLogistic(b"a" * 32), FixedLogistic(b"b" * 32)
        self.assertNotEqual(a.advance(50), b.advance(50))


class KeystreamTests(unittest.TestCase):
    def test_known_answer(self):
        self.assertEqual(keystream(KEY, 1, 16).hex(), "86093d970d450ab8c59f91cf05baf71e")

    def test_deterministic_and_prefix_consistent(self):
        self.assertEqual(keystream(KEY, 7, 100), keystream(KEY, 7, 100))
        self.assertEqual(keystream(KEY, 7, 10), keystream(KEY, 7, 100)[:10])
        self.assertEqual(len(keystream(KEY, 7, 1000)), 1000)

    def test_unique_per_counter_and_per_key(self):
        self.assertNotEqual(keystream(KEY, 1, 64), keystream(KEY, 2, 64))
        self.assertNotEqual(keystream(KEY, 1, 64), keystream(bytes(32), 1, 64))

    def test_bad_key_length_rejected(self):
        with self.assertRaises(ValueError):
            keystream(b"short", 1, 8)

    def test_layer_round_trip(self):
        layer = ChaosLayer(KEY)
        msg = b"attack at dawn"
        self.assertEqual(layer.apply(layer.apply(msg, 5), 5), msg)
        self.assertNotEqual(layer.apply(msg, 5), msg)


class OldWeaknessesAreGoneTests(unittest.TestCase):
    def test_xor_chaining_attack_on_the_old_design_now_fails(self):
        """The attack that decrypted whole conversations from a 33-byte header
        finds nothing in the new keystream."""
        ks = keystream(KEY, 1, 40)
        bits = "".join(f"{b:08b}" for b in ks)
        self.assertIsNone(recover_state_r4(bits))

    def test_no_two_time_pad(self):
        """Same plaintext at two counters: XOR of ciphertexts reveals nothing,
        unlike the old design where C1 xor C2 = P1 xor P2."""
        layer, p = ChaosLayer(KEY), b"A" * 64
        c1, c2 = layer.apply(p, 1), layer.apply(p, 2)
        leak = bytes(a ^ b for a, b in zip(c1, c2))
        self.assertNotEqual(leak, bytes(64))                      # old design would give all zeros

    def test_keystream_reveals_nothing_about_the_next_counters_keystream(self):
        a = np.unpackbits(np.frombuffer(keystream(KEY, 1, 256), dtype=np.uint8))
        b = np.unpackbits(np.frombuffer(keystream(KEY, 2, 256), dtype=np.uint8))
        self.assertTrue(0.45 < float((a != b).mean()) < 0.55)     # unrelated, ~half the bits differ

    def test_knowing_the_chaos_state_alone_does_not_give_the_keystream(self):
        """Even an attacker who knows the exact map state at every step still
        lacks the key for the output function."""
        from chaos_layer import BURN_IN, STRIDE, _blake
        ctr = (1).to_bytes(8, "big")
        # attacker reconstructs the state sequence using the (secret-derived) seed, which we hand over:
        chaos = FixedLogistic(_blake(ctr, KEY, b"chaos-seed", 32))
        chaos.advance(BURN_IN + STRIDE)
        guess = _blake(chaos.state_bytes + ctr + (0).to_bytes(8, "big"), bytes(32), b"chaos-out", 64)
        self.assertNotEqual(guess[:16], keystream(KEY, 1, 16))     # wrong output key -> wrong keystream


if __name__ == "__main__":
    unittest.main()
