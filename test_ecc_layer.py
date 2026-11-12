import random, unittest
from ecc_layer import protect, recover, send_message, receive_message, ECCError, CODE_BITS
from secure_channel import SecureChannel, DecryptionError, generate_key
from noisy_channel import _flip, burst_noise


def pair():
    k = generate_key()
    return SecureChannel(k, "initiator"), SecureChannel(k, "responder")


class ECCTests(unittest.TestCase):
    def test_round_trip_all_small_lengths(self):
        rng = random.Random(1)
        for n in list(range(0, 40)) + [200, 1000]:
            for il in (True, False):
                f = bytes(rng.randrange(256) for _ in range(n))
                self.assertEqual(recover(protect(f, il), il)[0], f)

    def test_every_single_bit_error_is_corrected(self):
        f = bytes(range(20))
        for il in (True, False):
            w = protect(f, il)
            used = (len(w) * 8 // CODE_BITS) * CODE_BITS
            for p in range(used):
                got, st = recover(_flip(w, [p]), il)
                self.assertEqual(got, f)
                self.assertEqual(st["corrected_blocks"], 1)

    def test_padding_bits_are_ignored(self):
        f = b"hello"
        w = protect(f)
        used = (len(w) * 8 // CODE_BITS) * CODE_BITS
        for p in range(used, len(w) * 8):
            self.assertEqual(recover(_flip(w, [p]))[0], f)

    def test_interleaving_survives_a_burst_up_to_block_count(self):
        f = bytes(range(60))
        w = protect(f, True)
        n = (len(w) * 8) // CODE_BITS
        rng = random.Random(7)
        for _ in range(50):
            noisy, _ = burst_noise(w, n, rng)
            self.assertEqual(recover(noisy, True)[0], f)

    def test_burst_defeats_plain_blocks(self):
        f = bytes(range(60))
        w = protect(f, False)
        noisy, _ = burst_noise(w, 24, random.Random(3))
        try:
            self.assertNotEqual(recover(noisy, False)[0], f)
        except ECCError:
            pass

    def test_two_errors_in_one_block_are_caught_by_authentication(self):
        a, b = pair()
        w = send_message(a, b"x" * 40, interleave=False)
        bad = _flip(w, [15 * 3 + 2, 15 * 3 + 9])       # two flips inside block 3
        with self.assertRaises((DecryptionError, ECCError)):
            receive_message(b, bad, interleave=False)

    def test_corrupted_length_field_rejected(self):
        w = protect(b"abc" * 10, False)
        with self.assertRaises(ECCError):
            recover(_flip(w, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]), False)   # wrecks block 0 + 1

    def test_empty_and_garbage_wire(self):
        for w in (b"", b"\x00"):
            with self.assertRaises(ECCError):
                recover(w)

    def test_full_stack_survives_light_noise(self):
        a, b = pair()
        w = send_message(a, b"status: all systems nominal")
        n = (len(w) * 8) // CODE_BITS
        noisy, _ = burst_noise(w, n, random.Random(5))
        pt, st = receive_message(b, noisy)
        self.assertEqual(pt, b"status: all systems nominal")

    def test_attacker_reencoding_forged_frame_still_rejected(self):
        a, b = pair()
        frame = bytearray(a.encrypt(b"pay 100"))
        frame[12] ^= 0x01
        forged_wire = protect(bytes(frame))            # ECC is public: alamalkag can do this
        with self.assertRaises(DecryptionError):
            receive_message(b, forged_wire)


if __name__ == "__main__":
    unittest.main()
