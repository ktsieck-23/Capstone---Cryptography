import unittest
from secure_channel import SecureChannel, DecryptionError, generate_key, HEADER


def pair():
    k = generate_key()
    return SecureChannel(k, "initiator"), SecureChannel(k, "responder")


class SecureChannelTests(unittest.TestCase):
    def test_round_trip_both_directions(self):
        a, b = pair()
        self.assertEqual(b.decrypt(a.encrypt(b"hello")), b"hello")
        self.assertEqual(a.decrypt(b.encrypt(b"reply")), b"reply")

    def test_empty_message(self):
        a, b = pair()
        self.assertEqual(b.decrypt(a.encrypt(b"")), b"")

    def test_ciphertext_hides_plaintext_and_differs_per_message(self):
        a, _ = pair()
        f1, f2 = a.encrypt(b"same text"), a.encrypt(b"same text")
        self.assertNotIn(b"same text", f1)
        self.assertNotEqual(f1[HEADER.size:], f2[HEADER.size:])

    def test_every_single_bit_flip_is_rejected(self):
        a, b = pair()
        frame = a.encrypt(b"transfer 100 to kreider")
        for i in range(len(frame) * 8):
            bad = bytearray(frame)
            bad[i // 8] ^= 1 << (i % 8)
            with self.assertRaises(DecryptionError):
                b.decrypt(bytes(bad))
        # Receiver state is unharmed by the forgeries: the real frame works.
        self.assertEqual(b.decrypt(frame), b"transfer 100 to kreider")

    def test_wrong_key(self):
        a = SecureChannel(generate_key(), "initiator")
        b = SecureChannel(generate_key(), "responder")
        with self.assertRaises(DecryptionError):
            b.decrypt(a.encrypt(b"x"))

    def test_truncation_and_garbage(self):
        a, b = pair()
        frame = a.encrypt(b"hello world")
        for n in (0, 1, HEADER.size, HEADER.size + 15, len(frame) - 1):
            with self.assertRaises(DecryptionError):
                b.decrypt(frame[:n])
        with self.assertRaises(DecryptionError):
            b.decrypt(frame + b"\x00")

    def test_replay_rejected(self):
        a, b = pair()
        frame = a.encrypt(b"pay once")
        b.decrypt(frame)
        with self.assertRaises(DecryptionError):
            b.decrypt(frame)

    def test_reordering_rejected(self):
        a, b = pair()
        f1, f2 = a.encrypt(b"one"), a.encrypt(b"two")
        b.decrypt(f2)
        with self.assertRaises(DecryptionError):
            b.decrypt(f1)

    def test_reflection_rejected(self):
        # Sending a party's own message back to it must fail (direction separation).
        a, _ = pair()
        frame = a.encrypt(b"x")
        with self.assertRaises(DecryptionError):
            a.decrypt(frame)

    def test_associated_data_must_match(self):
        a, b = pair()
        frame = a.encrypt(b"x", b"session-42")
        with self.assertRaises(DecryptionError):
            b.decrypt(frame, b"session-43")
        self.assertEqual(b.decrypt(frame, b"session-42"), b"x")

    def test_forged_high_sequence_does_not_lock_out_receiver(self):
        a, b = pair()
        forged = HEADER.pack(1, 2**40) + b"\x00" * 32
        with self.assertRaises(DecryptionError):
            b.decrypt(forged)
        self.assertEqual(b.decrypt(a.encrypt(b"still works")), b"still works")

    def test_gap_in_sequence_is_visible(self):
        a, b = pair()
        f1, f2, f3 = a.encrypt(b"1"), a.encrypt(b"2"), a.encrypt(b"3")
        b.decrypt(f1)
        self.assertEqual(b.last_received_seq, 1)
        b.decrypt(f3)                              # f2 was dropped in transit
        self.assertEqual(b.last_received_seq, 3)   # application sees the jump

    def test_bad_inputs(self):
        with self.assertRaises(ValueError):
            SecureChannel(b"short", "initiator")
        with self.assertRaises(ValueError):
            SecureChannel(generate_key(), "attacker")


if __name__ == "__main__":
    unittest.main()
