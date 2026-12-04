import unittest
import numpy as np
from key_exchange import Handshake, generate_identity
from hardened_link import HardenedEndpoint
from secure_channel import DecryptionError
from ecc_layer import ECCError
from soft_channel import transmit, soft_llr, hard_llr


def link(a_id=None, b_id=None, b_signs_with=None):
    a_id, b_id = a_id or generate_identity(), b_id or generate_identity()
    a = Handshake("initiator", a_id, b_id.public_key())
    b = Handshake("responder", b_id, a_id.public_key())
    b.process_msg3(a.process_msg2(b.process_msg1(a.start())))
    A = HardenedEndpoint(a, a_id, b_id.public_key())
    B = HardenedEndpoint(b, b_signs_with or b_id, a_id.public_key())
    return A, B


class HardenedLinkTests(unittest.TestCase):
    def test_round_trip_both_directions(self):
        A, B = link()
        self.assertEqual(B.open(A.seal(b"hello lapke")), b"hello lapke")
        self.assertEqual(A.open(B.seal(b"hello kreider")), b"hello kreider")

    def test_messages_survive_a_noisy_soft_channel(self):
        A, B = link()
        rng = np.random.default_rng(11)
        for text in (b"one", b"two, a bit longer", b"x" * 200):
            y, s = transmit(A.send(text), 3.5, A.ldpc.code.rate, rng)
            got, st = B.receive(soft_llr(y, s))
            self.assertEqual(got, text)

    def test_stretch_of_interference_is_repaired_with_soft_information(self):
        A, B = link()
        rng = np.random.default_rng(12)
        for i in range(4):
            bits = A.send(b"status report %d" % i)
            y, s = transmit(bits, 4.0, A.ldpc.code.rate, rng, fade=(100, 60, 4.0))
            got, _ = B.receive(soft_llr(y, s))
            self.assertEqual(got, b"status report %d" % i)

    def test_every_bit_flip_in_the_frame_is_rejected(self):
        A, B = link()
        frame = A.seal(b"transfer 100 to kreider")
        for i in range(0, len(frame) * 8, 3):
            bad = bytearray(frame)
            bad[i // 8] ^= 1 << (i % 8)
            with self.assertRaises(DecryptionError):
                B.open(bytes(bad))
        self.assertEqual(B.open(frame), b"transfer 100 to kreider")      # real one still works

    def test_forging_with_a_valid_ldpc_wrapper_is_rejected(self):
        """LDPC, like Hamming, has no secret: an attacker can re-encode an edited frame."""
        A, B = link()
        frame = bytearray(A.seal(b"pay 100"))
        frame[15] ^= 1
        forged_bits = A.ldpc.encode_frame(bytes(frame))
        with self.assertRaises(DecryptionError):
            B.receive(10.0 * (1.0 - 2.0 * forged_bits))

    def test_replay_is_rejected(self):
        A, B = link()
        frame = A.seal(b"pay once")
        B.open(frame)
        with self.assertRaises(DecryptionError):
            B.open(frame)

    def test_dropped_message_does_not_desynchronise_the_chaos_layer(self):
        A, B = link()
        f1, f2, f3 = A.seal(b"one"), A.seal(b"two"), A.seal(b"three")
        self.assertEqual(B.open(f1), b"one")
        self.assertEqual(B.open(f3), b"three")                         # f2 lost in transit

    def test_session_key_compromise_alone_cannot_inject_messages(self):
        """An attacker who has every session key but not Lapke's identity private key
        signs with the wrong key. The signature check rejects it."""
        A, impostor = link(b_signs_with=generate_identity())
        with self.assertRaises(DecryptionError):
            A.open(impostor.seal(b"message from 'Lapke'"))

    def test_hopeless_noise_never_delivers_a_wrong_message(self):
        A, B = link()
        rng = np.random.default_rng(13)
        sent = b"important message"
        for _ in range(5):
            y, s = transmit(A.send(sent), -2.0, A.ldpc.code.rate, rng)
            try:
                got, _ = B.receive(soft_llr(y, s))
            except (DecryptionError, ECCError):
                continue
            self.assertEqual(got, sent)

    def test_hard_decisions_need_more_signal_than_soft(self):
        """Same noise, same code: soft decoding gets the message through, hard does not."""
        A, B = link()
        A2, B2 = link()
        rng = np.random.default_rng(14)
        soft_ok = hard_ok = 0
        for _ in range(6):
            msg = b"m" * 60
            bits = A.send(msg)
            y, s = transmit(bits, 2.5, A.ldpc.code.rate, rng)
            try:
                soft_ok += B.receive(soft_llr(y, s))[0] == msg
            except (DecryptionError, ECCError):
                pass
            bits2 = A2.send(msg)
            y2, _ = transmit(bits2, 2.5, A2.ldpc.code.rate, rng)
            try:
                hard_ok += B2.receive(hard_llr(y2))[0] == msg
            except (DecryptionError, ECCError):
                pass
        self.assertGreater(soft_ok, hard_ok)

    def test_chaos_keys_are_independent_of_the_aead_key(self):
        a_id, b_id = generate_identity(), generate_identity()
        a = Handshake("initiator", a_id, b_id.public_key())
        b = Handshake("responder", b_id, a_id.public_key())
        b.process_msg3(a.process_msg2(b.process_msg1(a.start())))
        keys = {a._key, a.export_key(b"chaos/initiator"), a.export_key(b"chaos/responder"),
                a.export_key(b"session-id", 32)}
        self.assertEqual(len(keys), 4)                                 # all different
        self.assertEqual(a.export_key(b"chaos/initiator"), b.export_key(b"chaos/initiator"))   # both sides agree

    def test_export_key_refused_before_handshake_completes(self):
        from key_exchange import HandshakeError
        a = Handshake("initiator", generate_identity(), generate_identity().public_key())
        with self.assertRaises(HandshakeError):
            a.export_key(b"x")


if __name__ == "__main__":
    unittest.main()
