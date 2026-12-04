import unittest
from key_exchange import Handshake, HandshakeError, generate_identity, fingerprint
from secure_channel import DecryptionError


def run(kreider_id, lapke_id, a_trusts=None, b_trusts=None):
    """Run a full honest handshake. Returns (initiator, responder) handshakes."""
    a = Handshake("initiator", kreider_id, a_trusts or lapke_id.public_key())
    b = Handshake("responder", lapke_id, b_trusts or kreider_id.public_key())
    m2 = b.process_msg1(a.start())
    m3 = a.process_msg2(m2)
    b.process_msg3(m3)
    return a, b


class KeyExchangeTests(unittest.TestCase):
    def setUp(self):
        self.kreider, self.lapke = generate_identity(), generate_identity()

    def test_both_sides_get_working_channel(self):
        a, b = run(self.kreider, self.lapke)
        ca, cb = a.channel(), b.channel()
        self.assertEqual(cb.decrypt(ca.encrypt(b"hi lapke")), b"hi lapke")
        self.assertEqual(ca.decrypt(cb.encrypt(b"hi kreider")), b"hi kreider")

    def test_fresh_key_every_session(self):
        a1, _ = run(self.kreider, self.lapke)
        a2, _ = run(self.kreider, self.lapke)
        self.assertNotEqual(a1._key, a2._key)      # ephemeral keys => forward secrecy

    def test_man_in_the_middle_is_rejected(self):
        # Almalag sits between Kreider and Lapke with its own identity key.
        almalag = generate_identity()
        a = Handshake("initiator", self.kreider, self.lapke.public_key())
        m_to_lapke = Handshake("initiator", almalag, self.lapke.public_key())
        m_to_kreider = Handshake("responder", almalag, self.kreider.public_key())
        b = Handshake("responder", self.lapke, self.kreider.public_key())
        msg2_from_almalag = m_to_kreider.process_msg1(a.start())
        with self.assertRaises(HandshakeError):     # Kreider can't verify Almalag
            a.process_msg2(msg2_from_almalag)
        # And Lapke rejects Almalag's identity too.
        bad2 = b.process_msg1(m_to_lapke.start())
        with self.assertRaises(HandshakeError):
            m_to_lapke.process_msg2(bad2)             # sig is Lapke's, wrong transcript for M
        with self.assertRaises(HandshakeError):
            b.process_msg3(almalag.sign(b"init" + b"x" * 128))

    def test_wrong_pinned_identity_fails(self):
        impostor = generate_identity()
        a = Handshake("initiator", self.kreider, impostor.public_key())  # expects wrong key
        b = Handshake("responder", self.lapke, self.kreider.public_key())
        with self.assertRaises(HandshakeError):
            a.process_msg2(b.process_msg1(a.start()))

    def test_tampered_messages_rejected(self):
        a = Handshake("initiator", self.kreider, self.lapke.public_key())
        b = Handshake("responder", self.lapke, self.kreider.public_key())
        m2 = bytearray(b.process_msg1(a.start()))
        m2[0] ^= 1                                  # swap in a different ephemeral key
        with self.assertRaises(HandshakeError):
            a.process_msg2(bytes(m2))

    def test_old_msg2_cannot_be_replayed_into_new_session(self):
        a1 = Handshake("initiator", self.kreider, self.lapke.public_key())
        b1 = Handshake("responder", self.lapke, self.kreider.public_key())
        old_m2 = b1.process_msg1(a1.start())
        a2 = Handshake("initiator", self.kreider, self.lapke.public_key())
        a2.start()
        with self.assertRaises(HandshakeError):
            a2.process_msg2(old_m2)

    def test_responder_rejects_bad_msg3(self):
        a = Handshake("initiator", self.kreider, self.lapke.public_key())
        b = Handshake("responder", self.lapke, self.kreider.public_key())
        a.process_msg2(b.process_msg1(a.start()))
        with self.assertRaises(HandshakeError):
            b.process_msg3(b"\x00" * 64)
        with self.assertRaises(HandshakeError):     # channel refused: peer unauthenticated
            b.channel()

    def test_low_order_point_rejected(self):
        b = Handshake("responder", self.lapke, self.kreider.public_key())
        with self.assertRaises(HandshakeError):
            b.process_msg1(b"\x00" * 32)

    def test_state_machine_order_enforced(self):
        a = Handshake("initiator", self.kreider, self.lapke.public_key())
        with self.assertRaises(HandshakeError):
            a.channel()                              # before handshake completes
        with self.assertRaises(HandshakeError):
            a.process_msg2(b"\x00" * 96)             # before start()

    def test_fingerprint_stable_and_distinct(self):
        self.assertEqual(fingerprint(self.kreider.public_key()),
                         fingerprint(self.kreider.public_key()))
        self.assertNotEqual(fingerprint(self.kreider.public_key()),
                            fingerprint(self.lapke.public_key()))

    def test_channels_from_different_sessions_incompatible(self):
        a1, _ = run(self.kreider, self.lapke)
        _, b2 = run(self.kreider, self.lapke)
        with self.assertRaises(DecryptionError):
            b2.channel().decrypt(a1.channel().encrypt(b"x"))


if __name__ == "__main__":
    unittest.main()
