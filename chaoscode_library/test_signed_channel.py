import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from signed_channel import MessageSigner, MessageVerifier, SIG_LEN

SID = b"S" * 16


class SignatureTests(unittest.TestCase):
    def setUp(self):
        self.kreider = Ed25519PrivateKey.generate()
        self.signer = MessageSigner(self.kreider, SID, "initiator")
        self.verifier = MessageVerifier(self.kreider.public_key(), SID, "initiator")

    def test_valid_signature_verifies(self):
        sig = self.signer.sign(1, b"hello")
        self.assertEqual(len(sig), SIG_LEN)
        self.assertTrue(self.verifier.verify(1, b"hello", sig))

    def test_any_change_to_message_counter_session_or_role_fails(self):
        sig = self.signer.sign(1, b"hello")
        self.assertFalse(self.verifier.verify(1, b"hellp", sig))                       # message
        self.assertFalse(self.verifier.verify(2, b"hello", sig))                       # position
        self.assertFalse(MessageVerifier(self.kreider.public_key(), b"T" * 16, "initiator").verify(1, b"hello", sig))  # other session
        self.assertFalse(MessageVerifier(self.kreider.public_key(), SID, "responder").verify(1, b"hello", sig))        # reflected

    def test_someone_without_the_private_key_cannot_forge(self):
        """The insider case: Lapke holds the session keys but not Kreider's private key."""
        lapke = Ed25519PrivateKey.generate()
        forged = MessageSigner(lapke, SID, "initiator").sign(1, b"I, Kreider, owe Lapke $100")
        self.assertFalse(self.verifier.verify(1, b"I, Kreider, owe Lapke $100", forged))

    def test_a_third_party_with_only_the_public_key_can_verify(self):
        sig = self.signer.sign(7, b"audited message")
        auditor = MessageVerifier(self.kreider.public_key(), SID, "initiator")   # public key only
        self.assertTrue(auditor.verify(7, b"audited message", sig))

    def test_malformed_signatures_rejected(self):
        for bad in (b"", b"x" * 63, b"x" * 65, bytes(64)):
            self.assertFalse(self.verifier.verify(1, b"hello", bad))


if __name__ == "__main__":
    unittest.main()
