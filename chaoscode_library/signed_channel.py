"""
signed_channel.py -- Per-message digital signatures (public/private key verification).

The AEAD tag proves a message came from SOMEONE WHO HOLDS THE SESSION KEY.
That is both parties. So with the AEAD alone, Lapke could fabricate a message
that "came from Kreider" and nobody could tell the difference.

A digital signature fixes that. Each side signs with its PRIVATE identity key;
anyone with the matching PUBLIC key (verified once by fingerprint) can check
it. Only the holder of the private key could have produced it, which makes
authorship provable to a third party (non-repudiation), not only to the peer.

Each signature covers a domain label, the session id, the sender's role, the
message counter and the message itself, so a signature cannot be replayed into
another session, reflected back to the sender, or moved to a different
message position.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SIG_LEN = 64
_LABEL = b"chaos-chat-research v1 message signature"
_ROLE = {"initiator": b"\x01", "responder": b"\x02"}


def _signed_bytes(session_id: bytes, role: str, counter: int, message: bytes) -> bytes:
    return _LABEL + session_id + _ROLE[role] + counter.to_bytes(8, "big") + message


class MessageSigner:
    def __init__(self, identity: Ed25519PrivateKey, session_id: bytes, role: str):
        self._key, self._sid, self._role = identity, session_id, role

    def sign(self, counter: int, message: bytes) -> bytes:
        return self._key.sign(_signed_bytes(self._sid, self._role, counter, message))


class MessageVerifier:
    """Needs only the signer's PUBLIC key (plus the session id and role)."""

    def __init__(self, signer_public: Ed25519PublicKey, session_id: bytes, signer_role: str):
        self._pub, self._sid, self._role = signer_public, session_id, signer_role

    def verify(self, counter: int, message: bytes, signature: bytes) -> bool:
        if len(signature) != SIG_LEN:
            return False
        try:
            self._pub.verify(signature, _signed_bytes(self._sid, self._role, counter, message))
            return True
        except InvalidSignature:
            return False
