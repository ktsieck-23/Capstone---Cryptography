"""
key_exchange.py - Authenticated key agreement between two systems (lapke and kreider)

Goal: both sides end up with the same fresh 256-bit session key, an
eavesdropper learns nothing about it, and a man-in-the-middle is detected (ideally)

Building blocks (all from `cryptography` library, proven and safe and such):
NOTE: Use as presentation materials? May have questions, notecard it because I am NOT remembering this

  * X25519   - Diffie-Hellman key agreement on Curve25519 (RFC 7748).
               Two parties each make a throwaway ("ephemeral") key pair,
               swap public halves, and both compute the same shared secret.

  * Ed25519  - digital signatures (RFC 8032). A long-term "identity" key
               proves WHO sent a message.

  * HKDF     - key derivation (RFC 5869). Turns the raw DH output into a
               properly uniform key, bound to this specific conversation.

Protocol (each side already holds the other's identity PUBLIC key, which
they verified out-of-band by comparing fingerprints):

  1. Initiator -> Responder : eph_I
  2. Responder -> Initiator : eph_R || Sign_R("resp" || transcript)
  3. Initiator -> Responder : Sign_I("init" || transcript)

  transcript = eph_I || eph_R || id_I || id_R

something something TLS instead or handhsake etc.?
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from secure_channel import SecureChannel

_RAW = dict(encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw)
EPH_LEN, SIG_LEN = 32, 64
INFO = b"chaos-chat-research v1 session key"


class HandshakeError(Exception):
    """Any handshake failure. Intentionally vague"""


def generate_identity() -> Ed25519PrivateKey:
    """Create a long term identity key. Keep the private half, and get this: SECRET"""
    return Ed25519PrivateKey.generate()


def public_bytes(pub) -> bytes:
    return pub.public_bytes(**_RAW)


def fingerprint(pub: Ed25519PublicKey) -> str:
    """SHA-256 fingerprint of a public key"""
    h = hashes.Hash(hashes.SHA256())
    h.update(public_bytes(pub))
    d = h.finalize().hex()
    return ":".join(d[i:i + 4] for i in range(0, 32, 4))   # first 128 bits


class Handshake:
    def __init__(self, role: str, my_identity: Ed25519PrivateKey,
                 peer_identity: Ed25519PublicKey):
        if role not in ("initiator", "responder"):
            raise ValueError("role must be 'initiator' or 'responder'")
        self.role = role
        self._my_id = my_identity
        self._peer_id = peer_identity
        self._eph = X25519PrivateKey.generate()      # fresh every handshake
        self._my_eph = public_bytes(self._eph.public_key())
        self._peer_eph = None
        self._state = "new"
        self._key = None

    # ---- helpers ---------------------------------------------------------
    def _ids(self):
        mine, theirs = public_bytes(self._my_id.public_key()), public_bytes(self._peer_id)
        return (mine, theirs) if self.role == "initiator" else (theirs, mine)

    def _transcript(self, eph_i: bytes, eph_r: bytes) -> bytes:
        id_i, id_r = self._ids()
        return eph_i + eph_r + id_i + id_r

    def _derive(self, transcript: bytes):
        try:
            shared = self._eph.exchange(X25519PublicKey.from_public_bytes(self._peer_eph))
        except ValueError:
            raise HandshakeError("handshake failed") from None
        h = hashes.Hash(hashes.SHA256()); h.update(transcript)
        # Salting with the transcript hash ties the key to this exact
        # conversation: same DH secret + different transcript = different key?
        self._key = HKDF(algorithm=hashes.SHA256(), length=32,
                         salt=h.finalize(), info=INFO).derive(shared)

    def _verify(self, label: bytes, sig: bytes, transcript: bytes):
        try:
            self._peer_id.verify(sig, label + transcript)
        except InvalidSignature:
            raise HandshakeError("handshake failed") from None

    def _need(self, state):
        if self._state != state:
            raise HandshakeError("handshake failed")

    # ---- initiator -------------------------------------------------------
    def start(self) -> bytes:
        self._need("new")
        if self.role != "initiator":
            raise HandshakeError("handshake failed")
        self._state = "sent1"
        return self._my_eph

    def process_msg2(self, msg2: bytes) -> bytes:
        self._need("sent1")
        if len(msg2) != EPH_LEN + SIG_LEN:
            raise HandshakeError("handshake failed")
        self._peer_eph, sig_r = msg2[:EPH_LEN], msg2[EPH_LEN:]
        t = self._transcript(self._my_eph, self._peer_eph)
        self._verify(b"resp", sig_r, t)
        self._derive(t)
        self._state = "done"
        return self._my_id.sign(b"init" + t)

    # ---- responder -------------------------------------------------------
    def process_msg1(self, msg1: bytes) -> bytes:
        self._need("new")
        if self.role != "responder" or len(msg1) != EPH_LEN:
            raise HandshakeError("handshake failed")
        self._peer_eph = msg1
        t = self._transcript(self._peer_eph, self._my_eph)
        self._derive(t)
        self._transcript_bytes = t
        self._state = "sent2"
        return self._my_eph + self._my_id.sign(b"resp" + t)

    def process_msg3(self, msg3: bytes) -> None:
        self._need("sent2")
        if len(msg3) != SIG_LEN:
            raise HandshakeError("handshake failed")
        self._verify(b"init", msg3, self._transcript_bytes)
        self._state = "done"

    # ---- result ----------------------------------------------------------
    def channel(self) -> SecureChannel:
        """Only available once the peer has been authenticated"""
        self._need("done")
        return SecureChannel(self._key, self.role)

    def export_key(self, label: bytes, length: int = 32) -> bytes:
        """Derive an extra key, independent of the AEAD key, from this session.

        Same idea as a TLS 'exporter': one authenticated handshake yields as
        many purpose-specific keys as needed (chaos layer, signing context,
        session id). Different labels give unrelated keys. Only available
        once the peer has been authenticated.
        """
        self._need("done")
        return HKDF(algorithm=hashes.SHA256(), length=length, salt=None,
                    info=INFO + b" | export | " + label).derive(self._key)
