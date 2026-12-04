"""
hardened_link.py -- The complete hardened stack for one end of a conversation.

    SEND
      message
        -> sign           (Ed25519 identity key: provable authorship)
        -> chaos layer    (keyed, hash-conditioned mask; research layer)
        -> AEAD           (ChaCha20-Poly1305: confidentiality + tamper detection)
        -> LDPC           (error correction for a noisy physical channel)
        -> coded bits

    RECEIVE (reverse order)
      soft LLRs -> LDPC soft decode -> AEAD verify/decrypt -> chaos unmask
        -> verify signature -> message

Security rests on: the X25519/Ed25519 handshake, the AEAD, and the signature.
The chaos layer and the LDPC code are deliberately NOT load-bearing: LDPC has
no secret, and the chaos layer is protected by the AEAD around it with an
independent key.

Envelope inside the AEAD:  counter (8) | signature (64) | masked message
"""
import struct

from secure_channel import DecryptionError
from chaos_layer import ChaosLayer
from signed_channel import MessageSigner, MessageVerifier, SIG_LEN
from ldpc_layer import LDPCLayer

_PEER = {"initiator": "responder", "responder": "initiator"}
_HDR = struct.Struct(">Q")


class HardenedEndpoint:
    def __init__(self, handshake, my_identity, peer_public, ldpc: LDPCLayer = None):
        """`handshake` must be a COMPLETED key_exchange.Handshake."""
        self.role = handshake.role
        peer = _PEER[self.role]
        self._aead = handshake.channel()
        self._chaos_tx = ChaosLayer(handshake.export_key(b"chaos/" + self.role.encode()))
        self._chaos_rx = ChaosLayer(handshake.export_key(b"chaos/" + peer.encode()))
        self.session_id = handshake.export_key(b"session-id", 16)
        self._signer = MessageSigner(my_identity, self.session_id, self.role)
        self._verifier = MessageVerifier(peer_public, self.session_id, peer)
        self.ldpc = ldpc or LDPCLayer()
        self._counter = 0

    # ---- sending -----------------------------------------------------------
    def seal(self, message: bytes) -> bytes:
        """Message -> authenticated, encrypted frame (before error correction)."""
        self._counter += 1
        sig = self._signer.sign(self._counter, message)
        envelope = _HDR.pack(self._counter) + sig + self._chaos_tx.apply(message, self._counter)
        return self._aead.encrypt(envelope)

    def send(self, message: bytes):
        """Message -> coded bits ready for the physical channel."""
        return self.ldpc.encode_frame(self.seal(message))

    # ---- receiving -----------------------------------------------------------
    def open(self, frame: bytes) -> bytes:
        """Frame -> message, or DecryptionError. Every failure looks the same."""
        envelope = self._aead.decrypt(frame)
        if len(envelope) < _HDR.size + SIG_LEN:
            raise DecryptionError("message rejected")
        (counter,) = _HDR.unpack(envelope[:_HDR.size])
        sig = envelope[_HDR.size:_HDR.size + SIG_LEN]
        message = self._chaos_rx.apply(envelope[_HDR.size + SIG_LEN:], counter)
        if not self._verifier.verify(counter, message, sig):
            raise DecryptionError("message rejected")
        return message

    def receive(self, llr):
        """Channel LLRs -> (message, stats). Raises ECCError / DecryptionError."""
        frame, stats = self.ldpc.decode_frame(llr)
        return self.open(frame), stats
