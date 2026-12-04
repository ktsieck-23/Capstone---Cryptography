"""
node.py -- One end of an authenticated, encrypted, error-corrected connection.

A Peer wraps a connected TCP socket and stacks the project's layers:

    text -> SecureChannel (AEAD) -> ecc_layer (Hamming + interleave) -> frames -> TCP
"""
from transport import HS, DATA, TransportError, send_frame, recv_frame
from key_exchange import Handshake, HandshakeError
from chaoscode import ChaosCodeHandshake
from wire import get_codec

SUITES = ("pro", "own", "own-weak")

MAX_PLAINTEXT = 4096


class Peer:
    """suite  'pro'       X25519 + Ed25519 handshake, ChaCha20-Poly1305   (identity, peer_public)
              'own'       chaoscode, keyed-MAC tamper check               (secret=...)
              'own-weak'  chaoscode, LDPC-checksum tamper check           (secret=...)
       ecc    'hamming' | 'ldpc' | 'none'  -- how frames are protected on the line
    """

    def __init__(self, sock, role, identity=None, peer_public=None, interleave=True,
                 suite="pro", ecc="hamming", secret=None):
        if suite not in SUITES:
            raise ValueError(f"suite must be one of {SUITES}")
        self.sock, self.role, self.suite = sock, role, suite
        if suite == "pro":
            self._handshake = Handshake(role, identity, peer_public)
        else:
            if secret is None:
                raise ValueError("the 'own' suites need the shared secret")
            self._handshake = ChaosCodeHandshake(role, secret, suite)
        self.interleave = interleave
        self.codec = get_codec(ecc, interleave)
        self.channel = None

    def handshake(self, timeout: float = 10.0):
        """Authenticate the peer and derive the session key.

        Raises HandshakeError (peer failed authentication) or TransportError/OSError.
        """
        old = self.sock.gettimeout()
        self.sock.settimeout(timeout)
        try:
            hs = self._handshake
            if self.role == "initiator":
                send_frame(self.sock, HS, hs.start())
                send_frame(self.sock, HS, hs.process_msg2(self._next_hs()))
            else:
                send_frame(self.sock, HS, hs.process_msg1(self._next_hs()))
                hs.process_msg3(self._next_hs())
            self.channel = hs.channel()
        finally:
            self.sock.settimeout(old)

    def _next_hs(self) -> bytes:
        kind, payload = recv_frame(self.sock)
        if kind != HS:
            raise HandshakeError("handshake failed")
        return payload

    def send(self, plaintext: bytes) -> None:
        if len(plaintext) > MAX_PLAINTEXT:
            raise ValueError(f"message too long (max {MAX_PLAINTEXT} bytes)")
        send_frame(self.sock, DATA, self.codec.protect(self.channel.encrypt(plaintext)))

    def recv(self):
        """Return (plaintext, stats).

        Raises DecryptionError / ECCError for a message that was damaged or
        forged (the session stays usable), and TransportError / OSError when
        the connection itself is unusable.
        """
        kind, payload = recv_frame(self.sock)
        if kind != DATA:
            raise TransportError("unexpected frame type")
        before = self.channel.last_received_seq
        frame, stats = self.codec.recover(payload)
        pt = self.channel.decrypt(frame)
        stats["missing_before"] = self.channel.last_received_seq - before - 1
        stats["ecc"] = {"hamming": "Hamming", "ldpc": "LDPC"}.get(self.codec.name, "line code")
        return pt, stats
