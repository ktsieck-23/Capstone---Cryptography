"""
secure_channel.py - Authenticated encryption for two ppl

Step 1 of the build: given a shared 256-bit key, send and receive messages
that are confidential, tamper evident and replay resistant (if not several other attacks too)

maybe.
"""
import struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

VERSION = 1
HEADER = struct.Struct(">BQ")        #  -byte version, 8- yte sequence number
KEY_SIZE = 32                        # 256 bit key
MAX_MESSAGES = 2**48                 # hard stop well before space runs out

# Each direction gets its own 4-byte  prefix so that the two parties
# who share one key can never produce the same (key, noncae) pair.
ROLE_PREFIX = {"initiator": b"\x00\x00\x00\x01", "responder": b"\x00\x00\x00\x02"}
PEER = {"initiator": "responder", "responder": "initiator"}


class DecryptionError(Exception):
    """Raised for ANY failure to accept a message

    Deliberately vague: telling an attacker *why* a message was rejected
    (bad tag vs. replay vs. wrong version) can leak useful information, and should be incorporated to
    literally anything you want to make secure no matter what it is (COUGh cough you know who yo uare)
    """


def generate_key() -> bytes:
    """Return a fresh 256 bit key"""
    return ChaCha20Poly1305.generate_key()


class SecureChannel:
    def __init__(self, key: bytes, role: str):
        if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
            raise ValueError("key must be exactly 32 bytes")
        if role not in ROLE_PREFIX:
            raise ValueError("role must be 'initiator' or 'responder'")
        self._aead = ChaCha20Poly1305(bytes(key))
        self._send_prefix = ROLE_PREFIX[role]
        self._recv_prefix = ROLE_PREFIX[PEER[role]]
        self._send_seq = 0           # next sequence number to send
        self._recv_seq = 0           # highest sequence number accepted so far

    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> bytes:
        """Encrypt and authenticate one message

         return the wire frame.

        Frame layout:  version (1) | sequence (8) | ciphertext | tag (16)

        im so hgunry rn
        """
        if self._send_seq >= MAX_MESSAGES:
            raise RuntimeError("message limit reached; establish a new key")
        self._send_seq += 1
        header = HEADER.pack(VERSION, self._send_seq)
        nonce = self._send_prefix + struct.pack(">Q", self._send_seq)
        # The header is "associated data": sent in the clear, but covered by
        # the authentication tag. Changing even one header bit breaks the tag.
        ct = self._aead.encrypt(nonce, plaintext, header + associated_data)
        return header + ct

    def decrypt(self, frame: bytes, associated_data: bytes = b"") -> bytes:
        """Verify and decrypt one frame, else error (decryprton"""
        try:
            if len(frame) < HEADER.size + 16:          # header + minimum tag
                raise DecryptionError
            header = frame[:HEADER.size]
            version, seq = HEADER.unpack(header)
            if version != VERSION:
                raise DecryptionError
            if seq <= self._recv_seq:                  # replay or reordering
                raise DecryptionError
            nonce = self._recv_prefix + struct.pack(">Q", seq)
            pt = self._aead.decrypt(nonce, frame[HEADER.size:],
                                    header + associated_data)
        except (InvalidTag, struct.error):
            raise DecryptionError("message rejected") from None
        except DecryptionError:
            raise DecryptionError("message rejected") from None
        # Only advance the counter AFTER authentication succeeds
        # Otherwise an
        # attacker could send a forged frame with a huge sequence number and
        # lock out every legitimate message that follows (omp womp)
        self._recv_seq = seq
        return pt
