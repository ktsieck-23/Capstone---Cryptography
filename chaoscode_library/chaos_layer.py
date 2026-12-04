"""
chaos_layer.py -- The chaos cipher, rebuilt so that breaking it breaks nothing

THE OLD DESIGN (chaos_cipher.py) FELL TO THREE XOR-STREAM WEAKNESSES
  1. The keystream bits WERE the generator's state. Known plaintext XOR
     ciphertext exposes keystream bits, those bits revealed the state, the
     state predicted everything else.
  2. One long keystream: lose a message and the sides desynchronise, reuse a
     position and C1 xor C2 = P1 xor P2
  3. XOR is malleable: flip a ciphertext bit and the matching plaintext bit
     flips, with nothing to notice.

THE FIX, ONE WEAKNESS AT A TIME
  1. The map's state is never output. Each keystream block is a KEYED HASH
     (BLAKE2b, a standard PRF) of the state and the message counter. Seeing
     keystream reveals nothing about the state, and even a fully known state
     is useless without the key.
  2. Every message gets its own seed, derived from the key and a unique
     counter. Nothing depends on earlier messages
  3. This layer sits INSIDE authenticated encryption (see hardened_link.py).
     Edits to the ciphertext are caught by the AEAD tag before any XOR
     happens.

HONEST STATEMENT OF WHAT THE CHAOS DOES
  The strength of this layer is the strength of the keyed hash, not of the
  logistic map. The map supplies deterministic, platform-independent state
  evolution that is mixed into the output, the key supplies the security. The
  design goal is a research layer that FAILS SAFE: the AEAD outside it, with
  an independent key, protects confidentiality even if this layer is broken.
"""
import hashlib
from chaos_core import FixedLogistic

BURN_IN = 1024
STRIDE = 8


def _blake(data: bytes, key: bytes, person: bytes, size: int) -> bytes:
    return hashlib.blake2b(data, key=key, person=person, digest_size=size).digest()


def keystream(key: bytes, counter: int, length: int) -> bytes:
    """`length` pseudo-random bytes, unique to (key, counter)."""
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    ctr = counter.to_bytes(8, "big")
    chaos = FixedLogistic(_blake(ctr, key, b"chaos-seed", 32))
    chaos.advance(BURN_IN)
    out, block = bytearray(), 0
    while len(out) < length:
        chaos.advance(STRIDE)
        out += _blake(chaos.state_bytes + ctr + block.to_bytes(8, "big"), key, b"chaos-out", 64)
        block += 1
    return bytes(out[:length])


class ChaosLayer:
    """XOR mask from the keystream. Stateless: the caller supplies a counter
    that must NEVER repeat under one key (hardened_link.py guarantees this)."""

    def __init__(self, key: bytes):
        self._key = bytes(key)

    def apply(self, data: bytes, counter: int) -> bytes:
        ks = keystream(self._key, counter, len(data))
        return bytes(a ^ b for a, b in zip(data, ks))
