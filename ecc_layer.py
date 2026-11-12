"""
ecc_layer.py - Block error correction around encrypted frames

Order of operations (DO NOT DISPARAGE)

    SEND:     plaintext --encrypt--> frame --Hamming blocks + interleave--> wire
    RECEIVE:  wire --correct noise--> frame --verify + decrypt--> plaintext

  * Interleaving: codewords are transmitted column by column, so a burst of
    consecutive bit errors lands in different codewords, one bit each (too many makes it go boom)
  * A 4-byte length prefix lives inside the protected data, so even the
    length is error-corrected in addition to the flipped bits (hamming)

Limits: two or more errors in the same block make Hamming die. That's what authentication tags are for :P
"""
import struct
from error_correction import encode as _h_encode, decode as _h_decode

DATA_BITS, CODE_BITS = 11, 15            # Hamming(15, 11)
_LEN = struct.Struct(">I")


class ECCError(Exception):
    """The wire data could not be parsed into a frame."""


def _to_bits(data: bytes) -> str:
    return "".join(f"{b:08b}" for b in data)


def _to_bytes(bits: str) -> bytes:
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def _blocks_needed(frame_len: int) -> int:
    return -(-(32 + 8 * frame_len) // DATA_BITS)


def protect(frame: bytes, interleave: bool = True) -> bytes:
    bits = _to_bits(_LEN.pack(len(frame)) + frame)
    bits += "0" * (-len(bits) % DATA_BITS)
    blocks = [_h_encode(bits[i:i + DATA_BITS]) for i in range(0, len(bits), DATA_BITS)]
    if interleave:
        wire = "".join(blocks[j][i] for i in range(CODE_BITS) for j in range(len(blocks)))
    else:
        wire = "".join(blocks)
    return _to_bytes(wire)


def recover(wire: bytes, interleave: bool = True):
    """Return (frame, stats). Raises ECCError if the length field is unusable."""
    n = (len(wire) * 8) // CODE_BITS
    if n == 0:
        raise ECCError("wire data too short")
    bits = _to_bits(wire)[:n * CODE_BITS]
    if interleave:
        blocks = ["".join(bits[i * n + j] for i in range(CODE_BITS)) for j in range(n)]
    else:
        blocks = [bits[j * CODE_BITS:(j + 1) * CODE_BITS] for j in range(n)]
    data, fixed = [], 0
    for blk in blocks:
        d, _, pos = _h_decode(blk)
        fixed += pos is not None
        data.append(d)
    payload = "".join(data)
    length = int(payload[:32], 2)
    if _blocks_needed(length) != n:                  # corrupted length field
        raise ECCError("inconsistent length field")
    frame = _to_bytes(payload[32:32 + 8 * length])
    return frame, {"blocks": n, "corrected_blocks": fixed}


def send_message(channel, plaintext: bytes, associated_data: bytes = b"", interleave=True) -> bytes:
    return protect(channel.encrypt(plaintext, associated_data), interleave)


def receive_message(channel, wire: bytes, associated_data: bytes = b"", interleave=True):
    """Returns (plaintext, stats). Raises ECCError or DecryptionError on failure."""
    frame, stats = recover(wire, interleave)
    return channel.decrypt(frame, associated_data), stats
