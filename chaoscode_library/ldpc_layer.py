"""
ldpc_layer.py -- LDPC protection for encrypted frames (replaces the Hamming layer).

    SEND:     plaintext -> encrypt -> frame -> LDPC blocks -> coded bits -> channel
    RECEIVE:  channel -> LLRs -> soft decode -> frame -> verify + decrypt

As with the Hamming layer, the code has no secret and no security role. If
noise defeats it, or an attacker edits the data, the AEAD tag rejects the
message. The 4-byte length prefix is inside the protected data.
"""
import struct
import numpy as np

from ecc_layer import ECCError
from ldpc import build_code

_LEN = struct.Struct(">I")


def _bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8)) if data else np.zeros(0, dtype=np.uint8)


def _bits_to_bytes(bits: np.ndarray) -> bytes:
    pad = (-len(bits)) % 8
    return np.packbits(np.concatenate([bits, np.zeros(pad, dtype=np.uint8)])).tobytes()


class LDPCLayer:
    def __init__(self, code=None):
        self.code = code or build_code()

    def blocks_needed(self, frame_len: int) -> int:
        return -(-(32 + 8 * frame_len) // self.code.k)

    def encode_frame(self, frame: bytes) -> np.ndarray:
        """frame -> flat array of coded bits (0/1)."""
        bits = _bytes_to_bits(_LEN.pack(len(frame)) + frame)
        k = self.code.k
        bits = np.concatenate([bits, np.zeros((-len(bits)) % k, dtype=np.uint8)])
        return self.code.encode(bits.reshape(-1, k)).reshape(-1)

    def decode_frame(self, llr: np.ndarray, max_iter: int = 50):
        """flat LLRs -> (frame, stats). Raises ECCError if the length is unusable."""
        n = self.code.n
        llr = np.asarray(llr, dtype=np.float64)
        if len(llr) == 0 or len(llr) % n:
            raise ECCError("wrong number of coded symbols")
        B = len(llr) // n
        L = llr.reshape(B, n)
        cw, conv, iters = self.code.decode(L, max_iter=max_iter)
        info = self.code.extract(cw).reshape(-1)
        length = struct.unpack(">I", _bits_to_bytes(info[:32]))[0]
        if self.blocks_needed(length) != B:
            raise ECCError("inconsistent length field")
        frame = _bits_to_bytes(info[32:32 + 8 * length])
        stats = {"blocks": B, "converged_blocks": int(conv.sum()), "all_converged": bool(conv.all()),
                 "mean_iterations": float(iters.mean()),
                 "corrected_bits": int(((L < 0).astype(np.uint8) != cw).sum())}
        return frame, stats
