"""
wire.py -- Choose how frames are protected against line noise.

    none      send the frame as is (what happens without any error correction)
    hamming    Hamming(15,11) code, interleaved  (ecc_layer.py)
    ldpc      the LDPC(512,256) code, hard-decision decoding over TCP (ldpc_layer.py)

Every codec has the same two calls:

    protect(frame)  -> wire bytes
    recover(wire)   -> (frame, stats)     (raises ecc_layer.ECCError if unusable)

None of these codes has a secret, so none provides security: an attacker can
re-encode anything. Tampering is caught by the channel's tag, not here.
"""
import numpy as np

import ecc_layer
from ecc_layer import ECCError
from ldpc_layer import LDPCLayer, _LEN, _bytes_to_bits, _bits_to_bytes

NAMES = ("hamming", "ldpc", "none")


class NoneCodec:
    name = "none"

    def protect(self, frame: bytes) -> bytes:
        return frame

    def recover(self, wire: bytes):
        return wire, {"blocks": 0, "corrected_blocks": 0}


class HammingCodec:
    name = "hamming"

    def __init__(self, interleave: bool = True):
        self.interleave = interleave

    def protect(self, frame: bytes) -> bytes:
        return ecc_layer.protect(frame, self.interleave)

    def recover(self, wire: bytes):
        return ecc_layer.recover(wire, self.interleave)


class LDPCCodec:
    """Hard-decision LDPC over a byte stream: each received bit is trusted with
    fixed confidence. (Soft decoding needs analog values TCP does not deliver;
    see soft_channel.py for that experiment.)"""
    name = "ldpc"
    CONF = 4.0

    def __init__(self):
        self.layer = LDPCLayer()

    def protect(self, frame: bytes) -> bytes:
        return _bits_to_bytes(self.layer.encode_frame(frame))

    def recover(self, wire: bytes):
        n = self.layer.code.n
        bits = _bytes_to_bits(wire)
        blocks = len(bits) // n
        if blocks == 0:
            raise ECCError("wire data too short")
        bits = bits[:blocks * n]
        llr = (1 - 2 * bits.astype(np.float64)) * self.CONF
        L = llr.reshape(blocks, n)
        cw, conv, _ = self.layer.code.decode(L, max_iter=50)
        info = self.layer.code.extract(cw).reshape(-1)
        length = int(np.packbits(info[:32]).view(">u4")[0])
        if self.layer.blocks_needed(length) != blocks:
            raise ECCError("inconsistent length field")
        frame = _bits_to_bytes(info[32:32 + 8 * length])
        changed = int(((L < 0).astype(np.uint8) != cw).any(axis=1).sum())
        return frame, {"blocks": blocks, "corrected_blocks": changed}


def get_codec(name: str = "hamming", interleave: bool = True):
    if name == "hamming":
        return HammingCodec(interleave)
    if name == "ldpc":
        return LDPCCodec()
    if name == "none":
        return NoneCodec()
    raise ValueError(f"unknown ecc '{name}' (choose from {', '.join(NAMES)})")
