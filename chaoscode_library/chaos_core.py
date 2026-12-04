"""
chaos_core.py -- The logistic map in exact integer

    x' = r * x * (1 - x)        with x stored as X = x * 2**256
    X' = (R * X * (ONE - X)) >> (256 + 64)       R = r * 2**64, rounded

SECURITY NOTE: this module is deterministic. state evolution is
public mathematics, It provides no secrecy by itself, See chaos_layer.py for
how it is used without making security depend
"""
import hashlib

N = 256
ONE = 1 << N
R_FRAC = 64
# r = 3.99, written as an exact fraction so no float ever touches it.
R_FIXED = (399 * (1 << R_FRAC)) // 100
_MARGIN = 1 << 128                     # stay away from the fixed points at 0 and 1
_SPAN = ONE * 8 // 10


def _from_hash(data: bytes) -> int:
    """Deterministically map bytes to a state inside [0.1, 0.9)."""
    return ONE // 10 + int.from_bytes(hashlib.sha256(data).digest(), "big") * (1 << 8) % _SPAN


class FixedLogistic:
    def __init__(self, seed: bytes):
        self.x = _from_hash(b"chaos-core-seed" + seed)

    def step(self) -> int:
        x = (R_FIXED * self.x * (ONE - self.x)) >> (N + R_FRAC)
        if x < _MARGIN or x > ONE - _MARGIN:            # astronomically unlikely, keeps it chaotic
            x = _from_hash(b"chaos-core-rescue" + self.x.to_bytes(33, "big"))
        self.x = x
        return x

    def advance(self, steps: int) -> int:
        for _ in range(steps):
            self.step()
        return self.x

    @property
    def state_bytes(self) -> bytes:
        return self.x.to_bytes(33, "big")
