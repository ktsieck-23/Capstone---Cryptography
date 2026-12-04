"""noisy_channel.py -- Simulated unreliable transmission line (for experiments)."""
import random


def _flip(data: bytes, positions) -> bytes:
    out = bytearray(data)
    for p in positions:
        out[p // 8] ^= 0x80 >> (p % 8)           # bit 0 = MSB of byte 0
    return bytes(out)


def random_noise(data: bytes, ber: float, rng: random.Random):
    """Flip each bit independently with probability `ber`. Returns (data, flips)."""
    pos = [i for i in range(len(data) * 8) if rng.random() < ber]
    return _flip(data, pos), pos


def burst_noise(data: bytes, length: int, rng: random.Random):
    """Flip `length` consecutive bits at a random place. Returns (data, flips)."""
    total = len(data) * 8
    start = rng.randrange(0, max(1, total - length + 1))
    pos = list(range(start, min(total, start + length)))
    return _flip(data, pos), pos
