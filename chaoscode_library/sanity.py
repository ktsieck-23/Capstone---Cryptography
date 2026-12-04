"""
sanity.py -- Basic statistical sanity checks for a keystream.

These are NECESSARY checks, not proof of security. A generator can pass every
one of them and still be completely predictable: the original logistic-map
bits are an example (see hardening_demo.py). The checks catch gross defects
(bias, repetition, structure); the attack tests catch predictability.

Implemented (p-values; below ALPHA means "suspicious"):
  monobit        NIST SP 800-22 frequency test: are 0s and 1s balanced?
  runs           NIST SP 800-22 runs test: right number of 0/1 streaks?
  byte_chi2      are all 256 byte values equally likely? (chi-square)
  serial_corr    is a bit related to the bit k positions earlier? (lags 1-8)
Plus avalanche(): flip one input bit, about half the output bits should change.
"""
import math
import numpy as np

ALPHA = 0.01


def to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8)).astype(np.int64)


def monobit_p(bits) -> float:
    n = len(bits)
    s = abs(2 * int(np.sum(bits)) - n) / math.sqrt(n)
    return math.erfc(s / math.sqrt(2))


def runs_p(bits) -> float:
    n = len(bits)
    pi = float(np.mean(bits))
    if abs(pi - 0.5) >= 2 / math.sqrt(n):
        return 0.0                                   # fails the prerequisite frequency test
    v = 1 + int(np.sum(bits[1:] != bits[:-1]))
    return math.erfc(abs(v - 2 * n * pi * (1 - pi)) / (2 * math.sqrt(2 * n) * pi * (1 - pi)))


def byte_chi2_p(data: bytes) -> float:
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256).astype(np.float64)
    e = len(data) / 256
    chi2 = float(((counts - e) ** 2 / e).sum())
    dof = 255
    # Wilson-Hilferty normal approximation of the chi-square upper tail
    z = ((chi2 / dof) ** (1 / 3) - (1 - 2 / (9 * dof))) / math.sqrt(2 / (9 * dof))
    return 0.5 * math.erfc(z / math.sqrt(2))


def serial_corr_p(bits, lag: int) -> float:
    a, b = bits[:-lag].astype(np.float64), bits[lag:].astype(np.float64)
    if a.std() == 0 or b.std() == 0:
        return 0.0
    r = float(np.corrcoef(a, b)[0, 1])
    return math.erfc(abs(r) * math.sqrt(len(a)) / math.sqrt(2))


def battery(data: bytes, lags=(1, 2, 3, 4, 8)) -> dict:
    """Run every check; returns {name: p_value}."""
    bits = to_bits(data)
    out = {"monobit": monobit_p(bits), "runs": runs_p(bits), "byte_chi2": byte_chi2_p(data)}
    for k in lags:
        out[f"serial_corr_lag{k}"] = serial_corr_p(bits, k)
    return out


def passed(results: dict, alpha: float = ALPHA) -> bool:
    return all(p >= alpha for p in results.values())


def avalanche(fn, base_input: bytes, out_len: int, trials: int = 64) -> float:
    """Mean fraction of output bits that change when ONE input bit is flipped.
    fn(input_bytes) -> bytes of length out_len. Ideal: 0.5."""
    ref = to_bits(fn(base_input))
    fracs = []
    nbits = len(base_input) * 8
    for t in range(trials):
        bit = (t * 7919) % nbits
        mod = bytearray(base_input)
        mod[bit // 8] ^= 0x80 >> (bit % 8)
        fracs.append(float(np.mean(ref != to_bits(fn(bytes(mod))))))
    return float(np.mean(fracs))
