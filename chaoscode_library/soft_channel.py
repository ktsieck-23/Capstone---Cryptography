"""
soft_channel.py -- A channel that produces SOFT information.

Real receivers (radio, optical, storage) don't see clean bits; they see noisy
voltages. Model: each coded bit is sent as a BPSK symbol (bit 0 -> +1, bit 1
-> -1), Gaussian noise is added, and the receiver sees the raw voltage y.

  hard decision:  bit = 1 if y < 0 else 0         (throws the confidence away)
  soft decision:  LLR = 2*y / sigma^2             (keeps it: big |LLR| = sure)

Noise is set by Eb/N0 (energy per INFORMATION bit over noise density, in dB),
the standard way to compare codes of different rates fairly.

Note: bytes over TCP are already hard decisions. Soft decoding only applies
where the receiver can see the analog signal, so this stays a simulation.
"""
import numpy as np


def sigma_for(ebn0_db: float, rate: float) -> float:
    return float(np.sqrt(1.0 / (2.0 * rate * 10.0 ** (ebn0_db / 10.0))))


def transmit(bits, ebn0_db: float, rate: float, rng: np.random.Generator, fade=None):
    """Send bits through the AWGN channel.

    fade: optional (start, length, noise_factor): a stretch of the signal with
    noise_factor x the normal noise (interference, a deep fade). The receiver
    is assumed to know the noise level per symbol (channel-state information),
    as real receivers estimate from pilots.
    Returns (y, sigma) where sigma is a per-symbol array.
    """
    x = 1.0 - 2.0 * np.asarray(bits, dtype=np.float64)
    sigma = np.full(x.shape, sigma_for(ebn0_db, rate))
    if fade is not None:
        start, length, factor = fade
        sigma[start:start + length] *= factor
    return x + sigma * rng.standard_normal(x.shape), sigma


def soft_llr(y, sigma):
    """Soft decision: log-likelihood ratios."""
    return 2.0 * np.asarray(y) / np.asarray(sigma) ** 2


def hard_llr(y):
    """Hard decision, expressed as +/-1 'LLRs' (the decoder sees no confidence)."""
    return np.where(np.asarray(y) < 0, -1.0, 1.0)


def hard_bits(y):
    return (np.asarray(y) < 0).astype(np.uint8)
