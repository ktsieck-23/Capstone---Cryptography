"""
ecc_experiment.py - How often does a message survive a noisy line, just Hamming testing really tbh

Compares three ways of sending the same authenticated frame:
  none             raw AEAD frame, no error correction
  ecc_plain        Hamming(15,11) blocks
  ecc_interleaved  Hamming(15,11) blocks + interleaving

Survival = the receiver recovers the exact plaintext. Failures are always
SAFE failures cause the tag rejects damaged data, so corrupted text is never
delivered (is just a model tho)

    python ecc_experiment.py --trials 500 --out experiments/ecc_results.csv
"""
import argparse, csv, random
from pathlib import Path
from secure_channel import SecureChannel, DecryptionError, generate_key
from ecc_layer import protect, recover, ECCError
from noisy_channel import random_noise, burst_noise

MESSAGE = b"Status report: all systems good, move forward chat."
MODES = ("none", "ecc_plain", "ecc_interleaved")
DEFAULT_BERS = (0.0, 0.001, 0.005, 0.01, 0.02, 0.05)
DEFAULT_BURSTS = (1, 2, 4, 8, 16, 32, 56, 80)


def _trial(mode, noise, rng):
    k = generate_key()
    a, b = SecureChannel(k, "initiator"), SecureChannel(k, "responder")
    frame = a.encrypt(MESSAGE)
    il = mode == "ecc_interleaved"
    wire = frame if mode == "none" else protect(frame, il)
    noisy, _ = noise(wire, rng)
    try:
        got = b.decrypt(noisy if mode == "none" else recover(noisy, il)[0])
    except (DecryptionError, ECCError):
        return False
    return got == MESSAGE


def _rates(noise, trials, rng):
    return {m: sum(_trial(m, noise, rng) for _ in range(trials)) / trials for m in MODES}


def run_random(bers=DEFAULT_BERS, trials=200, seed=1):
    rng = random.Random(seed)
    return [{"kind": "random_bit_errors", "level": p,
             **_rates(lambda d, r, p=p: random_noise(d, p, r), trials, rng)} for p in bers]


def run_burst(lengths=DEFAULT_BURSTS, trials=200, seed=2):
    rng = random.Random(seed)
    return [{"kind": "burst_bits", "level": n,
             **_rates(lambda d, r, n=n: burst_noise(d, n, r), trials, rng)} for n in lengths]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=200)
    ap.add_argument("--out", default="experiments/ecc_results.csv")
    a = ap.parse_args()
    rows = run_random(trials=a.trials) + run_burst(trials=a.trials)
    dest = Path(a.out); dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["kind", "level", *MODES]); w.writeheader(); w.writerows(rows)
    print("Wrote", dest)
