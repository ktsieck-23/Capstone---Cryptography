"""
ldpc_experiment.py -- Does soft-decision LDPC beat hard-decision Hamming?

Same random data, same noisy channel, four receivers:

  uncoded      send the raw bits, hard decision
  hamming      your Hamming(15,11) code, hard decision
  ldpc_hard    LDPC (n=512, rate 1/2), but the decoder only sees hard decisions
  ldpc_soft    the same LDPC code, decoder sees the confidence (LLRs)

x-axis is Eb/N0 in dB (energy per information bit); lower = noisier. BER is the
fraction of information bits wrong after decoding.

    python ldpc_experiment.py --blocks 300 --out experiments/ldpc_results.csv
"""
import argparse
import csv
from pathlib import Path

import numpy as np

from error_correction import encode as h_encode, decode as h_decode
from ldpc import build_code
from soft_channel import transmit, soft_llr, hard_llr, hard_bits, sigma_for

DEFAULT_EBN0 = (2.0, 3.0, 4.0, 5.0, 6.0, 7.0)


HAMMING_BITS = 20000          # Hamming is slow in pure Python, so it gets a fixed sample


def _hamming_ber(bits: np.ndarray, ebn0, rng):
    pad = (-len(bits)) % 11
    data = np.concatenate([bits, np.zeros(pad, dtype=np.uint8)]).reshape(-1, 11)
    coded = np.array([[int(c) for c in h_encode("".join(map(str, row)))] for row in data], dtype=np.uint8)
    y, _ = transmit(coded.reshape(-1), ebn0, 11 / 15, rng)
    rx = hard_bits(y).reshape(-1, 15)
    out = np.array([[int(c) for c in h_decode("".join(map(str, row)))[0]] for row in rx], dtype=np.uint8)
    return float((out.reshape(-1)[:len(bits)] != bits).mean())


def run_awgn(ebn0s=DEFAULT_EBN0, blocks=200, seed=1):
    code = build_code()
    rng = np.random.default_rng(seed)
    rows = []
    for e in ebn0s:
        U = rng.integers(0, 2, (blocks, code.k), dtype=np.uint8)
        C = code.encode(U)
        flat = C.reshape(-1)
        y, sigma = transmit(flat, e, code.rate, rng)
        soft, _, _ = code.decode(soft_llr(y, sigma).reshape(blocks, -1))
        hard, _, _ = code.decode(hard_llr(y).reshape(blocks, -1))
        ys, _ = transmit(U.reshape(-1), e, 1.0, rng)
        rows.append({
            "ebn0_db": e, "info_bits_tested": blocks * code.k,
            "uncoded_ber": float((hard_bits(ys) != U.reshape(-1)).mean()),
            "hamming_bits_tested": min(HAMMING_BITS, blocks * code.k),
            "hamming_ber": _hamming_ber(U.reshape(-1)[:HAMMING_BITS], e, rng),
            "ldpc_hard_ber": float((code.extract(hard) != U).mean()),
            "ldpc_soft_ber": float((code.extract(soft) != U).mean()),
            "ldpc_hard_fer": float((code.extract(hard) != U).any(axis=1).mean()),
            "ldpc_soft_fer": float((code.extract(soft) != U).any(axis=1).mean()),
        })
    return rows


def run_fade(ebn0=4.0, length=60, factor=4.0, blocks=200, seed=3):
    """A stretch of heavy interference inside each codeword. A hard decoder
    treats the damaged bits as certain; a soft decoder knows they are unreliable."""
    code = build_code()
    rng = np.random.default_rng(seed)
    U = rng.integers(0, 2, (blocks, code.k), dtype=np.uint8)
    C = code.encode(U)
    soft_fail = hard_fail = blind_fail = 0
    nominal = sigma_for(ebn0, code.rate)
    for b in range(blocks):
        start = int(rng.integers(0, code.n - length))
        y, sigma = transmit(C[b], ebn0, code.rate, rng, fade=(start, length, factor))
        s, _, _ = code.decode(soft_llr(y, sigma))
        h, _, _ = code.decode(hard_llr(y))
        z, _, _ = code.decode(soft_llr(y, np.full_like(y, nominal)))   # soft, but unaware of the fade
        soft_fail += bool((code.extract(s) != U[b]).any())
        hard_fail += bool((code.extract(h) != U[b]).any())
        blind_fail += bool((code.extract(z) != U[b]).any())
    return {"ebn0_db": ebn0, "fade_symbols": length, "noise_factor": factor,
            "ldpc_soft_fer": soft_fail / blocks, "ldpc_soft_blind_fer": blind_fail / blocks,
            "ldpc_hard_fer": hard_fail / blocks}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--blocks", type=int, default=300)
    ap.add_argument("--out", default="experiments/ldpc_results.csv")
    a = ap.parse_args()
    rows = run_awgn(blocks=a.blocks)
    dest = Path(a.out)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("Wrote", dest)
