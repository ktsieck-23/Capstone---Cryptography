"""
mceliece_experiment.py -- The measurements behind the code-based-crypto demo.

  isd_scaling()       How does generic attack cost grow with t? Measured vs the
                      cost model in mceliece_attacks.py.
  density_tradeoff()  The central design tension. Denser parity checks hide from
                      the structural attack, but a denser code corrects fewer
                      errors, which makes the generic attack cheaper.

    python mceliece_experiment.py --out experiments/mceliece_results.csv
    python mceliece_experiment.py --quick
"""
import argparse
import csv
import math
import time
from pathlib import Path

import numpy as np

import mceliece as mc
import mceliece_attacks as atk
from ldpc import build_code


def isd_iteration_seconds(pub, rng, iters=8) -> float:
    """Measured wall-clock seconds per attack iteration on this key (a random
    'ciphertext' guarantees the attack runs all `iters` iterations)."""
    junk = rng.integers(0, 2, pub.n, dtype=np.uint8)
    r = atk.isd_attack(pub.G, junk, pub.t, p=2, rng=rng, max_iters=iters, time_limit=60)
    return r["seconds"] / max(1, r["iterations"])


def isd_scaling(ts=(4, 6, 8, 10, 12, 14, 16), trials=8, seed=1, time_limit=60):
    rng = np.random.default_rng(seed)
    rows = []
    for t in ts:
        secret = mc.LDPCSecretCode(t=t)
        pub, _ = mc.keygen(secret, rng)
        its, secs = [], []
        for _ in range(trials):
            m = rng.integers(0, 2, secret.k, dtype=np.uint8)
            r = atk.isd_attack(pub.G, mc.encrypt(pub, m, rng), t, p=2, rng=rng, time_limit=time_limit)
            if r["success"] and (r["m"] == m).all():
                its.append(r["iterations"])
                secs.append(r["seconds"])
        rows.append({"t": t, "theory_iterations": atk.lb_iterations(pub.n, pub.k, t, 2),
                     "measured_mean_iterations": float(np.mean(its)) if its else float("nan"),
                     "ms_per_iteration": 1000 * sum(secs) / max(1, sum(its)),
                     "success_rate": len(its) / trials})
    return rows


def decoder_capacity(code, trials=100, ts=range(4, 41, 2), seed=1) -> int:
    """Largest t (from ts) for which the owner's own decoder succeeds >= 99% of
    the time. BP is symmetric, so testing the all-zero codeword is enough."""
    rng = np.random.default_rng(seed)
    best = 0
    for t in ts:
        y = np.ones((trials, code.n))
        for b in range(trials):
            y[b, rng.choice(code.n, t, replace=False)] = -1.0
        bits, conv, _ = code.decode(y, max_iter=50)
        if (conv & (bits.sum(axis=1) == 0)).mean() >= 0.99:
            best = t
        else:
            break
    return best


def density_tradeoff(dvs=(3, 5, 7, 10), n=512, m=256, seed=1, q_iterations=12, budget=40, t_attack=10):
    """For each parity-check density: how many errors can the owner correct, and
    what does each attack cost?  (rate stays 1/2, so row weight is about 2*dv.)"""
    rng = np.random.default_rng(seed)
    rows = []
    for dv in dvs:
        code = build_code(n, m, dv)
        weights = [len(v) for v in code.chk_adj]
        w_mean, w_max = float(np.mean(weights)), max(weights)
        t_dec = decoder_capacity(code)
        secret = mc.LDPCSecretCode(n, m, dv, t=t_dec)
        pub, priv = mc.keygen(secret, rng)

        # --- generic attack at the largest usable t ---
        isd_s = isd_iteration_seconds(pub, rng)
        g_log2 = atk.log2_lb_iterations(n, code.k, t_dec, 2)
        g_secs = (2.0 ** g_log2) * isd_s

        # --- structural attack: how much of the secret does one iteration expose? ---
        q_theory = (math.comb(round(w_mean), 1) + math.comb(round(w_mean), 2)) / 2.0 ** round(w_mean)
        recalls, t0 = [], time.perf_counter()
        for _ in range(q_iterations):
            words, _ = atk.find_low_weight_dual_words(pub.G, w_max, 1, rng)
            recalls.append(atk.check_recall(words, priv))
        s_iter = (time.perf_counter() - t0) / q_iterations
        q = float(np.mean(recalls))
        q_used = q if q > 0 else q_theory
        iters90 = math.log(0.1) / math.log(1 - q_used) if 0 < q_used < 1 else (1 if q_used >= 1 else float("inf"))

        # --- does the structural attack actually decrypt within a fixed budget? ---
        sec_t = mc.LDPCSecretCode(n, m, dv, t=t_attack)
        pub2, priv2 = mc.keygen(sec_t, rng)
        msg = rng.integers(0, 2, sec_t.k, dtype=np.uint8)
        r = atk.structural_attack(pub2.G, mc.encrypt(pub2, msg, rng), t_attack, w_max=w_max,
                                  iterations=budget, rng=rng)
        rows.append({
            "dv": dv, "row_weight_mean": w_mean, "k": code.k, "decoder_capacity_t": t_dec,
            "generic_log2_iterations": g_log2, "generic_seconds": g_secs, "ms_per_isd_iteration": 1000 * isd_s,
            "struct_q_measured": q, "struct_q_theory": q_theory, "struct_iterations_for_90pct": iters90,
            "struct_seconds_for_90pct": iters90 * s_iter,
            "struct_budget": budget, "struct_recall_at_budget": atk.check_recall(r["checks"], priv2),
            "struct_decrypts_at_budget": bool(r["success"] and (r["m"] == msg).all()),
            "cheaper_attack": "structural" if iters90 * s_iter < g_secs else "generic",
        })
    return rows


def humanize(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 90:
        return f"{seconds:.1f} s"
    if seconds < 5400:
        return f"{seconds / 60:.0f} min"
    if seconds < 172800:
        return f"{seconds / 3600:.1f} hours"
    if seconds < 3.2e7 * 2:
        return f"{seconds / 86400:.0f} days"
    return f"{seconds / 3.15e7:.2g} years"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="fewer trials, smaller sweep")
    ap.add_argument("--out", default="experiments/mceliece_results.csv")
    a = ap.parse_args()
    scaling = isd_scaling(ts=(4, 8, 12) if a.quick else (4, 6, 8, 10, 12, 14, 16), trials=4 if a.quick else 8)
    tradeoff = density_tradeoff(dvs=(3, 5) if a.quick else (3, 5, 7, 10))
    dest = Path(a.out)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "w", newline="", encoding="utf-8") as f:
        for name, rows in (("isd_scaling", scaling), ("density_tradeoff", tradeoff)):
            f.write(f"# {name}\n")
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    print("Wrote", dest)
