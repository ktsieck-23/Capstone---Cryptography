"""
mceliece_attacks.py -- Three ways to break the toy McEliece cryptosystem.

  1. isd_attack         GENERIC: information-set decoding. Works on any code, and
                        its cost is what the security level of a real McEliece
                        parameter set is measured against.
  2. structural_attack  SPECIFIC: exploits the SPARSE parity checks of an LDPC
                        code. The public key leaks them. Breaks LDPC-McEliece in
                        seconds even where attack 1 would take hours. This is a
                        real attack from the literature (Monico, Rosenthal,
                        Shokrollahi, 2000) and the reason deployed code-based
                        schemes use Goppa or moderate-density codes instead.
  3. resend_attack      PROTOCOL: if the same message is encrypted twice, the two
                        ciphertexts leak the error positions. No decoding needed.

Cost model for attack 1 is in lb_iterations(); mceliece_experiment.py checks it
against measurement.
"""
import math
import time

import numpy as np

import gf2
from ldpc import LDPCCode


# ----------------------------------------------------------------------------
# Cost model
# ----------------------------------------------------------------------------
def lb_probability(n: int, k: int, t: int, p: int = 2) -> float:
    """Chance that a random k-subset of positions (an 'information set') contains
    at most p of the t error positions. Each attack iteration succeeds with
    exactly this probability."""
    num = sum(math.comb(t, j) * math.comb(n - t, k - j) for j in range(p + 1))
    return num / math.comb(n, k)


def lb_iterations(n: int, k: int, t: int, p: int = 2) -> float:
    """Expected number of iterations: 1 / probability. Grows exponentially in t."""
    return 1.0 / lb_probability(n, k, t, p)


def log2_lb_iterations(n: int, k: int, t: int, p: int = 2) -> float:
    """Same, as a power of two (safe for real-world parameter sizes)."""
    num = sum(math.comb(t, j) * math.comb(n - t, k - j) for j in range(p + 1))
    return math.log2(math.comb(n, k)) - math.log2(num)


# ----------------------------------------------------------------------------
# Attack 1: information-set decoding (Lee-Brickell variant)
# ----------------------------------------------------------------------------
def isd_attack(G_pub, c, t, p=2, rng=None, max_iters=500000, time_limit=120.0):
    """Recover the message from ciphertext `c` using only the public key.

    Idea: the ciphertext is a codeword plus t errors. Guess a set I of k positions
    that contains few errors. On I the ciphertext is almost the codeword, and k
    codeword bits determine the whole codeword (that is what a generator matrix
    does). So: row-reduce so I becomes the identity, re-derive the codeword from
    the ciphertext bits on I, and check how far it is from the ciphertext. If the
    distance is exactly t, we have found the codeword. If I happened to contain
    up to p errors we try fixing them by flipping every combination of <= p rows.
    """
    G_pub = np.asarray(G_pub, dtype=np.uint8)
    c = np.asarray(c, dtype=np.uint8)
    k, n = G_pub.shape
    rng = rng or np.random.default_rng()
    t0 = time.perf_counter()
    it = 0
    for it in range(1, max_iters + 1):
        if time.perf_counter() - t0 > time_limit:
            break
        R, piv = gf2.rref(G_pub, rng.permutation(n))        # identity appears on the set I = piv
        if len(piv) < k:
            continue
        x0 = ((c[piv].astype(np.int32) @ R.astype(np.int32)) & 1).astype(np.uint8)
        d0 = c ^ x0                                           # = e if I contains no errors
        found = d0 if int(d0.sum()) == t else None
        if found is None and p >= 1:
            D1 = R ^ d0                                       # flip one row of R
            hit = np.flatnonzero(D1.sum(axis=1) == t)
            if hit.size:
                found = D1[hit[0]]
        if found is None and p >= 2:
            Z, Rp = np.packbits(R ^ d0, axis=1), np.packbits(R, axis=1)
            for i in range(k - 1):                            # flip every pair of rows
                X = Z[i] ^ Rp[i + 1:]
                hit = np.flatnonzero(gf2.popcount_rows(X) == t)
                if hit.size:
                    found = np.unpackbits(X[hit[0]])[:n]
                    break
        if found is not None:
            m = gf2.solve_left(G_pub, c ^ found)
            if m is not None:
                return {"success": True, "m": m, "e": found, "iterations": it,
                        "seconds": time.perf_counter() - t0}
    return {"success": False, "m": None, "e": None, "iterations": it,
            "seconds": time.perf_counter() - t0}


# ----------------------------------------------------------------------------
# Attack 2: structural attack on LDPC-McEliece
# ----------------------------------------------------------------------------
def find_low_weight_dual_words(G_pub, w_max, iterations, rng=None, stop_at=None):
    """Search the DUAL of the public code (its parity checks) for sparse words.

    An LDPC code is DEFINED by sparse parity checks. Disguising the generator
    matrix with S and P does not change which words are in the dual code, only
    which positions they sit on, and a sparse word stays sparse. So the sparse
    parity checks are still in there, and finding low-weight words in a code is
    the same kind of search as attack 1, but now the targets are plentiful and
    very light (about 6 ones among 512), so each iteration finds many.

    Returns (list of position-lists, number of distinct words after each iteration).
    """
    H = gf2.nullspace(np.asarray(G_pub, dtype=np.uint8))      # parity checks of the public code
    r, n = H.shape
    rng = rng or np.random.default_rng()
    found, history = {}, []
    for _ in range(iterations):
        R, _ = gf2.rref(H, rng.permutation(n))
        Rp = np.packbits(R, axis=1)
        for i in np.flatnonzero(gf2.popcount_rows(Rp) <= w_max):          # single rows
            found.setdefault(Rp[i].tobytes(), Rp[i].copy())
        for i in range(r - 1):                                             # sums of two rows
            X = Rp[i] ^ Rp[i + 1:]
            for j in np.flatnonzero(gf2.popcount_rows(X) <= w_max):
                found.setdefault(X[j].tobytes(), X[j].copy())
        history.append(len(found))
        if stop_at and len(found) >= stop_at:
            break
    words = [np.flatnonzero(np.unpackbits(w)[:n]).tolist() for w in found.values()]
    return words, history


def structural_attack(G_pub, c, t, w_max=7, iterations=40, rng=None, stop_at=None):
    """Rebuild a sparse parity-check matrix from the public key, then decode with
    the same belief-propagation decoder the legitimate owner uses."""
    G_pub = np.asarray(G_pub, dtype=np.uint8)
    c = np.asarray(c, dtype=np.uint8)
    n = G_pub.shape[1]
    t0 = time.perf_counter()
    words, history = find_low_weight_dual_words(G_pub, w_max, iterations, rng, stop_at)
    out = {"success": False, "m": None, "checks": words, "history": history,
           "n_checks": len(words), "seconds": 0.0}
    if words:
        code = LDPCCode.from_checks(n, words)
        bits, ok, _ = code.decode(np.where(c == 1, -1.0, 1.0), max_iter=50)
        if ok and int((c ^ bits).sum()) == t:
            m = gf2.solve_left(G_pub, bits)
            if m is not None:
                out.update(success=True, m=m)
    out["seconds"] = time.perf_counter() - t0
    return out


def true_checks_in_public_coordinates(priv):
    """Evaluation helper (an attacker never has this): the secret code's actual
    parity checks, re-labelled to match the shuffled public key."""
    inv = np.empty_like(priv.perm)
    inv[priv.perm] = np.arange(len(priv.perm))
    return {tuple(sorted(int(inv[v]) for v in vs)) for vs in priv.code.code.chk_adj}


def check_recall(found_words, priv) -> float:
    """Fraction of the secret parity checks the attacker recovered exactly."""
    truth = true_checks_in_public_coordinates(priv)
    got = {tuple(w) for w in found_words}
    return len(truth & got) / len(truth)


# ----------------------------------------------------------------------------
# Attack 3: repeated message
# ----------------------------------------------------------------------------
def resend_attack(G_pub, c1, c2, t, rng=None, tries=60):
    """Two encryptions of the SAME message differ only in their random errors:
    c1 xor c2 = e1 xor e2, which is non-zero only at (at most) 2t positions. Every
    position where the ciphertexts AGREE is almost certainly error-free in both,
    so choose the information set from those clean positions and read the message
    off with plain linear algebra. No decoding at all."""
    G_pub = np.asarray(G_pub, dtype=np.uint8)
    c1, c2 = np.asarray(c1, dtype=np.uint8), np.asarray(c2, dtype=np.uint8)
    k, n = G_pub.shape
    rng = rng or np.random.default_rng()
    clean = np.flatnonzero((c1 ^ c2) == 0)
    t0 = time.perf_counter()
    for attempt in range(1, tries + 1):
        _, piv = gf2.rref(G_pub, clean[rng.permutation(len(clean))])
        if len(piv) < k:
            break
        inv = gf2.inverse(G_pub[:, piv])
        m = ((c1[piv].astype(np.int32) @ inv.astype(np.int32)) & 1).astype(np.uint8)
        x = ((m.astype(np.int32) @ G_pub.astype(np.int32)) & 1).astype(np.uint8)
        if int((c1 ^ x).sum()) == t:               # a bad pick (a shared error) fails this check
            return {"success": True, "m": m, "attempts": attempt,
                    "seconds": time.perf_counter() - t0, "suspect_positions": int((c1 ^ c2).sum())}
    return {"success": False, "m": None, "attempts": tries, "seconds": time.perf_counter() - t0,
            "suspect_positions": int((c1 ^ c2).sum())}
