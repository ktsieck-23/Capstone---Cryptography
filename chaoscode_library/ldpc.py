"""
ldpc.py -- Low-Density Parity-Check code with soft-decision decoding.

WHAT IS AN LDPC CODE?
  Like Hamming, it adds parity bits so errors can be found and fixed. The
  difference is scale and decoding. A Hamming(15,11) codeword is tiny and
  corrects ONE error. An LDPC codeword is hundreds of bits long, each parity
  check touches only a handful of bits ("low density"), and a message-passing
  decoder lets the checks vote on each bit repeatedly until they all agree.
  Long LDPC codes come close to the theoretical limit of what any code can
  correct (Shannon limit); they are used in Wi-Fi, 5G and satellite links.

WHAT IS SOFT-DECISION DECODING?
  A hard decision says "this bit is a 1". A soft decision says "this bit looks
  like a 1, and I am THIS confident". The confidence is a log-likelihood ratio
  (LLR): positive favours 0, negative favours 1, and the magnitude is the
  confidence. Passing confidence into the decoder, rather than throwing it away
  first, is worth roughly 2 dB of channel quality: noticeably more noise
  survived for the same code.

THIS MODULE
  * build_code(): constructs the parity-check matrix with the Progressive
    Edge-Growth (PEG) algorithm. It is fully deterministic (no random
    numbers), so sender and receiver always build the identical code, on any
    machine, with no matrix to ship around.
  * LDPCCode.encode(): systematic encoding via Gaussian elimination over GF(2).
  * LDPCCode.decode(): normalised min-sum belief propagation on LLRs.

Requires numpy.
"""
from functools import lru_cache

import numpy as np

BIG = 1e9


def _build_peg(n: int, m: int, dv: int):
    """Progressive Edge-Growth: add edges one at a time, each to the check node
    that is farthest from the variable node in the current graph. This avoids
    short cycles (which hurt message passing). Ties go to the least-used,
    lowest-numbered check, so the result is deterministic."""
    var_adj = [[] for _ in range(n)]
    chk_adj = [[] for _ in range(m)]
    for v in range(n):
        for k in range(dv):
            if k == 0:
                cands = range(m)
            else:
                reached = set(var_adj[v])
                last_new = set(reached)
                seen_vars = {v}
                while True:
                    if len(reached) == m:
                        cands = last_new                       # everything reachable: pick the farthest
                        break
                    new_vars = set()
                    for c in last_new:
                        for u in chk_adj[c]:
                            if u not in seen_vars:
                                new_vars.add(u)
                    seen_vars |= new_vars
                    new_checks = set()
                    for u in new_vars:
                        for c in var_adj[u]:
                            if c not in reached:
                                new_checks.add(c)
                    if not new_checks:
                        cands = [c for c in range(m) if c not in reached]   # unreachable checks: no cycle
                        break
                    reached |= new_checks
                    last_new = new_checks
            c = min(cands, key=lambda c: (len(chk_adj[c]), c))
            var_adj[v].append(c)
            chk_adj[c].append(v)
    return chk_adj


def _gf2_systematic(rows, n):
    """Gauss-Jordan elimination over GF(2) on rows given as Python-int bitmasks.
    Returns (pivot_cols, free_cols, parity_matrix) where parity_matrix[i, j] = 1
    means pivot bit i depends on info bit j."""
    rows = list(rows)
    pivots = []
    used = [False] * len(rows)
    for col in range(n):
        sel = None
        for i, r in enumerate(rows):
            if not used[i] and (r >> col) & 1:
                sel = i
                break
        if sel is None:
            continue
        used[sel] = True
        pivots.append((sel, col))
        pr = rows[sel]
        for i in range(len(rows)):
            if i != sel and (rows[i] >> col) & 1:
                rows[i] ^= pr
    pivot_cols = [c for _, c in pivots]
    free_cols = [c for c in range(n) if c not in set(pivot_cols)]
    fidx = {c: j for j, c in enumerate(free_cols)}
    P = np.zeros((len(pivots), len(free_cols)), dtype=np.uint8)
    for i, (ri, _) in enumerate(pivots):
        r = rows[ri]
        for c in free_cols:
            if (r >> c) & 1:
                P[i, fidx[c]] = 1
    return pivot_cols, free_cols, P


class LDPCCode:
    def __init__(self, n=512, m=256, dv=3, alpha=0.8):
        self._setup(n, _build_peg(n, m, dv), dv, alpha)

    @classmethod
    def from_checks(cls, n, chk_adj, alpha=0.8):
        """Build a code (encoder + decoder) from any list of parity checks, each a
        list of the bit positions it covers. Used by the McEliece attacks, where
        the parity checks are RECOVERED rather than constructed."""
        self = cls.__new__(cls)
        self._setup(n, [list(c) for c in chk_adj], None, alpha)
        return self

    def _setup(self, n, chk_adj, dv, alpha):
        m = len(chk_adj)
        self.n, self.m, self.dv, self.alpha = n, m, dv, alpha
        self.chk_adj = chk_adj
        rows = [sum(1 << v for v in vs) for vs in chk_adj]
        self.pivot_cols, self.free_cols, self._P = _gf2_systematic(rows, n)
        self.k = len(self.free_cols)
        self.rate = self.k / n
        self._P32 = self._P.astype(np.int32)
        # --- decoder index tables ---
        dc = max(len(vs) for vs in chk_adj)
        self.dc_max = dc
        edge_var, chk_edges, chk_vars = [], np.full((m, dc), -1, dtype=np.int64), np.full((m, dc), n, dtype=np.int64)
        e = 0
        for c, vs in enumerate(chk_adj):
            for j, v in enumerate(vs):
                edge_var.append(v)
                chk_edges[c, j] = e
                chk_vars[c, j] = v
                e += 1
        self.E = e
        chk_edges[chk_edges < 0] = e                       # padding points at the dummy edge
        self.edge_var = np.array(edge_var, dtype=np.int64)
        self.chk_edges, self.chk_vars = chk_edges, chk_vars
        per_var = [[] for _ in range(n)]
        for ed, v in enumerate(edge_var):
            per_var[v].append(ed)
        dvm = max(len(x) for x in per_var)
        self.var_edges = np.full((n, dvm), e, dtype=np.int64)
        for v, lst in enumerate(per_var):
            self.var_edges[v, :len(lst)] = lst

    # ---- encoding ----------------------------------------------------------
    def encode(self, info: np.ndarray) -> np.ndarray:
        """info: (k,) or (B, k) array of 0/1. Returns codewords (n,) or (B, n)."""
        u = np.atleast_2d(np.asarray(info, dtype=np.int32))
        if u.shape[1] != self.k:
            raise ValueError(f"need {self.k} info bits per block")
        cw = np.zeros((u.shape[0], self.n), dtype=np.uint8)
        cw[:, self.free_cols] = u
        cw[:, self.pivot_cols] = (u @ self._P32.T) & 1
        return cw if np.ndim(info) == 2 else cw[0]

    def extract(self, cw: np.ndarray) -> np.ndarray:
        return np.asarray(cw)[..., self.free_cols]

    def syndrome_ok(self, bits: np.ndarray) -> np.ndarray:
        """bits: (B, n). Returns (B,) bool: does every parity check hold?"""
        b = np.concatenate([bits, np.zeros((bits.shape[0], 1), dtype=bits.dtype)], axis=1)
        return ((b[:, self.chk_vars].sum(axis=2) & 1) == 0).all(axis=1)

    # ---- decoding ----------------------------------------------------------
    def decode(self, llr: np.ndarray, max_iter: int = 50):
        """Normalised min-sum belief propagation.

        llr: (n,) or (B, n). Positive = bit 0 more likely, negative = bit 1.
        Returns (bits, converged, iterations); shapes follow the input.
        """
        single = np.ndim(llr) == 1
        L = np.atleast_2d(np.asarray(llr, dtype=np.float64))
        B = L.shape[0]
        E, dc = self.E, self.dc_max
        R = np.zeros((B, E + 1))                          # check->variable messages (+dummy)
        result = np.zeros((B, self.n), dtype=np.uint8)
        done = np.zeros(B, dtype=bool)
        iters = np.full(B, max_iter)
        cols = np.arange(dc)
        hard = (L < 0).astype(np.uint8)
        for it in range(1, max_iter + 1):
            total = L + R[:, self.var_edges].sum(axis=2)
            hard = (total < 0).astype(np.uint8)
            ok = self.syndrome_ok(hard) & ~done
            if ok.any():
                result[ok] = hard[ok]
                iters[ok] = it - 1
                done |= ok
            if done.all():
                break
            Q = total[:, self.edge_var] - R[:, :E]          # variable->check
            Qe = np.concatenate([Q, np.full((B, 1), BIG)], axis=1)
            Qc = Qe[:, self.chk_edges]                      # (B, m, dc)
            sgn = np.where(Qc < 0, -1.0, 1.0)
            sprod = sgn.prod(axis=2, keepdims=True)
            mag = np.abs(Qc)
            amin = mag.argmin(axis=2)
            min1 = mag.min(axis=2)
            m2 = mag.copy()
            np.put_along_axis(m2, amin[..., None], BIG, axis=2)
            min2 = m2.min(axis=2)
            excl = np.where(cols[None, None, :] == amin[..., None], min2[..., None], min1[..., None])
            Rn = self.alpha * (sprod * sgn) * excl
            R = np.zeros((B, E + 1))
            R[:, self.chk_edges.reshape(-1)] = Rn.reshape(B, -1)
            R[:, E] = 0.0
        rest = ~done
        if rest.any():
            result[rest] = hard[rest]
        if single:
            return result[0], bool(done[0]), int(iters[0])
        return result, done, iters


@lru_cache(maxsize=None)
def build_code(n: int = 512, m: int = 256, dv: int = 3) -> LDPCCode:
    """Cached, deterministic construction (about a second the first time)."""
    return LDPCCode(n, m, dv)
