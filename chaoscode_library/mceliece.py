"""
mceliece.py -- A toy McEliece cryptosystem, built from this project's own codes.

THE IDEA (Robert McEliece, 1978)
  Every error-correcting code can fix up to t errors IF you know its structure.
  Without that structure, fixing errors in a random-looking linear code is a
  famously hard problem ("syndrome decoding", NP-hard in general).

  So: take a code you can decode fast (that is the PRIVATE KEY) and disguise it
  so it looks like a random code (that is the PUBLIC KEY).

    secret code:   generator matrix G (k x n), a fast decoder for t errors
    disguise:      S = random invertible k x k matrix   (scrambles the message)
                   P = random permutation of the n columns   (shuffles the bits)
    public key:    G_pub = S . G . P        (looks like a random code)

    encrypt:  c = m . G_pub + e            e = random error of exactly t bits
    decrypt:  undo P, decode with the secret decoder (this removes e, leaving
              m.S.G), then multiply by S^-1 to get m.

  An eavesdropper sees c and G_pub. To read m the eavesdropper must correct t errors in a
  code that looks random, which is the hard problem. Code-based schemes (Classic
  McEliece, HQC, BIKE) are among the post-quantum candidates in NIST's
  standardisation process, because quantum computers do not break this problem the way
  they break RSA and elliptic curves.

WHAT THIS MODULE IS
  A teaching toy. Two secret codes are provided, both from this project:
    HammingSecretCode   Hamming(15,11), t = 1   (the smallest possible toy)
    LDPCSecretCode      LDPC code, n = 512, k = 256, t up to ~30
  mceliece_attacks.py breaks both, in different ways, and explains why.

  This is the TEXTBOOK scheme. It has no protection against chosen-ciphertext
  attacks or repeated messages. Real systems wrap it in a conversion
  (Fujisaki-Okamoto or similar). See mceliece_attacks.resend_attack.
"""
import numpy as np

import gf2
from error_correction import encode as _h_encode, decode as _h_decode
from ldpc import build_code


class HammingSecretCode:
    """Hamming(15,11) from error_correction.py: corrects t = 1 error."""
    name = "Hamming(15,11)"
    n, k, t = 15, 11, 1

    def __init__(self):
        rows = []
        for i in range(self.k):
            unit = "".join("1" if j == i else "0" for j in range(self.k))
            rows.append([int(ch) for ch in _h_encode(unit)])
        self.G = np.array(rows, dtype=np.uint8)            # (11, 15) generator matrix

    def decode(self, word):
        data, _, _ = _h_decode("".join(str(int(b)) for b in word))
        return np.array([int(ch) for ch in data], dtype=np.uint8)


class LDPCSecretCode:
    """LDPC code. The decoder is hard-decision belief propagation.

    n, m, dv choose the code; t is how many errors encryption adds. The code
    corrects roughly 30 errors (dv=3) before decoding starts to fail, so any
    t at or below that decrypts reliably."""

    def __init__(self, n=512, m=256, dv=3, t=10):
        self.code = build_code(n, m, dv)
        self.n, self.k, self.t, self.dv = self.code.n, self.code.k, t, dv
        self.name = f"LDPC({n},{self.k}), column weight {dv}"
        self.G = self.code.encode(np.eye(self.k, dtype=np.uint8))      # (k, n)

    def decode(self, word):
        llr = np.where(np.asarray(word) == 1, -1.0, 1.0)
        bits, ok, _ = self.code.decode(llr, max_iter=50)
        return self.code.extract(bits) if ok else None


class PublicKey:
    def __init__(self, G, t):
        self.G, self.t = G, t
        self.k, self.n = G.shape

    @property
    def size_bytes(self) -> int:
        return self.k * self.n // 8


class PrivateKey:
    def __init__(self, code, S_inv, perm, t):
        self.code, self.S_inv, self.perm, self.t = code, S_inv, perm, t


def keygen(secret_code, rng=None):
    """Disguise `secret_code`. Returns (PublicKey, PrivateKey)."""
    rng = rng or np.random.default_rng()
    G = secret_code.G
    k, n = G.shape
    S, S_inv = gf2.random_invertible(k, rng)
    SG = (S.astype(np.int32) @ G.astype(np.int32)) & 1
    perm = rng.permutation(n)
    pub = PublicKey(np.ascontiguousarray(SG[:, perm], dtype=np.uint8), secret_code.t)
    return pub, PrivateKey(secret_code, S_inv, perm, secret_code.t)


def random_error(n: int, t: int, rng) -> np.ndarray:
    e = np.zeros(n, dtype=np.uint8)
    e[rng.choice(n, t, replace=False)] = 1
    return e


def encrypt(pub: PublicKey, m, rng=None) -> np.ndarray:
    """m: k bits. Returns the n-bit ciphertext m.G_pub + e (e has exactly t ones)."""
    rng = rng or np.random.default_rng()
    m = np.asarray(m, dtype=np.int32)
    c = ((m @ pub.G.astype(np.int32)) & 1).astype(np.uint8)
    return c ^ random_error(pub.n, pub.t, rng)


def decrypt(priv: PrivateKey, c):
    """Returns the k-bit message, or None if decryption fails.

    The result is double-checked: the corrected word must be a codeword exactly
    t bits away from the ciphertext, so a decoder that converged to the wrong
    codeword is caught instead of returning garbage."""
    c = np.asarray(c, dtype=np.uint8)
    word = np.zeros_like(c)
    word[priv.perm] = c                                   # undo the column shuffle
    u = priv.code.decode(word)                            # = m.S, after removing the errors
    if u is None:
        return None
    cw = ((u.astype(np.int32) @ priv.code.G.astype(np.int32)) & 1).astype(np.uint8)
    if int((word ^ cw).sum()) != priv.t:
        return None
    return ((u.astype(np.int32) @ priv.S_inv.astype(np.int32)) & 1).astype(np.uint8)


def bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def bits_to_bytes(bits) -> bytes:
    return np.packbits(np.asarray(bits, dtype=np.uint8)).tobytes()
