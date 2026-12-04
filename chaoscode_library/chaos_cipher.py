"""
chaos_cipher.py -- The project's  idea as a stream cipher originallu, plus the
known plaintext attack that breaks it. INSECURE BY DESIGN

Cipher: keystream = threshold bits of a logistic-map orbit (r = 4.0);
        ciphertext = plaintext XOR keystream. The secret "key" is (x0, burn_in).

Attack: network protocols start with predictable headers, so assume the
attacker knows the first few dozen bytes of ONE message. XOR those with the
ciphertext to expose the first keystream bits, recover the generator state
(attack_demos.recover_state_r4), then regenerate the ENTIRE keystream and
decrypt every message, including ones the attacker never saw in the clear
"""
from logistic_map import LogisticMap
from attack_demos import recover_state_r4, predict_bits


def _xor(data: bytes, ks_bits: str) -> bytes:
    return bytes(b ^ int(ks_bits[8 * i:8 * i + 8], 2) for i, b in enumerate(data))


class ChaosCipher:
    def __init__(self, x0: float, burn_in: int = 100, capacity: int = 4096):
        self._ks = LogisticMap(x0, 4.0, burn_in).bits(8 * capacity)
        self._pos = 0

    def process(self, data: bytes) -> bytes:
        """Encrypt or decrypt (XOR is its own inverse)"""
        n = 8 * len(data)
        if self._pos + n > len(self._ks):
            raise ValueError("keystream exhausted")
        out = _xor(data, self._ks[self._pos:self._pos + n])
        self._pos += n
        return out


def known_plaintext_attack(ciphertexts, known_prefix: bytes, capacity: int = 4096):
    """Decrypt a whole conversation knowing only the start of message #1.

    Returns (decrypted_messages, recovered_state) or (None, None) on failure.
    """
    first = ciphertexts[0][:len(known_prefix)]
    ks_bits = "".join(f"{a ^ b:08b}" for a, b in zip(first, known_prefix))
    x1 = recover_state_r4(ks_bits)
    if x1 is None:
        return None, None
    stream = predict_bits(x1, 0, 8 * capacity)
    out, pos = [], 0
    for ct in ciphertexts:
        out.append(_xor(ct, stream[pos:pos + 8 * len(ct)]))
        pos += 8 * len(ct)
    return out, x1
