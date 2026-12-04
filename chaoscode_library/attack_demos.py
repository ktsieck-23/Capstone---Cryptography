"""
attack_demos.py -- Cryptanalysis of the project's experimental design.

Runs against logistic_map.py and error_correction.py from project, plus
secure_channel.py. These demonstrate why the chaos design is not a cipher. :(

Attack 1  Parameter + state recovery from two leaked outputs (any r).
Attack 2  Full state recovery and prediction from threshold bits (r = 4).
Attack 3  Hamming "integrity" is forgeable AEAD rejects the same edit.
"""
import math
from logistic_map import LogisticMap
from error_correction import encode, decode
from secure_channel import SecureChannel, DecryptionError, generate_key


# --------------------------------------------------------------------------
# Attack 1: the output IS the state.
# The map is x' = r*x*(1-x). Given two consecutive outputs x1, x2:
#     r = x2 / (x1 * (1 - x1))
# and every later output follows by running the map
# --------------------------------------------------------------------------
def recover_r(x1: float, x2: float) -> float:
    return x2 / (x1 * (1.0 - x1))


def attack1(x0=0.3141592653589793, r=3.99, burn_in=100, n=20):
    vals = LogisticMap(x0, r, burn_in).values(n)
    r_hat = recover_r(vals[0], vals[1])
    pred, x = [], vals[1]
    for _ in range(n - 2):
        x = r_hat * x * (1.0 - x)
        pred.append(x)
    worst = max(abs(a - b) for a, b in zip(pred, vals[2:]))
    return {"true_r": r, "recovered_r": r_hat, "r_error": abs(r - r_hat),
            "max_prediction_error_next_18": worst}


# --------------------------------------------------------------------------
# Attack 2: threshold bits at r = 4 are a LINEAR function of the seed.
#
# At r = 4 the map is conjugate to binary doubling:  x = sin^2(pi * theta),
# theta' = 2*theta mod 1. Write theta in binary as 0.e1 e2 e3 ...
# Then  x >= 0.5   <=>   theta in [1/4, 3/4]   <=>   e1 XOR e2 = 1,
# so   bit_i = e_i XOR e_(i+1).
#
# Observed bits therefore reveal the binary digits of theta (up to one
# unknown first digit) by simple XOR chaining. A double only holds ~53 bits
# of seed information, so ~60 observed bits pin the state down|| a small
# neighbourhood search over adjacent doubles (checked against the remaining
# observed bits) finds the exact float state
# --------------------------------------------------------------------------
def recover_state_r4(bits: str, known: int = 64, spread: int = 256):
    """Return the float state x_1 that produced `bits`, or None."""
    assert len(bits) > known
    e = [0]                                   # first digit: either choice gives same x
    for b in bits[:known]:
        e.append(e[-1] ^ int(b))
    theta = sum(d * 2.0 ** -(k + 1) for k, d in enumerate(e))
    estimate = math.sin(math.pi * theta) ** 2
    cands, lo, hi = [estimate], estimate, estimate
    for _ in range(spread):
        lo, hi = math.nextafter(lo, 0.0), math.nextafter(hi, 1.0)
        cands += [lo, hi]
    for x in cands:                           # keep the one matching ALL observed bits
        y, ok = x, True
        for b in bits:
            if (y >= 0.5) != (b == "1"):
                ok = False
                break
            y = 4.0 * y * (1.0 - y)
        if ok:
            return x
    return None


def predict_bits(x1: float, skip: int, count: int) -> str:
    y = x1
    for _ in range(skip):
        y = 4.0 * y * (1.0 - y)
    out = []
    for _ in range(count):
        out.append("1" if y >= 0.5 else "0")
        y = 4.0 * y * (1.0 - y)
    return "".join(out)


def attack2(x0=0.3141592653589793, burn_in=100, observed=200, future=2000):
    stream = LogisticMap(x0, 4.0, burn_in).bits(observed + future)
    seen, hidden = stream[:observed], stream[observed:]
    x1 = recover_state_r4(seen)
    if x1 is None:
        return {"recovered": False}
    guess = predict_bits(x1, observed, future)
    return {"recovered": True, "observed_bits": observed, "predicted_bits": future,
            "all_predictions_correct": guess == hidden}


# --------------------------------------------------------------------------
# Attack 3: Hamming has no secret, so anyone can forge a valid codeword
# --------------------------------------------------------------------------
def flip(bits: str, positions):
    c = list(bits)
    for p in positions:
        c[p - 1] = "1" if c[p - 1] == "0" else "0"
    return "".join(c)


def attack3(message="10110011", forged="10100011"):
    cw = encode(message)
    target = encode(forged)                   # attacker just runs the public encoder
    positions = [i + 1 for i, (a, b) in enumerate(zip(cw, target)) if a != b]
    tampered = flip(cw, positions)
    data, _, corrected_pos = decode(tampered)
    ham = {"bits_changed": len(positions), "receiver_decodes": data,
           "receiver_saw_error": corrected_pos is not None,
           "forgery_accepted": data == forged}
    # The same edit against the authenticated channel:
    key = generate_key()
    a, b = SecureChannel(key, "initiator"), SecureChannel(key, "responder")
    frame = bytearray(a.encrypt(message.encode()))
    for p in positions:
        frame[8 + 1 + (p - 1) // 8] ^= 1 << ((p - 1) % 8)    # same size edit in ciphertext
    try:
        b.decrypt(bytes(frame))
        aead = "ACCEPTED (bad!)"
    except DecryptionError:
        aead = "rejected"
    return {"hamming": ham, "aead_same_edit": aead}


if __name__ == "__main__":
    print("Attack 1 (recover r from 2 outputs):", attack1())
    print("Attack 2 (predict r=4 bit stream):  ", attack2())
    print("Attack 3 (Hamming forgery vs AEAD): ", attack3())
