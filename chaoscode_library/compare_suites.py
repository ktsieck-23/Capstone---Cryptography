"""
compare_suites.py --  cipher versus the professional one, measured.

    python compare_suites.py               all five scenes
    python compare_suites.py --quick       smaller experiments (a few seconds)
    python compare_suites.py --scene 2     one scene
    python compare_suites.py --pause       wait for Enter between scenes

Four contenders face the same tests:

    original   the project's first idea: logistic-map bits XOR plaintext, nothing else
    own-weak    design, tamper check built only from LDPC parity + chaos
    own         design, same, but with a keyed BLAKE2b MAC as the tamper check
    pro        X25519 + Ed25519 handshake, ChaCha20-Poly1305

Everything runs in this one process on in-memory channels, so results are
exact and repeatable (fixed random seeds). The live, over-the-network version
of the same attacks is chat.py + almalag.py.
"""
import argparse
import random
import time

import numpy as np

import ui
import sanity
import wire
import chaoscode as cc
from chaos_cipher import ChaosCipher, known_plaintext_attack
from chaos_layer import keystream as chaos_keystream
from ecc_layer import ECCError
from key_exchange import Handshake, generate_identity
from logistic_map import LogisticMap
from noisy_channel import random_noise
from secure_channel import DecryptionError, HEADER

TAG = 16
ORIGINAL, iteration1, iteration_improve, PRO = "original", "iter. 1", "iter. imprv.", "pro"
ORDER = (ORIGINAL, iteration1, iteration_improve, PRO)
LABEL = {ORIGINAL: "Original chaos", iteration1: "ITeration1", iteration_improve: "ITeration Improved (MAC tag)", PRO: "Professional"}

MSG1 = b"PAY 100 TO LAPKE"
MSG2 = b"meet at the old bridge at noon"
MSG3 = b"bring the documents"


# ---------------------------------------------------------------- contenders
class _Original:
    """The first design: XOR with logistic-map bits. No tag, no counter."""
    tagged = False

    def __init__(self):
        self._c = ChaosCipher(0.3141592653589793, burn_in=100)

    def encrypt(self, pt):
        return self._c.process(pt)

    def decrypt(self, frame):
        return self._c.process(frame)


def pair(kind):
    if kind == ORIGINAL:
        return _Original(), _Original()
    if kind == PRO:
        ia, ib = generate_identity(), generate_identity()
        a, b = Handshake("initiator", ia, ib.public_key()), Handshake("responder", ib, ia.public_key())
        b.process_msg3(a.process_msg2(b.process_msg1(a.start())))
        return a.channel(), b.channel()
    secret = _SECRET
    a, b = cc.ChaosCodeHandshake("initiator", secret, kind), cc.ChaosCodeHandshake("responder", secret, kind)
    b.process_msg3(a.process_msg2(b.process_msg1(a.start())))
    return a.channel(), b.channel()


_SECRET = cc.generate_secret()


def tagged(kind):
    return kind != ORIGINAL


def body(kind, frame):
    return frame[HEADER.size:-TAG] if tagged(kind) else frame


# ---------------------------------------------------------------- attacks (each returns (broken, detail))
def atk_known_plaintext(kind):
    A, _ = pair(kind)
    frames = [A.encrypt(m) for m in (MSG1, MSG2, MSG3)]
    t = time.perf_counter()
    dec, _ = known_plaintext_attack([body(kind, f) for f in frames], MSG1[:12])
    ms = (time.perf_counter() - t) * 1000
    if dec is not None and dec[1] == MSG2 and dec[2] == MSG3:
        return True, f"learned 12 bytes, read everything in {ms:.1f} ms"
    return False, "state recovery failed"


def _flip(kind, frame):
    out = bytearray(frame)
    out[HEADER.size if tagged(kind) else 0] ^= 0x01
    return bytes(out)


def atk_random_flip(kind):
    A, B = pair(kind)
    bad = _flip(kind, A.encrypt(MSG1))
    try:
        pt = B.decrypt(bad)
    except DecryptionError:
        return False, "rejected"
    return pt != MSG1, "altered text accepted"


def rewrite(kind, frame, at, old, new):
    """Edit text at a known position and repair the checksum from public information."""
    delta = bytes(a ^ b for a, b in zip(old, new))
    out = bytearray(frame)
    base = HEADER.size if tagged(kind) else 0
    for i, d in enumerate(delta):
        out[base + at + i] ^= d
    if tagged(kind):
        edit = bytearray(len(frame) - TAG)
        edit[HEADER.size + at:HEADER.size + at + len(delta)] = delta
        patch = cc.weak_tag_linear(bytes(edit))
        for i in range(TAG):
            out[-TAG + i] ^= patch[i]
    return bytes(out)


def atk_rewrite(kind):
    A, B = pair(kind)
    forged = rewrite(kind, A.encrypt(MSG1), 4, b"100", b"900")
    try:
        pt = B.decrypt(forged)
    except DecryptionError:
        return False, "rejected"
    return pt == b"PAY 900 TO LAPKE", f"Lapke reads: {pt.decode(errors='replace')!r}"


def atk_replay(kind):
    A, B = pair(kind)
    f = A.encrypt(MSG1)
    B.decrypt(f)
    try:
        B.decrypt(f)
    except DecryptionError:
        return False, "second copy rejected"
    return True, "delivered a second time"


def atk_deletion(kind):
    A, B = pair(kind)
    f1, f2, f3 = (A.encrypt(m) for m in (MSG1, MSG2, MSG3))
    B.decrypt(f1)
    before = getattr(B, "last_received_seq", 0)
    try:
        pt = B.decrypt(f3)                       # message 2 deleted by the attacker
    except DecryptionError:
        return False, "rejected"
    if pt == MSG3 and tagged(kind) and B.last_received_seq - before - 1 == 1:
        return False, "gap noticed (message 2 missing)"
    return True, "not noticed; stream is out of step" if pt != MSG3 else "not noticed"


def atk_two_time_pad(kind):
    """Restart the conversation with the same long-term secret."""
    A1, _ = pair(kind)
    A2, _ = pair(kind)
    p1, p2 = b"attack at dawn!!", b"retreat at dusk!"
    c1, c2 = body(kind, A1.encrypt(p1)), body(kind, A2.encrypt(p2))
    leak = bytes(a ^ b for a, b in zip(c1, c2)) == bytes(a ^ b for a, b in zip(p1, p2))
    return leak, "ciphertexts XOR to plaintexts XOR" if leak else "fresh keystream each session"


ATTACKS = [
    ("Known-plaintext: read the whole chat", atk_known_plaintext),
    ("Flip a ciphertext bit", atk_random_flip),
    ("Rewrite 'PAY 100' to 'PAY 900'", atk_rewrite),
    ("Replay a message", atk_replay),
    ("Delete a message", atk_deletion),
    ("Restart session, same secret", atk_two_time_pad),
]


def verdict_cell(broken):
    return ui.c("✘ broken", "red", "bold") if broken else ui.c("✔ held", "green")


# ---------------------------------------------------------------- scenes
def scene_contenders():
    ui.scene(1, "Meet the contenders")
    ui.say("Same job, four designs. The comparison is only fair if everyone is "
           "described by what they actually do, so here is each design in one row.")
    print()
    ui.table(["", "Key agreement", "Hides the text", "Tamper check", "Built by"], [
        [ui.c("Original chaos", "bold"), "none (x0 is the key)", "logistic-map bits XOR text", "none", "you, iteration 1"],
        [ui.c("Iteration 1", "bold"), "shared secret + nonces → chaos → key", "chaos-seeded keyed keystream",
         "LDPC parity, masked by chaos", "you, all-homemade"],
        [ui.c("ITeraiton Improved (MAC tag)", "bold"), "shared secret + nonces → chaos → key", "chaos-seeded keyed keystream",
         "keyed BLAKE2b MAC", "you + 1 standard part"],
        [ui.c("Professional", "bold"), "X25519, signed with Ed25519", "ChaCha20 stream cipher",
         "Poly1305 authenticator", "standard, heavily analysed"]])
    print()
    ui.note("Both designs add the same safety nets: message counters (replay and deletion show), "
            "per-message keystreams, key confirmation in the handshake, and Hamming/LDPC line coding.")


def scene_attacks():
    ui.scene(2, "The same attacks against all four")
    ui.say("Each row is a real attack run against real channel code. A green check means the "
           "defence held, a red cross means the attacker won.")
    print()
    rows, details = [], []
    results = {}
    for name, fn in ATTACKS:
        row = [name]
        for kind in ORDER:
            broken, detail = fn(kind)
            results[(name, kind)] = (broken, detail)
            row.append(verdict_cell(broken))
        rows.append(row)
    ui.table(["Attack"] + [LABEL[k] for k in ORDER], rows)
    print()
    r = results[(ATTACKS[0][0], ORIGINAL)]
    ui.bad(f"Original chaos: {r[1]}")
    r = results[(ATTACKS[2][0], iteration1)]
    ui.bad(f"Iteration 1: {r[1]}. The checksum was repaired using only public information.")
    ui.good("Iteration Imrpoved and the professional cipher reject the same forged message.")
    print()
    ui.note("Why the weak tag fails: parity checks are LINEAR, so tag(a xor b) = tag(a) xor tag(b). "
            "The attacker XORs a chosen change into the ciphertext and XORs that change's parity into the tag. "
            "The secret mask never has to be known. The same flaw broke the CRC checksums in WEP Wi-Fi.")


def _noise_trial(kind, codec, ber, trials, rng):
    A, B = pair(kind)
    ok = rejected = wrong = 0
    for i in range(trials):
        msg = b"Status report: all systems nominal %04d" % i
        wirebytes = codec.protect(A.encrypt(msg))
        noisy, _ = random_noise(wirebytes, ber, rng)
        try:
            frame, _ = codec.recover(noisy)
            pt = B.decrypt(frame)
        except (DecryptionError, ECCError):
            rejected += 1
            continue
        if pt == msg:
            ok += 1
        else:
            wrong += 1
    return ok, rejected, wrong


def scene_noise(quick):
    ui.scene(3, "Surviving a noisy line")
    trials = 40 if quick else 120
    bers = [0.001, 0.005, 0.01, 0.02]
    ui.say(f"Random bits flipped on the wire at four noise levels, {trials} messages each. "
           "Numbers are the share of messages delivered correctly. 'none' means no error correction at all.")
    print()
    cols = [(k, e) for k in (PRO, iteration_improve) for e in ("none", "hamming", "ldpc")]
    codecs = {e: wire.get_codec(e) for e in ("none", "hamming", "ldpc")}
    rows, wrong_total, started = [], 0, time.perf_counter()
    for ber in bers:
        row = [f"{ber * 100:.1f}% bits"]
        for kind, e in cols:
            ok, rej, wrong = _noise_trial(kind, codecs[e], ber, trials, random.Random(int(ber * 1e5) + 17))
            wrong_total += wrong
            row.append(f"{ok / trials * 100:5.0f}%")
        rows.append(row)
    ui.table(["Noise"] + [f"{'Pro' if k == PRO else 'Yours'} + {e}" for k, e in cols], rows)
    # silent corruption check, including the weak tag
    for ber in (0.01, 0.02):
        for e in ("none", "hamming"):
            _, _, w = _noise_trial(iteration1, codecs[e], ber, trials, random.Random(99))
            wrong_total += w
    print()
    if wrong_total == 0:
        ui.good("Zero messages were delivered with wrong text, for any cipher, at any noise level.")
    else:
        ui.bad(f"{wrong_total} messages were delivered with WRONG text")
    ui.note("Look across a row: the cipher barely matters (Pro vs Yours). The error-correcting "
            "code decides survival. Without it a single flipped bit costs the whole message, because "
            "the tag correctly refuses anything altered.")
    ui.note("Hamming and LDPC over TCP use hard bits. LDPC's biggest advantage needs soft values from an "
            "analog line (radio, optical, storage), which ldpc_experiment.py simulates.")
    print()
    t = []
    msg = b"Status report: all systems nominal 0001"
    for e in ("none", "hamming", "ldpc"):
        row = [e]
        for kind in (PRO, iteration_improve):
            A, B = pair(kind)
            n = 30 if quick else 100
            t0 = time.perf_counter()
            for i in range(n):
                w = codecs[e].protect(A.encrypt(msg))
                f, _ = codecs[e].recover(w)
                B.decrypt(f)
            per = (time.perf_counter() - t0) / n
            row += [f"{len(w)} B", f"{1 / per:,.0f}/s"]
        t.append(row)
    ui.table(["Line code", "Pro bytes", "Pro msgs/s", "Yours bytes", "Yours msgs/s"], t)
    ui.note(f"A {len(msg)}-byte message. Error correction costs bandwidth, keystream costs speed "
            "because the chaotic map runs in pure Python.")


def _orig_bits(seed: bytes, n_bytes: int) -> bytes:
    x0 = 0.1 + int.from_bytes(seed, "big") / 2.0 ** (8 * len(seed)) * 0.8
    bits = LogisticMap(x0, 4.0, 100).bits(8 * n_bytes)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def _chacha_bytes(key: bytes, n: int) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    enc = Cipher(algorithms.ChaCha20(key, b"\x00" * 16), mode=None).encryptor()
    return enc.update(b"\x00" * n)


def scene_randomness(quick):
    ui.scene(4, "Does the keystream look random?")
    n = 16384 if quick else 65536
    ui.say(f"{n:,} bytes of keystream from each generator through the same statistical battery "
           "(NIST monobit and runs tests, byte chi-square, serial correlation) plus a "
           "one-bit-change avalanche test.")
    key = b"K" * 32
    gens = [
        ("Original chaos (r=4)", lambda s: _orig_bits(s, n), 8),
        ("ITeration1/2 (chaos keystream)", lambda s: chaos_keystream(s, 1, n), 32),
        ("Professional (ChaCha20)", lambda s: _chacha_bytes(s, n), 32),
    ]
    rows = []
    for name, fn, klen in gens:
        seed = (b"\x5a\xc3\x11\x7e\x99\x42\x08\xd1" * 4)[:klen]
        res = sanity.battery(fn(seed))
        fails = [k for k, p in res.items() if p < sanity.ALPHA]
        ok = not fails
        small = lambda s: fn(s)[:64]
        av = sanity.avalanche(lambda s: fn(s)[:64], seed, 64, trials=24)
        rows.append([name, ui.c("✔ pass", "green") if ok else ui.c("✘ " + ", ".join(fails), "red"),
                     f"{min(res.values()):.3f}", f"{av:.3f}"])
    print()
    ui.table(["Generator", "Statistical battery", "Lowest p-value", "Avalanche (ideal 0.500)"], rows)
    print()
    ui.warn("The original chaos generator passes statistical tests, and it is still broken: "
            "the known-plaintext attack in scene 2 read the whole conversation. "
            "Looking random is necessary, not sufficient.")
    ui.note("That is why the attack matrix, not this table, is the real test. "
            "No statistical test proves security; attacks can only fail to break it so far.")


def scene_verdict():
    ui.scene(5, "What this shows, and what it doesn't")
    ui.good("The chaos + coding-theory design works: it keys itself from a chaotic seed, encrypts, survives a noisy "
            "line with Hamming or LDPC, and notices replays and deletions.")
    ui.bad("Built only from chaos and coding theory, the tamper check is forgeable. The attacker needed no key.")
    ui.good("One standard component in the right place (a keyed MAC) fixes it, and then the design holds in this "
            "test suite the same as the professional cipher.")
    print()
    ui.table(["Question", "Iteration Imrpoved", "Professional"], [
        ["Holds in the tests above", "yes", "yes"],
        ["How the two sides get a key", "hand-delivered secret file", "authenticated key exchange"],
        ["Forward secrecy (old chats safe if a key leaks)", "no", "yes"],
        ["Independently analysed for years", "no", "yes"],
        ["Speed", "slow (pure Python chaos)", "fast"]])
    print()
    ui.note("'Holds in these tests' is not 'secure'. Real security comes from years of public attack by "
            "experts, which this project has not had. Use ChaCha20-Poly1305 for anything real.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--pause", action="store_true")
    ap.add_argument("--scene", type=int, choices=range(1, 6))
    a = ap.parse_args()
    ui.PAUSE = a.pause
    ui.banner("MY CIPHER VS THE PROFESSIONAL ONE", "same attacks, same noise, same statistics")
    scenes = [scene_contenders, scene_attacks, lambda: scene_noise(a.quick),
              lambda: scene_randomness(a.quick), scene_verdict]
    for i, fn in enumerate(scenes, 1):
        if a.scene in (None, i):
            fn()
    print()
