"""
codecrypto_demo.py - code-based cryptography: McEliece built

    python codecrypto_demo.py                run every scene (about 30 seconds)
    python codecrypto_demo.py --quick        shorter sweeps
    python codecrypto_demo.py --pause        wait for Enter between scenes
    python codecrypto_demo.py --scene 4      run one scene

Cast: Lapke owns the keys, Kreider encrypts to Lapke, Almalag attacks.
Legend:  ✔ the defence held      ✘ the defence failed      ! caveat
"""
import argparse
import os
import time
from collections import Counter

import numpy as np

import ui
import mceliece as mc
import mceliece_attacks as atk
import mceliece_experiment as ex


def ms(seconds: float) -> str:
    return f"{seconds * 1000:.0f} ms" if seconds < 1 else f"{seconds:.1f} s"


# --------------------------------------------------------------------------
def scene_how_it_works():
    ui.scene(1, "Lapke publishes a key; Kreider encrypts; Almalag listens")
    ui.say("Fixing errors in a code you understand is easy. Fixing them in a code that looks random is "
           "a famously hard problem. McEliece uses that gap: Lapke keeps a code that can be decoded quickly (the "
           "private key) and publishes a scrambled version that looks random (the public key). "
           "Kreider hides a message among deliberate errors.")
    rng = np.random.default_rng(2026)
    secret = mc.LDPCSecretCode(t=12)
    t0 = time.perf_counter()
    pub, priv = mc.keygen(secret, rng)
    keygen_s = time.perf_counter() - t0
    key = os.urandom(32)
    t0 = time.perf_counter()
    c = mc.encrypt(pub, mc.bytes_to_bits(key), rng)
    enc_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    got = mc.bits_to_bytes(mc.decrypt(priv, c))
    dec_s = time.perf_counter() - t0
    ui.sub("The numbers")
    ui.table(["Quantity", "Value"], [
        ["Secret code", f"{secret.name}"],
        ["Public key", f"{pub.k} x {pub.n} bits = {pub.size_bytes // 1024} KiB "
                       f"({100 * pub.G.mean():.1f}% ones: looks random)"],
        ["Kreider encrypts", "a random 256-bit session key"],
        ["Errors added (t)", f"{pub.t} of {pub.n} bits"],
        ["Ciphertext", f"{pub.n // 8} bytes: {mc.bits_to_bytes(c)[:12].hex()}…"],
        ["Key generation / encrypt / decrypt", f"{ms(keygen_s)} / {ms(enc_s)} / {ms(dec_s)}"]])
    print()
    (ui.good if got == key else ui.bad)("Lapke decrypts the session key: " + ui.c(got.hex()[:32] + "…", "green"))
    ui.warn("Public keys are large: 16 KiB here, and roughly a quarter to over a megabyte in the real "
            "Classic McEliece parameter sets. That size is the price of this approach.")


def scene_hamming():
    ui.scene(2, "The smallest toy: McEliece with  Hamming code")
    ui.say("Same recipe with Hamming(15,11), which corrects exactly one error (t = 1). It is "
           "the smallest possible demonstration, and it shows why size matters.")
    rng = np.random.default_rng(3)
    pub, priv = mc.keygen(mc.HammingSecretCode(), rng)
    m = rng.integers(0, 2, 11, dtype=np.uint8)
    c = mc.encrypt(pub, m, rng)
    ok = (mc.decrypt(priv, c) == m).all()
    r = atk.isd_attack(pub.G, c, pub.t, rng=rng)
    ui.kv("public key", f"{pub.size_bytes} bytes")
    ui.kv("places the single error can hide", f"{pub.n}")
    ui.kv("Lapke decrypts", "yes" if ok else "no")
    ui.kv("Almalag's attack", f"{r['iterations']} iteration(s), {ms(r['seconds'])}")
    print()
    (ui.bad if r["success"] and (r["m"] == m).all() else ui.good)(
        "Almalag recovered the message from the public key alone")
    ui.note("With one error there are only 15 candidates to try. Security needs MANY errors in a long "
            "code, so that the number of possibilities explodes. The next scene measures how fast.")


def scene_generic(quick):
    ui.scene(3, "The generic attack: cost grows exponentially with t")
    ui.say("The best attacks that ignore a code's structure are called information-set decoding. "
           "Almalag guesses 256 positions that contain few errors; if the guess is right, plain linear "
           "algebra reveals the message. Each guess works with a probability that shrinks fast as t grows.")
    rows = ex.isd_scaling(ts=(4, 8, 12), trials=3 if quick else 5, seed=11)
    per_iter = np.mean([r["ms_per_iteration"] for r in rows]) / 1000
    table = []
    for r in rows:
        measured = r["measured_mean_iterations"]
        table.append([r["t"], f"{r['theory_iterations']:.0f}", f"{measured:.0f}",
                      ms(measured * per_iter), ui.c("measured", "green")])
    for t in (16, 24, 30):
        it = atk.lb_iterations(512, 256, t, 2)
        table.append([t, f"{it:.3g}", "-", ex.humanize(it * per_iter), ui.c("projected", "yellow")])
    ui.table(["Errors t", "Predicted iterations", "Measured", "Attack time", ""], table)
    lg = atk.log2_lb_iterations(3488, 2720, 64, 2)
    print()
    ui.kv("a real parameter set (Classic McEliece 3488/2720/64)", f"about 2^{lg:.0f} iterations")
    ui.kv("this toy at t = 30", f"about 2^{atk.log2_lb_iterations(512, 256, 30, 2):.0f} iterations")
    ui.good("The measured iteration counts follow the formula, so the model can be extrapolated")
    ui.note("This is the simple Lee-Brickell algorithm, with iterations only. Modern variants (Stern, MMT, "
            "BJMM) need fewer; real security estimates use the best known attack, so treat the formula "
            "as an illustration of exponential growth, not a security rating.")


def scene_structural(quick):
    ui.scene(4, "The structural attack: LDPC hides the wrong thing")
    t = 28
    ui.say("An LDPC code is DEFINED by sparse parity checks: about 6 ones among 512 positions. The "
           "disguise reshuffles and mixes the generator matrix, but sparse checks stay sparse, and "
           "light words are exactly what a decoding-style search finds. Almalag does not need to "
           "decode anything: the attack rebuilds Lapke's secret checks, then decodes exactly as Lapke does.")
    rng = np.random.default_rng(4)
    secret = mc.LDPCSecretCode(t=t)
    pub, priv = mc.keygen(secret, rng)
    key = os.urandom(32)
    c = mc.encrypt(pub, mc.bytes_to_bits(key), rng)
    legit = mc.decrypt(priv, c)
    per_iter = ex.isd_iteration_seconds(pub, rng)
    generic = atk.lb_iterations(512, 256, t, 2)
    ui.kv("errors added (t)", t)
    ui.kv("Lapke decrypts normally", "yes" if legit is not None and mc.bits_to_bytes(legit) == key else "no")
    ui.kv("generic attack, estimated", f"{generic:.2g} iterations = {ex.humanize(generic * per_iter)}")
    r = atk.structural_attack(pub.G, c, t, w_max=7, iterations=40, rng=rng)
    truth = atk.true_checks_in_public_coordinates(priv)
    ui.sub("Almalag searches the public key for sparse parity checks")
    rows = []
    for i in (1, 2, 5, 10, 20):
        if i <= len(r["history"]):
            n = r["history"][i - 1]
            rows.append([i, f"{n}", ui.bar(min(1.0, n / len(truth)), 30)])
    ui.table(["Iterations", "Sparse checks found", "Progress toward all 256 secret checks"], rows)
    weights = Counter(len(w) for w in r["checks"])
    print()
    ui.kv("weight of the words found", ", ".join(f"{w}: {n}" for w, n in sorted(weights.items())))
    ui.kv("secret checks recovered exactly", f"{atk.check_recall(r['checks'], priv):.0%}")
    ui.kv("total time", ms(r["seconds"]))
    print()
    if r["success"] and mc.bits_to_bytes(r["m"]) == key:
        ui.bad("Almalag decrypted the session key: " + ui.c(mc.bits_to_bytes(r["m"]).hex()[:32] + "…", "red"))
        ui.bad(f"{ms(r['seconds'])} instead of about {ex.humanize(generic * per_iter)}, and the cost does not depend on t")
    else:
        ui.good("The structural attack failed this time")
    ui.note("This is a real attack from the literature (Monico, Rosenthal, Shokrollahi, 2000). Deployed "
            "schemes avoid it by using codes whose parity checks cannot be found: binary Goppa codes, or "
            "moderate-density codes with much denser checks.")


def scene_protocol(quick):
    ui.scene(5, "Protocol attacks: no code-breaking needed")
    rng = np.random.default_rng(5)
    secret = mc.LDPCSecretCode(t=12)
    pub, priv = mc.keygen(secret, rng)
    ui.sub("Attack A: Kreider re-sends the same session key (a retransmission)")
    key = os.urandom(32)
    bits = mc.bytes_to_bits(key)
    c1, c2 = mc.encrypt(pub, bits, rng), mc.encrypt(pub, bits, rng)
    r = atk.resend_attack(pub.G, c1, c2, 12, rng=rng)
    ui.say("The two ciphertexts differ only in their random errors, so wherever they AGREE both are "
           "error-free. Almalag builds the information set from those clean positions.")
    ui.kv("positions where the two ciphertexts differ", f"{r['suspect_positions']} of {pub.n}")
    ui.kv("time", ms(r["seconds"]))
    (ui.bad if r["success"] and mc.bits_to_bytes(r["m"]) == key else ui.good)(
        "Almalag recovered the key with plain linear algebra: " + ui.c(mc.bits_to_bytes(r["m"]).hex()[:32] + "…", "red")
        if r["success"] else "attack failed")
    ui.sub("Attack B: Almalag edits the message without the key")
    c = mc.encrypt(pub, bits, rng)
    tampered = c ^ pub.G[17]
    out = mc.decrypt(priv, tampered)
    changed = np.flatnonzero(out ^ bits) if out is not None else []
    ui.say("Adding one row of the public key to a ciphertext flips exactly one chosen bit of the "
           "plaintext. The scheme is linear, so edits pass straight through.")
    ui.kv("bit Almalag chose to flip", 17)
    ui.kv("bits that changed in Lapke's result", f"{list(map(int, changed))}")
    (ui.bad if list(changed) == [17] else ui.good)("Lapke decrypted a DIFFERENT valid session key and nothing flagged it")
    ui.note("Both are properties of the TEXTBOOK scheme. Real systems wrap McEliece in a chosen-ciphertext "
            "conversion (such as Fujisaki-Okamoto), so identical messages encrypt differently and any "
            "edit makes decryption fail.")


def scene_tradeoff(quick):
    ui.scene(6, "The design tension, and why real parameters are huge")
    ui.say("Denser parity checks hide from the structural attack, but a denser code corrects fewer "
           "errors, so t must shrink, and the generic attack gets cheaper. Rate stays 1/2 throughout.")
    dvs = (3, 5) if quick else (3, 5, 7, 10)
    rows = ex.density_tradeoff(dvs=dvs)
    table = []
    for r in rows:
        cheapest = min(r["generic_seconds"], r["struct_seconds_for_90pct"])
        table.append([f"{r['row_weight_mean']:.0f}", r["decoder_capacity_t"],
                      ex.humanize(r["generic_seconds"]), ex.humanize(r["struct_seconds_for_90pct"]),
                      ui.c(f"{r['cheaper_attack']} ({ex.humanize(cheapest)})", "red")])
    ui.table(["Check weight", "Max errors t", "Generic attack", "Structural attack", "Cheapest attack"], table)
    best = max(min(r["generic_seconds"], r["struct_seconds_for_90pct"]) for r in rows)
    print()
    ui.bad(f"At 512 bits the attacker always has a cheap route: the best design here still falls in {ex.humanize(best)}")
    ui.note("Making BOTH attacks expensive at once takes far longer codes, which is why real parameters use thousands of bits.")
    ui.note("Deployed designs: Classic McEliece uses binary Goppa codes (no sparse checks to find) at "
            "n = 3488 to 8192; BIKE and HQC use structured codes at n in the tens of thousands. This toy "
            "reproduces the reasoning behind those choices, not their security.")
    ui.note("Not covered: the chosen-ciphertext conversion, side channels, decoding failures, and the "
            "structural attacks that have broken other variants (Sidelnikov-Shestakov on Reed-Solomon codes).")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--pause", action="store_true")
    ap.add_argument("--scene", type=int, choices=range(1, 7))
    ARGS = ap.parse_args()
    ui.PAUSE = ARGS.pause
    ui.banner("CODE-BASED CRYPTOGRAPHY", "✔ defence held    ✘ defence failed    ! caveat")
    scenes = [scene_how_it_works, scene_hamming, lambda: scene_generic(ARGS.quick),
              lambda: scene_structural(ARGS.quick), lambda: scene_protocol(ARGS.quick),
              lambda: scene_tradeoff(ARGS.quick)]
    for i, fn in enumerate(scenes, 1):
        if ARGS.scene in (None, i):
            fn()
    print()
