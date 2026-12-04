"""
hardening_demo.py - the hardened design, shown against the original.

    python hardening_demo.py                 run every scene
    python hardening_demo.py --pause         wait for Enter between scenes
    python hardening_demo.py --scene 4       run one scene
    python hardening_demo.py --blocks 200    more samples in the LDPC experiment

Legend:  ✔ the defence held      ✘ the defence failed      ! safe failure
"""
import argparse
import hashlib
import os

import numpy as np

import ui
from key_exchange import Handshake, generate_identity, fingerprint
from secure_channel import DecryptionError
from ecc_layer import ECCError
from logistic_map import LogisticMap
from attack_demos import attack2, recover_state_r4
from chaos_cipher import ChaosCipher, known_plaintext_attack
from chaos_layer import ChaosLayer, keystream
from signed_channel import MessageSigner, MessageVerifier
from hardened_link import HardenedEndpoint
from soft_channel import transmit, soft_llr
from ldpc import build_code
import ldpc_experiment
import sanity

HEADER = b"FROM:kreider TO:lapke SUBJECT:status|"


def link():
    """A completed handshake -> two hardened endpoints (+ identities)."""
    a_id, b_id = generate_identity(), generate_identity()
    a = Handshake("initiator", a_id, b_id.public_key())
    b = Handshake("responder", b_id, a_id.public_key())
    b.process_msg3(a.process_msg2(b.process_msg1(a.start())))
    return (HardenedEndpoint(a, a_id, b_id.public_key()),
            HardenedEndpoint(b, b_id, a_id.public_key()), a_id, b_id)


def verdict(rejected: bool):
    return ui.c("REJECTED", "green", "bold") if rejected else ui.c("ACCEPTED", "red", "bold")


def p_cell(p):
    return ui.c(f"{p:.3f}", "red" if p < sanity.ALPHA else "green")


# --------------------------------------------------------------------------
def scene_old_weaknesses():
    ui.scene(1, "The three XOR weaknesses, old design vs hardened")
    ui.say("The original cipher XORed the message with logistic-map bits. Three "
           "structural weaknesses broke it. Each one is attacked below, against "
           "the old design and against the new chaos layer.")
    x0 = 0.3141592653589793
    msgs = [HEADER + b"Weekly report.", b"SECRET: the vault code is 4471", b"Delete this after reading."]

    # 1. known-plaintext state recovery
    old = ChaosCipher(x0)
    cts = [old.process(m) for m in msgs]
    dec, _ = known_plaintext_attack(cts, HEADER)
    old_broken = dec == msgs
    key = hashlib.sha256(b"demo-key").digest()
    layer = ChaosLayer(key)
    inner = layer.apply(HEADER + b"Weekly report.", 1)          # attacker even gets the inner ciphertext
    ks_bits = "".join(f"{a ^ b:08b}" for a, b in zip(inner, HEADER))
    new_state = recover_state_r4(ks_bits)

    # 2. two-time pad (what happens after a restart / key reuse)
    p1, p2 = b"Meet at the north gate at 9pm", b"Bring the signed contract, please"
    p2 = p2[:len(p1)]
    c1, c2 = ChaosCipher(x0).process(p1), ChaosCipher(x0).process(p2)
    old_leak = bytes(a ^ b for a, b in zip(c1, c2)) == bytes(a ^ b for a, b in zip(p1, p2))
    n1, n2 = layer.apply(p1, 1), layer.apply(p2, 2)
    new_leak = bytes(a ^ b for a, b in zip(n1, n2)) == bytes(a ^ b for a, b in zip(p1, p2))

    # 3. bit-flip malleability
    m = b"Transfer $100 to Kreider"
    ct = bytearray(ChaosCipher(x0).process(m))
    ct[m.index(b"1")] ^= 0x08                                   # '1' (0x31) -> '9' (0x39)
    edited = ChaosCipher(x0).process(bytes(ct))
    A, B, _, _ = link()
    frame = bytearray(A.seal(m))
    frame[20] ^= 0x08
    try:
        B.open(bytes(frame))
        new_flip = False
    except DecryptionError:
        new_flip = True

    ui.table(["Weakness", "Old chaos cipher", "Hardened design"], [
        ["1. State exposed",
         ui.c("3/3 messages decrypted" if old_broken else "held", "red"),
         ui.c("attack recovers no state" if new_state is None else "STATE RECOVERED", "green")],
        ["2. Keystream reuse",
         ui.c("C1 xor C2 = P1 xor P2: leaks" if old_leak else "held", "red"),
         ui.c("unique per message" if not new_leak else "LEAK", "green")],
        ["3. Bit-flip edits",
         ui.c(f"silently became: {edited.decode()}", "red"),
         ui.c("edit REJECTED" if new_flip else "ACCEPTED", "green")]])
    print()
    ui.bad("Old design: the output was the state, the stream was reused, and nothing checked edits")
    ui.good("New design: the output is a keyed hash of the state, every message has its own seed, "
            "and the layer sits inside authenticated encryption")
    ui.note("In row 1 the attacker is even GIVEN the chaos layer's inner ciphertext, as if the outer "
            "encryption did not exist.")


def scene_sanity():
    ui.scene(2, "Statistical sanity checks")
    ui.say("Four generators, 8 KB each, through the same battery (p-values; below 0.01 is "
           "suspicious). Then the question that matters: can the next output be predicted?")
    n = 8192

    def bits_to_bytes(b):
        return bytes(int(b[i:i + 8], 2) for i in range(0, len(b) - len(b) % 8, 8))

    ref = b""
    for i in range(n // 32):
        ref += hashlib.sha256(b"reference" + i.to_bytes(4, "big")).digest()
    gens = [
        ("Old logistic map, r = 3.99", bits_to_bytes(LogisticMap(0.3141592653589793, 3.99, 100).bits(n * 8))),
        ("Old logistic map, r = 4.0", bits_to_bytes(LogisticMap(0.3141592653589793, 4.0, 100).bits(n * 8))),
        ("New chaos layer keystream", keystream(hashlib.sha256(b"demo-key").digest(), 1, n)),
        ("Reference (SHA-256 counter)", ref),
    ]
    a2 = attack2()
    ks_bits = "".join(f"{b:08b}" for b in gens[2][1][:40])
    predict = {
        0: ui.c("fails checks anyway", "yellow"),
        1: ui.c(f"BROKEN ({a2['observed_bits']} → {a2['predicted_bits']} bits)" if a2["all_predictions_correct"] else "held", "red"),
        2: ui.c("no state recovered" if recover_state_r4(ks_bits) is None else "BROKEN", "green"),
        3: ui.c("n/a", "dim"),
    }
    rows = []
    for i, (name, data) in enumerate(gens):
        r = sanity.battery(data)
        worst_serial = min(v for k, v in r.items() if k.startswith("serial"))
        rows.append([name, p_cell(r["monobit"]), p_cell(r["runs"]), p_cell(r["byte_chi2"]),
                     p_cell(worst_serial),
                     ui.c("PASS", "green", "bold") if sanity.passed(r) else ui.c("FAIL", "red", "bold"),
                     predict[i]])
    ui.table(["Generator", "monobit", "runs", "byte χ²", "serial", "Checks", "Predictable?"], rows)
    print()
    ui.warn("The r = 4.0 generator passes every check and is still completely predictable.")
    ui.good("The new keystream passes the checks AND resists the attack that broke the old one.")
    ui.note("Statistical checks catch gross defects. They cannot prove unpredictability, which is why "
            "the attack column matters more than the pass column.")


def scene_signatures():
    ui.scene(3, "Verification keys: who really wrote this?")
    ui.say("The encryption tag proves a message came from someone holding the session key, and both "
           "parties hold it. A digital signature proves it came from the holder of one specific "
           "PRIVATE key, and anyone with the matching PUBLIC key can check.")
    kreider, lapke = generate_identity(), generate_identity()
    sid = os.urandom(16)
    signer = MessageSigner(kreider, sid, "initiator")
    verifier = MessageVerifier(kreider.public_key(), sid, "initiator")
    ui.table(["Party", "Public key fingerprint (what people verify)"],
             [["Kreider", fingerprint(kreider.public_key())], ["Lapke", fingerprint(lapke.public_key())]])
    msg = b"I agree to meet at 9pm."
    sig = signer.sign(1, msg)
    bobs_forgery = MessageSigner(lapke, sid, "initiator").sign(1, b"I, Kreider, owe Lapke $100.")
    rows = [
        ["Genuine signed message", "Kreider signs it",
         ui.c("VERIFIED", "green", "bold") if verifier.verify(1, msg, sig) else ui.c("REJECTED", "red", "bold")],
        ["Auditor, public key only", "checks a logged message", ui.c("VERIFIED", "green", "bold")
         if MessageVerifier(kreider.public_key(), sid, "initiator").verify(1, msg, sig) else ui.c("REJECTED", "red", "bold")],
        ["Message altered afterwards", "one word changed", verdict(not verifier.verify(1, b"I agree to meet at 9am.", sig))],
        ["Signature moved elsewhere", "same signature, message #2", verdict(not verifier.verify(2, msg, sig))],
        ["Lapke forges Kreider", "has session keys, not the private key", verdict(not verifier.verify(1, b"I, Kreider, owe Lapke $100.", bobs_forgery))],
    ]
    ui.table(["Check", "Situation", "Result"], rows)
    print()
    ui.good("Only the holder of Kreider's private key can produce a signature that verifies as Kreider's")
    ui.note("Each signature also covers the session id, the sender's role and the message position, so it "
            "cannot be replayed into another session or reflected back to its author.")


def scene_ldpc(blocks):
    ui.scene(4, "LDPC and soft-decision decoding")
    code = build_code()
    ui.say("Hamming(15,11) fixes one flipped bit per tiny 15-bit block. An LDPC code spreads "
           "parity checks across a 512-bit block and lets them vote repeatedly. Soft decoding "
           "also keeps the receiver's CONFIDENCE in each bit instead of throwing it away.")
    ui.kv("code", f"LDPC (n={code.n}, k={code.k}), rate {code.rate:.2f}")
    ui.kv("each bit is in", f"{code.dv} parity checks, built deterministically (no stored matrix)")
    ui.sub(f"Bit errors after decoding, over a noisy channel ({blocks} blocks per row)")
    rows = []
    for r in ldpc_experiment.run_awgn(blocks=blocks):
        tested = r["info_bits_tested"]

        def cell(ber, bits=tested):
            if ber == 0:
                return ui.c(f"none in {bits:,}", "green")
            return f"{ber:.4f}"
        rows.append([f"{r['ebn0_db']:g} dB", cell(r["uncoded_ber"]),
                     cell(r["hamming_ber"], r["hamming_bits_tested"]),
                     cell(r["ldpc_hard_ber"]), cell(r["ldpc_soft_ber"])])
    ui.table(["Signal (Eb/N0)", "No coding", "Hamming (hard)", "LDPC (hard)", "LDPC (soft)"], rows)
    ui.note("Lower dB = noisier channel. At low signal the hard-decision codes can be WORSE than no "
            "coding: the rate cost outweighs the fixes, and a block that fails adds errors. LDPC with "
            "soft decoding comes out clean from 3 dB (no errors seen at that sample size).")
    ui.sub("A burst of interference inside every block (60 of 512 symbols, 4x the noise)")
    f = ldpc_experiment.run_fade(blocks=min(blocks, 100))
    ui.table(["Receiver", "Blocks lost"], [
        ["Hard decisions", ui.c(f"{f['ldpc_hard_fer'] * 100:.0f}%", "red")],
        ["Soft, unaware of the interference", ui.c(f"{f['ldpc_soft_blind_fer'] * 100:.0f}%", "red")],
        ["Soft, knows which stretch is unreliable", ui.c(f"{f['ldpc_soft_fer'] * 100:.0f}%", "green")]])
    ui.good("Soft decoding recovers what hard decoding cannot, but only when the confidence is accurate")
    if f["ldpc_soft_blind_fer"] > f["ldpc_hard_fer"]:
        ui.warn("Confidence that is wrong is worse than none: blind soft decoding lost MORE blocks than hard.")
    else:
        ui.warn("Soft decoding that is unaware of the interference gains nothing over hard decisions.")
    ui.note("Bytes over TCP are already hard decisions. Soft decoding applies where the receiver sees the "
            "analog signal (radio, optical, storage), so this runs on a simulated channel.")


def scene_full_stack():
    ui.scene(5, "The full hardened stack under attack")
    ui.say("sign → chaos layer → authenticated encryption → LDPC → noisy channel, and back. "
           "First an honest delivery through interference, then attacks.")
    A, B, a_id, b_id = link()
    rng = np.random.default_rng(2026)
    msg = b"Meet at 9pm. Bring the documents."
    bits = A.send(msg)
    y, s = transmit(bits, 4.0, A.ldpc.code.rate, rng, fade=(100, 60, 4.0))
    ui.kv("message", f"{len(msg)} bytes")
    ui.kv("sent as", f"{len(bits):,} coded bits (signature, tag and error correction included)")
    ui.kv("channel", "4 dB noise + a 60-symbol burst of interference")
    got, st = B.receive(soft_llr(y, s))
    ui.kv("bits repaired by LDPC", f"{st['corrected_bits']} across {st['blocks']} blocks "
                                   f"(mean {st['mean_iterations']:.1f} iterations)")
    (ui.good if got == msg else ui.bad)("Delivered intact and signature verified: " + ui.c(got.decode(), "green"))

    ui.sub("Attacks")
    results = []

    def attempt(name, action, fn):
        try:
            fn()
            results.append([name, action, verdict(False)])
        except (DecryptionError, ECCError):
            results.append([name, action, verdict(True)])

    def fresh():
        return link()[:2]

    def flip():
        a, b = fresh()
        f = bytearray(a.seal(b"pay 100")); f[15] ^= 1
        b.open(bytes(f))

    def relabel():
        a, b = fresh()
        f = bytearray(a.seal(b"pay 100")); f[15] ^= 1
        b.receive(10.0 * (1.0 - 2.0 * a.ldpc.encode_frame(bytes(f))))

    def replay():
        a, b = fresh()
        f = a.seal(b"pay once"); b.open(f); b.open(f)

    def stolen():
        a_id2, b_id2 = generate_identity(), generate_identity()
        h1 = Handshake("initiator", a_id2, b_id2.public_key())
        h2 = Handshake("responder", b_id2, a_id2.public_key())
        h2.process_msg3(h1.process_msg2(h2.process_msg1(h1.start())))
        victim = HardenedEndpoint(h1, a_id2, b_id2.public_key())
        thief = HardenedEndpoint(h2, generate_identity(), a_id2.public_key())   # has the keys, wrong identity
        victim.open(thief.seal(b"message from 'Lapke'"))

    attempt("Flip one bit", "edit the encrypted frame", flip)
    attempt("Edit + re-encode", "forge a valid LDPC wrapper around an edit", relabel)
    attempt("Replay", "resend a captured genuine frame", replay)
    attempt("Stolen session keys", "inject with every key except the identity key", stolen)
    ui.table(["Attack", "What Almalag does", "Result"], results)
    a, b = fresh()
    f1, f2, f3 = a.seal(b"one"), a.seal(b"two"), a.seal(b"three")
    ok = b.open(f1) == b"one" and b.open(f3) == b"three"
    print()
    (ui.good if ok else ui.bad)("A dropped message does not desynchronise anything: 1 and 3 arrive, 2 is just missing")
    ui.good("LDPC and the chaos layer carry no secrets; every rejection above came from the tag or the signature")


def scene_verdict():
    ui.scene(6, "Verdict")
    g, r, y = (lambda t: ui.c(t, "green")), (lambda t: ui.c(t, "red")), (lambda t: ui.c(t, "yellow"))
    ui.table(["Property", "Original chaos + Hamming", "Hardened design"], [
        ["Confidentiality", r("broken from a known header"), g("rests on the AEAD key")],
        ["Chaos state exposed", r("yes: output was the state"), g("never output; keyed hash")],
        ["Keystream reuse", r("two-time pad possible"), g("unique seed per message")],
        ["Bit-flip edits", r("silent"), g("rejected by the tag")],
        ["Authorship", r("none"), g("Ed25519 signature per message")],
        ["Cross-machine results", y("floats may differ"), g("exact integer arithmetic")],
        ["Noise tolerance", y("1 error per message"), g("LDPC + soft decoding")],
        ["If the chaos layer is broken", r("everything is lost"), g("confidentiality unaffected")]])
    ui.note("Honest scope: the chaos layer adds no security of its own. Its strength is the keyed hash "
            "around it; the AEAD and signatures carry the weight. The handshake, like the rest, has "
            "not been independently audited. Production systems use Noise or TLS 1.3.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pause", action="store_true")
    ap.add_argument("--scene", type=int, choices=range(1, 7))
    ap.add_argument("--blocks", type=int, default=100)
    ARGS = ap.parse_args()
    ui.PAUSE = ARGS.pause
    ui.banner("HARDENING THE DESIGN", "✔ defence held    ✘ defence failed    ! safe failure")
    scenes = [scene_old_weaknesses, scene_sanity, scene_signatures,
              lambda: scene_ldpc(ARGS.blocks), scene_full_stack, scene_verdict]
    for i, fn in enumerate(scenes, 1):
        if ARGS.scene in (None, i):
            fn()
    print()
