"""
demo.py -- Narrated demonstration of the whole project.

    python demo.py                 run every scene
    python demo.py --pause         wait for Enter between scenes (for presenting)
    python demo.py --scene 4       run one scene
    python demo.py --trials 200    more trials in the noise experiment

Legend:  ✔ the defence held      ✘ the defence failed      ! safe failure
"""
import argparse
import random
import time

import ui
from secure_channel import SecureChannel, DecryptionError, generate_key, HEADER
from key_exchange import Handshake, HandshakeError, generate_identity, fingerprint
from attack_demos import attack1, attack3
from chaos_cipher import ChaosCipher, known_plaintext_attack
from logistic_map import LogisticMap
from ecc_layer import send_message, receive_message, ECCError, CODE_BITS
from noisy_channel import _flip, burst_noise
import ecc_experiment


def short(b: bytes, n=10):
    return b[:n].hex() + ("…" if len(b) > n else "")


def session():
    kreider, lapke = generate_identity(), generate_identity()
    a = Handshake("initiator", kreider, lapke.public_key())
    b = Handshake("responder", lapke, kreider.public_key())
    m1 = a.start(); m2 = b.process_msg1(m1); m3 = a.process_msg2(m2); b.process_msg3(m3)
    return kreider, lapke, a.channel(), b.channel(), (m1, m2, m3)


# --------------------------------------------------------------------------
def scene_key_exchange():
    ui.scene(1, "Two systems agree on a secret key")
    ui.say("Kreider and Lapke each own a long-term identity key. They compare its "
           "fingerprint once, in person or over a channel they already trust. "
           "After that, every session is set up automatically.")
    kreider, lapke, ca, cb, (m1, m2, m3) = session()
    ui.sub("Identities (what the humans verify)")
    ui.table(["Party", "Fingerprint"], [["Kreider", fingerprint(kreider.public_key())],
                                        ["Lapke", fingerprint(lapke.public_key())]])
    ui.sub("Handshake as seen on the wire (an eavesdropper sees all of this)")
    ui.table(["Step", "Direction", "Contents", "Bytes", "Preview"], [
        ["1", "Kreider → Lapke", "ephemeral public key", len(m1), short(m1, 6)],
        ["2", "Lapke → Kreider", "ephemeral key + signature", len(m2), short(m2, 6)],
        ["3", "Kreider → Lapke", "signature", len(m3), short(m3, 6)]])
    ok = cb.decrypt(ca.encrypt(b"session check")) == b"session check"
    print()
    (ui.good if ok else ui.bad)("Both sides derived the same 256-bit session key")
    ui.good("The key itself never crossed the wire; only public values did")
    ui.good("New ephemeral keys every session: stealing a long-term key later "
            "does not unlock recorded past traffic")


def scene_eavesdropper():
    ui.scene(2, "Almalag listens to the line")
    _, _, ca, cb, _ = session()
    msg = b"Meet at 9pm. Bring the documents."
    f1, f2 = ca.encrypt(msg), ca.encrypt(msg)
    ui.sub("What Kreider sends")
    ui.kv("plaintext", ui.c(msg.decode(), "green"))
    ui.sub("What Almalag captures")
    ui.hexdump(f1)
    ui.sub("Frame layout")
    ui.table(["Field", "Bytes", "Visible?", "Purpose"], [
        ["version", 1, "yes", "protocol version (authenticated)"],
        ["sequence number", 8, "yes", "replay protection (authenticated)"],
        ["ciphertext", len(msg), "scrambled", "the encrypted message"],
        ["tag", 16, "yes", "proves nobody altered anything"]])
    print()
    ui.kv("same text sent twice", "ciphertexts differ")
    ui.kv("  first 8 ciphertext bytes", f1[HEADER.size:][:8].hex())
    ui.kv("  first 8 ciphertext bytes", f2[HEADER.size:][:8].hex())
    ui.good("Almalag sees no readable text and cannot even tell the two messages are identical")
    ui.good("Lapke decrypts: " + ui.c(cb.decrypt(f1).decode(), "green"))
    ui.note("Encryption hides content, not metadata. Almalag still sees that a "
            f"{len(f1)}-byte message was sent, when, and between whom. Hiding that "
            "takes extra measures such as padding and traffic shaping.")


def scene_active_attacks():
    ui.scene(3, "Almalag attacks the line")
    ui.say("Now Almalag stops listening and starts interfering. Each attack runs "
           "against a fresh session, so the results are independent.")
    m = b"transfer 100 to kreider"
    results = []

    def attack(name, action, fn):
        _, _, ca, cb, _ = session()
        try:
            fn(ca, cb)
            verdict = ui.c("ACCEPTED", "red", "bold")
        except (DecryptionError, HandshakeError):
            verdict = ui.c("REJECTED", "green", "bold")
        results.append([name, action, verdict])

    def flip_at(frame, i):
        f = bytearray(frame); f[i] ^= 1; return bytes(f)

    attack("Edit ciphertext", "flip one bit of the message",
           lambda ca, cb: cb.decrypt(flip_at(ca.encrypt(m), HEADER.size + 3)))
    attack("Edit header", "change the sequence number",
           lambda ca, cb: cb.decrypt(flip_at(ca.encrypt(m), 8)))
    attack("Truncate", "cut off part of the tag",
           lambda ca, cb: cb.decrypt(ca.encrypt(m)[:-4]))

    def replay(ca, cb):
        f = ca.encrypt(m); cb.decrypt(f); cb.decrypt(f)
    attack("Replay", "resend a captured genuine message", replay)

    def reorder(ca, cb):
        f1, f2 = ca.encrypt(b"one"), ca.encrypt(b"two"); cb.decrypt(f2); cb.decrypt(f1)
    attack("Reorder", "deliver message 2 before message 1", reorder)
    attack("Reflect", "send Kreider's own message back to her",
           lambda ca, cb: ca.decrypt(ca.encrypt(m)))
    attack("Forge", "encrypt with a guessed key",
           lambda ca, cb: cb.decrypt(SecureChannel(generate_key(), "initiator").encrypt(m)))

    def impersonate(ca, cb):
        kreider, lapke, almalag = generate_identity(), generate_identity(), generate_identity()
        a = Handshake("initiator", kreider, lapke.public_key())
        fake_lapke = Handshake("responder", almalag, kreider.public_key())
        a.process_msg2(fake_lapke.process_msg1(a.start()))
    attack("Man in the middle", "pose as Lapke during the handshake", impersonate)

    ui.table(["Attack", "Almalag's action", "Result"], results)
    # Forgeries must not poison the session:
    _, _, ca, cb, _ = session()
    genuine = ca.encrypt(b"genuine message")
    for _ in range(3):
        try:
            cb.decrypt(flip_at(genuine, 20))
        except DecryptionError:
            pass
    ok = cb.decrypt(genuine) == b"genuine message"
    print()
    (ui.good if ok else ui.bad)("After repeated forgeries, the genuine message still arrives intact")


def scene_break_chaos():
    ui.scene(4, "Breaking the original chaos cipher")
    ui.say("Kreider uses the logistic-map cipher: keystream bits from the map at "
           "r = 4.0, XORed with the message. The secret is the seed. Almalag "
           "knows the algorithm (as attackers always do) and one fact: every "
           "message starts with a predictable header.")
    header = b"FROM:kreider TO:lapke SUBJECT:status|"
    msgs = [header + b"Weekly report.", b"SECRET: the vault code is 4471",
            b"Delete this after reading."]
    x0 = 0.3141592653589793
    enc = ChaosCipher(x0)
    cts = [enc.process(m) for m in msgs]
    ui.sub("Kreider sends three messages; Almalag captures the ciphertext")
    ui.kv("message 2 (captured)", cts[1][:16].hex() + "…")
    ui.kv("what Almalag knows", f"first {len(header)} bytes of message 1 (the header)")
    t0 = time.perf_counter()
    out, x1 = known_plaintext_attack(cts, header)
    ms = (time.perf_counter() - t0) * 1000
    ui.sub("The attack")
    ui.say(f"1. XOR the known header with the ciphertext → the first {8 * len(header)} keystream bits.")
    ui.say("2. At r = 4 each bit equals two adjacent binary digits of the seed XORed "
           "together, so the digits fall out by XOR chaining.")
    ui.say("3. Search the few floats near that estimate for the one that reproduces every observed bit.")
    ui.say("4. Run the generator forward: the entire keystream, past and future.")
    print()
    true_x1 = LogisticMap(x0, 4.0, 100).values(1)[0]
    ui.kv("recovered internal state", repr(x1))
    ui.kv("true internal state", repr(true_x1))
    ui.kv("time taken", f"{ms:.1f} ms")
    rows = [[i + 1, "header known" if i == 0 else "never seen in clear",
             ui.c(o.decode(), "red")] for i, o in enumerate(out)]
    ui.table(["Msg", "Almalag's knowledge", "Decrypted by Almalag"], rows)
    ui.bad("Confidentiality of the chaos cipher: fully broken")
    ui.note("The recovered state may differ from the true one by an ulp or two. "
            "Floating-point rounding makes the map many-to-one, so neighbouring "
            "states collapse onto the same orbit: a finite-precision weakness "
            "that also shrinks the real keyspace.")

    ui.sub("Second break: two leaked values reveal the secret parameter r")
    r1 = attack1(r=3.99)
    ui.kv("true r", r1["true_r"])
    ui.kv("recovered r", r1["recovered_r"])
    ui.kv("max prediction error", f"{r1['max_prediction_error_next_18']:.1e}")
    ui.bad("Parameter r recovered from two outputs using one division")

    ui.sub("Third break: Hamming coding is not an integrity check")
    r3 = attack3()
    h = r3["hamming"]
    ui.table(["Defence", "Almalag's edit", "Receiver's verdict"], [
        ["Hamming code", f"forge a valid codeword ({h['bits_changed']} bits differ)",
         ui.c(f"ACCEPTED as {h['receiver_decodes']}, no alarm", "red")],
        ["AEAD tag", "same-size edit to ciphertext",
         ui.c(r3["aead_same_edit"].upper(), "green", "bold")]])
    ui.bad("Hamming coding has no secret: anyone can forge a valid codeword")
    ui.good("Authentication rejects the same edit")


def scene_noisy_line():
    ui.scene(5, "A noisy line: error correction under encryption")
    ui.say("Real channels flip bits by accident. The sender encrypts first, then "
           "wraps the ciphertext in Hamming code (11 data bits → 15-bit "
           "blocks, interleaved). The receiver repairs noise first, then "
           "verifies and decrypts.")
    _, _, ca, cb, _ = session()
    msg = b"Status report: all systems nominal, proceeding."
    wire = send_message(ca, msg)
    ui.kv("message", f"{len(msg)} bytes")
    ui.kv("on the wire", f"{len(wire)} bytes  (encryption + tag + error correction)")
    n_blocks = (len(wire) * 8) // CODE_BITS
    ui.kv("Hamming blocks", n_blocks)

    def deliver(title, wire, interleave=True, flips=None):
        ui.sub(title)
        if flips is not None:
            ui.kv("bits flipped by the channel", len(flips))
        try:
            pt, st = receive_message(cb, wire, interleave=interleave)
        except ECCError:
            ui.warn("Message lost: the length field was too damaged to parse. Nothing wrong was delivered.")
            return
        except DecryptionError:
            ui.warn("Message lost: damage exceeded what Hamming can repair, and the "
                    "authentication tag caught it. Nothing wrong was delivered.")
            return
        assert pt == msg
        ui.good(f"Delivered intact. Hamming repaired {st['corrected_blocks']} block(s) before decryption.")

    rng = random.Random(2026)
    used = n_blocks * CODE_BITS
    pos = rng.sample(range(used), 6)
    deliver("A. Six random bit errors", _flip(wire, pos), flips=pos)

    w2 = send_message(ca, msg)
    noisy, pos = burst_noise(w2, 40, rng)
    deliver("B. A 40-bit burst, interleaved blocks", noisy, flips=pos)

    w3 = send_message(ca, msg, interleave=False)
    noisy, pos = burst_noise(w3, 40, rng)
    deliver("C. The same 40-bit burst, WITHOUT interleaving", noisy, interleave=False, flips=pos)

    w4 = send_message(ca, msg)
    bits = [rng.random() < 0.05 for _ in range(len(w4) * 8)]
    noisy = _flip(w4, [i for i, f in enumerate(bits) if f])
    deliver("D. Heavy random noise (5% of bits)", noisy, flips=[i for i, f in enumerate(bits) if f])

    trials = ARGS.trials
    ui.sub(f"Survival rates ({trials} trials per row)")
    ui.say("Share of messages recovered exactly. Every failure is a safe failure.")
    print()
    rows = [[f"{r['level'] * 100:g}%", ui.bar(r["none"], 10), ui.bar(r["ecc_interleaved"], 10)]
            for r in ecc_experiment.run_random(trials=trials)]
    ui.table(["Bit-error rate", "No correction", "With Hamming layer"], rows)
    print()
    rows = [[f"{r['level']} bits", ui.bar(r["none"], 10), ui.bar(r["ecc_plain"], 10),
             ui.bar(r["ecc_interleaved"], 10)] for r in ecc_experiment.run_burst(trials=trials)]
    ui.table(["Burst", "No correction", "Hamming blocks", "+ interleaving"], rows)
    ui.note(f"Interleaving spreads a burst across blocks, so bursts up to about "
            f"{n_blocks} bits (the number of blocks) are fully repaired; beyond that "
            f"some block takes two hits and the tag rejects the message.")


def scene_verdict():
    ui.scene(6, "Verdict")
    ui.table(["Property", "Original chaos + Hamming", "AEAD + X25519 + Hamming layer"], [
        ["Confidentiality", ui.c("broken from a known header", "red"), ui.c("holds", "green")],
        ["Tamper detection", ui.c("forgeable", "red"), ui.c("every edit rejected", "green")],
        ["Replay / reordering", ui.c("not addressed", "red"), ui.c("rejected", "green")],
        ["Key agreement", ui.c("none (shared seed)", "red"), ui.c("authenticated, forward-secret", "green")],
        ["Man in the middle", ui.c("undetected", "red"), ui.c("handshake fails", "green")],
        ["Channel noise", ui.c("one error per message", "yellow"), ui.c("per block + bursts, tag as backstop", "green")]])
    ui.note("This is a learning project: primitives are vetted library code, but "
            "the protocol around them has not been independently audited. For "
            "real deployments use an established protocol such as Noise or TLS 1.3.")


SCENES = [scene_key_exchange, scene_eavesdropper, scene_active_attacks,
          scene_break_chaos, scene_noisy_line, scene_verdict]

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pause", action="store_true")
    ap.add_argument("--scene", type=int, choices=range(1, len(SCENES) + 1))
    ap.add_argument("--trials", type=int, default=60)
    ARGS = ap.parse_args()
    ui.PAUSE = ARGS.pause
    ui.banner("SECURE MESSAGING: FROM CHAOS TO AUTHENTICATED ENCRYPTION",
              "✔ defence held    ✘ defence failed    ! safe failure")
    for i, fn in enumerate(SCENES, 1):
        if ARGS.scene in (None, i):
            fn()
    print()
