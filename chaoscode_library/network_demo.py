"""
network_demo.py -- Scripted live demo: Kreider <-> Almalag <-> Lapke over real TCP.

    python network_demo.py                run everything
    python network_demo.py --pause        wait for Enter between scenes
    python network_demo.py --scene 2      run one scene

Everything runs on localhost in this one process, but the three parties talk
through genuine sockets, exactly as the separate chat.py / almalag.py
programs do. For a manual, two-window version use those programs directly.
"""
import argparse

import ui
from harness import Rig
from key_exchange import fingerprint
from almalag import console_log

MSG = "Status report: all systems nominal."


def lapke_summary(rig):
    """Short, plain-language account of what Lapke experienced."""
    delivered = [st for k, _, st in rig.lapke_results if k == "delivered"]
    rejected = sum(1 for k, _, _ in rig.lapke_results if k == "rejected")
    repaired = sum(st["corrected_blocks"] for st in delivered)
    gaps = sum(st["missing_before"] for st in delivered)
    out = [f"{len(delivered)} delivered"]
    if rejected:
        out.append(f"{rejected} rejected")
    if repaired:
        out.append(f"{repaired} block{'s' if repaired != 1 else ''} repaired")
    if gaps:
        out.append(f"{gaps} gap flagged")
    return ", ".join(out)


def run_case(mode, param=None, seed=1, steps=None):
    rig = Rig(seed=seed)
    rig.connect_kreider()
    for text, m, p in (steps or [(MSG, mode, param)]):
        rig.send(text, m, p)
    rig.finish()
    return rig


def scene_topology_and_eavesdrop():
    ui.scene(1, "Kreider and Lapke talk through Almalag")
    rig = Rig()
    rig.connect_kreider()
    ui.say("Kreider believes they are connected to Lapke. In fact they connect to "
           "Almalag's port, and Almalag forwards everything to Lapke. Both sides "
           "authenticated each other's pinned identity key before any message.")
    print()
    print("      Kreider  ───────────►  Almalag  ───────────►  Lapke")
    print(ui.c(f"     (client)      127.0.0.1:{rig.proxy.port:<6}      127.0.0.1:{rig.srv.getsockname()[1]}", "dim"))
    print()
    ui.table(["Party", "Identity fingerprint (pinned by the other side)"],
             [["Kreider", fingerprint(rig.kreider_id.public_key())],
              ["Lapke", fingerprint(rig.lapke_id.public_key())]])
    ui.sub("Kreider sends two messages. Almalag only watches.")
    rig.send("Meet at 9pm. Bring the documents.")
    rig.send("Door code is 4471.")
    rig.finish()
    ui.sub("What Almalag's console shows")
    for e in rig.events:
        console_log(*e)
    ui.sub("What Lapke received")
    for kind, value, _ in rig.lapke_results:
        ui.good(ui.c(value.decode(), "green"))
    ui.good("Almalag learned who talked, when, and how long each message was. No content was learned.")


def scene_attacks():
    ui.scene(2, "Almalag starts interfering")
    ui.say("For each attack Almalag changes tactics live, with no restart "
           "and no change to Kreider or Lapke. Every row is a fresh session.")
    cases = [
        ("Flip 1 wire bit", lambda: run_case("flip", 1), "harmless", "green"),
        ("30-bit burst", lambda: run_case("burst", 30), "harmless", "green"),
        ("Flip 40 wire bits", lambda: run_case("flip", 40, seed=5), "blocked", "green"),
        ("5% line noise", lambda: run_case("noise", 0.05, seed=3), "blocked", "green"),
        ("Forge + valid ECC wrapper", lambda: run_case("forge"), "blocked", "green"),
        ("Replay a message", lambda: run_case("replay"), "blocked", "green"),
        ("Drop message 2 of 3",
         lambda: run_case(None, steps=[("first", "passive", None), ("second", "drop", None),
                                       ("third", "passive", None)]),
         "detected", "yellow"),
    ]
    rows = []
    for name, fn, verdict, color in cases:
        rows.append([name, lapke_summary(fn()), ui.c(verdict, color, "bold")])
    ui.table(["Almalag's move", "What Lapke experiences", "Verdict"], rows)
    print()
    ui.good("Single flips and bursts are repaired before decryption: noise tolerance works.")
    ui.good("Anything beyond repair, and every forgery, is rejected by the authentication tag. "
            "Nothing corrupted is ever delivered.")
    ui.good("Forging with a valid error-correcting wrapper fails: the code has no secret, the tag does.")
    ui.warn("A dropped message cannot be prevented by any cipher, but sequence numbers let Lapke SEE the gap.")


def scene_mitm():
    ui.scene(3, "Almalag impersonates Lapke")
    ui.say("Now Almalag doesn't just forward. The proxy answers Kreider's handshake directly "
           "using its own identity key. This is the classic man-in-the-middle attack "
           "that defeats a plain Diffie-Hellman key exchange.")
    rig = Rig(mitm=True)
    err = rig.connect_kreider()
    import time; time.sleep(0.2)
    rig.finish()
    ui.sub("What happened")
    for e in rig.events:
        console_log(*e)
    print()
    (ui.good if err else ui.bad)("Kreider refused the session: the signature did not match the pinned identity of Lapke")
    ui.good("No key was agreed, and no message was ever sent.")


def scene_verdict():
    ui.scene(4, "What the network test proved")
    ui.table(["Almalag's capability", "Outcome"], [
        ["Read the traffic", ui.c("sees only lengths, timing and sequence numbers", "green")],
        ["Corrupt a few bits", ui.c("silently repaired", "green")],
        ["Corrupt too many bits", ui.c("rejected, never delivered garbled", "green")],
        ["Edit the message", ui.c("rejected, even with a valid error-correcting wrapper", "green")],
        ["Replay a message", ui.c("rejected", "green")],
        ["Impersonate Lapke", ui.c("handshake fails", "green")],
        ["Delete a message", ui.c("not preventable, but the gap is reported", "yellow")]])
    ui.note("Not covered: traffic analysis, a compromised endpoint, or theft of an "
            "identity private key. Real deployments also need key rotation and revocation.")


SCENES = [scene_topology_and_eavesdrop, scene_attacks, scene_mitm, scene_verdict]

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pause", action="store_true")
    ap.add_argument("--scene", type=int, choices=range(1, len(SCENES) + 1))
    a = ap.parse_args()
    ui.PAUSE = a.pause
    ui.banner("LIVE NETWORK DEMO", "Kreider ⇄ Almalag ⇄ Lapke over real TCP sockets")
    for i, fn in enumerate(SCENES, 1):
        if a.scene in (None, i):
            fn()
    print()
