"""
almalag.py -- A man-in-the-middle proxy for testing the secure channel.

    Kreider  --->  Almalag (listens here)  --->  Lapke

Almalag forwards every message between the two sides and can interfere with
the encrypted data messages. This is a tool for attacking  project on
localhost. Modes (change them live by typing a command):

    passive         forward unchanged; log what an eavesdropper can see
    flip [n]        flip n random wire bits in each data message (default 1;
                    a single flipped bit is simply repaired by the Hamming layer)
    forge           strip the (public) error-correcting code, edit the
                    ciphertext, and re-encode it so the wire message is valid
    swap <at> <old> <new>
                    a TARGETED rewrite: Almalag knows (or guesses) that the text
                    <old> sits <at> characters into the message and replaces it
                    with <new> (same length), repairing the checksum using only
                    public information. Works only against a LINEAR checksum.
    replay          deliver every data message twice
    drop            silently discard data messages
    noise <ber>     flip each bit with probability <ber>   (e.g. noise 0.003)
    burst <n>       flip <n> consecutive bits              (e.g. burst 40)

Start with --mitm to impersonate Lapke during the handshake instead.

    python almalag.py --listen 9001 --target 9000
"""
import argparse
import os
import random
import socket
import threading

import ui
from transport import HS, DATA, TransportError, ConnectionClosed, send_frame, recv_frame
from key_exchange import Handshake, HandshakeError, generate_identity
from secure_channel import HEADER
from ecc_layer import ECCError
from wire import get_codec
from chaoscode import ChaosCodeHandshake, weak_tag_linear, TAG_LEN
from noisy_channel import _flip, random_noise, burst_noise

MODES = ("passive", "flip", "forge", "swap", "replay", "drop", "noise", "burst")


class Controls:
    """Thread-safe current attack mode."""

    def __init__(self, mode="passive", param=None):
        self._lock = threading.Lock()
        self._mode, self._param = "passive", None
        self.set(mode, param)

    def set(self, mode, param=None):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}")
        with self._lock:
            self._mode, self._param = mode, param

    def get(self):
        with self._lock:
            return self._mode, self._param


def console_log(direction, kind, size, info):
    arrow = ui.c(direction, "bold")
    print(f"  {arrow}  {kind:<9}{size:>5} B  {info}", flush=True)


class Proxy:
    def __init__(self, listen_port, target_host, target_port, controls=None, *,
                 mitm=False, log=console_log, names=("Kreider", "Lapke"),
                 listen_host="127.0.0.1", seed=None, cipher="pro", ecc="hamming"):
        self.listen_host, self.listen_port = listen_host, listen_port
        self.target = (target_host, target_port)
        self.controls = controls or Controls()
        self.mitm, self.log, self.names = mitm, log, names
        self.cipher, self.codec = cipher, get_codec(ecc)
        self.rng = random.Random(seed)
        self._srv, self._stop = None, threading.Event()
        self.port = None

    # ---- lifecycle --------------------------------------------------------
    def start(self):
        self._srv = socket.socket()
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind((self.listen_host, self.listen_port))
        self._srv.listen(5)
        self.port = self._srv.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return self.port

    def stop(self):
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                client, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    # ---- one connection ---------------------------------------------------
    def _handle(self, client):
        a, b = self.names
        if self.mitm:
            return self._impersonate(client)
        try:
            upstream = socket.create_connection(self.target, timeout=5)
            upstream.settimeout(None)
        except OSError:
            client.close()
            return
        threading.Thread(target=self._pump, args=(client, upstream, f"{a}→{b}"), daemon=True).start()
        threading.Thread(target=self._pump, args=(upstream, client, f"{b}→{a}"), daemon=True).start()

    def _pump(self, src, dst, label):
        try:
            while True:
                kind, payload = recv_frame(src)
                if kind == HS:
                    self.log(label, "handshake", len(payload), "forwarded (public values only)")
                    send_frame(dst, HS, payload)
                    continue
                seen = self._describe(payload)
                outgoing, action = self._act(payload)
                self.log(label, "data", len(payload), f"{seen}  →  {action}")
                for p in outgoing:
                    send_frame(dst, DATA, p)
        except (TransportError, OSError):
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)      # wakes the thread blocked on the other direction
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass

    # ---- what Almalag can see ----------------------------------------------
    def _describe(self, payload):
        """Everything an eavesdropper learns without the key."""
        try:
            frame, _ = self.codec.recover(payload)           # the ECC layer is public
            _, seq = HEADER.unpack(frame[:HEADER.size])
            return f"seq {seq}, {len(frame) - HEADER.size - 16} ciphertext bytes (unreadable)"
        except Exception:
            return "undecodable"

    # ---- what Almalag does ---------------------------------------------------
    def _act(self, payload):
        mode, param = self.controls.get()
        rng = self.rng
        if mode == "passive":
            return [payload], "forwarded unchanged"
        if mode == "flip":
            n = int(param or 1)
            bits = rng.sample(range(len(payload) * 8), n)
            return [_flip(payload, bits)], f"flipped {n} random wire bit(s)"
        if mode == "forge":
            try:
                frame, _ = self.codec.recover(payload)
            except ECCError:
                return [payload], "could not decode; forwarded unchanged"
            forged = bytearray(frame)
            forged[HEADER.size + rng.randrange(max(1, len(frame) - HEADER.size - 16))] ^= 1
            return [self.codec.protect(bytes(forged))], "edited the ciphertext and re-encoded a VALID error-correcting wrapper"
        if mode == "swap":
            return self._swap(payload, param)
        if mode == "replay":
            return [payload, payload], "delivered, then delivered a second copy"
        if mode == "drop":
            return [], "DROPPED"
        if mode == "noise":
            noisy, pos = random_noise(payload, float(param), rng)
            return [noisy], f"line noise: flipped {len(pos)} bit(s)"
        if mode == "burst":
            noisy, pos = burst_noise(payload, int(param), rng)
            return [noisy], f"burst error: flipped {len(pos)} consecutive bits"
        raise AssertionError(mode)

    def _swap(self, payload, param):
        try:
            at, old, new = (param or "").split()
            at = int(at)
            if len(old) != len(new):
                raise ValueError
        except ValueError:
            return [payload], "usage: swap <at> <old> <new>  (old and new the same length); forwarded unchanged"
        try:
            frame, _ = self.codec.recover(payload)
        except ECCError:
            return [payload], "could not decode; forwarded unchanged"
        body = frame[HEADER.size:-TAG_LEN]
        if at + len(old) > len(body):
            return [payload], "message too short for that edit; forwarded unchanged"
        delta = bytes(a ^ b for a, b in zip(old.encode(), new.encode()))
        edit = bytearray(len(frame) - TAG_LEN)             # zeros everywhere except the edited bytes
        edit[HEADER.size + at:HEADER.size + at + len(delta)] = delta
        patch = weak_tag_linear(bytes(edit))               # public, linear function of the edit
        out = bytearray(frame)
        for i, d in enumerate(delta):
            out[HEADER.size + at + i] ^= d
        for i in range(TAG_LEN):
            out[-TAG_LEN + i] ^= patch[i]
        return [self.codec.protect(bytes(out))], f"rewrote '{old}' to '{new}' and patched the checksum from public information"

    # ---- active impersonation ---------------------------------------------
    def _impersonate(self, client):
        """Pose as Lapke. Almalag answers with its own identity key; the
        initiator pinned Lapke's real key, so it must refuse."""
        a, b = self.names
        try:
            if self.cipher == "pro":
                me, stranger = generate_identity(), generate_identity().public_key()
                hs = Handshake("responder", me, stranger)
                why = "reply signed with ALMALAG's key, not Lapke's"
                hung = "Almalag's signature does not match Lapke's pinned identity"
            else:
                hs = ChaosCodeHandshake("responder", os.urandom(32), self.cipher)
                why = "reply confirmed with a GUESSED secret, not the shared one"
                hung = "Almalag could not prove it holds the shared secret"
            kind, msg1 = recv_frame(client)
            self.log(f"{a}→{b}", "handshake", len(msg1), f"Almalag intercepts and answers as {b}")
            reply = hs.process_msg1(msg1)
            send_frame(client, HS, reply)
            self.log(f"{b}→{a}", "handshake", len(reply), why)
            recv_frame(client)                   # waits, a rejecting peer simply hangs up
        except ConnectionClosed:
            self.log(f"{a}→{b}", "handshake", 0, f"{a} hung up: {hung}")
        except (TransportError, HandshakeError, OSError):
            pass
        finally:
            client.close()


def _command_loop(controls):
    print(ui.c("\n  Commands: ", "bold") + "passive | flip [n] | forge | swap <at> <old> <new> | replay | drop | noise <ber> | burst <n> | quit")
    while True:
        try:
            parts = input(ui.c("  almalag> ", "red", "bold")).split()
        except KeyboardInterrupt:
            return "quit"
        except EOFError:
            return "eof"
        if not parts:
            continue
        if parts[0] in ("quit", "exit"):
            return "quit"
        try:
            controls.set(parts[0], " ".join(parts[1:]) or None)
            ui.good(f"mode: {parts[0]} {' '.join(parts[1:])}")
        except (ValueError, IndexError):
            ui.warn("unknown command")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Man-in-the-middle test proxy")
    ap.add_argument("--listen", type=int, default=9001)
    ap.add_argument("--target", type=int, default=9000)
    ap.add_argument("--target-host", default="127.0.0.1")
    ap.add_argument("--mode", default="passive", choices=MODES)
    ap.add_argument("--param", default=None, help="BER for noise, bit-length for burst")
    ap.add_argument("--mitm", action="store_true", help="impersonate Lapke in the handshake")
    ap.add_argument("--cipher", default="pro", choices=("pro", "own", "own-weak"), help="which cipher the line carries")
    ap.add_argument("--ecc", default="hamming", choices=("hamming", "ldpc", "none"), help="line coding in use")
    a = ap.parse_args()
    ctl = Controls(a.mode, a.param)
    proxy = Proxy(a.listen, a.target_host, a.target, ctl, mitm=a.mitm, cipher=a.cipher, ecc=a.ecc)
    proxy.start()
    ui.banner("ALMALAG", f"on the line: 127.0.0.1:{a.listen}  →  {a.target_host}:{a.target}")
    if _command_loop(ctl) == "eof":          # no console attached: keep proxying
        ui.note(f"No console input; staying in '{a.mode}' mode. Ctrl-C to stop.")
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
    proxy.stop()
