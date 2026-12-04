"""
chat.py -- Two-party secure chat over TCP

  python chat.py keygen kreider
  python chat.py keygen lapke

  python chat.py listen  --id lapke.key   --peer kreider.pub --port 9000
  python chat.py connect --id kreider.key --peer lapke.pub   --port 9001

 cipher (chaos + coding theory) instead of the professional one

  python chat.py sharedkey ours            (once, give ours.secret to your peer safely)
  python chat.py listen  --cipher own --secret ours.secret --port 9000
  python chat.py connect --cipher own --secret ours.secret --port 9001

  --cipher  pro | own | own-weak     (own-weak = the all-homemade checksum variant)
  --ecc     hamming | ldpc | none    (line coding; Almalag must be started with the same --ecc)

Point 'connect' at Lapke's port for a direct link, or at Almalag's port to test
the line under attack. Scripted use:  --send "hello" --send "again" --wait 3
"""
import argparse
import getpass
import os
import socket
import sys
import threading
import time

import ui
from identity import create_identity, load_identity, load_public, is_encrypted
from key_exchange import HandshakeError, fingerprint
from node import Peer, MAX_PLAINTEXT
import chaoscode
from secure_channel import DecryptionError
from ecc_layer import ECCError
from transport import TransportError


def cmd_keygen(a):
    pw = getpass.getpass("Passphrase for the private key (blank = none): ") if a.passphrase else ""
    k, p = create_identity(a.name, a.dir, pw)
    ui.good(f"private key: {k}   (secret; never share)")
    ui.good(f"public key:  {p}   (give this to your peer)")
    from identity import load_public as lp
    ui.kv("fingerprint", fingerprint(lp(p)))
    if not pw:
        ui.warn("private key is NOT passphrase-protected (use --passphrase to set one)")


def cmd_sharedkey(a):
    path = os.path.join(a.dir, a.name + ".secret")
    secret = chaoscode.generate_secret()
    chaoscode.save_secret(path, secret)
    ui.good(f"shared secret: {path}   (give the SAME file to your peer; never send it over the network)")
    ui.kv("fingerprint", chaoscode.fingerprint_secret(secret))
    ui.note("Compare this fingerprint with your peer out loud to confirm you hold the same file.")


def _load(a):
    pw = os.environ.get("CHAT_PASSPHRASE", "")
    if is_encrypted(a.id) and not pw:
        pw = getpass.getpass("Passphrase: ")
    return load_identity(a.id, pw), load_public(a.peer)


def _session(a, sock, role):
    ui.kv("cipher", {"pro": "PROFESSIONAL  X25519 + Ed25519 + ChaCha20-Poly1305",
                     "own": "  chaos-seeded key + keyed MAC tag",
                     "own-weak": " (weak tag)  chaos-seeded key + LDPC-checksum tag"}[a.cipher])
    ui.kv("line coding", a.ecc)
    if a.cipher == "pro":
        if not (a.id and a.peer):
            ui.bad("the professional cipher needs --id and --peer")
            sys.exit(2)
        me, peer_pub = _load(a)
        ui.kv("my fingerprint", fingerprint(me.public_key()))
        ui.kv("expected peer fingerprint", fingerprint(peer_pub))
        ui.note("Confirm the expected peer fingerprint with your peer out-of-band. "
                "The handshake only succeeds with the holder of that key.")
        peer = Peer(sock, role, me, peer_pub, suite="pro", ecc=a.ecc)
    else:
        if not a.secret:
            ui.bad(" cipher needs --secret <file> (create one with: python chat.py sharedkey ours)")
            sys.exit(2)
        secret = chaoscode.load_secret(a.secret)
        ui.kv("shared-secret fingerprint", chaoscode.fingerprint_secret(secret))
        ui.note("Both sides must show the same fingerprint. The handshake only succeeds with the holder of the secret.")
        peer = Peer(sock, role, suite=a.cipher, ecc=a.ecc, secret=secret)
    try:
        peer.handshake()
    except (HandshakeError, TransportError, OSError):
        ui.bad("Handshake failed: the peer could not prove it holds the expected key or secret.")
        sys.exit(2)
    ui.good("Secure session established. Messages are encrypted, authenticated and error-corrected.")
    return peer


def _reader(peer, peer_name, done):
    while True:
        try:
            pt, st = peer.recv()
        except (DecryptionError, ECCError):
            ui.warn("A message was rejected (damaged beyond repair, replayed, or tampered with). It was NOT delivered.")
            continue
        except (TransportError, OSError):
            ui.note("Connection closed.")
            done.set()
            return
        if st["missing_before"]:
            ui.warn(f"{st['missing_before']} message(s) missing before this one.")
        extra = f"  ({st.get('ecc', 'line code')} repaired {st['corrected_blocks']} block(s))" if st["corrected_blocks"] else ""
        print(f"\r  {ui.c(peer_name + '>', 'cyan', 'bold')} {pt.decode('utf-8', 'replace')}{extra}", flush=True)


def _talk(a, peer):
    done = threading.Event()
    threading.Thread(target=_reader, args=(peer, a.peer_name, done), daemon=True).start()
    try:
        if a.send:
            for m in a.send:
                peer.send(m.encode())
                print(f"  {ui.c(a.name + '>', 'green', 'bold')} {m}")
                time.sleep(a.delay)
            done.wait(a.wait)
        else:
            ui.note(f"Type a message and press Enter (max {MAX_PLAINTEXT} bytes). Ctrl-D to quit.")
            while not done.is_set():
                try:
                    line = input()
                except EOFError:
                    break
                if line.strip():
                    try:
                        peer.send(line.encode())
                    except ValueError as e:
                        ui.warn(str(e))
    except (KeyboardInterrupt, OSError):
        pass
    finally:
        try:
            peer.sock.close()
        except OSError:
            pass


def cmd_listen(a):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.host, a.port))
    srv.listen(1)
    ui.banner(f"{a.name.upper()} — listening", f"{a.host}:{a.port}")
    conn, addr = srv.accept()
    srv.close()
    _talk(a, _session(a, conn, "responder"))


def cmd_connect(a):
    ui.banner(f"{a.name.upper()} — connecting", f"{a.host}:{a.port}")
    sock = socket.create_connection((a.host, a.port), timeout=10)
    sock.settimeout(None)
    _talk(a, _session(a, sock, "initiator"))


def main():
    ap = argparse.ArgumentParser(description="Secure two-party chat")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sk = sub.add_parser("sharedkey"); sk.add_argument("name"); sk.add_argument("--dir", default=".")
    k = sub.add_parser("keygen"); k.add_argument("name"); k.add_argument("--dir", default=".")
    k.add_argument("--passphrase", action="store_true", help="protect the private key with a passphrase")
    for name in ("listen", "connect"):
        s = sub.add_parser(name)
        s.add_argument("--cipher", default="pro", choices=("pro", "own", "own-weak"))
        s.add_argument("--ecc", default="hamming", choices=("hamming", "ldpc", "none"))
        s.add_argument("--secret", help="shared secret file (own ciphers)")
        s.add_argument("--id", help="your private key file (.key), professional cipher")
        s.add_argument("--peer", help="your peer's public key file (.pub), professional cipher")
        s.add_argument("--port", type=int, required=True)
        s.add_argument("--host", default="127.0.0.1")
        s.add_argument("--name", default="me")
        s.add_argument("--peer-name", default="peer")
        s.add_argument("--send", action="append", help="send this message (repeatable); non-interactive")
        s.add_argument("--delay", type=float, default=0.3)
        s.add_argument("--wait", type=float, default=2.0)
    a = ap.parse_args()
    {"keygen": cmd_keygen, "sharedkey": cmd_sharedkey, "listen": cmd_listen, "connect": cmd_connect}[a.cmd](a)


if __name__ == "__main__":
    main()
