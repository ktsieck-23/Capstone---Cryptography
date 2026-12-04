"""harness.py -- Run Kreider, Almalag and Lapke together over real localhost sockets."""
import socket
import threading
import time

from node import Peer
from almalag import Proxy, Controls
from key_exchange import generate_identity, HandshakeError
from secure_channel import DecryptionError
from ecc_layer import ECCError
from transport import TransportError


class Rig:
    """Lapke listens; Almalag sits in front of that listener; Kreider connects to Almalag."""

    def __init__(self, mitm=False, seed=1, kreider_pins=None):
        self.kreider_id, self.lapke_id = generate_identity(), generate_identity()
        self.kreider_pins = kreider_pins or self.lapke_id.public_key()
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.controls = Controls()
        self.events = []                          # Almalag's log
        self.proxy = Proxy(0, "127.0.0.1", self.srv.getsockname()[1], self.controls,
                           mitm=mitm, seed=seed,
                           log=lambda *e: self.events.append(e))
        self.proxy.start()
        self.lapke_results = []                     # what Lapke experienced
        self.lapke_error = None
        self.kreider = None
        self._accepted = threading.Event()
        self._lapke_thread = threading.Thread(target=self._lapke, daemon=True)
        self._lapke_thread.start()

    def _lapke(self):
        try:
            conn, _ = self.srv.accept()
            self._accepted.set()
            peer = Peer(conn, "responder", self.lapke_id, self.kreider_id.public_key())
            peer.handshake()
            self.lapke_peer = peer
            conn.settimeout(3.0)
            while True:
                try:
                    pt, st = peer.recv()
                    self.lapke_results.append(("delivered", pt, st))
                except (DecryptionError, ECCError) as e:
                    self.lapke_results.append(("rejected", type(e).__name__, None))
        except (HandshakeError, TransportError, OSError) as e:
            self.lapke_error = e

    def connect_kreider(self):
        """Returns None on success, or the handshake exception."""
        sock = socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5)
        sock.settimeout(None)
        self.kreider = Peer(sock, "initiator", self.kreider_id, self.kreider_pins)
        try:
            self.kreider.handshake(timeout=3.0)
        except (HandshakeError, TransportError, OSError) as e:
            return e
        return None

    def send(self, text, mode=None, param=None, settle=0.15):
        if mode:
            self.controls.set(mode, param)
        self.kreider.send(text.encode() if isinstance(text, str) else text)
        time.sleep(settle)

    def finish(self):
        """Close Kreider's side and wait for Lapke to finish reading."""
        try:
            if self.kreider:
                self.kreider.sock.close()
        except OSError:
            pass
        if not self._accepted.is_set():             # nobody connected: wake Lapke's accept()
            try:
                socket.create_connection(self.srv.getsockname(), timeout=1).close()
            except OSError:
                pass
        self._lapke_thread.join(timeout=6)
        self.proxy.stop()
        self.srv.close()
        return self
