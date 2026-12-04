"""
transport.py -- Message framing over a TCP stream.

TCP delivers a continuous stream of bytes with no message boundaries, so every
message is sent as:   kind (1 byte) | length (4 bytes, big-endian) | payload

kind 1 = handshake message, kind 2 = encrypted data message.

MAX_FRAME bounds how much memory and CPU an unauthenticated sender can make
the receiver spend. It is checked BEFORE any bytes of the payload are read.
"""
import struct

HS, DATA = 1, 2
MAX_FRAME = 16 * 1024
_HDR = struct.Struct(">BI")


class TransportError(Exception):
    """The byte stream is malformed. The connection must be closed."""


class ConnectionClosed(TransportError):
    """The other side closed the connection."""


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionClosed("connection closed")
        buf += chunk
    return bytes(buf)


def send_frame(sock, kind: int, payload: bytes) -> None:
    if kind not in (HS, DATA) or len(payload) > MAX_FRAME:
        raise TransportError("invalid frame")
    sock.sendall(_HDR.pack(kind, len(payload)) + payload)


def recv_frame(sock):
    kind, n = _HDR.unpack(_recv_exact(sock, _HDR.size))
    if kind not in (HS, DATA) or n > MAX_FRAME:
        raise TransportError("invalid frame header")
    return kind, _recv_exact(sock, n)
