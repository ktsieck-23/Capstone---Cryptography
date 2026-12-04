"""
identity.py -- Long-term identity keys on disk.

keygen creates two files:
    NAME.key   PRIVATE key (PEM). Keep secret. Optionally passphrase-encrypted.
    NAME.pub   PUBLIC key as hex. Give this to your peer, and verify the
               fingerprint with them through a channel you trust.

Files are never overwritten, and the private key is created readable by the
owner only (on systems that support POSIX permissions).
"""
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def create_identity(name: str, directory: str = ".", passphrase: str = ""):
    """Write NAME.key / NAME.pub. Returns (private_path, public_path)."""
    priv = Ed25519PrivateKey.generate()
    enc = (serialization.BestAvailableEncryption(passphrase.encode())
           if passphrase else serialization.NoEncryption())
    pem = priv.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8, enc)
    kpath, ppath = os.path.join(directory, name + ".key"), os.path.join(directory, name + ".pub")
    fd = os.open(kpath, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # fails if it exists
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    with open(ppath, "x", encoding="utf-8") as f:
        f.write(raw.hex() + "\n")
    return kpath, ppath


def load_identity(path: str, passphrase: str = "") -> Ed25519PrivateKey:
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), passphrase.encode() if passphrase else None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("not an Ed25519 key")
    return key


def is_encrypted(path: str) -> bool:
    with open(path, "rb") as f:
        return b"ENCRYPTED" in f.read()


def load_public(path: str) -> Ed25519PublicKey:
    with open(path, encoding="utf-8") as f:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(f.read().strip()))
