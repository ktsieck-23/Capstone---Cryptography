import socket
import struct
import threading
import time
import unittest

import chaoscode as cc
import wire
from compare_suites import ATTACKS, ORDER, ORIGINAL, iteration_improve, iteration1, PRO
from almalag import Proxy, Controls
from ecc_layer import ECCError
from key_exchange import HandshakeError, generate_identity
from node import Peer
from secure_channel import DecryptionError, HEADER

SECRET = cc.generate_secret()


def chans(variant, secret=SECRET):
    a = cc.ChaosCodeHandshake("initiator", secret, variant)
    b = cc.ChaosCodeHandshake("responder", secret, variant)
    b.process_msg3(a.process_msg2(b.process_msg1(a.start())))
    return a.channel(), b.channel()


class ChannelTests(unittest.TestCase):
    def test_round_trip_both_directions_both_variants(self):
        for v in (cc.LAYERED, cc.WEAK):
            A, B = chans(v)
            self.assertEqual(B.decrypt(A.encrypt(b"hello lapke")), b"hello lapke")
            self.assertEqual(A.decrypt(B.encrypt(b"hello kreider")), b"hello kreider")

    def test_ciphertext_does_not_contain_the_plaintext(self):
        A, _ = chans(cc.LAYERED)
        self.assertNotIn(b"hello lapke", A.encrypt(b"hello lapke"))

    def test_two_directions_never_share_a_keystream(self):
        A, B = chans(cc.LAYERED)
        fa, fb = A.encrypt(b"same text!!"), B.encrypt(b"same text!!")
        self.assertNotEqual(fa[9:-16], fb[9:-16])

    def test_new_session_has_new_keys(self):
        A1, _ = chans(cc.LAYERED)
        A2, _ = chans(cc.LAYERED)
        self.assertNotEqual(A1.encrypt(b"x" * 20)[9:-16], A2.encrypt(b"x" * 20)[9:-16])

    def test_replay_rejected(self):
        for v in (cc.LAYERED, cc.WEAK):
            A, B = chans(v)
            f = A.encrypt(b"once")
            B.decrypt(f)
            with self.assertRaises(DecryptionError):
                B.decrypt(f)

    def test_deletion_is_visible(self):
        A, B = chans(cc.LAYERED)
        A.encrypt(b"one")
        f2 = A.encrypt(b"two")
        B.decrypt(f2)
        self.assertEqual(B.last_received_seq, 2)          # a jump from 0 to 2 means one was lost

    def test_any_single_bit_change_is_rejected_by_the_mac_variant(self):
        A, B = chans(cc.LAYERED)
        f = A.encrypt(b"important message")
        for i in range(len(f) * 8):
            bad = bytearray(f)
            bad[i // 8] ^= 1 << (i % 8)
            with self.assertRaises(DecryptionError):
                B.decrypt(bytes(bad))

    def test_huge_sequence_number_is_rejected_not_a_crash(self):
        """Regression: a noise-flipped header once overflowed the 8-byte counter."""
        for v in (cc.LAYERED, cc.WEAK):
            A, B = chans(v)
            f = bytearray(A.encrypt(b"hi"))
            f[1:9] = struct.pack(">Q", 2**64 - 1)
            with self.assertRaises(DecryptionError):
                B.decrypt(bytes(f))

    def test_short_frames_rejected(self):
        _, B = chans(cc.LAYERED)
        for n in (0, 5, 24):
            with self.assertRaises(DecryptionError):
                B.decrypt(b"\x01" * n)


class WeakTagTests(unittest.TestCase):
    """These document a FLAW on purpose: the all-homemade checksum is forgeable."""

    def test_weak_tag_is_linear(self):
        a, b = b"A" * 40, b"\x13\x37" * 20
        x = bytes(p ^ q for p, q in zip(a, b))
        self.assertEqual(cc.weak_tag_linear(x),
                         bytes(p ^ q for p, q in zip(cc.weak_tag_linear(a), cc.weak_tag_linear(b))))

    def test_targeted_rewrite_is_accepted_by_weak_and_rejected_by_mac(self):
        from compare_suites import rewrite
        for v, accepted in ((cc.WEAK, True), (cc.LAYERED, False)):
            A, B = chans(v)
            forged = rewrite(v, A.encrypt(b"PAY 100 TO LAPKE"), 4, b"100", b"900")
            if accepted:
                self.assertEqual(B.decrypt(forged), b"PAY 900 TO LAPKE")
            else:
                with self.assertRaises(DecryptionError):
                    B.decrypt(forged)


class HandshakeTests(unittest.TestCase):
    def test_wrong_secret_fails_confirmation(self):
        a = cc.ChaosCodeHandshake("initiator", SECRET)
        b = cc.ChaosCodeHandshake("responder", cc.generate_secret())
        with self.assertRaises(HandshakeError):
            a.process_msg2(b.process_msg1(a.start()))

    def test_forged_third_message_fails(self):
        a = cc.ChaosCodeHandshake("initiator", SECRET)
        b = cc.ChaosCodeHandshake("responder", SECRET)
        a.process_msg2(b.process_msg1(a.start()))
        with self.assertRaises(HandshakeError):
            b.process_msg3(b"\x00" * 16)

    def test_channel_before_completion_is_refused(self):
        with self.assertRaises(HandshakeError):
            cc.ChaosCodeHandshake("initiator", SECRET).channel()

    def test_chaos_really_feeds_the_key(self):
        """Changing the chaos warm-up changes the derived keys (chaos is part of the key schedule)."""
        ni, nr = b"i" * 16, b"r" * 16
        k1 = cc.derive_session(SECRET, ni, nr)
        old = cc.WARMUP
        try:
            cc.WARMUP = old + 1
            k2 = cc.derive_session(SECRET, ni, nr)
        finally:
            cc.WARMUP = old
        self.assertNotEqual(k1["enc"], k2["enc"])

    def test_secret_file_round_trip_and_permissions(self):
        import os, tempfile
        d = tempfile.mkdtemp()
        p = os.path.join(d, "t.secret")
        cc.save_secret(p, SECRET)
        self.assertEqual(cc.load_secret(p), SECRET)
        if os.name != "nt":
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):          # never silently overwrite a secret
            cc.save_secret(p, SECRET)


class CodecTests(unittest.TestCase):
    def test_round_trip_and_single_error_repair(self):
        frame = bytes(range(60))
        for name in ("hamming", "ldpc"):
            codec = wire.get_codec(name)
            w = bytearray(codec.protect(frame))
            w[3] ^= 0x10
            got, st = codec.recover(bytes(w))
            self.assertEqual(got, frame, name)
            self.assertGreaterEqual(st["corrected_blocks"], 1)

    def test_none_codec_is_transparent(self):
        c = wire.get_codec("none")
        self.assertEqual(c.recover(c.protect(b"abc"))[0], b"abc")

    def test_unknown_codec(self):
        with self.assertRaises(ValueError):
            wire.get_codec("turbo")

    def test_ldpc_rejects_truncated_wire(self):
        with self.assertRaises(ECCError):
            wire.get_codec("ldpc").recover(b"\x00" * 10)


class AttackMatrixTests(unittest.TestCase):
    """The comparison table in compare_suites.py, pinned so it cannot drift."""

    EXPECT = {
        "Known-plaintext: read the whole chat": (True, False, False, False),
        "Flip a ciphertext bit": (True, False, False, False),
        "Rewrite 'PAY 100' to 'PAY 900'": (True, True, False, False),
        "Replay a message": (True, False, False, False),
        "Delete a message": (True, False, False, False),
        "Restart session, same secret": (True, False, False, False),
    }

    def test_matrix(self):
        for name, fn in ATTACKS:
            got = tuple(fn(k)[0] for k in ORDER)
            self.assertEqual(got, self.EXPECT[name], name)


class LiveProxyTests(unittest.TestCase):
    """Real sockets: the same Almalag attacks against each cipher."""

    def run_case(self, suite, ecc, mode, param=None):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        px = Proxy(0, "127.0.0.1", srv.getsockname()[1], Controls(mode, param), cipher=suite, ecc=ecc,
                   log=lambda *e: None, seed=3)
        px.start()
        ia, ib = generate_identity(), generate_identity()
        got = []

        def lapke():
            try:
                c, _ = srv.accept()
                p = Peer(c, "responder", ib, ia.public_key(), suite=suite, ecc=ecc, secret=SECRET)
                p.handshake()
                c.settimeout(2)
                while True:
                    try:
                        got.append(p.recv()[0])
                    except (DecryptionError, ECCError):
                        got.append(None)
            except Exception:
                pass

        t = threading.Thread(target=lapke, daemon=True)
        t.start()
        s = socket.create_connection(("127.0.0.1", px.port))
        k = Peer(s, "initiator", ia, ib.public_key(), suite=suite, ecc=ecc, secret=SECRET)
        k.handshake(timeout=3)
        k.send(b"PAY 100 TO LAPKE")
        time.sleep(0.4)
        s.close()
        t.join(4)
        px.stop()
        srv.close()
        return got[0] if got else "none"

    def test_swap_succeeds_only_against_the_weak_tag(self):
        for ecc in ("hamming", "ldpc"):
            self.assertEqual(self.run_case(cc.WEAK, ecc, "swap", "4 100 900"), b"PAY 900 TO LAPKE")
            self.assertIsNone(self.run_case(cc.LAYERED, ecc, "swap", "4 100 900"))
            self.assertIsNone(self.run_case("pro", ecc, "swap", "4 100 900"))

    def test_clean_line_and_single_flip_for_every_cipher(self):
        for suite in ("pro", cc.LAYERED, cc.WEAK):
            self.assertEqual(self.run_case(suite, "hamming", "passive"), b"PAY 100 TO LAPKE")
            self.assertEqual(self.run_case(suite, "ldpc", "flip", "1"), b"PAY 100 TO LAPKE")

    def test_impersonation_fails_for_every_cipher(self):
        for suite in ("pro", cc.LAYERED, cc.WEAK):
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            px = Proxy(0, "127.0.0.1", srv.getsockname()[1], mitm=True, cipher=suite, log=lambda *e: None)
            px.start()
            ia, ib = generate_identity(), generate_identity()
            s = socket.create_connection(("127.0.0.1", px.port))
            k = Peer(s, "initiator", ia, ib.public_key(), suite=suite, secret=SECRET)
            with self.assertRaises((HandshakeError, OSError)):
                k.handshake(timeout=3)
            px.stop()
            srv.close()


if __name__ == "__main__":
    unittest.main()
