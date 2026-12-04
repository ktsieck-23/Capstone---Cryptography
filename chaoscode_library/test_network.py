import os, tempfile, unittest
from harness import Rig
from identity import create_identity, load_identity, load_public
from key_exchange import HandshakeError, generate_identity, fingerprint
from node import Peer, MAX_PLAINTEXT
from transport import send_frame, recv_frame, TransportError, MAX_FRAME, HS
import socket


def texts(rig):
    return [r[1].decode() for r in rig.lapke_results if r[0] == "delivered"]


def rejected(rig):
    return [r for r in rig.lapke_results if r[0] == "rejected"]


class NetworkTests(unittest.TestCase):
    def test_honest_conversation_through_passive_almalag(self):
        r = Rig(); self.assertIsNone(r.connect_kreider())
        r.send("hello lapke"); r.send("second message")
        r.finish()
        self.assertEqual(texts(r), ["hello lapke", "second message"])
        self.assertEqual(rejected(r), [])

    def test_almalag_sees_only_metadata(self):
        r = Rig(); r.connect_kreider(); r.send("top secret plan"); r.finish()
        logged = " ".join(str(e[3]) for e in r.events)
        self.assertIn("ciphertext bytes (unreadable)", logged)
        self.assertNotIn("top secret", logged)

    def test_single_wire_bit_flip_is_silently_repaired(self):
        r = Rig(); r.connect_kreider()
        r.send("one bit off", "flip"); r.finish()
        self.assertEqual(texts(r), ["one bit off"])
        self.assertEqual(r.lapke_results[0][2]["corrected_blocks"], 1)

    def test_tampering_rejected_and_session_survives(self):
        r = Rig(); r.connect_kreider()
        r.send("tampered", "forge")
        r.send("genuine", "passive")
        r.finish()
        self.assertEqual(len(rejected(r)), 1)
        self.assertEqual(texts(r), ["genuine"])

    def test_many_flipped_bits_never_deliver_corrupted_text(self):
        r = Rig(seed=5); r.connect_kreider()
        for i in range(4):
            r.send(f"message {i}", "flip", 40)
        r.finish()
        for t in texts(r):
            self.assertRegex(t, r"^message \d$")
        self.assertGreater(len(rejected(r)), 0)

    def test_forged_with_valid_error_correcting_wrapper_rejected(self):
        r = Rig(); r.connect_kreider(); r.send("pay 100", "forge"); r.finish()
        self.assertEqual(texts(r), [])
        self.assertEqual(len(rejected(r)), 1)

    def test_replay_delivers_once(self):
        r = Rig(); r.connect_kreider(); r.send("pay once", "replay"); r.finish()
        self.assertEqual(texts(r), ["pay once"])
        self.assertEqual(len(rejected(r)), 1)

    def test_drop_is_visible_as_a_gap(self):
        r = Rig(); r.connect_kreider()
        r.send("one", "passive"); r.send("two", "drop"); r.send("three", "passive")
        r.finish()
        self.assertEqual(texts(r), ["one", "three"])
        gaps = [x[2]["missing_before"] for x in r.lapke_results if x[0] == "delivered"]
        self.assertEqual(gaps, [0, 1])

    def test_burst_noise_repaired_by_error_correction(self):
        r = Rig(); r.connect_kreider()
        r.send("status nominal", "burst", 30); r.finish()
        self.assertEqual(texts(r), ["status nominal"])
        self.assertGreater(r.lapke_results[0][2]["corrected_blocks"], 0)

    def test_heavy_noise_is_caught_not_delivered_corrupted(self):
        r = Rig(seed=3); r.connect_kreider()
        for i in range(5):
            r.send(f"message {i}", "noise", 0.05)
        r.finish()
        for t in texts(r):                         # anything delivered must be exact
            self.assertRegex(t, r"^message \d$")
        self.assertGreater(len(rejected(r)), 0)

    def test_mitm_impersonation_fails_handshake(self):
        r = Rig(mitm=True)
        err = r.connect_kreider()
        self.assertIsInstance(err, (HandshakeError, TransportError, OSError))
        r.finish()
        self.assertEqual(r.lapke_results, [])

    def test_wrong_pinned_key_fails(self):
        r = Rig(kreider_pins=generate_identity().public_key())
        self.assertIsNotNone(r.connect_kreider())
        r.finish()

    def test_oversize_frame_header_rejected_before_reading_payload(self):
        a, b = socket.socketpair()
        a.sendall(bytes([2]) + (MAX_FRAME + 1).to_bytes(4, "big"))
        with self.assertRaises(TransportError):
            recv_frame(b)
        a.close(); b.close()

    def test_unknown_frame_kind_rejected(self):
        a, b = socket.socketpair()
        a.sendall(bytes([9]) + (4).to_bytes(4, "big") + b"abcd")
        with self.assertRaises(TransportError):
            recv_frame(b)
        a.close(); b.close()

    def test_frames_survive_arbitrary_tcp_chunking(self):
        a, b = socket.socketpair()
        data = bytes([2]) + (5).to_bytes(4, "big") + b"hello"
        for i in range(len(data)):
            a.sendall(data[i:i + 1])
        self.assertEqual(recv_frame(b), (2, b"hello"))
        a.close(); b.close()

    def test_message_length_limit(self):
        a, b = socket.socketpair()
        p = Peer(a, "initiator", generate_identity(), generate_identity().public_key())
        with self.assertRaises(ValueError):
            p.send(b"x" * (MAX_PLAINTEXT + 1))
        a.close(); b.close()


class IdentityTests(unittest.TestCase):
    def test_keys_round_trip_and_never_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            k, p = create_identity("kreider", d)
            self.assertEqual(fingerprint(load_identity(k).public_key()), fingerprint(load_public(p)))
            with self.assertRaises(FileExistsError):
                create_identity("kreider", d)

    def test_passphrase_protects_private_key(self):
        with tempfile.TemporaryDirectory() as d:
            k, p = create_identity("lapke", d, "correct horse")
            self.assertEqual(fingerprint(load_identity(k, "correct horse").public_key()),
                             fingerprint(load_public(p)))
            with self.assertRaises(Exception):
                load_identity(k, "wrong")
            with self.assertRaises(Exception):
                load_identity(k)

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_private_key_is_owner_only(self):
        with tempfile.TemporaryDirectory() as d:
            k, _ = create_identity("carol", d)
            self.assertEqual(os.stat(k).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
