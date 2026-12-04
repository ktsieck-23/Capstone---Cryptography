"""pretty_tests.py - Run every test and make it readable and understandable for da demo

    python pretty_tests.py
"""
import importlib, sys, time, traceback, unittest
import ui

SUITES = [
    ("test_secure_channel", "Encrypted channel (ChaCha20-Poly1305)"),
    ("test_key_exchange", "Authenticated key exchange (X25519 + Ed25519 + HKDF)"),
    ("test_ecc_layer", "Error-correction layer (block Hamming + interleaving)"),
    ("test_ldpc", "LDPC code + soft-decision decoding"),
    ("test_chaos_layer", "Hardened chaos layer (fixed-point, keyed output)"),
    ("test_signed_channel", "Message signatures (public/private key verification)"),
    ("test_sanity", "Statistical sanity checks"),
    ("test_hardened_link", "Full hardened stack, end to end"),
    ("test_network", "Network: identities, framing, live attacks over TCP"),
    ("test_chaoscode", "YOUR cipher: chaos-seeded key, tamper checks, attacks vs professional"),
    ("test_mceliece", "Code-based cryptography (toy McEliece + attacks)"),
    ("test_attacks", "Attacks on the chaos design"),
    ("test_chaos_cipher", "Chaos stream cipher + known-plaintext break"),
    ("test_project", "Original chaos + Hamming project"),
]


WORDS = {"aead": "AEAD", "ecc": "ECC", "msg2": "message 2", "msg3": "message 3",
         "r4": "r=4", "r": "r", "ldpc": "LDPC", "nist": "NIST", "xor": "XOR",
         "isd": "ISD", "mceliece": "McEliece", "gf2": "GF(2)", "rref": "RREF"}


class Result(unittest.TestResult):
    def addSuccess(self, test):
        super().addSuccess(test)
        ui.good(_name(test))

    def addFailure(self, test, err):
        super().addFailure(test, err)
        ui.bad(_name(test) + ui.c("  <- FAILED", "red"))
        print(ui.c("".join(traceback.format_exception_only(err[0], err[1])).rstrip(), "dim"))

    def addError(self, test, err):
        super().addError(test, err)
        ui.bad(_name(test) + ui.c("  <- ERROR", "red"))
        print(ui.c("".join(traceback.format_exception_only(err[0], err[1])).rstrip(), "dim"))


def _name(test):
    n = test._testMethodName
    n = n[5:] if n.startswith("test_") else n
    words = [WORDS.get(w, w) for w in n.split("_")]
    n = " ".join(words)
    return n if words[0] in WORDS.values() else n[:1].upper() + n[1:]


def main():
    ui.banner("TEST REPORT", "each check names the behaviour it proves")
    rows, failed = [], 0
    for mod, title in SUITES:
        try:
            suite = unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(mod))
        except ImportError:
            continue
        print("\n  " + ui.c(title, "bold", "cyan"))
        res, t0 = Result(), time.perf_counter()
        suite.run(res)
        bad = len(res.failures) + len(res.errors)
        failed += bad
        rows.append([title, f"{res.testsRun - bad}/{res.testsRun}",
                     ui.c("PASS", "green", "bold") if not bad else ui.c("FAIL", "red", "bold"),
                     f"{(time.perf_counter() - t0) * 1000:.0f} ms"])
    print()
    ui.table(["Component", "Passed", "Status", "Time"], rows)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
