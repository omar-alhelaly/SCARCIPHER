"""SCARCIPHER - RSA tests: key generation, PKCS#1 v1.5, OAEP, signatures.

The keys here are small (512 and 1024 bits) so the suite stays fast. The
maths is the same at 2048 bits; the padding is what the tests are really
about, because that is where textbook RSA breaks.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import scarcipher as sc  # noqa: E402

KEY = None


def setUpModule():
    global KEY
    KEY = sc.rsa_keygen(512)


def run(*a):
    return subprocess.run([sys.executable,
                           os.path.join(HERE, "scarcipher.py"), *a],
                          capture_output=True, text=True)


def write_key(key, private=True):
    path = os.path.join(tempfile.mkdtemp(), "key.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(sc.rsa_key_json(key, private=private))
    return path


class TestKeygen(unittest.TestCase):
    def test_the_parts_fit_together(self):
        n = int(KEY["n"], 16)
        e = int(KEY["e"], 16)
        d = int(KEY["d"], 16)
        p = int(KEY["p"], 16)
        q = int(KEY["q"], 16)
        self.assertEqual(n, p * q)
        lam = (p - 1) * (q - 1) // sc._gcd(p - 1, q - 1)
        self.assertEqual((e * d) % lam, 1)
        self.assertEqual(n.bit_length(), 512)

    def test_crt_values(self):
        p = int(KEY["p"], 16)
        q = int(KEY["q"], 16)
        d = int(KEY["d"], 16)
        self.assertEqual(int(KEY["dp"], 16), d % (p - 1))
        self.assertEqual(int(KEY["dq"], 16), d % (q - 1))
        self.assertEqual((int(KEY["qinv"], 16) * q) % p, 1)

    def test_too_small_is_refused(self):
        with self.assertRaises(ValueError):
            sc.rsa_keygen(256)

    def test_odd_bits_refused(self):
        with self.assertRaises(ValueError):
            sc.rsa_keygen(513)

    def test_public_half_has_no_private_parts(self):
        pub = sc.rsa_public_of(KEY)
        self.assertNotIn("d", pub)
        self.assertEqual(pub["n"], KEY["n"])


class TestKeyFiles(unittest.TestCase):
    def test_round_trip(self):
        path = write_key(KEY)
        loaded = sc.load_rsa_key(path)
        self.assertTrue(loaded["_private"])
        self.assertEqual(loaded["_n"], KEY["_n"])
        self.assertEqual(loaded["_bits"], 512)

    def test_public_file_loads_as_public(self):
        path = write_key(KEY, private=False)
        loaded = sc.load_rsa_key(path)
        self.assertFalse(loaded["_private"])

    def test_missing_file_is_a_clear_error(self):
        with self.assertRaises(ValueError) as ctx:
            sc.load_rsa_key("/nonexistent/key.json")
        self.assertIn("cannot read", str(ctx.exception))

    def test_corrupt_key_is_caught(self):
        bad = dict(KEY)
        bad["p"] = "%x" % (int(KEY["p"], 16) + 2)
        path = write_key(bad)
        with self.assertRaises(ValueError) as ctx:
            sc.load_rsa_key(path)
        self.assertIn("p*q", str(ctx.exception))

    def test_not_json(self):
        path = os.path.join(tempfile.mkdtemp(), "x.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("hello")
        with self.assertRaises(ValueError):
            sc.load_rsa_key(path)


class TestEncryption(unittest.TestCase):
    def test_pkcs1_round_trip(self):
        for msg in (b"a", b"meet me at midnight", b"x" * 40):
            ct, info = sc.rsa_encrypt(KEY, msg)
            self.assertEqual(len(ct), 64)
            self.assertEqual(sc.rsa_decrypt(KEY, ct), msg)
            self.assertGreater(info["squarings"], 0)

    def test_oaep_round_trip(self):
        key = sc.rsa_keygen(1024)
        ct, _ = sc.rsa_encrypt(key, b"oaep message", "oaep")
        self.assertEqual(sc.rsa_decrypt(key, ct, "oaep"), b"oaep message")

    def test_raw_round_trip(self):
        ct, _ = sc.rsa_encrypt(KEY, b"raw", "raw")
        self.assertEqual(sc.rsa_decrypt(KEY, ct, "raw"), b"raw")

    def test_oaep_needs_a_bigger_key(self):
        with self.assertRaises(ValueError) as ctx:
            sc.rsa_encrypt(KEY, b"x", "oaep")
        self.assertIn("too small", str(ctx.exception))

    def test_message_too_long(self):
        with self.assertRaises(ValueError):
            sc.rsa_encrypt(KEY, b"x" * 60)

    def test_wrong_ciphertext_length(self):
        with self.assertRaises(ValueError):
            sc.rsa_decrypt(KEY, b"\x01" * 10)

    def test_public_key_cannot_decrypt(self):
        pub = sc._normalize_key(sc.rsa_public_of(KEY))
        ct, _ = sc.rsa_encrypt(KEY, b"secret")
        with self.assertRaises(ValueError):
            sc.rsa_decrypt(pub, ct)

    def test_wrong_key_does_not_give_the_message(self):
        other = sc.rsa_keygen(512)
        ct, _ = sc.rsa_encrypt(KEY, b"secret")
        with self.assertRaises(ValueError):
            sc.rsa_decrypt(other, ct)

    def test_tampered_ciphertext_is_rejected(self):
        ct, _ = sc.rsa_encrypt(KEY, b"secret")
        broken = bytes([ct[0] ^ 0x01]) + ct[1:]
        with self.assertRaises(ValueError):
            sc.rsa_decrypt(KEY, broken)


class TestSignatures(unittest.TestCase):
    def test_verify_and_tamper(self):
        sig = sc.rsa_sign(KEY, b"release v1")
        self.assertTrue(sc.rsa_verify(KEY, b"release v1", sig))
        self.assertFalse(sc.rsa_verify(KEY, b"release v2", sig))

    def test_signature_length(self):
        sig = sc.rsa_sign(KEY, b"m")
        self.assertEqual(len(sig), 64)
        with self.assertRaises(ValueError):
            sc.rsa_verify(KEY, b"m", sig[:-1])

    def test_public_key_cannot_sign(self):
        pub = sc._normalize_key(sc.rsa_public_of(KEY))
        with self.assertRaises(ValueError):
            sc.rsa_sign(pub, b"m")

    def test_other_key_does_not_verify(self):
        other = sc.rsa_keygen(512)
        sig = sc.rsa_sign(KEY, b"m")
        self.assertFalse(sc.rsa_verify(other, b"m", sig))

    def test_sha1_and_md5_hashes_work(self):
        for name in ("sha1", "md5"):
            sig = sc.rsa_sign(KEY, b"m", name)
            self.assertTrue(sc.rsa_verify(KEY, b"m", sig, name))


class TestRsaTrace(unittest.TestCase):
    def test_encrypt_trace(self):
        path = write_key(KEY)
        res = sc.run_job("encrypt", {"algo": "rsa", "input_text": "hi",
                                     "key_file": path, "explain": True,
                                     "out_format": "hex"})
        titles = [s.title for s in res["_steps"]]
        self.assertIn("Read the public key", titles)
        self.assertTrue(any(t.startswith("Compute c = m^e mod n")
                            for t in titles))
        # the last box shows the output, cut to the box width
        self.assertIn(res["result"][:40], res["_steps"][-1].vout)

    def test_decrypt_trace_uses_the_crt(self):
        path = write_key(KEY)
        ct, _ = sc.rsa_encrypt(KEY, b"trace me")
        res = sc.run_job("decrypt", {"algo": "rsa", "input_text": ct.hex(),
                                     "in_format": "hex", "key_file": path,
                                     "explain": True})
        titles = [s.title for s in res["_steps"]]
        self.assertTrue(any("CRT" in t for t in titles))
        self.assertEqual(res["result"], "trace me")


class TestRsaCli(unittest.TestCase):
    def test_keygen_and_round_trip(self):
        folder = tempfile.mkdtemp()
        key = os.path.join(folder, "key.json")
        r = run("rsa-keygen", "--bits", "512", "-o", key, "--no-color")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(key))
        mode = os.stat(key).st_mode & 0o777
        self.assertEqual(mode, 0o600)
        r = run("encrypt", "--algo", "rsa", "--key-file", key,
                "--out-format", "base64", "--json", "hello rsa")
        self.assertEqual(r.returncode, 0, r.stderr)
        ct = json.loads(r.stdout)["result"]
        r = run("decrypt", "--algo", "rsa", "--key-file", key,
                "--in-format", "base64", "--json", ct)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["result"], "hello rsa")

    def test_sign_and_verify_exit_codes(self):
        key = os.path.join(tempfile.mkdtemp(), "key.json")
        run("rsa-keygen", "--bits", "512", "-o", key, "--no-color")
        r = run("sign", "--key-file", key, "--json", "release")
        self.assertEqual(r.returncode, 0, r.stderr)
        sig = json.loads(r.stdout)["result"]
        r = run("verify", "--key-file", key, "--sig", sig, "--no-color",
                "release")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("VALID", r.stdout)
        r = run("verify", "--key-file", key, "--sig", sig, "--no-color",
                "tampered")
        self.assertEqual(r.returncode, 1)

    def test_missing_key_file_is_an_error(self):
        r = run("encrypt", "--algo", "rsa", "--no-color", "hi")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--key-file", r.stdout + r.stderr)

    def test_rsa_html_report(self):
        key = os.path.join(tempfile.mkdtemp(), "key.json")
        run("rsa-keygen", "--bits", "512", "-o", key, "--no-color")
        page = os.path.join(tempfile.mkdtemp(), "rsa.html")
        r = run("encrypt", "--algo", "rsa", "--key-file", key,
                "--html", page, "--explain", "--no-color", "hi")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(page, encoding="utf-8") as fh:
            html = fh.read()
        self.assertIn("RSA", html)
        self.assertIn("PKCS#1 v1.5", html)


if __name__ == "__main__":
    unittest.main()
