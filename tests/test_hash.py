"""SCARCIPHER - hash tests: our implementations against hashlib and hmac.

Every hash here is written from scratch, so the point of these tests is
that it agrees with the reference implementation on the awkward lengths
too (the padding boundaries), and that the trace, the audit and the HTML
report are wired up.
"""
import hashlib
import hmac as hmac_mod
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import scarcipher as sc  # noqa: E402

CASES = [b"", b"a", b"abc", b"a" * 55, b"a" * 56, b"a" * 63, b"a" * 64,
         b"a" * 65, b"a" * 128, b"a" * 1000, bytes(range(256)),
         "kali linux".encode("utf-8")]


def run(*a):
    return subprocess.run([sys.executable,
                           os.path.join(HERE, "scarcipher.py"), *a],
                          capture_output=True, text=True)


class TestHashVectors(unittest.TestCase):
    def test_md5(self):
        for data in CASES:
            self.assertEqual(sc.md5(data), hashlib.md5(data).digest())

    def test_sha1(self):
        for data in CASES:
            self.assertEqual(sc.sha1(data), hashlib.sha1(data).digest())

    def test_sha256(self):
        for data in CASES:
            self.assertEqual(sc.sha256(data), hashlib.sha256(data).digest())

    def test_sha512(self):
        for data in CASES:
            self.assertEqual(sc.sha512(data), hashlib.sha512(data).digest())

    def test_sha3_256(self):
        for data in CASES:
            self.assertEqual(sc.sha3_256(data),
                             hashlib.sha3_256(data).digest())

    def test_blake2b(self):
        for data in CASES:
            self.assertEqual(sc.blake2b(data), hashlib.blake2b(data).digest())

    def test_blake2b_short_digest(self):
        for size in (16, 32, 48):
            self.assertEqual(sc.blake2b(b"abc", size),
                             hashlib.blake2b(b"abc",
                                             digest_size=size).digest())

    def test_hmac_sha256(self):
        for key in (b"key", b"k" * 20, b"k" * 64, b"k" * 200):
            for data in (b"", b"abc", b"The quick brown fox"):
                self.assertEqual(sc.hmac_sha256(key, data),
                                 hmac_mod.new(key, data, "sha256").digest())

    def test_text_input_is_utf8(self):
        self.assertEqual(sc.sha256("كالي لينكس"),
                         hashlib.sha256("كالي لينكس".encode("utf-8")).digest())

    def test_unknown_hash(self):
        with self.assertRaises(ValueError):
            sc.hash_bytes("sha42", b"x")

    def test_hmac_needs_a_key(self):
        with self.assertRaises(ValueError):
            sc.hmac_sha256(b"", b"data")


class TestHashTrace(unittest.TestCase):
    def test_trace_records_the_steps_and_ends_on_the_digest(self):
        res = sc.run_hash("sha256", {"input_text": "hello", "explain": True})
        steps = res["_steps"]
        titles = [s.title for s in steps]
        self.assertIn("Pad the message", titles)
        self.assertIn("Split into blocks", titles)
        self.assertTrue(any(t.startswith("Compress block 1") for t in titles))
        self.assertEqual(steps[-1].vout, res["result"])
        self.assertEqual(res["result"], hashlib.sha256(b"hello").hexdigest())

    def test_salt_changes_the_digest_and_is_reported(self):
        plain = sc.run_hash("sha256", {"input_text": "pw"})
        salted = sc.run_hash("sha256", {"input_text": "pw", "salt": "abc"})
        self.assertNotEqual(plain["result"], salted["result"])
        self.assertEqual(salted["salt"], "abc")
        self.assertEqual(salted["result"],
                         hashlib.sha256(b"abc|pw").hexdigest())

    def test_pepper_warns_on_a_fast_hash(self):
        res = sc.run_hash("md5", {"input_text": "pw", "pepper": "s3cret"})
        self.assertTrue(any("pepper" in w for w in res["warnings"]))

    def test_md5_and_sha1_carry_a_broken_warning(self):
        for algo in ("md5", "sha1"):
            res = sc.run_hash(algo, {"input_text": "x"})
            self.assertTrue(any("broken" in w for w in res["warnings"]))


class TestAudit(unittest.TestCase):
    def test_detects_by_length(self):
        self.assertEqual(sc.detect_hash_algo("a" * 32), ["md5"])
        self.assertEqual(sc.detect_hash_algo("a" * 40), ["sha1"])
        self.assertIn("sha256", sc.detect_hash_algo("a" * 64))
        self.assertIn("sha512", sc.detect_hash_algo("a" * 128))

    def test_cracks_a_common_password(self):
        digest = hashlib.md5(b"password").hexdigest()
        res = sc.run_audit(digest)
        self.assertEqual(res["algorithm"], "md5")
        self.assertTrue(res["cracked"])
        self.assertEqual(res["plaintext"], "password")

    def test_a_salted_password_is_not_in_the_table(self):
        digest = hashlib.md5(b"9f2c1a|password").hexdigest()
        res = sc.run_audit(digest)
        self.assertFalse(res["cracked"])

    def test_every_hash_has_advice(self):
        for algo in sc.HASH_NAMES:
            self.assertIn(algo, sc.HASH_INFO)
            self.assertTrue(sc.HASH_INFO[algo]["verdict"])

    def test_advice_covers_dumps_tables_and_the_fix(self):
        names = [name for name, _ in sc.FIX_STEPS]
        for word in ("salt", "pepper"):
            self.assertIn(word, names)
        self.assertTrue(any("KDF" in n for n in names))
        self.assertTrue(any("rainbow" in item for item in sc.LOOKUP_PATHS))


class TestHashCli(unittest.TestCase):
    def test_hash_json(self):
        r = run("hash", "--algo", "sha256", "--json", "hello")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["result"],
                         hashlib.sha256(b"hello").hexdigest())
        self.assertNotIn("_steps", data)

    def test_audit_command_cracks(self):
        r = run("audit", hashlib.md5(b"123456").hexdigest(), "--no-color")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("CRACKED", r.stdout)
        self.assertIn("123456", r.stdout)

    def test_hash_with_audit_prints_the_fix(self):
        r = run("hash", "--algo", "md5", "--audit", "--no-color", "123456")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("rainbow", r.stdout.lower())
        self.assertIn("The fix", r.stdout)

    def test_bad_digest_is_an_error_not_a_traceback(self):
        r = run("audit", "zzzz", "--no-color")
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stdout + r.stderr)

    def test_html_report_is_written(self):
        path = os.path.join(tempfile.mkdtemp(), "r.html")
        r = run("hash", "--algo", "sha256", "--html", path, "--explain",
                "--no-color", "hello")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(path, encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("How it worked, step by step", page)
        self.assertIn("The fix", page)
        self.assertIn(hashlib.sha256(b"hello").hexdigest(), page)

    def test_html_report_escapes_the_input(self):
        path = os.path.join(tempfile.mkdtemp(), "e.html")
        payload = "<script>alert(1)</script>"
        r = run("encrypt", "--algo", "caesar", "--shift", "3", "--explain",
                "--html", path, "--no-color", payload)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(path, encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn(payload, page)


if __name__ == "__main__":
    unittest.main()
