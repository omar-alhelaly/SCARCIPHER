import os, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import scarcipher as sc

K = "000102030405060708090a0b0c0d0e0f"


def run(*a):
    return subprocess.run([sys.executable, os.path.join(HERE, "scarcipher.py"), *a],
                          capture_output=True, text=True)


class R2(unittest.TestCase):
    def test_empty_key_rejected(self):
        for fmt in ("hex", "text", "base64"):
            with self.assertRaises(ValueError):
                sc.make_key("aes", "", fmt)

    def test_bad_hex_friendly(self):
        with self.assertRaises(ValueError) as c:
            sc.make_key("aes", "xyz", "hex")
        self.assertIn("not valid hex", str(c.exception))

    def test_weak_text_key_warns(self):
        w = []
        sc.make_key("aes", "pw", "text", 256, w)
        self.assertTrue(w)

    def test_bad_output_format(self):
        with self.assertRaises(ValueError):
            sc.encode_output(b"a", "bogus")

    def test_non_utf8_result_message(self):
        with self.assertRaises(ValueError):
            sc.encode_output(b"\xff\xfe", "text")

    def test_cli_no_traceback(self):
        for args in (["encrypt", "--algo", "des", "--key", "133457799bbcdff1", "-f", "/nonexist"],
                     ["encrypt", "--algo", "des", "--key", "133457799bbcdff1", "-o", "/nonexistdir/x", "hi"],
                     ["encrypt", "--algo", "aes", "--key", "zz", "hi"]):
            r = run(*args)
            self.assertEqual(r.returncode, 2)
            self.assertNotIn("Traceback", r.stderr + r.stdout)

    def test_global_no_color_and_roundtrip(self):
        r = run("--no-color", "encrypt", "--algo", "aes", "--key", K, "--iv", K, "--out-format", "hex", "hello")
        self.assertNotIn("\x1b", r.stdout)
        ct = r.stdout.split("output (hex):")[1].split()[0]
        d = run("decrypt", "--algo", "aes", "--key", K, "--iv", K, "--in-format", "hex", ct, "--no-color")
        self.assertIn("hello", d.stdout)


if __name__ == "__main__":
    unittest.main()
