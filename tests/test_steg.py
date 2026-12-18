"""SCARCIPHER steganography tests - official vectors + carrier round trips."""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import steg  # noqa: E402


def make_png(path, width, height, channels, seed=0):
    """A deterministic gradient PNG, built with the module's own writer."""
    samples = bytearray(width * height * channels)
    for i in range(len(samples)):
        samples[i] = (i * 37 + seed * 11 + (i // 7)) & 0xFF
    steg.png_write(path, width, height, channels, samples)
    return path


class TestChaCha20Poly1305(unittest.TestCase):
    """RFC 8439 section 2.8.2: the whole AEAD vector, byte for byte."""

    KEY = bytes(range(0x80, 0xA0))
    NONCE = bytes.fromhex("070000004041424344454647")
    AAD = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    PLAIN = (b"Ladies and Gentlemen of the class of '99: If I could offer "
             b"you only one tip for the future, sunscreen would be it.")

    def test_ciphertext(self):
        blob = steg.chacha20poly1305_encrypt(self.KEY, self.NONCE,
                                             self.PLAIN, self.AAD)
        self.assertEqual(
            blob[:16].hex(), "d31a8d34648e60db7b86afbc53ef7ec2")

    def test_tag(self):
        blob = steg.chacha20poly1305_encrypt(self.KEY, self.NONCE,
                                             self.PLAIN, self.AAD)
        self.assertEqual(
            blob[-16:].hex(), "1ae10b594f09e26a7e902ecbd0600691")

    def test_round_trip(self):
        blob = steg.chacha20poly1305_encrypt(self.KEY, self.NONCE,
                                             self.PLAIN, self.AAD)
        self.assertEqual(
            steg.chacha20poly1305_decrypt(self.KEY, self.NONCE, blob,
                                          self.AAD), self.PLAIN)

    def test_aad_is_authenticated(self):
        blob = steg.chacha20poly1305_encrypt(self.KEY, self.NONCE,
                                             self.PLAIN, self.AAD)
        with self.assertRaises(steg.WrongPassword):
            steg.chacha20poly1305_decrypt(self.KEY, self.NONCE, blob,
                                          self.AAD + b"x")


class TestAES(unittest.TestCase):
    """FIPS 197 appendix C: the plain block cipher, all three key sizes."""

    PLAIN = bytes.fromhex("00112233445566778899aabbccddeeff")
    WANT = {
        16: "69c4e0d86a7b0430d8cdb78070b4c55a",
        24: "dda97ca4864cdfe06eaf70a0ec0d7191",
        32: "8ea2b7ca516745bfeafc49904b496089",
    }

    def test_vectors(self):
        for size, want in self.WANT.items():
            with self.subTest(bits=size * 8):
                self.assertEqual(
                    steg._aes_block(bytes(range(size)), self.PLAIN).hex(), want)

    def test_sbox_first_entries(self):
        sbox = steg._aes_sbox()
        self.assertEqual(sbox[0x00], 0x63)
        self.assertEqual(sbox[0x01], 0x7C)
        self.assertEqual(sbox[0x53], 0xED)


class TestAESGCM(unittest.TestCase):
    """NIST GCM test vector: 256-bit zero key, zero nonce, zero block."""

    def test_vector(self):
        blob = steg.aes_gcm_encrypt(bytes(32), bytes(12), bytes(16))
        self.assertEqual(blob[:-16].hex(), "cea7403d4d606b6e074ec5d3baf39d18")
        self.assertEqual(blob[-16:].hex(), "d0d1c8a799996bf0265b98b5d48ab919")

    def test_round_trip(self):
        key, nonce = bytes(range(32)), bytes(range(12))
        msg = b"attack at dawn" * 5
        blob = steg.aes_gcm_encrypt(key, nonce, msg, b"aad")
        self.assertEqual(steg.aes_gcm_decrypt(key, nonce, blob, b"aad"), msg)

    def test_tampered_ciphertext_rejected(self):
        key, nonce = bytes(32), bytes(12)
        blob = bytearray(steg.aes_gcm_encrypt(key, nonce, b"secret"))
        blob[0] ^= 1
        with self.assertRaises(steg.WrongPassword):
            steg.aes_gcm_decrypt(key, nonce, bytes(blob))


class TestKDF(unittest.TestCase):
    def test_deterministic(self):
        salt = bytes(16)
        self.assertEqual(steg.derive_key("pw", salt), steg.derive_key("pw", salt))

    def test_salt_changes_the_key(self):
        self.assertNotEqual(steg.derive_key("pw", bytes(16)),
                            steg.derive_key("pw", bytes([1]) * 16))

    def test_length(self):
        self.assertEqual(len(steg.derive_key("pw", bytes(16), 1000)), 32)


class TestPermutation(unittest.TestCase):
    """The scatter map has to be a bijection, or extraction corrupts data."""

    def test_is_a_bijection(self):
        key = bytes(range(32))
        for n in (2, 3, 7, 16, 255, 1000):
            with self.subTest(n=n):
                seen = sorted(steg._feistel_perm(i, n, key) for i in range(n))
                self.assertEqual(seen, list(range(n)))

    def test_inverse(self):
        key = bytes(range(32))
        for n in (5, 33, 512):
            for i in range(min(n, 50)):
                y = steg._feistel_perm(i, n, key)
                self.assertEqual(steg._feistel_unperm(y, n, key), i)

    def test_key_changes_the_order(self):
        a = [steg._feistel_perm(i, 100, b"a" * 32) for i in range(100)]
        b = [steg._feistel_perm(i, 100, b"b" * 32) for i in range(100)]
        self.assertNotEqual(a, b)


class TestEnvelope(unittest.TestCase):
    def test_round_trip(self):
        blob = steg.build_payload(b"payload bytes", "payload.py", "pw")
        name, data = steg.open_payload(blob, "pw")
        self.assertEqual((name, data), ("payload.py", b"payload bytes"))

    def test_header_is_readable_without_the_key(self):
        blob = steg.build_payload(b"x" * 10, "p.py", "pw")
        meta = steg.read_header(blob)
        self.assertEqual(meta["cipher"], "aes-256-gcm")
        self.assertEqual(meta["iters"], steg.PBKDF2_ITERS)

    def test_wrong_password(self):
        blob = steg.build_payload(b"payload bytes", "p.py", "right")
        with self.assertRaises(steg.WrongPassword):
            steg.open_payload(blob, "wrong")

    def test_not_a_payload(self):
        with self.assertRaises(steg.NotSteg):
            steg.read_header(b"nothing to see here" * 10)

    def test_compression_shrinks_repetitive_data(self):
        blob = steg.build_payload(b"A" * 5000, "p.txt", "pw")
        self.assertLess(len(blob), 1000)
        self.assertEqual(steg.open_payload(blob, "pw")[1], b"A" * 5000)

    def test_compression_can_be_disabled(self):
        blob = steg.build_payload(b"A" * 5000, "p.txt", "pw", compress=False)
        self.assertGreater(len(blob), 5000)

    def test_both_ciphers(self):
        for cipher in ("aes-256-gcm", "chacha20-poly1305"):
            with self.subTest(cipher=cipher):
                blob = steg.build_payload(b"data", "p", "pw", cipher=cipher)
                self.assertEqual(steg.open_payload(blob, "pw")[1], b"data")


class TestPNGCodec(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_round_trip_every_channel_count(self):
        for channels in (1, 2, 3, 4):
            with self.subTest(channels=channels):
                path = os.path.join(self.tmp, "c%d.png" % channels)
                make_png(path, 23, 17, channels, seed=channels)
                w, h, got, _ = steg.png_read(path)
                self.assertEqual((w, h, got), (23, 17, channels))

    def test_rejects_non_png(self):
        path = os.path.join(self.tmp, "not.png")
        with open(path, "wb") as fh:
            fh.write(b"GIF89a not a png at all")
        with self.assertRaises(steg.NotSteg):
            steg.png_read(path)


class TestLSBCarriers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.payload = os.path.join(self.tmp, "payload.py")
        with open(self.payload, "w", encoding="utf-8") as fh:
            fh.write("print('hidden')\n" * 20)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _carrier(self, channels, name="carrier.png"):
        return make_png(os.path.join(self.tmp, name), 64, 48, channels)

    def test_round_trip_every_layout(self):
        for channels in (1, 2, 3, 4):
            for scatter in (True, False):
                for cipher in ("aes-256-gcm", "chacha20-poly1305"):
                    with self.subTest(channels=channels, scatter=scatter,
                                      cipher=cipher):
                        carrier = self._carrier(channels)
                        out = os.path.join(self.tmp, "out.png")
                        steg.embed(carrier, self.payload, out, "pw",
                                   scatter=scatter, cipher=cipher)
                        name, data = steg.extract(out, "pw")
                        self.assertEqual(name, "payload.py")
                        with open(self.payload, "rb") as fh:
                            self.assertEqual(data, fh.read())

    def test_wrong_password_is_reported_as_such(self):
        carrier = self._carrier(3)
        out = os.path.join(self.tmp, "out.png")
        steg.embed(carrier, self.payload, out, "right")
        with self.assertRaises(steg.WrongPassword):
            steg.extract(out, "wrong")

    def test_clean_image_has_no_payload(self):
        with self.assertRaises(steg.StegError):
            steg.extract(self._carrier(3), "pw")

    def test_capacity_is_enforced(self):
        tiny = make_png(os.path.join(self.tmp, "tiny.png"), 8, 8, 1)
        with self.assertRaises(steg.StegError):
            steg.embed(tiny, self.payload, os.path.join(self.tmp, "o.png"),
                       "pw")

    def test_embed_verifies_itself(self):
        res = steg.embed(self._carrier(3), self.payload,
                         os.path.join(self.tmp, "o.png"), "pw")
        self.assertTrue(res["verified"])
        self.assertEqual(res["mode"], "lsb")

    def test_info_sees_the_payload(self):
        out = os.path.join(self.tmp, "o.png")
        steg.embed(self._carrier(3), self.payload, out, "pw")
        res = steg.info(out, password="pw")
        self.assertEqual(res["payload"]["name"], "payload.py")
        self.assertTrue(res["lsb"]["scatter"])

    def test_header_survives_a_full_body(self):
        """The scattered body must never land on the fixed header."""
        carrier = make_png(os.path.join(self.tmp, "small.png"), 40, 30, 3)
        blob = steg.build_payload(b"Z" * 300, "p.bin", "pw")
        meta = steg.read_header(blob)
        key = steg.derive_key("pw", meta["salt"], meta["iters"])
        out = os.path.join(self.tmp, "packed.png")
        steg.lsb_embed(carrier, blob, out, key=steg._scatter_key(key),
                       scatter=True)
        self.assertEqual(steg.read_header(blob)["flags"] & 1, 1)
        _, data = steg.extract(out, "pw")
        self.assertEqual(data, b"Z" * 300)


class TestAppendedCarriers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.payload = os.path.join(self.tmp, "payload.py")
        with open(self.payload, "wb") as fh:
            fh.write(b"print('hidden')\n" * 30)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _docx(self):
        path = os.path.join(self.tmp, "report.docx")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", "<Types/>")
            zf.writestr("word/document.xml", "<document>hi</document>")
        return path

    def _pdf(self):
        path = os.path.join(self.tmp, "doc.pdf")
        with open(path, "wb") as fh:
            fh.write(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n"
                     b"trailer << /Root 1 0 R >>\n%%EOF\n")
        return path

    def _jpeg(self):
        path = os.path.join(self.tmp, "photo.jpg")
        with open(path, "wb") as fh:
            fh.write(b"\xff\xd8\xff\xe0" + b"\x00" * 64 + b"\xff\xd9")
        return path

    def test_round_trip_each_format(self):
        for name, build in (("docx", self._docx), ("pdf", self._pdf),
                            ("jpg", self._jpeg)):
            with self.subTest(carrier=name):
                carrier = build()
                out = os.path.join(self.tmp, "out-" + name)
                res = steg.embed(carrier, self.payload, out, "pw")
                self.assertEqual(res["mode"], "append")
                _, data = steg.extract(out, "pw")
                with open(self.payload, "rb") as fh:
                    self.assertEqual(data, fh.read())

    def test_docx_still_opens_as_a_zip(self):
        carrier = self._docx()
        out = os.path.join(self.tmp, "out.docx")
        steg.embed(carrier, self.payload, out, "pw")
        with zipfile.ZipFile(out) as zf:
            self.assertIsNone(zf.testzip())
            self.assertIn("word/document.xml", zf.namelist())

    def test_wrong_password(self):
        out = os.path.join(self.tmp, "out.pdf")
        steg.embed(self._pdf(), self.payload, out, "right")
        with self.assertRaises(steg.WrongPassword):
            steg.extract(out, "wrong")

    def test_clean_carrier_has_no_payload(self):
        with self.assertRaises(steg.StegError):
            steg.extract(self._docx(), "pw")

    def test_info_reports_the_payload(self):
        out = os.path.join(self.tmp, "out.pdf")
        steg.embed(self._pdf(), self.payload, out, "pw")
        res = steg.info(out, password="pw")
        self.assertEqual(res["payload"]["name"], "payload.py")
        self.assertTrue(res["appended"])


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.payload = os.path.join(self.tmp, "p.py")
        with open(self.payload, "w", encoding="utf-8") as fh:
            fh.write("print(1)\n")
        self.carrier = make_png(os.path.join(self.tmp, "c.png"), 32, 32, 3)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.root, "scarcipher.py")]
            + list(args) + ["--no-color"],
            capture_output=True, text=True, cwd=self.root)

    def test_embed_and_extract(self):
        out = os.path.join(self.tmp, "o.png")
        got = self._run("steg", "embed", "-i", self.carrier,
                        "-c", self.payload, "-o", out, "-k", "pw")
        self.assertEqual(got.returncode, 0, got.stderr + got.stdout)
        back = os.path.join(self.tmp, "back.py")
        got = self._run("steg", "extract", "-i", out, "-k", "pw", "-o", back)
        self.assertEqual(got.returncode, 0, got.stderr + got.stdout)
        with open(back, "rb") as fh:
            self.assertEqual(fh.read(), b"print(1)\n")

    def test_wrong_password_exits_non_zero(self):
        out = os.path.join(self.tmp, "o.png")
        self._run("steg", "embed", "-i", self.carrier, "-c", self.payload,
                  "-o", out, "-k", "pw")
        got = self._run("steg", "extract", "-i", out, "-k", "nope")
        self.assertEqual(got.returncode, 2)

    def test_info(self):
        got = self._run("steg", "info", "-i", self.carrier)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn("LSB room", got.stdout)

    def test_version_bumped(self):
        got = self._run("--version")
        self.assertIn("1.3.0", got.stdout)


if __name__ == "__main__":
    unittest.main()
