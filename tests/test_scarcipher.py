"""SCARCIPHER test suite - classical round trips + official vectors."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scarcipher as sc  # noqa: E402


class TestCaesar(unittest.TestCase):
    def test_vector(self):
        self.assertEqual(sc.caesar("HELLO", 3), "KHOOR")

    def test_round_trip_mixed(self):
        msg = "Attack at Dawn!"
        ct = sc.caesar(msg, 5)
        self.assertEqual(ct, "Fyyfhp fy Ifbs!")
        self.assertEqual(sc.caesar(ct, 5, decrypt=True), msg)

    def test_bad_shift(self):
        with self.assertRaises(ValueError):
            sc.caesar("abc", 0)


class TestPlayfair(unittest.TestCase):
    def test_monarchy_first_pair(self):
        self.assertTrue(sc.playfair("INSTRUMENTS", "MONARCHY").startswith("GA"))

    def test_round_trip(self):
        msg = "HIDETHEGOLD"
        ct = sc.playfair(msg, "MONARCHY")
        self.assertEqual(sc.playfair(ct, "MONARCHY", decrypt=True), msg + "X")

    def test_ij_rule_j(self):
        msg = "JUNGLE"
        ct = sc.playfair(msg, "KEYWORD", ij="j")
        self.assertEqual(sc.playfair(ct, "KEYWORD", ij="j",
                                     decrypt=True).rstrip("XQ"), "JUNGLE")


class TestHill(unittest.TestCase):
    KEY = [[6, 24, 1], [13, 16, 10], [20, 17, 15]]

    def test_vector(self):
        self.assertEqual(sc.hill("ACT", self.KEY), "POH")

    def test_decrypt_vector(self):
        self.assertEqual(sc.hill("POH", self.KEY, decrypt=True), "ACT")

    def test_round_trip_2x2(self):
        key = [[3, 3], [2, 5]]
        ct = sc.hill("HELP", key)
        self.assertEqual(sc.hill(ct, key, decrypt=True), "HELP")

    def test_non_invertible_rejected(self):
        with self.assertRaises(ValueError):
            sc.hill("ABC", [[2, 2], [2, 2]])


class TestDES(unittest.TestCase):
    KEY = bytes.fromhex("133457799BBCDFF1")

    def test_fips_vector(self):
        ct = sc.des_encrypt_block(bytes.fromhex("0123456789ABCDEF"), self.KEY)
        self.assertEqual(ct.hex(), "85e813540f0ab405")

    def test_decrypt(self):
        pt = sc.des_decrypt_block(bytes.fromhex("85e813540f0ab405"), self.KEY)
        self.assertEqual(pt.hex(), "0123456789abcdef")


class Test3DES(unittest.TestCase):
    def test_ede_equals_des_when_keys_equal(self):
        k = bytes.fromhex("0123456789ABCDEF")
        pt = bytes.fromhex("0123456789ABCDEF")
        self.assertEqual(sc.tdes_encrypt_block(pt, k + k + k),
                         sc.des_encrypt_block(pt, k))

    def test_cbc_round_trip(self):
        key = sc.make_key("3des", "my secret passphrase", "text")
        iv = bytes(8)
        data = sc.pad(b"hello 3des", 8, "pkcs7")
        ct = sc.block_crypt(data, "3des", key, "cbc", iv, False)
        pt = sc.unpad(sc.block_crypt(ct, "3des", key, "cbc", iv, True),
                      8, "pkcs7")
        self.assertEqual(pt, b"hello 3des")


class TestAES(unittest.TestCase):
    PT = bytes.fromhex("00112233445566778899aabbccddeeff")

    def test_128(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        self.assertEqual(sc.aes_encrypt_block(self.PT, key).hex(),
                         "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_192(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f"
                            "1011121314151617")
        self.assertEqual(sc.aes_encrypt_block(self.PT, key).hex(),
                         "dda97ca4864cdfe06eaf70a0ec0d7191")

    def test_256(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f"
                            "101112131415161718191a1b1c1d1e1f")
        self.assertEqual(sc.aes_encrypt_block(self.PT, key).hex(),
                         "8ea2b7ca516745bfeafc49904b496089")

    def test_cbc_sp800_38a(self):
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        ct = sc.block_crypt(pt, "aes", key, "cbc", iv, False)
        self.assertEqual(ct.hex(), "7649abac8119b246cee98e9b12e9197d")
        self.assertEqual(sc.block_crypt(ct, "aes", key, "cbc", iv, True), pt)


class TestPaddingAndKeys(unittest.TestCase):
    def test_pkcs7(self):
        padded = sc.pad(b"12345", 8, "pkcs7")
        self.assertEqual(padded, b"12345\x03\x03\x03")
        self.assertEqual(sc.unpad(padded, 8, "pkcs7"), b"12345")

    def test_bad_padding(self):
        with self.assertRaises(ValueError):
            sc.unpad(b"12345678", 8, "pkcs7")

    def test_hex_key_length_enforced(self):
        with self.assertRaises(ValueError):
            sc.make_key("aes", "00ff", "hex")

    def test_text_key_fitted(self):
        self.assertEqual(len(sc.make_key("aes", "short", "text", 128)), 16)
        self.assertEqual(len(sc.make_key("des", "longerthaneight", "text")), 8)


class TestSelfTest(unittest.TestCase):
    def test_all_vectors_pass(self):
        for name, passed, got, want in sc.self_test():
            self.assertTrue(passed, "%s: got %s want %s" % (name, got, want))


if __name__ == "__main__":
    unittest.main()
