"""SCARCIPHER - tests for the step-by-step trace (--explain / --explain-code).

The trace has to come from the real run: every stage must record the value
that actually went in and came out, and the last value must be the result the
tool prints.
"""
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import scarcipher as sc  # noqa: E402

K128 = "000102030405060708090a0b0c0d0e0f"
K192 = "000102030405060708090a0b0c0d0e0f1011121314151617"
K256 = ("000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f")
IV16 = "000102030405060708090a0b0c0d0e0f"
IV8 = "0001020304050607"


def run(*a, **kw):
    return subprocess.run([sys.executable, os.path.join(HERE, "scarcipher.py"), *a],
                          capture_output=True, text=True, **kw)


def aes_opts(**over):
    opts = {"algo": "aes", "input_text": "meet me at midnight",
            "key": K128, "key_format": "hex", "mode": "cbc", "iv": None,
            "padding": "pkcs7", "in_format": "text", "explain": True}
    opts.update(over)
    return opts


class TraceBasics(unittest.TestCase):
    def test_every_algorithm_records_a_trace(self):
        cases = [
            ("caesar", {"algo": "caesar", "input_text": "HELLO", "shift": 3}),
            ("playfair", {"algo": "playfair", "input_text": "HIDETHEGOLD",
                          "keyword": "MONARCHY"}),
            ("hill", {"algo": "hill", "input_text": "ACT",
                      "matrix": [[6, 24, 1], [13, 16, 10], [20, 17, 15]]}),
            ("des", {"algo": "des", "input_text": "01234567",
                     "key": "133457799bbcdff1", "key_format": "hex",
                     "mode": "ecb"}),
            ("3des", {"algo": "3des", "input_text": "hello 3des",
                      "key": "0123456789abcdeffedcba9876543210"
                             "0123456789abcdef",
                      "key_format": "hex", "mode": "cbc",
                      "iv": bytes.fromhex(IV8)}),
            ("aes", aes_opts()),
        ]
        for name, opts in cases:
            for op in ("encrypt", "decrypt"):
                o = dict(opts)
                o["explain"] = True
                if op == "decrypt":
                    # decrypt the real ciphertext of this configuration
                    enc = sc.run_job("encrypt", dict(o, explain=False))
                    o["input_text"] = enc["result"]
                    o["in_format"] = "hex" if enc["format"] == "hex" else "text"
                    o["out_format"] = "text"
                    if enc.get("iv"):
                        o["iv"] = bytes.fromhex(enc["iv"])
                res = sc.run_job(op, o)
                steps = res.get("trace")
                self.assertTrue(steps, "%s/%s recorded no trace" % (name, op))
                self.assertEqual([s["step"] for s in steps],
                                 list(range(1, len(steps) + 1)),
                                 "%s/%s step numbers are not contiguous" % (name, op))
                for s in steps:
                    self.assertTrue(s["title"], "%s/%s: a step has no title" % (name, op))

    def test_trace_does_not_change_the_result(self):
        plain = sc.run_job("encrypt", aes_opts(explain=False,
                                              iv=bytes.fromhex(IV16)))
        traced = sc.run_job("encrypt", aes_opts(explain=True,
                                               iv=bytes.fromhex(IV16)))
        for key in ("result", "format", "iv", "algorithm", "operation", "mode"):
            self.assertEqual(plain[key], traced[key])
        self.assertNotIn("trace", plain)
        self.assertIn("trace", traced)

    def test_steps_chain_into_the_real_values(self):
        res = sc.run_job("encrypt", aes_opts(iv=bytes.fromhex(IV16)))
        by_title = {s["title"]: s for s in res["trace"]}
        chain = ["AddRoundKey 0 (XOR the block with round key 0)",
                 "Round 1 - SubBytes", "Round 1 - ShiftRows",
                 "Round 1 - MixColumns", "Round 1 - AddRoundKey"]
        for a, b in zip(chain, chain[1:]):
            self.assertIn(a, by_title, "missing step %r" % a)
            self.assertEqual(by_title[a]["out"], by_title[b]["in"],
                             "%r does not feed %r" % (a, b))
        # the block cipher output is the first block of the real result
        done = by_title["AES block done"]
        self.assertEqual(done["out"], res["result"][:32])

    def test_trace_reports_the_real_padding_and_iv(self):
        res = sc.run_job("encrypt", aes_opts(iv=bytes.fromhex(IV16)))
        titles = [s["title"] for s in res["trace"]]
        self.assertTrue(any(t.startswith("Pad the input") for t in titles))
        iv_step = [s for s in res["trace"] if s["title"] == "Set the IV"][0]
        self.assertEqual(iv_step["out"].split()[0], IV16)
        pad_step = [s for s in res["trace"]
                    if s["title"].startswith("Pad the input")][0]
        self.assertIn("(32 B)", pad_step["out"])  # 19 bytes -> two AES blocks

    def test_generated_iv_is_in_the_trace(self):
        res = sc.run_job("encrypt", aes_opts())
        self.assertTrue(res["iv_generated"])
        iv_step = [s for s in res["trace"] if s["title"] == "Set the IV"][0]
        self.assertEqual(iv_step["out"].split()[0], res["iv"])

    def test_multiblock_run_marks_the_later_blocks(self):
        res = sc.run_job("encrypt", aes_opts(input_text="x" * 40,
                                             iv=bytes.fromhex(IV16)))
        titles = [s["title"] for s in res["trace"]]
        self.assertTrue(any(t.startswith("Block 3 of 3") for t in titles), titles)
        # only the first block is traced inside, so the run stays readable
        self.assertEqual(titles.count("Round 1 - SubBytes"), 1, titles)

    def test_des_trace_shows_the_feistel_round(self):
        res = sc.run_job("encrypt", {"algo": "des", "input_text": "01234567",
                                     "key": "133457799bbcdff1",
                                     "key_format": "hex", "mode": "ecb",
                                     "explain": True})
        titles = [s["title"] for s in res["trace"]]
        self.assertIn("Build the 16 subkeys", titles)
        self.assertIn("Round 1 of 16 (the Feistel step)", titles)
        self.assertIn("Final permutation (IP^-1)", titles)

    def test_tdes_trace_shows_the_three_stages(self):
        res = sc.run_job("encrypt", {"algo": "3des", "input_text": "hi",
                                     "key": "0123456789abcdeffedcba9876543210"
                                            "0123456789abcdef",
                                     "key_format": "hex", "mode": "cbc",
                                     "iv": bytes.fromhex(IV8), "explain": True})
        titles = [s["title"] for s in res["trace"]]
        self.assertIn("Stage 1: DES encrypt with K1", titles)
        self.assertIn("Stage 2: DES DECRYPT with K2", titles)
        self.assertIn("Stage 3: DES encrypt with K3", titles)

    def test_aes_key_sizes_all_traced(self):
        for key, rounds in ((K128, 10), (K192, 12), (K256, 14)):
            res = sc.run_job("encrypt", aes_opts(key=key,
                                                 iv=bytes.fromhex(IV16)))
            titles = [s["title"] for s in res["trace"]]
            self.assertIn("Final round %d (no MixColumns)" % rounds, titles)
            self.assertIn("Rounds 2 to %d" % (rounds - 1), titles)


class Diagram(unittest.TestCase):
    def test_boxes_are_rectangles_joined_by_arrows(self):
        res = sc.run_job("encrypt", aes_opts(iv=bytes.fromhex(IV16)))
        lines = res["diagram"]
        self.assertTrue(lines)
        width = len(lines[0])
        for ln in lines:
            self.assertEqual(len(ln), width, "ragged line: %r" % ln)
        for ln in lines:
            if ln.startswith("│"):
                self.assertTrue(ln.endswith("│"), ln)
        self.assertEqual(lines[0][0], "┌")
        self.assertEqual(lines[-1][0], "└")
        self.assertEqual(sum(1 for ln in lines if ln.strip() == "▼"),
                         len(res["trace"]) - 1,
                         "one arrow between each pair of boxes")

    def test_every_step_has_a_box(self):
        res = sc.run_job("encrypt", {"algo": "caesar", "input_text": "HELLO",
                                     "shift": 3, "explain": True})
        titles = [" %d. %s " % (s["step"], s["title"]) for s in res["trace"]]
        heads = [ln for ln in res["diagram"] if ln.startswith("┌")]
        self.assertEqual(len(heads), len(titles))
        for head, title in zip(heads, titles):
            self.assertTrue(head.startswith("┌─" + title), (head, title))


class CodeBehindSteps(unittest.TestCase):
    def test_source_is_the_real_function(self):
        src = sc.code_source(sc.caesar)
        self.assertIn("def caesar(text, shift, decrypt=False):", src)
        self.assertIn("return result", src)

    def test_source_missing_is_reported_not_crashed(self):
        self.assertIn("no single function", sc.code_source(None))

    def test_json_trace_can_carry_the_code(self):
        res = sc.run_job("encrypt", {"algo": "caesar", "input_text": "HELLO",
                                     "shift": 3, "explain": True,
                                     "explain_code": True})
        with_code = [s for s in res["trace"] if s.get("code", "").startswith("def ")]
        self.assertTrue(with_code, "no step carried its code")


class CommandLine(unittest.TestCase):
    def test_explain_flag_prints_the_diagram(self):
        r = run("encrypt", "--algo", "aes", "--key", K128, "--mode", "cbc",
                "--iv", IV16, "--explain", "--no-color", "meet me at midnight")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("== How it worked, step by step ==", r.stdout)
        self.assertIn("▼", r.stdout)
        self.assertIn("┌─", r.stdout)
        self.assertNotIn("\x1b", r.stdout)

    def test_result_comes_before_the_explanation(self):
        r = run("encrypt", "--algo", "caesar", "--shift", "3", "--explain",
                "--no-color", "HELLO")
        self.assertLess(r.stdout.index("== Result =="),
                        r.stdout.index("== How it worked, step by step =="))
        self.assertIn("KHOOR", r.stdout)

    def test_explain_code_flag_prints_the_code(self):
        r = run("encrypt", "--algo", "des", "--key", "133457799bbcdff1",
                "--mode", "ecb", "--explain-code", "--no-color", "01234567")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("== The code behind each step ==", r.stdout)
        self.assertIn("def _des_block(block8, subkeys, decrypt=False):", r.stdout)
        caesar_run = run("encrypt", "--algo", "caesar", "--explain-code",
                         "--no-color", "HELLO")
        self.assertIn("def caesar(text, shift, decrypt=False):",
                      caesar_run.stdout)

    def test_json_includes_the_trace(self):
        r = run("encrypt", "--algo", "aes", "--key", K128, "--mode", "cbc",
                "--iv", IV16, "--explain", "--json", "hello")
        self.assertEqual(r.returncode, 0, r.stderr)
        import json
        data = json.loads(r.stdout)
        self.assertIn("trace", data)
        self.assertIn("diagram", data)
        self.assertNotIn("_steps", data)
        self.assertEqual(data["result"], sc.run_job(
            "encrypt", aes_opts(explain=False, input_text="hello",
                                iv=bytes.fromhex(IV16)))["result"])

    def test_no_traceback_without_iv_on_cbc_decrypt(self):
        r = run("decrypt", "--algo", "aes", "--key", K128, "--mode", "cbc",
                "--in-format", "hex", "--explain", "--no-color", "00" * 16)
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stdout + r.stderr)

    def test_wizard_offers_the_explanation_after_the_result(self):
        r = run("--no-color", input="1\n1\n3\n1\nHELLO\n1\n2\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Show what it did, step by step?", r.stdout)
        self.assertIn("== How it worked, step by step ==", r.stdout)
        self.assertIn("KHOOR", r.stdout)


if __name__ == "__main__":
    unittest.main()
