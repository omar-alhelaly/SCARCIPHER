#!/usr/bin/env python3
"""
SCARCIPHER - Classical & Modern Encryption, Hashing and RSA Toolkit

Pure Python 3 standard library. No dependencies, no network.
Caesar, Playfair, Hill, DES, 3DES, AES, RSA, MD5, SHA-1, SHA-256, SHA-512,
SHA3-256, BLAKE2b and HMAC-SHA256 implemented from scratch for education.
Classical ciphers, DES and ECB mode are INSECURE, MD5 and SHA-1 are broken,
and a fast hash is the wrong tool for a password: study them, do not protect
real data with them.
Made by Zenoth - https://www.linkedin.com/in/omar-abdulaziz-a092b8373
"""

import argparse
import base64
import binascii
import datetime
import html
import inspect
import json
import math
import os
import secrets
import shutil
import struct
import sys
import textwrap
import time

VERSION = "1.2.0"
CREDIT = "Made by Zenoth"
LINKEDIN = "https://www.linkedin.com/in/omar-abdulaziz-a092b8373"

# ----------------------------------------------------------------------------
# Colors (red theme, same family as the other SCAR tools)
# ----------------------------------------------------------------------------

class C:
    RED = "\033[91m"
    DARKRED = "\033[31m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    GREY = "\033[90m"
    WHITE = "\033[97m"
    RESET = "\033[0m"

USE_COLOR = True


def col(text, *styles):
    if not USE_COLOR:
        return text
    return "".join(styles) + text + C.RESET


def red(t):
    return col(t, C.RED)


def bred(t):
    return col(t, C.RED, C.BOLD)


def grey(t):
    return col(t, C.GREY)


def white(t):
    return col(t, C.WHITE, C.BOLD)


def dim(t):
    return col(t, C.DIM)


def green(t):
    return col(t, C.GREEN)


def yellow(t):
    return col(t, C.YELLOW)


BANNER = r"""
   _____ _________    ____  ______________  __  ____________
  / ___// ____/   |  / __ \/ ____/  _/ __ \/ / / / ____/ __ \
  \__ \/ /   / /| | / /_/ / /    / // /_/ / /_/ / __/ / /_/ /
 ___/ / /___/ ___ |/ _, _/ /____/ // ____/ __  / /___/ _, _/
/____/\____/_/  |_/_/ |_|\____/___/_/   /_/ /_/_____/_/ |_|
"""


def print_banner():
    for line in BANNER.rstrip("\n").splitlines():
        print(red(line))
    print(grey("        Classical & Modern Cryptography Toolkit  v" + VERSION))
    print(grey("        " + CREDIT + "  ·  " + LINKEDIN))
    print()


def warn(msg):
    print(yellow("[!] " + msg))


def ok(msg):
    print(green("[+] " + msg))


def err(msg):
    print(red("[x] " + msg))


# ----------------------------------------------------------------------------
# Step tracer: every stage of the real run records what it did
# ----------------------------------------------------------------------------

TRACER = None


class Step:
    """One stage of the real run: what it did and the value in and out."""

    __slots__ = ("n", "title", "detail", "vin", "vout", "code")

    def __init__(self, n, title, detail, vin, vout, code):
        self.n = n
        self.title = title
        self.detail = list(detail or [])
        self.vin = vin or ""
        self.vout = vout or ""
        self.code = code

    def as_dict(self, with_code=False):
        out = {"step": self.n, "title": self.title, "detail": list(self.detail),
               "in": self.vin, "out": self.vout}
        if with_code:
            out["code"] = code_source(self.code)
        return out


class Tracer:
    """Collects steps. Only the first block of a run is traced inside."""

    def __init__(self, detail_blocks=1):
        self.steps = []
        self.detail_blocks = detail_blocks
        self.in_detail = True
        self.scratch = {}

    def add(self, title, detail=None, vin=None, vout=None, code=None):
        step = Step(len(self.steps) + 1, title, detail, vin, vout, code)
        self.steps.append(step)
        return step

    def begin_block(self, index):
        self.in_detail = index < self.detail_blocks


def _t(title, detail=None, vin=None, vout=None, code=None):
    if TRACER is None:
        return None
    return TRACER.add(title, detail, vin, vout, code)


def _td():
    """True when the tracer is on and wants the inside of a block cipher."""
    return TRACER is not None and TRACER.in_detail


def fmt_hex(data, show=16):
    """Hex for a value inside a step box, cut short but with the real size."""
    if data is None:
        return "-"
    if not data:
        return "(empty)"
    if len(data) <= show:
        return data.hex() + "  (%d B)" % len(data)
    return data.hex()[:show * 2] + "..  (%d B)" % len(data)


def fmt_text(text, show=52):
    if text is None:
        return "-"
    t = text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    if len(t) > show:
        t = t[:show] + "..."
    return '"%s"  (%d chars)' % (t, len(text))


def fmt_state(state):
    return " ".join("%02x" % b for b in state)


def fmt_matrix(matrix):
    return " | ".join(", ".join("%d" % v for v in row) for row in matrix)


def code_source(fn):
    if fn is None:
        return "(no single function does this step)"
    try:
        src = inspect.getsource(fn)
    except (OSError, TypeError):
        return "(source not available: the tool is not running from its .py file)"
    return textwrap.dedent(src).rstrip()


def _func_label(fn):
    if fn is None:
        return "the engine"
    return getattr(fn, "__name__", str(fn)) + "()"


def _term_width(default=74):
    try:
        cols = shutil.get_terminal_size((default, 24)).columns
    except Exception:
        cols = default
    return max(48, min(96, cols - 2))


def _box_lines(label, text, inner):
    """Wrap one box line, hanging the continuation under the label."""
    avail = max(12, inner - len(label))
    parts = textwrap.wrap(str(text), avail, subsequent_indent=" " * len(label),
                          break_long_words=True, break_on_hyphens=False) or [""]
    out = []
    for k, part in enumerate(parts):
        out.append((label if k == 0 else "") + part)
    return out


def render_diagram(steps, width=None, color=False):
    """Draw the trace as boxes joined by arrows. Returns plain text lines."""
    w = width or _term_width()
    inner = w - 4
    if color is None:
        color = USE_COLOR
    lines = []
    for i, step in enumerate(steps):
        head = " %d. %s " % (step.n, step.title)
        if len(head) > inner - 4:
            head = head[:inner - 7] + "... "
        fill = "─" * (inner + 1 - len(head))
        if color:
            lines.append(grey("┌─") + bred(head) + grey(fill + "┐"))
        else:
            lines.append("┌─" + head + fill + "┐")
        body = []
        if step.vin:
            body.extend(_box_lines("in  : ", step.vin, inner))
        for d in step.detail:
            body.extend(_box_lines("      ", d, inner))
        if step.vout:
            body.extend(_box_lines("out : ", step.vout, inner))
        for part in body:
            if color:
                lines.append(grey("│ ") + white(part.ljust(inner)) + grey(" │"))
            else:
                lines.append("│ " + part.ljust(inner) + " │")
        if color:
            lines.append(grey("└" + "─" * (w - 2) + "┘"))
        else:
            lines.append("└" + "─" * (w - 2) + "┘")
        if i != len(steps) - 1:
            pad = " " * (w // 2 - 1)
            tail = " " * (w - len(pad) - 1)
            lines.append(pad + (red("▼") if color else "▼") + tail)
    return lines


def print_explanation(res, show_code=False, width=None):
    """Print the step-by-step trace of the run that just happened."""
    steps = res.get("_steps") or []
    if not steps:
        return
    print()
    print(bred("== How it worked, step by step =="))
    line = grey("algorithm : ") + white(
        HASH_LABEL.get(res["algorithm"], res["algorithm"].upper()))
    line += grey("   operation : ") + white(res["operation"])
    if res.get("mode"):
        line += grey("   mode : ") + white(res["mode"].upper())
    print(line)
    print()
    for ln in render_diagram(steps, width, color=USE_COLOR):
        print(ln)
    print()
    if not show_code:
        print(grey("  add --explain-code to see the code behind each step"))
        print()
        return
    print(bred("== The code behind each step =="))
    seen = {}
    for step in steps:
        print()
        label = _func_label(step.code)
        key = id(step.code) if step.code is not None else None
        if key is not None and key in seen:
            print(grey("  step %d - %s   ->   %s (same code as step %d)"
                       % (step.n, step.title, label, seen[key])))
            continue
        if key is not None:
            seen[key] = step.n
        print(grey("  step %d - %s   ->   %s" % (step.n, step.title, label)))
        src_lines = code_source(step.code).splitlines()
        for ln in src_lines[:60]:
            print("    " + ln)
        if len(src_lines) > 60:
            print(grey("    ... %d more lines" % (len(src_lines) - 60)))
    print()

# ----------------------------------------------------------------------------
# DES (FIPS 46-3) implemented from scratch. Educational: DES is broken.
# ----------------------------------------------------------------------------

_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
       62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
       57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
       61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]

_FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
       38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
       36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
       34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]

_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13,
      12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23,
      24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]

_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
      2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]

_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
        10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
        14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]

_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
        26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
        51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]

_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

_SBOX = [
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
    [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
     [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
     [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
     [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
    [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
     [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
     [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
    [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
     [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
     [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
     [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
    [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
     [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
     [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
     [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
    [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
     [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
     [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
     [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
    [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
     [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
     [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
     [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
    [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
     [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
     [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
     [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]],
]


def _permute(value, table, in_bits):
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_bits - pos)) & 1)
    return out


def _des_f(r32, k48):
    x = _permute(r32, _E, 32) ^ k48
    out = 0
    sbox_out = [] if TRACER is not None else None
    for i in range(8):
        six = (x >> (42 - 6 * i)) & 0x3F
        row = ((six & 0x20) >> 4) | (six & 0x01)
        coln = (six >> 1) & 0x0F
        val = _SBOX[i][row][coln]
        if sbox_out is not None:
            sbox_out.append("%X" % val)
        out = (out << 4) | val
    p = _permute(out, _P, 32)
    if TRACER is not None:
        TRACER.scratch = {"expand": _permute(r32, _E, 32), "x": x,
                          "sbox": " ".join(sbox_out), "p": p}
    return p


def _des_subkeys(key8):
    k = _permute(int.from_bytes(key8, "big"), _PC1, 64)
    c = (k >> 28) & 0xFFFFFFF
    d = k & 0xFFFFFFF
    keys = []
    for s in _SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        keys.append(_permute((c << 28) | d, _PC2, 56))
    return keys


def _des_block(block8, subkeys, decrypt=False):
    b = _permute(int.from_bytes(block8, "big"), _IP, 64)
    if _td():
        _t("Initial permutation (IP)",
           ["the 64 bits of the block are reordered by the IP table"],
           vin=block8.hex(), vout="%016x" % b, code=_des_block)
    l = (b >> 32) & 0xFFFFFFFF
    r = b & 0xFFFFFFFF
    if _td():
        _t("Split into a left and a right half",
           ["the 16 rounds work on two 32-bit halves"],
           vin="%016x" % b, vout="L = %08x   R = %08x" % (l, r), code=_des_block)
    for i, k in enumerate(reversed(subkeys) if decrypt else subkeys, 1):
        new_l = r
        new_r = l ^ _des_f(r, k)
        if _td() and i == 1:
            sc = TRACER.scratch
            _t("Round 1 of 16 (the Feistel step)",
               ["1. expand R from 32 to 48 bits with the E table",
                "2. XOR the result with subkey K1",
                "3. eight S-boxes turn 6 bits into 4 bits each (48 -> 32)",
                "4. the P table reorders those 32 bits",
                "expanded R : %012x" % sc["expand"],
                "XOR with K1: %012x" % sc["x"],
                "S-box out  : %s" % sc["sbox"],
                "f(R, K1)   : %08x" % sc["p"]],
               vin="R = %08x   K1 = %012x" % (r, k),
               vout="L' = %08x   R' = %08x" % (new_l, new_r), code=_des_block)
        l, r = new_l, new_r
    if _td():
        _t("Rounds 2 to 16",
           ["the same four moves each round, with the next subkey K2..K16",
            "the halves swap every round, so 16 rounds end with 16 swaps"],
           vin="K2 .. K16", vout="L = %08x   R = %08x" % (l, r), code=_des_block)
    out = _permute((r << 32) | l, _FP, 64).to_bytes(8, "big")
    if _td():
        _t("Final permutation (IP^-1)",
           ["put the halves back as R then L, then undo the IP reordering"],
           vin="%016x" % ((r << 32) | l), vout=out.hex(), code=_des_block)
    return out


def des_encrypt_block(block8, key8):
    if _td():
        ks = _des_subkeys(key8)
        _t("Build the 16 subkeys",
           ["PC-1 keeps 56 of the 64 key bits, then 16 left rotations and"
            " PC-2 pick 48 bits per round",
            "K1  = %012x" % ks[0], "K2  = %012x" % ks[1],
            "K16 = %012x" % ks[-1]],
           vin=key8.hex(), vout="16 subkeys of 48 bits", code=_des_subkeys)
        return _des_block(block8, ks, decrypt=False)
    return _des_block(block8, _des_subkeys(key8), decrypt=False)


def des_decrypt_block(block8, key8):
    if _td():
        ks = _des_subkeys(key8)
        _t("Build the 16 subkeys",
           ["the same key schedule as encryption; decryption uses them in"
            " the opposite order",
            "K1  = %012x" % ks[0], "K16 = %012x" % ks[-1]],
           vin=key8.hex(), vout="16 subkeys of 48 bits", code=_des_subkeys)
        return _des_block(block8, ks, decrypt=True)
    return _des_block(block8, _des_subkeys(key8), decrypt=True)


def triple_des_keys(key):
    if len(key) == 16:
        return key[:8], key[8:16], key[:8]
    if len(key) == 24:
        return key[:8], key[8:16], key[16:24]
    raise ValueError("3DES key must be 16 or 24 bytes")


def tdes_encrypt_block(block8, key):
    k1, k2, k3 = triple_des_keys(key)
    detail = _td()
    if detail:
        TRACER.in_detail = False
        _t("Split the key into three DES keys",
           ["a 16-byte key gives K1, K2, K1; a 24-byte key gives K1, K2, K3",
            "K1 = %s   K2 = %s   K3 = %s" % (k1.hex(), k2.hex(), k3.hex())],
           vin=key.hex(), vout="%d bytes -> 3 x 8 bytes" % len(key),
           code=triple_des_keys)
    b = _des_block(block8, _des_subkeys(k1), decrypt=False)
    if detail:
        _t("Stage 1: DES encrypt with K1",
           ["a full 16-round DES pass over the block"],
           vin=block8.hex(), vout=b.hex(), code=tdes_encrypt_block)
    b = _des_block(b, _des_subkeys(k2), decrypt=True)
    if detail:
        _t("Stage 2: DES DECRYPT with K2",
           ["the middle pass runs backwards: that is the E-D-E in 3DES"],
           vin="(stage 1 out)", vout=b.hex(), code=tdes_encrypt_block)
    b = _des_block(b, _des_subkeys(k3), decrypt=False)
    if detail:
        _t("Stage 3: DES encrypt with K3",
           ["when K1 = K2 = K3 the three passes cancel out and 3DES is"
            " exactly DES"],
           vin="(stage 2 out)", vout=b.hex(), code=tdes_encrypt_block)
        TRACER.in_detail = True
    return b


def tdes_decrypt_block(block8, key):
    k1, k2, k3 = triple_des_keys(key)
    detail = _td()
    if detail:
        TRACER.in_detail = False
        _t("Split the key into three DES keys",
           ["decryption runs the three stages in the opposite order",
            "K1 = %s   K2 = %s   K3 = %s" % (k1.hex(), k2.hex(), k3.hex())],
           vin=key.hex(), vout="%d bytes -> 3 x 8 bytes" % len(key),
           code=triple_des_keys)
    b = _des_block(block8, _des_subkeys(k3), decrypt=True)
    if detail:
        _t("Stage 1: DES decrypt with K3", ["undo the last encryption pass"],
           vin=block8.hex(), vout=b.hex(), code=tdes_decrypt_block)
    b = _des_block(b, _des_subkeys(k2), decrypt=False)
    if detail:
        _t("Stage 2: DES encrypt with K2", ["undo the middle (backwards) pass"],
           vin="(stage 1 out)", vout=b.hex(), code=tdes_decrypt_block)
    b = _des_block(b, _des_subkeys(k1), decrypt=True)
    if detail:
        _t("Stage 3: DES decrypt with K1", ["undo the first encryption pass"],
           vin="(stage 2 out)", vout=b.hex(), code=tdes_decrypt_block)
        TRACER.in_detail = True
    return b


# ----------------------------------------------------------------------------
# AES (FIPS 197) implemented from scratch. S-boxes are computed, not copied.
# ----------------------------------------------------------------------------


def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_pow(a, n):
    r = 1
    while n:
        if n & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        n >>= 1
    return r


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_aes_sboxes():
    sbox = [0] * 256
    inv = [0] * 256
    for x in range(256):
        y = 0 if x == 0 else _gf_pow(x, 254)
        s = y ^ _rotl8(y, 1) ^ _rotl8(y, 2) ^ _rotl8(y, 3) ^ _rotl8(y, 4) ^ 0x63
        sbox[x] = s
        inv[s] = x
    return sbox, inv


_AES_SBOX, _AES_INV_SBOX = _build_aes_sboxes()


def _aes_key_expansion(key):
    nk = len(key) // 4
    if nk not in (4, 6, 8):
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [_AES_SBOX[b] for b in temp]
            temp[0] ^= rcon
            rcon = _gf_mul(rcon, 2)
        elif nk > 6 and i % nk == 4:
            temp = [_AES_SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    round_keys = []
    for r in range(nr + 1):
        rk = [0] * 16
        for c in range(4):
            for row in range(4):
                rk[4 * c + row] = w[4 * r + c][row]
        round_keys.append(rk)
    return round_keys, nr


def _aes_shift_rows(s):
    for r in range(1, 4):
        row = [s[4 * c + r] for c in range(4)]
        row = row[r:] + row[:r]
        for c in range(4):
            s[4 * c + r] = row[c]


def _aes_inv_shift_rows(s):
    for r in range(1, 4):
        row = [s[4 * c + r] for c in range(4)]
        row = row[-r:] + row[:-r]
        for c in range(4):
            s[4 * c + r] = row[c]


def _aes_mix_columns(s):
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        s[4 * c + 0] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
        s[4 * c + 1] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
        s[4 * c + 2] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
        s[4 * c + 3] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)


def _aes_inv_mix_columns(s):
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        s[4 * c + 0] = (_gf_mul(a[0], 14) ^ _gf_mul(a[1], 11)
                        ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9))
        s[4 * c + 1] = (_gf_mul(a[0], 9) ^ _gf_mul(a[1], 14)
                        ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13))
        s[4 * c + 2] = (_gf_mul(a[0], 13) ^ _gf_mul(a[1], 9)
                        ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11))
        s[4 * c + 3] = (_gf_mul(a[0], 11) ^ _gf_mul(a[1], 13)
                        ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14))


def aes_encrypt_block(block16, key):
    rks, nr = _aes_key_expansion(key)
    if _td():
        _t("Key expansion",
           ["the %d-byte key becomes %d round keys of 16 bytes each"
            % (len(key), nr + 1),
            "round key 0  : %s" % fmt_state(rks[0]),
            "round key %d : %s" % (nr, fmt_state(rks[nr]))],
           vin=key.hex(), vout="%d round keys" % (nr + 1),
           code=_aes_key_expansion)
    s = [block16[i] ^ rks[0][i] for i in range(16)]
    if _td():
        _t("AddRoundKey 0 (XOR the block with round key 0)",
           ["the block is XORed byte by byte with the first round key"],
           vin=block16.hex(), vout=fmt_state(s), code=aes_encrypt_block)
    for rnd in range(1, nr):
        before = fmt_state(s)
        sb = [_AES_SBOX[b] for b in s]
        sr = list(sb)
        _aes_shift_rows(sr)
        mc = list(sr)
        _aes_mix_columns(mc)
        s = [mc[i] ^ rks[rnd][i] for i in range(16)]
        if _td() and rnd == 1:
            _t("Round 1 - SubBytes",
               ["every byte is replaced through the S-box (built in GF(2^8),"
                " not copied from a table)"],
               vin=before, vout=fmt_state(sb), code=aes_encrypt_block)
            _t("Round 1 - ShiftRows",
               ["row 0 stays, row 1 shifts left 1, row 2 by 2, row 3 by 3"],
               vin=fmt_state(sb), vout=fmt_state(sr), code=aes_encrypt_block)
            _t("Round 1 - MixColumns",
               ["each column is multiplied by a fixed matrix in GF(2^8), so"
                " every byte spreads into its whole column"],
               vin=fmt_state(sr), vout=fmt_state(mc), code=aes_encrypt_block)
            _t("Round 1 - AddRoundKey",
               ["XOR byte by byte with round key 1",
                "round key 1: %s" % fmt_state(rks[rnd])],
               vin=fmt_state(mc), vout=fmt_state(s), code=aes_encrypt_block)
    if _td() and nr > 2:
        _t("Rounds 2 to %d" % (nr - 1),
           ["the same four moves (SubBytes, ShiftRows, MixColumns,"
            " AddRoundKey) with round keys 2..%d" % (nr - 1),
            "state after those rounds: %s" % fmt_state(s)],
           vin="round keys 2..%d" % (nr - 1), vout=fmt_state(s),
           code=aes_encrypt_block)
    before = fmt_state(s)
    sb = [_AES_SBOX[b] for b in s]
    sr = list(sb)
    _aes_shift_rows(sr)
    s = [sr[i] ^ rks[nr][i] for i in range(16)]
    if _td():
        _t("Final round %d (no MixColumns)" % nr,
           ["SubBytes, ShiftRows, then XOR with the last round key"],
           vin=before, vout=fmt_state(s), code=aes_encrypt_block)
        _t("AES block done",
           ["the 16-byte state is the ciphertext block"],
           vin=fmt_state(s), vout=bytes(s).hex(), code=aes_encrypt_block)
    return bytes(s)


def aes_decrypt_block(block16, key):
    rks, nr = _aes_key_expansion(key)
    if _td():
        _t("Key expansion",
           ["the %d-byte key becomes %d round keys; decryption uses them"
            " from the last to the first" % (len(key), nr + 1),
            "round key %d : %s" % (nr, fmt_state(rks[nr]))],
           vin=key.hex(), vout="%d round keys" % (nr + 1),
           code=_aes_key_expansion)
    s = [block16[i] ^ rks[nr][i] for i in range(16)]
    if _td():
        _t("AddRoundKey %d (XOR the block with the last round key)" % nr,
           ["decryption starts from the end of the key schedule"],
           vin=block16.hex(), vout=fmt_state(s), code=aes_decrypt_block)
    for rnd in range(nr - 1, 0, -1):
        before = fmt_state(s)
        sr = list(s)
        _aes_inv_shift_rows(sr)
        sb = [_AES_INV_SBOX[b] for b in sr]
        ar = [sb[i] ^ rks[rnd][i] for i in range(16)]
        mc = list(ar)
        _aes_inv_mix_columns(mc)
        s = mc
        if _td() and rnd == nr - 1:
            _t("Round %d - InvShiftRows" % rnd,
               ["row 0 stays, row 1 shifts right 1, row 2 by 2, row 3 by 3"],
               vin=before, vout=fmt_state(sr), code=aes_decrypt_block)
            _t("Round %d - InvSubBytes" % rnd,
               ["every byte is replaced through the inverse S-box"],
               vin=fmt_state(sr), vout=fmt_state(sb), code=aes_decrypt_block)
            _t("Round %d - AddRoundKey" % rnd,
               ["XOR with round key %d" % rnd],
               vin=fmt_state(sb), vout=fmt_state(ar), code=aes_decrypt_block)
            _t("Round %d - InvMixColumns" % rnd,
               ["undo the column mixing with the inverse matrix"],
               vin=fmt_state(ar), vout=fmt_state(mc), code=aes_decrypt_block)
    if _td() and nr > 2:
        _t("Rounds %d down to 1" % (nr - 1),
           ["the same four inverse moves with round keys %d..1"
            % (nr - 1),
            "state after those rounds: %s" % fmt_state(s)],
           vin="round keys %d..1" % (nr - 1), vout=fmt_state(s),
           code=aes_decrypt_block)
    before = fmt_state(s)
    sr = list(s)
    _aes_inv_shift_rows(sr)
    sb = [_AES_INV_SBOX[b] for b in sr]
    s = [sb[i] ^ rks[0][i] for i in range(16)]
    if _td():
        _t("Final round (no InvMixColumns)",
           ["InvShiftRows, InvSubBytes, then XOR with round key 0"],
           vin=before, vout=fmt_state(s), code=aes_decrypt_block)
        _t("AES block done",
           ["the 16-byte state is the plaintext block"],
           vin=fmt_state(s), vout=bytes(s).hex(), code=aes_decrypt_block)
    return bytes(s)


# ----------------------------------------------------------------------------
# Block modes, padding, input/output encodings
# ----------------------------------------------------------------------------

BLOCK_SIZES = {"des": 8, "3des": 8, "aes": 16}


def _block_functions(algo):
    if algo == "des":
        return des_encrypt_block, des_decrypt_block
    if algo == "3des":
        return tdes_encrypt_block, tdes_decrypt_block
    return aes_encrypt_block, aes_decrypt_block


def pad(data, bs, scheme):
    rem = len(data) % bs
    if scheme == "pkcs7":
        n = bs - rem
        return data + bytes([n]) * n
    if scheme == "zeros":
        return data if rem == 0 else data + b"\x00" * (bs - rem)
    if rem != 0:
        raise ValueError(
            "Input length %d is not a multiple of the %d-byte block; "
            "choose pkcs7 or zeros padding" % (len(data), bs))
    return data


def unpad(data, bs, scheme):
    if scheme == "pkcs7":
        if not data or len(data) % bs:
            raise ValueError("Bad PKCS#7 padded length")
        n = data[-1]
        if n < 1 or n > bs or data[-n:] != bytes([n]) * n:
            raise ValueError("Invalid PKCS#7 padding (wrong key or data?)")
        return data[:-n]
    if scheme == "zeros":
        return data.rstrip(b"\x00")
    return data


def block_crypt(data, algo, key, mode, iv, decrypt):
    enc, dec = _block_functions(algo)
    bs = BLOCK_SIZES[algo]
    if len(data) % bs:
        raise ValueError("Data length must be a multiple of %d bytes" % bs)
    fn = dec if decrypt else enc
    nblocks = len(data) // bs
    out = []
    if mode == "ecb":
        for i in range(nblocks):
            block = data[i * bs:(i + 1) * bs]
            if TRACER is not None:
                TRACER.begin_block(i)
            res = fn(block, key)
            if TRACER is not None and i > 0:
                _t("Block %d of %d - ECB %s"
                   % (i + 1, nblocks, "decrypt" if decrypt else "encrypt"),
                   ["ECB has no chaining: this block is processed on its own,"
                    " which is why equal blocks give equal ciphertext"],
                   vin=fmt_hex(block), vout=fmt_hex(res), code=block_crypt)
            out.append(res)
    else:
        if iv is None or len(iv) != bs:
            raise ValueError("CBC mode needs an IV of %d bytes" % bs)
        prev = iv
        for i in range(nblocks):
            block = data[i * bs:(i + 1) * bs]
            source = "the IV" if i == 0 else "ciphertext block %d" % i
            if TRACER is not None:
                TRACER.begin_block(i)
            if decrypt:
                raw = dec(block, key)
                res = bytes(a ^ b for a, b in zip(raw, prev))
                if TRACER is not None:
                    if i > 0:
                        _t("Block %d of %d - decrypt the block"
                           % (i + 1, nblocks),
                           ["the same block cipher as block 1, new input"],
                           vin=fmt_hex(block), vout=fmt_hex(raw),
                           code=block_crypt)
                    _t("Block %d of %d - XOR with %s" % (i + 1, nblocks, source),
                       ["undo the chaining: XOR the decrypted block with %s"
                        % source],
                       vin="%s ^ %s" % (fmt_hex(raw), fmt_hex(prev)),
                       vout=fmt_hex(res), code=block_crypt)
                prev = block
            else:
                x = bytes(a ^ b for a, b in zip(block, prev))
                if TRACER is not None:
                    _t("Block %d of %d - XOR with %s" % (i + 1, nblocks, source),
                       ["chaining makes every block depend on all the blocks"
                        " before it"],
                       vin="%s ^ %s" % (fmt_hex(block), fmt_hex(prev)),
                       vout=fmt_hex(x), code=block_crypt)
                res = enc(x, key)
                if TRACER is not None and i > 0:
                    _t("Block %d of %d - encrypt the XORed block"
                       % (i + 1, nblocks),
                       ["the same block cipher as block 1, new input"],
                       vin=fmt_hex(x), vout=fmt_hex(res), code=block_crypt)
                prev = res
            out.append(res)
    return b"".join(out)


def decode_input(text, fmt):
    if fmt == "text":
        return text.encode("utf-8")
    if fmt == "hex":
        return _friendly_hex(text, "the input")
    if fmt == "base64":
        try:
            return base64.b64decode("".join(text.split()), validate=True)
        except binascii.Error:
            raise ValueError("the input is not valid base64")
    raise ValueError("unknown input format " + fmt)


def encode_output(data, fmt):
    if fmt == "hex":
        return data.hex()
    if fmt == "base64":
        return base64.b64encode(data).decode("ascii")
    if fmt != "text":
        raise ValueError("unknown output format '%s' (use text, hex or base64)" % fmt)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("the result is not valid UTF-8 text (wrong key/mode, or binary data). Use --out-format hex or base64")


def printable_or_none(data):
    try:
        t = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if all(ch.isprintable() or ch in "\r\n\t" for ch in t):
        return t
    return None

# ----------------------------------------------------------------------------
# Classical ciphers (letters only, A-Z). Educational: trivially breakable.
# ----------------------------------------------------------------------------


def caesar(text, shift, decrypt=False):
    if not 1 <= shift <= 25:
        raise ValueError("Caesar shift must be between 1 and 25")
    _t("Check the shift",
       ["the shift has to be a whole number from 1 to 25",
        "shift = %d, so the run continues" % shift],
       vin="shift = %d" % shift, vout="valid", code=caesar)
    applied = -shift if decrypt else shift
    if decrypt:
        _t("Turn the shift around for decryption",
           ["decrypting is encrypting by -%d: the alphabet is walked backwards" % shift],
           vin="+%d" % shift, vout="%+d" % applied, code=caesar)
    out = []
    shown = []
    for ch in text:
        if "a" <= ch <= "z":
            new = chr((ord(ch) - 97 + applied) % 26 + 97)
        elif "A" <= ch <= "Z":
            new = chr((ord(ch) - 65 + applied) % 26 + 65)
        else:
            new = ch
        if TRACER is not None and len(shown) < 6:
            if ch == new:
                shown.append("%r -> %r  (not a letter, copied as it is)" % (ch, new))
            else:
                base = 97 if "a" <= ch <= "z" else 65
                shown.append("%s  %d %+d = %d -> %s"
                             % (ch, ord(ch) - base, applied,
                                (ord(ch) - base + applied) % 26, new))
        out.append(new)
    result = "".join(out)
    if TRACER is not None:
        more = ["... %d characters in total" % len(text)] if len(text) > 6 else []
        _t("Walk every character and shift the letters",
           ["A-Z and a-z move %+d places around the alphabet (mod 26);"
            " anything else is copied" % applied] + shown + more,
           vin=fmt_text(text), vout=fmt_text(result), code=caesar)
    return result


def _playfair_square(keyword, ij):
    dropped = "J" if ij == "i" else "I"
    seen = []
    for ch in (keyword + "ABCDEFGHIJKLMNOPQRSTUVWXYZ").upper():
        if ch == dropped or not ch.isalpha():
            continue
        if ch not in seen:
            seen.append(ch)
    return [seen[r * 5:(r + 1) * 5] for r in range(5)]


def _playfair_prepare(text, ij):
    dropped = "J" if ij == "i" else "I"
    kept = "I" if ij == "i" else "J"
    clean = [ch if ch != dropped else kept
             for ch in text.upper() if ch.isalpha()]
    pairs = []
    i = 0
    while i < len(clean):
        a = clean[i]
        b = clean[i + 1] if i + 1 < len(clean) else None
        if b is None:
            pairs.append((a, "X" if a != "X" else "Q"))
            i += 1
        elif a == b:
            pairs.append((a, "X" if a != "X" else "Q"))
            i += 1
        else:
            pairs.append((a, b))
            i += 2
    return pairs


def _playfair_pos(square, ch):
    for r in range(5):
        for c in range(5):
            if square[r][c] == ch:
                return r, c
    raise ValueError("letter not in square")


def playfair(text, keyword, ij="i", decrypt=False):
    if not keyword or not any(ch.isalpha() for ch in keyword):
        raise ValueError("Playfair needs a keyword with letters")
    square = _playfair_square(keyword, ij)
    if TRACER is not None:
        dropped = "J" if ij == "i" else "I"
        _t("Build the 5x5 square",
           ["the keyword goes in first (repeated letters dropped), then the"
            " rest of the alphabet",
            "%s is left out of the square (the I/J rule)" % dropped,
            "   ".join("".join(row) for row in square)],
           vin="keyword = %r" % keyword, vout="25 letters in a 5x5 grid",
           code=_playfair_square)
    pairs = _playfair_prepare(text, ij)
    if TRACER is not None:
        shown = ["   ".join("".join(p) for p in pairs[:10])]
        more = ["... %d digraphs in total" % len(pairs)] if len(pairs) > 10 else []
        _t("Cut the text into digraphs",
           ["letters only, uppercased, %s merged into %s"
            % ("J" if ij == "i" else "I", "I" if ij == "i" else "J"),
            "a doubled letter or a single leftover letter gets X (or Q)"
            " as filler"] + shown + more,
           vin=fmt_text(text), vout="%d digraphs" % len(pairs),
           code=_playfair_prepare)
    out = []
    rules = []
    for a, b in pairs:
        r1, c1 = _playfair_pos(square, a)
        r2, c2 = _playfair_pos(square, b)
        if r1 == r2:
            step = -1 if decrypt else 1
            x = square[r1][(c1 + step) % 5]
            y = square[r2][(c2 + step) % 5]
            rule = "same row, one step %s" % ("back" if decrypt else "right")
        elif c1 == c2:
            step = -1 if decrypt else 1
            x = square[(r1 + step) % 5][c1]
            y = square[(r2 + step) % 5][c2]
            rule = "same column, one step %s" % ("up" if decrypt else "down")
        else:
            x = square[r1][c2]
            y = square[r2][c1]
            rule = "rectangle, keep rows and swap columns"
        out.append(x)
        out.append(y)
        if TRACER is not None and len(rules) < 8:
            rules.append("%s%s (%d,%d)(%d,%d) %s -> %s%s"
                         % (a, b, r1, c1, r2, c2, rule, x, y))
    result = "".join(out)
    if TRACER is not None:
        more = ["... %d digraphs in total" % len(pairs)] if len(pairs) > 8 else []
        _t("Apply one of three rules to each digraph",
           ["same row: shift right  |  same column: shift down  |"
            "  otherwise: take the other two corners"] + rules + more,
           vin="%d digraphs" % len(pairs), vout=fmt_text(result), code=playfair)
    return result


def _mat_det(m):
    n = len(m)
    if n == 1:
        return m[0][0]
    if n == 2:
        return m[0][0] * m[1][1] - m[0][1] * m[1][0]
    total = 0
    for j in range(n):
        minor = [[m[i][k] for k in range(n) if k != j]
                 for i in range(1, n)]
        total += ((-1) ** j) * m[0][j] * _mat_det(minor)
    return total


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return abs(a)


def hill_check_matrix(matrix):
    n = len(matrix)
    if n < 2 or any(len(row) != n for row in matrix):
        raise ValueError("Hill key matrix must be square (2x2, 3x3, ...)")
    det = _mat_det(matrix) % 26
    if _gcd(det, 26) != 1:
        raise ValueError(
            "Matrix is not invertible mod 26 (det = %d shares a factor "
            "with 26). Pick other key values." % det)
    return det


def _mat_inv_mod26(m):
    n = len(m)
    det = _mat_det(m) % 26
    hill_check_matrix(m)
    inv_det = pow(det, -1, 26)
    adj = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            minor = [[m[r][c] for c in range(n) if c != j]
                     for r in range(n) if r != i]
            cofactor = ((-1) ** (i + j)) * (_mat_det(minor) if n > 1 else 1)
            adj[j][i] = (cofactor * inv_det) % 26
    return adj


def hill(text, matrix, decrypt=False):
    det = hill_check_matrix(matrix)
    n = len(matrix)
    if TRACER is not None:
        _t("Check the key matrix",
           ["the matrix has to be invertible mod 26, otherwise decryption"
            " is impossible",
            "det = %d, gcd(%d, 26) = 1, so it is invertible" % (det, det),
            "matrix: " + fmt_matrix(matrix)],
           vin="%dx%d matrix" % (n, n), vout="det = %d, invertible" % det,
           code=hill_check_matrix)
    m = _mat_inv_mod26(matrix) if decrypt else [row[:] for row in matrix]
    if TRACER is not None and decrypt:
        _t("Invert the matrix mod 26",
           ["decryption multiplies by the inverse matrix",
            "inverse: " + fmt_matrix(m)],
           vin=fmt_matrix(matrix), vout=fmt_matrix(m), code=_mat_inv_mod26)
    nums = [ord(ch) - 65 for ch in text.upper() if ch.isalpha()]
    if not nums:
        raise ValueError("Hill needs at least one letter of input")
    if TRACER is not None:
        shown = " ".join(str(v) for v in nums[:16])
        if len(nums) > 16:
            shown += " ..."
        _t("Turn the letters into numbers",
           ["A=0, B=1, ... Z=25; anything that is not a letter is dropped",
            "numbers: " + shown],
           vin=fmt_text(text), vout="%d numbers" % len(nums), code=hill)
    padded = 0
    while len(nums) % n:
        nums.append(23)  # pad with X
        padded += 1
    if TRACER is not None and padded:
        _t("Pad with X to fill the last block",
           ["the input has to be a multiple of %d numbers; %d X added"
            " (X = 23)" % (n, padded)],
           vin="%d numbers" % (len(nums) - padded),
           vout="%d numbers" % len(nums), code=hill)
    out = []
    shown = []
    for i in range(0, len(nums), n):
        block = nums[i:i + n]
        vals = [sum(m[r][c] * block[c] for c in range(n)) % 26 for r in range(n)]
        out.extend(chr(v + 65) for v in vals)
        if TRACER is not None and len(shown) < 4:
            shown.append("%s x matrix = %s -> %s"
                         % (block, vals, "".join(chr(v + 65) for v in vals)))
    result = "".join(out)
    if TRACER is not None:
        blocks = len(nums) // n
        more = ["... %d blocks in total" % blocks] if blocks > 4 else []
        _t("Multiply each block by the matrix mod 26",
           ["each group of %d numbers is one block; every output number is"
            " one row of the matrix times that block" % n] + shown + more,
           vin="%d block%s" % (blocks, "" if blocks == 1 else "s"),
           vout=fmt_text(result), code=hill)
    return result


def parse_matrix(spec):
    rows = [r.strip() for r in spec.split(";") if r.strip()]
    matrix = []
    for r in rows:
        matrix.append([int(x) for x in r.replace(",", " ").split()])
    hill_check_matrix(matrix)
    return matrix

# ----------------------------------------------------------------------------
# Key handling for DES / 3DES / AES
# ----------------------------------------------------------------------------

KEY_SIZES = {"des": (8,), "3des": (16, 24), "aes": (16, 24, 32)}


def _fit_key(raw, size):
    if len(raw) == size:
        return raw
    if len(raw) < size:
        return raw + b"\x00" * (size - len(raw))
    return raw[:size]


def _friendly_hex(text, what):
    cleaned = "".join(text.split())
    if cleaned[:2].lower() == "0x":
        cleaned = cleaned[2:]
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        raise ValueError("%s is not valid hex (use only 0-9 a-f, an even number of digits)" % what)


def make_key(algo, key_text, key_format, keybits=None, warnings=None):
    if not key_text:
        raise ValueError("a key is required (--key)")
    if key_format == "hex":
        raw = _friendly_hex(key_text, "the key")
        allowed = KEY_SIZES[algo]
        if len(raw) not in allowed:
            raise ValueError(
                "%s key in hex must be exactly %s bytes" %
                (algo.upper(), " or ".join(str(a) for a in allowed)))
        return raw
    if key_format == "base64":
        try:
            raw = base64.b64decode("".join(key_text.split()), validate=True)
        except binascii.Error:
            raise ValueError("the key is not valid base64")
    else:
        raw = key_text.encode("utf-8")
    if not raw:
        raise ValueError("the key is empty")
    size = 8 if algo == "des" else 24 if algo == "3des" else \
        {128: 16, 192: 24, 256: 32}.get(keybits or 256, 32)
    if warnings is not None:
        if len(raw) < size:
            warnings.append("key is %d bytes, zero-padded to %d: weak. Use a full-length hex key." % (len(raw), size))
        elif len(raw) > size:
            warnings.append("key is %d bytes, cut to the first %d bytes." % (len(raw), size))
    return _fit_key(raw, size)


# ----------------------------------------------------------------------------
# Known-answer self tests (official vectors)
# ----------------------------------------------------------------------------


def self_test():
    checks = []

    def check(name, got, want):
        checks.append((name, got == want, got, want))

    check("Caesar", caesar("HELLO", 3), "KHOOR")
    check("Playfair", playfair("INSTRUMENTS", "MONARCHY")[:2], "GA")
    check("Hill", hill("ACT", [[6, 24, 1], [13, 16, 10], [20, 17, 15]]), "POH")
    check("Hill decrypt",
          hill("POH", [[6, 24, 1], [13, 16, 10], [20, 17, 15]], decrypt=True),
          "ACT")

    des_key = bytes.fromhex("133457799BBCDFF1")
    check("DES (FIPS)", des_encrypt_block(bytes.fromhex("0123456789ABCDEF"),
          des_key).hex(), "85e813540f0ab405")
    check("DES decrypt", des_decrypt_block(
          bytes.fromhex("85e813540f0ab405"), des_key).hex(), "0123456789abcdef")
    k1 = bytes.fromhex("0123456789ABCDEF")
    check("3DES = DES when K1=K2=K3",
          tdes_encrypt_block(bytes.fromhex("0123456789ABCDEF"), k1 + k1 + k1).hex(),
          des_encrypt_block(bytes.fromhex("0123456789ABCDEF"), k1).hex())

    check("AES-128 (FIPS-197)",
          aes_encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff"),
          bytes.fromhex("000102030405060708090a0b0c0d0e0f")).hex(),
          "69c4e0d86a7b0430d8cdb78070b4c55a")
    check("AES-192 (FIPS-197)",
          aes_encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff"),
          bytes.fromhex("000102030405060708090a0b0c0d0e0f1011121314151617")).hex(),
          "dda97ca4864cdfe06eaf70a0ec0d7191")
    check("AES-256 (FIPS-197)",
          aes_encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff"),
          bytes.fromhex("000102030405060708090a0b0c0d0e0f"
                        "101112131415161718191a1b1c1d1e1f")).hex(),
          "8ea2b7ca516745bfeafc49904b496089")
    cbc_key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    cbc_iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    cbc_pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    check("AES-128-CBC (SP 800-38A)",
          block_crypt(cbc_pt, "aes", cbc_key, "cbc", cbc_iv, False).hex(),
          "7649abac8119b246cee98e9b12e9197d")
    check("AES-128-CBC decrypt",
          block_crypt(bytes.fromhex("7649abac8119b246cee98e9b12e9197d"),
          "aes", cbc_key, "cbc", cbc_iv, True).hex(), cbc_pt.hex())
    check("MD5 (RFC 1321)", md5(b"abc").hex(),
          "900150983cd24fb0d6963f7d28e17f72")
    check("SHA-1 (FIPS 180-4)", sha1(b"abc").hex(),
          "a9993e364706816aba3e25717850c26c9cd0d89d")
    check("SHA-256 (FIPS 180-4)", sha256(b"abc").hex(),
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    check("SHA-512 (FIPS 180-4)", sha512(b"abc").hex(),
          "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
          "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    check("SHA3-256 (FIPS 202)", sha3_256(b"abc").hex(),
          "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    check("BLAKE2b (RFC 7693)", blake2b(b"abc").hex(),
          "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
          "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")
    check("HMAC-SHA256 (RFC 4231)", hmac_sha256(
          b"key", b"The quick brown fox jumps over the lazy dog").hex(),
          "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8")
    check("RSA (textbook vector)", pow(65, 17, 3233), 2790)
    check("RSA (textbook vector back)", pow(2790, 2753, 3233), 65)
    rsa_tmp = rsa_keygen(512)
    rsa_ct, _rsa_info = rsa_encrypt(rsa_tmp, b"scarcipher")
    check("RSA PKCS#1 round trip", rsa_decrypt(rsa_tmp, rsa_ct),
          b"scarcipher")
    rsa_sig = rsa_sign(rsa_tmp, b"scarcipher")
    check("RSA signature verifies",
          rsa_verify(rsa_tmp, b"scarcipher", rsa_sig), True)
    check("RSA signature rejects a change",
          rsa_verify(rsa_tmp, b"scarcipheR", rsa_sig), False)
    return checks


# ----------------------------------------------------------------------------
# Hash functions from scratch: MD5, SHA-1, SHA-256, SHA-512, SHA3-256,
# BLAKE2b and HMAC-SHA256. Every one is checked against the official
# vectors (run: scarcipher test). Hashing is not encryption: it cannot be
# undone, and a fast hash is the wrong tool for a password.
# ----------------------------------------------------------------------------

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF


def _as_bytes(data):
    if isinstance(data, str):
        return data.encode("utf-8")
    return bytes(data)


def _rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


def _rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK32


def _rotl64(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK64


def _rotr64(x, n):
    return ((x >> n) | (x << (64 - n))) & MASK64


def _md_pad(data, block, length_bytes, endian="big"):
    """Merkle-Damgard padding: 0x80, zeros, then the length in bits."""
    ml = len(data) * 8
    zeros = (block - length_bytes - 1 - len(data)) % block
    return (data + b"\x80" + b"\x00" * zeros
            + ml.to_bytes(length_bytes, endian))


def _first_primes(n):
    out = []
    c = 2
    while len(out) < n:
        if all(c % p for p in out if p * p <= c):
            out.append(c)
        c += 1
    return out


def _frac_root_bits(p, root, bits):
    """First `bits` bits of the fractional part of p**(1/root).

    Integer binary search, so the SHA constants are exact and the module
    still imports in milliseconds.
    """
    scale = 1 << bits
    target = p * scale ** root
    lo, hi = 0, 1 << ((target.bit_length() + root - 1) // root + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** root <= target:
            lo = mid
        else:
            hi = mid - 1
    return lo & (scale - 1)


_PRIMES80 = _first_primes(80)
_SHA256_K = [_frac_root_bits(p, 3, 32) for p in _PRIMES80[:64]]
_SHA256_H = [_frac_root_bits(p, 2, 32) for p in _PRIMES80[:8]]
_SHA512_K = [_frac_root_bits(p, 3, 64) for p in _PRIMES80]
_SHA512_H = [_frac_root_bits(p, 2, 64) for p in _PRIMES80[:8]]
_MD5_K = [int(abs(math.sin(i + 1)) * 4294967296.0) & MASK32 for i in range(64)]
_MD5_S = ([7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4
          + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4)


def _hash_trace_open(label, data, padded, block, code=None):
    n = len(padded) // block
    _t("Read the input",
       ["%s hashes bytes; text input is encoded as UTF-8" % label],
       vin="%d bytes" % len(data), vout=fmt_hex(data), code=code)
    _t("Pad the message",
       ["append 0x80, then zeros, then the length in bits (%d)"
        % (len(data) * 8),
        "the padding makes the input an exact multiple of %d bytes" % block],
       vin=fmt_hex(data), vout=fmt_hex(padded), code=code)
    _t("Split into blocks",
       ["%d block%s of %d bytes each"
        % (n, "" if n == 1 else "s", block)],
       vin="%d bytes" % len(padded), vout="%d block(s)" % n, code=code)
    return n


def _hash_trace_digest(digest, size_bytes):
    _t("Final digest",
       ["the working state is written out big-endian: %d bytes = %d bits"
        % (size_bytes, size_bytes * 8),
        "this hex string is what people compare, store and crack"],
       vin="%d bytes of state" % size_bytes, vout=digest.hex(), code=None)


def _state_hex(words, bits):
    w = bits // 4
    return " ".join(("%0*x" % (w, x)) for x in words)


def md5(data):
    """MD5 (RFC 1321). Broken: collisions are trivial, never use it."""
    data = _as_bytes(data)
    padded = _md_pad(data, 64, 8, "little")
    n = _hash_trace_open("MD5", data, padded, 64, code=md5)
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    for i in range(n):
        block = padded[i * 64:(i + 1) * 64]
        words = list(struct.unpack("<16I", block))
        a, b, c, d = state
        first = None
        for r in range(64):
            if r < 16:
                f = (b & c) | (~b & d)
                g = r
            elif r < 32:
                f = (d & b) | (~d & c)
                g = (5 * r + 1) % 16
            elif r < 48:
                f = b ^ c ^ d
                g = (3 * r + 5) % 16
            else:
                f = c ^ (b | (~d & MASK32))
                g = (7 * r) % 16
            f = (f + a + _MD5_K[r] + words[g]) & MASK32
            if r == 0:
                first = "round 1: F(b,c,d)=%08x, word %d, T=%08x, rotate %d" % (
                    f & MASK32, g, _MD5_K[r], _MD5_S[r])
            a, d, c, b = d, c, b, (b + _rotl32(f, _MD5_S[r])) & MASK32
        state = [(state[0] + a) & MASK32, (state[1] + b) & MASK32,
                 (state[2] + c) & MASK32, (state[3] + d) & MASK32]
        if TRACER is not None and i == 0:
            _t("Compress block 1 of %d" % n,
               ["64 rounds of add / rotate / nonlinear mix",
                first,
                "the 128-bit state is carried into the next block"],
               vin=fmt_hex(block), vout=_state_hex(state, 32), code=md5)
    digest = struct.pack("<4I", *state)
    _hash_trace_digest(digest, 16)
    return digest


def sha1(data):
    """SHA-1 (FIPS 180-4). Collisions are practical: do not use it."""
    data = _as_bytes(data)
    padded = _md_pad(data, 64, 8)
    n = _hash_trace_open("SHA-1", data, padded, 64, code=sha1)
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    for i in range(n):
        block = padded[i * 64:(i + 1) * 64]
        w = list(struct.unpack(">16I", block))
        for r in range(16, 80):
            w.append(_rotl32(w[r - 3] ^ w[r - 8] ^ w[r - 14] ^ w[r - 16], 1))
        a, b, c, d, e = state
        first = None
        for r in range(80):
            if r < 20:
                f = (b & c) | (~b & d)
                k = 0x5A827999
            elif r < 40:
                f = b ^ c ^ d
                k = 0x6ED9EBA1
            elif r < 60:
                f = (b & c) | (b & d) | (c & d)
                k = 0x8F1BBCDC
            else:
                f = b ^ c ^ d
                k = 0xCA62C1D6
            temp = (_rotl32(a, 5) + (f & MASK32) + e + k + w[r]) & MASK32
            if r == 0:
                first = "round 1: W[0]=%08x, K=%08x, rotl(a,5)=%08x" % (
                    w[0], k, _rotl32(a, 5))
            e, d, c, b, a = d, c, _rotl32(b, 30), a, temp
        state = [(x + y) & MASK32 for x, y in
                 zip(state, (a, b, c, d, e))]
        if TRACER is not None and i == 0:
            _t("Compress block 1 of %d" % n,
               ["80 rounds; the message schedule expands 16 words into 80",
                first],
               vin=fmt_hex(block), vout=_state_hex(state, 32), code=sha1)
    digest = b"".join(x.to_bytes(4, "big") for x in state)
    _hash_trace_digest(digest, 20)
    return digest


def sha256(data):
    """SHA-256 (FIPS 180-4). Fine for integrity, too fast for passwords."""
    data = _as_bytes(data)
    padded = _md_pad(data, 64, 8)
    n = _hash_trace_open("SHA-256", data, padded, 64, code=sha256)
    state = list(_SHA256_H)
    for i in range(n):
        block = padded[i * 64:(i + 1) * 64]
        w = list(struct.unpack(">16I", block))
        for r in range(16, 64):
            s0 = _rotr32(w[r - 15], 7) ^ _rotr32(w[r - 15], 18) \
                ^ (w[r - 15] >> 3)
            s1 = _rotr32(w[r - 2], 17) ^ _rotr32(w[r - 2], 19) \
                ^ (w[r - 2] >> 10)
            w.append((w[r - 16] + s0 + w[r - 7] + s1) & MASK32)
        a, b, c, d, e, f, g, h = state
        first = None
        for r in range(64):
            s1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            ch = (e & f) ^ ((~e & MASK32) & g)
            t1 = (h + s1 + ch + _SHA256_K[r] + w[r]) & MASK32
            s0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & MASK32
            if r == 0:
                first = "round 1: T1=%08x (h+Sigma1+Ch+K+W), T2=%08x (Sigma0+Maj)" % (t1, t2)
            h, g, f, e, d, c, b, a = (
                g, f, e, (d + t1) & MASK32, c, b, a, (t1 + t2) & MASK32)
        state = [(x + y) & MASK32 for x, y in
                 zip(state, (a, b, c, d, e, f, g, h))]
        if TRACER is not None and i == 0:
            _t("Compress block 1 of %d" % n,
               ["64 rounds over eight 32-bit working words",
                first],
               vin=fmt_hex(block), vout=_state_hex(state, 32), code=sha256)
    digest = b"".join(x.to_bytes(4, "big") for x in state)
    _hash_trace_digest(digest, 32)
    return digest


def sha512(data):
    """SHA-512 (FIPS 180-4): 64-bit words, 128-byte blocks."""
    data = _as_bytes(data)
    padded = _md_pad(data, 128, 16)
    n = _hash_trace_open("SHA-512", data, padded, 128, code=sha512)
    state = list(_SHA512_H)
    for i in range(n):
        block = padded[i * 128:(i + 1) * 128]
        w = list(struct.unpack(">16Q", block))
        for r in range(16, 80):
            s0 = _rotr64(w[r - 15], 1) ^ _rotr64(w[r - 15], 8) \
                ^ (w[r - 15] >> 7)
            s1 = _rotr64(w[r - 2], 19) ^ _rotr64(w[r - 2], 61) \
                ^ (w[r - 2] >> 6)
            w.append((w[r - 16] + s0 + w[r - 7] + s1) & MASK64)
        a, b, c, d, e, f, g, h = state
        first = None
        for r in range(80):
            s1 = _rotr64(e, 14) ^ _rotr64(e, 18) ^ _rotr64(e, 41)
            ch = (e & f) ^ ((~e & MASK64) & g)
            t1 = (h + s1 + ch + _SHA512_K[r] + w[r]) & MASK64
            s0 = _rotr64(a, 28) ^ _rotr64(a, 34) ^ _rotr64(a, 39)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & MASK64
            if r == 0:
                first = "round 1: T1=%016x, T2=%016x" % (t1, t2)
            h, g, f, e, d, c, b, a = (
                g, f, e, (d + t1) & MASK64, c, b, a, (t1 + t2) & MASK64)
        state = [(x + y) & MASK64 for x, y in
                 zip(state, (a, b, c, d, e, f, g, h))]
        if TRACER is not None and i == 0:
            _t("Compress block 1 of %d" % n,
               ["80 rounds over eight 64-bit working words",
                first],
               vin=fmt_hex(block), vout=_state_hex(state, 64), code=sha512)
    digest = b"".join(x.to_bytes(8, "big") for x in state)
    _hash_trace_digest(digest, 64)
    return digest


_KECCAK_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]


def _keccak_f(a):
    """Keccak-f[1600]: 24 rounds of theta, rho, pi, chi, iota."""
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(
                    a[x + 5 * y], _KECCAK_ROT[x][y])
        a = [b[x + 5 * y]
             ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
             for y in range(5) for x in range(5)]
        a[0] ^= _KECCAK_RC[rnd]
    return a


def sha3_256(data):
    """SHA3-256 (FIPS 202): a sponge, not a Merkle-Damgard hash."""
    data = _as_bytes(data)
    rate = 136
    padded = bytearray(data)
    padded.append(0x06)
    while len(padded) % rate:
        padded.append(0x00)
    padded[-1] |= 0x80
    padded = bytes(padded)
    n = len(padded) // rate
    _t("Read the input",
       ["SHA3-256 is a sponge: it absorbs the message, then squeezes"],
       vin="%d bytes" % len(data), vout=fmt_hex(data), code=sha3_256)
    _t("Pad the message (pad10*1)",
       ["append 0x06 (SHA3 domain), zeros, then set the top bit of the last byte",
        "the rate is %d bytes, so the input is padded to a multiple of it" % rate],
       vin=fmt_hex(data), vout=fmt_hex(padded), code=sha3_256)
    _t("Split into blocks",
       ["%d block%s of %d bytes" % (n, "" if n == 1 else "s", rate)],
       vin="%d bytes" % len(padded), vout="%d block(s)" % n, code=sha3_256)
    state = [0] * 25
    for i in range(n):
        block = padded[i * rate:(i + 1) * rate]
        lanes = [int.from_bytes(block[j * 8:(j + 1) * 8], "little")
                 for j in range(rate // 8)]
        for j, lane in enumerate(lanes):
            state[j] ^= lane
        state = _keccak_f(state)
        if TRACER is not None and i == 0:
            _t("Absorb block 1 of %d and permute" % n,
               ["XOR the block into the state, then run Keccak-f[1600]:"
                " 24 rounds of theta, rho, pi, chi and iota",
                "capacity is 512 bits: an attacker cannot invert the sponge"],
               vin=fmt_hex(block),
               vout=_state_hex(state[:4], 64) + " ...", code=sha3_256)
    out = b"".join(state[j].to_bytes(8, "little") for j in range(4))
    digest = out[:32]
    _t("Squeeze the digest",
       ["read the first 32 bytes of the state as the digest"],
       vin="state lanes 0-3", vout=digest.hex(), code=sha3_256)
    return digest


_BLAKE2B_IV = [
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1, 0x510E527FADE682D1, 0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
]
_BLAKE2B_SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]


def _blake2b_compress(h, block, counter, last, rounds=12):
    m = list(struct.unpack("<16Q", block))
    v = list(h) + list(_BLAKE2B_IV)
    v[12] ^= counter & MASK64
    v[13] ^= (counter >> 64) & MASK64
    if last:
        v[14] ^= MASK64

    def g(i, j, k, l, x, y):
        v[i] = (v[i] + v[j] + x) & MASK64
        v[l] = _rotr64(v[l] ^ v[i], 32)
        v[k] = (v[k] + v[l]) & MASK64
        v[j] = _rotr64(v[j] ^ v[k], 24)
        v[i] = (v[i] + v[j] + y) & MASK64
        v[l] = _rotr64(v[l] ^ v[i], 16)
        v[k] = (v[k] + v[l]) & MASK64
        v[j] = _rotr64(v[j] ^ v[k], 63)

    for r in range(rounds):
        s = _BLAKE2B_SIGMA[r % 10]
        g(0, 4, 8, 12, m[s[0]], m[s[1]])
        g(1, 5, 9, 13, m[s[2]], m[s[3]])
        g(2, 6, 10, 14, m[s[4]], m[s[5]])
        g(3, 7, 11, 15, m[s[6]], m[s[7]])
        g(0, 5, 10, 15, m[s[8]], m[s[9]])
        g(1, 6, 11, 12, m[s[10]], m[s[11]])
        g(2, 7, 8, 13, m[s[12]], m[s[13]])
        g(3, 4, 9, 14, m[s[14]], m[s[15]])
    return [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]


def blake2b(data, digest_size=64):
    """BLAKE2b (RFC 7693), the 64-byte default."""
    data = _as_bytes(data)
    if not 1 <= digest_size <= 64:
        raise ValueError("BLAKE2b digest size must be 1-64 bytes")
    h = list(_BLAKE2B_IV)
    h[0] ^= 0x01010000 ^ digest_size
    n = max(1, (len(data) + 127) // 128)
    _t("Read the input",
       ["BLAKE2b is a HAIFA hash: every block is hashed with a counter"
        " and a last-block flag"],
       vin="%d bytes" % len(data), vout=fmt_hex(data), code=blake2b)
    _t("Set up the parameter block",
       ["digest length %d bytes, fanout 1, depth 1, no key" % digest_size,
        "these values are XORed into the first word of the initial state"],
       vin="digest size %d" % digest_size,
       vout=_state_hex(h[:4], 64) + " ...", code=blake2b)
    _t("Split into blocks",
       ["%d block%s of 128 bytes" % (n, "" if n == 1 else "s")],
       vin="%d bytes" % len(data), vout="%d block(s)" % n, code=blake2b)
    counter = 0
    for i in range(n):
        block = data[i * 128:(i + 1) * 128]
        last = i == n - 1
        if len(block) < 128:
            block = block + b"\x00" * (128 - len(block))
        counter += min(128, len(data) - i * 128)
        h = _blake2b_compress(h, block, counter, last)
        if TRACER is not None and i == 0:
            _t("Compress block 1 of %d" % n,
               ["12 rounds of the G mixing function over the 16-word block",
                "the counter (%d) stops an attacker reusing a block elsewhere"
                % counter],
               vin=fmt_hex(block), vout=_state_hex(h[:4], 64) + " ...",
               code=blake2b)
    digest = b"".join(x.to_bytes(8, "little") for x in h)[:digest_size]
    _t("Final digest",
       ["the state words are written out little-endian and cut to"
        " %d bytes" % digest_size],
       vin="8 words of state", vout=digest.hex(), code=blake2b)
    return digest


def hmac_sha256(key, data):
    """HMAC-SHA256 (RFC 2104): a keyed hash, not a password hash."""
    key = _as_bytes(key)
    data = _as_bytes(data)
    if not key:
        raise ValueError("HMAC needs a key (--hmac-key)")
    if len(key) > 64:
        key = sha256(key)
    padded = key + b"\x00" * (64 - len(key))
    ipad = bytes(b ^ 0x36 for b in padded)
    opad = bytes(b ^ 0x5C for b in padded)
    _t("Prepare the key",
       ["a key longer than the 64-byte block is hashed first, then padded",
        "the key is used twice: once XORed with 0x36, once with 0x5c"],
       vin=fmt_hex(_as_bytes(key)), vout=fmt_hex(padded))
    inner = sha256(ipad + data)
    _t("Inner hash: H(K xor ipad || message)",
       ["this binds the message to the key"],
       vin="%d + %d bytes" % (len(ipad), len(data)), vout=inner.hex())
    outer = sha256(opad + inner)
    _t("Outer hash: H(K xor opad || inner hash)",
       ["the outer pass stops length-extension tricks on the inner hash"],
       vin="%d + 32 bytes" % len(opad), vout=outer.hex())
    return outer


HASH_ALGOS = {
    "md5": {"fn": md5, "size": 16, "block": 64, "family": "Merkle-Damgard"},
    "sha1": {"fn": sha1, "size": 20, "block": 64, "family": "Merkle-Damgard"},
    "sha256": {"fn": sha256, "size": 32, "block": 64,
               "family": "Merkle-Damgard"},
    "sha512": {"fn": sha512, "size": 64, "block": 128,
               "family": "Merkle-Damgard"},
    "sha3-256": {"fn": sha3_256, "size": 32, "block": 136, "family": "sponge"},
    "blake2b": {"fn": blake2b, "size": 64, "block": 128, "family": "HAIFA"},
    "hmac-sha256": {"fn": None, "size": 32, "block": 64, "family": "keyed"},
}

HASH_NAMES = ["md5", "sha1", "sha256", "sha512", "sha3-256", "blake2b",
              "hmac-sha256"]


def hash_bytes(algo, data, key=None):
    """Hash `data` with `algo`, from scratch, recording the trace."""
    if algo not in HASH_ALGOS:
        raise ValueError("unknown hash %s (use: %s)"
                         % (algo, ", ".join(HASH_NAMES)))
    if algo == "hmac-sha256":
        return hmac_sha256(key or b"", data)
    return HASH_ALGOS[algo]["fn"](data)


# ----------------------------------------------------------------------------
# What a hash does not protect you from: how hashes leak, how they are
# cracked and looked up, and the fix. Shown after every hash run, and the
# `audit` command demonstrates a local rainbow table against a real digest.
# ----------------------------------------------------------------------------

HASH_LABEL = {
    "md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512",
    "sha3-256": "SHA3-256", "blake2b": "BLAKE2b", "hmac-sha256": "HMAC-SHA256",
}


def hash_label(algo):
    return HASH_LABEL.get(algo, str(algo).upper())


HASH_INFO = {
    "md5": {
        "status": "BROKEN",
        "bits": 128,
        "gpu": 100e9,
        "mode": "0",
        "verdict": "collisions take seconds, and it is the fastest hash to "
                   "brute-force (about 100 billion guesses per second on one "
                   "modern GPU)",
    },
    "sha1": {
        "status": "BROKEN",
        "bits": 160,
        "gpu": 50e9,
        "mode": "100",
        "verdict": "chosen-prefix collisions are practical (SHAttered, 2017), "
                   "so it no longer proves integrity, and it is still fast",
    },
    "sha256": {
        "status": "OK for integrity, WEAK for passwords",
        "bits": 256,
        "gpu": 20e9,
        "mode": "1400",
        "verdict": "no practical collision attack, but one GPU tries about 20 "
                   "billion candidates per second, so it is far too fast to "
                   "store a password",
    },
    "sha512": {
        "status": "OK for integrity, WEAK for passwords",
        "bits": 512,
        "gpu": 3e9,
        "mode": "1700",
        "verdict": "strong against collisions, but still a fast hash: about 3 "
                   "billion guesses per second per GPU",
    },
    "sha3-256": {
        "status": "OK for integrity, WEAK for passwords",
        "bits": 256,
        "gpu": 5e9,
        "mode": "17400",
        "verdict": "the sponge construction resists the length-extension "
                   "tricks of Merkle-Damgard hashes, but it is still fast",
    },
    "blake2b": {
        "status": "OK for integrity, WEAK for passwords",
        "bits": 512,
        "gpu": 8e9,
        "mode": "600",
        "verdict": "designed to be fast (Argon2 is built on it), which is "
                   "exactly wrong for storing passwords",
    },
    "hmac-sha256": {
        "status": "OK when the key stays secret",
        "bits": 256,
        "gpu": 20e9,
        "mode": "1450",
        "verdict": "keyed, so a dump without the key cannot be cracked "
                   "offline; if the key sits in the same database, it is just "
                   "SHA-256 again",
    },
}

DUMP_PATHS = [
    "SQL injection or a broken access check in the app",
    "a leaked database backup: an open S3 bucket, an exposed .sql/.bak dump, "
    "an old snapshot",
    "a read-only replica, analytics export or BI copy nobody watches",
    "logs, error pages, debug endpoints and .env files, or a commit in the "
    "git history",
    "malware, an insider, or a third party that holds the same data",
    "and then the dump is sold and re-shared: combolists of billions of "
    "email:password pairs circulate for years",
]

LOOKUP_PATHS = [
    "rainbow tables: precomputed chains of password -> hash. Free tables "
    "cover MD5 and NTLM up to 8 characters; bigger ones are terabytes",
    "online lookup services: crackstation.net (billions of hashes), "
    "hashes.com, md5decrypt.net, cmd5.com",
    "wordlists and rules: rockyou.txt (14 million real passwords), SecLists, "
    "weakpass, plus hashcat rules that add years, capitals and leetspeak",
    "GPU tools: hashcat and john the ripper, on a rented cloud GPU for a few "
    "dollars an hour",
    "for Windows NTLM there is a shortcut: pass-the-hash. The hash itself "
    "authenticates, so nobody has to crack it at all",
    "and even without cracking: credential stuffing, because people reuse "
    "passwords across sites",
]

FIX_STEPS = [
    ("salt", "a unique random salt per user, at least 16 bytes, stored next "
             "to the hash. Every password is hashed with its own salt, so a "
             "rainbow table is useless: the attacker would need one table per "
             "user, and two users with the same password get different hashes"),
    ("pepper", "one application-wide secret, at least 32 bytes, kept OUTSIDE "
               "the database (environment variable, KMS, HSM). Apply it as "
               "HMAC-SHA256(pepper, salt || password), or as the secret "
               "parameter of Argon2id. A database dump alone then cannot be "
               "cracked"),
    ("a slow KDF", "the real defence. bcrypt (cost 12+), scrypt "
                   "(N=2^15, r=8, p=1) or Argon2id (m=64 MiB, t=3, p=4), "
                   "tuned to 100-250 ms per hash on your hardware. bcrypt at "
                   "10 thousand guesses per second turns a one-hour crack "
                   "into centuries"),
    ("constant-time compare", "compare digests with hmac.compare_digest, not "
                              "==, so response timing does not leak bytes"),
    ("rate limit and MFA", "hashing does not stop credential stuffing; add "
                           "login throttling, MFA, and a breached-password "
                           "check (Have I Been Pwned k-anonymity API)"),
    ("migrate", "rehash on the next successful login, and mark which "
                "algorithm each row uses, so old rows can be upgraded"),
]


def _human_time(seconds):
    if seconds < 1:
        return "under a second"
    units = [("year", 31557600), ("day", 86400), ("hour", 3600),
             ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            n = seconds / size
            if n >= 1000:
                return "%.0f %ss" % (n, name)
            return "%.1f %ss" % (n, name) if n < 10 else "%.0f %ss" % (n, name)
    return "under a second"


def _crack_table(gpu):
    """Time to try every 8-character password of a 62-symbol alphabet."""
    space = 62 ** 8
    rows = [("8 characters, letters + digits (62^8 = %.1e)" % space,
             space / gpu)]
    rows.append(("8 lowercase letters (26^8 = %.1e)" % (26 ** 8),
                 (26 ** 8) / gpu))
    rows.append(("10 digits, like a phone number (10^10)",
                 (10 ** 10) / gpu))
    rows.append(("one word from rockyou.txt, 14 million entries",
                 (14e6) / gpu))
    return rows


def print_hash_advisory(algo, width=None):
    """After a hash run: how it leaks, how it is cracked, and the fix."""
    info = HASH_INFO.get(algo)
    if not info:
        return
    w = width or _term_width()
    print()
    print(bred("== What %s does not protect you from ==" % hash_label(algo)))
    line = grey("status : ") + (red(info["status"]) if "BROKEN" in info["status"]
                                else yellow(info["status"]))
    line += grey("   digest: %d bits" % info["bits"])
    print(line)
    for ln in textwrap.wrap(info["verdict"], w - 2):
        print(grey("  ") + ln)
    print()
    print(white("How the hash gets out of the database"))
    for i, item in enumerate(DUMP_PATHS, 1):
        for k, ln in enumerate(textwrap.wrap(item, w - 6)):
            print(grey("  %s " % ("%d." % i if k == 0 else "  ")) + ln)
    print()
    print(white("How it is turned back into the password"))
    for i, item in enumerate(LOOKUP_PATHS, 1):
        for k, ln in enumerate(textwrap.wrap(item, w - 6)):
            print(grey("  %s " % ("%d." % i if k == 0 else "  ")) + ln)
    print()
    print(white("Time to try the whole keyspace on one GPU "
                "(hashcat -m %s)" % info["mode"]))
    for label, secs in _crack_table(info["gpu"]):
        print(grey("  %-52s " % label) + red(_human_time(secs)))
    print()
    print(white("The fix, in the order that matters"))
    for name, text in FIX_STEPS:
        for k, ln in enumerate(textwrap.wrap(text, w - 26)):
            print(grey("  %-24s" % (name if k == 0 else "")) + ln)
    print()
    print(grey("  salting and peppering hide the password from tables and "
               "dumps."))
    print(grey("  only a slow KDF makes guessing expensive. Do both."))
    print()


DEMO_WORDS = [
    "123456", "password", "123456789", "12345678", "12345", "qwerty",
    "1234567", "111111", "1234567890", "123123", "abc123", "1234",
    "password1", "iloveyou", "1q2w3e4r", "000000", "qwerty123", "zaq12wsx",
    "dragon", "sunshine", "princess", "letmein", "654321", "monkey",
    "27653", "1qaz2wsx", "123321", "qwertyuiop", "superman", "asdfghjkl",
    "trustno1", "football", "baseball", "welcome", "shadow", "master",
    "hello", "freedom", "whatever", "qazwsx", "michael", "jennifer",
    "jordan", "harley", "ranger", "hunter", "buster", "soccer", "batman",
    "andrew", "tigger", "charlie", "robert", "thomas", "daniel", "matthew",
    "joshua", "amanda", "ashley", "nicole", "chelsea", "biteme", "summer",
    "ginger", "computer", "amor", "maggie", "mustang", "access", "flower",
    "merlin", "cookie", "banana", "chicken", "orange", "purple", "yellow",
    "secret", "admin", "root", "toor", "kali", "linux", "zenoth", "scar",
    "scarhub", "omar", "egypt", "cairo", "assiut", "matrix", "cipher",
    "crypto", "hacker", "cyber", "terminal", "kali2024", "kali2025",
    "password123", "admin123", "root123", "test123", "welcome1", "passw0rd",
    "p@ssw0rd", "iloveyou1", "letmein1", "qwerty1", "abc12345",
    "1q2w3e4r5t", "1qaz2wsx3edc", "zaq1zaq1", "qwe123", "asd123",
    "1q2w3e", "123qwe", "qwertyui", "123456a", "a123456", "654321a",
]

AUDIT_SPACES = {
    "md5": ["md5"],
    "sha1": ["sha1"],
    "sha256": ["sha256", "sha3-256"],
    "sha512": ["sha512", "blake2b"],
    "sha3-256": ["sha3-256", "sha256"],
    "blake2b": ["blake2b", "sha512"],
    "hmac-sha256": ["hmac-sha256"],
}


def detect_hash_algo(digest_hex):
    """Guess which algorithm produced a digest from its length."""
    n = len(digest_hex)
    return {32: ["md5"], 40: ["sha1"], 56: ["sha224"],
            64: ["sha256", "sha3-256", "blake2b-256"],
            96: ["sha384"], 128: ["sha512", "blake2b"]}.get(n, [])


def _demo_candidates(limit=20000):
    out = list(DEMO_WORDS)
    for i in range(10000):
        out.append("%04d" % i)
    for i in range(1900, 2030):
        out.append(str(i))
    return out[:limit]


def run_audit(digest_hex, algo=None, limit=20000):
    """Build a small local rainbow table and look the digest up in it."""
    digest_hex = "".join(digest_hex.split()).lower()
    try:
        raw = bytes.fromhex(digest_hex)
    except ValueError:
        raise ValueError("that is not a hex digest")
    if algo is None:
        cands = detect_hash_algo(digest_hex)
        if not cands:
            raise ValueError("unknown digest length (%d hex chars); pass "
                             "--algo" % len(digest_hex))
        algo = cands[0]
    if algo not in HASH_ALGOS:
        raise ValueError("unknown hash %s" % algo)
    words = _demo_candidates(limit)
    start = time.time()
    table = {}
    for w in words:
        table[hash_bytes(algo, w.encode("utf-8"))] = w
    elapsed = time.time() - start
    hit = table.get(raw)
    return {"algorithm": algo, "digest": digest_hex, "bits": len(raw) * 8,
            "candidates": detect_hash_algo(digest_hex), "table_size": len(words),
            "build_seconds": elapsed, "cracked": hit is not None,
            "plaintext": hit, "gpu": HASH_INFO[algo]["gpu"],
            "status": HASH_INFO[algo]["status"], "mode": HASH_INFO[algo]["mode"]}


def print_audit(res):
    print()
    print(bred("== Audit of a hash =="))
    print(grey("digest     : ") + white(res["digest"]))
    print(grey("looks like : ") + white(", ".join(res["candidates"]).upper()
                                       or res["algorithm"].upper())
          + grey("   (%d bits)" % res["bits"]))
    print(grey("tested as  : ") + white(res["algorithm"].upper())
          + grey("   status: " + res["status"]))
    print()
    print(white("Local rainbow table (offline, built here and now)"))
    print(grey("  entries : ") + white("%d common passwords and PINs"
                                       % res["table_size"]))
    print(grey("  built in: ") + white("%.2f s in pure Python (a GPU does "
                                       "this in microseconds)"
                                       % res["build_seconds"]))
    if res["cracked"]:
        print(grey("  result  : ") + red("CRACKED")
              + grey("  the password is ") + white(repr(res["plaintext"])))
        print()
        print(yellow("  Anyone who dumps this database reads this password in "
                     "milliseconds."))
        print(yellow("  If it is reused anywhere else, those accounts are "
                     "open too."))
    else:
        print(grey("  result  : ") + green("not in this small table"))
        print()
        print(grey("  Not in the table does not mean safe: the real tables "
                   "are billions of entries,"))
        print(grey("  and one GPU still tries about %s candidates per second."
                   % _human_rate(res["gpu"])))
    print()
    print(grey("  run: scarcipher hash --algo %s --audit \"your password\" "
               "to see the same audit for a hash you just made"
               % res["algorithm"]))
    print_hash_advisory(res["algorithm"])


def _human_rate(rate):
    for name, size in (("billion", 1e9), ("million", 1e6), ("thousand", 1e3)):
        if rate >= size:
            return "%.0f %s" % (rate / size, name)
    return "%.0f" % rate


# ----------------------------------------------------------------------------
# RSA (PKCS#1): key generation, encryption, decryption, signing and
# verification, from scratch. The maths is real; the padding is where
# textbook RSA falls apart, so PKCS#1 v1.5 and OAEP are both here.
# ----------------------------------------------------------------------------

RSA_MIN_BITS = 512
RSA_DEFAULT_BITS = 2048
_SMALL_PRIMES = _first_primes(168)


def _modinv(a, m):
    a %= m
    if a == 0:
        raise ValueError("not invertible")
    old_r, r = a, m
    old_s, s = 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ValueError("not invertible")
    return old_s % m


def _is_probable_prime(n, rounds=8):
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits, e=65537):
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if cand % e == 1:
            continue
        if _is_probable_prime(cand):
            return cand


def _hex_int(value):
    h = "%x" % value
    return h if len(h) % 2 == 0 else "0" + h


def _int_hex(text, what):
    cleaned = "".join(str(text).split()).lower()
    if cleaned[:2] == "0x":
        cleaned = cleaned[2:]
    try:
        return int(cleaned, 16)
    except ValueError:
        raise ValueError("%s is not valid hex" % what)


def rsa_keygen(bits=RSA_DEFAULT_BITS, e=65537):
    """Generate an RSA key pair. 2048 bits is the smallest sane size."""
    if bits < RSA_MIN_BITS:
        raise ValueError("RSA needs at least %d bits (use 2048 in real life)"
                         % RSA_MIN_BITS)
    if bits % 2:
        raise ValueError("the bit length must be even")
    while True:
        p = _gen_prime(bits // 2, e)
        q = _gen_prime(bits - bits // 2, e)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        lam = (p - 1) * (q - 1) // _gcd(p - 1, q - 1)
        if _gcd(e, lam) != 1:
            continue
        d = _modinv(e, lam)
        if (e * d) % lam != 1:
            continue
        return _normalize_key({
            "type": "scarcipher-rsa-private",
            "version": 1,
            "bits": bits,
            "n": _hex_int(n),
            "e": _hex_int(e),
            "d": _hex_int(d),
            "p": _hex_int(p),
            "q": _hex_int(q),
            "dp": _hex_int(d % (p - 1)),
            "dq": _hex_int(d % (q - 1)),
            "qinv": _hex_int(_modinv(q, p)),
        })


def rsa_public_of(key):
    """The public half of a key dict (a private key contains it)."""
    return {"type": "scarcipher-rsa-public", "version": 1,
            "bits": key.get("bits"), "n": key["n"], "e": key["e"]}


def rsa_key_json(key, private=True):
    return json.dumps(key if private else rsa_public_of(key), indent=2)


def _normalize_key(obj, where="the key"):
    """Check a key dict and add the runtime fields the maths needs."""
    if not isinstance(obj, dict) or "n" not in obj or "e" not in obj:
        raise ValueError("%s is not a SCARCIPHER RSA key (no n/e)" % where)
    for field in ("n", "e", "d", "p", "q", "dp", "dq", "qinv"):
        if field in obj:
            _int_hex(obj[field], "the %s field" % field)
    n = _int_hex(obj["n"], "n")
    e = _int_hex(obj["e"], "e")
    if n.bit_length() < RSA_MIN_BITS:
        raise ValueError("%s is only %d bits: too small to be useful"
                         % (where, n.bit_length()))
    if "d" in obj:
        for field in ("p", "q"):
            if field not in obj:
                raise ValueError("%s has no %s field" % (where, field))
        p = _int_hex(obj["p"], "p")
        q = _int_hex(obj["q"], "q")
        d = _int_hex(obj["d"], "d")
        lam = (p - 1) * (q - 1) // _gcd(p - 1, q - 1)
        if p * q != n:
            raise ValueError("%s is corrupt: p*q does not equal n" % where)
        if (e * d) % lam != 1:
            raise ValueError("%s is corrupt: e*d mod lcm(p-1,q-1) != 1"
                             % where)
        obj["_n"] = n
        obj["_e"] = e
        obj["_d"] = d
        obj["_p"] = p
        obj["_q"] = q
        obj["_dp"] = (_int_hex(obj["dp"], "dp") if "dp" in obj
                      else d % (p - 1))
        obj["_dq"] = (_int_hex(obj["dq"], "dq") if "dq" in obj
                      else d % (q - 1))
        obj["_qinv"] = (_int_hex(obj["qinv"], "qinv") if "qinv" in obj
                        else _modinv(q, p))
        obj["_private"] = True
    else:
        obj["_n"] = n
        obj["_e"] = e
        obj["_private"] = False
    obj["_bits"] = n.bit_length()
    return obj


def load_rsa_key(path):
    """Read a key file written by `scarcipher rsa-keygen`."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
    except OSError as exc:
        raise ValueError("cannot read the key file %s: %s"
                         % (path, exc.strerror or exc))
    except ValueError:
        raise ValueError("%s is not a SCARCIPHER RSA key file (bad JSON)"
                         % path)
    return _normalize_key(obj, path)


def _rsa_byte_len(key):
    return (key["_bits"] + 7) // 8


def _modexp(base, exp, mod):
    """Square-and-multiply, counting the operations for the trace."""
    result = 1
    squarings = 0
    multiplies = 0
    for bit in bin(exp)[2:]:
        result = (result * result) % mod
        squarings += 1
        if bit == "1":
            result = (result * base) % mod
            multiplies += 1
    return result, squarings, multiplies


def _pkcs1_v15_encode(msg, k):
    if len(msg) > k - 11:
        raise ValueError("message is %d bytes, but this key can encrypt at "
                         "most %d bytes with PKCS#1 v1.5" % (len(msg), k - 11))
    ps_len = k - 3 - len(msg)
    ps = bytearray()
    while len(ps) < ps_len:
        b = secrets.token_bytes(ps_len - len(ps))
        ps.extend(x for x in b if x != 0)
    return b"\x00\x02" + bytes(ps[:ps_len]) + b"\x00" + msg


def _pkcs1_v15_decode(em):
    if len(em) < 11 or em[0] != 0 or em[1] != 2:
        raise ValueError("bad PKCS#1 v1.5 block: wrong key, or not a "
                         "PKCS#1 encrypted message")
    sep = em.find(b"\x00", 2)
    if sep < 0:
        raise ValueError("bad PKCS#1 v1.5 block: no separator")
    if sep - 2 < 8:
        raise ValueError("bad PKCS#1 v1.5 block: padding string too short")
    return em[sep + 1:]


def _mgf1(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += sha256(seed + counter.to_bytes(4, "big"))
        counter += 1
    return out[:length]


def _oaep_encode(msg, k):
    hlen = 32
    if k - 2 * hlen - 2 < 0:
        raise ValueError("this key is too small for OAEP-SHA256: use 1024 "
                         "bits or more, or --rsa-padding pkcs1")
    if len(msg) > k - 2 * hlen - 2:
        raise ValueError("message is %d bytes, but this key can encrypt at "
                         "most %d bytes with OAEP-SHA256"
                         % (len(msg), k - 2 * hlen - 2))
    lhash = sha256(b"")
    db = lhash + b"\x00" * (k - len(msg) - 2 * hlen - 2) + b"\x01" + msg
    seed = secrets.token_bytes(hlen)
    db_mask = _mgf1(seed, k - hlen - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))
    seed_mask = _mgf1(masked_db, hlen)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))
    return b"\x00" + masked_seed + masked_db


def _oaep_decode(em, k):
    hlen = 32
    if len(em) != k or em[0] != 0:
        raise ValueError("bad OAEP block")
    masked_seed = em[1:1 + hlen]
    masked_db = em[1 + hlen:]
    seed_mask = _mgf1(masked_db, hlen)
    seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask))
    db_mask = _mgf1(seed, k - hlen - 1)
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask))
    if db[:hlen] != sha256(b""):
        raise ValueError("OAEP label hash mismatch: wrong key")
    rest = db[hlen:]
    try:
        sep = rest.index(b"\x01")
    except ValueError:
        raise ValueError("bad OAEP padding")
    if any(rest[:sep]):
        raise ValueError("bad OAEP padding")
    return rest[sep + 1:]


def _raw_encode(msg, k):
    if len(msg) > k:
        raise ValueError("message is %d bytes, longer than the %d-byte "
                         "modulus" % (len(msg), k))
    return b"\x00" * (k - len(msg)) + msg


def _raw_decode(em):
    return em.lstrip(b"\x00")


RSA_PAD_LABEL = {"pkcs1": "PKCS#1 v1.5", "oaep": "OAEP-SHA256",
                 "raw": "raw"}


def _rsa_pad_encode(padding, msg, k):
    if padding == "pkcs1":
        return _pkcs1_v15_encode(msg, k)
    if padding == "oaep":
        return _oaep_encode(msg, k)
    if padding == "raw":
        return _raw_encode(msg, k)
    raise ValueError("unknown RSA padding '%s' (pkcs1, oaep or raw)" % padding)


def _rsa_pad_decode(padding, em):
    if padding == "pkcs1":
        return _pkcs1_v15_decode(em)
    if padding == "oaep":
        return _oaep_decode(em, len(em))
    if padding == "raw":
        return _raw_decode(em)
    raise ValueError("unknown RSA padding '%s'" % padding)


def rsa_encrypt(key, msg, padding="pkcs1"):
    """Encrypt bytes with the public key. Returns (ciphertext, trace info)."""
    k = _rsa_byte_len(key)
    n = key["_n"]
    e = key["_e"]
    _t("Read the public key",
       ["modulus %d bits, public exponent %d" % (key["_bits"], e),
        "the public key can encrypt and verify; only the private key can "
        "decrypt and sign"],
       vin="n = %d bits" % key["_bits"], vout="e = %d" % e,
       code=load_rsa_key)
    em = _rsa_pad_encode(padding, msg, k)
    _t("Encode the message (%s)" % RSA_PAD_LABEL.get(padding, padding),
       ["the message becomes a %d-byte block, exactly as wide as the modulus"
        % k,
        ("0x00 0x02, random non-zero padding, 0x00, then the message"
         if padding == "pkcs1" else
         "OAEP: a hash of the label, zeros, 0x01, the message, then two "
         "MGF1 masks" if padding == "oaep" else
         "raw: the message padded with leading zeros, no randomness at all")],
       vin=fmt_text(msg.decode("utf-8", "replace")), vout=fmt_hex(em),
       code=_rsa_pad_encode)
    m = int.from_bytes(em, "big")
    _t("Turn the encoded block into an integer",
       ["the block is read as one big-endian number smaller than n"],
       vin=fmt_hex(em), vout="m = 0x%s%s (%d bits)"
       % (("%x" % m)[:24], "..." if m.bit_length() > 96 else "", m.bit_length()))
    c, sq, mul = _modexp(m, e, n)
    _t("Compute c = m^e mod n",
       ["square-and-multiply over the %d bits of e: %d squarings and %d "
        "multiplications" % (e.bit_length(), sq, mul),
        "this is the one-way step: getting m back means factoring n"],
       vin="m (%d bits), e = %d" % (m.bit_length(), e),
       vout="c = 0x%s%s" % (("%x" % c)[:24], "..." if c.bit_length() > 96 else ""),
       code=_modexp)
    ct = c.to_bytes(k, "big")
    _t("Encode the ciphertext",
       ["the number is written as exactly %d bytes" % k],
       vin="c (%d bits)" % c.bit_length(), vout=fmt_hex(ct),
       code=_rsa_byte_len)
    return ct, {"squarings": sq, "multiplies": mul}


def rsa_decrypt(key, ct, padding="pkcs1"):
    """Decrypt bytes with the private key, using the CRT."""
    if not key.get("_private"):
        raise ValueError("decrypting needs the private key file (this is a "
                         "public key)")
    k = _rsa_byte_len(key)
    n = key["_n"]
    if len(ct) != k:
        raise ValueError("the ciphertext must be %d bytes (%d hex chars), "
                         "not %d" % (k, k * 2, len(ct)))
    c = int.from_bytes(ct, "big")
    if c >= n:
        raise ValueError("the ciphertext is not smaller than the modulus: "
                         "wrong key?")
    _t("Read the private key",
       ["n = %d bits, d = %d bits, plus p, q and the CRT values"
        % (key["_bits"], key["_d"].bit_length()),
        "the private key never leaves this machine"],
       vin="n = %d bits" % key["_bits"], vout="d = %d bits"
       % key["_d"].bit_length(), code=load_rsa_key)
    _t("Turn the ciphertext into an integer",
       ["the %d bytes are read as one big-endian number" % len(ct)],
       vin=fmt_hex(ct), vout="c = 0x%s%s" % (("%x" % c)[:24],
                                             "..." if c.bit_length() > 96 else ""))
    m1, sq1, mul1 = _modexp(c % key["_p"], key["_dp"], key["_p"])
    m2, sq2, mul2 = _modexp(c % key["_q"], key["_dq"], key["_q"])
    h = (key["_qinv"] * (m1 - m2)) % key["_p"]
    m = m2 + h * key["_q"]
    _t("Compute m = c^d mod n with the CRT",
       ["two exponentiations of half the size instead of one full one:"
        " %d + %d squarings" % (sq1, sq2),
        "then the Chinese Remainder Theorem glues them back together"],
       vin="c (%d bits)" % c.bit_length(), vout="m = 0x%s%s"
       % (("%x" % m)[:24], "..." if m.bit_length() > 96 else ""),
       code=_modexp)
    em = m.to_bytes(k, "big")
    msg = _rsa_pad_decode(padding, em)
    _t("Remove the padding (%s)" % RSA_PAD_LABEL.get(padding, padding),
       ["check the block structure, then drop the padding bytes"],
       vin=fmt_hex(em), vout=fmt_text(msg.decode("utf-8", "replace")),
       code=_rsa_pad_decode)
    return msg


SIG_DIGEST_INFO = {
    "md5": "3020300c06082a864886f70d020505000410",
    "sha1": "3021300906052b0e03021a05000414",
    "sha256": "3031300d060960864801650304020105000420",
}
SIG_HASH = {"md5": md5, "sha1": sha1, "sha256": sha256}


def rsa_sign(key, msg, hash_name="sha256"):
    """PKCS#1 v1.5 signature: sign the hash, not the message."""
    if not key.get("_private"):
        raise ValueError("signing needs the private key file")
    if hash_name not in SIG_DIGEST_INFO:
        raise ValueError("signing hash must be md5, sha1 or sha256")
    k = _rsa_byte_len(key)
    digest = SIG_HASH[hash_name](msg)
    _t("Hash the message",
       ["RSA signs a digest, not the message itself: %s over the bytes"
        % hash_name.upper()],
       vin=fmt_text(msg.decode("utf-8", "replace")), vout=digest.hex(),
       code=SIG_HASH[hash_name])
    t = bytes.fromhex(SIG_DIGEST_INFO[hash_name]) + digest
    if k < len(t) + 11:
        raise ValueError("this key is too small to sign with %s" % hash_name)
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    _t("Build the signature block",
       ["0x00 0x01, then 0xff bytes, then 0x00, then the DigestInfo and the "
        "digest",
        "the 0xff run is what makes the block unambiguous"],
       vin="digest (%d bytes)" % len(digest), vout=fmt_hex(em),
       code=rsa_sign)
    m = int.from_bytes(em, "big")
    s, sq, mul = _modexp(m, key["_d"], key["_n"])
    _t("Sign: s = block^d mod n",
       ["square-and-multiply with the private exponent: %d squarings and %d "
        "multiplications" % (sq, mul)],
       vin="block (%d bits)" % m.bit_length(),
       vout="s = 0x%s%s" % (("%x" % s)[:24], "..." if s.bit_length() > 96 else ""),
       code=_modexp)
    return s.to_bytes(k, "big")


def rsa_verify(key, msg, signature, hash_name="sha256"):
    """Check a PKCS#1 v1.5 signature with the public key."""
    k = _rsa_byte_len(key)
    if len(signature) != k:
        raise ValueError("the signature must be %d bytes (%d hex chars), "
                         "not %d" % (k, k * 2, len(signature)))
    s = int.from_bytes(signature, "big")
    if s >= key["_n"]:
        _t("Check the signature",
           ["the signature is not smaller than the modulus, so it cannot "
            "have been made with this key"],
           vin="s >= n", vout="INVALID", code=rsa_verify)
        return False
    m, sq, mul = _modexp(s, key["_e"], key["_n"])
    em = m.to_bytes(k, "big")
    digest = SIG_HASH[hash_name](msg)
    want = (b"\x00\x01" + b"\xff" * (k - len(digest) - 3
            - len(bytes.fromhex(SIG_DIGEST_INFO[hash_name])))
            + b"\x00" + bytes.fromhex(SIG_DIGEST_INFO[hash_name]) + digest)
    good = hmac_compare(em, want)
    _t("Check the signature",
       ["raise the signature to e and compare the block with the one the "
        "message should produce",
        "a single changed byte changes the digest, so the check fails"],
       vin="s^e mod n = " + fmt_hex(em), vout="valid" if good else "INVALID",
       code=rsa_verify)
    return good


def hmac_compare(a, b):
    """Constant-time comparison, so timing does not leak the difference."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


# ----------------------------------------------------------------------------
# HTML export: the same trace, diagram and code, as one self-contained page
# that opens in a browser. No network, no assets, no JavaScript needed.
# ----------------------------------------------------------------------------

HTML_CSS = """
:root {
  --bg: #0a0a0c; --panel: #121216; --panel2: #17171d; --line: #2a2a33;
  --red: #e01b24; --red-dim: #8f1116; --text: #e8e8ee; --dim: #9a9aa6;
  --green: #4ade80; --yellow: #facc15;
}
* { box-sizing: border-box; }
body { margin: 0; padding: 40px 20px 80px; background: var(--bg);
  color: var(--text); font-family: "JetBrains Mono", "Fira Code",
  ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 14px;
  line-height: 1.55; }
.wrap { max-width: 900px; margin: 0 auto; }
pre.banner { color: var(--red); font-size: 11px; line-height: 1.15;
  margin: 0 0 8px; overflow-x: auto; }
.sub { color: var(--dim); font-size: 12px; margin-bottom: 28px; }
h1 { font-size: 20px; margin: 0 0 4px; letter-spacing: .5px; }
h1 .algo { color: var(--red); }
h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 2px;
  color: var(--red); margin: 36px 0 14px; }
.card { background: var(--panel); border: 1px solid var(--line);
  border-radius: 10px; padding: 14px 18px; margin: 0 0 10px; }
.card.result { border-color: var(--red-dim); background: var(--panel2); }
.kv { display: flex; gap: 10px; flex-wrap: wrap; margin: 2px 0; }
.kv .k { color: var(--dim); min-width: 92px; }
.kv .v { color: var(--text); word-break: break-all; }
.mono-out { background: #050507; border: 1px solid var(--line);
  border-radius: 8px; padding: 12px 14px; margin-top: 10px;
  color: var(--green); word-break: break-all; white-space: pre-wrap; }
.step { background: var(--panel); border: 1px solid var(--line);
  border-radius: 10px; padding: 12px 16px; }
.step .head { color: var(--red); font-weight: 600; margin-bottom: 8px; }
.step .head .n { color: var(--dim); font-weight: 400; margin-right: 8px; }
.row { display: flex; gap: 10px; margin: 3px 0; }
.row .lab { color: var(--dim); min-width: 44px; }
.row .val { word-break: break-all; }
.arrow { color: var(--red); text-align: center; font-size: 15px;
  line-height: 1; margin: 6px 0; }
.detail { color: var(--dim); margin: 2px 0 2px 54px; }
.warn { border-left: 3px solid var(--yellow); padding: 6px 12px;
  color: var(--yellow); background: #1a1707; margin: 8px 0;
  border-radius: 0 6px 6px 0; }
.code-step { margin-bottom: 18px; }
.code-step .lab { color: var(--dim); margin-bottom: 6px; }
pre.code { background: #050507; border: 1px solid var(--line);
  border-radius: 8px; padding: 12px 14px; overflow-x: auto; margin: 0;
  color: #d6d6de; font-size: 12.5px; }
.badge { display: inline-block; border: 1px solid var(--red-dim);
  color: var(--red); border-radius: 999px; padding: 1px 10px;
  font-size: 11px; margin-left: 8px; vertical-align: middle; }
ul { margin: 6px 0 0; padding-left: 20px; color: var(--text); }
li { margin: 4px 0; }
.foot { margin-top: 48px; color: var(--dim); font-size: 11.5px;
  border-top: 1px solid var(--line); padding-top: 14px; }
"""


def _esc(text):
    return html.escape(str(text))


def _html_kv(key, value):
    return ('<div class="kv"><span class="k">%s</span>'
            '<span class="v">%s</span></div>' % (_esc(key), _esc(value)))


def build_html_report(res, show_code=False):
    """Turn a run result (with its trace) into one standalone HTML page."""
    algo = str(res.get("algorithm", "")).upper()
    op = res.get("operation", "")
    title = "%s %s" % (algo, op)
    out = []
    out.append("<!doctype html>\n<html lang=\"en\"><head>")
    out.append("<meta charset=\"utf-8\">")
    out.append("<meta name=\"viewport\" content=\"width=device-width, "
               "initial-scale=1\">")
    out.append("<title>SCARCIPHER - %s</title>" % _esc(title))
    out.append("<style>%s</style></head><body><div class=\"wrap\">" % HTML_CSS)
    out.append("<pre class=\"banner\">%s</pre>" % _esc(BANNER.strip("\n")))
    out.append("<div class=\"sub\">%s &middot; v%s &middot; %s</div>"
               % (_esc(CREDIT), _esc(VERSION),
                  _esc(datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))))
    out.append("<h1>%s <span class=\"algo\">%s</span>%s</h1>"
               % (_esc(op.capitalize()), _esc(algo),
                  "<span class=\"badge\">step by step</span>"
                  if res.get("_steps") else ""))
    out.append("<div class=\"card result\">")
    out.append(_html_kv("algorithm", algo))
    out.append(_html_kv("operation", op))
    if res.get("mode"):
        out.append(_html_kv("mode", "%s / %s / key %s bytes"
                            % (str(res["mode"]).upper(),
                               res.get("padding", ""),
                               res.get("key_bytes", "?"))))
    if res.get("rsa_padding"):
        out.append(_html_kv("padding", res["rsa_padding"]))
        out.append(_html_kv("key", "%s bits" % res.get("key_bits", "?")))
    if res.get("hash_bits"):
        out.append(_html_kv("digest", "%s bits" % res["hash_bits"]))
    if res.get("salt"):
        out.append(_html_kv("salt", res["salt"]))
    if res.get("iv"):
        out.append(_html_kv("IV (hex)", res["iv"]))
    out.append("<div class=\"mono-out\">%s</div>" % _esc(res.get("result", "")))
    out.append("</div>")
    for w in res.get("warnings", []):
        out.append("<div class=\"warn\">%s</div>" % _esc(w))
    steps = res.get("_steps") or []
    if steps:
        out.append("<h2>How it worked, step by step</h2>")
        for i, step in enumerate(steps):
            out.append("<div class=\"step\">")
            out.append("<div class=\"head\"><span class=\"n\">%d.</span>%s</div>"
                       % (step.n, _esc(step.title)))
            if step.vin:
                out.append("<div class=\"row\"><span class=\"lab\">in</span>"
                           "<span class=\"val\">%s</span></div>" % _esc(step.vin))
            for d in step.detail:
                out.append("<div class=\"detail\">%s</div>" % _esc(d))
            if step.vout:
                out.append("<div class=\"row\"><span class=\"lab\">out</span>"
                           "<span class=\"val\">%s</span></div>" % _esc(step.vout))
            out.append("</div>")
            if i != len(steps) - 1:
                out.append("<div class=\"arrow\">&#9660;</div>")
    if show_code and steps:
        out.append("<h2>The code behind each step</h2>")
        seen = {}
        for step in steps:
            label = _func_label(step.code)
            key = id(step.code) if step.code is not None else None
            if key is not None and key in seen:
                out.append("<div class=\"code-step\"><div class=\"lab\">step %d "
                           "- %s &rarr; %s (same code as step %d)</div></div>"
                           % (step.n, _esc(step.title), _esc(label),
                              seen[key]))
                continue
            if key is not None:
                seen[key] = step.n
            out.append("<div class=\"code-step\">")
            out.append("<div class=\"lab\">step %d - %s &rarr; %s</div>"
                       % (step.n, _esc(step.title), _esc(label)))
            out.append("<pre class=\"code\">%s</pre>"
                       % _esc(code_source(step.code)))
            out.append("</div>")
    info = HASH_INFO.get(str(res.get("algorithm", "")).lower())
    if info:
        out.append("<h2>What this hash does not protect you from</h2>")
        out.append("<div class=\"card\">")
        out.append(_html_kv("status", info["status"]))
        out.append(_html_kv("digest", "%d bits" % info["bits"]))
        out.append("<div class=\"detail\" style=\"margin-left:0\">%s</div>"
                   % _esc(info["verdict"]))
        out.append("</div>")
        for head, items in (("How the hash gets out of the database", DUMP_PATHS),
                            ("How it is turned back into the password",
                             LOOKUP_PATHS)):
            out.append("<h2>%s</h2><div class=\"card\"><ul>" % _esc(head))
            for item in items:
                out.append("<li>%s</li>" % _esc(item))
            out.append("</ul></div>")
        out.append("<h2>The fix</h2><div class=\"card\"><ul>")
        for name, text in FIX_STEPS:
            out.append("<li><b>%s</b>: %s</li>" % (_esc(name), _esc(text)))
        out.append("</ul></div>")
    out.append("<div class=\"foot\">%s &middot; %s &middot; generated by "
               "SCARCIPHER v%s &middot; hashes and ciphers here are for "
               "learning and labs</div>"
               % (_esc(CREDIT), _esc(LINKEDIN), _esc(VERSION)))
    out.append("</div></body></html>")
    return "\n".join(out)


def write_html_report(res, path, show_code=False):
    """Write the report and tell the user how to open it."""
    page = build_html_report(res, show_code)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(page)
    except OSError as exc:
        raise ValueError("cannot write %s: %s" % (path, exc.strerror or exc))
    ok("HTML report saved: %s" % path)
    print(grey("  open it: ") + white("file://" + os.path.abspath(path)))
    return path


# ----------------------------------------------------------------------------
# Engine: run one encrypt/decrypt request from parsed options
# ----------------------------------------------------------------------------

CLASSICAL_NOTE = ("classical cipher: educational only, trivially broken")
DES_NOTE = "DES is broken (56-bit key): educational only"
TDES_NOTE = "3DES is deprecated (Sweet32): prefer AES"
ECB_NOTE = "ECB mode leaks patterns: educational only, use CBC or better"


# ----------------------------------------------------------------------------
# Engine: hashing, RSA and the shared trace wrapper
# ----------------------------------------------------------------------------


def _with_trace(opts, fn):
    """Run fn() with the tracer on and attach the trace to its result."""
    global TRACER
    tracer = Tracer() if opts.get("explain") else None
    TRACER = tracer
    try:
        res = fn()
    finally:
        TRACER = None
    if tracer is not None:
        with_code = bool(opts.get("explain_code"))
        res["trace"] = [s.as_dict(with_code) for s in tracer.steps]
        res["diagram"] = render_diagram(tracer.steps)
        res["_steps"] = tracer.steps
    return res


def run_job(op, opts):
    """op is 'encrypt' or 'decrypt'; opts is a dict of parameters."""
    return _with_trace(opts, lambda: _run_job_inner(op, opts))


def _run_hash_inner(algo, opts):
    data = decode_input(opts["input_text"], opts.get("in_format", "text"))
    salt = opts.get("salt") or ""
    pepper = opts.get("pepper") or ""
    warnings = []
    key = None
    if algo == "hmac-sha256":
        key = (opts.get("hmac_key") or "").encode("utf-8")
        if not key:
            raise ValueError("HMAC-SHA256 needs a key: --hmac-key SECRET")
        if len(key) < 16:
            warnings.append("HMAC key is short: use 32 random bytes")
    material = data
    if salt:
        material = salt.encode("utf-8") + b"|" + material
        _t("Add the salt",
           ["the salt is stored next to the hash, so it is not secret: its "
            "job is to make every hash unique",
            "hash(salt || password) defeats rainbow tables: a table would "
            "have to be rebuilt for every salt"],
           vin=fmt_text(salt), vout=fmt_text(material.decode("utf-8", "replace")),
           code=_run_hash_inner)
    if pepper:
        if algo == "hmac-sha256":
            key = key + pepper.encode("utf-8")
        else:
            material = material + b"|" + pepper.encode("utf-8")
            warnings.append("a pepper added to a fast hash is only a second "
                            "salt: use HMAC-SHA256 with the pepper as the key, "
                            "or Argon2id's secret parameter")
            _t("Add the pepper",
               ["the pepper is one application-wide secret kept outside the "
                "database",
                "a dump of the users table alone then cannot be cracked"],
               vin=fmt_text(pepper), vout=fmt_text(material.decode("utf-8", "replace")),
               code=_run_hash_inner)
    digest = hash_bytes(algo, material, key)
    _t("Write the digest out",
       ["the digest is what gets stored or compared, as hex"],
       vin="%d bytes" % len(digest), vout=digest.hex(), code=encode_output)
    res = {"algorithm": algo, "operation": "hash", "result": digest.hex(),
           "format": "hex", "hash_bits": len(digest) * 8,
           "salt": salt or None, "peppered": bool(pepper),
           "hmac_keyed": algo == "hmac-sha256", "warnings": warnings}
    if algo in ("md5", "sha1"):
        warnings.append("%s is broken for collision resistance: never use it "
                        "for signatures, certificates or integrity checks"
                        % algo.upper())
    return res


def run_hash(algo, opts):
    """Hash a message; records the trace like the ciphers do."""
    return _with_trace(opts, lambda: _run_hash_inner(algo, opts))


def print_hash_result(res, advisory=True):
    print()
    print(bred("== Hash =="))
    print(grey("algorithm : ") + white(hash_label(res["algorithm"]))
          + grey("   digest: %d bits" % res["hash_bits"]))
    print(grey("digest    : ") + white(res["result"]))
    if res.get("salt"):
        print(grey("salt      : ") + white(res["salt"])
              + grey("  (store it next to the hash)"))
    if res.get("hmac_keyed"):
        print(grey("keyed     : ") + white("yes, HMAC")
              + grey("  (the key must stay out of the database)"))
    for w in res.get("warnings", []):
        warn(w)
    print()
    if advisory:
        print_hash_advisory(res["algorithm"])


def _run_rsa_job(op, opts, warnings):
    path = opts.get("key_file")
    if not path:
        raise ValueError("RSA needs a key file: --key-file PATH "
                         "(make one with: scarcipher rsa-keygen -o key.json)")
    key = load_rsa_key(path)
    padding = opts.get("rsa_padding", "pkcs1")
    if padding == "raw":
        warnings.append("raw RSA has no padding: it is deterministic and "
                        "malleable, textbook only")
    data = decode_input(opts["input_text"], opts.get("in_format", "text"))
    if op == "encrypt":
        ct, info = rsa_encrypt(key, data, padding)
        out_fmt = opts.get("out_format", "hex")
        result = encode_output(ct, out_fmt)
        _t("Write the output as %s" % out_fmt,
           ["the ciphertext is %d bytes: as long as the modulus, whatever the "
            "message size" % len(ct)],
           vin=fmt_hex(ct), vout=fmt_text(result), code=encode_output)
        return {"algorithm": "rsa", "operation": "encrypt", "result": result,
                "format": out_fmt, "rsa_padding": padding,
                "key_bits": key["_bits"], "key_private": key.get("_private"),
                "warnings": warnings}
    if not key.get("_private"):
        raise ValueError("decrypting needs the private key file")
    msg = rsa_decrypt(key, data, padding)
    out_fmt = opts.get("out_format", "text")
    result = encode_output(msg, out_fmt)
    _t("Write the output as %s" % out_fmt,
       ["the plaintext bytes are decoded with the chosen output format"],
       vin=fmt_hex(msg), vout=fmt_text(result), code=encode_output)
    return {"algorithm": "rsa", "operation": "decrypt", "result": result,
            "format": out_fmt, "rsa_padding": padding,
            "key_bits": key["_bits"], "key_private": True,
            "warnings": warnings}


def _run_sign_inner(op, opts):
    path = opts.get("key_file")
    if not path:
        raise ValueError("this command needs --key-file PATH")
    key = load_rsa_key(path)
    data = decode_input(opts["input_text"], opts.get("in_format", "text"))
    hash_name = opts.get("sign_hash", "sha256")
    warnings = []
    if op == "sign":
        if not key.get("_private"):
            raise ValueError("signing needs the private key file")
        sig = rsa_sign(key, data, hash_name)
        out_fmt = opts.get("out_format", "hex")
        result = encode_output(sig, out_fmt)
        _t("Write the signature as %s" % out_fmt,
           ["a signature is %d bytes for this key" % len(sig)],
           vin=fmt_hex(sig), vout=fmt_text(result), code=encode_output)
        return {"algorithm": "rsa", "operation": "sign", "result": result,
                "format": out_fmt, "rsa_padding": "pkcs1 v1.5 + " + hash_name,
                "key_bits": key["_bits"], "warnings": warnings}
    sig_hex = opts.get("sig") or ""
    if not sig_hex:
        raise ValueError("verifying needs the signature: --sig HEX")
    try:
        sig = bytes.fromhex("".join(sig_hex.split()))
    except ValueError:
        raise ValueError("the signature is not valid hex")
    good = rsa_verify(key, data, sig, hash_name)
    _t("Report the result",
       ["a signature is valid only if the recovered block matches the block "
        "the message should produce"],
       vin="checked", vout="VALID" if good else "INVALID", code=rsa_verify)
    return {"algorithm": "rsa", "operation": "verify",
            "result": "VALID" if good else "INVALID", "format": "text",
            "rsa_padding": "pkcs1 v1.5 + " + hash_name,
            "key_bits": key["_bits"], "valid": good, "warnings": warnings}


def run_sign(op, opts):
    return _with_trace(opts, lambda: _run_sign_inner(op, opts))


def _run_job_inner(op, opts):
    algo = opts["algo"]
    decrypt = op == "decrypt"
    warnings = []
    if algo == "rsa":
        return _run_rsa_job(op, opts, warnings)
    if algo in ("caesar", "playfair", "hill"):
        raw = opts["input_text"]
        if TRACER is not None:
            _t("Read the input text",
               ["the classical ciphers work on letters only"],
               vin="text", vout=fmt_text(raw))
        if algo == "caesar":
            result = caesar(raw, opts["shift"], decrypt)
            warnings.append(CLASSICAL_NOTE)
        elif algo == "playfair":
            result = playfair(raw, opts["keyword"], opts.get("ij", "i"), decrypt)
            warnings.append(CLASSICAL_NOTE)
        else:
            result = hill(raw, opts["matrix"], decrypt)
            warnings.append(CLASSICAL_NOTE)
        if TRACER is not None:
            _t("Hand back the result",
               ["the output is plain letters, so nothing is encoded"],
               vin="letters", vout=fmt_text(result))
        return {"algorithm": algo, "operation": op, "result": result,
                "format": "text", "warnings": warnings}

    key = make_key(algo, opts["key"], opts.get("key_format", "hex"),
                   opts.get("keybits"), warnings)
    if TRACER is not None:
        _t("Set up the key",
           ["%s key size is %d bytes; the key text is read as %s"
            % (algo.upper(), len(key), opts.get("key_format", "hex")),
            "key: " + key.hex()],
           vin="--key-format %s" % opts.get("key_format", "hex"),
           vout="%d bytes" % len(key), code=make_key)
    mode = opts.get("mode", "cbc")
    padding = opts.get("padding", "pkcs7")
    bs = BLOCK_SIZES[algo]
    iv = opts.get("iv")
    generated_iv = None
    if mode == "cbc" and iv is None:
        if decrypt:
            raise ValueError("CBC decryption needs the IV (--iv)")
        generated_iv = secrets.token_bytes(bs)
        iv = generated_iv
    if iv is not None and len(iv) != bs:
        raise ValueError("IV must be %d bytes (%d hex chars)" % (bs, bs * 2))
    data = decode_input(opts["input_text"], opts.get("in_format", "text"))
    if TRACER is not None:
        _t("Read the input",
           ["input format %s: the text is turned into the bytes the cipher"
            " works on" % opts.get("in_format", "text")],
           vin=fmt_text(opts["input_text"]), vout=fmt_hex(data),
           code=decode_input)
        if iv is not None:
            _t("Set the IV",
               ["CBC starts from an IV; a fresh random one is generated here"
                " and printed with the result so the data can be decrypted later"
                if generated_iv is not None else
                "CBC starts from the IV given on the command line"],
               vin="random" if generated_iv is not None else "given",
               vout=fmt_hex(iv))
    if decrypt:
        padded_plain = block_crypt(data, algo, key, mode, iv, True)
        plain = unpad(padded_plain, bs, padding)
        if TRACER is not None:
            _t("Remove the padding",
               ["scheme %s: the filler bytes the encryptor added are dropped"
                % padding],
               vin=fmt_hex(padded_plain), vout=fmt_hex(plain), code=unpad)
        out_fmt = opts.get("out_format", "text")
        result = encode_output(plain, out_fmt)
        shown = result
        final_bytes = plain
    else:
        padded = pad(data, bs, padding)
        if TRACER is not None:
            nblocks = len(padded) // bs
            _t("Pad the input to a multiple of %d bytes (%d block%s)"
                % (bs, nblocks, "" if nblocks == 1 else "s"),
               ["scheme %s: the cipher needs whole %d-byte blocks"
                % (padding, bs),
                "%d bytes of padding added" % (len(padded) - len(data))],
               vin=fmt_hex(data), vout=fmt_hex(padded), code=pad)
        ct = block_crypt(padded, algo, key, mode, iv, False)
        out_fmt = opts.get("out_format", "hex")
        result = encode_output(ct, out_fmt)
        shown = result
        final_bytes = ct
    if TRACER is not None:
        _t("Encode the result",
           ["output format %s" % out_fmt],
           vin=fmt_hex(final_bytes), vout=fmt_text(result), code=encode_output)
    if algo == "des":
        warnings.append(DES_NOTE)
    elif algo == "3des":
        warnings.append(TDES_NOTE)
    if mode == "ecb":
        warnings.append(ECB_NOTE)
    return {"algorithm": algo, "operation": op, "mode": mode,
            "padding": padding, "key_bytes": len(key), "result": shown,
            "format": out_fmt, "iv": iv.hex() if iv else None,
            "iv_generated": generated_iv is not None, "warnings": warnings}


def print_result(res):
    print()
    print(bred("== Result =="))
    print(grey("algorithm : ") + white(res["algorithm"].upper()))
    print(grey("operation : ") + white(res["operation"]))
    if "mode" in res:
        print(grey("mode      : ") + white(res["mode"].upper())
              + grey("   padding: " + res["padding"])
              + grey("   key: %d bytes" % res["key_bytes"]))
    if res.get("rsa_padding"):
        print(grey("padding   : ") + white(res["rsa_padding"])
              + grey("   key: %s bits" % res.get("key_bits", "?")))
    if res.get("iv"):
        tag = grey(" (random, save it to decrypt)") if res.get("iv_generated") else ""
        print(grey("IV (hex)  : ") + white(res["iv"]) + tag)
    print(grey("output (%s):" % res["format"]))
    print(white(res["result"]))
    if "mode" in res and res["operation"] == "decrypt":
        pass
    for w in res.get("warnings", []):
        warn(w)
    print()


# ----------------------------------------------------------------------------
# Interactive wizard
# ----------------------------------------------------------------------------

def _ask(prompt, default=None):
    suffix = grey(" [%s]" % default) if default is not None else ""
    ans = input(red("> ") + white(prompt) + suffix + ": ").strip()
    return ans or (default if default is not None else "")


def _ask_choice(prompt, choices, default="1"):
    print(white(prompt))
    for i, label in enumerate(choices, 1):
        print(grey("  [%d] %s" % (i, label)))
    while True:
        ans = _ask("choose 1-%d" % len(choices), default)
        if ans.isdigit() and 1 <= int(ans) <= len(choices):
            return int(ans)
        err("pick a number between 1 and %d" % len(choices))


def _interactive_hash():
    idx = _ask_choice(
        "Pick a hash:",
        ["MD5       (broken, collisions in seconds)",
         "SHA-1     (broken, collisions are practical)",
         "SHA-256   (fine for integrity, default)",
         "SHA-512   (fine for integrity)",
         "SHA3-256  (sponge construction)",
         "BLAKE2b   (fast, modern)",
         "HMAC-SHA256 (keyed)"], "3")
    algo = HASH_NAMES[idx - 1]
    opts = {}
    if algo == "hmac-sha256":
        opts["hmac_key"] = _ask("HMAC key (the secret that must stay secret)")
    salt_ans = _ask("Salt (empty for none, r for a random one)", "")
    if salt_ans.lower() == "r":
        opts["salt"] = secrets.token_hex(16)
        print(grey("  salt: ") + white(opts["salt"]))
    elif salt_ans:
        opts["salt"] = salt_ans
    pepper_ans = _ask("Pepper (application-wide secret, empty for none)", "")
    if pepper_ans:
        opts["pepper"] = pepper_ans
    opts["input_text"] = _ask("Input")
    opts["explain"] = True
    res = run_hash(algo, opts)
    print_hash_result(res, advisory=False)
    if _ask_choice("Show what it did, step by step?", ["yes", "no"]) == 1:
        code_idx = _ask_choice("Show the code behind each step?",
                               ["no", "yes"])
        print_explanation(res, show_code=code_idx == 2)
    if _ask_choice("Attack this digest with a local rainbow table?",
                   ["yes", "no"], "1") == 1:
        print_audit(run_audit(res["result"], algo=algo))
    else:
        print_hash_advisory(algo)
    try:
        if _ask_choice("Write an HTML report you can open in a browser?",
                       ["no", "yes"]) == 2:
            write_html_report(res, "scarcipher-report.html",
                              show_code=False)
    except EOFError:
        pass


def interactive():
    print_banner()
    print(grey("Interactive mode. Answer the questions; press Enter for the"))
    print(grey("default shown in brackets. Ctrl+C to quit."))
    print()
    op_idx = _ask_choice("What do you want to do?",
                         ["Encrypt", "Decrypt", "Hash a message"])
    if op_idx == 3:
        _interactive_hash()
        return
    op = "encrypt" if op_idx == 1 else "decrypt"
    algo_idx = _ask_choice(
        "Pick an algorithm:",
        ["Caesar  (shift cipher, educational)",
         "Playfair (digraph substitution, educational)",
         "Hill     (matrix cipher, educational)",
         "DES      (broken, educational)",
         "3DES     (deprecated)",
         "AES      (modern standard)",
         "RSA      (public key, real cryptography)"])
    algo = ["caesar", "playfair", "hill", "des", "3des", "aes",
            "rsa"][algo_idx - 1]
    opts = {"algo": algo}
    if algo == "caesar":
        opts["shift"] = int(_ask("Shift (1-25)", "3"))
    elif algo == "playfair":
        opts["keyword"] = _ask("Keyword", "MONARCHY")
        ij = _ask("I/J rule: merge J into I [i] or I into J [j]", "i")
        opts["ij"] = "j" if ij.lower().startswith("j") else "i"
    elif algo == "hill":
        n = int(_ask("Matrix size n (2 or 3)", "2"))
        rows = []
        for r in range(n):
            rows.append(_ask("Row %d: %d numbers, comma separated"
                             % (r + 1, n)))
        opts["matrix"] = parse_matrix(";".join(rows))
    elif algo == "rsa":
        path = _ask("Key file (empty to make a new 2048-bit key now)", "")
        if not path:
            path = "scarcipher-rsa-%d.json" % RSA_DEFAULT_BITS
            print(grey("  generating a %d-bit key, this takes a moment..."
                       % RSA_DEFAULT_BITS))
            key = rsa_keygen(RSA_DEFAULT_BITS)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(rsa_key_json(key) + "\n")
            ok("key saved: %s (now run: chmod 600 %s)" % (path, path))
        opts["key_file"] = path
        pad = _ask_choice("Padding?",
                          ["PKCS#1 v1.5 (recommended)",
                           "OAEP with SHA-256 (modern)",
                           "raw (textbook only, unsafe)"])
        opts["rsa_padding"] = ["pkcs1", "oaep", "raw"][pad - 1]
        fmt = _ask_choice("Input format?", ["text", "hex", "base64"],
                          "1" if op == "encrypt" else "2")
        opts["in_format"] = ["text", "hex", "base64"][fmt - 1]
        out = _ask_choice("Output format?", ["text", "hex", "base64"],
                          "2" if op == "encrypt" else "1")
        opts["out_format"] = ["text", "hex", "base64"][out - 1]
    else:
        if algo == "des":
            expect = "8 bytes = 16 hex chars"
        elif algo == "3des":
            expect = "16 or 24 bytes = 32/48 hex chars"
        else:
            expect = "16/24/32 bytes = 32/48/64 hex chars"
        kf = _ask_choice("Key format?", ["hex (exact length: %s)" % expect,
                                         "text (padded/truncated)"])
        opts["key_format"] = "hex" if kf == 1 else "text"
        if algo == "aes" and kf == 2:
            kb = _ask("AES key size: 128, 192 or 256", "256")
            opts["keybits"] = int(kb) if kb in ("128", "192", "256") else 256
        opts["key"] = _ask("Key (%s)" % expect)
        m = _ask_choice("Block mode?", ["ECB (educational, insecure)",
                                        "CBC (recommended)"])
        opts["mode"] = "ecb" if m == 1 else "cbc"
        if opts["mode"] == "cbc":
            need = 16 if algo in ("des", "3des") else 32
            iv_ans = _ask("IV in hex (%d chars), or empty for random" % need)
            opts["iv"] = bytes.fromhex(iv_ans) if iv_ans else None
        p = _ask_choice("Padding?", ["pkcs7 (recommended)", "zeros", "none"])
        opts["padding"] = ["pkcs7", "zeros", "none"][p - 1]
        f = _ask_choice("Input format?", ["text", "hex", "base64"])
        opts["in_format"] = ["text", "hex", "base64"][f - 1]
        o = _ask_choice("Output format?", ["text", "hex", "base64"],
                        "1" if op == "decrypt" else "2")
        opts["out_format"] = ["text", "hex", "base64"][o - 1]
    src = _ask_choice("Where is the input?", ["type it now", "read a file"])
    if src == 2:
        path = _ask("File path")
        with open(path, "r", encoding="utf-8") as fh:
            opts["input_text"] = fh.read().strip()
    else:
        opts["input_text"] = _ask("Input")
    opts["explain"] = True
    res = run_job(op, opts)
    print_result(res)
    show_code = False
    if res.get("_steps"):
        print()
        if _ask_choice("Show what it did, step by step?", ["yes", "no"]) == 1:
            code_idx = _ask_choice("Show the code behind each step?",
                                   ["no", "yes"])
            show_code = code_idx == 2
            print_explanation(res, show_code=show_code)
    try:
        if _ask_choice("Write an HTML report you can open in a browser?",
                       ["no", "yes"]) == 2:
            write_html_report(res, "scarcipher-report.html",
                              show_code=show_code)
    except EOFError:
        pass


# ----------------------------------------------------------------------------
# Help text and argparse CLI
# ----------------------------------------------------------------------------

HELP_TEXT = """\
NAME
    scarcipher - classical & modern encryption, hashing and RSA toolkit
    (Caesar, Playfair, Hill, DES, 3DES, AES, RSA, MD5, SHA-1, SHA-256,
    SHA-512, SHA3-256, BLAKE2b, HMAC-SHA256) for learning and labs.

SYNOPSIS
    scarcipher                          interactive wizard
    scarcipher encrypt|decrypt [options] [INPUT]
    scarcipher hash [options] [INPUT]
    scarcipher audit [HASH]
    scarcipher rsa-keygen [--bits N] [-o key.json]
    scarcipher sign|verify [options] [INPUT]
    command ... | scarcipher encrypt [options]
    scarcipher list | test

DESCRIPTION
    SCARCIPHER encrypts, decrypts, hashes and signs. In interactive mode
    it asks what you want to do, then exactly the inputs that job needs.
    Caesar, Playfair, Hill, DES, 3DES, AES, RSA and every hash are
    implemented from scratch in pure Python: AES S-boxes are computed in
    GF(2^8), the SHA constants come from the cube roots of the primes, and
    everything is verified against the official FIPS/NIST/RFC vectors
    (run: scarcipher test).

    WARNING: Caesar, Playfair and Hill are historical toys, DES is broken
    and ECB mode leaks patterns. Protect real data with AES in CBC mode at
    minimum, preferably an AEAD mode from a vetted library.

    HASHING IS NOT ENCRYPTION. A hash cannot be undone; a leaked hash is
    attacked by guessing. After every hash run the tool prints how that
    hash leaks, how it is cracked and looked up in rainbow tables, and the
    fix: a unique salt per user, a pepper kept outside the database, and a
    slow KDF (bcrypt, scrypt or Argon2id) instead of a fast hash.

    Every run can show its work: --explain draws what the algorithm did as
    boxes joined by arrows, --explain-code prints the code behind each
    stage, and --html report.html writes the same thing as one page that
    opens in a browser.

COMMANDS
    encrypt       Encrypt INPUT
    decrypt       Decrypt INPUT
    interactive   Ask every question step by step (default)
    hash          Hash INPUT and audit the result
    audit         Identify a digest and attack it with a local rainbow table
    rsa-keygen    Make an RSA key pair
    sign, verify  PKCS#1 v1.5 signature over a hash of INPUT
    list          List algorithms and what each one needs
    test          Run known-answer tests against official vectors

ALGORITHM OPTIONS
    --algo NAME        caesar | playfair | hill | des | 3des | aes | rsa
    --shift N          Caesar shift 1-25
    --keyword WORD     Playfair keyword
    --ij i|j           Playfair merge rule: J->I (default) or I->J
    --matrix SPEC      Hill key matrix, e.g. "6,24,1;13,16,10;20,17,15"
                       (must be invertible mod 26; checked for you)

BLOCK CIPHER OPTIONS (des, 3des, aes)
    --key KEY          Key material (see --key-format)
    --key-format FMT   hex (exact length) | text | base64  [hex]
    --keybits N        AES size for text keys: 128 | 192 | 256  [256]
    --mode M           ecb | cbc  [cbc]
    --iv HEX           IV for CBC (DES/3DES: 16 hex, AES: 32 hex);
                       a random IV is generated if omitted on encrypt
    --padding P        pkcs7 | zeros | none  [pkcs7]
    --in-format F      text | hex | base64  [text]
    --out-format F     text | hex | base64  [text for decrypt, hex else]

RSA OPTIONS (--algo rsa, sign, verify)
    --key-file PATH    A key written by rsa-keygen. A private key file also
                       holds the public part, so it can encrypt and verify
    --rsa-padding P    pkcs1 (PKCS#1 v1.5, default) | oaep (SHA-256) |
                       raw (textbook only: deterministic, never use it)
    --bits N           rsa-keygen size [2048]; 512 is the minimum, for
                       practice only
    --sig HEX          The signature to check (verify)
    --hash NAME        Signature hash: sha256 (default) | sha1 | md5

HASH OPTIONS (hash)
    --algo NAME        md5 | sha1 | sha256 | sha512 | sha3-256 | blake2b |
                       hmac-sha256  [sha256]
    --hmac-key SECRET  Key for hmac-sha256 (32 random bytes)
    --salt SALT        Hash salt || password; use a unique salt per user
    --random-salt      Generate a 16-byte random salt and print it
    --pepper SECRET    Application-wide secret kept outside the database
    --audit            After hashing, attack the digest with a local
                       rainbow table and explain the fix
    --in-format F      text | hex | base64  [text]

AUDIT OPTIONS (audit)
    --algo NAME        Force the algorithm instead of guessing by length
    --limit N          Rainbow table size [20000]

GENERAL OPTIONS
    -f, --file PATH    Read input from a file instead of an argument
    -o, --output PATH  Write the result to a file
    --explain          After the result, show what the run did stage by
                       stage: a box per step with the value going in and
                       out, joined by arrows
    --explain-code     With --explain, also print the code behind each step
    --html PATH        Write the whole run (result, diagram, code, hash
                       advice) as one page that opens in a browser
    --json             Machine-readable JSON output (the trace is included)
    --no-color         Disable colored output
    -v, --version      Version
    -h, --help         This help

EXAMPLES
    scarcipher encrypt --algo caesar --shift 3 "HELLO"
    scarcipher decrypt --algo playfair --keyword MONARCHY "GATLMZCLRQXA"
    scarcipher encrypt --algo aes --key 000102030405060708090a0b0c0d0e0f \\
        --mode cbc --out-format base64 "meet me at midnight"
    scarcipher decrypt --algo aes --key 000102030405060708090a0b0c0d0e0f \\
        --mode cbc --iv <iv-from-encrypt> --in-format base64 "<blob>"
    scarcipher rsa-keygen --bits 2048 -o key.json
    scarcipher encrypt --algo rsa --key-file key.json --out-format base64 \\
        "meet me at midnight"
    scarcipher decrypt --algo rsa --key-file key.json --in-format base64 \\
        "<ciphertext>" --explain
    scarcipher sign --key-file key.json --hash sha256 "release v1.2.0"
    scarcipher verify --key-file key.json --sig <signature> "release v1.2.0"
    scarcipher hash --algo sha256 --explain "hello"
    scarcipher hash --algo sha256 --salt demo --audit "hunter2"
    scarcipher audit 5f4dcc3b5aa765d61d8327deb882cf99
    scarcipher hash --algo sha256 --html report.html --explain-code "hello"
"""

LIST_TEXT = """\
algorithm  needs                                   status
---------  --------------------------------------  --------------------
caesar     --shift 1-25                            educational, broken
playfair   --keyword, optional --ij                educational, broken
hill       --matrix (invertible mod 26)            educational, broken
des        --key (8 bytes), --mode, IV for CBC     broken, educational
3des       --key (16/24 bytes), --mode, IV for CBC deprecated
aes        --key (16/24/32 bytes), --mode, IV CBC  current standard
rsa        --key-file (rsa-keygen), --rsa-padding  current standard

hash       --algo, optional --salt/--pepper        one way, not encryption
  md5       128 bits                               BROKEN (collisions)
  sha1      160 bits                               BROKEN (collisions)
  sha256    256 bits                               fine for integrity
  sha512    512 bits                               fine for integrity
  sha3-256  256 bits                               fine for integrity
  blake2b   512 bits                               fine for integrity
  hmac-sha256 256 bits, needs --hmac-key           keyed, fine for MACs

Every fast hash is the wrong tool for a password: salt it, pepper it, and
put it through bcrypt, scrypt or Argon2id. scarcipher hash --audit shows
why, with a real rainbow-table lookup.

Every run can show its stages: add --explain, and --explain-code to see
the code behind each one. --html PATH writes the whole run as a page.
In the wizard you are asked after the result.
"""


def _read_input(args):
    text = args.input
    if getattr(args, "file", ""):
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                return fh.read().strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError("cannot read %s: %s"
                             % (args.file, getattr(exc, "strerror", None)
                                or "not a UTF-8 text file"))
    if text is None:
        if not sys.stdin.isatty():
            return sys.stdin.read().strip()
        raise ValueError("no input: pass INPUT, --file, or pipe on stdin")
    return text


def build_parser():
    p = argparse.ArgumentParser(
        prog="scarcipher",
        description="SCARCIPHER - " + CREDIT + "  ·  " + LINKEDIN,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-v", "--version", action="store_true")
    sub = p.add_subparsers(dest="command")
    for name in ("encrypt", "decrypt"):
        sp = sub.add_parser(name)
        sp.add_argument("input", nargs="?")
        sp.add_argument("--algo",
                        choices=["caesar", "playfair", "hill",
                                 "des", "3des", "aes", "rsa"])
        sp.add_argument("--shift", type=int, default=3)
        sp.add_argument("--keyword", default="")
        sp.add_argument("--ij", choices=["i", "j"], default="i")
        sp.add_argument("--matrix", default="")
        sp.add_argument("--key", default="")
        sp.add_argument("--key-format", choices=["hex", "text", "base64"],
                        default="hex")
        sp.add_argument("--key-file", default="")
        sp.add_argument("--keybits", type=int, choices=[128, 192, 256],
                        default=256)
        sp.add_argument("--mode", choices=["ecb", "cbc"], default="cbc")
        sp.add_argument("--rsa-padding", choices=["pkcs1", "oaep", "raw"],
                        default="pkcs1")
        sp.add_argument("--iv", default="")
        sp.add_argument("--padding", choices=["pkcs7", "zeros", "none"],
                        default="pkcs7")
        sp.add_argument("--in-format", choices=["text", "hex", "base64"],
                        default="text")
        sp.add_argument("--out-format", choices=["text", "hex", "base64"],
                        default=None)
        sp.add_argument("-f", "--file", default="")
        sp.add_argument("-o", "--output", default="")
        sp.add_argument("--html", default="")
        sp.add_argument("--json", action="store_true")
        sp.add_argument("--no-color", action="store_true")
        sp.add_argument("--explain", action="store_true",
                        help="after the result, show what the run did step by step")
        sp.add_argument("--explain-code", action="store_true",
                        help="with --explain, also print the code behind each step")
    hs = sub.add_parser("hash")
    hs.add_argument("input", nargs="?")
    hs.add_argument("--algo", choices=HASH_NAMES, default="sha256")
    hs.add_argument("--hmac-key", default="")
    hs.add_argument("--salt", default="")
    hs.add_argument("--random-salt", action="store_true")
    hs.add_argument("--pepper", default="")
    hs.add_argument("--in-format", choices=["text", "hex", "base64"],
                    default="text")
    hs.add_argument("-f", "--file", default="")
    hs.add_argument("-o", "--output", default="")
    hs.add_argument("--audit", action="store_true")
    hs.add_argument("--html", default="")
    hs.add_argument("--json", action="store_true")
    hs.add_argument("--no-color", action="store_true")
    hs.add_argument("--explain", action="store_true")
    hs.add_argument("--explain-code", action="store_true")
    au = sub.add_parser("audit")
    au.add_argument("digest", nargs="?")
    au.add_argument("--algo", choices=HASH_NAMES, default=None)
    au.add_argument("--limit", type=int, default=20000)
    au.add_argument("--json", action="store_true")
    au.add_argument("--no-color", action="store_true")
    kg = sub.add_parser("rsa-keygen")
    kg.add_argument("--bits", type=int, default=RSA_DEFAULT_BITS)
    kg.add_argument("-o", "--output", default="")
    kg.add_argument("--json", action="store_true")
    kg.add_argument("--no-color", action="store_true")
    for name in ("sign", "verify"):
        sp = sub.add_parser(name)
        sp.add_argument("input", nargs="?")
        sp.add_argument("--key-file", default="")
        sp.add_argument("--sig", default="")
        sp.add_argument("--hash", dest="sign_hash",
                        choices=["md5", "sha1", "sha256"], default="sha256")
        sp.add_argument("--in-format", choices=["text", "hex", "base64"],
                        default="text")
        sp.add_argument("-f", "--file", default="")
        sp.add_argument("--html", default="")
        sp.add_argument("--json", action="store_true")
        sp.add_argument("--no-color", action="store_true")
        sp.add_argument("--explain", action="store_true")
        sp.add_argument("--explain-code", action="store_true")
    for name in ("interactive", "list", "test"):
        sp = sub.add_parser(name)
        sp.add_argument("--no-color", action="store_true")
    return p


def _cmd_keygen(args):
    try:
        key = rsa_keygen(args.bits)
    except ValueError as exc:
        err(str(exc))
        return 2
    if args.json:
        print(json.dumps(key, indent=2))
        return 0
    print()
    print(bred("== RSA key pair =="))
    print(grey("modulus  : ") + white("%d bits" % key["bits"]))
    print(grey("public e : ") + white(str(int(key["e"], 16))))
    print(grey("private d: ") + white("%d bits" % (len(key["d"]) * 4)))
    if args.output:
        try:
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                         0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(rsa_key_json(key) + "\n")
        except OSError as exc:
            err("cannot write %s: %s" % (args.output, exc.strerror or exc))
            return 2
        ok("private key saved: %s  (mode 600)" % args.output)
        print(grey("  encrypt with: scarcipher encrypt --algo rsa "
                   "--key-file %s ..." % args.output))
        print(grey("  the same file decrypts and signs: it holds the private "
                   "half"))
        print()
        print(white("public key (safe to share):"))
        print(json.dumps(rsa_public_of(key), indent=2))
    else:
        warn("no -o: the private key is printed below. Save it somewhere safe.")
        print(json.dumps(key, indent=2))
        print()
        print(grey("  next time: scarcipher rsa-keygen --bits %d -o key.json"
                   % key["bits"]))
    print()
    return 0


def _cmd_hash(args):
    try:
        text = _read_input(args)
        salt = args.salt
        if args.random_salt:
            salt = secrets.token_hex(16)
        opts = {"input_text": text, "in_format": args.in_format,
                "salt": salt, "pepper": args.pepper,
                "hmac_key": args.hmac_key,
                "explain": bool(args.explain or args.explain_code or args.html),
                "explain_code": bool(args.explain_code or args.html)}
        res = run_hash(args.algo, opts)
        audit_res = None
        if args.audit:
            audit_res = run_audit(res["result"], algo=args.algo)
        if args.json:
            out = {k: v for k, v in res.items() if not k.startswith("_")}
            if audit_res is not None:
                out["audit"] = audit_res
            print(json.dumps(out, indent=2))
        else:
            print_hash_result(res, advisory=False)
            if opts["explain"]:
                print_explanation(res, show_code=bool(args.explain_code))
            if audit_res is not None:
                print_audit(audit_res)
            else:
                print_hash_advisory(args.algo)
            if args.html:
                write_html_report(res, args.html,
                                  show_code=bool(args.explain_code))
        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as fh:
                    fh.write(res["result"] + "\n")
            except OSError as exc:
                err("cannot write %s: %s" % (args.output,
                                             exc.strerror or exc))
                return 2
            ok("saved to " + args.output)
    except (ValueError, OSError) as exc:
        err(str(exc))
        return 2
    return 0


def _cmd_audit(args):
    try:
        digest = args.digest
        if digest is None:
            if not sys.stdin.isatty():
                digest = sys.stdin.read().strip()
            else:
                raise ValueError("pass a digest: scarcipher audit <hex>")
        res = run_audit(digest, algo=args.algo, limit=args.limit)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print_audit(res)
    except (ValueError, OSError) as exc:
        err(str(exc))
        return 2
    return 0


def _cmd_sign(args):
    op = "sign" if args.command == "sign" else "verify"
    try:
        text = _read_input(args)
        opts = {"input_text": text, "in_format": args.in_format,
                "key_file": args.key_file, "sig": args.sig,
                "sign_hash": args.sign_hash, "out_format": "hex",
                "explain": bool(args.explain or args.explain_code
                                or args.html),
                "explain_code": bool(args.explain_code or args.html)}
        res = run_sign(op, opts)
        if args.json:
            out = {k: v for k, v in res.items() if not k.startswith("_")}
            print(json.dumps(out, indent=2))
        else:
            print_result(res)
            if opts["explain"]:
                print_explanation(res, show_code=bool(args.explain_code))
            if args.html:
                write_html_report(res, args.html,
                                  show_code=bool(args.explain_code))
        if op == "verify" and not res.get("valid"):
            return 1
    except (ValueError, OSError) as exc:
        err(str(exc))
        return 2
    return 0


def main(argv=None):
    global USE_COLOR
    argv = list(sys.argv[1:]) if argv is None else argv
    if "--no-color" in argv or os.environ.get("NO_COLOR"):
        USE_COLOR = False
        argv = [x for x in argv if x != "--no-color"]
    if "-h" in argv or "--help" in argv:
        print_banner()
        sys.stdout.write(HELP_TEXT)
        return 0
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        print("SCARCIPHER v%s - %s" % (VERSION, CREDIT))
        return 0
    if getattr(args, "no_color", False):
        USE_COLOR = False
    if args.command in (None, "interactive"):
        try:
            interactive()
        except (KeyboardInterrupt, EOFError):
            print()
            return 130
        except (ValueError, OSError) as exc:
            err(str(exc))
            return 2
        return 0
    if args.command == "list":
        print_banner()
        sys.stdout.write(LIST_TEXT)
        return 0
    if args.command == "test":
        print_banner()
        failed = 0
        checks = self_test()
        for name, passed, got, want in checks:
            if passed:
                ok("%-30s PASS" % name)
            else:
                failed += 1
                err("%-30s FAIL got=%s want=%s" % (name, got, want))
        print()
        print(grey("%d checks, %d failed" % (len(checks), failed)))
        return 1 if failed else 0
    if args.command == "rsa-keygen":
        return _cmd_keygen(args)
    if args.command == "hash":
        return _cmd_hash(args)
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command in ("sign", "verify"):
        return _cmd_sign(args)
    # encrypt / decrypt
    if not args.algo:
        err("--algo is required (or run scarcipher with no arguments "
            "for interactive mode)")
        return 2
    try:
        input_text = _read_input(args)
        opts = {"algo": args.algo, "input_text": input_text,
                "shift": args.shift, "keyword": args.keyword, "ij": args.ij,
                "key": args.key, "key_format": args.key_format,
                "key_file": args.key_file,
                "rsa_padding": args.rsa_padding,
                "keybits": args.keybits, "mode": args.mode,
                "padding": args.padding, "in_format": args.in_format,
                "explain": bool(args.explain or args.explain_code
                                or args.html),
                "explain_code": bool(args.explain_code or args.html)}
        if args.out_format:
            opts["out_format"] = args.out_format
        if args.matrix:
            opts["matrix"] = parse_matrix(args.matrix)
        if args.iv:
            opts["iv"] = _friendly_hex(args.iv, "the IV")
        res = run_job(args.command, opts)
    except (ValueError, binascii.Error) as exc:
        err(str(exc))
        return 2
    if args.json:
        res = {k: v for k, v in res.items() if not k.startswith("_")}
        print(json.dumps(res, indent=2))
    else:
        print_result(res)
        if opts.get("explain"):
            print_explanation(res, show_code=bool(args.explain_code))
        if args.html:
            write_html_report(res, args.html,
                              show_code=bool(args.explain_code))
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(res["result"] + "\n")
        except OSError as exc:
            err("cannot write %s: %s" % (args.output, exc.strerror or exc))
            return 2
        ok("saved to " + args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())

